//! Provider and tab reads through the foreground daemon, CLI and MCP.

use super::payment::{Funded, funded};
use super::*;

const READS: [&str; 4] = [
    "serve/earnings",
    "serve/providers",
    "serve/status",
    "serve/tabs",
];

#[tokio::test]
async fn serve_reads_through_foreground_bindings() {
    let Funded {
        _tree,
        mut launcher,
        mut node,
        lock,
        net,
        sender,
        ..
    } = funded();
    let grants = [("cli", "operator"), ("mcp", "assistant")].map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":net.network_id(),
            "fork":net.fork_id(),"operations":READS})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let account = blake3::Hash::from_bytes(sender.1.account)
        .to_hex()
        .to_string();
    let service = data.create_dir("service").unwrap();
    private::replace(
        &service,
        "policy.json",
        json!({"version":1,"provider":{"account":account,"price_in":"3","price_out":"9"}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    // The host writes its policy before start.
    node.19 = crate::local::service_host::ServiceHost::open(&data, None).unwrap();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let streams = |launcher: &mut Launcher| {
        let (attach, first) = UnixStream::pair().unwrap();
        let (request, second) = UnixStream::pair().unwrap();
        launcher.use_test_streams([attach, request]);
        async {
            let one = |stream| async {
                let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
                connection::serve_one(&admission, stream, "localhost", Some(peer)).await;
            };
            tokio::join!(one(first), one(second));
        }
    };
    for (operation, input) in [
        ("serve/status", json!({})),
        ("serve/tabs", json!({"account": account})),
        ("serve/earnings", json!({"account": account})),
        ("serve/providers", json!({"source": {"head": true}})),
    ] {
        let codec = OperationCodec::new(operation).unwrap();
        let decoded = codec.decode_request(input.to_string().as_bytes()).unwrap();
        let body = codec.encode_request(&decoded).unwrap();
        let service = streams(&mut launcher);
        let (reply, ()) = tokio::join!(launcher.request(&codec, &body, Client::Cli), service);
        let reply: serde_json::Value =
            serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
        assert_eq!(reply["ok"], true, "{operation}: {reply}");
        // These reads are outside the unattended read allowlist: MCP gets
        // them only with the person's one-use decision (spec 16, Admission
        // and launch).
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        let (mcp, service) = super::harness::host_launcher(&admission, &launcher, 2);
        let call = crate::local::mcp::call_once(mcp, &tool, input.clone());
        let (refused, ()) = tokio::join!(call, service);
        assert_eq!(
            refused["structuredContent"]["error"]["code"], "human-action-required",
            "{operation}"
        );
        let (mcp, service) = super::harness::host_launcher(&admission, &launcher, 4);
        let call = crate::local::mcp::call_approved(mcp, &tool, input);
        let (structured, ()) = tokio::join!(call, service);
        assert_eq!(structured["structuredContent"], reply, "{operation}");
        match operation {
            "serve/status" => {
                let data = &reply["data"];
                assert_eq!(data["enabled"], false);
                assert_eq!(data["account"], account.as_str());
                assert_eq!(data["epoch"], "0");
                assert_eq!(
                    (&data["price_in"], &data["price_out"]),
                    (&json!("3"), &json!("9"))
                );
                assert_eq!(data["tabs"], "0");
            }
            // No provider is registered on this chain, so nothing is listed.
            _ => assert_eq!(reply["data"], json!({"items": [], "next_cursor": null})),
        }
    }
}

#[tokio::test]
async fn private_check_and_tab_total_through_foreground_bindings() {
    use nacre_codec::Encode;

    let Funded {
        _tree,
        mut launcher,
        mut node,
        lock,
        net,
        sender,
        ..
    } = funded();
    let operations = ["jobs/status", "serve/check", "serve/tab-total"];
    let grants = [("cli", "operator"), ("mcp", "assistant")].map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":net.network_id(),
            "fork":net.fork_id(),"operations":operations})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    // Evidence for a provider that never served on this chain.
    let service = crate::local::service_fixture::Service::new(
        net,
        sender.1.account,
        0,
        [0x21; 32],
        [0x7a; 32],
        1,
        &[11, nacre_scorer::jobs::STOPS[0]],
        0,
        7,
        [1, 1],
        None,
    );
    let mut evidence = 1u16.encode_to_vec();
    evidence.extend_from_slice(&service.dispute(0));
    let (cli_evidence, mcp_evidence) = {
        let pin = node.0.read(Select::Head).unwrap();
        let mut reference = |principal: &str| {
            node.7
                .publisher_mut()
                .scoped(principal, &pin, None)
                .publish(
                    "DisputeEvidence",
                    evidence.len() as u64,
                    &mut evidence.as_slice(),
                )
                .unwrap()
                .into_value()
        };
        (reference("operator"), reference("assistant"))
    };
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let account = blake3::Hash::from_bytes(sender.1.account)
        .to_hex()
        .to_string();
    let total = json!({
        "tab": "7a".repeat(32),
        "response": {"type": "Response", "bytes": "9", "id": "11".repeat(32)},
        "budget": {"account": account, "key_id": 0, "fee_cap": "0", "spend_cap": "10",
            "expiry": "100", "requests": 1},
    });
    // Without a host tab grant no bounded authority exists for this tab.
    let codec = OperationCodec::new("serve/tab-total").unwrap();
    let input = codec.decode_request(total.to_string().as_bytes()).unwrap();
    let reply = call(
        &admission,
        &mut launcher,
        Client::Cli,
        "serve/tab-total",
        &input,
    )
    .await;
    assert_eq!(reply["error"]["code"], "human-action-required", "{reply}");
    assert_eq!(
        tool(&admission, &launcher, "serve/tab-total", &input).await,
        reply
    );

    // The private check completes a job on both clients and sends nothing.
    // MCP starts the job and reads its status only with the person's one-use
    // decision for each request (spec 16, Admission and launch).
    for (client, evidence) in [(Client::Cli, cli_evidence), (Client::Mcp, mcp_evidence)] {
        let input = object([("evidence", evidence)]);
        let reply = if client == Client::Cli {
            call(&admission, &mut launcher, client, "serve/check", &input).await
        } else {
            let refused = tool(&admission, &launcher, "serve/check", &input).await;
            assert_eq!(refused["error"]["code"], "human-action-required");
            approved_tool(&admission, &launcher, "serve/check", &input).await
        };
        assert_eq!(reply["ok"], true, "{reply}");
        let status = object([(
            "job_id",
            Value::String(reply["data"]["job_id"].as_str().unwrap().into()),
        )]);
        let progress = if client == Client::Cli {
            call(&admission, &mut launcher, client, "jobs/status", &status).await
        } else {
            approved_tool(&admission, &launcher, "jobs/status", &status).await
        };
        assert_eq!(progress["data"]["state"], "complete", "{progress}");
    }
}

async fn call(
    admission: &Admission<Node>,
    launcher: &mut Launcher,
    client: Client,
    operation: &str,
    input: &Value,
) -> serde_json::Value {
    let codec = OperationCodec::new(operation).unwrap();
    let body = codec.encode_request(input).unwrap();
    let (attach, first) = UnixStream::pair().unwrap();
    let (request, second) = UnixStream::pair().unwrap();
    launcher.use_test_streams([attach, request]);
    let one = |stream| async move {
        let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
        connection::serve_one(admission, stream, "localhost", Some(peer)).await;
    };
    let (reply, (), ()) = tokio::join!(
        launcher.request(&codec, &body, client),
        one(first),
        one(second)
    );
    serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap()
}

/// One MCP stdio tool call with the MCP principal's handle.
async fn tool(
    admission: &Admission<Node>,
    launcher: &Launcher,
    operation: &str,
    input: &Value,
) -> serde_json::Value {
    let mut mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let (attach, first) = UnixStream::pair().unwrap();
    let (request, second) = UnixStream::pair().unwrap();
    mcp.use_test_streams([attach, request]);
    let arguments = serde_json::from_slice(
        &OperationCodec::new(operation)
            .unwrap()
            .encode_request(input)
            .unwrap(),
    )
    .unwrap();
    let one = |stream| async move {
        let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
        connection::serve_one(admission, stream, "localhost", Some(peer)).await;
    };
    let name = format!("nacre_{}", operation.replace(['/', '-'], "_"));
    let (reply, (), ()) = tokio::join!(
        crate::local::mcp::call_once(mcp, &name, arguments),
        one(first),
        one(second)
    );
    reply["structuredContent"].clone()
}

/// `tool` after the person approved exactly this request on the host console.
async fn approved_tool(
    admission: &Admission<Node>,
    launcher: &Launcher,
    operation: &str,
    input: &Value,
) -> serde_json::Value {
    let arguments = serde_json::from_slice(
        &OperationCodec::new(operation)
            .unwrap()
            .encode_request(input)
            .unwrap(),
    )
    .unwrap();
    let name = format!("nacre_{}", operation.replace(['/', '-'], "_"));
    let (mcp, served) = super::harness::host_launcher(admission, launcher, 4);
    let (reply, ()) = tokio::join!(
        crate::local::mcp::call_approved(mcp, &name, arguments),
        served
    );
    reply["structuredContent"].clone()
}

type Stamp = (u64, std::time::SystemTime);

/// Every file below `root` with its length and modification time.
fn stamps(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Stamp> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                files.insert(path, (metadata.len(), metadata.modified().unwrap()));
            }
        }
    }
    files
}

/// The bytes of every file below `root` that is new or changed since `before`.
fn written(
    root: &Path,
    before: &std::collections::BTreeMap<std::path::PathBuf, Stamp>,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    stamps(root)
        .into_iter()
        .filter(|(path, stamp)| before.get(path) != Some(stamp))
        .filter_map(|(path, _)| Some((path.clone(), fs::read(&path).ok()?)))
        .collect()
}

fn files(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    written(root, &std::collections::BTreeMap::new())
}

#[tokio::test]
async fn tab_keys_through_foreground_bindings() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    const CREATE: &str = "serve/tab-key-create";
    let (_tree, mut launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_tokenizer(&path);
    copy_node_catalog(&path);
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let at = node.checked_head().unwrap();
    let net = Net::new(at.network, at.fork).unwrap();
    let config = launcher.config().clone();
    let grants = |mcp: &[&str]| {
        let grants = [
            ("cli", "operator", &[CREATE][..]),
            ("mcp", "assistant", mcp),
        ]
        .map(|(client, principal, operations)| {
            json!({"client":client,"principal":principal,"network":net.network_id(),
                    "fork":net.fork_id(),"operations":operations})
        });
        private::replace(
            &config,
            "grants.json",
            json!({"version":1,"grants":grants}).to_string().as_bytes(),
        )
        .unwrap();
    };
    grants(&[CREATE]);
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let index = |principal: &str| {
        path.join("service/tab-key-owners")
            .join(blake3::hash(principal.as_bytes()).to_hex().as_str())
    };
    let empty = object([]);
    // Only what the node writes from here on can hold a created secret.
    let opened = stamps(&path);
    let mut replies = Vec::new();
    let mut check = |reply: serde_json::Value, principal: &str| {
        assert_eq!(reply["ok"], true, "{reply}");
        let data = reply["data"].as_object().unwrap();
        assert_eq!(data.len(), 2, "{reply}");
        let public = URL_SAFE_NO_PAD
            .decode(data["key"].as_str().unwrap())
            .unwrap();
        let digest = blake3::hash(&public).to_hex().to_string();
        assert_eq!(data["digest"], digest.as_str());
        let name = format!("{digest}.nbe");
        assert_eq!(fs::read(index(principal).join(&name)).unwrap(), public);
        assert_eq!(
            fs::read(path.join("service/tab-keys").join(&name))
                .unwrap()
                .len(),
            64
        );
        replies.push(reply.to_string());
        digest
    };

    // Both clients create through their own principal, each a new key.
    // A local change through MCP needs the person's one-use decision
    // (spec 16, Admission and launch), and its refusal writes nothing.
    let cli = call(&admission, &mut launcher, Client::Cli, CREATE, &empty).await;
    let first = check(cli, "operator");
    let before = files(&path.join("service"));
    let refused = tool(&admission, &launcher, CREATE, &empty).await;
    assert_eq!(
        refused["error"]["code"], "human-action-required",
        "{refused}"
    );
    assert_eq!(files(&path.join("service")), before);
    let mcp = approved_tool(&admission, &launcher, CREATE, &empty).await;
    let other = check(mcp, "assistant");
    assert_ne!(first, other);
    for _ in 1..crate::local::service_host::UNUSED_TAB_KEYS {
        let reply = call(&admission, &mut launcher, Client::Cli, CREATE, &empty).await;
        check(reply, "operator");
    }
    assert_eq!(
        fs::read_dir(index("operator")).unwrap().count(),
        crate::local::service_host::UNUSED_TAB_KEYS
    );
    // The cap refuses the operator's next key and writes nothing.
    let before = files(&path.join("service"));
    let refused = call(&admission, &mut launcher, Client::Cli, CREATE, &empty).await;
    assert_eq!(refused["error"]["code"], "limit-exceeded", "{refused}");
    assert_eq!(files(&path.join("service")), before);
    // The assistant's cap is its own.
    let mcp = approved_tool(&admission, &launcher, CREATE, &empty).await;
    check(mcp, "assistant");
    assert_eq!(fs::read_dir(index("assistant")).unwrap().count(), 2);

    // A principal without the operation gets nothing.
    grants(&["chain/head"]);
    let before = files(&path.join("service"));
    let denied = tool(&admission, &launcher, CREATE, &empty).await;
    assert_eq!(denied["error"]["code"], "permission-denied", "{denied}");
    assert_eq!(files(&path.join("service")), before);

    // No reply, journal, object or log the node wrote holds a secret.
    let all = written(&path, &opened);
    let keys = path.join("service/tab-keys");
    for (file, seeds) in all.iter().filter(|(file, _)| file.starts_with(&keys)) {
        assert_eq!(seeds.len(), 64);
        for part in [&seeds[..], &seeds[..32], &seeds[32..]] {
            let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
            let spellings = [
                part.to_vec(),
                hex.into_bytes(),
                URL_SAFE_NO_PAD.encode(part).into_bytes(),
            ];
            for spelling in &spellings {
                for (other, bytes) in &all {
                    assert!(
                        other == file || !bytes.windows(spelling.len()).any(|w| w == spelling),
                        "{} holds a secret",
                        other.display()
                    );
                }
                for reply in &replies {
                    assert!(
                        !reply
                            .as_bytes()
                            .windows(spelling.len())
                            .any(|w| w == spelling)
                    );
                }
            }
        }
    }
}
