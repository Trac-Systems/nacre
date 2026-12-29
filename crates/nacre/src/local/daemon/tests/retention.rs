use super::*;

#[cfg(unix)]
use serde_json::Value as Json;

const BLOCK: &str = "chain/00000000000000000001.nbe";
const HEAD: &str = "chain/00000000000000000002.nbe";
#[cfg(unix)]
const ARCHIVE_CHECK: &str = "/v1/archive/check";

/// The CLI and MCP clients through the launcher's test streams, which are
/// Unix socket pairs.
#[cfg(unix)]
async fn client_claim(
    admission: &Admission<Node>,
    launcher: &Launcher,
    client: Client,
    input: Json,
) -> Json {
    let mut launcher = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let (attach, attach_server) = UnixStream::pair().unwrap();
    let (invoke, invoke_server) = UnixStream::pair().unwrap();
    let attach_peer = crate::local::auth::Peer::from_host_unix(&attach_server).unwrap();
    let invoke_peer = crate::local::auth::Peer::from_host_unix(&invoke_server).unwrap();
    launcher.use_test_streams([attach, invoke]);
    let (envelope, (), ()) = tokio::join!(
        async {
            if client == Client::Mcp {
                crate::local::mcp::call_once(launcher, "nacre_archive_check", input).await
                    ["structuredContent"]
                    .clone()
            } else {
                let codec = OperationCodec::new("archive/check").unwrap();
                let body = input.to_string();
                let result = launcher
                    .request(&codec, body.as_bytes(), client)
                    .await
                    .unwrap();
                serde_json::from_slice(&result.into_safe_bytes().unwrap()).unwrap()
            }
        },
        connection::serve_one(admission, attach_server, "localhost", Some(attach_peer)),
        connection::serve_one(admission, invoke_server, "localhost", Some(invoke_peer)),
    );
    envelope
}

fn history() -> (TempTree, Launcher, At, At) {
    let (tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let head = trial_archive::publish(path, &bundle, nacre_replay::Stage::MainOne, 1..=1);
    let genesis = At {
        height: 0,
        block_id: bundle.genesis.hash(),
        ..head
    };
    (tree, launcher, genesis, head)
}

fn options(kind: &str) -> Options {
    Options::from_fields(&object([("kind", Value::String(kind.into()))])).unwrap()
}

#[test]
fn promote_archive_refuses_missing_backfill_and_reopens_verified_head() {
    let (tree, launcher, _, head) = history();
    let path = launcher.data_path();
    let record = fs::read(path.join(HEAD)).unwrap();
    let withheld = tree.0.join("withheld");
    fs::rename(path.join(BLOCK), &withheld).unwrap();
    let Err(error) = open(&launcher, &options("archive"), &Headroom(u128::MAX)) else {
        panic!("promotion succeeded with a gap in its replay inputs");
    };
    assert_eq!(error.request_code(), Code::MissingData);
    assert_eq!(fs::read(path.join(HEAD)).unwrap(), record);
    assert!(!path.join(BLOCK).exists());

    fs::rename(withheld, path.join(BLOCK)).unwrap();
    for kind in ["full", "archive", "archive"] {
        let (node, _lock) = open(&launcher, &options(kind), &Headroom(u128::MAX)).unwrap();
        assert_eq!(node.checked_head().unwrap(), head);
        assert_eq!(node.12.is_some(), kind == "archive");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn archive_claim_checks_kind_domain_and_current_custody() {
    let (tree, launcher, genesis, head) = history();
    let data = launcher.root(RootKind::Data).unwrap();
    let config = launcher.config();
    let grant = |client, principal| {
        json!({"principal":principal,"client":client,"network":head.network,
               "fork":head.fork,"operations":["archive/check"]})
    };
    let grants = [grant("cli", "operator"), grant("mcp", "assistant")];
    private::replace(
        config,
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let net = Net::new(head.network, head.fork).unwrap();
    let hash = |id: Hash| blake3::Hash::from_bytes(id).to_hex().to_string();
    let at_json = |at: At| {
        json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
               "block_id":hash(at.block_id)})
    };
    let body = |at, nonce| {
        json!({"challenge":hash([nonce; 32]),"genesis":hash(genesis.block_id),
               "split":null,"at":at_json(at)})
    };
    for kind in ["full", "archive"] {
        let (node, lock) = open(&launcher, &options(kind), &Headroom(u128::MAX)).unwrap();
        let auth = Auth::start_locked(data, config.clone(), net, lock).unwrap();
        let admission = Admission::new(
            auth,
            Journal::open(data).unwrap(),
            node,
            Hosting::Standalone,
        );
        if kind == "archive" {
            let result = client_claim(&admission, &launcher, Client::Cli, body(head, 8)).await;
            assert_eq!(result["data"]["challenge"], hash([8; 32]));
            assert_eq!(result["data"]["custody"], true);
            let result = client_claim(&admission, &launcher, Client::Mcp, body(head, 9)).await;
            assert_eq!(result["error"]["code"], "human-action-required");
        }
        let bootstrap = launcher.bootstrap_token().unwrap();
        {
            let mut attach = grants[0].clone();
            attach["seconds"] = json!(60);
            let attached = request(
                &admission,
                "/v1/auth/attach",
                &bootstrap,
                attach.to_string().as_bytes(),
            )
            .await;
            let handle = attached["data"]["handle"].as_str().unwrap();
            let claim = async |input: Json| {
                request(
                    &admission,
                    ARCHIVE_CHECK,
                    handle,
                    input.to_string().as_bytes(),
                )
                .await
            };
            if kind == "full" {
                assert_eq!(claim(body(head, 1)).await["error"]["code"], "unverified");
                continue;
            }
            let input = body(head, 2);
            assert_eq!(
                claim(input.clone()).await["data"],
                json!({"challenge":input["challenge"],"genesis":input["genesis"],
                       "split":null,"at":input["at"],"boundary":at_json(genesis),
                       "mode":"sample","checked":true,"custody":true,"available":false})
            );
            let mut wrong = body(head, 3);
            wrong["split"] = json!(hash([3; 32]));
            assert_eq!(claim(wrong).await["error"]["code"], "wrong-branch");
            let unrelated = At {
                block_id: [4; 32],
                ..head
            };
            assert_eq!(
                claim(body(unrelated, 4)).await["error"]["code"],
                "wrong-branch"
            );

            let (client, server) = UnixStream::pair().unwrap();
            let raw = input.to_string();
            let (denied, ()) = tokio::join!(
                connection::exchange(client, ARCHIVE_CHECK, handle, raw.as_bytes()),
                connection::serve_one(&admission, server, "localhost", None),
            );
            let denied: Json = serde_json::from_slice(&denied.unwrap().body).unwrap();
            assert_eq!(denied["error"]["code"], "permission-denied");

            let record = launcher.data_path().join(BLOCK);
            let withheld = tree.0.join("withheld");
            fs::rename(&record, &withheld).unwrap();
            let input = body(head, 5);
            let reply = claim(input.clone()).await;
            assert_eq!(reply["data"]["challenge"], input["challenge"]);
            assert_eq!(reply["data"]["checked"], true);
            assert_eq!(reply["data"]["custody"], false);
            assert_eq!(reply["data"]["available"], false);
            fs::rename(withheld, record).unwrap();
            assert_eq!(claim(body(genesis, 6)).await["data"]["custody"], true);
            assert_eq!(claim(body(head, 7)).await["data"]["custody"], true);

            let config = launcher.data_path().join("tokenizer/tokenizer_config.json");
            let original = fs::read(&config).unwrap();
            let mut altered = original.clone();
            altered[0] ^= 1;
            fs::write(&config, altered).unwrap();
            let reply = claim(body(head, 10)).await;
            assert_eq!(reply["data"]["checked"], true);
            assert_eq!(reply["data"]["custody"], false);
            assert_eq!(reply["data"]["available"], false);
            fs::write(config, original).unwrap();
            assert_eq!(claim(body(head, 11)).await["data"]["custody"], true);
        }
    }
}

/// The custody claim answers the launcher's own peer and refuses a
/// connection without it, on Windows as on Unix: there the host pipe is the
/// launcher's peer and the loopback TCP listener serves without one.
#[tokio::test]
async fn archive_claim_refuses_a_connection_without_the_launcher_peer() {
    let (_tree, launcher, genesis, head) = history();
    let data = launcher.root(RootKind::Data).unwrap();
    let config = launcher.config();
    private::replace(
        config,
        "grants.json",
        json!({"version":1,"grants":[{"principal":"operator","client":"cli",
            "network":head.network,"fork":head.fork,"operations":["archive/check"]}]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let (node, lock) = open(&launcher, &options("archive"), &Headroom(u128::MAX)).unwrap();
    let auth = Auth::start_locked(
        data,
        config.clone(),
        Net::new(head.network, head.fork).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let handle = harness::attach(&admission, &launcher, &["archive/check"]).await;
    let hash = |id: Hash| blake3::Hash::from_bytes(id).to_hex().to_string();
    let input = json!({"challenge":hash([1; 32]),"genesis":hash(genesis.block_id),
        "split":null,"at":{"network":head.network,"fork":head.fork,
        "height":head.height.to_string(),"block_id":hash(head.block_id)}})
    .to_string();

    let unlaunched = harness::request_without_launcher(
        &admission,
        "/v1/archive/check",
        &handle,
        input.as_bytes(),
    )
    .await;
    assert_eq!(
        unlaunched["error"]["code"], "permission-denied",
        "{unlaunched}"
    );
    let launched = request(&admission, "/v1/archive/check", &handle, input.as_bytes()).await;
    assert_eq!(launched["data"]["custody"], true, "{launched}");
}
