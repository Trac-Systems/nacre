//! The in-process daemon harness shared by the Unix and Windows test modules.
//! A request runs through the real local HTTP serving path with the host
//! launcher identity: a Unix socket pair on Unix, an in-memory stream on
//! Windows, where the named pipe peer is the host launcher.

use std::path::Path;

use nacre_crypto::Net;
use serde_json::json;

use crate::{
    local::{
        admit::{Admission, Hosting},
        auth::Auth,
        connection,
        daemon::{Headroom, Node, Options, object, open},
        fixture_archive as trial_archive,
        fixture_daemon::fixture::{
            TempTree, copy_node_catalog, copy_tokenizer, write_node_definition,
        },
        journal::Journal,
        launcher::{Launcher, RootKind},
        private,
        roots::Root,
    },
    status::local_definition,
};

/// An owner-only directory, as the product requires of its approved roots.
fn private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::DirBuilderExt};

        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        let parent = Directory::open(path.parent().unwrap()).unwrap();
        parent
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
    }
}

pub(in crate::local) fn fixture() -> (TempTree, Launcher) {
    let tree = TempTree::new();
    let data = tree.0.join("data");
    let config = tree.0.join("config");
    for path in [&data, &config] {
        private_dir(path);
    }
    let genesis = write_node_definition(&data);
    let config = Root::test_approved(&config);
    private::replace(
        &config,
        "approvals.json",
        json!({"version":1,"data":data}).to_string().as_bytes(),
    )
    .unwrap();
    let grants = [
        ("cli", "operator", "chain/head"),
        ("mcp", "assistant", "node/status"),
    ]
    .map(|(client, principal, op)| {
        json!({"client":client,"principal":principal,
            "network":genesis.network.id(),"fork":0,"operations":[op]})
    });
    private::replace(
        &config,
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let launcher = Launcher::from_config(&config, &data).unwrap();
    (tree, launcher)
}

pub(in crate::local) async fn request(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
) -> serde_json::Value {
    #[cfg(unix)]
    let (reply, ()) = {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let peer = crate::local::auth::Peer::from_host_unix(&server).unwrap();
        tokio::join!(
            connection::exchange(client, path, credential, body),
            connection::serve_one(admission, server, "localhost", Some(peer)),
        )
    };
    #[cfg(windows)]
    let (reply, ()) = {
        let (client, server) = tokio::io::duplex(1 << 16);
        let peer = crate::local::auth::Peer::test_host();
        tokio::join!(
            connection::exchange_at(client, "localhost", path, credential, body),
            connection::serve_one(admission, server, "localhost", Some(peer)),
        )
    };
    serde_json::from_slice(&reply.unwrap().body).unwrap()
}

/// The same request on a connection without the launcher's peer, as the
/// loopback TCP listener serves every connection on both platforms.
pub(in crate::local) async fn request_without_launcher(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
) -> serde_json::Value {
    #[cfg(unix)]
    let (client, server) = tokio::net::UnixStream::pair().unwrap();
    #[cfg(windows)]
    let (client, server) = tokio::io::duplex(1 << 16);
    let (reply, ()) = tokio::join!(
        connection::exchange_at(client, "localhost", path, credential, body),
        connection::serve_one(admission, server, "localhost", None),
    );
    serde_json::from_slice(&reply.unwrap().body).unwrap()
}

/// The person's one-use approval of exactly this request on the host console,
/// which an MCP or hosted handle needs outside the read allowlist (spec 16,
/// Admission and launch). A request that the review refuses gets that reply.
pub(in crate::local) async fn approve(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
) -> Result<String, serde_json::Value> {
    let (config, data, now) = admission
        .update(|auth, _| auth.host_console())
        .unwrap()
        .unwrap();
    connection::approve_once(
        admission,
        &config,
        &Auth::read_bootstrap(&data).unwrap(),
        (path, credential, body),
        now,
    )
    .await
    .map_err(|refused| serde_json::from_slice(&refused.body).unwrap())
}

/// `request` carrying a one-use decision in `X-Nacre-Decision`.
pub(in crate::local) async fn request_decided(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
    decision: &str,
) -> serde_json::Value {
    let reply = connection::exchange_decided(admission, (path, credential, body), decision).await;
    serde_json::from_slice(&reply.body).unwrap()
}

/// What an MCP or hosted handle gets once the person approves exactly this
/// request: the decided reply, or the refusal of its review.
pub(in crate::local) async fn approved(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
) -> serde_json::Value {
    match approve(admission, path, credential, body).await {
        Ok(decision) => request_decided(admission, path, credential, body, &decision).await,
        Err(refused) => refused,
    }
}

/// `request` from an MCP handle: refused without a decision, then answered
/// once the person approves exactly this request.
pub(in crate::local) async fn request_as_mcp(
    admission: &Admission<Node>,
    path: &str,
    credential: &str,
    body: &[u8],
) -> serde_json::Value {
    let refused = request(admission, path, credential, body).await;
    assert_eq!(
        refused["error"]["code"], "human-action-required",
        "{path}: {refused}"
    );
    approved(admission, path, credential, body).await
}

/// A launcher over the host's approved roots whose next `count` connections
/// are Unix socket pairs, with the service of their daemon ends from the
/// host's own peer in the order the launcher opens them.
#[cfg(unix)]
pub(in crate::local) fn host_launcher<'a>(
    admission: &'a Admission<Node>,
    host: &Launcher,
    count: usize,
) -> (Launcher, impl std::future::Future<Output = ()> + 'a) {
    let mut launcher = Launcher::from_config(host.config(), host.data_path()).unwrap();
    let (streams, peers): (Vec<_>, Vec<_>) = (0..count)
        .map(|_| tokio::net::UnixStream::pair().unwrap())
        .unzip();
    launcher.use_test_streams(streams);
    let served = async move {
        for peer in peers {
            let identity = crate::local::auth::Peer::from_host_unix(&peer).unwrap();
            connection::serve_one(admission, peer, "localhost", Some(identity)).await;
        }
    };
    (launcher, served)
}

/// A daemon over the launcher's approved root whose one CLI grant for
/// `operator` holds `operations`.
pub(in crate::local) fn daemon(launcher: &Launcher, operations: &[&str]) -> Admission<Node> {
    let (node, lock) = open(
        launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let at = node.checked_head().unwrap();
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":[{
            "client":"cli","principal":"operator","network":at.network,"fork":at.fork,
            "operations":operations
        }]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(at.network, at.fork).unwrap(),
        lock,
    )
    .unwrap();
    Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    )
}

/// A scoped CLI handle for `operator` over `ops`.
pub(in crate::local) async fn attach(
    admission: &Admission<Node>,
    launcher: &Launcher,
    ops: &[&str],
) -> String {
    attach_for(admission, launcher, ops, 60).await
}

/// A scoped CLI handle for `operator` over `ops` that lives `seconds`.
pub(in crate::local) async fn attach_for(
    admission: &Admission<Node>,
    launcher: &Launcher,
    ops: &[&str],
    seconds: usize,
) -> String {
    let at = admission
        .update(|_, node| node.checked_head().unwrap())
        .unwrap();
    let reply = request(
        admission,
        "/v1/auth/attach",
        &launcher.bootstrap_token().unwrap(),
        json!({
            "principal":"operator","client":"cli","network":at.network,"fork":at.fork,
            "operations":ops,"seconds":seconds
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    reply["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("expected scoped handle: {reply}"))
        .into()
}

pub(in crate::local) async fn descriptor_budget_fixture() -> (TempTree, Admission<Node>, Vec<String>)
{
    let (tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let options = Options::from_fields(&object([])).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    trial_archive::publish(
        launcher.data_path(),
        &bundle,
        nacre_replay::Stage::MainOne,
        1..=1,
    );
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let at = node.checked_head().unwrap();
    let principals = ["steady", "restart-at-limit", "restart-above-limit"];
    let grants = principals.map(|principal| {
        json!({"principal":principal,"client":"cli","network":at.network,
               "fork":at.fork,"operations":["chain/block"]})
    });
    let policy = json!({"version":1,"grants":grants});
    private::replace(
        launcher.config(),
        "grants.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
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
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let mut handles = Vec::new();
    for principal in principals {
        let selection = json!({"version":1,"principal":principal,
                               "network":at.network,"fork":at.fork});
        private::replace(
            launcher.config(),
            "cli.json",
            selection.to_string().as_bytes(),
        )
        .unwrap();
        let body = json!({"principal":principal,"client":"cli","network":at.network,
            "fork":at.fork,"operations":["chain/block"],"seconds":60});
        let reply = request(
            &admission,
            "/v1/auth/attach",
            &bootstrap,
            body.to_string().as_bytes(),
        )
        .await;
        let handle = reply["data"]["handle"].as_str().unwrap().to_owned();
        if principal != "steady" {
            let seed = request(
                &admission,
                "/v1/chain/block",
                &handle,
                br#"{"source":{"height":"0"}}"#,
            )
            .await;
            assert_eq!(seed["data"]["type"], "Genesis");
        }
        handles.push(handle);
    }
    (tree, admission, handles)
}
