use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
};

use tokio::net::UnixStream;

use super::*;
use crate::{
    failure::JsonString,
    local::{
        admit::{Admission, Hosting, tests::TestPolicy},
        journal::{GrantId, Journal},
        private,
        roots::tests::TestTree,
    },
};

#[test]
fn binds_each_approval_to_its_role_and_round_trips_a_private_export() {
    let tree = TestTree::new();
    let data = tree.0.join("data");
    let import = tree.0.join("import");
    let export = tree.0.join("export");
    let backup = tree.0.join("backup");
    for path in [&data, &import, &export, &backup] {
        fs::create_dir(path).unwrap();
    }
    let config_tree = TestTree::new();
    let config = Root::test_approved(&config_tree.0);
    for (kind, path) in [
        (RootKind::Data, &data),
        (RootKind::Import, &import),
        (RootKind::Export, &export),
        (RootKind::Backup, &backup),
    ] {
        approvals::save(&config, kind, path.to_str().unwrap()).unwrap();
    }
    assert!(matches!(
        Launcher::from_config(&config, &export),
        Err(Failure::DataRootDenied)
    ));
    let launcher =
        Launcher::from_config(&config, &data).unwrap_or_else(|_| panic!("approved roots"));
    for (kind, path) in [
        (RootKind::Data, &data),
        (RootKind::Import, &import),
        (RootKind::Export, &export),
        (RootKind::Backup, &backup),
    ] {
        fs::write(
            path.join("marker"),
            path.file_name().unwrap().as_encoded_bytes(),
        )
        .unwrap();
        let mut bytes = Vec::new();
        launcher
            .root(kind)
            .unwrap_or_else(|_| panic!("missing approval"))
            .open_read("marker")
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, path.file_name().unwrap().as_encoded_bytes());
    }

    let export_root = launcher
        .root(RootKind::Export)
        .unwrap_or_else(|_| panic!("missing export"));
    let expected = br#"{"ok":true}"#;
    export_root
        .create_private("a/b/c.json")
        .unwrap()
        .write_all(expected)
        .unwrap();
    let mut bytes = Vec::new();
    export_root
        .open_read("a/b/c.json")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, expected);
    for (path, mode) in [("a", 0o700), ("a/b", 0o700), ("a/b/c.json", 0o600)] {
        assert_eq!(
            fs::metadata(export.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }
}

#[test]
fn protects_private_data_entries_even_through_an_overlapping_root() {
    let tree = TestTree::new();
    let data = tree.0.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("api.token"), b"private").unwrap();
    for dir in [
        "keys",
        "grants",
        "config",
        "private",
        "private-config",
        "sidecar",
    ] {
        fs::create_dir(data.join(dir)).unwrap();
        fs::write(data.join(dir).join("entry"), b"private").unwrap();
    }
    let config_tree = TestTree::new();
    let config = Root::test_approved(&config_tree.0);
    approvals::save(&config, RootKind::Data, data.to_str().unwrap()).unwrap();
    approvals::save(&config, RootKind::Export, tree.0.to_str().unwrap()).unwrap();
    let launcher =
        Launcher::from_config(&config, &data).unwrap_or_else(|_| panic!("approved roots"));
    for (kind, prefix) in [(RootKind::Data, ""), (RootKind::Export, "data/")] {
        let root = launcher
            .root(kind)
            .unwrap_or_else(|_| panic!("missing approval"));
        for name in [
            "keys/entry",
            "KEYS/entry",
            "grants/entry",
            "config/entry",
            "private/entry",
            "private-config/entry",
            "sidecar/entry",
            "api.token",
        ] {
            let path = format!("{prefix}{name}");
            assert_eq!(
                root.open_read(&path).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                root.create_private(&path).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
    assert!(matches!(
        launcher.root(RootKind::Import),
        Err(Failure::DataRootDenied)
    ));
    let private = data.join("keys");
    assert!(approvals::save(&config, RootKind::Export, private.to_str().unwrap()).is_err());
    assert!(Launcher::from_config(&config, &data).is_ok());
}

fn data_approval() -> (TestTree, TestTree, Root) {
    let tree = TestTree::new();
    let data = tree.0.join("data");
    fs::create_dir(&data).unwrap();
    let config_tree = TestTree::new();
    let config = Root::test_approved(&config_tree.0);
    approvals::save(&config, RootKind::Data, data.to_str().unwrap()).unwrap();
    (tree, config_tree, config)
}

#[test]
fn launcher_rejects_agent_scratch_parent_moved_under_an_approved_root() {
    let (tree, config_tree, config) = data_approval();
    let data = tree.0.join("data");
    let export = tree.0.join("export");
    fs::create_dir(&export).unwrap();
    approvals::save(&config, RootKind::Export, export.to_str().unwrap()).unwrap();
    assert!(Launcher::from_config(&config, &data).is_ok());

    // Agent scratch uses this same pinned config directory.
    let moved = export.join("config");
    fs::rename(&config_tree.0, &moved).unwrap();
    let result = Launcher::from_config(&config, &data);
    fs::rename(&moved, &config_tree.0).unwrap();
    assert_eq!(result.err().unwrap().request_code(), Code::PermissionDenied);
}

#[test]
fn nonprivate_approvals_deny_binding() {
    let (tree, config_tree, config) = data_approval();
    let data = tree.0.join("data");
    assert!(Launcher::from_config(&config, &data).is_ok());
    let file = config_tree.0.join("approvals.json");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Launcher::from_config(&config, &data),
        Err(Failure::ConfigAccess(
            crate::failure::ConfigAccess::FileMode
        ))
    ));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&config_tree.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Launcher::from_config(&config, &data),
        Err(Failure::ConfigAccess(
            crate::failure::ConfigAccess::DirectoryMode
        ))
    ));
}

#[test]
fn removed_approvals_deny_a_new_binding() {
    let (tree, config_tree, config) = data_approval();
    let data = tree.0.join("data");
    assert!(Launcher::from_config(&config, &data).is_ok());
    fs::remove_file(config_tree.0.join("approvals.json")).unwrap();
    assert!(matches!(
        Launcher::from_config(&config, &data),
        Err(Failure::DataRootDenied)
    ));
    assert!(approvals::save(&config, RootKind::Data, config_tree.0.to_str().unwrap()).is_err());
}

#[test]
fn removing_one_role_denies_only_that_role_at_the_next_binding() {
    let (tree, _config_tree, config) = data_approval();
    let [data, import, export, backup] =
        ["data", "import", "export", "backup"].map(|role| tree.0.join(role));
    for (kind, path) in [
        (RootKind::Import, &import),
        (RootKind::Export, &export),
        (RootKind::Backup, &backup),
    ] {
        fs::create_dir(path).unwrap();
        approvals::save(&config, kind, path.to_str().unwrap()).unwrap();
    }
    let launcher = Launcher::from_config(&config, &data).ok().unwrap();
    assert!(launcher.root(RootKind::Import).is_ok());

    let updated = format!(
        r#"{{"version":1,"data":{},"export":{},"backup":{}}}"#,
        JsonString(data.to_str().unwrap()),
        JsonString(export.to_str().unwrap()),
        JsonString(backup.to_str().unwrap()),
    );
    private::replace(&config, "approvals.json", updated.as_bytes()).unwrap();
    let rebound = Launcher::from_config(&config, &data).ok().unwrap();
    assert!(matches!(
        rebound.root(RootKind::Import),
        Err(Failure::DataRootDenied)
    ));
    for kind in [RootKind::Data, RootKind::Export, RootKind::Backup] {
        assert!(rebound.root(kind).is_ok());
    }
}

#[test]
fn existing_launcher_keeps_its_bound_roots_after_file_removal() {
    let (tree, config_tree, config) = data_approval();
    let data = tree.0.join("data");
    let launcher = Launcher::from_config(&config, &data).ok().unwrap();
    assert!(launcher.root(RootKind::Data).is_ok());
    fs::write(data.join("marker"), b"still bound").unwrap();

    fs::remove_file(config_tree.0.join("approvals.json")).unwrap();
    let root = launcher.root(RootKind::Data).ok().unwrap();
    let mut contents = String::new();
    root.open_read("marker")
        .unwrap()
        .read_to_string(&mut contents)
        .unwrap();
    assert_eq!(contents, "still bound");
}

const TEST_BOOTSTRAP: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const TEST_HANDLE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TEST_POLICY: &[u8] = br#"{"version":1,"grants":[{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/stop"]}]}"#;

fn attachment_fixture() -> (TestTree, TestTree, Launcher) {
    let data = TestTree::new();
    let config = TestTree::new();
    let config_root = Root::test_approved(&config.0);
    approvals::save(&config_root, RootKind::Data, data.0.to_str().unwrap()).unwrap();
    private::replace(&config_root, grants::POLICY_FILE, TEST_POLICY).unwrap();
    let launcher = Launcher::select(&config_root, None).unwrap();
    private::replace(
        launcher.root(RootKind::Data).unwrap(),
        "api.token",
        TEST_BOOTSTRAP.as_bytes(),
    )
    .unwrap();
    (data, config, launcher)
}

#[tokio::test]
async fn attaches_once_with_the_host_subject_and_passes_only_the_scoped_handle() {
    use crate::local::client::tests::fixture_exchange;

    let (_data, _config, launcher) = attachment_fixture();
    let request_body = r#"{"client":"cli","fork":42,"network":7,"operations":["node/stop"],"principal":"operator","seconds":60}"#;
    let request_head = format!(
        "POST /v1/auth/attach HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {TEST_BOOTSTRAP}\r\nConnection: close\r\n\r\n",
        request_body.len()
    );
    let response_body = format!(
        r#"{{"ok":true,"data":{{"handle":"{TEST_HANDLE}","id":"{}","expires_ms":"1000"}}}}"#,
        "0".repeat(64),
    );
    let response = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n{body}",
            body.len()
        )
    };

    let expected = response(&response_body);
    let (stream, peer) = UnixStream::pair().unwrap();
    let (client, ()) = tokio::join!(
        launcher.attach(stream, "node/stop", grants::Client::Cli),
        fixture_exchange(peer, &request_head, request_body.as_bytes(), &expected)
    );
    let client = client.unwrap();
    let operation = OperationCodec::new("node/stop").unwrap();
    let operation_head = format!(
        "POST /v1/node/stop HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: 2\r\nAuthorization: Bearer {TEST_HANDLE}\r\nConnection: close\r\n\r\n"
    );
    let expected = response(r#"{"ok":true,"data":{"accepted":true}}"#);
    let (stream, peer) = UnixStream::pair().unwrap();
    let (result, ()) = tokio::join!(
        client.request(stream, &operation, b"{}"),
        fixture_exchange(peer, &operation_head, b"{}", &expected)
    );
    assert_eq!(
        result.unwrap().into_data().unwrap().get("accepted"),
        Some(&Value::Bool(true))
    );

    let echoed_bootstrap = response(&response_body.replace(TEST_HANDLE, TEST_BOOTSTRAP));
    let (stream, peer) = UnixStream::pair().unwrap();
    let (result, ()) = tokio::join!(
        launcher.attach(stream, "node/stop", grants::Client::Cli),
        fixture_exchange(
            peer,
            &request_head,
            request_body.as_bytes(),
            &echoed_bootstrap
        )
    );
    assert!(matches!(result, Err(Failure::Interface(Code::Internal))));
}

/// A listener gone between the attachment and the request's own
/// connection answers through the switch gate, as a missing first one does.
#[tokio::test]
async fn a_reconnect_without_a_listener_answers_busy_during_a_switch() {
    use crate::local::client::tests::fixture_exchange;

    let (data, _config, mut launcher) = attachment_fixture();
    let switch = data.0.join(crate::local::network_switch::SWITCH_DIR);
    fs::create_dir(&switch).unwrap();
    fs::set_permissions(&switch, fs::Permissions::from_mode(0o700)).unwrap();
    private::replace(&Root::test_approved(&switch), "plan.json", b"{}\n").unwrap();
    let request_body = r#"{"client":"cli","fork":42,"network":7,"operations":["node/stop"],"principal":"operator","seconds":60}"#;
    let request_head = format!(
        "POST /v1/auth/attach HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {TEST_BOOTSTRAP}\r\nConnection: close\r\n\r\n",
        request_body.len()
    );
    let response_body = format!(
        r#"{{"ok":true,"data":{{"handle":"{TEST_HANDLE}","id":"{}","expires_ms":"1000"}}}}"#,
        "0".repeat(64),
    );
    let attached = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n{response_body}",
        response_body.len()
    );
    // One stream for the attachment; the reconnect finds no listener.
    let (stream, peer) = UnixStream::pair().unwrap();
    launcher.use_test_streams([stream]);
    let stop = OperationCodec::new("node/stop").unwrap();
    let (result, ()) = tokio::join!(
        launcher.request(&stop, b"{}", grants::Client::Cli),
        fixture_exchange(peer, &request_head, request_body.as_bytes(), &attached)
    );
    let failure = result.err().expect("no listener answers");
    assert_eq!(failure.details().1, Code::Busy);
    assert_eq!(failure.details().2, crate::local::network_switch::MOVING);
}

#[tokio::test]
async fn checks_the_approved_socket_before_loading_attachment_credentials() {
    let data = TestTree::new();
    let config = TestTree::new();
    let config_root = Root::test_approved(&config.0);
    approvals::save(&config_root, RootKind::Data, data.0.to_str().unwrap()).unwrap();
    let launcher = Launcher::select(&config_root, None).unwrap();
    let codec = OperationCodec::new("node/stop").unwrap();
    assert!(matches!(
        launcher.request(&codec, b"{}", grants::Client::Cli).await,
        Err(Failure::DaemonUnavailable)
    ));
    fs::write(data.0.join("api.sock"), b"").unwrap();
    assert!(matches!(
        launcher.request(&codec, b"{}", grants::Client::Cli).await,
        Err(Failure::Refused(
            crate::failure::RefusalReason::HostAccessDenied
        ))
    ));
}

#[tokio::test]
async fn stalled_read_or_attachment_leaves_other_operations_free() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::time::{Duration, timeout};

    for cached in [false, true] {
        let (_data, _config, mut launcher) = attachment_fixture();
        let identity = grants::Client::Cli;
        let status = OperationCodec::new("node/status").unwrap();
        let info = OperationCodec::new("node/start-info").unwrap();
        let (first, first_peer) = UnixStream::pair().unwrap();
        let (second, second_peer) = UnixStream::pair().unwrap();
        let (retry, retry_peer) = UnixStream::pair().unwrap();
        launcher.use_test_streams([first, second, retry]);
        if cached {
            let subject = Launcher::subject(launcher.config(), identity).unwrap();
            for operation in ["node/status", "node/start-info"] {
                launcher.status_handles.lock().await.insert(
                    operation,
                    (subject.clone(), Client::new(TEST_HANDLE).unwrap()),
                );
            }
        }
        let mut first = Box::pin(launcher.request(&status, b"{}", identity));
        let mut line = String::new();
        let mut first_peer = BufReader::new(first_peer);
        tokio::select! {
            _ = &mut first => panic!("missing pending status"),
            result = timeout(Duration::from_secs(1), first_peer.read_line(&mut line)) => {
                result.unwrap().unwrap();
            }
        }
        assert!(line.starts_with(if cached {
            "POST /v1/node/status "
        } else {
            "POST /v1/auth/attach "
        }));

        let mut second = Box::pin(launcher.request(&info, b"{}", identity));
        let mut second_peer = BufReader::new(second_peer);
        line.clear();
        tokio::select! {
            _ = &mut second => panic!("missing pending start-info"),
            result = timeout(Duration::from_secs(1), second_peer.read_line(&mut line)) => {
                result.unwrap().unwrap();
            }
        }
        assert!(line.starts_with(if cached {
            "POST /v1/node/start-info "
        } else {
            "POST /v1/auth/attach "
        }));
        drop(first);

        let mut retry = Box::pin(launcher.request(&status, b"{}", identity));
        let mut retry_peer = BufReader::new(retry_peer);
        line.clear();
        tokio::select! {
            _ = &mut retry => panic!("missing pending retry"),
            result = timeout(Duration::from_secs(1), retry_peer.read_line(&mut line)) => {
                result.unwrap().unwrap();
            }
        }
        assert!(line.starts_with(if cached {
            "POST /v1/node/status "
        } else {
            "POST /v1/auth/attach "
        }));
    }
}

#[test]
fn selects_a_cli_subject_only_from_private_host_policy() {
    let (_data, config, launcher) = attachment_fixture();
    let subject = Launcher::subject(&launcher.config, grants::Client::Cli).unwrap();
    assert_eq!(subject.principal, "operator");
    assert_eq!(subject.net.fork_id(), 42);
    private::replace(
        &launcher.config,
        grants::POLICY_FILE,
        br#"{"version":1,"grants":[
            {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/stop"]},
            {"principal":"operator","client":"cli","network":7,"fork":43,"operations":["node/stop"]}
        ]}"#,
    )
    .unwrap();
    assert!(matches!(
        Launcher::subject(&launcher.config, grants::Client::Cli),
        Err(Code::PermissionDenied)
    ));

    private::replace(
        &launcher.config,
        "cli.json",
        br#"{"version":1,"principal":"operator","network":7,"fork":43}"#,
    )
    .unwrap();
    assert_eq!(
        Launcher::subject(&launcher.config, grants::Client::Cli)
            .unwrap()
            .net
            .fork_id(),
        43
    );
    let config = config.0.join("cli.json");
    fs::set_permissions(config, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Launcher::subject(&launcher.config, grants::Client::Cli),
        Err(Code::PermissionDenied)
    ));
}

fn admission(launcher: &Launcher) -> Admission<TestPolicy> {
    let root = launcher.root(RootKind::Data).unwrap();
    let auth = launcher
        .start_auth(nacre_crypto::Net::new(7, 42).unwrap())
        .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(root).unwrap(),
        TestPolicy::new(32),
        Hosting::Standalone,
    );
    admission.register_grant(GrantId([1; 32])).unwrap();
    admission
}

#[tokio::test]
async fn launcher_attaches_and_dispatches_through_c15_on_a_unix_pair() {
    use crate::local::auth::{Client as ClientKind, Invoker, Peer};

    let (_data, _config, launcher) = attachment_fixture();
    let admission = admission(&launcher);
    let (stream, peer) = UnixStream::pair().unwrap();
    let identity = Invoker {
        principal: "operator",
        client: ClientKind::Cli,
    };
    let invoking = Peer::from_unix_launcher(&peer, identity).unwrap();
    let (client, ()) = tokio::join!(
        launcher.attach(stream, "node/stop", grants::Client::Cli),
        connection::serve_one(&admission, peer, "localhost", Some(invoking))
    );
    let client = client.unwrap();
    let stop = OperationCodec::new("node/stop").unwrap();
    let (stream, peer) = UnixStream::pair().unwrap();
    let (reply, ()) = tokio::join!(
        client.request(stream, &stop, b"{}"),
        connection::serve_one(&admission, peer, "localhost", None)
    );
    assert_eq!(
        reply.unwrap().into_data().unwrap().get("accepted"),
        Some(&Value::Bool(true))
    );

    private::replace(
        &launcher.config,
        grants::POLICY_FILE,
        br#"{"version":1,"grants":[{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/status","node/stop"]}]}"#,
    )
    .unwrap();
    let (stream, peer) = UnixStream::pair().unwrap();
    let invoking = Peer::from_unix_launcher(&peer, identity).unwrap();
    let (reader, ()) = tokio::join!(
        launcher.attach(stream, "node/status", grants::Client::Cli),
        connection::serve_one(&admission, peer, "localhost", Some(invoking))
    );
    let reader = reader.unwrap();
    let (stream, peer) = UnixStream::pair().unwrap();
    let (reply, ()) = tokio::join!(
        reader.request(stream, &stop, b"{}"),
        connection::serve_one(&admission, peer, "localhost", None)
    );
    assert!(matches!(
        reply.unwrap().into_data(),
        Err(Failure::DaemonReply {
            code: Code::PermissionDenied,
            ..
        })
    ));
}

#[tokio::test]
async fn launcher_calls_the_bound_daemon_with_an_exact_operation_scope() {
    use std::sync::Arc;

    use crate::local::{
        auth::Client as ClientKind,
        connection::{LauncherIdentity, Listeners},
    };

    let (data, _config, launcher) = attachment_fixture();
    let root = launcher.root(RootKind::Data).unwrap();
    let admission = Arc::new(admission(&launcher));
    let listeners = match Listeners::bind(0, root, &data.0, &data.0).await {
        Ok(listeners) => listeners,
        Err(error) if connection::bind_denied(&error) => return,
        Err(error) => panic!("bind the fixture's loopback and Unix listeners: {error}"),
    };
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let daemon = tokio::spawn(listeners.serve(
        admission,
        |_| {
            Some(LauncherIdentity {
                principal: "operator".into(),
                client: ClientKind::Cli,
            })
        },
        async {
            let _ = shutdown.await;
        },
    ));
    let stop_codec = OperationCodec::new("node/stop").unwrap();
    let reply = launcher
        .request(&stop_codec, b"{}", grants::Client::Cli)
        .await
        .unwrap();
    assert_eq!(
        reply.into_data().unwrap().get("accepted"),
        Some(&Value::Bool(true))
    );

    let status_codec = OperationCodec::new("node/status").unwrap();
    assert!(matches!(
        launcher
            .request(&status_codec, b"{}", grants::Client::Cli)
            .await,
        Err(Failure::DaemonReply {
            code: Code::PermissionDenied,
            ..
        })
    ));
    stop.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

#[tokio::test]
async fn mcp_attachment_uses_its_own_subject_and_operation_scope_on_unix_pairs() {
    use crate::local::auth::{Invoker, Peer};

    let (_data, _config, launcher) = attachment_fixture();
    private::replace(&launcher.config, grants::POLICY_FILE, br#"{"version":1,"grants":[
        {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/logs"]},
        {"principal":"contributor","client":"mcp","network":7,"fork":42,"operations":["node/status","node/stop"]}
    ]}"#).unwrap();
    let admission = admission(&launcher);
    let mcp = Invoker {
        principal: "contributor",
        client: grants::Client::Mcp,
    };

    // The host identity and grant both have to match the MCP attachment.
    for (operation, identity, code) in [
        ("node/logs", mcp, Code::PermissionDenied),
        (
            "node/stop",
            Invoker {
                principal: "operator",
                client: grants::Client::Cli,
            },
            Code::PermissionDenied,
        ),
    ] {
        let (stream, peer) = UnixStream::pair().unwrap();
        let invoking = Peer::from_unix_launcher(&peer, identity).unwrap();
        let (result, ()) = tokio::join!(
            launcher.attach(stream, operation, grants::Client::Mcp),
            connection::serve_one(&admission, peer, "localhost", Some(invoking))
        );
        assert!(matches!(result, Err(Failure::DaemonReply { code: actual, .. }) if actual == code));
    }

    for (operation, allowed) in [("node/status", false), ("node/stop", true)] {
        let (stream, peer) = UnixStream::pair().unwrap();
        let invoking = Peer::from_unix_launcher(&peer, mcp).unwrap();
        let (client, ()) = tokio::join!(
            launcher.attach(stream, operation, grants::Client::Mcp),
            connection::serve_one(&admission, peer, "localhost", Some(invoking))
        );
        let client = client.unwrap();
        let codec = OperationCodec::new("node/stop").unwrap();
        let (stream, peer) = UnixStream::pair().unwrap();
        let (reply, ()) = tokio::join!(
            client.request(stream, &codec, b"{}"),
            connection::serve_one(&admission, peer, "localhost", None)
        );
        let body = reply.unwrap().into_safe_bytes().unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if !allowed {
            assert_eq!(reply["error"]["code"], "permission-denied");
            continue;
        }
        // A local state change through MCP needs the person's one-use
        // decision even inside the MCP grant (spec 16, Admission and launch).
        assert_eq!(reply["error"]["code"], "human-action-required");
        assert_eq!(
            admission.update(|_, policy| policy.local_starts).unwrap(),
            0
        );
        let bootstrap = launcher.bootstrap_token().unwrap();
        let (stream, peer) = UnixStream::pair().unwrap();
        let host = Peer::from_host_unix(&peer).unwrap();
        let (review, ()) = tokio::join!(
            client.review(stream, &codec, b"{}", &bootstrap),
            connection::serve_one(&admission, peer, "localhost", Some(host))
        );
        let now = crate::local::auth::unix_ms().unwrap();
        let reference = crate::local::auth::decision::issue(
            &launcher.config,
            review.unwrap().binding().unwrap(),
            crate::local::auth::decision::expires(now).unwrap(),
            crate::local::auth::unix_ms,
        )
        .unwrap();
        // The decision runs the stop once. Its replay has no effect.
        for accepted in [true, false] {
            let (stream, peer) = UnixStream::pair().unwrap();
            let (reply, ()) = tokio::join!(
                client.request_with_header(
                    stream,
                    &codec,
                    b"{}",
                    crate::local::auth::decision::Header::Use(&reference)
                ),
                connection::serve_one(&admission, peer, "localhost", None)
            );
            let body = reply.unwrap().into_safe_bytes().unwrap();
            let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if accepted {
                assert_eq!(
                    reply,
                    serde_json::json!({"ok":true,"data":{"accepted":true}})
                );
            } else {
                assert_eq!(reply["error"]["code"], "stale-reference");
            }
        }
        assert_eq!(
            admission.update(|_, policy| policy.local_starts).unwrap(),
            1
        );
    }
}
