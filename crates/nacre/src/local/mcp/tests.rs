use std::time::Duration;

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
    task::JoinHandle,
    time::timeout,
};

use super::*;

pub(super) struct Session {
    wire: BufReader<DuplexStream>,
    server: JoinHandle<()>,
    id: u64,
}

impl Session {
    pub(super) async fn start(server: Mcp) -> Self {
        let (client, server_io) = tokio::io::duplex(8192);
        let (read, write) = tokio::io::split(server_io);
        let server = tokio::spawn(async move {
            server
                .serve(stdio::Stdio::new(read, write))
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let mut session = Self {
            wire: BufReader::new(client),
            server,
            id: 0,
        };
        session
            .request(
                "initialize",
                json!({
                    "protocolVersion":"2025-06-18", "capabilities":{},
                    "clientInfo":{"name":"fixture","version":"1"},
                }),
            )
            .await;
        session
            .send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        session
    }

    async fn send(&mut self, frame: &str) {
        self.wire.write_all(frame.as_bytes()).await.unwrap();
        self.wire.write_all(b"\n").await.unwrap();
    }

    pub(super) async fn request(&mut self, method: &str, params: Json) -> Json {
        self.id += 1;
        self.send(
            &json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}).to_string(),
        )
        .await;
        self.result().await
    }

    async fn result(&mut self) -> Json {
        let reply = self.reply().await;
        reply
            .get("result")
            .cloned()
            .unwrap_or_else(|| panic!("protocol error: {reply}"))
    }

    /// The whole JSON-RPC reply to the last request, a result or an error.
    async fn reply(&mut self) -> Json {
        let mut line = String::new();
        timeout(Duration::from_secs(10), self.wire.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let reply: Json = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.id);
        reply
    }

    /// The protocol error a request gets.
    async fn error(&mut self, method: &str, params: Json) -> Json {
        self.id += 1;
        self.send(
            &json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}).to_string(),
        )
        .await;
        let reply = self.reply().await;
        assert!(reply.get("result").is_none(), "{reply}");
        reply["error"].clone()
    }

    pub(super) async fn tool(&mut self, name: &str, arguments: Json) -> Json {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    /// A tool call that carries a one-use decision in `params._meta`.
    #[cfg(unix)]
    pub(super) async fn tool_decided(
        &mut self,
        name: &str,
        arguments: Json,
        decision: &str,
    ) -> Json {
        let meta = json!({"nacre/decision": decision});
        self.request(
            "tools/call",
            json!({"name": name, "arguments": arguments, "_meta": meta}),
        )
        .await
    }

    pub(super) async fn close(self) {
        drop(self.wire);
        timeout(Duration::from_secs(10), self.server)
            .await
            .unwrap()
            .unwrap();
    }
}

fn fixture() -> (
    super::super::roots::tests::TestTree,
    super::super::roots::tests::TestTree,
    super::super::launcher::Launcher,
) {
    #[cfg(unix)]
    use crate::local::roots::Root;
    use crate::local::{launcher::Launcher, private, roots::tests::TestTree};

    let config = TestTree::new();
    let data = TestTree::new();
    #[cfg(unix)]
    let root = Root::test_approved(&config.0);
    #[cfg(windows)]
    let root = config.root();
    private::replace(
        &root,
        "approvals.json",
        json!({"version":1,"data":data.0}).to_string().as_bytes(),
    )
    .unwrap();
    private::replace(&root, "grants.json", br#"{"version":1,"grants":[
        {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/logs","node/stop"]},
        {"principal":"contributor","client":"mcp","network":7,"fork":42,"operations":["node/status","node/stop"]}
    ]}"#).unwrap();
    let launcher = Launcher::from_config(&root, &data.0).unwrap();
    (config, data, launcher)
}

#[tokio::test]
async fn detached_tool_and_status_resource_return_unavailable() {
    let (_config, _data, launcher) = fixture();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    let tool = session.tool("nacre_node_status", json!({})).await;
    assert_eq!(tool["isError"], true);
    assert_eq!(tool["structuredContent"]["error"]["code"], "unavailable");
    let text = concat!(
        "The local daemon is unavailable.\n",
        "Start a local Nacre daemon and retry."
    );
    assert_eq!(tool["content"], json!([{"type":"text","text":text}]));
    let resource = session
        .request("resources/read", json!({"uri":"nacre://status"}))
        .await;
    let item = &resource["contents"][0];
    assert_eq!(item["mimeType"], "application/json");
    let status: Json = serde_json::from_str(item["text"].as_str().unwrap()).unwrap();
    assert_eq!(status, tool["structuredContent"]);
    session.close().await;
}

#[test]
fn manual_limits_match_the_schema_and_exam_declarations() {
    let operator = resources::find("nacre://manual").unwrap().manual.unwrap();
    let contributor = resources::find("nacre://contributor-manual")
        .unwrap()
        .manual
        .unwrap();
    let normalized = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let operator = normalized(operator);
    let contributor = normalized(contributor);
    let primitives = Shape::compile("{integer:U,hash:H}")
        .unwrap()
        .json_object_schema();
    let hash_width = &primitives["properties"]["hash"]["maxLength"];
    let hash_limit = format!("{hash_width} lowercase hex characters");
    assert!(operator.contains(&format!("Write hashes as {hash_limit}.")));
    assert!(contributor.contains(&format!("trial anchor block ID as {hash_limit},")));
    let max = primitives["properties"]["integer"]["maximum"]
        .as_u64()
        .unwrap();
    assert!(operator.contains(&format!(
        "exact JSON integers up to {} bits",
        max.ilog2() + 1
    )));
    let attempts = nacre_rules::PARAMETER_DEFINITIONS
        .iter()
        .find(|parameter| parameter.file == 8 && parameter.name == "ExamPosts")
        .unwrap()
        .value;
    assert!(contributor.contains(&format!(
        "up to {attempts} seal attempts and up to {attempts} opening attempts"
    )));
    assert!(contributor.contains(&format!(
        "Overlapping trials share the {attempts} opening attempts."
    )));
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_uses_the_bound_daemon_and_its_own_scope() {
    use crate::local::{
        admit::{Admission, Hosting, tests::TestPolicy},
        auth::{Client, decision, unix_ms},
        connection::{LauncherIdentity, Listeners},
        journal::{GrantId, Journal},
        launcher::RootKind,
    };

    let (_config, data, launcher) = fixture();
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
    let listeners = match Listeners::bind(0, root, &data.0, &data.0).await {
        Ok(listeners) => listeners,
        Err(error) if crate::local::connection::bind_denied(&error) => return,
        Err(error) => panic!("bind the fixture's loopback and Unix listeners for MCP: {error}"),
    };
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let admission = Arc::new(admission);
    let daemon = tokio::spawn(listeners.serve(
        Arc::clone(&admission),
        |_| {
            Some(LauncherIdentity {
                principal: "contributor".into(),
                client: Client::Mcp,
            })
        },
        async {
            let _ = shutdown.await;
        },
    ));

    let review = launcher
        .review(
            &OperationCodec::new("node/stop").unwrap(),
            b"{}",
            Client::Mcp,
        )
        .await
        .unwrap();
    let reference = decision::issue(
        launcher.config(),
        review.binding().unwrap(),
        decision::expires(unix_ms().unwrap()).unwrap(),
        unix_ms,
    )
    .unwrap();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    let denied = session.tool("nacre_node_logs", json!({})).await;
    assert_eq!(
        denied["structuredContent"]["error"]["code"],
        "permission-denied"
    );
    let result = session.tool("nacre_node_stop", json!({})).await;
    assert_eq!(
        result["structuredContent"]["error"]["code"],
        "human-action-required"
    );
    assert_eq!(result["isError"], true);
    let confirmed = json!({
        "name":"nacre_node_stop", "arguments":{}, "_meta":{"nacre/decision":reference}
    });
    let accepted = session.request("tools/call", confirmed.clone()).await;
    assert_eq!(
        accepted["structuredContent"],
        json!({"ok":true,"data":{"accepted":true}})
    );
    let replay = session.request("tools/call", confirmed).await;
    assert_eq!(
        replay["structuredContent"]["error"]["code"],
        "stale-reference"
    );
    assert_eq!(
        admission.update(|_, policy| policy.local_starts).unwrap(),
        1
    );
    session.close().await;
    stop.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

/// The dashboard's approval routes are MCP tools like every row, and they
/// answer `not-found` even to an agent whose grant names them, with or
/// without a decision: a request can never approve itself.
#[cfg(unix)]
#[tokio::test]
async fn mcp_cannot_reach_the_dashboard_approvals() {
    use crate::local::{
        admit::{Admission, Hosting, tests::TestPolicy},
        auth::Client,
        connection::{LauncherIdentity, Listeners},
        journal::{GrantId, Journal},
        launcher::RootKind,
        private,
    };

    let (_config, data, launcher) = fixture();
    private::replace(
        launcher.config(),
        "grants.json",
        br#"{"version":1,"grants":[
        {"principal":"contributor","client":"mcp","network":7,"fork":42,"operations":[
            "approval/approve","approval/deny","approval/list","approval/show","node/status"]}
    ]}"#,
    )
    .unwrap();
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
    let listeners = match Listeners::bind(0, root, &data.0, &data.0).await {
        Ok(listeners) => listeners,
        Err(error) if crate::local::connection::bind_denied(&error) => return,
        Err(error) => panic!("bind the fixture's loopback and Unix listeners for MCP: {error}"),
    };
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let daemon = tokio::spawn(listeners.serve(
        Arc::new(admission),
        |_| {
            Some(LauncherIdentity {
                principal: "contributor".into(),
                client: Client::Mcp,
            })
        },
        async {
            let _ = shutdown.await;
        },
    ));
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    let id = "ab".repeat(32);
    for (tool, arguments) in [
        ("nacre_approval_list", json!({})),
        ("nacre_approval_show", json!({"id": id})),
        ("nacre_approval_approve", json!({"id": id, "terms": id})),
        ("nacre_approval_deny", json!({"id": id})),
    ] {
        let reply = session.tool(tool, arguments.clone()).await;
        assert_eq!(
            reply["structuredContent"]["error"]["code"], "not-found",
            "{tool}"
        );
        let decided =
            json!({"name": tool, "arguments": arguments, "_meta": {"nacre/decision": id}});
        let reply = session.request("tools/call", decided).await;
        assert_eq!(
            reply["structuredContent"]["error"]["code"], "not-found",
            "{tool}"
        );
    }
    session.close().await;
    stop.send(()).unwrap();
    daemon.await.unwrap().unwrap();
}

#[cfg(unix)]
async fn fixture_post(
    stream: tokio::net::UnixStream,
    path: &str,
    bearer: &str,
    status: &str,
    reply: &Json,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("POST {path} HTTP/1.1\r\n"));
    let mut length = None;
    let mut authenticated = false;
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            assert!(length.replace(value.trim_end().parse().unwrap()).is_none());
        }
        if let Some(value) = line.strip_prefix("Authorization: Bearer ") {
            assert!(!authenticated);
            assert!(value.trim_end() == bearer);
            authenticated = true;
        }
    }
    assert!(authenticated);
    let mut body = vec![0; length.unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    let reply = reply.to_string();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        crate::local::http::JSON,
        reply.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(reply.as_bytes()).await.unwrap();
    body
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_posts_canonical_arguments_redacts_daemon_errors_and_serves_live_status() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use tokio::net::UnixStream;

    let (_config, _data, mut launcher) = fixture();
    let _auth = launcher
        .start_auth(nacre_crypto::Net::new(7, 42).unwrap())
        .unwrap();
    let bootstrap = launcher.bootstrap_token().unwrap();
    let (client, daemon): (Vec<_>, Vec<_>) = (0..8).map(|_| UnixStream::pair().unwrap()).unzip();
    launcher.use_test_streams(client);
    let mut session = Session::start(Mcp {
        launcher: LauncherSetup::checked(launcher),
    })
    .await;

    let hash = "b".repeat(64);
    let at = json!({"network":7,"fork":42,"height":"2","block_id":hash});
    let deadline = json!({
        "anchor":hash,"start":"1","trial":"0","seal":"2",
        "draw_height":"5","first":"8","last":"18",
    });
    let marked = json!({"ok":false,"error":{
        "code":"busy","message":"private message","hint":"private hint","deadline":deadline,
    }});
    let status = json!({"ok":true,"data":{
        "kind":"full","check":"all","sync":"ready","genesis":hash,"head":at,"verified":at,"finalized":at,
        "checkpoint":null,"claimed_work":"2","verified_work":"2","improvements":"1","lag":"0",
        "skipped":[],"pending":deadline,"warning":"","sources":[],
        "scoring":{"backend":"cpu","workers":"4","fallback":"parity-mismatch"},
        "work":{"mode":"full","definition":null,"key_height":null,"key":null,"difficulty":null,
            "threshold":null,"prepared":true,"trust":""},
    }});
    let expected_status = status.clone();
    let checked = super::super::diagnostic::Checked {
        at: nacre_order::node::At {
            network: 7,
            fork: 42,
            height: 2,
            block_id: [0xbb; 32],
        },
        warning: super::super::diagnostic::COVERAGE.into(),
    };
    let diagnostics = [
        (Code::MissingData, false),
        (Code::Unverified, false),
        (Code::Unverified, true),
    ]
    .map(|(code, stopped)| {
        serde_json::from_slice::<Json>(
            &super::super::diagnostic::Error::diagnosed(code, stopped, Some(&checked))
                .encode()
                .unwrap(),
        )
        .unwrap()
    });
    let wire_diagnostics = diagnostics.clone();
    let daemon = tokio::spawn(async move {
        let mut streams = daemon.into_iter();
        let scoped = URL_SAFE_NO_PAD.encode([1; 32]);
        let attach = json!({"ok":true,"data":{"id":hash,"handle":scoped,"expires_ms":"60000"}});
        for (operation, expected, reply_status, reply) in [
            (
                "work/results",
                format!(r#"{{"commit":"{hash}","limit":10}}"#),
                "409 Conflict",
                &marked,
            ),
            ("node/status", "{}".into(), "200 OK", &status),
        ] {
            let request = fixture_post(
                streams.next().unwrap(),
                "/v1/auth/attach",
                &bootstrap,
                "200 OK",
                &attach,
            )
            .await;
            assert_eq!(
                serde_json::from_slice::<Json>(&request).unwrap(),
                json!({
                    "client":"mcp","principal":"contributor","network":7,"fork":42,
                    "operations":[operation],"seconds":60,
                })
            );
            let request = fixture_post(
                streams.next().unwrap(),
                &format!("/v1/{operation}"),
                &scoped,
                reply_status,
                reply,
            )
            .await;
            assert_eq!(request, expected.as_bytes());
        }
        // The MCP session uses the original exact-scope grant for these reads.
        for reply in &wire_diagnostics {
            let request = fixture_post(
                streams.next().unwrap(),
                "/v1/node/status",
                &scoped,
                "409 Conflict",
                reply,
            )
            .await;
            assert_eq!(request, b"{}");
        }
        let request = fixture_post(
            streams.next().unwrap(),
            "/v1/node/status",
            &scoped,
            "200 OK",
            &status,
        )
        .await;
        assert_eq!(request, b"{}");
    });

    // Send members out of order so the captured body checks canonical encoding.
    session.id += 1;
    session
        .send(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"nacre_work_results","arguments":{{"limit":10,"commit":"{}"}}}}}}"#,
            session.id, "b".repeat(64),
        ))
        .await;
    let busy = session.result().await;
    assert_eq!(busy["isError"], true);
    assert_eq!(
        busy["structuredContent"],
        json!({"ok":false,"error":{
            "code":"busy","message":"The operation is busy.","hint":"","deadline":deadline,
        }})
    );
    assert_eq!(
        busy["content"],
        json!([{"type":"text","text":"The operation is busy."}])
    );

    let result = session.tool("nacre_node_status", json!({})).await;
    assert_eq!(result["structuredContent"], expected_status);
    assert_eq!(
        result["content"],
        json!([
            {"type":"text","text":"Operation completed."},
            {"type":"text","text":format!("Genesis: {}\n", "b".repeat(64))},
        ])
    );
    for expected in diagnostics {
        let reply = session.tool("nacre_node_status", json!({})).await;
        assert_eq!(reply["isError"], true);
        assert_eq!(reply["structuredContent"], expected);
        let text = reply["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(expected["error"]["hint"].as_str().unwrap()));
    }
    let resource = session
        .request("resources/read", json!({"uri":"nacre://status"}))
        .await;
    let item = &resource["contents"][0];
    assert_eq!(item["mimeType"], "application/json");
    assert_eq!(
        serde_json::from_str::<Json>(item["text"].as_str().unwrap()).unwrap(),
        result["structuredContent"]
    );
    session.close().await;
    timeout(Duration::from_secs(10), daemon)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn launcher_options_share_the_cli_environment_rules() {
    let get = |raw: &str, first: Option<&str>, fallback: Option<&str>| {
        let fields = prepare_start(raw.as_bytes(), |name| {
            match name {
                "NACRE_HOME_ROUTER" => first,
                "TRAC_HOME_ROUTER" => fallback,
                _ => panic!("unexpected variable"),
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        fields.get("home_router").and_then(Value::as_bool)
    };
    assert_eq!(get("{}", None, None), None);
    assert_eq!(get("{}", Some("1"), None), Some(true));
    assert_eq!(get("{}", None, Some("true")), Some(true));
    assert_eq!(get("{}", Some(""), Some("true")), None);
    assert_eq!(get("{}", Some("TRUE"), Some("true")), None);
    assert_eq!(
        get(r#"{"home_router":true}"#, Some("0"), Some("false")),
        Some(true)
    );
    assert_eq!(
        get(r#"{"home_router":false}"#, Some("true"), None),
        Some(false)
    );
}

#[test]
fn raw_arguments_are_bounded_and_generate_the_canonical_operation_request() {
    let commit = "b".repeat(64);
    let args = format!(r#"{{"limit":10,"commit":"{commit}"}}"#);
    let Call::Operation { name, body } =
        prepare("nacre_work_results", args.as_bytes()).ok().unwrap()
    else {
        panic!("work/results must dispatch through HTTP");
    };
    assert_eq!(name, "work/results");
    assert_eq!(
        body.as_ref(),
        format!(r#"{{"commit":"{commit}","limit":10}}"#).as_bytes()
    );

    let oversized = vec![b' '; JSON_BYTES + 1];
    assert_eq!(
        prepare("nacre_node_status", &oversized).err(),
        Some(Code::TooLarge)
    );
    // Embedded chat parameters use the shared template depth limit.
    let mut object = String::from("{}");
    for _ in 0..JSON_DEPTH {
        object = format!(r#"{{"key":{object}}}"#);
    }
    let raw = format!(
        r#"{{"chat":{{"source":{{"stable":true}},"messages":[],"tools":[{{"type":"function","function":{{"name":"test","description":"","parameters":{object}}}}}],"mode":"AA","max_tokens":1}}}}"#
    );
    assert_eq!(
        prepare("nacre_chat_complete", raw.as_bytes()).err(),
        Some(Code::TooLarge)
    );
}

#[cfg(unix)]
#[test]
fn refusal_reasons_keep_the_code_exit_and_text_on_each_surface() {
    use crate::{
        failure::generic_error_text,
        local::{client::Response, connection, http},
    };

    let rows = [
        (
            RefusalReason::DescriptorShortage,
            Code::LimitExceeded,
            3,
            "The local node has too few free file descriptors.",
            "Close unused files or raise the open file limit, then retry.",
        ),
        (
            RefusalReason::StorageShort,
            Code::LimitExceeded,
            3,
            "The local node requires more storage.",
            "Check available storage and disk quotas.",
        ),
        (
            RefusalReason::CapacityShort,
            Code::LimitExceeded,
            3,
            "The local node requires more capacity.",
            "Check available storage and memory, then retry.",
        ),
        (
            RefusalReason::MeasurementUnavailable,
            Code::Unavailable,
            3,
            "The local node could not measure available capacity.",
            "Check that the host can report available storage, memory and file descriptors.",
        ),
        (
            RefusalReason::HostAccessDenied,
            Code::PermissionDenied,
            3,
            "Permission denied.",
            "Check host file access and permissions.",
        ),
        (
            RefusalReason::HandleNotApproved,
            Code::PermissionDenied,
            3,
            "Permission denied.",
            "Use a handle approved for this operation.",
        ),
        (
            RefusalReason::NodeNotRunning,
            Code::Unavailable,
            2,
            "The local daemon is unavailable.",
            "Start a local Nacre daemon and retry.",
        ),
    ];
    const CHILD: &str = "NACRE_TEST_REFUSAL_REASON_ROW";
    let failure = |reason| {
        if reason == RefusalReason::NodeNotRunning {
            Failure::DaemonUnavailable
        } else {
            Failure::Refused(reason)
        }
    };
    if let Some(row) = std::env::var_os(CHILD) {
        let (reason, _, exit, _, _) = rows[row.to_str().unwrap().parse::<usize>().unwrap()];
        // The worker uses this same report call with stdout as the job status file.
        assert_eq!(
            failure(reason).report(true),
            std::process::ExitCode::from(exit)
        );
        std::process::exit(i32::from(exit));
    }

    let codec = OperationCodec::new("node/stop").unwrap();
    let decode = |reply| Response::decode(reply, |raw| codec.decode_response(raw)).unwrap();
    for (row, (reason, code, exit, message, hint)) in rows.into_iter().enumerate() {
        let expected = json!({"ok":false,"error":{
            "code":code.as_str(),"message":message,"hint":hint,"deadline":null,
        }});
        let human = format!("{message}\n{hint}");
        let failure = failure(reason);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, row.to_string())
            .args([
                "--exact",
                "local::mcp::tests::refusal_reasons_keep_the_code_exit_and_text_on_each_surface",
                "--quiet",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(i32::from(exit)), "{output:?}");
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        let settled = stdout.lines().find(|line| line.starts_with('{')).unwrap();
        assert_eq!(serde_json::from_str::<Json>(settled).unwrap(), expected);
        use super::super::launch_job::{observer_exit, observer_refusal};
        assert_eq!(
            observer_refusal(Some(i32::from(observer_exit(&failure)))).details(),
            failure.details()
        );

        let reply = connection::reason_reply(reason);
        let response = decode(reply);
        for json in [false, true] {
            let mut rendered = Vec::new();
            assert_eq!(
                response.write_output(json, &mut rendered).unwrap(),
                std::process::ExitCode::from(3)
            );
            if json {
                assert_eq!(serde_json::from_slice::<Json>(&rendered).unwrap(), expected);
            } else {
                assert_eq!(rendered, format!("{human}\n").as_bytes());
            }
        }

        // Try the same known hint with a peer-supplied message, then use an
        // unknown hint and a known hint under the wrong code.
        for (wire_code, wire_hint, accepted) in [
            (code, hint.to_owned(), true),
            (code, format!("{hint} private text"), false),
            (code, String::new(), false),
            (Code::Internal, hint.to_owned(), false),
        ] {
            let reply = http::Reply {
                header: None,
                status: http::status(Some(wire_code)),
                body: super::super::codec::encode_error_with_text(
                    wire_code,
                    None,
                    ("peer-supplied message", &wire_hint),
                )
                .unwrap(),
            };
            let attachment = decode(http::Reply {
                header: None,
                status: reply.status,
                body: reply.body.clone(),
            })
            .into_data()
            .unwrap_err();
            let response = decode(reply);
            let mut rendered = Vec::new();
            assert_eq!(
                response.write_output(false, &mut rendered).unwrap(),
                std::process::ExitCode::from(3)
            );
            let expected_human = if accepted {
                format!("{human}\n")
            } else {
                format!("{}\n", generic_error_text(wire_code).0)
            };
            assert_eq!(rendered, expected_human.as_bytes());
            let safe = response.into_safe_bytes().unwrap();
            assert_eq!(launch_error(&attachment).unwrap(), safe);
            let result = serde_json::to_value(tool_result(&safe).unwrap()).unwrap();
            let status = &result["structuredContent"];
            if accepted {
                assert_eq!(*status, expected, "{reason:?}");
                assert_eq!(result["content"][0]["text"], human, "{reason:?}");
            } else {
                let (message, hint) = generic_error_text(wire_code);
                assert_eq!(status["error"]["code"], wire_code.as_str());
                assert_eq!(status["error"]["message"], message);
                assert_eq!(status["error"]["hint"], hint);
                assert_eq!(result["content"][0]["text"], message);
            }
        }
        let immediate = launch_error(&failure).unwrap();
        assert_eq!(
            serde_json::from_slice::<Json>(&immediate).unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn host_grant_alone_cannot_launch() {
    let (_config, data, launcher) = fixture();
    let policy = json!({"version":1,"principal":"contributor","data":data.0});
    crate::local::private::replace(
        launcher.config(),
        "mcp-launch.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    let reply = session.tool("nacre_node_start", json!({})).await;
    assert_eq!(
        reply["structuredContent"]["error"]["code"],
        "human-action-required"
    );
    assert!(!data.0.join("launch-jobs").exists());

    let forged = session
        .request(
            "tools/call",
            json!({
                "name":"nacre_node_start", "arguments":{}, "_meta":{"nacre/decision":"a".repeat(64)}
            }),
        )
        .await;
    assert_eq!(
        forged["structuredContent"]["error"]["code"],
        "stale-reference"
    );
    assert!(!data.0.join("launch-jobs").exists());
    session.close().await;
}

#[tokio::test]
async fn model_boolean_never_confirms() {
    let (_config, data, launcher) = fixture();
    let policy = json!({"version":1,"principal":"contributor","data":data.0});
    crate::local::private::replace(
        launcher.config(),
        "mcp-launch.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    for (arguments, metadata, code) in [
        (json!({"confirmed":true}), json!({}), "invalid-argument"),
        (
            json!({}),
            json!({"confirmed":true}),
            "human-action-required",
        ),
        (
            json!({}),
            json!({"nacre/decision":true}),
            "invalid-argument",
        ),
    ] {
        let reply = session
            .request(
                "tools/call",
                json!({
                    "name":"nacre_node_start", "arguments":arguments, "_meta":metadata
                }),
            )
            .await;
        assert_eq!(reply["structuredContent"]["error"]["code"], code);
    }
    assert!(!data.0.join("launch-jobs").exists());
    session.close().await;
}

#[test]
fn mining_grant_still_unattended() {
    use crate::local::{daemon, miner, private};

    let (_config, data, launcher) = fixture();
    let payout = "a".repeat(64);
    let grant = "b".repeat(64);
    let configured = json!({"version":1,"payout":payout,"grant":grant});
    private::replace(
        launcher.config(),
        miner::CONFIG,
        configured.to_string().as_bytes(),
    )
    .unwrap();
    let fields = daemon::object([
        ("payout", Value::String(payout)),
        ("grant", Value::String(grant)),
    ]);
    let mining = miner::MiningConfig::from_fields(&fields).unwrap();
    for _ in 0..2 {
        let allowed = mining.check(launcher.config()).unwrap();
        assert_eq!(allowed.payout, [0xaa; 32]);
        assert_eq!(allowed.grant, Some([0xbb; 32]));
    }
    assert!(!data.0.join("launch-jobs").exists());
}

fn human_only_requests() -> [(&'static str, Json); 6] {
    use crate::local::{
        human_tx::safety::fixture_action,
        manifest::{SAFETY_COMMIT, SAFETY_OPEN},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let account = "01".repeat(32);
    let submit = json!({
        "at":{"network":7,"fork":42,"height":"201","block_id":"02".repeat(32)},
        "sender":account,"lane":0,"nonce":"0","max_base_fee":"1","tip":"0",
        "unit_limit":"8000000","valid_until":"233","sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"8000000","spend_cap":"1000000",
                   "expiry":"234","requests":1}
    });
    [
        (
            "nacre_serve_check_external",
            json!({"evidence":{"id":"03".repeat(32),"bytes":"1","type":"DisputeEvidence"},
                   "checker":"04".repeat(32),"disclose":true}),
        ),
        ("nacre_work_pledge", json!({"path":"private-pledge"})),
        ("nacre_work_repair_submit", json!({"path":"private-repair"})),
        (
            "nacre_safety_commit",
            json!({"submit":submit,"action":URL_SAFE_NO_PAD.encode(fixture_action(SAFETY_COMMIT))}),
        ),
        (
            "nacre_safety_open",
            json!({"submit":submit,"action":URL_SAFE_NO_PAD.encode(fixture_action(SAFETY_OPEN)),"disclose":true}),
        ),
        (
            "nacre_wallet_actions",
            json!({"submit":submit,"actions":[URL_SAFE_NO_PAD.encode(fixture_action(SAFETY_OPEN))],"disclose":true}),
        ),
    ]
}

#[test]
fn mcp_cannot_pledge_or_disclose() {
    for (operation, input) in human_only_requests() {
        assert_eq!(
            prepare(operation, input.to_string().as_bytes()).err(),
            Some(Code::HumanActionRequired)
        );
    }
}

#[tokio::test]
async fn stdio_refuses_pledges_filings_and_disclosures_before_daemon_contact() {
    let (_config, _data, launcher) = fixture();
    let mut session = Session::start(Mcp {
        launcher: LauncherSetup::checked(launcher),
    })
    .await;
    // The daemon is absent. Any forwarded request would return unavailable.
    let control = session.tool("nacre_node_status", json!({})).await;
    assert_eq!(control["structuredContent"]["error"]["code"], "unavailable");
    for (name, arguments) in human_only_requests() {
        let reply = session.tool(name, arguments).await;
        assert_eq!(reply["isError"], true, "{name}");
        assert_eq!(
            reply["structuredContent"]["error"]["code"], "human-action-required",
            "{name}"
        );
        assert_eq!(reply["structuredContent"].get("data"), None);
    }
    session.close().await;
}

#[tokio::test]
async fn oversized_tool_arguments_return_a_bounded_error_and_stdio_stays_usable() {
    let mut raw = vec![b' '; 16_777_217];
    raw[0] = b'{';
    *raw.last_mut().unwrap() = b'}';
    let tools = tool_registry(AgentReads::default()).unwrap();
    for tool in &tools {
        let name = tool.name.as_ref();
        assert_eq!(prepare(name, &raw).err(), Some(Code::TooLarge), "{name}");
    }

    // The operation exceeds its limit by one byte but the framing still fits.
    let (_config, _data, launcher) = fixture();
    let mut session = Session::start(Mcp {
        launcher: LauncherSetup::checked(launcher),
    })
    .await;
    session.id += 1;
    let frame = format!(
        r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"nacre_approval_approve","arguments":{}}}}}"#,
        session.id,
        std::str::from_utf8(&raw).unwrap()
    );
    session.send(&frame).await;
    let reply = session.result().await;
    assert!(reply.to_string().len() < 1024);
    assert_eq!(reply["isError"], true);
    assert_eq!(reply["structuredContent"]["error"]["code"], "too-large");
    assert_eq!(session.request("ping", json!({})).await, json!({}));
    session.close().await;
}

/// The agent prompts of SKILL.md, as AgentHub reads its start prompt: no
/// arguments, one user text message equal to the manual's block.
#[tokio::test]
async fn prompts_serve_the_agent_manual_prompts() {
    let manual = include_str!("../../../../../SKILL.md");
    let (_config, _data, launcher) = fixture();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = Session::start(server).await;
    let listed = session.request("prompts/list", json!({})).await;
    let listed = listed["prompts"].as_array().unwrap();
    let names: Vec<_> = listed
        .iter()
        .map(|prompt| prompt["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["nacre_setup", "nacre_check", "nacre_start", "nacre_archive"]
    );
    for prompt in listed {
        let name = prompt["name"].as_str().unwrap();
        assert!(prompt.get("arguments").is_none(), "{name} takes arguments");
        let title = prompt["title"].as_str().unwrap();
        assert!(manual.contains(&format!("### {title}\n\nMCP prompt: `{name}`\n")));
        let got = session.request("prompts/get", json!({"name": name})).await;
        assert_eq!(got["description"], prompt["description"]);
        let messages = got["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1, "{name}");
        assert_eq!(messages[0]["role"], "user");
        assert_eq!(messages[0]["content"]["type"], "text");
        let text = messages[0]["content"]["text"].as_str().unwrap();
        assert!(text.len() > 200 && text.len() < 64 * 1024, "{name}");
        assert!(
            manual.contains(&format!("```text\n{text}\n```\n")),
            "{name}"
        );
    }
    let unknown = session
        .error("prompts/get", json!({"name": "nacre_unknown"}))
        .await;
    assert_eq!(unknown["code"], -32602);
    let argument = session
        .error(
            "prompts/get",
            json!({"name": "nacre_start", "arguments": {"payout": "00"}}),
        )
        .await;
    assert_eq!(argument["code"], -32602);
    session.close().await;
}

/// Every tool and CLI command a prompt names exists in this build, with the
/// flags it is given.
#[test]
fn prompts_name_only_tools_and_commands_of_this_build() {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::{
        bindings::Binding,
        manifest::{OPERATIONS, entries::ALIASES},
    };

    let tools: BTreeSet<String> = tool_registry(AgentReads::default())
        .unwrap()
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    let mut commands: BTreeMap<String, BTreeSet<&str>> = Binding::Cli
        .operations()
        .map(|(spelling, row)| {
            let command = spelling.strip_prefix("nacre ").unwrap().to_owned();
            (command, row.fields().map(|field| field.name).collect())
        })
        .collect();
    for entry in LOCAL_ENTRIES {
        let fields = entry.fields.iter().map(|field| field.name).collect();
        commands.insert(entry.command.to_owned(), fields);
    }
    for (alias, operation) in ALIASES {
        let row = OPERATIONS
            .iter()
            .find(|row| row.name == *operation)
            .unwrap();
        let fields = row.fields().map(|field| field.name).collect();
        commands.insert((*alias).to_owned(), fields);
    }
    let groups: BTreeSet<String> = commands
        .keys()
        .filter_map(|command| command.split(' ').next())
        .map(str::to_owned)
        .collect();
    let bare = |raw: &str| raw.trim_matches(|c: char| "(),.;:".contains(c)).to_owned();
    // Check the command at `words[at..]` and return the index after its
    // flags, or None when no command group is there. Every flag but --json
    // takes a value, and the flags end with the clause.
    let command = |prompt: &str, words: &[&str], mut at: usize| -> Option<usize> {
        while words.get(at).is_some_and(|word| word.starts_with("--")) {
            at += if words[at] == "--json" { 1 } else { 2 };
        }
        let group = bare(words.get(at)?);
        if !groups.contains(&group) {
            return None;
        }
        let spelled = format!("{group} {}", bare(words.get(at + 1)?));
        let fields = commands
            .get(&spelled)
            .unwrap_or_else(|| panic!("{prompt} names the unknown command {spelled}"));
        at += 2;
        while !words[at - 1].ends_with([',', '.', ')'])
            && let Some(flag) = words.get(at).and_then(|word| word.strip_prefix("--"))
        {
            let field = bare(flag).replace('-', "_");
            assert!(
                ["data", "json"].contains(&field.as_str()) || fields.contains(field.as_str()),
                "{prompt}: {spelled} has no flag --{flag}"
            );
            at += if field == "json" { 1 } else { 2 };
        }
        Some(at)
    };

    for (prompt, _) in prompts::PROMPTS {
        let (_, text) = prompts::section(prompt).unwrap();
        let mut named = 0;
        for (start, _) in text.match_indices("nacre_") {
            let tail = &text[start..];
            let end = tail
                .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
                .unwrap_or(tail.len());
            if end > "nacre_".len() {
                let tool = &tail[..end];
                assert!(
                    tools.contains(tool),
                    "{prompt} names the unknown tool {tool}"
                );
                named += 1;
            }
        }
        assert!(named > 0, "{prompt} names no tool");

        // A command follows the word `nacre` (after global flags) or `(CLI:`,
        // which can list several separated by commas.
        let words: Vec<&str> = text.split_whitespace().collect();
        let mut checked = 0;
        for (index, word) in words.iter().enumerate() {
            match *word {
                "nacre" => checked += usize::from(command(prompt, &words, index + 1).is_some()),
                "(CLI:" => {
                    let mut at = index + 1;
                    loop {
                        at = command(prompt, &words, at)
                            .unwrap_or_else(|| panic!("{prompt}: no command after CLI:"));
                        checked += 1;
                        if !words[at - 1].ends_with(',') {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(checked > 0, "{prompt} names no CLI command");
    }
}
