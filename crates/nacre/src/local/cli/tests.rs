use super::*;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn parse(args: &[&str]) -> Result<(Option<String>, &'static str, String), Failure> {
    let args: Vec<_> = args.iter().map(OsString::from).collect();
    let invocation = Invocation::parse(&args)?;
    let Command::Remote(row) = invocation.command else {
        panic!("expected manifest operation");
    };
    let codec = OperationCodec::new(row.name).unwrap();
    let request = codec
        .encode_request(&Value::Object(invocation.fields))
        .map_err(|_| ARGUMENTS)?;
    Ok((
        invocation.data.map(|path| path.display().to_string()),
        row.name,
        String::from_utf8(request).unwrap(),
    ))
}

#[test]
fn renders_exact_manifest_requests() {
    let at = format!(r#"{{"network":7,"fork":42,"height":"20","block_id":"{HASH}"}}"#);
    let at_wire = format!(r#"{{"block_id":"{HASH}","fork":42,"height":"20","network":7}}"#);
    let cases = [
        (
            vec!["chain", "block", "--source", r#"{"height":"20"}"#],
            "chain/block",
            r#"{"source":{"height":"20"}}"#.into(),
        ),
        (
            vec!["chain", "block", "--at", "20"],
            "chain/block",
            r#"{"source":{"height":"20"}}"#.into(),
        ),
        (
            vec!["chain", "block", "--at", &at],
            "chain/block",
            format!(r#"{{"source":{{"at":{at_wire}}}}}"#),
        ),
        (
            vec!["model", "diff", "20", "head", "--limit", "3"],
            "model/diff",
            r#"{"from":{"height":"20"},"limit":3,"to":{"head":true}}"#.into(),
        ),
        (
            vec!["model", "update", "--to", "head"],
            "model/update",
            r#"{"to":{"head":true}}"#.into(),
        ),
        (
            vec!["model", "follow", "--head"],
            "model/follow",
            r#"{"head":true}"#.into(),
        ),
        (
            vec!["model", "follow", "--every", "12"],
            "model/follow",
            r#"{"every":"12"}"#.into(),
        ),
        (
            vec!["model", "follow", "--gain", "500"],
            "model/follow",
            r#"{"gain":"500"}"#.into(),
        ),
        (
            vec!["upgrade", "reject", HASH, "--at", &at],
            "upgrade/reject",
            format!(r#"{{"at":{at_wire},"proposal":"{HASH}"}}"#),
        ),
        (
            vec![
                "work",
                "parent-status",
                "--commit",
                HASH,
                "--source",
                "head",
            ],
            "work/parent-status",
            format!(r#"{{"commit":"{HASH}","source":{{"head":true}}}}"#),
        ),
        (
            vec!["work", "mining-status", "--payout", HASH],
            "work/mining-status",
            format!(r#"{{"payout":"{HASH}"}}"#),
        ),
        (
            vec!["work", "mining-exposure", "--payout", HASH, "--at", "20"],
            "work/mining-exposure",
            format!(r#"{{"payout":"{HASH}","source":{{"height":"20"}}}}"#),
        ),
        (
            vec!["node", "relay-set", "--mode", "0", "--keys", "[]"],
            "node/relay-set",
            r#"{"keys":[],"mode":0}"#.into(),
        ),
        (
            vec!["verify", "block", "--source", "head", "--check", "all"],
            "verify/block",
            r#"{"check":"all","source":{"head":true}}"#.into(),
        ),
        (
            vec!["model", "release", "--source", "20", "--publish", "false"],
            "model/release",
            r#"{"publish":false,"source":{"height":"20"}}"#.into(),
        ),
        (
            vec![
                "serve",
                "set-price",
                "--account",
                HASH,
                "--price",
                r#"{"price_out":"2","price_in":"1"}"#,
            ],
            "serve/set-price",
            format!(r#"{{"account":"{HASH}","price":{{"price_in":"1","price_out":"2"}}}}"#),
        ),
    ];
    for (args, operation, body) in cases {
        assert_eq!(parse(&args).unwrap(), (None, operation, body), "{args:?}");
    }
}

// This fixture requires the Unix pager.
#[cfg(unix)]
#[test]
fn accepts_a_literal_page_cursor_with_a_flag_prefix() {
    for network in [7, 57595] {
        let cursor = crate::local::page::tests::next_blocks_cursor(network);
        assert_eq!(cursor.starts_with("--"), network == 57595);
        let mut args = vec!["chain", "blocks", "--source", "head", "--limit", "1"];
        let literal = format!("--cursor={cursor}");
        if cursor.starts_with("--") {
            args.push(&literal);
        } else {
            args.extend(["--cursor", &cursor]);
        }
        assert_eq!(
            parse(&args).unwrap().2,
            format!(r#"{{"cursor":"{cursor}","limit":1,"source":{{"head":true}}}}"#)
        );
    }
}

#[test]
fn accepts_literal_text_and_labels_without_consuming_global_options() {
    assert_eq!(
        parse(&["node", "logs", "--cursor=--json=literal", "--data", "root"]).unwrap(),
        (
            Some("root".into()),
            "node/logs",
            r#"{"cursor":"--json=literal"}"#.into()
        )
    );
    assert_eq!(
        parse(&["wallet", "resolve", "--name=--data", "--source", "head"])
            .unwrap()
            .2,
        r#"{"name":"--data","source":{"head":true}}"#
    );
    for args in [
        &["node", "logs", "--cursor=x", "--cursor", "y"][..],
        &["node", "logs", "--unknown=x"][..],
    ] {
        assert!(matches!(parse(args), Err(Failure::Usage(_))), "{args:?}");
    }
}

#[test]
fn accepts_json_strings_for_text_that_cannot_be_passed_in_argv() {
    assert_eq!(
        parse(&["node", "logs", r#"--cursor:="--prefix\u0000""#])
            .unwrap()
            .2,
        r#"{"cursor":"--prefix\u0000"}"#
    );
    assert_eq!(
        parse(&[
            "wallet",
            "resolve",
            r#"--name:="--\u0000""#,
            "--source",
            "head",
        ])
        .unwrap()
        .2,
        r#"{"name":"--\u0000","source":{"head":true}}"#
    );
    assert!(matches!(
        parse(&["node", "logs", "--cursor:=1"]),
        Err(Failure::Usage(_))
    ));
}

#[test]
fn normalizes_all_aliases_before_admission() {
    let direct = parse(&["node", "peer-add", "--key", HASH]).unwrap();
    assert_eq!(
        parse(&["node", "peer", "add", "--key", HASH]).unwrap(),
        direct
    );

    for &(alias, canonical) in &ALIASES[1..] {
        let row = OPERATIONS.iter().find(|row| row.name == canonical).unwrap();
        let args: Vec<_> = alias.split(' ').map(OsString::from).collect();
        let words: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
        let (Command::Remote(actual), end) = Command::find(&words).unwrap() else {
            panic!("expected manifest operation");
        };
        assert_eq!(end, words.len());
        assert_eq!(row.name, actual.name);
    }
}

#[test]
fn rejects_duplicate_forms_and_unsafe_argv() {
    let uppercase = HASH.to_uppercase();
    let at = format!(r#"{{"network":7,"fork":42,"height":"20","block_id":"{HASH}"}}"#);
    let cases: &[&[&str]] = &[
        &["missing", "status"],
        &["node", "missing"],
        &["node", "status", "extra"],
        &["node", "status", "--bootstrap", HASH],
        &["node", "status", "--handle", HASH],
        &["node", "status", "--principal", "other"],
        &["node", "status", "--data", "one", "--data", "two"],
        &["node", "status", "--data"],
        &["work", "results", "--commit", &uppercase],
        &["work", "results", "--commit", HASH, "--commit", HASH],
        &["work", "mining-status", "--payout", &uppercase],
        &["chain", "block", "--source", "head", "--at", "20"],
        &["chain", "block", "--at", &uppercase],
        &[
            "chain",
            "block",
            "--source",
            r#"{"height":"2","height":"3"}"#,
        ],
        &[
            "chain",
            "block",
            "--source",
            r#"{"height":"2","head":true}"#,
        ],
        &["chain", "block", "--source", "020"],
        &["model", "diff", "20", "head", "--from", "21"],
        &["model", "diff", "--to", "20", "21", "head"],
        &["model", "diff", "20", "head", "extra"],
        &["model", "diff", "20", "head", "--cursor", "extra"],
        &["model", "follow", "--head", "--every", "3"],
        &["model", "follow", "--every", "0"],
        &["upgrade", "reject", HASH, "--proposal", HASH, "--at", &at],
        &["upgrade", "reject", "--proposal", HASH, "--at", &at, HASH],
        &["wallet", "accounts", "--limit", "0"],
        &["node", "relay-set", "--mode", "1.0", "--keys", "[]"],
    ];
    for args in cases {
        assert!(matches!(parse(args), Err(Failure::Usage(_))), "{args:?}");
    }
    for args in [
        ["--data", "/approved", "node", "status"],
        ["node", "--data", "/approved", "status"],
        ["node", "status", "--data", "/approved"],
    ] {
        assert_eq!(
            parse(&args).unwrap(),
            (Some("/approved".into()), "node/status", "{}".into())
        );
    }
}

#[test]
fn duplicate_json_keys_are_cli_usage_errors() {
    use super::super::manifest::schema::Code;

    let chat = r#"{
        "source":{"stable":true},
        "messages":[{"role":"assistant","content":"","tool_calls":[{
            "id":"call","type":"function",
            "function":{"name":"fixture","arguments":"{\"count\":1}"}
        }]}],
        "tools":[],"mode":"AA","max_tokens":1
    }"#;
    let args = |chat: &str| ["chat", "complete", "--chat", chat].map(OsString::from);
    assert!(Invocation::parse(&args(chat)).is_ok());

    for duplicate in [
        chat.replace(r#"\"count\":1"#, r#"\"count\":1,\"count\":2"#),
        chat.replace(r#""stable":true"#, r#""stable":true,"stable":true"#),
    ] {
        let failure = Invocation::parse(&args(&duplicate))
            .err()
            .expect("duplicate JSON keys must fail before daemon attachment");
        let (exit, code, ..) = failure.details();
        assert_eq!((exit, code), (1, Code::InvalidArgument));
    }
}

#[test]
fn home_router_prefers_the_flag_then_nacre_then_trac() {
    let fields = LOCAL_ENTRIES
        .iter()
        .find(|entry| entry.command == "node start")
        .unwrap()
        .fields;
    for (args, nacre, trac, expected) in [
        (&[][..], None, None, None),
        (&[], None, Some("true"), Some(true)),
        (&[], None, Some("1"), Some(true)),
        (&[], Some("true"), Some("0"), Some(true)),
        (&[], Some("1"), None, Some(true)),
        (&[], Some("false"), Some("true"), None),
        (&["--home-router"], None, None, Some(true)),
        (&["--home-router"], Some("0"), Some("false"), Some(true)),
        (&["--home-router", "false"], Some("true"), None, Some(false)),
    ]
    .into_iter()
    .chain(
        ["0", "false", "yes", "TRUE", ""]
            .into_iter()
            .flat_map(|off| {
                [
                    (&[][..], Some(off), Some("1"), None),
                    (&[][..], None, Some(off), None),
                ]
            }),
    ) {
        let result = node_start_options(fields, args, |name| {
            match name {
                "NACRE_HOME_ROUTER" => nacre,
                "TRAC_HOME_ROUTER" => trac,
                _ => panic!("unexpected environment access"),
            }
            .map(OsString::from)
        })
        .unwrap();
        assert_eq!(result.get("home_router").and_then(Value::as_bool), expected);
    }
    assert!(matches!(
        node_start_options(fields, &["--home-router", "--home-router"], |_| None),
        Err(Failure::Usage(_))
    ));
}

#[test]
fn node_start_reads_home_router_from_the_environment() {
    use std::process::Command;

    const CHILD: &str = "NACRE_TEST_HOME_ROUTER_EXPECTED";
    if let Some(expected) = std::env::var_os(CHILD) {
        let args = ["node", "start"].map(OsString::from);
        let invocation = Invocation::parse(&args).unwrap();
        let actual = invocation
            .fields
            .get("home_router")
            .and_then(Value::as_bool);
        assert_eq!(actual, (expected == "enabled").then_some(true));
        return;
    }

    for (nacre, expected) in [(None, "enabled"), (Some("false"), "absent")] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.env_remove("NACRE_HOME_ROUTER");
        if let Some(nacre) = nacre {
            command.env("NACRE_HOME_ROUTER", nacre);
        }
        let output = command
            .env("TRAC_HOME_ROUTER", "1")
            .env(CHILD, expected)
            .args([
                "--exact",
                "local::cli::tests::node_start_reads_home_router_from_the_environment",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn command_execution_preserves_requested_json_output() {
    use crate::local::{client::Response, http::Reply};

    const CHILD: &str = "NACRE_TEST_COMMAND_JSON_OUTPUT";
    const ENVELOPE: &str = r#"{ "ok": true, "data": {"items":[], "next_cursor":null} }"#;
    if std::env::var_os(CHILD).is_some() {
        let args = ["node", "logs"].map(OsString::from);
        let invocation = Invocation::parse(&args).unwrap();
        let exit = invocation.execute(true, |data, codec, body| {
            assert!(data.is_none());
            assert_eq!(codec.operation().name, "node/logs");
            assert_eq!(body, b"{}");
            Response::decode(
                Reply {
                    status: hyper::StatusCode::OK,
                    body: ENVELOPE.as_bytes().into(),
                    header: None,
                },
                |raw| codec.decode_response(raw),
            )
        });
        assert_eq!(exit.unwrap(), ExitCode::SUCCESS);
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(CHILD, "1")
        .args([
            "--exact",
            "local::cli::tests::command_execution_preserves_requested_json_output",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.lines().any(|line| line == ENVELOPE), "{stdout}");
}

#[cfg(unix)]
#[tokio::test]
async fn sends_operation_flags_as_exact_wire_requests() {
    use crate::local::client::{Client, tests::fixture_exchange};
    use tokio::net::UnixStream;

    const HANDLE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let client = Client::new(HANDLE).unwrap();
    let reply_body =
        crate::local::codec::encode_error(crate::local::manifest::schema::Code::Busy, None)
            .unwrap();
    let reply = format!(
        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n{}",
        reply_body.len(),
        std::str::from_utf8(&reply_body).unwrap()
    );
    for (args, path, expected) in [
        (
            vec![
                "exam",
                "view",
                "--at",
                "head",
                "--draw-height",
                "18446744073709551615",
            ],
            "/v1/exam/view",
            r#"{"draw_height":"18446744073709551615","source":{"head":true}}"#.into(),
        ),
        (
            vec!["chain", "block", "--source", "20"],
            "/v1/chain/block",
            r#"{"source":{"height":"20"}}"#.into(),
        ),
        (
            vec![
                "exam",
                "plan-view",
                "--source",
                "20",
                "--start",
                "3",
                "--limit",
                "100",
            ],
            "/v1/exam/plan-view",
            r#"{"limit":100,"source":{"height":"20"},"start":"3"}"#.into(),
        ),
        (
            vec!["chain", "blocks", "--source", "head", "--limit", "3"],
            "/v1/chain/blocks",
            r#"{"limit":3,"source":{"head":true}}"#.into(),
        ),
        (
            vec!["chain", "tx", "--id", HASH],
            "/v1/chain/tx",
            format!(r#"{{"id":"{HASH}"}}"#),
        ),
        (
            vec!["chain", "receipts", "--at", "20", "--cursor", "opaque"],
            "/v1/chain/receipts",
            r#"{"cursor":"opaque","source":{"height":"20"}}"#.into(),
        ),
        (
            vec!["chain", "search", "--id", HASH, "--limit", "1"],
            "/v1/chain/search",
            format!(r#"{{"id":"{HASH}","limit":1}}"#),
        ),
        (
            vec!["work", "results", "--commit", HASH],
            "/v1/work/results",
            format!(r#"{{"commit":"{HASH}"}}"#),
        ),
        (
            vec!["work", "mining-status", "--payout", HASH],
            "/v1/work/mining-status",
            format!(r#"{{"payout":"{HASH}"}}"#),
        ),
    ] {
        let (_, operation, body) = parse(&args).unwrap();
        let codec = OperationCodec::new(operation).unwrap();
        let (stream, peer) = UnixStream::pair().unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {HANDLE}\r\nConnection: close\r\n\r\n",
            expected.len()
        );
        let (actual, ()) = tokio::join!(
            client.request(stream, &codec, body.as_bytes()),
            fixture_exchange(peer, &head, expected.as_bytes(), &reply)
        );
        assert!(matches!(
            actual.unwrap().into_data(),
            Err(Failure::DaemonReply {
                code: crate::local::manifest::schema::Code::Busy,
                ..
            })
        ));
    }
}

#[cfg(unix)]
#[test]
fn custody_roundtrip_cli_envelopes() {
    use crate::wallet::{Account, Error};

    for (command, args) in [
        ("restore", vec!["--backup", "wallet.backup", "--scan", "42"]),
        ("create-account", vec!["--label", "contributor"]),
        ("backup", vec!["--path", "wallet.backup"]),
        (
            "export-key",
            vec!["--account", HASH, "--path", "account.backup"],
        ),
        ("unlock", vec!["--seconds", "300"]),
    ] {
        let argv = ["wallet", command]
            .into_iter()
            .chain(args)
            .map(OsString::from)
            .collect::<Vec<_>>();
        let invocation = Invocation::parse(&argv).unwrap();
        let Command::Local(entry) = invocation.command else {
            panic!("custody command must use the private terminal binding");
        };
        assert!(entry.role.is_some_and(|role| role.human_guarded()));
        assert!(matches!(
            entry.mcp,
            super::super::manifest::entries::McpLocal::None
        ));
        let mut secret_arg = argv;
        secret_arg.push(OsString::from("--password=discarded"));
        assert!(Invocation::parse(&secret_arg).is_err());
    }
    let public = wallet_account_document(
        Account {
            net: nacre_crypto::Net::new(73, 0).unwrap(),
            id: [0; 32],
        },
        "contributor",
        false,
    )
    .unwrap();
    let data: serde_json::Value = serde_json::from_slice(&public).unwrap();
    assert_eq!(
        data.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["account", "address", "label", "watch_only"],
    );
    let ack: serde_json::Value = serde_json::from_str(WALLET_ACK).unwrap();
    assert_eq!(ack, serde_json::json!({"accepted": true}));
    for error in [
        Error::WrongNet,
        Error::Authentication,
        Error::PassphraseRequired,
    ] {
        let failure = wallet_failure(error);
        let (_, _, message, hint) = failure.details();
        assert!(!message.contains("discarded") && !hint.contains("discarded"));
    }
}

#[test]
fn slice_flags() {
    use nacre_codec::Decode;
    use nacre_export::{RoutingCounts, Slice};

    let slice = |flags: &[&str]| {
        let mut args = vec!["model", "slices-preview"];
        args.extend_from_slice(flags);
        let (_, _, raw) = parse(&args).unwrap();
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let wire = URL_SAFE_NO_PAD
            .decode(body["export"]["slice"].as_str().unwrap())
            .unwrap();
        Slice::decode_exact(&wire).unwrap()
    };
    assert_eq!(slice(&[]), Slice::Full);
    assert_eq!(slice(&["--fit", "0.1"]), Slice::Fit { bytes: 100_000_000 });
    assert_eq!(fit_bytes("18446744073.709551615").unwrap(), u64::MAX);
    assert_eq!(fit_bytes("0.000000001000").unwrap(), 1);
    for args in [
        &["--fit", "0.0000000001"][..],
        &["--fit", "18446744073.709551616"],
        &["--fit", "0.1", "--experts", "8"],
        &["--domain", "news", "--experts", "8"],
        &["--experts", "7"],
        &["--fit", "1e-1"],
        &["--fit", "0"],
    ] {
        let mut call = vec!["model", "slices-preview"];
        call.extend_from_slice(args);
        assert!(parse(&call).is_err(), "{call:?}");
    }
    for codec in ["fp8", "gguf"] {
        assert!(matches!(
            parse(&["model", "export", "--format", codec, "--path", "out"]),
            Err(Failure::Unsupported)
        ));
    }
    let (_, operation, raw) = parse(&[
        "model",
        "export",
        "--at",
        "12",
        "--experts",
        "8",
        "--path",
        "out",
    ])
    .unwrap();
    assert_eq!(operation, "model/export");
    assert!(raw.contains(r#""source":{"height":"12"}"#));

    let mut config = nacre_model::Config::nacre_tiny();
    for cfg in config.layers.iter_mut().chain([&mut config.mtp]) {
        if let nacre_model::FeedForward::Moe { slots, .. } = &mut cfg.feed_forward {
            slots.truncate(8);
            slots.extend([
                nacre_model::ExpertSlot {
                    id: 20,
                    enabled: true,
                },
                nacre_model::ExpertSlot {
                    id: 21,
                    enabled: false,
                },
            ]);
        }
    }
    let manifest = nacre_store::Manifest::zero(config).unwrap();
    let mtp = manifest.config().n as u32;
    let routes = RoutingCounts::from([((mtp, 20), 30)]);
    let chosen = nacre_export::preview(&manifest, &slice(&["--experts", "8"]), &routes).unwrap();
    let last = chosen.mapping.last().unwrap();
    assert_eq!(last.layer, mtp);
    assert_eq!(
        last.rows
            .as_slice()
            .iter()
            .map(|row| row.slot)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3, 4, 5, 6, 20]
    );
    for layer in chosen
        .mapping
        .iter()
        .filter(|layer| !layer.rows.as_slice().is_empty())
    {
        assert_eq!(layer.rows.as_slice().len(), 8);
        assert!(layer.rows.as_slice().iter().all(|row| row.enabled));
    }
    let bytes = u64::try_from(chosen.file_bytes).unwrap();
    let fit = nacre_export::preview(&manifest, &Slice::Fit { bytes }, &routes).unwrap();
    assert_eq!(fit.file_bytes, chosen.file_bytes);
    assert!(nacre_export::preview(&manifest, &Slice::Fit { bytes: bytes - 1 }, &routes).is_err());
}

/// The console's `approval approve` keeps its spelling and flags. The
/// dashboard route of the same spelling answers its own flags, so it can say
/// it is not served here like on every other surface.
#[test]
fn approval_approve_keeps_the_console_and_reaches_the_route_by_its_flags() {
    let console: Vec<_> = [
        "approval",
        "approve",
        "--operation",
        "node/peers",
        "--request",
        "request.json",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let Command::Local(entry) = Invocation::parse(&console).unwrap().command else {
        panic!("expected the console command");
    };
    assert_eq!(entry.command, "approval approve");
    let (_, name, request) =
        parse(&["approval", "approve", "--id", HASH, "--terms", HASH]).unwrap();
    assert_eq!(name, "approval/approve");
    assert_eq!(request, format!(r#"{{"id":"{HASH}","terms":"{HASH}"}}"#));
    // No other console command falls through to a route.
    let mixed: Vec<_> = ["approval", "cancel", "--terms", HASH]
        .iter()
        .map(OsString::from)
        .collect();
    assert!(Invocation::parse(&mixed).is_err());
}

#[test]
fn key_setup_is_local_human_only_and_accepts_no_supplied_answers() {
    for command in ["join-request", "approve-request"] {
        let argv = ["wallet", command, "--id", HASH].map(OsString::from);
        let parsed = Invocation::parse(&argv).unwrap();
        let Command::Local(entry) = parsed.command else {
            panic!("local entry required");
        };
        assert_eq!(entry.command, format!("wallet {command}"));
        assert_eq!(parsed.fields["id"].as_str(), Some(HASH));
        for option in [
            "--yes",
            "--approve",
            "--password",
            "--submit",
            "--action",
            "--path",
        ] {
            let args = ["wallet", command, "--id", HASH, option, "yes"].map(OsString::from);
            assert!(Invocation::parse(&args).is_err());
        }
    }
    let args = ["wallet", "training-access"].map(OsString::from);
    assert!(matches!(
        Invocation::parse(&args).unwrap().command,
        Command::Local(_)
    ));
}
