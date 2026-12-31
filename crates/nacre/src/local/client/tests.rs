use hyper::StatusCode;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::*;

const HANDLE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LOGS: &str = r#"{ "ok": true, "data": {"items":[{"time_ms":"1","level":"info","text":"line\n\u001b[31m\u009b\u202e"}], "next_cursor":null} }"#;
const BUSY: &str = r#"{ "ok": false, "error": {"code":"busy","message":"private-marker\u001b[31m","hint":"private-hint","deadline":null} }"#;

#[test]
fn job_budget_and_training_author_have_distinct_diagnostic_labels() {
    let value = crate::local::daemon::object([
        ("work_account", Value::String("11".repeat(32))),
        ("training_account", Value::String("22".repeat(32))),
    ]);
    let output = human_result(&value).unwrap();
    assert!(output.contains("Local job ID — never send money here"));
    assert!(output.contains("Training account"));
    assert!(!output.contains("work_account"));
}

#[tokio::test]
async fn failed_send_is_daemon_unavailable() {
    let (stream, peer) = UnixStream::pair().unwrap();
    let peer = peer.into_std().unwrap();
    let inherited = peer.try_clone().unwrap();
    peer.shutdown(std::net::Shutdown::Both).unwrap();
    drop(peer);
    let stream = stream.into_std().unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let stream = UnixStream::from_std(stream).unwrap();
    let codec = OperationCodec::new("node/status").unwrap();
    let client = Client::new(HANDLE).unwrap();
    let failure = client.request(stream, &codec, b"{}").await.err().unwrap();
    drop(inherited);
    assert_eq!(failure.report(true), std::process::ExitCode::from(2));
}

#[test]
fn operation_unavailable_is_an_operation_error() {
    let body = crate::local::codec::encode_error(Code::Unavailable, None).unwrap();
    let response = canned_response(std::str::from_utf8(&body).unwrap(), StatusCode::CONFLICT);
    let mut output = Vec::new();
    assert_eq!(
        response.write_output(true, &mut output).unwrap(),
        std::process::ExitCode::from(3)
    );
    assert_eq!(output.strip_suffix(b"\n"), Some(body.as_slice()));
}

#[test]
fn attachment_failure_reports_the_validated_json_envelope() {
    use crate::local::{codec::ControlCodec, manifest::entries::CONTROLS};

    const CHILD: &str = "NACRE_TEST_REPORT_ATTACH_FAILURE";
    const BODY: &str = r#"{ "ok": false, "error": {"code":"too-large","message":"The host grant policy exceeds a processing limit.","hint":"Check the policy size, individual scopes, and available host memory.","deadline":null} }"#;
    if std::env::var_os(CHILD).is_some() {
        let response = Response::decode(
            Reply {
                header: None,
                status: StatusCode::PAYLOAD_TOO_LARGE,
                body: BODY.as_bytes().to_vec(),
            },
            |raw| ControlCodec(&CONTROLS[0]).decode_response(raw),
        )
        .unwrap();
        let failure = response.into_data().unwrap_err();
        assert_eq!(failure.report(true), std::process::ExitCode::from(3));
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(CHILD, "1")
        .args([
            "--exact",
            "local::client::tests::attachment_failure_reports_the_validated_json_envelope",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(
        stdout.lines().find(|line| line.starts_with('{')),
        Some(BODY)
    );
}

pub(in crate::local) async fn fixture_exchange(
    stream: UnixStream,
    expected_head: &str,
    expected_body: &[u8],
    response: &str,
) {
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let start = head.len();
        assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
        if &head[start..] == "\r\n" {
            break;
        }
    }
    assert_eq!(head, expected_head);
    let mut request = vec![0; expected_body.len()];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected_body);
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn scoped_client_captures_the_post_and_checks_the_response() {
    let codec = OperationCodec::new("work/results").unwrap();
    let client = Client::new(HANDLE).unwrap();
    let commit = "b".repeat(64);
    let body = format!(r#"{{"commit":"{commit}","limit":10}}"#);
    let head = format!(
        "POST /v1/work/results HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {HANDLE}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let success = r#"{ "ok": true, "data": {"items":[], "next_cursor":null} }"#;
    for (status, json, extra, expected) in [
        ("200 OK", success, String::new(), Ok(None)),
        ("409 Conflict", BUSY, String::new(), Ok(Some(Code::Busy))),
        ("200 OK", BUSY, String::new(), Err(Code::Internal)),
        ("409 Conflict", success, String::new(), Err(Code::Internal)),
        (
            "302 Found",
            BUSY,
            "Location: /v1/node/status\r\n".into(),
            Err(Code::Internal),
        ),
        (
            "200 OK",
            success,
            format!("Content-Length: {}\r\n", success.len()),
            Err(Code::Internal),
        ),
        (
            "200 OK",
            r#"{"ok":true,"data":{"ok":true}}"#,
            String::new(),
            Err(Code::Internal),
        ),
    ] {
        let (stream, peer) = UnixStream::pair().unwrap();
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\n{extra}\r\n{json}",
            json.len()
        );
        let (actual, ()) = tokio::join!(
            client.request(stream, &codec, body.as_bytes()),
            fixture_exchange(peer, &head, body.as_bytes(), &reply),
        );
        match expected {
            Ok(code) => {
                let actual = actual.unwrap();
                assert_eq!(actual.error, code);
                assert_eq!(actual.bytes, json.as_bytes());
            }
            Err(code) => {
                assert!(matches!(actual, Err(Failure::Interface(actual)) if actual == code))
            }
        }
    }
}

fn canned_response(body: &str, status: StatusCode) -> Response {
    let codec = OperationCodec::new("node/logs").unwrap();
    Response::decode(
        Reply {
            header: None,
            status,
            body: body.as_bytes().to_vec(),
        },
        |raw| codec.decode_response(raw),
    )
    .unwrap()
}

#[test]
fn response_output() {
    for (body, status, exit) in [(LOGS, StatusCode::OK, 0), (BUSY, StatusCode::CONFLICT, 3)] {
        let response = canned_response(body, status);
        let mut output = Vec::new();
        assert_eq!(
            response.write_output(true, &mut output).unwrap(),
            std::process::ExitCode::from(exit)
        );
        assert_eq!(output, format!("{body}\n").as_bytes());
        assert!(!output.ends_with(b"\n\n"));

        output.clear();
        assert_eq!(
            response.write_output(false, &mut output).unwrap(),
            std::process::ExitCode::from(exit)
        );
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains(['\x1b', '\u{009b}', '\u{202e}']));
        assert!(!text.contains(HANDLE));
        if exit == 0 {
            assert!(text.contains(r"line\n\u001b[31m\u{9b}\u{202e}"), "{text:?}");
        } else {
            assert_eq!(text, "The operation is busy.\n");
        }
    }
}

#[test]
fn safe_response_keeps_the_envelope_and_deadline_with_redacted_errors() {
    let deadline = serde_json::json!({
        "anchor":"a".repeat(64), "start":"1", "trial":"0", "seal":"2",
        "draw_height":"5", "first":"8", "last":"18",
    });
    let busy = BUSY.replace("\"deadline\":null", &format!("\"deadline\":{deadline}"));
    let safe = canned_response(&busy, StatusCode::CONFLICT)
        .into_safe_bytes()
        .unwrap();
    let safe: serde_json::Value = serde_json::from_slice(&safe).unwrap();
    assert_eq!(
        safe,
        serde_json::json!({
            "ok": false,
            "error": {"code":"busy", "message":"The operation is busy.", "hint":"", "deadline":deadline},
        })
    );
    assert_eq!(
        canned_response(LOGS, StatusCode::OK)
            .into_safe_bytes()
            .unwrap(),
        LOGS.as_bytes(),
    );
}

#[test]
fn mining_companion_uses_the_returned_point_and_keeps_its_error_separate() {
    use serde_json::json;

    let codec = OperationCodec::new(STATUS).unwrap();
    let at = json!({"network":7,"fork":2,"height":"42","block_id":"ab".repeat(32)});
    let payout = "cd".repeat(32);
    let status = json!({"ok":true,"data":{
        "at":at,"payout":payout,"active":false,"configured":null,"grant":null,
        "limit":"0","free":"0","locked":"0","lost":"0","remaining_risk":"0",
        "usable_bond":"0","last_closed":null,"template":null,"mode":"idle",
        "required":"0","bond":"0","return_height":null,"warning":"missing-grant",
    }});
    let reply = Response::decode(
        Reply {
            header: None,
            status: StatusCode::OK,
            body: serde_json::to_vec(&status).unwrap(),
        },
        |raw| codec.decode_response(raw),
    )
    .unwrap();
    let mining = reply.mining_display(&codec).unwrap();
    let (exposure, body) = mining.request(None);
    exposure.decode_request(&body).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        json!({"payout":payout,"source":{"at":at}}),
    );
    let display = reply.human_text().unwrap();
    assert!(display.contains(at["block_id"].as_str().unwrap()));
    assert!(display.contains("missing-grant"));
    assert_eq!(
        mining.render(Err(Failure::Interface(Code::WrongBranch)), None),
        "Mining exposure unavailable (wrong-branch).\n",
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.into_safe_bytes().unwrap()).unwrap(),
        status,
    );
}

#[test]
fn cli_renders_all_checked_gap_hints() {
    use crate::local::diagnostic::{Checked, Error, FINALITY_STOP};
    use nacre_order::node::At;

    let codec = OperationCodec::new(STATUS).unwrap();
    let mut previous = Checked {
        at: At {
            network: 7,
            fork: 2,
            height: 42,
            block_id: [0xab; 32],
        },
        warning: "missing-grant".into(),
    };
    for (code, stopped, first_line) in [
        (Code::MissingData, false, "Retry the read."),
        (Code::Unverified, false, "Historical checked At"),
        (Code::Unverified, true, FINALITY_STOP),
    ] {
        let body = Error::diagnosed(code, stopped, Some(&previous))
            .encode()
            .unwrap();
        let response = Response::decode(
            Reply {
                header: None,
                status: StatusCode::CONFLICT,
                body,
            },
            |raw| codec.decode_response(raw),
        )
        .unwrap();
        let mut cli = Vec::new();
        assert_eq!(
            response.write_output(false, &mut cli).unwrap(),
            std::process::ExitCode::from(3)
        );
        let cli = String::from_utf8(cli).unwrap();
        assert!(cli.lines().nth(1).unwrap().starts_with(first_line));
        assert!(cli.contains(&format!("Historical checked At 7/2/42 {}", "ab".repeat(32))));
        assert!(cli.ends_with("Historical warning missing-grant\n"));
    }

    previous.warning = "private request data".into();
    let body = Error::diagnosed(Code::Unverified, false, Some(&previous))
        .encode()
        .unwrap();
    let response = Response::decode(
        Reply {
            header: None,
            status: StatusCode::CONFLICT,
            body,
        },
        |raw| codec.decode_response(raw),
    )
    .unwrap();
    assert_eq!(
        response.human_text().unwrap(),
        "The operation could not verify the required data.\n"
    );
    assert!(
        !String::from_utf8(response.into_safe_bytes().unwrap())
            .unwrap()
            .contains("private")
    );
}

#[test]
fn mining_companion_continues_once_at_the_checked_point() {
    use serde_json::json;

    let at = json!({"network":7,"fork":2,"height":"42","block_id":"ab".repeat(32)});
    let payout = "cd".repeat(32);
    let status_codec = OperationCodec::new(STATUS).unwrap();
    let exposure_codec = OperationCodec::new(EXPOSURE).unwrap();
    let decode = |codec: &OperationCodec, data| {
        Response::decode(
            Reply {
                header: None,
                status: StatusCode::OK,
                body: serde_json::to_vec(&json!({"ok":true,"data":data})).unwrap(),
            },
            |raw| codec.decode_response(raw),
        )
    };

    for count in [0_u32, 19, 20, 21, 41, 119, 120, 121] {
        let ids = (1..=count)
            .map(|id| format!("{id:064x}"))
            .collect::<Vec<_>>();
        let current = ids.last();
        let row = |index: usize| {
            let open = index + 1 == ids.len();
            let risk = if open {
                "1800".into()
            } else {
                (9000 + index).to_string()
            };
            json!({"at":at,"grant":ids[index],"limit":"2000","lost":"1000",
                "closed":if open { json!(null) } else { json!("32") },"pinned":false,
                "returned":if open { "0" } else { "1000" },"rollback_risk":risk})
        };
        let last_closed = count.checked_sub(2).map(|index| row(index as usize));
        let first = || {
            decode(
                &exposure_codec,
                json!({
                    "items":(0..ids.len().min(20)).map(row).collect::<Vec<_>>(),
                    "next_cursor":(count > 20).then_some("continuation"),
                }),
            )
        };
        let status = decode(
            &status_codec,
            json!({
                "at":at,"payout":payout,"active":false,"configured":null,"grant":current,
                "limit":"2000","free":"1000","locked":"0","lost":"1000","remaining_risk":"1000",
                "usable_bond":"0","last_closed":last_closed,"template":null,
                "mode":"idle","required":"0","bond":"0","return_height":null,"warning":"",
            }),
        )
        .unwrap();
        let display = status.mining_display(&status_codec).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&display.request(None).1).unwrap(),
            json!({"payout":payout,"source":{"at":at}})
        );
        let next = display.continuation(&first());
        assert_eq!(next.is_some(), count > 20);
        let extra = || {
            next.as_ref().map(|(codec, body)| {
                codec.decode_request(body).unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(body).unwrap(),
                    json!({"payout":payout,"source":{"at":at},"limit":100,"cursor":"continuation"})
                );
                decode(
                    &exposure_codec,
                    json!({"items":(20..ids.len().min(120)).map(row).collect::<Vec<_>>(),
                    "next_cursor":(count > 120).then_some("remaining")}),
                )
            })
        };
        let text = display.render_summary(Some(first()), extra());
        assert_eq!(
            text.contains("current amount 1000, rollback risk 1800"),
            (1..=120).contains(&count)
        );
        assert_eq!(text.contains("Last closed grant"), count > 1);
        assert!(text.lines().count() <= 3, "{text}");
        let human = display.render(first(), extra());
        assert!(human.contains("Mining exposure\nitems: "));
        for (index, id) in ids
            .iter()
            .enumerate()
            .take(ids.len().min(120).min(ids.len().saturating_sub(1)))
        {
            assert!(human.contains(&format!(r#""grant":"{id}""#)));
            assert!(human.contains(&format!(r#""rollback_risk":"{}""#, 9000 + index)));
        }
        assert_eq!(human.contains("cursor: remaining"), count > 120);
        if next.is_some() {
            let unavailable =
                display.render(first(), Some(Err(Failure::Interface(Code::WrongBranch))));
            assert!(unavailable.contains("current amount 1000, rollback risk unavailable"));
            assert!(unavailable.contains("cursor: continuation"));
            assert!(unavailable.contains("wrong-branch"));
        }
    }
}

#[test]
fn mining_companion_keeps_opaque_cursor_until_a_consistent_page() {
    use serde_json::json;

    let at = json!({"network":7,"fork":0,"height":"42","block_id":"ab".repeat(32)});
    let grant = "cd".repeat(32);
    let codec = OperationCodec::new(STATUS).unwrap();
    let reply = |codec: &OperationCodec, data| {
        Response::decode(
            Reply {
                header: None,
                status: StatusCode::OK,
                body: serde_json::to_vec(&json!({"ok":true,"data":data})).unwrap(),
            },
            |raw| codec.decode_response(raw),
        )
    };
    let status = reply(
        &codec,
        json!({
            "at":at,"payout":"ef".repeat(32),"active":false,"configured":null,"grant":grant,
            "limit":"1000","free":"1000","locked":"0","lost":"0","remaining_risk":"1000",
            "usable_bond":"0","last_closed":null,"template":null,"mode":"idle","required":"0",
            "bond":"0","return_height":null,"warning":"",
        }),
    )
    .unwrap();
    let display = status.mining_display(&codec).unwrap();
    let exposure = OperationCodec::new(EXPOSURE).unwrap();
    let row = |at, id: &str, closed| {
        json!({
            "at":at,"grant":id,"limit":"1000","lost":"0","closed":closed,"pinned":false,
            "returned":"0","rollback_risk":"1000",
        })
    };
    let prior = row(at.clone(), &"aa".repeat(32), json!("40"));
    let mut other = at.clone();
    other["height"] = json!("43");
    let wrong = row(other, &grant, json!(null));
    let correct = row(at, &grant, json!(null));
    for (cursor, rendered) in [
        ("v2:20=", "v2:20="),
        ("v2.20", "v2.20"),
        ("a\n\u{202e}b", r"a\n\u{202e}b"),
    ] {
        let first = || reply(&exposure, json!({"items":[prior],"next_cursor":cursor}));
        let (_, request) = display.continuation(&first()).unwrap();
        let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
        assert_eq!(request["cursor"], cursor);
        for next in [None, Some("third")] {
            let inconsistent = || {
                reply(
                    &exposure,
                    json!({"items":[correct,wrong],"next_cursor":next}),
                )
            };
            assert!(display.continuation(&inconsistent()).is_none());
            let text = display.render(first(), Some(inconsistent()));
            assert!(text.contains(&format!("cursor: {rendered}\n")), "{text}");
            assert!(!text.contains("cursor: third"));
            assert!(text.contains("rollback risk unavailable"));
            assert!(text.contains("Mining exposure unavailable (unavailable)."));

            let consistent = reply(&exposure, json!({"items":[correct],"next_cursor":next}));
            let text = display.render(first(), Some(consistent));
            assert!(!text.contains(&format!("cursor: {rendered}\n")));
            assert_eq!(text.contains("cursor: third"), next.is_some());
            assert!(text.contains("rollback risk 1000"));
        }
    }
}

#[test]
fn exam_plan_display_shows_cancellation_and_the_frozen_plan() {
    // A cancelled trial must not read as one awaiting
    // its draw, and the Plan is shown in registry order with disabled entries.
    const AT: &str = r#"{"network":5526606,"fork":0,"height":"HEIGHT","block_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let deadline = |start: u64| {
        format!(
            r#"{{"anchor":"{}","start":"{start}","trial":"0","seal":"{}","draw_height":"{}","first":"{}","last":"{}"}}"#,
            "aa".repeat(32),
            start + 1,
            start + 4,
            start + 7,
            start + 17
        )
    };
    let mut levels = vec![0u8; 32];
    levels[0] = 2;
    levels[7] = 5;
    let mut raw = vec![2, 0];
    raw.extend(2u32.to_le_bytes());
    raw.push(32);
    raw.extend(&levels);
    let plan = |height: u64, plan: Option<&[u8]>, rows: u64, draw: Option<&str>| {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let plan = plan.map_or("null".into(), |raw| {
            format!("\"{}\"", URL_SAFE_NO_PAD.encode(raw))
        });
        let draw = draw.map_or("null".into(), |id| format!("\"{id}\""));
        let at = AT.replace("HEIGHT", &height.to_string());
        let body = format!(
            r#"{{"ok":true,"data":{{"at":{at},"deadline":{},"rules":"{}","pool":"{}","enabled":{},"plan":{plan},"rows":"{rows}","draw":{draw}}}}}"#,
            deadline(744),
            "11".repeat(32),
            "22".repeat(32),
            plan != "null",
        );
        let codec = OperationCodec::new("exam/plan").unwrap();
        Response::decode(
            Reply {
                header: None,
                status: StatusCode::OK,
                body: body.into_bytes(),
            },
            |raw| codec.decode_response(raw),
        )
        .unwrap()
    };
    let trials = |starts: &[u64]| {
        let items: Vec<_> = starts.iter().map(|&start| deadline(start)).collect();
        let body = format!(
            r#"{{"ok":true,"data":{{"items":[{}],"next_cursor":null}}}}"#,
            items.join(",")
        );
        let codec = OperationCodec::new("chain/trials").unwrap();
        Ok(Response::decode(
            Reply {
                header: None,
                status: StatusCode::OK,
                body: body.into_bytes(),
            },
            |raw| codec.decode_response(raw),
        )
        .unwrap())
    };
    let codec = OperationCodec::new("exam/plan").unwrap();
    let render = |response: &Response, list| {
        response
            .plan_display(&codec)
            .unwrap()
            .render(list, Some(Err(Failure::Interface(Code::Unavailable))))
    };

    let live = plan(750, Some(&raw), 2632, None);
    let display = live.plan_display(&codec).unwrap();
    let (trials_codec, body) = display.request().unwrap();
    assert_eq!(trials_codec.operation().name, "chain/trials");
    let request = trials_codec.decode_request(&body).unwrap();
    assert_eq!(
        request.get("source").and_then(|source| source.get("at")),
        live.value.get("data").and_then(|data| data.get("at"))
    );
    let shown = render(&live, trials(&[744, 745]));
    assert!(
        shown.starts_with("Trial: awaiting draw release\n"),
        "{shown}"
    );
    assert!(shown.contains(
        "Plan: anchor 743, start 744, scale 2, rows 2632, families 32, next update 744\n"
    ));
    assert!(shown.contains("Family 0: level 2, factor 4\n"), "{shown}");
    assert!(shown.contains("Family 7: level 5, factor 32\n"), "{shown}");
    assert!(shown.contains("Family 31: level 0, factor 1\n"), "{shown}");
    assert!(shown.ends_with("Frozen roster: unavailable\n"), "{shown}");
    let cancelled = render(&live, trials(&[748, 749, 750]));
    assert!(
        cancelled.starts_with("Trial: cancelled by a scheduled transition; no draw is released\n"),
        "{cancelled}"
    );
    let unavailable = render(&live, Err(Failure::Interface(Code::Unavailable)));
    assert!(unavailable.starts_with("Trial: unknown"), "{unavailable}");
    let released = render(
        &plan(752, Some(&raw), 2632, Some(&"cc".repeat(32))),
        trials(&[]),
    );
    assert!(released.starts_with("Trial: draw released\n"), "{released}");
    let ended = render(&plan(762, Some(&raw), 2632, None), trials(&[]));
    assert!(ended.starts_with("Trial: ended without a draw"), "{ended}");
    let prepared = plan(750, None, 1544, None);
    let shown = prepared
        .plan_display(&codec)
        .unwrap()
        .render(trials(&[744]), None);
    assert!(
        shown.ends_with("Policy 0: 1544 stored rows, no Plan\n"),
        "{shown}"
    );
    // Policy 0 has no roster, so the companion reads none.
    assert!(
        prepared
            .plan_display(&codec)
            .unwrap()
            .roster(|_, _| panic!("policy 0 roster read"))
            .is_none()
    );
    // Other operations keep their own displays.
    assert!(
        live.plan_display(&OperationCodec::new("node/status").unwrap())
            .is_none()
    );
}

#[test]
fn exam_plan_display_reads_the_frozen_roster_of_exam_plan_view() {
    // Weights, generator versions, classes, quotas and caps
    // come from the frozen rows of exam/plan-view at the reply's own At.
    const AT: &str = r#"{"network":5526606,"fork":0,"height":"750","block_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let mut levels = vec![0u8; 32];
    levels[0] = 2;
    let mut raw = vec![2, 0];
    raw.extend(2u32.to_le_bytes());
    raw.push(32);
    raw.extend(&levels);
    let body = {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        format!(
            r#"{{"ok":true,"data":{{"at":{AT},"deadline":{{"anchor":"{}","start":"744","trial":"0","seal":"745","draw_height":"748","first":"751","last":"761"}},"rules":"{}","pool":"{}","enabled":true,"plan":"{}","rows":"2632","draw":null}}}}"#,
            "aa".repeat(32),
            "11".repeat(32),
            "22".repeat(32),
            URL_SAFE_NO_PAD.encode(&raw),
        )
    };
    let codec = OperationCodec::new("exam/plan").unwrap();
    let reply = Response::decode(
        Reply {
            header: None,
            status: StatusCode::OK,
            body: body.into_bytes(),
        },
        |raw| codec.decode_response(raw),
    )
    .unwrap();
    let display = reply.plan_display(&codec).unwrap();
    let rows: Vec<(&str, i128, &str)> = vec![
        ("plan/anchor", 743, "height"),
        ("plan/start", 744, "height"),
        ("plan/scale", 2, "scale"),
        ("plan/rows", 2632, "rows"),
        ("plan/families", 2, "families"),
        ("plan/enabled", 1, "families"),
        ("plan/next_update", 744, "height"),
        ("family/0/enabled", 1, "flag"),
        ("family/0/generator", 3, "version"),
        ("family/0/class", 0, "class"),
        ("family/0/weight_numerator", 1, "weight"),
        ("family/0/weight_denominator", 16, "weight"),
        ("family/0/level", 2, "level"),
        ("family/0/factor", 4, "factor"),
        ("family/0/rows", 1088, "rows"),
        ("family/0/quota", 1088, "jobs"),
        ("family/0/input_ids", 2048, "ids"),
        ("family/0/generation_ids", 512, "ids"),
        ("family/0/e1/factor", 2, "factor"),
        ("family/0/e1/quota", 544, "jobs"),
        ("family/0/e1/first", 1544, "position"),
        ("family/0/e1/input_ids", 64, "ids"),
        ("family/0/e1/generation_ids", 256, "ids"),
        ("family/0/e2/factor", 4, "factor"),
        ("family/0/e2/quota", 544, "jobs"),
        ("family/0/e2/first", 2088, "position"),
        ("family/0/e2/input_ids", 64, "ids"),
        ("family/0/e2/generation_ids", 512, "ids"),
        ("family/9/enabled", 0, "flag"),
        ("family/9/generator", 1, "version"),
        ("family/9/class", 1, "class"),
        ("family/9/weight_numerator", 0, "weight"),
        ("family/9/weight_denominator", 1, "weight"),
        ("family/9/level", 0, "level"),
        ("family/9/factor", 1, "factor"),
        ("family/9/rows", 0, "rows"),
        ("family/9/quota", 0, "jobs"),
        ("family/9/input_ids", 8192, "ids"),
        ("family/9/generation_ids", 128, "ids"),
    ];
    let metric = |at: &str, (name, value, unit): (&str, i128, &str)| {
        format!(r#"{{"at":{at},"name":"{name}","value":"{value}","unit":"{unit}"}}"#)
    };
    let view = OperationCodec::new("exam/plan-view").unwrap();
    let page = |items: &[String], next: Option<&str>| {
        let next = next.map_or("null".into(), |cursor| format!("\"{cursor}\""));
        let body = format!(
            r#"{{"ok":true,"data":{{"items":[{}],"next_cursor":{next}}}}}"#,
            items.join(",")
        );
        Response::decode(
            Reply {
                header: None,
                status: StatusCode::OK,
                body: body.into_bytes(),
            },
            |raw| view.decode_response(raw),
        )
    };
    let items: Vec<_> = rows.iter().map(|&row| metric(AT, row)).collect();
    // Two pages: the second request carries the first cursor at the same At.
    let mut requests = Vec::new();
    let roster = display
        .roster(|codec, body| {
            assert_eq!(codec.operation().name, "exam/plan-view");
            let request = codec.decode_request(body).unwrap();
            requests.push(request.clone());
            match request.get("cursor") {
                None => page(&items[..20], Some("next")),
                Some(_) => page(&items[20..], None),
            }
        })
        .unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(
            request.get("source").and_then(|source| source.get("at")),
            reply.value.get("data").and_then(|data| data.get("at"))
        );
        assert_eq!(request.get("start"), Some(&Value::String("744".into())));
    }
    assert_eq!(
        requests[1].get("cursor"),
        Some(&Value::String("next".into()))
    );
    let shown = display.render(Err(Failure::Interface(Code::Unavailable)), Some(roster));
    for line in [
        "Plan: anchor 743, start 744, scale 2, rows 2632, families 2 (1 enabled), next update 744\n",
        "Family 0: enabled, generator 3, class short, weight 1/16, level 2, factor 4, rows 1088, quota 1088 jobs, input IDs 2048, generation IDs 512\n",
        "  Band e1: factor 2, quota 544 jobs, first position 1544, input IDs 64, generation IDs 256\n",
        "  Band e2: factor 4, quota 544 jobs, first position 2088, input IDs 64, generation IDs 512\n",
        "Family 9: disabled, generator 1, class retrieval, weight 0/1, level 0, factor 1, rows 0, quota 0 jobs, input IDs 8192, generation IDs 128\n",
    ] {
        assert!(shown.contains(line), "{line}{shown}");
    }
    assert!(!shown.contains("Frozen roster: unavailable"), "{shown}");

    // Rows from another At, or a failed read, fall back to the Plan levels.
    let other = AT.replace("\"750\"", "\"751\"");
    let moved: Vec<_> = rows.iter().map(|&row| metric(&other, row)).collect();
    let moved = display.roster(|_, _| page(&moved, None)).unwrap();
    assert!(moved.is_ok());
    for roster in [moved, Err(Failure::Interface(Code::NotFound))] {
        let shown = display.render(Err(Failure::Interface(Code::Unavailable)), Some(roster));
        assert!(shown.contains("Family 1: level 0, factor 1\n"), "{shown}");
        assert!(shown.ends_with("Frozen roster: unavailable\n"), "{shown}");
    }
}
