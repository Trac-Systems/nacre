use std::{
    io::{BufRead, BufReader, Read, Write},
    time::{Duration, SystemTime},
};

use super::*;
use crate::local::{
    agent::tests::TestTree,
    agent::{
        models::tests::{ENDPOINT, MODEL_A, MODEL_B, list, models},
        policy::Role,
        scheduler::Scheduler,
        tests::{at, configured, job, put, reserve},
    },
};

static MODELS: std::sync::LazyLock<Models> = std::sync::LazyLock::new(configured);

fn check_response(raw: &[u8], job: &Job, key: &Credential, now: SystemTime) -> Delivery {
    super::check_response(raw, job, Some(key), now, true)
}

/// The example endpoint with `key` and `headers`.
fn route<'a>(key: Option<&'a Credential>, headers: &'a [(String, String)]) -> Route<'a> {
    Route {
        endpoint: MODELS.endpoint(),
        key,
        headers,
    }
}

fn response(status: u16, media: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

fn fake_endpoint(
    job: &Job,
    route: &Route<'_>,
    response: &str,
    verify: impl FnOnce(&str, &[u8]) + Send,
) -> Delivery {
    #[cfg(unix)]
    let (mut client, mut socket) = {
        let pair = std::os::unix::net::UnixStream::pair().unwrap();
        for socket in [&pair.0, &pair.1] {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        pair
    };
    #[cfg(windows)]
    let (mut client, mut socket) = nacre_host::windows::pipe::sidecar_storage_pair().unwrap();
    thread::scope(|scope| {
        let server = scope.spawn(move || {
            let mut reader = BufReader::new(&mut socket);
            let mut header = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                header.push_str(&line);
            }
            let length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            verify(&header, &body);
            socket.write_all(response.as_bytes()).unwrap();
        });
        let payload = serde_json::to_vec(&job.chat).unwrap();
        let authority = ENDPOINT.strip_prefix("https://").unwrap();
        let (host, path) = authority.split_once('/').unwrap();
        write!(client, "POST /{path} HTTP/1.1\r\nHost: {host}\r\n").unwrap();
        for header in request_headers(job, route, "test-idempotency") {
            write!(client, "{header}\r\n").unwrap();
        }
        write!(client, "Content-Length: {}\r\n\r\n", payload.len()).unwrap();
        client.write_all(&payload).unwrap();
        let raw = crate::local::agent::read_bounded(client).unwrap();
        server.join().unwrap();
        super::check_response(&raw, job, route.key, SystemTime::UNIX_EPOCH, true)
    })
}

#[test]
fn sends_the_key_file_key_and_configured_headers_only_in_the_request_head() {
    let tree = TestTree::new();
    let dir = tree.root();
    assert!(matches!(
        Credential::read(&dir, "model-key"),
        Err(Error::Credential)
    ));
    put(&dir, "model-key", b"dummy-key\r\n");
    let key = Credential::read(&dir, "model-key").unwrap();
    assert_eq!(key.0, "dummy-key");

    let model = "example-org/example-model-a";
    let task = job("teacher", model, "batch", false);
    let headers = [("X-Example-Route".to_owned(), "batch".to_owned())];
    let route = route(Some(&key), &headers);
    let input = br#"{"messages":[{"content":"line 1\nurl = \"https://example.test\""}]}"#;
    let mut config = Vec::new();
    write_config(&mut config, &task, input, &route, "test-idempotency").unwrap();
    let config = String::from_utf8(config).unwrap();
    assert_eq!(config.lines().count(), if cfg!(windows) { 8 } else { 7 });
    assert_eq!(
        config.lines().next(),
        Some("header = \"Authorization: Bearer dummy-key\"")
    );
    assert_eq!(
        config.lines().nth(4),
        Some("header = \"X-Example-Route: batch\"")
    );
    assert!(config.lines().nth(6).unwrap().starts_with("data-binary = "));
    let escaped_model = model.replace('/', r"\/");
    let response_body = format!(
        r#"{{"model":"{escaped_model}","id":"r1","choices":[{{"index":0,"message":{{"content":"synthetic output"}},"finish_reason":"stop"}}]}}"#
    );
    let reply = fake_endpoint(
        &task,
        &route,
        &response(200, "application/json", "", &response_body),
        |header, body| {
            assert!(header.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            assert!(header.contains("Authorization: Bearer dummy-key\r\n"));
            assert!(header.contains("Idempotency-Key: test-idempotency\r\n"));
            assert!(header.contains("X-Example-Route: batch\r\n"));
            assert_eq!(body, serde_json::to_vec(&task.chat).unwrap());
            assert!(
                !body
                    .windows(b"dummy-key".len())
                    .any(|bytes| bytes == b"dummy-key")
            );
        },
    );
    assert!(matches!(reply.outcome, Outcome::Completed { ref id, .. } if id == "r1"));
    assert_eq!(reply.response.as_deref(), Some(response_body.as_str()));

    // A reply that carries the key is never returned.
    let echoed = format!(
        r#"{{"model":"{escaped_model}","id":"r1","choices":[{{"index":0,"message":{{"content":"dummy-key"}},"finish_reason":"stop"}}]}}"#
    );
    let reply = check_response(
        response(200, "application/json", "", &echoed).as_bytes(),
        &task,
        &key,
        at(1),
    );
    assert!(reply.response.is_none());
}

#[test]
fn rejects_redirect_and_disables_forwarding_in_curl() {
    let task = job("interactive", MODEL_A, "interactive", false);
    let key = Credential("dummy".into());
    let reply = fake_endpoint(
        &task,
        &route(Some(&key), &[]),
        &response(307, "application/json", "Location: /relay\r\n", "{}"),
        |header, _| assert!(header.contains("Idempotency-Key: test-idempotency")),
    );
    assert!(matches!(reply.outcome, Outcome::Failed));
    assert!(reply.response.is_none());
    let size = MAX_BYTES.to_string();
    let loopback = models(&{
        let mut value = list();
        value["endpoint"] = "http://127.0.0.1:8080/v1/chat/completions".into();
        value
    });
    let args = curl_args(loopback.endpoint(), "30", &size);
    assert!(args.windows(2).any(|pair| pair == ["--proto", "=http"]));
    assert!(
        args.windows(2)
            .any(|pair| pair == ["--url", "http://127.0.0.1:8080/v1/chat/completions"])
    );
    let args = curl_args(MODELS.endpoint(), "30", &size);
    assert_eq!(args[0], "--disable");
    assert!(args.contains(&"--globoff"));
    assert!(args.contains(&"--path-as-is"));
    assert!(args.windows(2).any(|pair| pair == ["--url", ENDPOINT]));
    assert!(args.windows(2).any(|pair| pair == ["--request", "POST"]));
    assert!(args.windows(2).any(|pair| pair == ["--proto", "=https"]));
    assert!(
        args.windows(2)
            .any(|pair| pair == ["--proto-redir", "-all"])
    );
    assert!(args.windows(2).any(|pair| pair == ["--max-redirs", "0"]));
    assert!(args.windows(2).any(|pair| pair == ["--retry", "0"]));
    assert!(args.windows(2).any(|pair| pair == ["--proxy", ""]));
    assert!(args.windows(2).any(|pair| pair == ["--config", "-"]));
    assert!(
        !args
            .iter()
            .any(|arg| arg.contains("dummy") || *arg == "--location")
    );
}

#[test]
fn exact_model_complete_stream_and_retry_after_are_checked() {
    fn packet(model: &str, id: &str, text: &str, finish: &str) -> String {
        format!(
            r#"data: {{"id":"{id}","model":"{model}","choices":[{{"index":0,"delta":{{"content":"{text}"}},"finish_reason":{finish}}}]}}"#
        )
    }
    let task = job("stream", MODEL_A, "interactive", true);
    let key = Credential("dummy".into());
    let clock = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
    let first = packet(MODEL_A, "r1", "fixture", "null");
    let last = packet(MODEL_A, "r1", " text", "\"stop\"");
    let stream = |body: &str| {
        check_response(
            response(200, "text/event-stream", "", body).as_bytes(),
            &task,
            &key,
            clock,
        )
    };
    let delivery = stream(&format!("{first}\n\n{last}\n\ndata: [DONE]\n\n"));
    assert!(
        matches!(delivery.outcome, Outcome::Completed { id, output: Some(output) }
        if id == "r1" && output == crate::local::agent::blob_id(b"fixture text"))
    );
    for incomplete in [
        String::new(),
        "data: [DONE]\n\n".into(),
        format!("{first}\n\n"),
        format!("{first}\n\n{last}\n\n"),
    ] {
        assert!(matches!(stream(&incomplete).outcome, Outcome::Unknown));
    }
    let reidentified = packet(MODEL_A, "r2", "", "\"stop\"");
    assert!(matches!(
        stream(&format!("{first}\n\n{reidentified}\n\ndata: [DONE]\n\n")).outcome,
        Outcome::Unknown
    ));
    let mismatched = packet(MODEL_B, "r1", "", "\"stop\"");
    assert!(matches!(
        stream(&format!("{first}\n\n{mismatched}\n\ndata: [DONE]\n\n")).outcome,
        Outcome::Conflict { completed: true }
    ));
    let date = httpdate::fmt_http_date(clock + Duration::from_secs(77));
    for (status, header, expected) in [
        (429, "Retry-After: 30\r\n".into(), 130),
        (503, format!("Retry-After: {date}\r\n"), 177),
    ] {
        let delivery = check_response(
            response(status, "application/json", &header, "{}").as_bytes(),
            &task,
            &key,
            clock,
        );
        assert!(matches!(delivery.outcome, Outcome::Retry(Some(seconds)) if seconds == expected));
        assert!(delivery.response.is_none());
    }
    let partial = response(503, "text/event-stream", "", &first);
    assert!(matches!(
        check_response(partial.as_bytes(), &task, &key, clock).outcome,
        Outcome::AmbiguousOverload {
            resume_at: None,
            conflict: false
        }
    ));
}

#[test]
fn nonstream_model_conflict_and_length_do_not_produce_evidence() {
    let task = job("interactive", MODEL_A, "interactive", false);
    let key = Credential("dummy".into());
    let now = SystemTime::UNIX_EPOCH;
    for (model, reason) in [(MODEL_B, "stop"), (MODEL_A, "length")] {
        let body = format!(
            r#"{{"model":"{model}","id":"r1","choices":[{{"index":0,"message":{{"content":"fixture"}},"finish_reason":"{reason}"}}]}}"#
        );
        let reply = check_response(
            response(200, "application/json", "", &body).as_bytes(),
            &task,
            &key,
            now,
        );
        assert!(reply.response.is_none());
        assert!(matches!(
            (reason, reply.outcome),
            ("stop", Outcome::Conflict { completed: true }) | ("length", Outcome::Unfinished)
        ));
    }
}

#[test]
fn retry_deadline_survives_restart_at_fractional_response_time() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_millis(100_250);
    let task = job("fractional-retry", MODEL_A, "batch", false);
    let credential = Credential("dummy".into());
    for (header, expected) in [("5", 106), ("Thu, 01 Jan 1970 00:01:47 GMT", 107)] {
        let tree = TestTree::new();
        let root = tree.root();
        let reserve = |at| {
            Scheduler(&root).update(|state| reserve(state, &task, Role::Contributor, at, [0; 32]))
        };
        let key = reserve(100).unwrap();
        let raw = response(
            503,
            "application/json",
            &format!("Retry-After: {header}\r\n"),
            "{}",
        );
        let delivery = check_response(raw.as_bytes(), &task, &credential, now);
        Scheduler(&root)
            .update(|state| state.finish(&task, &key, delivery.outcome, now, 0, [0; 32]))
            .unwrap();
        assert_eq!(reserve(expected - 1), Err(Error::Capacity));
        assert_eq!(reserve(expected).unwrap(), key);
    }
}

#[test]
fn retry_refuses_partial_stream_after_a_heartbeat_with_generic_media() {
    let task = job("partial", MODEL_A, "batch", true);
    let key = Credential("dummy".into());
    let partial = ": heartbeat\n\ndata: {\"id\":\"partial\"}\n\n";
    let raw = response(
        503,
        "application/octet-stream",
        "Retry-After: 60\r\n",
        partial,
    );
    let delivery = check_response(raw.as_bytes(), &task, &key, at(100));
    assert!(!matches!(delivery.outcome, Outcome::Retry(_)));
}

#[test]
fn ambiguous_overload_parks_the_model_and_replays_only_with_its_key() {
    let task = job("partial", MODEL_A, "batch", true);
    let other = job("another", MODEL_A, "batch", false);
    let raw = response(503, "text/event-stream", "Retry-After: 60\r\n", "data: {");
    let delivery = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
    let tree = TestTree::new();
    let root = tree.root();
    let reserve = |task: &Job, now| {
        Scheduler(&root).update(|state| reserve(state, task, Role::Contributor, now, [0; 32]))
    };
    let key = reserve(&task, 100).unwrap();
    Scheduler(&root)
        .update(|state| state.finish(&task, &key, delivery.outcome, at(100), 0, [0; 32]))
        .unwrap();
    assert_eq!(reserve(&other, 101), Err(Error::Capacity));
    assert_eq!(reserve(&other, 159), Err(Error::Capacity));
    assert_eq!(reserve(&task, 160), Ok(key));
    assert!(reserve(&other, 160).is_ok());
}

#[test]
fn changed_model_and_id_suspend_the_model_across_restart() {
    let task = job("conflicting", MODEL_A, "interactive", true);
    let another = job("new", MODEL_A, "interactive", false);
    let tree = TestTree::new();
    let root = tree.root();
    let reserve = |task: &Job, now| {
        Scheduler(&root).update(|state| reserve(state, task, Role::Contributor, now, [0; 32]))
    };
    let key = reserve(&task, 100).unwrap();
    let first = serde_json::json!({"model": MODEL_A, "id": "r1", "choices": [{"index": 0, "delta": {"content": "first"}}]});
    let last = serde_json::json!({"model": MODEL_B, "id": "r2", "choices": [{"index": 0, "finish_reason": "stop"}]});
    let body = format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n");
    let raw = response(200, "text/event-stream", "", &body);
    let interrupted = super::check_response(
        raw.as_bytes(),
        &task,
        Some(&Credential("dummy".into())),
        at(100),
        false,
    );
    assert!(matches!(
        interrupted.outcome,
        Outcome::Conflict { completed: false }
    ));
    let delivery = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
    assert!(delivery.response.is_none());
    Scheduler(&root)
        .update(|state| {
            state.finish(&task, &key, delivery.outcome, at(100), 0, [0; 32])?;
            state.confirm_cancel(&task.run, &key)
        })
        .unwrap();
    assert_eq!(reserve(&another, 1000), Err(Error::Capacity));
}

#[test]
fn requests_without_a_key_file_send_no_authorization() {
    let task = job("interactive", MODEL_A, "interactive", false);
    let reply = fake_endpoint(
        &task,
        &route(None, &[]),
        &response(503, "application/json", "", "{}"),
        |headers, _| {
            assert!(!headers.to_ascii_lowercase().contains("authorization"));
            assert!(headers.contains("Content-Type: application/json\r\n"));
        },
    );
    assert!(matches!(reply.outcome, Outcome::Retry(None)));
}

#[test]
fn a_reply_holding_the_key_in_any_decoded_form_is_refused() {
    let key = Credential("dummy-key".into());
    // "\u0064" decodes to "d": the raw text never holds the key.
    let escaped = r"\u0064ummy-key";
    let reply = |id: &str, content: &str, extra: &str| {
        format!(
            r#"{{"model":"{MODEL_A}","id":"{id}","choices":[{{"index":0,"message":{{"content":"{content}"}},"finish_reason":"stop"}}]{extra}}}"#
        )
    };
    let task = job("leak", MODEL_A, "batch", false);
    let check = |body: &str| {
        check_response(
            response(200, "application/json", "", body).as_bytes(),
            &task,
            &key,
            at(100),
        )
    };
    for content in [
        "fixture",
        r#"{\"rationale\":\"line\\none \\u0041\"}"#,
        r"trailing \\",
    ] {
        let clean = check(&reply("r1", content, ""));
        assert!(
            matches!(clean.outcome, Outcome::Completed { .. }),
            "{content}"
        );
        assert!(clean.response.is_some());
    }
    for body in [
        reply("r1", "fixture", ",\"note\":\"dummy-key\""),
        reply(escaped, "fixture", ""),
        reply("r1", escaped, ""),
        reply(
            "r1",
            "fixture",
            &format!(",\"note\":\"{escaped}\",\"note\":\"x\""),
        ),
        reply("r1", "fixture", &format!(",\"{escaped}\":1")),
        reply("r1", "fixture", ",\"parts\":[\"dummy\",\"-key\"]"),
        // JSON written inside the answer, as a plan is: its reader decodes
        // the inner escapes once more, or twice for doubled ones.
        reply("r1", r#"{\"rationale\":\"\\u0064ummy-key\"}"#, ""),
        reply("r1", r#"{\"rationale\":\"\\\\u0064ummy\\\\u002dkey\"}"#, ""),
        reply("r1", "fixture", ",\"dummy\":\"-key\""),
    ] {
        let delivery = check(&body);
        assert!(delivery.response.is_none(), "{body}");
        assert!(matches!(delivery.outcome, Outcome::Unknown), "{body}");
    }
    let task = job("leak-stream", MODEL_A, "batch", true);
    let packet = |id: &str, text: &str, finish: &str| {
        format!(
            r#"data: {{"id":"{id}","model":"{MODEL_A}","choices":[{{"index":0,"delta":{{"content":"{text}"}},"finish_reason":{finish}}}]}}"#
        )
    };
    let stream = |first: &str, last: &str| {
        check_response(
            response(
                200,
                "text/event-stream",
                "",
                &format!("{first}\n\n{last}\n\ndata: [DONE]\n\n"),
            )
            .as_bytes(),
            &task,
            &key,
            at(100),
        )
    };
    let clean = stream(
        &packet("r1", "fixture", "null"),
        &packet("r1", " text", "\"stop\""),
    );
    assert!(matches!(clean.outcome, Outcome::Completed { .. }));
    for (first, last) in [
        (
            packet("r1", "dummy", "null"),
            packet("r1", "-key", "\"stop\""),
        ),
        (packet("r1", escaped, "null"), packet("r1", ".", "\"stop\"")),
        (
            packet(escaped, "a", "null"),
            packet(escaped, "b", "\"stop\""),
        ),
    ] {
        let delivery = stream(&first, &last);
        assert!(delivery.response.is_none(), "{first}");
        assert!(matches!(delivery.outcome, Outcome::Unknown), "{first}");
    }
}

/// A complete reply without a finished answer is unfinished, in JSON and
/// in streams: a finish reason other than stop, or no text. A client error
/// status is final.
#[test]
fn replies_without_a_finished_answer_are_unfinished() {
    let key = Credential("dummy".into());
    for stream in [false, true] {
        let task = job("unfinished", MODEL_A, "interactive", stream);
        for (reason, text) in [("length", "partial"), ("content_filter", ""), ("stop", "")] {
            let content = serde_json::json!({ "content": text });
            let choice = if stream {
                serde_json::json!({"index": 0, "finish_reason": reason, "delta": content})
            } else {
                serde_json::json!({"index": 0, "finish_reason": reason, "message": content})
            };
            let packet = serde_json::json!({"model": MODEL_A, "id": "r1", "choices": [choice]});
            let (media, body) = if stream {
                (
                    "text/event-stream",
                    format!("data: {packet}\n\ndata: [DONE]\n\n"),
                )
            } else {
                ("application/json", packet.to_string())
            };
            let reply = check_response(
                response(200, media, "", &body).as_bytes(),
                &task,
                &key,
                at(1),
            );
            assert!(reply.response.is_none());
            assert!(
                matches!(reply.outcome, Outcome::Unfinished),
                "{reason} stream={stream}"
            );
        }
        let refused = check_response(
            response(400, "application/json", "", "{}").as_bytes(),
            &task,
            &key,
            at(1),
        );
        assert!(matches!(refused.outcome, Outcome::Failed));
    }
}

/// A reply cut at max_tokens records nothing at its step: the identical
/// request is admitted again, under a new idempotency key.
#[test]
fn a_length_reply_admits_the_identical_request_again() {
    let tree = TestTree::new();
    let config = tree.root();
    let task = job("length", MODEL_A, "interactive", false);
    let admit =
        || Scheduler(&config).update(|s| reserve(s, &task, Role::Contributor, 100, [1; 32]));
    let first = admit().unwrap();
    let body = serde_json::json!({"model": MODEL_A, "id": "r1", "choices": [
        {"index": 0, "message": {"content": "partial"}, "finish_reason": "length"}]});
    let reply = check_response(
        response(200, "application/json", "", &body.to_string()).as_bytes(),
        &task,
        &Credential("dummy".into()),
        at(100),
    );
    assert!(reply.response.is_none());
    Scheduler(&config)
        .settle(|s| s.finish(&task, &first, reply.outcome, at(100), 0, [0; 32]))
        .unwrap();
    let again = admit();
    assert!(
        again.as_ref().is_ok_and(|key| *key != first),
        "the identical request after a length reply: {again:?}"
    );
}

#[test]
fn text_only_client_refuses_tool_call_finish_in_json_and_streams() {
    for stream in [false, true] {
        let task = job("tools", MODEL_A, "interactive", stream);
        let choice = if stream {
            serde_json::json!({"index": 0, "finish_reason": "tool_calls", "delta": {}})
        } else {
            serde_json::json!({"index": 0, "finish_reason": "tool_calls", "message": {}})
        };
        let packet = serde_json::json!({"model": MODEL_A, "id": "r1", "choices": [choice]});
        let (media, body) = if stream {
            (
                "text/event-stream",
                format!("data: {packet}\n\ndata: [DONE]\n\n"),
            )
        } else {
            ("application/json", packet.to_string())
        };
        let raw = response(200, media, "", &body);
        let reply = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
        assert!(matches!(reply.outcome, Outcome::Failed), "stream={stream}");
        assert!(reply.response.is_none());
    }
}

#[test]
fn conflicting_model_with_incomplete_choice_suspends_the_model() {
    for stream in [false, true] {
        let tree = TestTree::new();
        let config = tree.root();
        let task = job("response", MODEL_A, "interactive", stream);
        let other = job("next", MODEL_A, "interactive", stream);
        let reserve = |job: &Job, t| {
            Scheduler(&config).update(|s| reserve(s, job, Role::Contributor, t, [0; 32]))
        };
        let key = reserve(&task, 100).unwrap();
        let packet = serde_json::json!({"model":MODEL_B,"id":"r1","choices":[{"finish_reason":"stop","message":{"content":"sample"}}]});
        let raw = if stream {
            response(
                200,
                "text/event-stream",
                "",
                &format!("data: {packet}\n\ndata: [DONE]\n\n"),
            )
        } else {
            response(200, "application/json", "", &packet.to_string())
        };
        let delivery = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
        assert!(delivery.response.is_none());
        if stream {
            assert!(matches!(
                delivery.outcome,
                Outcome::Conflict { completed: false }
            ));
        } else {
            assert!(matches!(
                delivery.outcome,
                Outcome::Conflict { completed: true }
            ));
        }
        Scheduler(&config)
            .settle(|s| s.finish(&task, &key, delivery.outcome, at(100), 0, [0; 32]))
            .unwrap();
        if stream {
            Scheduler(&config)
                .settle(|s| s.confirm_cancel(&task.run, &key))
                .unwrap();
        }
        assert_eq!(reserve(&other, 101), Err(Error::Capacity));
    }
}

// Synthetic local replies. No external service or key files.
fn rev_c97c_response(body: &str, stream: bool, code: u16) -> (String, bool, bool) {
    let tree = TestTree::new();
    let config = tree.root();
    let task = job("response", MODEL_A, "interactive", stream);
    let reserve = |name, t| {
        Scheduler(&config).update(|s| {
            reserve(
                s,
                &job(name, MODEL_A, "interactive", stream),
                Role::Contributor,
                t,
                [1; 32],
            )
        })
    };
    let key = reserve("response", 100).unwrap();
    let raw = response(
        code,
        if stream {
            "text/event-stream"
        } else {
            "application/json"
        },
        "",
        body,
    );
    let d = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
    let outcome = match d.outcome {
        Outcome::Completed { .. } => "Completed",
        Outcome::Unknown => "Unknown",
        Outcome::Failed => "Failed",
        Outcome::Unfinished => "Unfinished",
        Outcome::Conflict { .. } => "Conflict",
        Outcome::AmbiguousOverload { conflict: true, .. } => "AmbiguousConflict",
        Outcome::AmbiguousOverload { .. } => "Ambiguous",
        _ => "other",
    };
    Scheduler(&config)
        .settle(|s| s.finish(&task, &key, d.outcome, at(100), 0, [0; 32]))
        .unwrap();
    let _ = Scheduler(&config).settle(|s| s.confirm_cancel(&task.run, &key));
    let next = reserve("next", 800).is_ok();
    eprintln!(
        "code={code} stream={stream} result={outcome} returned={} next={next}",
        d.response.is_some()
    );
    (outcome.into(), d.response.is_some(), next)
}
#[test]
fn rev_c97c_sse_sequence() {
    // The full struct decoder accepts a positional sequence too.
    let packet = serde_json::json!(["r1",MODEL_B,[{"index":0,"finish_reason":"stop","delta":{"content":"sample"},"message":{"content":"sample"}}]]);
    assert_eq!(
        rev_c97c_response(&packet.to_string(), false, 200),
        ("Conflict".into(), false, false)
    );
    let r = rev_c97c_response(&format!("data: {packet}\n\ndata: [DONE]\n\n"), true, 200);
    assert_eq!(r, ("Conflict".into(), false, false));
}
#[test]
fn rev_c97c_sse_later_model() {
    let first =
        serde_json::json!({"model":MODEL_A,"id":"r1","choices":[{"delta":{"content":"a"}}]});
    let last = serde_json::json!({"model":MODEL_B,"id":"r1","choices":[{"index":0,"finish_reason":"stop","delta":{"content":"b"}}]});
    let r = rev_c97c_response(
        &format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n"),
        true,
        200,
    );
    assert_eq!(r, ("Conflict".into(), false, false));
}
#[test]
fn rev_c97c_duplicate_model() {
    let p = format!(r#"{{"model":"{MODEL_B}","model":"{MODEL_A}","choices":[{{}}]}}"#);
    let j = rev_c97c_response(&p, false, 200);
    let s = rev_c97c_response(&format!("data: {p}\n\ndata: [DONE]\n\n"), true, 200);
    assert!(!j.2 && !s.2);
}
#[test]
fn rev_c97c_wrong_model_unindexed() {
    let p = serde_json::json!({"model":MODEL_B,"id":"r1","choices":[{"finish_reason":"stop","message":{"content":"sample"}}]});
    for code in [200, 429, 503] {
        let j = rev_c97c_response(&p.to_string(), false, code);
        let s = rev_c97c_response(&format!("data: {p}\n\ndata: [DONE]\n\n"), true, code);
        assert!(!j.1 && !s.1 && !j.2 && !s.2);
    }
}

#[test]
fn invalid_stream_text_does_not_hide_a_complete_event() {
    let packet = serde_json::json!({
        "id": "r1", "model": MODEL_B, "choices": [{"index": 0, "finish_reason": "stop"}],
    });
    let task = job("invalid-text", MODEL_A, "interactive", true);
    for ending in ["\n", "\r\n", "\r"] {
        let mut raw = response(200, "text/event-stream", "", "").into_bytes();
        raw.extend_from_slice(b"data: \xff");
        raw.extend_from_slice(
            format!("{ending}{ending}data: {packet}{ending}{ending}data: [DONE]{ending}{ending}",)
                .as_bytes(),
        );
        let reply = check_response(&raw, &task, &Credential("dummy".into()), at(100));
        assert!(matches!(
            reply.outcome,
            Outcome::Conflict { completed: false }
        ));
        assert!(reply.response.is_none());
    }
}

#[test]
fn outgoing_chat_body_counts_its_serialized_bytes() {
    let mut task = job("body", MODEL_A, "interactive", false);
    let mut chat = serde_json::to_value(&task.chat).unwrap();
    chat["messages"][0]["content"] = serde_json::Value::String(String::new());
    let overhead = serde_json::to_vec(&chat).unwrap().len();
    for size in [
        MAX_BYTES as usize - 1,
        MAX_BYTES as usize,
        MAX_BYTES as usize + 1,
    ] {
        chat["messages"][0]["content"] = serde_json::Value::String("x".repeat(size - overhead));
        task.chat = serde_json::from_value(chat.take()).unwrap();
        if size as u64 <= MAX_BYTES {
            assert_eq!(payload(&task).unwrap().len(), size);
        } else {
            assert!(matches!(payload(&task), Err(Error::OutputTooLarge)));
        }
        chat = serde_json::to_value(&task.chat).unwrap();
    }
}

/// A key file stays private, outside the approved roots and in place.
#[cfg(unix)]
#[test]
fn key_files_are_private_single_files_outside_the_approved_roots() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    let tree = TestTree::new();
    let mkdir = |path: &std::path::Path, mode| {
        std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
    };
    let data = tree.0.join("data");
    let keys = tree.0.join("keys");
    mkdir(&data, 0o700);
    // The folder may be readable by others; the file may not.
    mkdir(&keys, 0o755);
    let data_root = Root::test_approved(&data);
    let key = keys.join("model-key");
    let load = |path: &std::path::Path| Credential::load(path, &[&data_root]).map(|key| key.0);
    assert_eq!(load(&key), Err(Error::Credential));
    put(&Root::test_approved(&keys), "model-key", b"private-key\n");
    assert_eq!(load(&key).unwrap(), "private-key");

    for mode in [0o640, 0o604, 0o400, 0o700] {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(load(&key), Err(Error::Credential), "{mode:o}");
    }
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

    let alias = keys.join("key-alias");
    std::fs::hard_link(&key, &alias).unwrap();
    assert_eq!(load(&key), Err(Error::Credential));
    std::fs::remove_file(&alias).unwrap();
    symlink(&key, &alias).unwrap();
    assert_eq!(load(&alias), Err(Error::Credential));
    std::fs::remove_file(&alias).unwrap();

    // A key inside an approved root, at any depth, is refused.
    let inside = data.join("keys");
    mkdir(&inside, 0o700);
    for dir in [&data, &inside] {
        put(&Root::test_approved(dir), "model-key", b"private-key\n");
        assert_eq!(load(&dir.join("model-key")), Err(Error::Credential));
    }

    // Links above the folder are resolved once; the folder is then opened
    // without them.
    let linked = tree.0.join("linked");
    symlink(&keys, &linked).unwrap();
    assert_eq!(load(&linked.join("model-key")).unwrap(), "private-key");
    assert_eq!(
        load(std::path::Path::new("model-key")),
        Err(Error::Credential)
    );
}

#[test]
fn win_agent_private_delivery() {
    let tree = TestTree::new();
    let dir = tree.root();
    for size in [0, 1, 4095, 4096, 4097] {
        let name = "model-key";
        put(&dir, name, &vec![b'k'; size]);
        let actual = Credential::read(&dir, name);
        if (1..=4096).contains(&size) {
            assert_eq!(actual.unwrap().0.len(), size);
        } else {
            assert!(matches!(actual, Err(Error::Credential)));
        }
        crate::local::agent::storage::remove_file(&dir, name).unwrap();
    }
    for bad in [b"\r\n".as_slice(), b"x\nheader = \"bad\"", b"\xff"] {
        let name = "other-key";
        put(&dir, name, bad);
        assert!(matches!(
            Credential::read(&dir, name),
            Err(Error::Credential)
        ));
        crate::local::agent::storage::remove_file(&dir, name).unwrap();
    }
    for len in [MAX_BYTES - 1, MAX_BYTES, MAX_BYTES + 1] {
        let (response, status) = read_response(std::io::repeat(b'x').take(len));
        assert_eq!(response.len() as u64, len.min(MAX_BYTES));
        assert_eq!(
            status,
            if len <= MAX_BYTES {
                Ok(())
            } else {
                Err(Error::OutputTooLarge)
            }
        );
    }

    let job = job("native-private-delivery", MODEL_A, "interactive", false);
    let key = Credential("synthetic-key".to_string());
    let prefix = br#"{"messages":[{"content":"line 1\n\r\n\u0080@"#;
    let suffix = br#""}]}"#;
    let mut body = Vec::new();
    body.extend_from_slice(prefix);
    body.resize(MAX_BYTES as usize - suffix.len(), b'x');
    body.extend_from_slice(suffix);

    let mut config = Vec::new();
    let route = route(Some(&key), &[]);
    write_request(&mut config, &job, &body, &route, "request-id", true).unwrap();
    let boundary = config.len() - body.len();
    let options = std::str::from_utf8(&config[..boundary]).unwrap();
    assert!(options.contains("Authorization: Bearer synthetic-key"));
    assert!(options.ends_with("data-binary = \"@-\"\n"));
    assert_eq!(&config[boundary..], &body);

    #[cfg(windows)]
    windows::tests::check_native(&tree.0, &job, &body, &route);
}

/// A connection the local model server refuses sends no request byte: the
/// request is unsent, so it frees its place under a list-wide limit and
/// the other model is admitted as soon as the server answers again.
#[cfg(unix)]
#[test]
fn a_refused_connection_is_unsent_and_frees_the_list_wide_place() {
    let mut value = list();
    // Nothing listens on this loopback port, so the connection is refused.
    value["endpoint"] = "http://127.0.0.1:1/v1/chat/completions".into();
    value["max_in_flight"] = 1.into();
    let models = models(&value);
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = crate::local::agent::tests::Holders::default();
    let first = job("first", MODEL_A, "batch", false);
    let second = job("second", MODEL_B, "batch", false);
    let admit = |task: &Job| {
        holders.keep(&config, |holder| {
            crate::local::agent::reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Contributor,
                models.model(&task.chat.model).unwrap(),
                models.max_in_flight(),
                [7; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let key = admit(&first).unwrap();
    let body = payload(&first).unwrap();
    let route = Route::new(&models, models.model(MODEL_A).unwrap(), None);
    let sender = Scheduler(&config).hold().unwrap();
    let delivery = Client.send(&first, &body, &route, &key, &sender, |_| false);
    assert!(matches!(delivery.outcome, Outcome::Unsent));
    assert!(delivery.response.is_none());
    Scheduler(&config)
        .settle(|state| state.finish(&first, &key, delivery.outcome, at(100), 0, [0; 32]))
        .unwrap();
    let other = admit(&second).unwrap();
    Scheduler(&config)
        .settle(|state| state.finish(&second, &other, Outcome::Unsent, at(100), 0, [0; 32]))
        .unwrap();
    // The unsent request is asked again with its own key.
    assert_eq!(admit(&first).unwrap(), key);
}

/// The transport child keeps a duplicate of its caller's locked holder
/// descriptor: when only the `nacre agent` process ends with the transfer
/// still running, its place stays held until curl has ended too.
#[cfg(unix)]
#[test]
fn the_transport_child_keeps_the_place_after_its_caller_ends() {
    let mut value = list();
    // curl waits here for its configuration and never connects; nothing
    // listens on this loopback port anyway.
    value["endpoint"] = "http://127.0.0.1:1/v1/chat/completions".into();
    value["max_in_flight"] = 1.into();
    let models = models(&value);
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let first = job("first", MODEL_A, "batch", false);
    let second = job("second", MODEL_B, "batch", false);
    let admit = |task: &Job, holder: &Holder| {
        crate::local::agent::reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Contributor,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [8; 32],
            holder,
            || Ok(100),
        )
    };
    let caller = Scheduler(&config).hold().unwrap();
    let key = admit(&first, &caller).unwrap();
    let mut curl = command(models.endpoint(), 30, &caller)
        .unwrap()
        .spawn()
        .unwrap();
    drop(caller);
    let next = Scheduler(&config).hold().unwrap();
    assert_eq!(admit(&second, &next), Err(Error::Capacity));
    curl.kill().unwrap();
    curl.wait().unwrap();
    let other = admit(&second, &next).unwrap();
    Scheduler(&config)
        .settle(|state| state.finish(&second, &other, Outcome::Unsent, at(100), 0, [0; 32]))
        .unwrap();
    // The request curl may have carried continues only under its key.
    assert_eq!(admit(&first, &next).unwrap(), key);
}

/// A response over the reader's bound, which counts the HTTP head as well
/// as the body, or one curl refused under `--max-filesize`, is refused as
/// too large and ends its run: the same request is not asked again. A
/// changed model it names still suspends that model.
#[test]
fn an_oversized_response_is_refused_as_too_large_and_never_retried() {
    use crate::local::agent::{Failure, refusal, tests::every_role};

    let task = job("oversized", MODEL_A, "batch", false);
    let body = payload(&task).unwrap();
    let route = route(None, &[]);
    let exchange = |raw: &[u8], exit: u32| {
        delivery(
            exchange_pipes(std::io::sink(), raw, &task, &body, &route, "key", |_| {
                Ok(Some(exit))
            }),
            &task,
            None,
        )
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let mut over = head.as_bytes().to_vec();
    // The body alone is under the bound; with its head it is not. Reading
    // stops there, and curl then fails to write the rest.
    over.resize(head.len() + MAX_BYTES as usize - 16, b' ');
    let stream_head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
    let mut changed = stream_head.as_bytes().to_vec();
    changed.extend_from_slice(
        br#"data: {"id":"r","model":"changed-model","choices":[{"index":0,"delta":{"content":"x"}}]}"#,
    );
    changed.extend_from_slice(b"\n\n");
    changed.resize(MAX_BYTES as usize + 64, b'x');
    for (name, delivered, conflict) in [
        ("over the reader's bound", exchange(&over, 23), false),
        (
            "refused by curl",
            exchange(head.as_bytes(), FILESIZE_EXCEEDED),
            false,
        ),
        ("naming another model", exchange(&changed, 23), true),
    ] {
        assert!(delivered.response.is_none(), "{name}");
        assert_eq!(delivered.refusal, Some(Error::OutputTooLarge), "{name}");
        assert!(matches!(
            Failure::from(refusal(&delivered.outcome, delivered.refusal)),
            Failure::OutputTooLarge
        ));
        let models = every_role(&[(MODEL_A, 8)]);
        let model = models.model(MODEL_A).unwrap();
        let mut state = crate::local::agent::scheduler::State::default();
        let key = reserve(&mut state, &task, Role::Teacher, 100, [1; 32]).unwrap();
        if conflict {
            assert!(
                matches!(delivered.outcome, Outcome::Conflict { completed: true }),
                "{name}"
            );
        } else {
            assert!(matches!(delivered.outcome, Outcome::Failed), "{name}");
        }
        state
            .finish(&task, &key, delivered.outcome, at(100), 0, [0; 32])
            .unwrap();
        // A suspended model refuses before the ended run would.
        assert_eq!(
            reserve(&mut state, &task, Role::Teacher, 100, [1; 32]),
            Err(if conflict {
                Error::Capacity
            } else {
                Error::Policy
            }),
            "{name}"
        );
        let other = job("other", MODEL_A, "batch", false);
        assert_eq!(
            state
                .reserve(&other, Role::Teacher, model, 100, [2; 32])
                .is_ok(),
            !conflict,
            "{name}"
        );
    }
}

/// Replies shaped like a teacher run: batches of six prompts at 2048 tokens,
/// answers at 4096 tokens with the reasoning text a service may return beside
/// the content, the same written with `\u` escapes, and the largest reply the
/// loop's own token bound allows. Each reaches the caller whole as the result
/// of `nacre --json agent teacher`. As generic text only the prompt batch
/// fits: an answer was refused as too large after its request completed.
#[test]
fn teacher_replies_of_a_full_run_print_whole() {
    use crate::failure::{Output, write_success_text};
    use crate::local::manifest::schema::JSON_BYTES;
    use std::ffi::OsString;

    fn completion(id: &str, content: &str, reasoning: &str) -> String {
        serde_json::json!({
            "id": id, "object": "chat.completion", "model": MODEL_A,
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": content, "reasoning_content": reasoning}}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 4096, "total_tokens": 4996},
        })
        .to_string()
    }
    let prompt = "My landlord wrote that the rent goes up next month, \"effective \
                  immediately\". Is that allowed, and what should I write back?\n";
    let prompts = serde_json::to_string(&vec![json_prompt(&prompt.repeat(3)); 6]).unwrap();
    let turn = r#"{"role": "assistant", "content": "First:\n1. Read the \"notice\" clause.\n2. Reply."}, "#;
    let conversation = turn.repeat(16_000 / turn.len());
    let code = "fn parse(line: &str) -> Result<u32, String> {\n    \
                line.trim().parse().map_err(|e| format!(\"bad {line:?}: {e}\"))\n}\n";
    let rust = format!("```rust\n{}```\n", code.repeat(24_000 / code.len()));
    let wide = "\u{1F600}".repeat(4096);
    // 1 MiB of quotes and backslashes, each escaped twice on the way out.
    let large = "\"\\".repeat(1 << 19);
    let cases = [
        ("prompts", completion("req-prompts", &prompts, "")),
        (
            "conversation",
            completion(
                "req-chat",
                &conversation,
                &"Weigh the notice period. ".repeat(320),
            ),
        ),
        (
            "rust",
            completion("req-rust", &rust, &"Check the borrows first. ".repeat(320)),
        ),
        (
            "escaped",
            completion("req-wide", &wide, &wide).replace('\u{1F600}', r"\ud83d\ude00"),
        ),
        ("large", completion("req-large", &large, &large)),
    ];
    let task = job("teacher-run", MODEL_A, "batch", false);
    let output = crate::local::agent::output(&["teacher", "--data", "/data"].map(OsString::from));
    for (name, body) in cases {
        let delivery = fake_endpoint(
            &task,
            &route(None, &[]),
            &response(200, "application/json", "", &body),
            |_, _| {},
        );
        assert!(
            matches!(delivery.outcome, Outcome::Completed { .. }),
            "{name}"
        );
        let reply = delivery.response.unwrap();
        assert_eq!(reply, body);
        let mut printed = Vec::new();
        let written = write_success_text(&mut printed, &reply, output);
        assert!(
            written.is_ok(),
            "{name}: a reply of {} bytes is refused: {:?}",
            reply.len(),
            written.map_err(|error| error.kind())
        );
        assert!(printed.len() <= JSON_BYTES);
        let envelope: serde_json::Value = serde_json::from_slice(&printed).unwrap();
        assert_eq!(envelope["ok"], true);
        assert_eq!(envelope["data"]["text"], reply.as_str());
        let generic = write_success_text(&mut Vec::new(), &reply, Output::Text);
        assert_eq!(
            generic.is_ok(),
            name == "prompts",
            "{name}: {} bytes",
            reply.len()
        );
    }
}

fn json_prompt(text: &str) -> serde_json::Value {
    serde_json::json!({ "prompt": text })
}
