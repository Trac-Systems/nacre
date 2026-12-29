use std::{
    io::{BufRead, BufReader, Read, Write},
    time::{Duration, SystemTime},
};

use super::*;
use crate::local::{
    agent::tests::TestTree,
    agent::{
        policy::{Lane, Role},
        scheduler::Scheduler,
        tests::{DEEP, FLASH, RORO, at, capacity, job, put},
    },
};

fn check_response(raw: &[u8], job: &Job, key: &Credential, now: SystemTime) -> Delivery {
    super::check_response(raw, job, key, now, true)
}

fn response(status: u16, media: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

fn fake_endpoint(
    job: &Job,
    key: &Credential,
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
        for header in request_headers(job, key, "test-idempotency") {
            write!(client, "{header}\r\n").unwrap();
        }
        write!(client, "Content-Length: {}\r\n\r\n", payload.len()).unwrap();
        client.write_all(&payload).unwrap();
        let raw = crate::local::agent::read_bounded(client).unwrap();
        server.join().unwrap();
        check_response(&raw, job, key, SystemTime::UNIX_EPOCH)
    })
}

#[test]
fn uses_only_the_selected_runtime_key_and_batch_admission_header() {
    let tree = TestTree::new();
    let dir = tree.root();
    put(&dir, Role::Contributor.credential(), b"dummy-contributor\n");
    assert!(matches!(
        Credential::read(&dir, Role::Teacher),
        Err(Error::Credential)
    ));
    put(&dir, Role::Teacher.credential(), b"dummy-teacher\r\n");
    let teacher = Credential::read(&dir, Role::Teacher).unwrap();
    let contributor = Credential::read(&dir, Role::Contributor).unwrap();
    assert_eq!(contributor.0, "dummy-contributor");

    let task = job("teacher", DEEP, "batch", false);
    let input = br#"{"messages":[{"content":"line 1\nurl = \"https://example.test\""}]}"#;
    let mut config = Vec::new();
    write_config(&mut config, &task, input, &teacher, "test-idempotency").unwrap();
    let config = String::from_utf8(config).unwrap();
    assert_eq!(config.lines().count(), if cfg!(windows) { 8 } else { 7 });
    assert!(config.contains("header = \"Authorization: Bearer dummy-teacher\""));
    assert!(config.lines().nth(6).unwrap().starts_with("data-binary = "));
    let escaped_model = DEEP.replace('/', r"\/");
    let response_body = format!(
        r#"{{"model":"{escaped_model}","id":"r1","choices":[{{"index":0,"message":{{"content":"synthetic output"}},"finish_reason":"stop"}}]}}"#
    );
    let reply = fake_endpoint(
        &task,
        &teacher,
        &response(200, "application/json", "", &response_body),
        |header, body| {
            assert!(header.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            assert!(header.contains("Authorization: Bearer dummy-teacher\r\n"));
            assert!(header.contains("Idempotency-Key: test-idempotency\r\n"));
            assert!(header.contains("X-Mayhem-Max-Wait-Ms: 0\r\n"));
            assert!(!header.contains("dummy-contributor"));
            assert_eq!(body, serde_json::to_vec(&task.chat).unwrap());
            assert!(
                !body
                    .windows(b"dummy-teacher".len())
                    .any(|bytes| bytes == b"dummy-teacher")
            );
        },
    );
    assert!(matches!(reply.outcome, Outcome::Completed { ref id, .. } if id == "r1"));
    assert_eq!(reply.response.as_deref(), Some(response_body.as_str()));
}

#[test]
fn rejects_redirect_and_disables_forwarding_in_curl() {
    let task = job("interactive", FLASH, "interactive", false);
    let reply = fake_endpoint(
        &task,
        &Credential("dummy".into()),
        &response(307, "application/json", "Location: /relay\r\n", "{}"),
        |header, _| assert!(header.contains("X-Mayhem-Max-Wait-Ms: 0")),
    );
    assert!(matches!(reply.outcome, Outcome::Failed));
    assert!(reply.response.is_none());
    let size = MAX_BYTES.to_string();
    let args = curl_args("30", &size);
    assert_eq!(args[0], "--disable");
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
    let task = job("stream", FLASH, "interactive", true);
    let key = Credential("dummy".into());
    let clock = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
    let first = packet(FLASH, "r1", "fixture", "null");
    let last = packet(FLASH, "r1", " text", "\"stop\"");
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
    let reidentified = packet(FLASH, "r2", "", "\"stop\"");
    assert!(matches!(
        stream(&format!("{first}\n\n{reidentified}\n\ndata: [DONE]\n\n")).outcome,
        Outcome::Unknown
    ));
    let mismatched = packet(DEEP, "r1", "", "\"stop\"");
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
    let task = job("interactive", FLASH, "interactive", false);
    let key = Credential("dummy".into());
    let now = SystemTime::UNIX_EPOCH;
    for (model, reason) in [(DEEP, "stop"), (FLASH, "length")] {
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
            reply.outcome,
            Outcome::Conflict { completed: true } | Outcome::Failed
        ));
    }
}

#[test]
fn retry_deadline_survives_restart_at_fractional_response_time() {
    use crate::local::agent::tests::KITANI;

    let now = SystemTime::UNIX_EPOCH + Duration::from_millis(100_250);
    let task = job("fractional-retry", KITANI, "batch", false);
    let credential = Credential("dummy".into());
    for (header, expected) in [("5", 106), ("Thu, 01 Jan 1970 00:01:47 GMT", 107)] {
        let tree = TestTree::new();
        let root = tree.root();
        let reserve = |at| {
            Scheduler(&root).update(|state| {
                state.reserve(
                    &task,
                    Role::Contributor,
                    Lane::Kitani,
                    &capacity(at, 1, 0),
                    at,
                    [0; 32],
                )
            })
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
    let task = job("partial", RORO, "batch", true);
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
fn ambiguous_overload_parks_the_lane_without_releasing_its_reservation() {
    let task = job("partial", RORO, "batch", true);
    let other = job("another", RORO, "batch", false);
    let raw = response(503, "text/event-stream", "Retry-After: 60\r\n", "data: {");
    let delivery = check_response(raw.as_bytes(), &task, &Credential("dummy".into()), at(100));
    let tree = TestTree::new();
    let root = tree.root();
    let reserve = |task: &Job, now| {
        Scheduler(&root).update(|state| {
            state.reserve(
                task,
                Role::Contributor,
                Lane::Rororova,
                &capacity(now, 2, 2),
                now,
                [0; 32],
            )
        })
    };
    let key = reserve(&task, 100).unwrap();
    Scheduler(&root)
        .update(|state| state.finish(&task, &key, delivery.outcome, at(100), 0, [0; 32]))
        .unwrap();
    assert_eq!(reserve(&other, 101), Err(Error::Capacity));
    assert_eq!(reserve(&other, 159), Err(Error::Capacity));
    assert_eq!(reserve(&task, 160), Err(Error::Policy));
    assert!(reserve(&other, 160).is_ok());
}

#[test]
fn changed_model_and_id_suspend_the_lane_across_restart() {
    let task = job("conflicting", FLASH, "interactive", true);
    let another = job("new", FLASH, "interactive", false);
    let tree = TestTree::new();
    let root = tree.root();
    let reserve = |task: &Job, now| {
        Scheduler(&root).update(|state| {
            state.reserve(
                task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(now, 1, 0),
                now,
                [0; 32],
            )
        })
    };
    let key = reserve(&task, 100).unwrap();
    let first = serde_json::json!({"model": FLASH, "id": "r1", "choices": [{"index": 0, "delta": {"content": "first"}}]});
    let last = serde_json::json!({"model": DEEP, "id": "r2", "choices": [{"index": 0, "finish_reason": "stop"}]});
    let body = format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n");
    let raw = response(200, "text/event-stream", "", &body);
    let interrupted = super::check_response(
        raw.as_bytes(),
        &task,
        &Credential("dummy".into()),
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
fn interactive_requests_also_require_immediate_provider_admission() {
    let task = job("interactive", FLASH, "interactive", false);
    let reply = fake_endpoint(
        &task,
        &Credential("dummy".into()),
        &response(503, "application/json", "", "{}"),
        |headers, _| assert!(headers.contains("X-Mayhem-Max-Wait-Ms: 0\r\n")),
    );
    assert!(matches!(reply.outcome, Outcome::Retry(None)));
}

#[test]
fn text_only_client_refuses_tool_call_finish_in_json_and_streams() {
    for stream in [false, true] {
        let task = job("tools", FLASH, "interactive", stream);
        let choice = if stream {
            serde_json::json!({"index": 0, "finish_reason": "tool_calls", "delta": {}})
        } else {
            serde_json::json!({"index": 0, "finish_reason": "tool_calls", "message": {}})
        };
        let packet = serde_json::json!({"model": FLASH, "id": "r1", "choices": [choice]});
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
fn conflicting_model_with_incomplete_choice_suspends_lane() {
    for stream in [false, true] {
        let tree = TestTree::new();
        let config = tree.root();
        let task = job("response", FLASH, "interactive", stream);
        let other = job("next", FLASH, "interactive", stream);
        let reserve = |job: &Job, t| {
            Scheduler(&config).update(|s| {
                s.reserve(
                    job,
                    Role::Contributor,
                    Lane::FlashNext,
                    &capacity(t, 1, 0),
                    t,
                    [0; 32],
                )
            })
        };
        let key = reserve(&task, 100).unwrap();
        let packet = serde_json::json!({"model":DEEP,"id":"r1","choices":[{"finish_reason":"stop","message":{"content":"sample"}}]});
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
    let task = job("response", FLASH, "interactive", stream);
    let reserve = |name, t| {
        Scheduler(&config).update(|s| {
            s.reserve(
                &job(name, FLASH, "interactive", stream),
                Role::Contributor,
                Lane::FlashNext,
                &capacity(t, 1, 0),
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
    let packet = serde_json::json!(["r1",DEEP,[{"index":0,"finish_reason":"stop","delta":{"content":"sample"},"message":{"content":"sample"}}]]);
    assert_eq!(
        rev_c97c_response(&packet.to_string(), false, 200),
        ("Conflict".into(), false, false)
    );
    let r = rev_c97c_response(&format!("data: {packet}\n\ndata: [DONE]\n\n"), true, 200);
    assert_eq!(r, ("Conflict".into(), false, false));
}
#[test]
fn rev_c97c_sse_later_model() {
    let first = serde_json::json!({"model":FLASH,"id":"r1","choices":[{"delta":{"content":"a"}}]});
    let last = serde_json::json!({"model":DEEP,"id":"r1","choices":[{"index":0,"finish_reason":"stop","delta":{"content":"b"}}]});
    let r = rev_c97c_response(
        &format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n"),
        true,
        200,
    );
    assert_eq!(r, ("Conflict".into(), false, false));
}
#[test]
fn rev_c97c_duplicate_model() {
    let p = format!(r#"{{"model":"{DEEP}","model":"{FLASH}","choices":[{{}}]}}"#);
    let j = rev_c97c_response(&p, false, 200);
    let s = rev_c97c_response(&format!("data: {p}\n\ndata: [DONE]\n\n"), true, 200);
    assert!(!j.2 && !s.2);
}
#[test]
fn rev_c97c_wrong_model_unindexed() {
    let p = serde_json::json!({"model":DEEP,"id":"r1","choices":[{"finish_reason":"stop","message":{"content":"sample"}}]});
    for code in [200, 429, 503] {
        let j = rev_c97c_response(&p.to_string(), false, code);
        let s = rev_c97c_response(&format!("data: {p}\n\ndata: [DONE]\n\n"), true, code);
        assert!(!j.1 && !s.1 && !j.2 && !s.2);
    }
}

#[test]
fn invalid_stream_text_does_not_hide_a_complete_event() {
    let packet = serde_json::json!({
        "id": "r1", "model": DEEP, "choices": [{"index": 0, "finish_reason": "stop"}],
    });
    let task = job("invalid-text", FLASH, "interactive", true);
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
    let mut task = job("body", FLASH, "interactive", false);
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

/// Only temporary folders stand in for the account home here.
#[cfg(unix)]
#[test]
fn credential_folder_is_private_in_the_given_home_and_apart_from_the_roots() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    let tree = TestTree::new();
    let mkdir = |path: &std::path::Path| {
        std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    };
    let home = tree.0.join("home");
    let account = home.join(ACCOUNT_DIRECTORY);
    let creds = account.join(CREDENTIAL_ROOT);
    let data = tree.0.join("data");
    let config = home.join(".nacre");
    for path in [&home, &data, &config] {
        mkdir(path);
    }
    let data_root = Root::test_approved(&data);
    let config_root = Root::test_approved(&config);
    let resolve = |approved: &[&Root], config: &Root| credential_root(&home, approved, config);
    assert!(matches!(
        resolve(&[&data_root], &config_root),
        Err(Error::Credential)
    ));
    mkdir(&account);
    assert!(matches!(
        resolve(&[&data_root], &config_root),
        Err(Error::Credential)
    ));
    mkdir(&creds);

    let dir = resolve(&[&data_root], &config_root).unwrap();
    assert_eq!(
        dir.identity().unwrap(),
        Root::test_approved(&creds).identity().unwrap()
    );
    put(&dir, Role::Teacher.credential(), b"private-teacher\n");
    assert_eq!(
        std::fs::read(creds.join(Role::Teacher.credential())).unwrap(),
        b"private-teacher\n"
    );
    assert_eq!(
        Credential::read(&dir, Role::Teacher).unwrap().0,
        "private-teacher"
    );

    let inner = creds.join("approved");
    mkdir(&inner);
    let home_root = Root::test_approved(&home);
    let account_root = Root::test_approved(&account);
    let inner_root = Root::test_approved(&inner);
    for (approved, config) in [
        // The account folder inside an approved root or the config root.
        (&home_root, &config_root),
        (&data_root, &home_root),
        // An approved root or the config root at or inside the account folder.
        (&account_root, &config_root),
        (&inner_root, &config_root),
        (&data_root, &account_root),
        (&data_root, &inner_root),
    ] {
        assert!(matches!(
            resolve(&[&data_root, approved], config),
            Err(Error::Credential)
        ));
    }

    for path in [&account, &creds] {
        for mode in [0o740, 0o704, 0o750, 0o705, 0o755] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                resolve(&[&data_root], &config_root),
                Err(Error::Credential)
            ));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let elsewhere = tree.0.join("elsewhere");
    mkdir(&elsewhere);
    std::fs::rename(&creds, elsewhere.join(CREDENTIAL_ROOT)).unwrap();
    symlink(elsewhere.join(CREDENTIAL_ROOT), &creds).unwrap();
    assert!(matches!(
        resolve(&[&data_root], &config_root),
        Err(Error::Credential)
    ));
    std::fs::remove_file(&creds).unwrap();
    std::fs::rename(elsewhere.join(CREDENTIAL_ROOT), &creds).unwrap();
    resolve(&[&data_root], &config_root).unwrap();
}

#[test]
fn win_agent_private_delivery() {
    let tree = TestTree::new();
    let dir = tree.root();
    for size in [0, 1, 4095, 4096, 4097] {
        let name = Role::Contributor.credential();
        put(&dir, name, &vec![b'k'; size]);
        let actual = Credential::read(&dir, Role::Contributor);
        if (1..=4096).contains(&size) {
            assert_eq!(actual.unwrap().0.len(), size);
        } else {
            assert!(matches!(actual, Err(Error::Credential)));
        }
        crate::local::agent::storage::remove_file(&dir, name).unwrap();
    }
    for bad in [b"\r\n".as_slice(), b"x\nheader = \"bad\"", b"\xff"] {
        let name = Role::Teacher.credential();
        put(&dir, name, bad);
        assert!(matches!(
            Credential::read(&dir, Role::Teacher),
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

    let job = job("native-private-delivery", FLASH, "interactive", false);
    let key = Credential("synthetic-key".to_string());
    let prefix = br#"{"messages":[{"content":"line 1\n\r\n\u0080@"#;
    let suffix = br#""}]}"#;
    let mut body = Vec::new();
    body.extend_from_slice(prefix);
    body.resize(MAX_BYTES as usize - suffix.len(), b'x');
    body.extend_from_slice(suffix);

    let mut config = Vec::new();
    write_request(&mut config, &job, &body, &key, "request-id", true).unwrap();
    let boundary = config.len() - body.len();
    let options = std::str::from_utf8(&config[..boundary]).unwrap();
    assert!(options.contains("Authorization: Bearer synthetic-key"));
    assert!(options.ends_with("data-binary = \"@-\"\n"));
    assert_eq!(&config[boundary..], &body);

    #[cfg(windows)]
    windows::tests::check_native(&tree.0, &job, &body, &key);
}
