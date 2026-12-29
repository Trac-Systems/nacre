use super::*;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const AT: &str = r#"{"network":1,"fork":0,"height":"0","block_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;

fn json(text: &str) -> Value {
    schema::decode(text, &Shape::compile("JSON").unwrap()).unwrap()
}

fn run(name: &str, raw: &str) -> Result<Value> {
    OperationCodec::new(name)?.decode_request(raw.as_bytes())
}

fn validate(raw: &str, shape: &str) -> Result<()> {
    schema::validate(raw, &Shape::compile(shape).unwrap())
}

#[test]
fn shared_dictionary_compiles_for_every_operation() {
    // Each operation name has one row. The list fits a single `[Label,256]` grant scope.
    let names: std::collections::BTreeSet<_> = OPERATIONS.iter().map(|row| row.name).collect();
    assert_eq!(names.len(), OPERATIONS.len());
    assert!(OPERATIONS.len() <= 256, "{} operations", OPERATIONS.len());
    for operation in OPERATIONS {
        Shape::request(operation).unwrap();
        Shape::response(Shape::result(operation).unwrap()).unwrap();
        if let Output::StoredCollection(item) = operation.output {
            Shape::page(item).unwrap();
        }
    }
}

#[test]
fn independent_byte_caps_include_the_whole_object_and_envelope() {
    let codec = OperationCodec::new("node/stop").unwrap();
    let mut request = vec![b' '; JSON_BYTES];
    request[0] = b'{';
    request[JSON_BYTES - 1] = b'}';
    assert_eq!(codec.decode_request(&request).unwrap(), json("{}"));
    request.push(b' ');
    assert_eq!(codec.decode_request(&request), Err(Code::TooLarge));
    assert_eq!(check_size(usize::MAX), Err(Code::TooLarge));

    let mut response = codec.encode_result(&json(r#"{"accepted":true}"#)).unwrap();
    assert_eq!(response.pop(), Some(b'}'));
    response.resize(JSON_BYTES - 1, b' ');
    response.push(b'}');
    assert!(codec.decode_response(&response).is_ok());
    response.push(b' ');
    assert_eq!(codec.decode_response(&response), Err(Code::TooLarge));

    // No operation currently has a valid immediate result of this size. Use
    // the declared open JSON object with the actual success envelope overhead.
    let frame_bytes = SUCCESS_PREFIX.len() + ENVELOPE_SUFFIX.len();
    let body_bytes = JSON_BYTES - frame_bytes - r#"{"text":""}"#.len();
    let shape = Shape::response(Shape::compile("JSON").unwrap()).unwrap();
    let body = Value::Object([("text".into(), Value::String("x".repeat(body_bytes)))].into());
    let write = |out: &mut dyn Write| write_value(out, &body, 1);
    let response = encode(write, SUCCESS_PREFIX, ENVELOPE_SUFFIX, &shape).unwrap();
    assert_eq!(response.len(), JSON_BYTES);

    let body = Value::Object([("text".into(), Value::String("x".repeat(body_bytes + 1)))].into());
    let write = |out: &mut dyn Write| write_value(out, &body, 1);
    assert_eq!(encoded_size(write, frame_bytes), Err(Code::TooLarge));
    assert_eq!(
        encode(write, SUCCESS_PREFIX, ENVELOPE_SUFFIX, &shape),
        Err(Code::TooLarge)
    );
}

#[test]
fn depth_limit_counts_objects_and_arrays_including_the_root() {
    let nested = |arrays: usize| {
        format!(
            r#"{{"deep":{}0{}}}"#,
            "[".repeat(arrays),
            "]".repeat(arrays)
        )
    };
    assert!(validate(&nested(31), "JSON").is_ok());
    assert_eq!(validate(&nested(32), "JSON"), Err(Code::TooLarge));

    let shape = Shape::response(Shape::compile("JSON").unwrap()).unwrap();
    for (arrays, expected) in [(30, Ok(())), (31, Err(Code::TooLarge))] {
        let response = format!(r#"{{"ok":true,"data":{}}}"#, nested(arrays));
        assert_eq!(schema::validate(&response, &shape), expected);
    }
}

#[test]
fn string_bounds_measure_decoded_utf8_bytes() {
    for (shape, max) in [("Label", 128), ("Text", 4096)] {
        let at_max = "é".repeat(max / 2);
        let escaped = r"\u00e9".repeat(max / 2);
        for text in [at_max, escaped] {
            assert!(validate(&format!(r#""{text}""#), shape).is_ok());
            assert_eq!(
                validate(&format!(r#""{text}x""#), shape),
                Err(Code::TooLarge)
            );
        }
        let emoji = r"\ud83d\ude00".repeat(max / 4);
        assert!(validate(&format!(r#""{emoji}""#), shape).is_ok());
        assert_eq!(
            validate(&format!(r#""{emoji}x""#), shape),
            Err(Code::TooLarge)
        );
    }
    assert_eq!(validate(r#""\ude00""#, "Text"), Err(Code::InvalidArgument));
    assert_eq!(validate(r#""\ud83dX""#, "Text"), Err(Code::InvalidArgument));
    assert_eq!(
        OperationCodec::new("node/stop")
            .unwrap()
            .decode_request(b"{\"\xff\":null}"),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn attachment_operation_count_is_limited_before_admission() {
    let codec = ControlCodec(&super::super::manifest::entries::CONTROLS[0]);
    for (count, expected) in [(255, Ok(())), (256, Ok(())), (257, Err(Code::TooLarge))] {
        let body = serde_json::json!({
            "principal": "operator", "client": "cli", "network": 7, "fork": 42,
            "operations": vec!["node/status"; count], "seconds": 1,
        });
        assert_eq!(
            codec.decode_request(body.to_string().as_bytes()).map(drop),
            expected,
            "{count} operations",
        );
    }
}

#[test]
fn http_status_and_typed_response_must_agree() {
    use crate::local::{client::Response, http::Reply};

    let codec = OperationCodec::new("node/status").unwrap();
    for (name, status) in [
        ("invalid-argument", 400),
        ("too-large", 413),
        ("unauthenticated", 401),
        ("permission-denied", 403),
        ("human-action-required", 403),
        ("insufficient-funds", 409),
        ("limit-exceeded", 409),
        ("wrong-branch", 409),
        ("stale-cursor", 409),
        ("stale-reference", 409),
        ("missing-data", 409),
        ("unverified", 409),
        ("unsupported", 409),
        ("busy", 409),
        ("not-found", 404),
        ("expired", 401),
        ("cancelled", 409),
        ("unavailable", 409),
        ("internal", 500),
    ] {
        let code = Code::parse(name).unwrap();
        let mut reply = Reply::error(code);
        assert_eq!(reply.status.as_u16(), status, "{name}");
        let envelope: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(envelope["error"]["code"], name);
        assert_eq!(envelope["error"]["deadline"], serde_json::Value::Null);

        reply.status = hyper::StatusCode::OK;
        let failure = Response::decode(reply, |raw| codec.decode_response(raw))
            .err()
            .unwrap();
        assert_eq!(failure.details().1, Code::Internal);
    }
}

#[test]
fn integer_boundaries_require_the_declared_width_and_canonical_spelling() {
    let cases: [(&str, &[&str], &[&str]); 4] = [
        (
            "U",
            &["0", "4294967295"],
            &["4294967296", "-1", "-0", "0e0", "1.0", "01", r#""0""#],
        ),
        (
            "N",
            &[r#""0""#, r#""18446744073709551615""#],
            &[
                r#""18446744073709551616""#,
                r#""-0""#,
                r#""00""#,
                r#""1e1""#,
                "1",
            ],
        ),
        (
            "A",
            &[r#""0""#, r#""340282366920938463463374607431768211455""#],
            &[
                r#""340282366920938463463374607431768211456""#,
                r#""-1""#,
                r#""+1""#,
                r#"" 1""#,
            ],
        ),
        (
            "i128",
            &[
                r#""0""#,
                r#""-170141183460469231731687303715884105728""#,
                r#""170141183460469231731687303715884105727""#,
            ],
            &[
                r#""-170141183460469231731687303715884105729""#,
                r#""170141183460469231731687303715884105728""#,
                r#""-0""#,
                r#""-01""#,
                r#""-1.0""#,
                r#""1E2""#,
            ],
        ),
    ];
    for (shape, valid, invalid) in cases {
        for token in valid {
            assert_eq!(validate(token, shape), Ok(()), "{shape} {token}");
        }
        for token in invalid {
            assert_eq!(
                validate(token, shape),
                Err(Code::InvalidArgument),
                "{shape} {token}"
            );
        }
    }
    for token in ["-0", "1e0", "0.0", "-2147483649", "4294967296"] {
        assert_eq!(
            validate(&format!(r#"{{"number":{token}}}"#), "JSON"),
            Err(Code::InvalidArgument)
        );
    }
    assert!(validate(r#"{"min":-2147483648,"max":4294967295}"#, "JSON").is_ok());
}

#[test]
fn duplicate_unknown_missing_and_trailing_fields_and_multiple_selectors_fail() {
    for raw in [
        r#"{"source":{"head":true,"height":"0"}}"#,
        r#"{"source":{"head":true,"head":true}}"#,
        r#"{"source":{"head":true,"he\u0061d":true}}"#,
        r#"{"source":{"head":false}}"#,
        r#"{"source":{}}"#,
        r#"{"source":{"height":0}}"#,
        r#"{"source":{"head":true},"s\u006furce":{"head":true}}"#,
        r#"{"source":{"head":true},"bad":null}"#,
        r#"{"source":{"head":true}} {}"#,
        r#"{"source":{"head":true},}"#,
        r#"{"bad":null}"#,
        r#"[]"#,
    ] {
        assert_eq!(run("chain/block", raw), Err(Code::InvalidArgument), "{raw}");
    }
    for raw in [
        r#"{"source":{"height":"0"}}"#,
        r#"{"source":{"he\u0061d":true}}"#,
    ] {
        assert!(run("chain/block", raw).is_ok(), "{raw}");
    }
    assert_eq!(
        validate(r#"{"a":1,"\u0061":2}"#, "JSON"),
        Err(Code::InvalidArgument)
    );
    assert!(validate(r#"{"a":1,"b":{"\u0061":2}}"#, "JSON").is_ok());
    assert_eq!(run("wallet/lock", "{}"), Err(Code::InvalidArgument));
    assert_eq!(run("/v1/node/status", "{}"), Err(Code::InvalidArgument));
    assert!(run("model/follow", r#"{"every":"1"}"#).is_ok());
    for raw in [
        r#"{"head":true,"gain":"1"}"#,
        r#"{"gain":"0"}"#,
        r#"{"head":false}"#,
        "{}",
    ] {
        assert_eq!(run("model/follow", raw), Err(Code::InvalidArgument));
    }
}

#[test]
fn nullable_and_optional_are_independent_and_refs_check_the_exact_type() {
    let check = format!(r#"{{"challenge":"{HASH}","genesis":"{HASH}","split":null,"at":{AT}}}"#);
    assert!(run("archive/check", &check).is_ok());
    assert_eq!(
        run("archive/check", &check.replace(r#""split":null,"#, "")),
        Err(Code::InvalidArgument)
    );

    assert!(run("node/sync", "{}").is_ok());
    assert_eq!(
        run("node/sync", r#"{"checkpoint":null}"#),
        Err(Code::InvalidArgument)
    );
    let checkpoint =
        format!(r#"{{"checkpoint":{{"id":"{HASH}","bytes":"0","type":"Checkpoint"}}}}"#);
    assert!(run("node/sync", &checkpoint).is_ok());
    assert_eq!(
        run(
            "node/sync",
            &checkpoint.replace("Checkpoint", "SnapshotIndex")
        ),
        Err(Code::InvalidArgument)
    );

    assert!(run("node/peers", r#"{"limit":1,"cursor":""}"#).is_ok());
    assert!(run("node/peers", r#"{"limit":100}"#).is_ok());
    for raw in [r#"{"limit":0}"#, r#"{"limit":101}"#, r#"{"cursor":null}"#] {
        assert_eq!(run("node/peers", raw), Err(Code::InvalidArgument));
    }
    let raw = format!(r#"{{"id":"{HASH}","offset":"0","length":1048576}}"#);
    assert!(run("jobs/read", &raw).is_ok());
    assert!(run("jobs/read", &raw.replace("1048576", "1")).is_ok());
    for len in ["0", "1048577"] {
        assert_eq!(
            run("jobs/read", &raw.replace("1048576", len)),
            Err(Code::InvalidArgument)
        );
    }
}

#[test]
fn hashes_base64_and_wire_check_canonical_bytes() {
    let check = |text: &str, shape: &str| validate(&format!(r#""{text}""#), shape);
    assert!(check(HASH, "H").is_ok());
    assert_eq!(check(&HASH.to_uppercase(), "H"), Err(Code::InvalidArgument));
    assert_eq!(check(&HASH[..63], "H"), Err(Code::InvalidArgument));

    for value in ["", "AA", "AAA", "-_8"] {
        assert!(check(value, "bytes<2>").is_ok());
    }
    for value in ["AA=", "AB", "AAB", "A", "+/8", "AA AA"] {
        assert!(check(value, "bytes<256>").is_err());
    }
    assert_eq!(check("AAAA", "bytes<2>"), Err(Code::TooLarge));

    assert!(check("AA", "Wire<Mode03>").is_ok());
    assert!(
        check(
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "Wire<Mode03>"
        )
        .is_ok()
    );
    for value in ["", "AQ", "AAA", "Ag", "AA=="] {
        assert!(check(value, "Wire<Mode03>").is_err());
    }
    assert!(check("AA", "Wire<Slice>").is_ok());
    assert!(check("AwFh", "Wire<Slice>").is_ok()); // Domain("a")
    assert_eq!(check("A4EAYQ", "Wire<Slice>"), Err(Code::InvalidArgument)); // non-minimal count
    assert_eq!(check("A2E", "Wire<Slice>"), Err(Code::InvalidArgument)); // missing name
    assert!(check("AA", "Wire<Proof>").is_ok()); // empty slot list at the framing layer
    assert!(check("EAMDAwMDAwMDAwMDAwMDAwM", "Wire<Proof>").is_ok()); // 16 Absent
    assert_eq!(check("EQ", "Wire<Proof>"), Err(Code::TooLarge)); // declares 17 slots

    for (owner, bytes) in [
        ("PublicKey", vec![0; 1985]),
        ("PublicKey", [vec![1], vec![0; 64]].concat()),
        ("PublicKey", [vec![2], vec![0; 33]].concat()),
        ("TabOpen", [vec![0; 56], vec![65, 1], vec![0; 64]].concat()),
        ("Key", [vec![65, 1], vec![0; 64]].concat()),
        ("Sig", [vec![174, 26], vec![0; 3374]].concat()),
    ] {
        let shape = format!("Wire<{owner}>");
        assert!(check(&base64(&bytes), &shape).is_ok(), "{owner}");
        assert!(
            check(&base64(&bytes[..bytes.len() - 1]), &shape).is_err(),
            "{owner}"
        );
        assert!(
            check(&base64(&[bytes, vec![0]].concat()), &shape).is_err(),
            "{owner}"
        );
    }

    let release = nacre_store::Release::new(
        1,
        0,
        [0; 32],
        nacre_store::Point {
            height: 0,
            model: [0; 32],
        },
    )
    .unwrap()
    .encode();
    assert!(check(&base64(&release), "Wire<Release>").is_ok());
    assert!(check(&base64(&release[..81]), "Wire<Release>").is_err());
    let mut bad = release;
    bad[0] ^= 0xff;
    assert_eq!(
        check(&base64(&bad), "Wire<Release>"),
        Err(Code::InvalidArgument)
    );
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        let indices = [
            a >> 2,
            ((a & 3) << 4) | (b >> 4),
            ((b & 15) << 2) | (c >> 6),
            c & 63,
        ];
        for index in &indices[..chunk.len() + 1] {
            text.push(char::from(ALPHABET[usize::from(*index)]));
        }
    }
    text
}

#[test]
fn tagged_actions_check_wire_tags_sponsor_pairing_and_disclosure_fields() {
    let submit = format!(
        r#"{{"at":{AT},"sender":"{HASH}","lane":0,"nonce":"0","max_base_fee":"0","tip":"0","unit_limit":"0","valid_until":"0","sponsor":null,"payer_proof":null,"memo":"","budget":{{"account":"{HASH}","key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"0","requests":1}}}}"#
    );
    let transfer = base64(&[0; 81]);
    let seal = base64(&[&[56], &[0; 81][..]].concat());
    let request = |action: &str| format!(r#"{{"submit":{submit},"action":"{action}"}}"#);
    assert!(run("wallet/send", &request(&transfer)).is_ok());
    assert_eq!(
        run("wallet/send", &request(&seal)),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        run(
            "wallet/send",
            &request(&transfer).replace(r#""payer_proof":null"#, r#""payer_proof":"AA""#)
        ),
        Err(Code::InvalidArgument)
    );
    assert_eq!(
        run("exam/post", &request(&seal)),
        Err(Code::InvalidArgument)
    );
    let disclosed = format!(
        "{},\"disclose\":true}}",
        request(&seal).trim_end_matches('}')
    );
    assert!(run("exam/post", &disclosed).is_ok());
    let batch = |actions: &str, disclose: &str| {
        format!(r#"{{"submit":{submit},"actions":[{actions}]{disclose}}}"#)
    };
    assert_eq!(
        run("wallet/actions", &batch("", "")),
        Err(Code::InvalidArgument)
    );
    for (count, expected) in [(1, Ok(())), (64, Ok(())), (65, Err(Code::TooLarge))] {
        let actions = vec![format!(r#""{transfer}""#); count].join(",");
        assert_eq!(
            run("wallet/actions", &batch(&actions, "")).map(drop),
            expected
        );
    }
    assert_eq!(
        run("wallet/actions", &batch(&format!(r#""{seal}""#), "")),
        Err(Code::InvalidArgument)
    );
    assert!(
        run(
            "wallet/actions",
            &batch(&format!(r#""{seal}""#), r#","disclose":true"#)
        )
        .is_ok()
    );
    assert_eq!(
        run(
            "wallet/actions",
            &batch(&format!(r#""{seal}","{transfer}""#), r#","disclose":true"#)
        ),
        Err(Code::InvalidArgument)
    );
}

#[test]
fn chat_enums_and_embedded_json_follow_local_and_template_bounds() {
    let chat = |role: &str, arguments: &str, parameters: &str| {
        format!(
            r#"{{"chat":{{"source":{{"stable":true}},"messages":[{{"role":"{role}","content":"","tool_calls":[{{"type":"function","id":"id","function":{{"name":"x","arguments":{}}}}}]}}],"tools":[{{"type":"function","function":{{"name":"x","description":"","parameters":{parameters}}}}}],"mode":"AA","max_tokens":1}}}}"#,
            JsonString(arguments),
        )
    };
    assert!(run("chat/complete", &chat("assistant", r#"{"a":1}"#, "{}")).is_ok());
    assert_eq!(
        run("chat/complete", &chat("developer", "{}", "{}")),
        Err(Code::InvalidArgument)
    );
    for args in ["[]", r#"{"a":1,"\u0061":2}"#, "{} {}", r#"{"a":1e0}"#] {
        assert_eq!(
            run("chat/complete", &chat("assistant", args, "{}")),
            Err(Code::InvalidArgument)
        );
    }
    let arguments = |count| {
        format!(
            "{{{}}}",
            (0..count)
                .map(|i| format!(r#""{i}":0"#))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    assert!(run("chat/complete", &chat("assistant", &arguments(128), "{}")).is_ok());
    assert_eq!(
        run("chat/complete", &chat("assistant", &arguments(129), "{}")),
        Err(Code::TooLarge)
    );

    let parameters = |arrays| format!(r#"{{"n":{}0{}}}"#, "[".repeat(arrays), "]".repeat(arrays));
    assert!(run("chat/complete", &chat("assistant", "{}", &parameters(11))).is_ok());
    assert_eq!(
        run("chat/complete", &chat("assistant", "{}", &parameters(12))),
        Err(Code::TooLarge)
    );
}

#[test]
fn result_wrappers_round_trip_and_stored_pages_use_the_eventual_item_type() {
    let cases = [
        ("chain/head", json("{}"), json(AT)),
        (
            "node/peers",
            json(r#"{"limit":2}"#),
            json(&format!(
                r#"{{"items":[{{"key":"{HASH}","up":true,"via_relay":false}}],"next_cursor":null}}"#
            )),
        ),
        (
            "model/pull",
            json(r#"{"source":{"head":true}}"#),
            json(&format!(r#"{{"job_id":"{HASH}"}}"#)),
        ),
    ];
    for (name, request, result) in cases {
        let codec = OperationCodec::new(name).unwrap();
        let mut bytes = Vec::new();
        write_value(&mut bytes, &request, 0).unwrap();
        assert_eq!(codec.decode_request(&bytes).unwrap(), request);
        let bytes = codec.encode_result(&result).unwrap();
        let reply = codec.decode_response(&bytes).unwrap();
        assert_eq!(reply.get("ok"), Some(&Value::Bool(true)));
        assert_eq!(reply.get("data"), Some(&result));
        assert_eq!(codec.encode_result(&json("{}")), Err(Code::Internal));
    }

    let job = OperationCodec::new("compute/benchmark").unwrap();
    let page = json(&format!(
        r#"{{"items":[{{"at":{AT},"name":"work","value":"-1","unit":"ticks"}}],"next_cursor":null}}"#
    ));
    let stored = job.encode_job_result(&page).unwrap();
    assert_eq!(json(str::from_utf8(&stored).unwrap()), page);
    let jobs_page = OperationCodec::new("jobs/page").unwrap();
    assert!(jobs_page.encode_result(&page).is_ok());
    assert_eq!(
        job.encode_job_result(&json(r#"{"items":[{"wrong":true}],"next_cursor":null}"#)),
        Err(Code::Internal)
    );
    assert_eq!(
        OperationCodec::new("model/pull")
            .unwrap()
            .encode_job_result(&page),
        Err(Code::Unsupported)
    );
    let verify = OperationCodec::new("model/verify").unwrap();
    let verdict = json(&format!(r#"{{"at":{AT},"valid":true,"detail":""}}"#));
    assert_eq!(
        json(str::from_utf8(&verify.encode_job_result(&verdict).unwrap()).unwrap()),
        verdict
    );
}

#[test]
fn error_encoding_is_closed_and_uses_static_public_messages() {
    let codec = OperationCodec::new("node/stop").unwrap();
    let rejected = codec
        .decode_request(br#"{"private":"not for the response"}"#)
        .unwrap_err();
    let bytes = encode_error(rejected, None).unwrap();
    let error = codec.decode_response(&bytes).unwrap();
    let error = error.get("error").unwrap();
    assert!(
        !str::from_utf8(&bytes)
            .unwrap()
            .contains("not for the response")
    );
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("invalid-argument")
    );
    assert_eq!(error.get("deadline"), Some(&Value::Null));

    let deadline = json(&format!(
        r#"{{"anchor":"{HASH}","start":"1","trial":"2","seal":"3","draw_height":"4","first":"5","last":"6"}}"#
    ));
    let bytes = encode_error(Code::Busy, Some(&deadline)).unwrap();
    let reply = codec.decode_response(&bytes).unwrap();
    assert_eq!(reply.get("error").unwrap().get("deadline"), Some(&deadline));
    assert_eq!(
        encode_error(Code::Busy, Some(&json("{}"))),
        Err(Code::Internal)
    );

    for malformed in [
        r#"{"ok":true,"data":{"accepted":true},"error":null}"#,
        r#"{"ok":false,"error":{"code":"unknown","message":"","hint":"","deadline":null}}"#,
        r#"{"ok":false,"error":{"code":"internal","hint":"","deadline":null}}"#,
        r#"{"ok":false,"data":{"accepted":true}}"#,
    ] {
        assert_eq!(
            codec.decode_response(malformed.as_bytes()),
            Err(Code::InvalidArgument)
        );
    }
}
