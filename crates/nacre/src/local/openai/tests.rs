//! Request mapping, stream deltas, key file and option parsing.
//! The daemon cases with the tiny model are in `daemon/tests/openai.rs`.

use std::{
    ffi::OsString,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Encode;
use nacre_scorer::{Generation, Mode, Reason};
use nacre_text::Tokenizer;
use serde_json::{Value as Json, json};

use super::{
    cli::{parse_port, take_port, take_wait},
    key,
    reply::{ApiError, Meta, Usage},
    request::{self, ChatRequest},
    server::Listener,
    stream::{Delta, Deltas},
};
use crate::local::{
    chat::Parsed,
    codec::{OperationCodec, Value},
    fixture_daemon::fixture::TempTree,
    roots::Root,
};

fn parse(body: Json) -> Result<ChatRequest, ApiError> {
    request::parse(body.to_string().as_bytes())
}

fn refused(body: Json) -> ApiError {
    match parse(body) {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error,
    }
}

/// The chat/complete `chat` input a hand-written request decodes to.
fn chat_input(chat: Json) -> Value {
    OperationCodec::new("chat/complete")
        .unwrap()
        .decode_request(json!({ "chat": chat }).to_string().as_bytes())
        .unwrap()
        .get("chat")
        .unwrap()
        .clone()
}

fn mode(mode: Mode) -> String {
    URL_SAFE_NO_PAD.encode(mode.encode_to_vec())
}

#[test]
fn openai_requests_map_onto_the_chat_operation_input() {
    let mapped = parse(json!({
        "model": "nacre",
        "messages": [
            {"role":"developer","content":"Be brief."},
            {"role":"user","content":[{"type":"text","text":"Check "},{"type":"text","text":"this."}],"name":"ann"},
            {"role":"assistant","content":null,"refusal":null,"annotations":[],"tool_calls":[{
                "id":"call1","type":"function","function":{"name":"lookup","arguments":"{\"count\":1}"}
            }]},
            {"role":"tool","tool_call_id":"call1","content":"Fixture reply"},
            {"role":"assistant","content":"Done.","reasoning_content":"Think"}
        ],
        "tools": [{"type":"function","function":{"name":"lookup","strict":false,"parameters":{
            "type":"object","properties":{"count":{"type":"integer"}},"required":["count"]
        }}}],
        "max_completion_tokens": 7,
        "temperature": 0, "top_p": 0.5, "n": 1, "presence_penalty": 0, "frequency_penalty": 0,
        "logprobs": false, "response_format": {"type":"text"}, "stop": ["<|user|>"],
        "tool_choice": "auto", "parallel_tool_calls": true, "user": "u", "store": false,
        "stream": true, "stream_options": {"include_usage": true}
    }))
    .unwrap();
    assert!(mapped.stream && mapped.include_usage && !mapped.default_limit);
    assert!(
        mapped.chat
            == chat_input(json!({
                "source": {"stable": true},
                "messages": [
                    {"role":"system","content":"Be brief."},
                    {"role":"user","content":"Check this.","name":"ann"},
                    {"role":"assistant","content":"","tool_calls":[{
                        "id":"call1","type":"function","function":{"name":"lookup","arguments":"{\"count\":1}"}
                    }]},
                    {"role":"tool","tool_call_id":"call1","content":"Fixture reply"},
                    {"role":"assistant","content":"Think</think>Done."}
                ],
                "tools": [{"type":"function","function":{"name":"lookup","description":"","parameters":{
                    "type":"object","properties":{"count":{"type":"integer"}},"required":["count"]
                }}}],
                "mode": mode(Mode::Greedy),
                "max_tokens": 7
            }))
    );

    assert_eq!(mapped.model, "nacre");

    // No max_tokens: the adapter widens the limit after parsing.
    let bare = parse(json!({"model":"nacre","messages":[{"role":"user","content":"Hi"}]})).unwrap();
    assert!(bare.default_limit && !bare.stream && !bare.include_usage);
    assert!(
        bare.chat
            == chat_input(json!({
                "source":{"stable":true},"messages":[{"role":"user","content":"Hi"}],
                "tools":[],"mode":mode(Mode::Greedy),"max_tokens":1
            }))
    );

    // Only the latest alias selects latest; every other name is not found.
    let latest =
        parse(json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}]})).unwrap();
    assert_eq!(latest.model, "nacre-latest");
    assert!(
        latest.chat
            == chat_input(json!({
                "source":{"latest":true},"messages":[{"role":"user","content":"Hi"}],
                "tools":[],"mode":mode(Mode::Greedy),"max_tokens":1
            }))
    );
    for model in ["nacre-stable", "Nacre", "nacre-head", "latest", ""] {
        let error = refused(json!({"model":model,"messages":[{"role":"user","content":"Hi"}]}));
        assert_eq!(
            (error.status, error.body_code()),
            (404, Some("model_not_found"))
        );
    }

    // A seed samples with the seeded mode, temperature 1 or omitted.
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&42u64.to_le_bytes());
    for temperature in [json!(1), json!(1.0), Json::Null] {
        let seeded = parse(json!({
            "model":"nacre","messages":[{"role":"user","content":"Hi"}],
            "seed":42,"temperature":temperature,"max_tokens":3
        }))
        .unwrap();
        assert_eq!(
            seeded.chat.get("mode").and_then(Value::as_str),
            Some(mode(Mode::Seeded(seed)).as_str())
        );
    }
    // Temperature 0 is greedy whatever the seed.
    let greedy = parse(json!({
        "model":"nacre","messages":[{"role":"user","content":"Hi"}],"seed":42,"temperature":0
    }))
    .unwrap();
    assert_eq!(
        greedy.chat.get("mode").and_then(Value::as_str),
        Some(mode(Mode::Greedy).as_str())
    );
    // Temperature 1 without a seed samples with a fresh one.
    let sampled = parse(json!({
        "model":"nacre","messages":[{"role":"user","content":"Hi"}],"temperature":1
    }))
    .unwrap();
    let wire = URL_SAFE_NO_PAD
        .decode(sampled.chat.get("mode").and_then(Value::as_str).unwrap())
        .unwrap();
    assert_eq!(wire.len(), 33);
    assert_eq!(wire[0], 1);
}

#[test]
fn openai_requests_refuse_what_cannot_be_honored() {
    let base = || json!({"model":"nacre","messages":[{"role":"user","content":"Hi"}]});
    let with = |field: &str, value: Json| {
        let mut body = base();
        body[field] = value;
        body
    };
    for (field, value) in [
        ("n", json!(2)),
        ("temperature", json!(0.7)),
        ("logprobs", json!(true)),
        ("top_logprobs", json!(2)),
        ("presence_penalty", json!(0.5)),
        ("frequency_penalty", json!(1)),
        ("logit_bias", json!({"42": 5})),
        ("response_format", json!({"type":"json_object"})),
        (
            "response_format",
            json!({"type":"json_schema","json_schema":{"name":"x","schema":{}}}),
        ),
        ("stop", json!("END")),
        ("stop", json!(["<|user|>", "\n\n"])),
        ("tool_choice", json!("required")),
        (
            "tool_choice",
            json!({"type":"function","function":{"name":"f"}}),
        ),
        ("parallel_tool_calls", json!(false)),
        ("store", json!(true)),
        ("modalities", json!(["text", "audio"])),
        ("audio", json!({"voice":"alloy","format":"wav"})),
        ("reasoning_effort", json!("low")),
        ("service_tier", json!("flex")),
        ("functions", json!([{"name":"f","parameters":{}}])),
    ] {
        let error = refused(with(field, value.clone()));
        assert_eq!(error.status, 400, "{field}={value}: {}", error.message);
        let body: Json = serde_json::from_slice(&error.body()).unwrap();
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert_eq!(body["error"]["param"], field, "{field}");
    }
    // Sampling with a nucleus is refused; greedy decoding is inside any nucleus.
    let mut sampling = with("temperature", json!(1));
    sampling["top_p"] = json!(0.9);
    assert_eq!(refused(sampling).status, 400);
    assert!(parse(with("top_p", json!(0.9))).is_ok());

    let image = json!({"model":"nacre","messages":[{"role":"user","content":[
        {"type":"text","text":"What is this?"},
        {"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}
    ]}]});
    let error = refused(image);
    assert_eq!(error.status, 400);
    assert!(error.message.contains("text only"), "{}", error.message);

    let error = refused(with("frobnicate", json!(1)));
    assert_eq!(error.status, 400);
    assert!(error.message.contains("frobnicate"));
    let error = refused(json!({"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}));
    assert_eq!(error.status, 404);
    assert!(
        String::from_utf8(error.body())
            .unwrap()
            .contains("model_not_found")
    );
    let duplicate =
        br#"{"model":"nacre","model":"nacre","messages":[{"role":"user","content":"Hi"}]}"#;
    assert_eq!(request::parse(duplicate).err().unwrap().status, 400);
    assert_eq!(request::parse(b"[1]").err().unwrap().status, 400);
    assert_eq!(refused(with("messages", json!([]))).status, 400);
    assert_eq!(
        refused(with(
            "messages",
            json!([{"role":"function","name":"f","content":"x"}])
        ))
        .status,
        400
    );
    let mut both = with("max_tokens", json!(3));
    both["max_completion_tokens"] = json!(4);
    assert_eq!(refused(both).status, 400);
    assert_eq!(refused(with("max_tokens", json!(0))).status, 400);
    let mut options = base();
    options["stream_options"] = json!({"include_usage": true});
    assert_eq!(refused(options).status, 400);
    let strict = with(
        "tools",
        json!([{"type":"function","function":{"name":"f","strict":true,"parameters":{}}}]),
    );
    assert_eq!(refused(strict).status, 400);
    let thinking = with(
        "messages",
        json!([{"role":"assistant","content":"x","reasoning_content":"a</think>b"}]),
    );
    assert_eq!(refused(thinking).status, 400);

    // The chat operation's bounds, reported as too large with the field.
    let long = "x".repeat(4097);
    let error = refused(with("messages", json!([{"role":"user","content":long}])));
    assert_eq!(error.status, 413);
    assert!(
        error.message.contains("messages[0].content"),
        "{}",
        error.message
    );
    let error = refused(with(
        "messages",
        json!(vec![json!({"role":"user","content":"x"}); 257]),
    ));
    assert_eq!(error.status, 413);
    let name = "n".repeat(129);
    let error = refused(with(
        "tools",
        json!([{"type":"function","function":{"name":name}}]),
    ));
    assert_eq!(error.status, 413);
    // The operation's own codec still applies: JSON values hold integers only.
    let error = refused(with(
        "tools",
        json!([{"type":"function","function":{"name":"f","parameters":{
            "type":"object","properties":{"x":{"type":"number","minimum":0.5}}
        }}}]),
    ));
    assert_eq!(error.status, 400);
}

fn tokenizer() -> Arc<Tokenizer> {
    Arc::new(Tokenizer::load(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap()).unwrap())
}

fn stream(tokenizer: &Arc<Tokenizer>, ids: &[u32]) -> (Deltas, Vec<Delta>) {
    let mut deltas = Deltas::new(Arc::clone(tokenizer));
    let pushed = ids.iter().filter_map(|&id| deltas.push(id)).collect();
    (deltas, pushed)
}

fn joined(deltas: &[Delta], reasoning: bool) -> String {
    deltas
        .iter()
        .filter_map(|delta| match (delta, reasoning) {
            (Delta::Reasoning(text), true) | (Delta::Content(text), false) => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn stream_deltas_concatenate_to_the_parsed_spans() {
    let tokenizer = tokenizer();
    // Multi-byte text splits across byte-level IDs; nothing is sent before a
    // character is whole.
    let reasoning = "Plan: 漢字 𓀀𠜎 and 🦀 first.";
    let content = " Résumé ✓ — 終わり\n";
    let mut ids = tokenizer.encode(reasoning).unwrap();
    ids.push(nacre_text::THINK_CLOSE);
    ids.extend(tokenizer.encode(content).unwrap());
    ids.push(nacre_text::END_OF_TEXT);
    assert!(
        ids.iter()
            .any(|&id| std::str::from_utf8(tokenizer.decoded_token(id).unwrap()).is_err()),
        "the fixture text must split a character across IDs"
    );
    let (deltas, pushed) = stream(&tokenizer, &ids);
    assert_eq!(joined(&pushed, true), reasoning);
    assert_eq!(joined(&pushed, false), content);
    assert!(pushed.len() > 4, "one delta per completed ID");
    assert!(deltas.matches(&Parsed {
        reasoning: reasoning.into(),
        content: content.into(),
        calls: Vec::new(),
        finish: "stop",
    }));

    // Content stops at the first call frame. Calls are sent once parsed.
    let frame = tokenizer
        .encode("Why</think>Ready<tool_call>lookup<arg_key>count</arg_key><arg_value>2</arg_value></tool_call>")
        .unwrap();
    let (deltas, pushed) = stream(&tokenizer, &frame);
    assert_eq!(joined(&pushed, true), "Why");
    assert_eq!(joined(&pushed, false), "Ready");
    assert!(deltas.matches(&Parsed {
        reasoning: "Why".into(),
        content: "Ready".into(),
        calls: vec![("lookup".into(), r#"{"count":2}"#.into())],
        finish: "tool_calls",
    }));

    // A framing ID inside content is refused by the parse; deltas stop there.
    let framed = tokenizer.encode("</think>Hi<|assistant|>more").unwrap();
    let (_, pushed) = stream(&tokenizer, &framed);
    assert_eq!(joined(&pushed, false), "Hi");
    // A nested thinking span stops the reasoning deltas.
    let nested = tokenizer.encode("a<think>b</think>c").unwrap();
    let (_, pushed) = stream(&tokenizer, &nested);
    assert_eq!(joined(&pushed, true), "a");
    assert_eq!(joined(&pushed, false), "");
}

#[test]
fn sse_partial_or_parallel_calls_are_data() {
    let tokenizer = tokenizer();
    let (mut deltas, text) = stream(&tokenizer, &tokenizer.encode("Why</think>Ready").unwrap());
    assert_eq!(joined(&text, true), "Why");
    assert_eq!(joined(&text, false), "Ready");

    // At every boundary, including the end of the first call and inside the
    // second argument, only the final parser can make calls available.
    for fragment in [
        "<tool_call>nacre_node_stop</tool_call>",
        "<tool_call>lookup<arg_key>count</arg_key><arg_value>",
        "2</arg_value></tool_call><|observation|>",
    ] {
        for id in tokenizer.encode(fragment).unwrap() {
            assert_eq!(deltas.push(id), None, "call ID {id} became a text delta");
        }
    }
    assert!(deltas.matches(&Parsed {
        reasoning: "Why".into(),
        content: "Ready".into(),
        calls: vec![
            ("nacre_node_stop".into(), "{}".into()),
            ("lookup".into(), r#"{"count":2}"#.into()),
        ],
        finish: "tool_calls",
    }));
}

#[test]
fn replies_have_the_openai_shapes() {
    let meta = Meta {
        id: "ab".repeat(32),
        created: 1_700_000_000,
        model: "nacre",
        fingerprint: "cd".repeat(32),
        selection: json!({"status": "stable"}),
    };
    let parsed = Parsed {
        reasoning: "Why".into(),
        content: String::new(),
        calls: vec![("lookup".into(), r#"{"count":2}"#.into())],
        finish: "tool_calls",
    };
    let ids = [1, 2, nacre_text::THINK_CLOSE, 4, nacre_text::OBSERVATION];
    let usage = Usage::of(9, &ids);
    let completion: Json = serde_json::from_slice(&meta.completion(&parsed, &usage)).unwrap();
    assert_eq!(
        completion,
        json!({
            "id": format!("chatcmpl-{}", "ab".repeat(32)),
            "object": "chat.completion",
            "created": 1_700_000_000,
            "model": "nacre",
            "system_fingerprint": "cd".repeat(32),
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "reasoning_content": "Why",
                    "refusal": null,
                    "tool_calls": [{
                        "id": format!("call_{}_0", "ab".repeat(32)),
                        "type": "function",
                        "function": {"name": "lookup", "arguments": "{\"count\":2}"},
                    }],
                },
                "logprobs": null,
                "finish_reason": "tool_calls",
            }],
            "usage": {
                "prompt_tokens": 9, "completion_tokens": 5, "total_tokens": 14,
                "completion_tokens_details": {"reasoning_tokens": 2},
            },
            "nacre": {"selection": {"status": "stable"}},
        })
    );
    let role: Json = serde_json::from_slice(&meta.role_chunk(false)).unwrap();
    assert_eq!(role["nacre"]["selection"], json!({"status": "stable"}));
    assert_eq!(role["choices"][0]["delta"]["role"], "assistant");
    let chunk: Json = serde_json::from_slice(&meta.calls_chunk(&parsed.calls, true)).unwrap();
    assert_eq!(chunk["object"], "chat.completion.chunk");
    assert_eq!(chunk["usage"], Json::Null);
    assert_eq!(chunk["choices"][0]["delta"]["tool_calls"][0]["index"], 0);
    assert_eq!(chunk["choices"][0]["finish_reason"], Json::Null);
    let last: Json = serde_json::from_slice(&meta.usage_chunk(&usage)).unwrap();
    assert_eq!(last["choices"], json!([]));
    assert_eq!(last["usage"]["total_tokens"], 14);
    let error: Json = serde_json::from_slice(&ApiError::busy(4).body()).unwrap();
    assert_eq!(error["error"]["code"], "rate_limit_exceeded");
    assert!(error["error"].get("message").is_some() && error["error"].get("param").is_some());
}

#[test]
fn the_chat_key_is_owner_only_and_rotates() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    assert_eq!(key::read(&data).unwrap(), None);
    let first = key::ensure(&data).unwrap();
    assert_eq!(first.len(), 43);
    assert_eq!(key::ensure(&data).unwrap(), first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(tree.0.join(key::FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(key::matches(&first, first.as_bytes()));
    assert!(!key::matches(&first, &first.as_bytes()[..42]));
    let mut wrong = first.clone().into_bytes();
    wrong[0] ^= 1;
    assert!(!key::matches(&first, &wrong));
    key::rotate(&data).unwrap();
    let second = key::read(&data).unwrap().unwrap();
    assert_ne!(second, first);
    assert!(!key::matches(&second, first.as_bytes()));
}

#[test]
fn the_endpoint_is_off_unless_a_loopback_port_is_requested() {
    let none = || None::<OsString>;
    let (rest, port) = take_port(&["--kind", "full"], none).unwrap();
    assert_eq!((rest, port), (vec!["--kind", "full"], None));
    let (rest, port) = take_port(&["--openai-port", "8088", "--kind", "full"], none).unwrap();
    assert_eq!((rest, port), (vec!["--kind", "full"], Some(8088)));
    assert_eq!(
        take_port(&["--openai-port=127.0.0.1:9"], none).unwrap().1,
        Some(9)
    );
    assert_eq!(
        take_port(&[], || Some("8090".into())).unwrap().1,
        Some(8090)
    );
    // The flag wins over the setting.
    assert_eq!(
        take_port(&["--openai-port", "1"], || Some("2".into()))
            .unwrap()
            .1,
        Some(1)
    );
    for refused in [
        "0.0.0.0:8088",
        "192.0.2.1:8088",
        "localhost:8088",
        "[::1]:8088",
        "65536",
        "-1",
        "",
    ] {
        assert!(parse_port(refused).is_err(), "{refused}");
    }
    assert!(take_port(&["--openai-port"], none).is_err());
    assert!(take_port(&["--openai-port", "1", "--openai-port", "2"], none).is_err());
    assert!(take_port(&[], || Some("0.0.0.0:1".into())).is_err());

    let fields = |port: Option<i64>| {
        Value::Object(
            port.map(|port| (super::PORT_FIELD.into(), Value::Integer(port)))
                .into_iter()
                .collect(),
        )
    };
    assert_eq!(super::requested_port(&fields(None)), None);
    assert_eq!(super::requested_port(&fields(Some(8088))), Some(8088));
}

#[test]
fn the_listener_refuses_other_interfaces_before_binding() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for addr in [
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 2), 0)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    ] {
        let error = runtime
            .block_on(Listener::bind(addr))
            .err()
            .expect("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{addr}");
    }
}

#[test]
fn usage_counts_reasoning_ids_before_the_thinking_close() {
    let usage = Usage::of(3, &[5, 6, 7]);
    assert_eq!((usage.prompt, usage.completion, usage.reasoning), (3, 3, 3));
    let generation = Generation {
        ids: vec![1, nacre_text::THINK_CLOSE, 2, nacre_text::END_OF_TEXT],
        reason: Reason::Stop,
    };
    assert_eq!(Usage::of(0, &generation.ids).reasoning, 1);
}

/// The stable wait is a CLI-only start option from 2016 to 4032 blocks.
#[test]
fn the_stable_wait_is_whole_blocks_in_range() {
    use crate::local::stable::Wait;

    let none = || None::<OsString>;
    assert_eq!(
        take_wait(&["--kind", "full"], none).unwrap(),
        (vec!["--kind", "full"], None)
    );
    for args in [&["--stable-wait", "4032"][..], &["--stable-wait=4032"]] {
        assert_eq!(
            take_wait(args, none).unwrap(),
            (vec![], Some(Wait::new(4032).unwrap()))
        );
    }
    assert_eq!(
        take_wait(&[], || Some("3000".into())).unwrap().1,
        Some(Wait::new(3000).unwrap())
    );
    for value in ["2015", "4033", "2016.5", "02016", "", "-1"] {
        assert!(
            take_wait(&["--stable-wait", value], none).is_err(),
            "{value}"
        );
        assert!(take_wait(&[], || Some(value.into())).is_err(), "{value}");
    }
    assert!(take_wait(&["--stable-wait"], none).is_err());
    assert!(take_wait(&["--stable-wait", "2016", "--stable-wait", "2017"], none).is_err());

    let fields = |wait: Option<&str>| {
        Value::Object(
            wait.map(|wait| (super::WAIT_FIELD.to_owned(), Value::String(wait.to_owned())))
                .into_iter()
                .collect(),
        )
    };
    assert_eq!(
        super::Start::requested(&fields(None)).unwrap().wait,
        Wait::DEFAULT
    );
    assert_eq!(
        super::Start::requested(&fields(Some("4032"))).unwrap().wait,
        Wait::new(4032).unwrap()
    );
    assert!(super::Start::requested(&fields(Some("4033"))).is_err());
}
