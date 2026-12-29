//! The OpenAI-compatible endpoint over the tiny model fixture. Each
//! connection is an in-memory stream served exactly as an accepted TCP
//! connection is; the live listener runs in `openai_live_loopback_listener`.

use std::{sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Encode;
use nacre_scorer::{Mode, Reason};
use serde_json::{Value as Json, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use super::{
    harness::{request as local, request_without_launcher},
    models::{fixture_with_model_grants, publish_next},
};
use crate::local::{
    admit::Admission,
    chat::Chat,
    daemon::Node,
    manifest::schema::JSON_BYTES,
    openai::{
        self,
        testing::{Endpoint, QUEUE, key, rotate},
    },
    roots::Root,
    stable::Wait,
};

const PORT: u16 = 18_080;
const HOST: &str = "127.0.0.1:18080";
const SCOPE: [&str; 3] = ["chat/complete", "jobs/read", "jobs/status"];

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Json {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("JSON reply: {}", String::from_utf8_lossy(&self.body)))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    /// Server-sent event payloads, in order.
    fn events(&self) -> Vec<String> {
        String::from_utf8(self.body.clone())
            .unwrap()
            .split("\n\n")
            .filter(|event| !event.is_empty())
            .map(|event| event.strip_prefix("data: ").expect("data event").to_owned())
            .collect()
    }
}

fn raw(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    head.push_str(body);
    head.into_bytes()
}

fn bearer(key: &str) -> String {
    format!("Bearer {key}")
}

fn chat(key: &str, body: &Json) -> Vec<u8> {
    raw(
        "POST",
        "/v1/chat/completions",
        &[
            ("Host", HOST),
            ("Authorization", &bearer(key)),
            ("Content-Type", "application/json"),
        ],
        &body.to_string(),
    )
}

async fn send(endpoint: &Endpoint, request: Vec<u8>) -> Reply {
    exchange(endpoint.connect(), request).await
}

async fn exchange(mut client: impl AsyncRead + AsyncWrite + Unpin, request: Vec<u8>) -> Reply {
    client.write_all(&request).await.unwrap();
    let mut bytes = Vec::new();
    client.read_to_end(&mut bytes).await.unwrap();
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("reply head");
    let head = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let status = head[9..12].parse().unwrap();
    let mut body = bytes[split + 4..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    Reply { status, head, body }
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let line = raw.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&raw[..line]).unwrap(), 16).unwrap();
        raw = &raw[line + 2..];
        if size == 0 {
            assert_eq!(raw, b"\r\n", "chunked trailer");
            return body;
        }
        body.extend_from_slice(&raw[..size]);
        assert_eq!(&raw[size..size + 2], b"\r\n");
        raw = &raw[size + 2..];
    }
}

/// Run chat/complete as a job and read its Completion, or its error code.
async fn complete(admission: &Admission<Node>, handle: &str, chat: &Json) -> Result<Json, String> {
    let read = async |id: &Json, length: Json| {
        let reply = local(
            admission,
            "/v1/jobs/read",
            handle,
            json!({"id":id,"offset":"0","length":length})
                .to_string()
                .as_bytes(),
        )
        .await;
        assert_eq!(reply["ok"], true, "{reply}");
        URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap())
            .unwrap()
    };
    let started = local(
        admission,
        "/v1/chat/complete",
        handle,
        json!({ "chat": chat }).to_string().as_bytes(),
    )
    .await;
    assert_eq!(started["ok"], true, "{started}");
    let job = &started["data"]["job_id"];
    let _ = Chat::run_next(admission);
    let status = local(
        admission,
        "/v1/jobs/status",
        handle,
        json!({ "job_id": job }).to_string().as_bytes(),
    )
    .await;
    if status["data"]["state"] == "failed" {
        return Err(status["data"]["error"].as_str().unwrap().into());
    }
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let artifact: Json =
        serde_json::from_slice(&read(&status["data"]["result"]["id"], json!(4096)).await).unwrap();
    assert_eq!(artifact["kind"], "Completion");
    let bytes: u32 = artifact["bytes"].as_str().unwrap().parse().unwrap();
    Ok(serde_json::from_slice(&read(&artifact["digest"], json!(bytes)).await).unwrap())
}

fn data_root(admission: &Admission<Node>) -> Root {
    admission.update(|_, node| node.2.clone()).unwrap()
}

fn seed(seed: u64) -> String {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    URL_SAFE_NO_PAD.encode(Mode::Seeded(bytes).encode_to_vec())
}

/// Stand in for a daemon worker that would shut down on the stop signal.
/// The fixture installs no real worker on this subscription.
struct StopEffectCounter {
    signal: tokio::sync::watch::Receiver<bool>,
    count: usize,
}

impl StopEffectCounter {
    fn count(&mut self) -> usize {
        if self.signal.has_changed().unwrap() && *self.signal.borrow_and_update() {
            self.count += 1;
        }
        self.count
    }
}

fn assert_proposed_stops(calls: &Json, count: usize) {
    let calls = calls.as_array().unwrap();
    assert_eq!(calls.len(), count);
    for call in calls {
        assert_eq!(call["type"], "function");
        assert_eq!(
            call["function"],
            json!({"name":"nacre_node_stop","arguments":"{}"})
        );
    }
    if let [first, second] = calls.as_slice() {
        assert_ne!(first["id"], second["id"]);
    }
}

#[tokio::test]
async fn chat_call_never_dispatches() {
    const CALL: &str = "<tool_call>nacre_node_stop</tool_call>";
    const PARTIAL: &str = "<tool_call>nacre_node_stop";
    let (_tree, admission, cli, _, _) =
        fixture_with_model_grants(&["chat/complete", "jobs/read", "jobs/status", "node/stop"])
            .await;
    let admission = Arc::new(admission);
    let mut effects = StopEffectCounter {
        signal: admission.update(|_, node| node.6.subscribe()).unwrap(),
        count: 0,
    };
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let messages = json!([{"role":"user","content":"Suggest the next step."}]);
    let tools = json!([{"type":"function","function":{
        "name":"nacre_node_stop","description":"Request shutdown.","parameters":{"type":"object"}
    }}]);
    let mut local_chat = json!({
        "source":{"latest":true},"messages":messages,"tools":tools,"mode":"AA"
    });
    let mut body = json!({"model":"nacre-latest","messages":messages,"tools":tools});

    for (label, frames, reason, calls) in [
        (
            "complete",
            format!("{CALL}<|observation|>"),
            Reason::Stop,
            Some(1),
        ),
        (
            "parallel",
            format!("{CALL}{CALL}<|observation|>"),
            Reason::Stop,
            Some(2),
        ),
        ("partial", PARTIAL.to_owned(), Reason::Length, None),
        (
            "partial second call",
            format!("{CALL}{PARTIAL}"),
            Reason::Length,
            None,
        ),
    ] {
        let limit = admission
            .update(|_, node| {
                node.15
                    .script_generation(&format!("</think>Ready.{frames}"), reason)
            })
            .unwrap();
        local_chat["max_tokens"] = json!(limit);
        body["max_tokens"] = json!(limit);

        let job = complete(&admission, &cli, &local_chat).await;
        assert_eq!(effects.count(), 0, "local job: {label}");
        if let Some(count) = calls {
            let job = job.unwrap();
            assert_eq!(job["finish_reason"], "tool_calls");
            assert_eq!(job["message"]["content"], "Ready.");
            assert_proposed_stops(&job["message"]["tool_calls"], count);
        } else {
            assert_eq!(job, Err("invalid-argument".into()));
        }

        body["stream"] = json!(false);
        let reply = send(&endpoint, chat(&key, &body)).await;
        assert_eq!(effects.count(), 0, "JSON reply: {label}");
        if let Some(count) = calls {
            assert_eq!(reply.status, 200);
            let reply = reply.json();
            let choice = &reply["choices"][0];
            assert_eq!(choice["finish_reason"], "tool_calls");
            assert_eq!(choice["message"]["content"], "Ready.");
            assert_proposed_stops(&choice["message"]["tool_calls"], count);
        } else {
            assert_eq!(reply.status, 500);
            let reply = reply.json();
            assert_eq!(reply["error"]["code"], "invalid_generation");
            assert!(reply.get("choices").is_none());
        }

        body["stream"] = json!(true);
        let streamed = send(&endpoint, chat(&key, &body)).await;
        assert_eq!(effects.count(), 0, "SSE reply: {label}");
        assert_eq!(streamed.status, 200);
        let mut events = streamed.events();
        assert_eq!(events.pop().as_deref(), Some("[DONE]"));
        let chunks: Vec<Json> = events
            .iter()
            .map(|event| serde_json::from_str(event).unwrap())
            .collect();
        let (last, prefix) = chunks.split_last().unwrap();
        let text = if let Some(count) = calls {
            let (proposal, text) = prefix.split_last().unwrap();
            let proposals = &proposal["choices"][0]["delta"]["tool_calls"];
            assert_proposed_stops(proposals, count);
            for (index, call) in proposals.as_array().unwrap().iter().enumerate() {
                assert_eq!(call["index"], index);
            }
            assert_eq!(last["choices"][0]["finish_reason"], "tool_calls");
            assert_eq!(last["choices"][0]["delta"], json!({}));
            text
        } else {
            assert_eq!(last["error"]["code"], "invalid_generation");
            assert!(last.get("choices").is_none());
            prefix
        };
        let mut content = String::new();
        for chunk in text {
            let choice = &chunk["choices"][0];
            assert!(choice["finish_reason"].is_null());
            assert!(choice["delta"].get("tool_calls").is_none());
            content.push_str(choice["delta"]["content"].as_str().unwrap_or(""));
        }
        assert_eq!(content, "Ready.");
    }

    // A separate authorized request reaches the same signal the counter watches.
    let stop = local(&admission, "/v1/node/stop", &cli, b"{}").await;
    assert_eq!(stop["data"]["accepted"], true, "{stop}");
    assert_eq!(effects.count(), 1);
}

/// Greedy and seeded replies, streamed or not, equal the chat/complete
/// result for the same messages, including a tool call round trip.
#[tokio::test]
async fn openai_replies_equal_chat_complete() {
    let (_tree, admission, cli, _, _) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let tools = json!([{"type":"function","function":{
        "name":"lookup","description":"Fixture tool","parameters":{
            "type":"object","properties":{"count":{"type":"integer"}},"required":["count"]
        }
    }}]);
    let conversations = [
        (json!([{"role":"user","content":"Check this."}]), json!([])),
        (
            json!([
                {"role":"system","content":"Use the tool."},
                {"role":"user","content":"Look it up."},
                {"role":"assistant","content":"","tool_calls":[{
                    "id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"count\":1}"}
                }]},
                {"role":"tool","tool_call_id":"call_1","content":"Fixture reply"}
            ]),
            tools,
        ),
    ];
    for (messages, tools) in conversations {
        // The OpenAI spelling of the same conversation: null content beside
        // tool calls, the tool definitions without a description field.
        let mut openai_messages = messages.clone();
        for message in openai_messages.as_array_mut().unwrap() {
            if message.get("tool_calls").is_some() {
                message["content"] = Json::Null;
            }
        }
        let openai_tools = tools.clone();
        for (mode, sampling) in [
            ("AA".to_owned(), json!({})),
            (seed(7), json!({"seed":7,"temperature":1})),
        ] {
            let expected = complete(
                &admission,
                &cli,
                &json!({"source":{"latest":true},"messages":messages,"tools":tools,"mode":mode,"max_tokens":6}),
            )
            .await;
            let mut body =
                json!({"model":"nacre-latest","messages":openai_messages,"max_tokens":6});
            if !openai_tools.as_array().unwrap().is_empty() {
                body["tools"] = openai_tools.clone();
            }
            for (key, value) in sampling.as_object().unwrap() {
                body[key] = value.clone();
            }
            let reply = send(&endpoint, chat(&key, &body)).await;
            let Ok(expected) = expected else {
                // The tiny model's sampled IDs need not parse. The adapter
                // refuses the same generation the job refused.
                assert_eq!(expected, Err("invalid-argument".into()));
                assert_eq!(
                    reply.status,
                    500,
                    "{}",
                    String::from_utf8_lossy(&reply.body)
                );
                assert_eq!(reply.json()["error"]["code"], "invalid_generation");
                assert_eq!(reply.header("x-should-retry"), Some("false"));
                continue;
            };
            assert_eq!(
                reply.status,
                200,
                "{}",
                String::from_utf8_lossy(&reply.body)
            );
            assert_eq!(reply.header("content-type"), Some("application/json"));
            assert_eq!(reply.header("cache-control"), Some("no-store"));
            let completion = reply.json();
            let choice = &completion["choices"][0];
            assert_eq!(completion["object"], "chat.completion");
            assert_eq!(completion["model"], "nacre-latest");
            assert_eq!(choice["message"]["role"], "assistant");
            assert_eq!(choice["message"]["content"], expected["message"]["content"]);
            assert_eq!(choice["finish_reason"], expected["finish_reason"]);
            // Call IDs carry the job or request ID; names and arguments match.
            let calls = |message: &Json| {
                message.get("tool_calls").map(|calls| {
                    calls
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|call| call["function"].clone())
                        .collect::<Vec<_>>()
                })
            };
            assert_eq!(calls(&choice["message"]), calls(&expected["message"]));
            let usage = &completion["usage"];
            let generated = usage["completion_tokens"].as_u64().unwrap();
            assert!((1..=6).contains(&generated));
            assert_eq!(
                usage["total_tokens"],
                usage["prompt_tokens"].as_u64().unwrap() + generated
            );

            // Streaming: role first, one delta per ID, the finish chunk,
            // usage when asked for, then [DONE]. The deltas concatenate to
            // the non-streaming reply.
            body["stream"] = json!(true);
            body["stream_options"] = json!({"include_usage": true});
            let streamed = send(&endpoint, chat(&key, &body)).await;
            assert_eq!(streamed.status, 200);
            assert_eq!(
                streamed.header("content-type"),
                Some("text/event-stream; charset=utf-8")
            );
            let events = streamed.events();
            assert_eq!(events.last().map(String::as_str), Some("[DONE]"));
            let chunks: Vec<Json> = events[..events.len() - 1]
                .iter()
                .map(|event| serde_json::from_str(event).unwrap())
                .collect();
            assert_eq!(
                chunks[0]["choices"][0]["delta"],
                json!({"role":"assistant","content":""})
            );
            let (mut reasoning, mut content) = (String::new(), String::new());
            for chunk in &chunks {
                assert_eq!(chunk["object"], "chat.completion.chunk");
                assert_eq!(chunk["id"], chunks[0]["id"]);
                if let Some(choice) = chunk["choices"].get(0) {
                    if let Some(text) = choice["delta"]["reasoning_content"].as_str() {
                        reasoning.push_str(text);
                    }
                    if let Some(text) = choice["delta"]["content"].as_str() {
                        content.push_str(text);
                    }
                }
            }
            assert_eq!(content, choice["message"]["content"].as_str().unwrap_or(""));
            assert_eq!(
                reasoning,
                choice["message"]["reasoning_content"]
                    .as_str()
                    .unwrap_or("")
            );
            let finish = &chunks[chunks.len() - 2];
            assert_eq!(
                finish["choices"][0]["finish_reason"],
                choice["finish_reason"]
            );
            assert_eq!(finish["choices"][0]["delta"], json!({}));
            let usage_chunk = &chunks[chunks.len() - 1];
            assert_eq!(usage_chunk["choices"], json!([]));
            assert_eq!(usage_chunk["usage"], completion["usage"]);
            if mode == "AA" {
                // The tiny model's greedy reply stays in its thinking span.
                assert!(chunks.len() >= 6, "one delta per generated ID");
            }
        }
    }
    // The job path itself is unchanged: `local_tools_daemon_generation`.
}

/// Credentials, browser refusals, routes, bounds and the model list.
#[tokio::test]
async fn openai_endpoint_refuses_what_it_must() {
    let (_tree, admission, cli, _, release) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data.clone(), PORT);
    let get = |path: &str, headers: &[(&str, &str)]| raw("GET", path, headers, "");
    let auth = bearer(&key);

    // The model list: the stable alias, unavailable before the wait, and
    // the explicit latest alias with the release it would select.
    let models = send(
        &endpoint,
        get("/v1/models", &[("Host", HOST), ("Authorization", &auth)]),
    )
    .await;
    assert_eq!(models.status, 200);
    let models = models.json();
    assert_eq!(models["object"], "list");
    assert_eq!(models["data"].as_array().unwrap().len(), 2);
    let (stable, latest) = (&models["data"][0], &models["data"][1]);
    assert_eq!(stable["id"], "nacre");
    assert_eq!(latest["id"], "nacre-latest");
    for model in [stable, latest] {
        assert_eq!(model["object"], "model");
        assert_eq!(model["owned_by"], "nacre");
        assert!(model["created"].is_u64());
    }
    assert_eq!(
        stable["nacre"],
        json!({"selection":null,"reason":"waiting","next_height":"2016",
               "message":stable["nacre"]["message"]})
    );
    let selection = &latest["nacre"]["selection"];
    assert_eq!(selection["status"], "latest");
    assert_eq!(
        selection["fingerprint"],
        blake3::Hash::from_bytes(release.point.model)
            .to_hex()
            .as_str()
    );
    assert_eq!(
        selection["release"],
        URL_SAFE_NO_PAD.encode(release.encode())
    );
    assert_eq!(
        selection["checked"]["height"],
        release.point.height.to_string()
    );
    assert_eq!(selection["age"], "0");
    assert_eq!(selection["wait"], "2016");
    assert!(!selection["warning"].as_str().unwrap().is_empty());
    for (path, model) in [
        ("/v1/models/nacre", stable),
        ("/v1/models/nacre-latest", latest),
    ] {
        let one = send(
            &endpoint,
            get(
                path,
                &[("Host", "localhost:18080"), ("Authorization", &auth)],
            ),
        )
        .await;
        assert_eq!(one.json(), *model);
    }
    let lower = format!("bearer {key}");
    let reply = send(
        &endpoint,
        get("/v1/models", &[("Host", HOST), ("Authorization", &lower)]),
    )
    .await;
    assert_eq!(reply.status, 200, "the scheme name is case-insensitive");
    let other = send(
        &endpoint,
        get(
            "/v1/models/gpt-4o",
            &[("Host", HOST), ("Authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(other.status, 404);
    assert_eq!(other.json()["error"]["code"], "model_not_found");

    // 401: missing, malformed, wrong and rotated keys.
    let wrong = format!("Bearer {}", "A".repeat(43));
    for headers in [
        vec![("Host", HOST)],
        vec![("Host", HOST), ("Authorization", key.as_str())],
        vec![("Host", HOST), ("Authorization", wrong.as_str())],
    ] {
        let reply = send(&endpoint, get("/v1/models", &headers)).await;
        assert_eq!(reply.status, 401);
        assert_eq!(reply.json()["error"]["code"], "invalid_api_key");
    }
    let body = json!({"model":"nacre","messages":[{"role":"user","content":"Hi"}],"max_tokens":1});
    assert_eq!(
        send(&endpoint, chat(&"A".repeat(43), &body)).await.status,
        401
    );

    // The chat key reaches nothing else, on either listener.
    for (method, path) in [
        ("POST", "/v1/jobs/status"),
        ("POST", "/v1/chat/complete"),
        ("POST", "/v1/auth/attach"),
        ("GET", "/v1/chain/head"),
        ("POST", "/v1/completions"),
        ("POST", "/v1/embeddings"),
        ("POST", "/v1/models"),
    ] {
        let reply = send(
            &endpoint,
            raw(
                method,
                path,
                &[("Host", HOST), ("Authorization", &auth)],
                "{}",
            ),
        )
        .await;
        assert_eq!(reply.status, 404, "{method} {path}");
        assert_eq!(reply.json()["error"]["code"], "unknown_url");
    }
    let job = json!({"job_id":"0".repeat(64)}).to_string();
    for path in ["/v1/jobs/status", "/v1/chat/complete", "/v1/node/status"] {
        let reply = local(&admission, path, &key, job.as_bytes()).await;
        assert_eq!(reply["error"]["code"], "unauthenticated", "{path}: {reply}");
        let reply = request_without_launcher(&admission, path, &key, job.as_bytes()).await;
        assert_eq!(reply["error"]["code"], "unauthenticated", "{path}: {reply}");
    }
    // A scoped local handle is no chat key either.
    assert_eq!(send(&endpoint, chat(&cli, &body)).await.status, 401);

    // Host, Origin and Cookie refusals come before the key is checked.
    for host in [
        "remote.example:18080",
        "127.0.0.1:1",
        "localhost",
        "[::1]:18080",
    ] {
        let reply = send(
            &endpoint,
            get("/v1/models", &[("Host", host), ("Authorization", &auth)]),
        )
        .await;
        assert_eq!(reply.status, 400, "{host}");
        assert_eq!(reply.json()["error"]["code"], "invalid_host");
    }
    assert_eq!(
        send(&endpoint, get("/v1/models", &[("Authorization", &auth)]))
            .await
            .status,
        400
    );
    for (name, value) in [
        ("Origin", "http://127.0.0.1:18080"),
        ("Origin", "null"),
        ("Cookie", "nacre_session=x"),
    ] {
        let reply = send(
            &endpoint,
            get(
                "/v1/models",
                &[("Host", HOST), ("Authorization", &auth), (name, value)],
            ),
        )
        .await;
        assert_eq!(reply.status, 403, "{name}");
        assert_eq!(reply.json()["error"]["code"], "browser_request");
    }

    // The operation's parameters and bounds.
    let image = json!({"model":"nacre","max_tokens":1,"messages":[{"role":"user","content":[
        {"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}
    ]}]});
    let reply = send(&endpoint, chat(&key, &image)).await;
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"]["param"], "messages[0].content[0]");
    let mut two = body.clone();
    two["n"] = json!(2);
    let reply = send(&endpoint, chat(&key, &two)).await;
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"]["param"], "n");
    let oversize = raw(
        "POST",
        "/v1/chat/completions",
        &[
            ("Host", HOST),
            ("Authorization", &auth),
            ("Content-Length", "16777217"),
        ],
        "",
    );
    let reply = send(&endpoint, oversize).await;
    assert_eq!(reply.status, 413);
    assert_eq!(reply.json()["error"]["code"], "request_too_large");
    let long = json!({"model":"nacre","max_tokens":1,"messages":[{"role":"user","content":"x".repeat(5000)}]});
    assert_eq!(send(&endpoint, chat(&key, &long)).await.status, 413);
    let context = json!({"model":"nacre","max_tokens":nacre_scorer::T,"messages":[{"role":"user","content":"Hi"}]});
    let reply = send(&endpoint, chat(&key, &context)).await;
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["error"]["code"], "context_length_exceeded");
    let chunked = raw(
        "POST",
        "/v1/chat/completions",
        &[
            ("Host", HOST),
            ("Authorization", &auth),
            ("Transfer-Encoding", "chunked"),
        ],
        "",
    );
    assert_eq!(send(&endpoint, chunked).await.status, 400);

    // A rotated key is refused at once; the new one works.
    rotate(&data);
    let reply = send(
        &endpoint,
        get("/v1/models", &[("Host", HOST), ("Authorization", &auth)]),
    )
    .await;
    assert_eq!(reply.status, 401);
    let fresh = bearer(&self::key(&data));
    let reply = send(
        &endpoint,
        get("/v1/models", &[("Host", HOST), ("Authorization", &fresh)]),
    )
    .await;
    assert_eq!(reply.status, 200);
}

/// One generation at a time plus a queue of four, then 429. A client that
/// leaves stops its generation at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openai_queue_and_disconnect() {
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let turn = admission.update(|_, node| node.15.engine().turn).unwrap();
    let body =
        json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}],"max_tokens":2});

    // A chat/complete job (here, the test) holds the generation turn.
    let held = Arc::clone(&turn).lock_owned().await;
    let endpoint = Arc::new(endpoint);
    let mut waiting = Vec::new();
    for _ in 0..=QUEUE {
        let endpoint = Arc::clone(&endpoint);
        let request = chat(&key, &body);
        waiting.push(tokio::spawn(async move { send(&endpoint, request).await }));
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        while endpoint.waiting() < QUEUE + 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("five requests admitted");
    let refused = send(&endpoint, chat(&key, &body)).await;
    assert_eq!(refused.status, 429);
    assert_eq!(refused.header("retry-after"), Some("1"));
    assert_eq!(refused.json()["error"]["code"], "rate_limit_exceeded");
    drop(held);
    for reply in waiting {
        let reply = reply.await.unwrap();
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(reply.json()["choices"][0]["finish_reason"], "length");
    }
    assert_eq!(endpoint.waiting(), 0);

    // No max_tokens: the rest of the context that fits, about a million IDs
    // for the tiny model. Leaving after a few deltas frees the turn at once.
    for stream in [true, false] {
        let long = json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}],"stream":stream});
        let mut client = endpoint.connect();
        client.write_all(&chat(&key, &long)).await.unwrap();
        if stream {
            let mut seen = Vec::new();
            let mut buffer = [0; 4096];
            while seen
                .windows(17)
                .filter(|w| *w == b"reasoning_content")
                .count()
                < 3
            {
                let read = client.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0, "stream ended early");
                seen.extend_from_slice(&buffer[..read]);
            }
            assert!(String::from_utf8_lossy(&seen).starts_with("HTTP/1.1 200 OK\r\n"));
        } else {
            tokio::time::timeout(Duration::from_secs(60), async {
                while turn.try_lock().is_ok() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the generation takes the turn");
        }
        drop(client);
        let freed = tokio::time::timeout(Duration::from_secs(20), Arc::clone(&turn).lock_owned())
            .await
            .expect("a client that leaves cancels its generation");
        drop(freed);
        tokio::time::timeout(Duration::from_secs(20), async {
            while endpoint.waiting() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the reply ends");
    }
}

/// The real listener on a loopback TCP port: off unless requested, served
/// until `node/stop`, and refused on a port already in use. Run it inside
/// the loopback-only sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_live_loopback_listener() {
    let (tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key_file = tree.0.join("data").join("chat.key");

    // Off by default: no port, no key.
    assert!(
        openai::start(None, &data, &admission)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!key_file.exists());

    let running = openai::start(Some(0), &data, &admission)
        .await
        .unwrap()
        .expect("requested listener");
    let port = running.port();
    assert_ne!(port, 0);
    assert!(key_file.exists(), "the first enable creates the key");
    let key = key(&data);
    let host = format!("127.0.0.1:{port}");
    let auth = bearer(&key);
    let connect = async || TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    let models = exchange(
        connect().await,
        raw(
            "GET",
            "/v1/models",
            &[("Host", &host), ("Authorization", &auth)],
            "",
        ),
    )
    .await;
    assert_eq!(models.status, 200);
    assert_eq!(models.json()["data"][0]["id"], "nacre");

    let body = json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}],
        "max_tokens":3,"stream":true});
    let streamed = exchange(
        connect().await,
        raw(
            "POST",
            "/v1/chat/completions",
            &[
                ("Host", &host),
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            &body.to_string(),
        ),
    )
    .await;
    assert_eq!(streamed.status, 200);
    assert_eq!(streamed.header("transfer-encoding"), Some("chunked"));
    let events = streamed.events();
    assert_eq!(events.last().map(String::as_str), Some("[DONE]"));
    // Role, three reasoning deltas and the finish chunk.
    assert_eq!(events.len(), 6, "{events:?}");

    // HTTP/1.0 gets a close-delimited stream.
    let mut old = raw(
        "POST",
        "/v1/chat/completions",
        &[("Host", &host), ("Authorization", &auth)],
        &body.to_string(),
    );
    old.splice(
        ..b"POST /v1/chat/completions HTTP/1.1".len(),
        *b"POST /v1/chat/completions HTTP/1.0",
    );
    let reply = exchange(connect().await, old).await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("transfer-encoding"), None);
    assert_eq!(reply.events().last().map(String::as_str), Some("[DONE]"));

    // The port is taken: a second start is refused.
    match openai::start(Some(port), &data, &admission).await {
        Err(crate::failure::Failure::StatusRead { code, .. }) => {
            assert_eq!(code, crate::local::manifest::schema::Code::Busy);
        }
        other => panic!(
            "expected a busy port: {:?}",
            other.map(|running| running.map(|r| r.port()))
        ),
    }

    admission.update(|_, node| node.6.accept()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), running.finish())
        .await
        .expect("the listener closes on node/stop");
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
}

/// Serve the tiny model on `NACRE_OPENAI_DEMO_PORT` until the file named by
/// `NACRE_OPENAI_DEMO_STOP` appears, writing the key to
/// `NACRE_OPENAI_DEMO_KEY`. Used for a sandboxed HTTP client check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual: serves until a stop file appears"]
async fn openai_demo_listener() {
    let var = |name| std::env::var_os(name).unwrap_or_else(|| panic!("{name:?}"));
    let port = var("NACRE_OPENAI_DEMO_PORT")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let stop = std::path::PathBuf::from(var("NACRE_OPENAI_DEMO_STOP"));
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let running = openai::start(Some(port), &data, &admission)
        .await
        .unwrap()
        .unwrap();
    std::fs::write(var("NACRE_OPENAI_DEMO_KEY"), key(&data)).unwrap();
    eprintln!("{}", openai::startup_line(running.port()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1800);
    while !stop.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    admission.update(|_, node| node.6.accept()).unwrap();
    running.finish().await;
}

/// A fixture wait of one block: the stable release is genesis, one below
/// the fixture head.
fn short_wait(admission: &Admission<Node>, excluded: bool) {
    use nacre_order::node::{BehaviorStatus, Eligibility};

    admission
        .update(|_, node| {
            node.15.set_wait(Wait::fixture(1));
            if node.0.tip().release.point.height == 1 {
                let eligibility = if excluded {
                    Eligibility::genesis()
                        .advance(
                            1,
                            Some(0),
                            BehaviorStatus {
                                count: 1,
                                cleared_through: 0,
                                open_since: Some(1),
                            },
                        )
                        .unwrap()
                } else {
                    Eligibility::genesis()
                        .advance(1, None, BehaviorStatus::default())
                        .unwrap()
                };
                node.0.fixture_set_eligibility(eligibility);
            }
        })
        .unwrap();
}

fn models_reply(key: &str) -> Vec<u8> {
    raw(
        "GET",
        "/v1/models",
        &[("Host", HOST), ("Authorization", &bearer(key))],
        "",
    )
}

#[tokio::test]
async fn checked_cut_changes_default_and_stops_pinned_chat() {
    use nacre_order::node::{BehaviorStatus, Eligibility};
    use nacre_replay::Stage;

    let (_tree, admission, cli, _, _) = fixture_with_model_grants(&SCOPE).await;
    short_wait(&admission, false);
    publish_next(&admission, Stage::MainOne, 2..=2);
    let input = json!({"chat":{"messages":[{"role":"user","content":"Hi"}],"tools":[],"mode":"AA","max_tokens":1}});
    let wire = input.to_string();
    let started = local(&admission, "/v1/chat/complete", &cli, wire.as_bytes()).await;
    assert_eq!(started["ok"], true, "{started}");

    let clean = BehaviorStatus::default();
    let prior = Eligibility::genesis()
        .advance(1, None, clean)
        .unwrap()
        .advance(2, None, clean)
        .unwrap();
    publish_next(&admission, Stage::MainOne, 3..=3);
    admission
        .update(|_, node| {
            node.0
                .fixture_set_eligibility(prior.advance(3, Some(1), clean).unwrap());
        })
        .unwrap();
    assert_eq!(
        Chat::run_next(&admission),
        Some(Err(crate::local::manifest::schema::Code::StaleReference))
    );
    let answer = complete(&admission, &cli, &input["chat"]).await.unwrap();
    assert_eq!(answer["at"]["height"], "0");
}

#[tokio::test]
async fn discovery_and_chat_decline_a_lost_field() {
    use nacre_order::node::Select;
    use nacre_replay::Stage;

    let (tree, admission, cli, _, _) = fixture_with_model_grants(&SCOPE).await;
    short_wait(&admission, false);
    publish_next(&admission, Stage::MainOne, 2..=18);
    publish_next(&admission, Stage::MainTwo, 19..=19);
    let admission = Arc::new(admission);
    let field = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Height(18)).unwrap();
            let version = node.0.model_at(&pin).unwrap();
            let store = version.store();
            version
                .manifest()
                .fields()
                .keys()
                .map(|&digest| store.chunk_path(digest))
                .find(|path| path.is_file())
                .expect("fixture has a loose nonsynthetic field")
        })
        .unwrap();
    assert!(field.starts_with(&tree.0));
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let discover = || send(&endpoint, models_reply(&key));
    assert_eq!(
        discover().await.json()["data"][0]["nacre"]["selection"]["status"],
        "stable"
    );

    std::fs::remove_file(field).unwrap();
    let models = discover().await.json();
    assert_eq!(models["data"][0]["nacre"]["selection"], Json::Null);
    assert_eq!(models["data"][0]["nacre"]["reason"], "missing-data");
    let input = json!({"chat":{"messages":[{"role":"user","content":"Hi"}],"tools":[],"mode":"AA","max_tokens":1}});
    let started = local(
        &admission,
        "/v1/chat/complete",
        &cli,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(started["error"]["code"], "missing-data");
    assert!(Chat::run_next(&admission).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_stream_stops_after_the_generation_worker_finishes() {
    use nacre_order::node::Select;

    let (_tree, admission, _, _, head) = fixture_with_model_grants(&SCOPE).await;
    let (limit, turn, genesis) = admission
        .update(|_, node| {
            let limit = node
                .15
                .script_generation(&format!("</think>{}", "word ".repeat(20)), Reason::Length);
            (
                limit,
                node.15.engine().turn,
                node.0.read(Select::Height(0)).unwrap().release(),
            )
        })
        .unwrap();
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let body = json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}],"max_tokens":limit,"stream":true});
    let mut client = endpoint.connect_with_capacity(2048);
    client.write_all(&chat(&key, &body)).await.unwrap();
    let mut seen = Vec::new();
    let mut byte = [0];
    while !seen.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        seen.push(byte[0]);
    }
    let finished = tokio::time::timeout(Duration::from_secs(30), turn.lock_owned())
        .await
        .unwrap();
    admission
        .update(|_, node| {
            assert_eq!(node.0.read(Select::Head).unwrap().release(), head);
            node.0.fixture_select(genesis.block_id).unwrap();
        })
        .unwrap();
    drop(finished);
    let mut chunks = Vec::new();
    client.read_to_end(&mut chunks).await.unwrap();
    let reply = Reply {
        status: 200,
        head: String::from_utf8(seen).unwrap(),
        body: dechunk(&chunks),
    };
    let events = reply.events();
    assert_eq!(events.last().map(String::as_str), Some("[DONE]"));
    let last: Json = serde_json::from_str(&events[events.len() - 2]).unwrap();
    assert_eq!(last["error"]["code"], "selection_stopped", "{last}");
    assert!(events.len() < limit, "queued output was published");
}

#[tokio::test]
async fn json_completion_stops_when_its_release_is_replaced_at_the_final_step() {
    use nacre_order::node::Select;

    let (_tree, admission, _, _, head) = fixture_with_model_grants(&SCOPE).await;
    let (limit, genesis) = admission
        .update(|_, node| {
            let limit = node.15.script_generation("</think>Hello", Reason::Length);
            (limit, node.0.read(Select::Height(0)).unwrap().release())
        })
        .unwrap();
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    endpoint.after_generation(move || {
        admission
            .update(|_, node| {
                assert_eq!(node.0.read(Select::Head).unwrap().release(), head);
                node.0.fixture_select(genesis.block_id).unwrap();
            })
            .unwrap();
    });
    let body = json!({"model":"nacre-latest","messages":[{"role":"user","content":"Hi"}],"max_tokens":limit});
    let reply = send(&endpoint, chat(&key, &body)).await;
    assert_eq!(reply.status, 500);
    assert_eq!(reply.json()["error"]["code"], "selection_stopped");
}

/// CLI and MCP chat/complete, the OpenAI JSON reply, its stream and model
/// discovery all report the one Selection of the shared selector.
#[tokio::test]
async fn all_chat_entries_same_release() {
    let (_tree, admission, cli, mcp, head) = fixture_with_model_grants(&SCOPE).await;
    short_wait(&admission, false);
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let messages = json!([{"role":"user","content":"Hi"}]);

    let mut selections = Vec::new();
    for source in [None, Some(json!({"stable":true}))] {
        let mut input = json!({"messages":messages,"tools":[],"mode":"AA","max_tokens":2});
        if let Some(source) = source {
            input["source"] = source;
        }
        let completion = complete(&admission, &cli, &input).await.unwrap();
        assert_eq!(completion["at"]["height"], "0");
        selections.push(completion["selection"].clone());
    }
    // A scoped MCP chat job is approval-sensitive: it needs a trusted
    // decision before any job, whatever its source.
    let input = json!({"chat":{"messages":messages,"tools":[],"mode":"AA","max_tokens":2}});
    let refused = local(
        &admission,
        "/v1/chat/complete",
        &mcp,
        input.to_string().as_bytes(),
    )
    .await;
    assert_eq!(
        refused["error"]["code"], "human-action-required",
        "{refused}"
    );
    let mut fingerprints = Vec::new();
    for stream in [false, true] {
        let body = json!({"model":"nacre","messages":messages,"max_tokens":2,"stream":stream});
        let reply = send(&endpoint, chat(&key, &body)).await;
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let first = if stream {
            serde_json::from_str(&reply.events()[0]).unwrap()
        } else {
            reply.json()
        };
        assert_eq!(first["model"], "nacre");
        fingerprints.push(first["system_fingerprint"].clone());
        selections.push(first["nacre"]["selection"].clone());
    }
    let models = send(&endpoint, models_reply(&key)).await.json();
    selections.push(models["data"][0]["nacre"]["selection"].clone());

    let selection = &selections[0];
    assert!(
        selections.iter().all(|other| other == selection),
        "{selections:#?}"
    );
    assert_eq!(selection["status"], "stable");
    assert_eq!(selection["wait"], "1");
    assert_eq!(selection["age"], "1");
    assert_eq!(selection["warning"], "");
    assert_eq!(
        selection["checked"]["height"],
        head.point.height.to_string()
    );
    let release = nacre_store::Release::decode(
        &URL_SAFE_NO_PAD
            .decode(selection["release"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(release.point.height, 0);
    assert_ne!(release.block_id, head.block_id);
    let fingerprint = blake3::Hash::from_bytes(release.point.model).to_hex();
    assert_eq!(selection["fingerprint"], fingerprint.as_str());
    for value in fingerprints {
        assert_eq!(value, fingerprint.as_str());
    }
}

/// Before the stable wait, or with every candidate excluded, a default
/// request is refused before generation. Latest is never substituted.
#[tokio::test]
async fn no_warmup_fallback() {
    let (_tree, admission, cli, _, head) = fixture_with_model_grants(&SCOPE).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let messages = json!([{"role":"user","content":"Hi"}]);
    let input = json!({"chat":{"messages":messages,"tools":[],"mode":"AA","max_tokens":1}});

    for (findings, reason, next) in [
        (None, "waiting", json!("2016")),
        (Some(true), "no-candidate", Json::Null),
    ] {
        if let Some(excluded) = findings {
            short_wait(&admission, excluded);
        }
        let started = local(
            &admission,
            "/v1/chat/complete",
            &cli,
            input.to_string().as_bytes(),
        )
        .await;
        assert_eq!(started["ok"], false, "{started}");
        assert_eq!(started["error"]["code"], "unavailable", "{started}");
        for stream in [false, true] {
            let body = json!({"model":"nacre","messages":messages,"max_tokens":1,"stream":stream});
            let reply = send(&endpoint, chat(&key, &body)).await;
            assert_eq!(
                reply.status,
                503,
                "{}",
                String::from_utf8_lossy(&reply.body)
            );
            assert_eq!(reply.header("x-should-retry"), Some("false"));
            let error = reply.json();
            assert_eq!(error["error"]["code"], "release_unavailable");
            assert!(error.get("choices").is_none());
            if let Some(next) = next.as_str() {
                assert!(
                    error["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains(&format!("next possible height is {next}")),
                    "{error}"
                );
            }
        }
        let models = send(&endpoint, models_reply(&key)).await.json();
        let stable = &models["data"][0]["nacre"];
        assert_eq!(stable["selection"], Json::Null);
        assert_eq!(stable["reason"], reason);
        assert_eq!(stable["next_height"], next);
        // Explicit latest stays available, and only on request.
        let latest = &models["data"][1]["nacre"]["selection"];
        assert_eq!(latest["status"], "latest");
        assert_eq!(latest["checked"]["height"], head.point.height.to_string());
    }
    // With every candidate excluded, latest warns about the finding.
    let completion = complete(
        &admission,
        &cli,
        &json!({"source":{"latest":true},"messages":messages,"tools":[],"mode":"AA","max_tokens":1}),
    )
    .await
    .unwrap();
    assert_eq!(completion["selection"]["status"], "latest");
    assert!(
        completion["selection"]["warning"]
            .as_str()
            .unwrap()
            .contains("finding"),
        "{completion}"
    );
}

/// Explicit latest is only `{latest:true}` or `nacre-latest`. A stable
/// stream stops when a new finding excludes its release while it runs,
/// marking earlier deltas provisional. Latest keeps streaming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_opt_in_and_stream_reorg() {
    let (_tree, admission, cli, _, _) = fixture_with_model_grants(&SCOPE).await;
    short_wait(&admission, false);
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let messages = json!([{"role":"user","content":"Hi"}]);

    // Head and mixed selectors are no opt-in.
    for source in [
        json!({"head":true}),
        json!({"stable":false}),
        json!({"stable":true,"latest":true}),
        Json::Null,
    ] {
        let input = json!({"chat":{"source":source,"messages":messages,"tools":[],"mode":"AA","max_tokens":1}});
        let started = local(
            &admission,
            "/v1/chat/complete",
            &cli,
            input.to_string().as_bytes(),
        )
        .await;
        assert_eq!(
            started["error"]["code"], "invalid-argument",
            "{source}: {started}"
        );
    }

    let limit = admission
        .update(|_, node| {
            node.15
                .script_generation(&format!("</think>{}", "word ".repeat(3000)), Reason::Length)
        })
        .unwrap();
    for (model, stops) in [("nacre", true), ("nacre-latest", false)] {
        short_wait(&admission, false);
        let body = json!({"model":model,"messages":messages,"max_tokens":limit,"stream":true});
        let mut client = endpoint.connect();
        client.write_all(&chat(&key, &body)).await.unwrap();
        let mut seen = Vec::new();
        let mut buffer = [0; 4096];
        while seen.windows(7).filter(|w| *w == b"content").count() < 8 {
            let read = client.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "stream ended early");
            seen.extend_from_slice(&buffer[..read]);
        }
        // A new finding excludes the stable release mid-stream.
        short_wait(&admission, true);
        client.read_to_end(&mut seen).await.unwrap();
        let split = seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let reply = Reply {
            status: 200,
            head: String::from_utf8(seen[..split].to_vec()).unwrap(),
            body: dechunk(&seen[split + 4..]),
        };
        let mut events = reply.events();
        assert_eq!(events.pop().as_deref(), Some("[DONE]"));
        let first: Json = serde_json::from_str(&events[0]).unwrap();
        let status = if stops { "stable" } else { "latest" };
        assert_eq!(first["nacre"]["selection"]["status"], status);
        let last: Json = serde_json::from_str(events.last().unwrap()).unwrap();
        let deltas = events.len() - 2;
        if stops {
            assert_eq!(last["error"]["code"], "selection_stopped", "{last}");
            assert!(
                last["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("provisional")
            );
            assert!(deltas < limit, "no reply completes after the cut");
        } else {
            assert_eq!(last["choices"][0]["finish_reason"], "length", "{last}");
        }
    }
}

#[tokio::test]
async fn chat_key_cannot_list_or_decide_dashboard_requests() {
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let data = data_root(&admission);
    let auth = bearer(&key(&data));
    let endpoint = Endpoint::new(Arc::new(admission), data, PORT);
    let id = "ab".repeat(32);
    for (path, body) in [
        ("/v1/approval/list", json!({"limit":1})),
        ("/v1/approval/show", json!({"id":id})),
        ("/v1/approval/approve", json!({"id":id,"terms":id})),
        ("/v1/approval/deny", json!({"id":id})),
    ] {
        let reply = send(
            &endpoint,
            raw(
                "POST",
                path,
                &[
                    ("Host", HOST),
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                &body.to_string(),
            ),
        )
        .await;
        assert_eq!(reply.status, 404, "{path}");
        assert_eq!(reply.json()["error"]["code"], "unknown_url");
        assert!(reply.header("x-nacre-consent").is_none());
        assert_eq!(endpoint.waiting(), 0);
    }
}

#[tokio::test]
async fn remote_pledge_requires_human_action_on_the_chat_listener() {
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let data = data_root(&admission);
    let auth = bearer(&key(&data));
    let endpoint = Endpoint::new(Arc::new(admission), data, PORT);
    let body = r#"{"path":"private-pledge"}"#;
    let reply = send(
        &endpoint,
        raw(
            "POST",
            "/v1/work/pledge",
            &[
                ("Host", HOST),
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            body,
        ),
    )
    .await;
    assert_eq!(endpoint.waiting(), 0);
    assert!(
        !reply
            .body
            .windows(body.len())
            .any(|bytes| bytes == body.as_bytes())
    );
    assert_eq!(
        (reply.status, reply.json()["error"]["code"].as_str()),
        (403, Some("human-action-required"))
    );
}

#[tokio::test]
async fn chat_and_discovery_reject_oversized_bodies_with_bounded_errors() {
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let data = data_root(&admission);
    let auth = bearer(&key(&data));
    let endpoint = Endpoint::new(Arc::new(admission), data, PORT);
    let mut unexpected = Vec::new();
    for (method, path) in [
        ("POST", "/v1/chat/completions"),
        ("GET", "/v1/models"),
        ("GET", "/v1/models/nacre"),
        ("GET", "/v1/models/nacre-latest"),
    ] {
        let reply = send(
            &endpoint,
            raw(
                method,
                path,
                &[
                    ("Host", HOST),
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                    ("Content-Length", "16777217"),
                ],
                "",
            ),
        )
        .await;
        assert_eq!(endpoint.waiting(), 0);
        if reply.status != 413
            || reply.body.len() >= 1024
            || reply.json()["error"]["code"] != "request_too_large"
        {
            unexpected.push((path, reply.status, reply.body.len()));
        }
    }
    assert!(
        unexpected.is_empty(),
        "expected bounded size refusals, got {unexpected:?}"
    );
}

/// The human-only refusal answers only an authenticated POST that names a
/// human-only operation exactly. A missing key stays unauthenticated, other
/// methods and names keep the unknown-route refusal, and discovery without
/// a body or within the limit answers as before.
#[tokio::test]
async fn chat_listener_refusals_keep_other_paths_and_bodyless_discovery() {
    let (_tree, admission, _, _, _) = fixture_with_model_grants(&SCOPE).await;
    let data = data_root(&admission);
    let auth = bearer(&key(&data));
    let endpoint = Endpoint::new(Arc::new(admission), data, PORT);
    let body = r#"{"path":"private-pledge"}"#;
    let keyed = [
        ("Host", HOST),
        ("Content-Type", "application/json"),
        ("Authorization", auth.as_str()),
    ];
    let code = |reply: &Reply| (reply.status, reply.json()["error"]["code"].clone());
    for path in [
        "/v1/work/pledge",
        "/v1/work/repair-submit",
        "/v1/wallet/stake",
        "/v1/safety/open",
    ] {
        let reply = send(&endpoint, raw("POST", path, &keyed, body)).await;
        assert_eq!(
            code(&reply),
            (403, json!("human-action-required")),
            "{path}"
        );
        let text = String::from_utf8(reply.body).unwrap();
        assert!(!text.contains(&path[4..]) && !text.contains("private-pledge"));
        let reply = send(&endpoint, raw("POST", path, &keyed[..2], body)).await;
        assert_eq!(code(&reply), (401, json!("invalid_api_key")), "{path}");
        let reply = send(&endpoint, raw("GET", path, &keyed, "")).await;
        assert_eq!(code(&reply), (404, json!("unknown_url")), "{path}");
    }
    for path in [
        "/v1/work/pledged",
        "/v1/work",
        "/work/pledge",
        "/v1/v1/work/pledge",
        "/v1/WORK/PLEDGE",
    ] {
        let reply = send(&endpoint, raw("POST", path, &keyed, body)).await;
        assert_eq!(code(&reply), (404, json!("unknown_url")), "{path}");
    }
    assert_eq!(endpoint.waiting(), 0);
    let limit = JSON_BYTES.to_string();
    for length in [None, Some("0"), Some(limit.as_str())] {
        for path in ["/v1/models", "/v1/models/nacre", "/v1/models/nacre-latest"] {
            let mut headers = vec![("Host", HOST), ("Authorization", auth.as_str())];
            headers.extend(length.map(|length| ("Content-Length", length)));
            let reply = send(&endpoint, raw("GET", path, &headers, "")).await;
            assert_eq!(reply.status, 200, "{path} {length:?}");
        }
    }
}

#[tokio::test]
async fn generated_read_and_stop_calls_remain_data_until_a_separate_dispatch() {
    use crate::local::registry::dispatch::between_admission_and_start;
    use std::{cell::Cell, rc::Rc};

    let (_tree, admission, cli, _, _) =
        fixture_with_model_grants(&["chain/head", "chat/complete", "node/stop"]).await;
    let admission = Arc::new(admission);
    let data = data_root(&admission);
    let key = key(&data);
    let endpoint = Endpoint::new(Arc::clone(&admission), data, PORT);
    let names = ["nacre_chain_head", "nacre_node_stop"];
    let tools = names.map(|name| {
        json!({"type":"function","function":{
            "name":name, "description":"Local operation", "parameters":{"type":"object"}
        }})
    });
    let limit = admission.update(|_, node| node.15.script_generation(
        "</think>Proposed.<tool_call>nacre_chain_head</tool_call><tool_call>nacre_node_stop</tool_call><|observation|>",
        Reason::Stop,
    )).unwrap();
    let mut effects = StopEffectCounter {
        signal: admission.update(|_, node| node.6.subscribe()).unwrap(),
        count: 0,
    };
    let dispatched = Rc::new(Cell::new(false));
    let seen = Rc::clone(&dispatched);
    between_admission_and_start(move || seen.set(true));

    for stream in [false, true] {
        let request = json!({"model":"nacre-latest","messages":[{"role":"user","content":"Suggest next steps."}],
            "tools":tools, "max_tokens":limit, "stream":stream});
        let reply = send(&endpoint, chat(&key, &request)).await;
        assert_eq!(reply.status, 200);
        let calls = if stream {
            let mut events = reply.events();
            assert_eq!(events.pop().as_deref(), Some("[DONE]"));
            events
                .iter()
                .find_map(|event| {
                    let chunk: Json = serde_json::from_str(event).unwrap();
                    chunk["choices"][0]["delta"].get("tool_calls").cloned()
                })
                .unwrap()
        } else {
            let choice = &reply.json()["choices"][0];
            assert_eq!(choice["message"]["content"], "Proposed.");
            choice["message"]["tool_calls"].clone()
        };
        assert_eq!(calls.as_array().unwrap().len(), 2);
        for (index, name) in names.iter().enumerate() {
            assert_eq!(
                calls[index]["function"],
                json!({"name":name, "arguments":"{}"})
            );
        }
        assert!(!dispatched.get());
        assert_eq!(effects.count(), 0);
    }
    let head = local(&admission, "/v1/chain/head", &cli, b"{}").await;
    assert_eq!(head["ok"], true);
    assert!(dispatched.get());
    let stop = local(&admission, "/v1/node/stop", &cli, b"{}").await;
    assert_eq!(stop["data"]["accepted"], true);
    assert_eq!(effects.count(), 1);
}
