//! OpenAI-shaped reply bodies and errors.

use serde_json::{Value as Json, json};

use super::super::{
    chat::Parsed,
    codec::write_value,
    manifest::schema::Code,
    stable::{Refusal, Selection, Unavailable},
};

/// An error in the OpenAI shape. Messages never quote prompts or keys.
#[cfg_attr(test, derive(Debug))]
pub(super) struct ApiError {
    pub(super) status: u16,
    kind: &'static str,
    code: Option<&'static str>,
    param: Option<String>,
    pub(super) message: String,
    /// False for a failure that would repeat on retry. OpenAI SDKs read
    /// `x-should-retry` before retrying a 5xx.
    pub(super) retry: bool,
}

/// Where a chat operation code arose, which decides what it means here.
#[derive(Clone, Copy)]
pub(super) enum Phase {
    /// Resolving the source and parsing the mapped request.
    Request,
    /// Pinning the release, the memory bound and generation.
    Generation,
    /// Parsing the generated IDs against the request's tools.
    Output,
}

impl ApiError {
    fn new(status: u16, kind: &'static str, code: Option<&'static str>, message: String) -> Self {
        Self {
            status,
            kind,
            code,
            param: None,
            message,
            retry: true,
        }
    }

    pub(super) fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request_error", None, message.into())
    }

    /// A parameter whose value would change behavior in a way this
    /// endpoint cannot honor.
    pub(super) fn unsupported(param: &str, message: impl Into<String>) -> Self {
        Self {
            param: Some(param.into()),
            ..Self::new(
                400,
                "invalid_request_error",
                Some("unsupported_value"),
                message.into(),
            )
        }
    }

    pub(super) fn unknown_parameter(param: &str) -> Self {
        Self {
            param: Some(param.into()),
            ..Self::new(
                400,
                "invalid_request_error",
                Some("unknown_parameter"),
                format!("Unrecognized request argument supplied: {param}"),
            )
        }
    }

    pub(super) fn too_large(message: impl Into<String>) -> Self {
        Self::new(
            413,
            "invalid_request_error",
            Some("request_too_large"),
            message.into(),
        )
    }

    pub(super) fn host() -> Self {
        Self::new(
            400,
            "invalid_request_error",
            Some("invalid_host"),
            "The Host header must be 127.0.0.1:<port> or localhost:<port> of this listener.".into(),
        )
    }

    pub(super) fn browser(header: &str) -> Self {
        Self::new(
            403,
            "permission_error",
            Some("browser_request"),
            format!(
                "The {header} header is refused: web pages may not use the local chat endpoint."
            ),
        )
    }

    pub(super) fn unauthenticated() -> Self {
        Self::new(
            401,
            "invalid_request_error",
            Some("invalid_api_key"),
            "Missing or incorrect API key. Show the local chat key with `nacre chat key`.".into(),
        )
    }

    pub(super) fn unknown_url(method: &str, path: &str) -> Self {
        Self::new(
            404,
            "invalid_request_error",
            Some("unknown_url"),
            format!(
                "Unknown request URL: {method} {path}. This endpoint serves GET /v1/models and POST /v1/chat/completions."
            ),
        )
    }

    /// A local operation reserved for a person at the node's private
    /// terminal. The fixed text names no path and quotes nothing sent.
    pub(super) fn human_only() -> Self {
        Self::new(
            403,
            "permission_error",
            Some(Code::HumanActionRequired.as_str()),
            "Only a person at the node's private terminal can run this operation. This endpoint serves GET /v1/models and POST /v1/chat/completions.".into(),
        )
    }

    pub(super) fn model_not_found(model: &str) -> Self {
        Self::new(
            404,
            "invalid_request_error",
            Some("model_not_found"),
            format!(
                "The model `{model}` does not exist. The local node serves `{}` (the stable release) and `{}` (the latest checked release, on explicit request).",
                super::MODEL,
                super::LATEST
            ),
        )
    }

    pub(super) fn busy(queue: usize) -> Self {
        Self::new(
            429,
            "requests",
            Some("rate_limit_exceeded"),
            format!(
                "The local model is busy: one generation runs at a time and {queue} more may wait. Retry later."
            ),
        )
    }

    pub(super) fn not_ready() -> Self {
        Self::new(
            500,
            "server_error",
            Some("node_stopping"),
            "The node is stopping.".into(),
        )
    }

    fn deterministic(mut self) -> Self {
        self.retry = false;
        self
    }

    /// The selector declined before generation. Nothing else is substituted.
    pub(super) fn unavailable(unavailable: Unavailable) -> Self {
        let mut message = unavailable.reason.text().to_owned();
        if let Some(height) = unavailable.earliest {
            message.push_str(&format!(" The next possible height is {height}."));
        }
        Self::new(503, "server_error", Some("release_unavailable"), message).deterministic()
    }

    /// Map a refused selection.
    pub(super) fn selection(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Code(code) => Self::from_code(code, Phase::Request),
            Refusal::Unavailable(unavailable) => Self::unavailable(unavailable),
        }
    }

    /// Map a chat operation code. The codes match a chat/complete job.
    pub(super) fn from_code(code: Code, phase: Phase) -> Self {
        let label = code.as_str();
        match (phase, code) {
            (Phase::Request, Code::InvalidArgument) => Self::invalid(
                "The request does not fit the local chat operation: check roles, tool call IDs, tool definitions and arguments (integers only in JSON values, at most 16 levels deep).",
            ),
            (Phase::Request, Code::TooLarge) => Self::too_large(
                "The request exceeds the local chat operation's limits (256 messages, 128 tools, 4096 bytes per text, 128 bytes per name or ID).",
            ),
            (Phase::Request, Code::LimitExceeded) => Self::new(
                400,
                "invalid_request_error",
                Some("context_length_exceeded"),
                format!(
                    "The prompt plus max_tokens exceed the model's {}-token context.",
                    nacre_scorer::T
                ),
            ),
            (Phase::Generation, Code::LimitExceeded) => Self::new(
                500,
                "server_error",
                Some("insufficient_memory"),
                "This machine has too little free memory for the prompt plus max_tokens. Lower max_tokens or free memory.".into(),
            )
            .deterministic(),
            (Phase::Output, Code::TooLarge) => Self::new(
                500,
                "server_error",
                Some("invalid_generation"),
                "The model produced tool call arguments larger than 4096 bytes, which the chat operation refuses.".into(),
            )
            .deterministic(),
            (Phase::Output, _) => Self::new(
                500,
                "server_error",
                Some("invalid_generation"),
                "The model's output is not a valid reply for this request (for example a tool call that does not match the request's tools). The chat operation refuses the same output.".into(),
            )
            .deterministic(),
            (_, Code::Busy) => Self::not_ready(),
            (Phase::Generation, Code::StaleReference) => Self::new(
                500,
                "server_error",
                Some("selection_stopped"),
                "The selected release left the checked branch, or a new finding excluded it, while the request ran. Earlier deltas are provisional. Send a new request to select a release again.".into(),
            ),
            (_, Code::StaleReference | Code::WrongBranch) => Self::new(
                500,
                "server_error",
                Some(label),
                "The model release changed while the request ran. Retry.".into(),
            ),
            (_, Code::NotFound | Code::MissingData | Code::Unverified) => Self::new(
                500,
                "server_error",
                Some(label),
                "The node has no verified, installed model release to chat with yet.".into(),
            )
            .deterministic(),
            _ => Self::new(
                500,
                "server_error",
                Some(label),
                format!("The local chat operation failed ({label})."),
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn body_code(&self) -> Option<&'static str> {
        self.code
    }

    pub(super) fn body(&self) -> Vec<u8> {
        json!({"error":{
            "message": self.message,
            "type": self.kind,
            "param": self.param,
            "code": self.code,
        }})
        .to_string()
        .into_bytes()
    }
}

/// Identity shared by a completion and all of its chunks.
pub(super) struct Meta {
    /// Hex of the request's random ID, as tool call IDs use it.
    pub(super) id: String,
    pub(super) created: u64,
    /// The requested alias, echoed in every chunk.
    pub(super) model: &'static str,
    /// The selected model hash.
    pub(super) fingerprint: String,
    /// The shared Selection under `nacre.selection`.
    pub(super) selection: Json,
}

impl Meta {
    fn completion_id(&self) -> String {
        format!("chatcmpl-{}", self.id)
    }

    fn tool_calls(&self, calls: &[(String, String)], indexed: bool) -> Json {
        calls
            .iter()
            .enumerate()
            .map(|(index, (name, arguments))| {
                let mut call = json!({
                    "id": format!("call_{}_{index}", self.id),
                    "type": "function",
                    "function": {"name": name, "arguments": arguments},
                });
                if indexed {
                    call["index"] = json!(index);
                }
                call
            })
            .collect()
    }

    pub(super) fn completion(&self, parsed: &Parsed, usage: &Usage) -> Vec<u8> {
        let mut message = json!({
            "role": "assistant",
            "content": content(parsed),
            "reasoning_content": reasoning(parsed),
            "refusal": null,
        });
        if !parsed.calls.is_empty() {
            message["tool_calls"] = self.tool_calls(&parsed.calls, false);
        }
        json!({
            "id": self.completion_id(),
            "object": "chat.completion",
            "created": self.created,
            "model": self.model,
            "system_fingerprint": self.fingerprint,
            "choices": [{
                "index": 0,
                "message": message,
                "logprobs": null,
                "finish_reason": parsed.finish,
            }],
            "usage": usage.json(),
            "nacre": {"selection": self.selection},
        })
        .to_string()
        .into_bytes()
    }

    fn chunk(&self, delta: Json, finish: Option<&str>, usage: bool) -> Vec<u8> {
        let mut chunk = json!({
            "id": self.completion_id(),
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "system_fingerprint": self.fingerprint,
            "choices": [{
                "index": 0,
                "delta": delta,
                "logprobs": null,
                "finish_reason": finish,
            }],
        });
        if usage {
            chunk["usage"] = Json::Null;
        }
        chunk.to_string().into_bytes()
    }

    /// The first chunk carries the Selection as initial stream metadata.
    pub(super) fn role_chunk(&self, usage: bool) -> Vec<u8> {
        let chunk = self.chunk(json!({"role":"assistant","content":""}), None, usage);
        let mut chunk: Json = serde_json::from_slice(&chunk).unwrap_or(Json::Null);
        chunk["nacre"] = json!({"selection": self.selection});
        chunk.to_string().into_bytes()
    }

    pub(super) fn delta_chunk(&self, delta: &super::stream::Delta, usage: bool) -> Vec<u8> {
        let delta = match delta {
            super::stream::Delta::Reasoning(text) => json!({ "reasoning_content": text }),
            super::stream::Delta::Content(text) => json!({ "content": text }),
        };
        self.chunk(delta, None, usage)
    }

    pub(super) fn calls_chunk(&self, calls: &[(String, String)], usage: bool) -> Vec<u8> {
        self.chunk(
            json!({"tool_calls": self.tool_calls(calls, true)}),
            None,
            usage,
        )
    }

    pub(super) fn finish_chunk(&self, finish: &str, usage: bool) -> Vec<u8> {
        self.chunk(json!({}), Some(finish), usage)
    }

    pub(super) fn usage_chunk(&self, usage: &Usage) -> Vec<u8> {
        json!({
            "id": self.completion_id(),
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "system_fingerprint": self.fingerprint,
            "choices": [],
            "usage": usage.json(),
        })
        .to_string()
        .into_bytes()
    }
}

/// Token counts over the exact rendered prompt and generated IDs.
pub(super) struct Usage {
    pub(super) prompt: usize,
    pub(super) completion: usize,
    pub(super) reasoning: usize,
}

impl Usage {
    pub(super) fn of(prompt: usize, ids: &[u32]) -> Self {
        Self {
            prompt,
            completion: ids.len(),
            reasoning: ids
                .iter()
                .position(|&id| id == nacre_text::THINK_CLOSE)
                .unwrap_or(ids.len()),
        }
    }

    fn json(&self) -> Json {
        json!({
            "prompt_tokens": self.prompt,
            "completion_tokens": self.completion,
            "total_tokens": self.prompt + self.completion,
            "completion_tokens_details": {"reasoning_tokens": self.reasoning},
        })
    }
}

/// OpenAI returns null content for a reply that is only tool calls.
fn content(parsed: &Parsed) -> Json {
    if parsed.content.is_empty() && !parsed.calls.is_empty() {
        Json::Null
    } else {
        Json::String(parsed.content.clone())
    }
}

fn reasoning(parsed: &Parsed) -> Json {
    if parsed.reasoning.is_empty() {
        Json::Null
    } else {
        Json::String(parsed.reasoning.clone())
    }
}

/// One alias with the Selection a request would resolve now, or null with
/// the specific reason and the next possible height when known.
pub(super) fn model(alias: &str, selection: Result<Selection, Refusal>) -> Json {
    let nacre = match selection {
        Ok(selection) => json!({"selection": selection_json(&selection)}),
        Err(refusal) => {
            let (reason, message, next) = match refusal {
                Refusal::Unavailable(unavailable) => (
                    unavailable.reason.label(),
                    unavailable.reason.text(),
                    unavailable.earliest.map(|height| height.to_string()),
                ),
                Refusal::Code(code) => (
                    code.as_str(),
                    "The node has no verified, installed model release to chat with yet.",
                    None,
                ),
            };
            json!({"selection": null, "reason": reason, "message": message, "next_height": next})
        }
    };
    json!({
        "id": alias,
        "object": "model",
        "created": 0,
        "owned_by": "nacre",
        "nacre": nacre,
    })
}

pub(super) fn models(models: Vec<Json>) -> Vec<u8> {
    json!({"object":"list","data":models})
        .to_string()
        .into_bytes()
}

/// The shared Selection in its local JSON form.
pub(super) fn selection_json(selection: &Selection) -> Json {
    let mut raw = Vec::new();
    write_value(&mut raw, &selection.value(), 0)
        .ok()
        .and_then(|()| serde_json::from_slice(&raw).ok())
        .unwrap_or(Json::Null)
}
