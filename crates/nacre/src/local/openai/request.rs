//! OpenAI chat request bodies mapped onto the chat/complete input.
//!
//! Every field is either mapped, accepted at a value that changes nothing,
//! or refused with a 400 naming it. The mapped input then passes the chat
//! operation's own codec, so its bounds apply unchanged.

use std::{collections::BTreeSet, fmt};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Encode;
use nacre_scorer::Mode;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value as Json, json};

use super::super::{
    codec::{OperationCodec, Value},
    manifest::schema::{Code, LABEL_BYTES, TEXT_BYTES},
};
use super::reply::ApiError;

type Result<T> = std::result::Result<T, ApiError>;

/// Spec 13 §1.1 `Chat`: `[Message,256]` and `[Tool,128]`.
const MESSAGES: usize = 256;
const TOOLS: usize = nacre_text::MAX_TOOLS;
const CALLS: usize = nacre_text::MAX_CALLS;
/// Generation already ends at these IDs, which content never contains.
const TEMPLATE_STOPS: [&str; 3] = ["<|endoftext|>", "<|user|>", "<|observation|>"];

const FIELDS: &[&str] = &[
    "audio",
    "frequency_penalty",
    "function_call",
    "functions",
    "logit_bias",
    "logprobs",
    "max_completion_tokens",
    "max_tokens",
    "messages",
    "metadata",
    "modalities",
    "model",
    "n",
    "parallel_tool_calls",
    "prediction",
    "presence_penalty",
    "prompt_cache_key",
    "reasoning_effort",
    "response_format",
    "safety_identifier",
    "seed",
    "service_tier",
    "stop",
    "store",
    "stream",
    "stream_options",
    "temperature",
    "tool_choice",
    "tools",
    "top_logprobs",
    "top_p",
    "user",
    "verbosity",
    "web_search_options",
];

pub(super) struct ChatRequest {
    /// The requested alias, echoed in the reply.
    pub(super) model: &'static str,
    /// The chat/complete `chat` input, as its codec decoded it.
    pub(super) chat: Value,
    /// No max_tokens: use the rest of the context that fits in memory.
    pub(super) default_limit: bool,
    pub(super) stream: bool,
    pub(super) include_usage: bool,
}

pub(super) fn parse(body: &[u8]) -> Result<ChatRequest> {
    let Strict(body) = serde_json::from_slice(body)
        .map_err(|error| ApiError::invalid(format!("The body is not valid JSON: {error}.")))?;
    let body = body
        .as_object()
        .ok_or_else(|| ApiError::invalid("The body must be a JSON object."))?;
    if let Some(field) = body.keys().find(|key| !FIELDS.contains(&key.as_str())) {
        return Err(ApiError::unknown_parameter(field));
    }
    let request = Fields(body);

    // Each alias maps to exactly one ChatSource: no default, adapter or
    // retry selects latest.
    let (model, source) = match request.get("model") {
        Some(Json::String(model)) if model == super::MODEL => {
            (super::MODEL, json!({"stable": true}))
        }
        Some(Json::String(model)) if model == super::LATEST => {
            (super::LATEST, json!({"latest": true}))
        }
        Some(Json::String(model)) => return Err(ApiError::model_not_found(model)),
        _ => return Err(ApiError::invalid("model is required and must be a string.")),
    };
    request.neutral()?;
    let mode = request.mode()?;
    let limit = request.limit()?;
    request.stop()?;
    let (stream, include_usage) = request.stream()?;
    let tools = request.tools()?;
    request.tool_choice(tools.is_empty())?;
    let messages = request.messages()?;

    let input = json!({"chat":{
        "source": source,
        "messages": messages,
        "tools": tools,
        "mode": URL_SAFE_NO_PAD.encode(mode.encode_to_vec()),
        "max_tokens": limit.unwrap_or(1),
    }});
    let raw = serde_json::to_vec(&input).map_err(|_| ApiError::from_code(Code::Internal, PHASE))?;
    let codec = OperationCodec::new(super::super::chat::OPERATION)
        .map_err(|code| ApiError::from_code(code, PHASE))?;
    let mut decoded = codec
        .decode_request(&raw)
        .map_err(|code| ApiError::from_code(code, PHASE))?;
    let Value::Object(fields) = &mut decoded else {
        return Err(ApiError::from_code(Code::Internal, PHASE));
    };
    let chat = fields
        .remove("chat")
        .ok_or_else(|| ApiError::from_code(Code::Internal, PHASE))?;
    Ok(ChatRequest {
        model,
        chat,
        default_limit: limit.is_none(),
        stream,
        include_usage,
    })
}

const PHASE: super::reply::Phase = super::reply::Phase::Request;

struct Fields<'a>(&'a Map<String, Json>);

impl Fields<'_> {
    /// A present, non-null field.
    fn get(&self, name: &str) -> Option<&Json> {
        self.0.get(name).filter(|value| !value.is_null())
    }

    /// Fields that are only accepted where they change nothing.
    fn neutral(&self) -> Result<()> {
        let number = |name: &str, neutral: f64| match self.get(name) {
            None => Ok(()),
            Some(value) if value.as_f64() == Some(neutral) => Ok(()),
            Some(Json::Number(_)) => Err(ApiError::unsupported(
                name,
                format!(
                    "{name} must be {neutral} (or omitted): the local model does not support it."
                ),
            )),
            Some(_) => Err(ApiError::invalid(format!("{name} must be a number."))),
        };
        number("n", 1.0)?;
        number("presence_penalty", 0.0)?;
        number("frequency_penalty", 0.0)?;
        number("top_logprobs", 0.0)?;
        match self.get("logprobs") {
            None | Some(Json::Bool(false)) => {}
            Some(Json::Bool(true)) => {
                return Err(ApiError::unsupported(
                    "logprobs",
                    "logprobs are not supported.",
                ));
            }
            Some(_) => return Err(ApiError::invalid("logprobs must be a boolean.")),
        }
        match self.get("logit_bias") {
            None => {}
            Some(Json::Object(bias)) if bias.is_empty() => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "logit_bias",
                    "logit_bias is not supported.",
                ));
            }
        }
        match self.get("response_format") {
            None => {}
            Some(format) if *format == json!({"type":"text"}) => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "response_format",
                    "Only response_format {\"type\":\"text\"} is supported: JSON output cannot be enforced.",
                ));
            }
        }
        match self.get("store") {
            None | Some(Json::Bool(false)) => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "store",
                    "store must be false: the local endpoint keeps no completions.",
                ));
            }
        }
        match self.get("service_tier").map(Json::as_str) {
            None | Some(Some("auto" | "default")) => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "service_tier",
                    "service_tier must be \"auto\" or \"default\".",
                ));
            }
        }
        match self.get("modalities") {
            None => {}
            Some(modalities) if *modalities == json!(["text"]) => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "modalities",
                    "Only text output is supported.",
                ));
            }
        }
        for (name, reason) in [
            ("audio", "Audio output is not supported."),
            ("prediction", "Predicted outputs are not supported."),
            (
                "reasoning_effort",
                "reasoning_effort is not supported: the tokenizer profile fixes reasoning effort at Max.",
            ),
            ("verbosity", "verbosity is not supported."),
            ("web_search_options", "Web search is not supported."),
            (
                "functions",
                "functions is deprecated and not supported. Use tools.",
            ),
            (
                "function_call",
                "function_call is deprecated and not supported. Use tool_choice.",
            ),
        ] {
            if self.get(name).is_some() {
                return Err(ApiError::unsupported(name, reason));
            }
        }
        // Identifiers and tags that never reach the model.
        for name in ["user", "prompt_cache_key", "safety_identifier"] {
            if self.get(name).is_some_and(|value| !value.is_string()) {
                return Err(ApiError::invalid(format!("{name} must be a string.")));
            }
        }
        if self.get("metadata").is_some_and(|value| !value.is_object()) {
            return Err(ApiError::invalid("metadata must be an object."));
        }
        Ok(())
    }

    /// Greedy unless sampling is asked for. Sampling is the chat operation's
    /// seeded mode: the full softmax at temperature 1.
    fn mode(&self) -> Result<Mode> {
        let temperature = match self.get("temperature") {
            None => None,
            Some(value) => Some(
                value
                    .as_f64()
                    .filter(|t| (0.0..=2.0).contains(t))
                    .ok_or_else(|| {
                        ApiError::invalid("temperature must be a number from 0 to 2.")
                    })?,
            ),
        };
        let seed = match self.get("seed") {
            None => None,
            Some(value) => Some(
                value
                    .as_i64()
                    .map(|seed| seed as u64)
                    .or_else(|| value.as_u64())
                    .ok_or_else(|| ApiError::invalid("seed must be an integer."))?,
            ),
        };
        let top_p = match self.get("top_p") {
            None => None,
            Some(value) => Some(
                value
                    .as_f64()
                    .filter(|p| *p > 0.0 && *p <= 1.0)
                    .ok_or_else(|| {
                        ApiError::invalid("top_p must be a number above 0 and at most 1.")
                    })?,
            ),
        };
        let mode = match (temperature, seed) {
            (None, None) => Mode::Greedy,
            (Some(0.0), _) => Mode::Greedy,
            (None | Some(1.0), Some(seed)) => Mode::Seeded(seed_bytes(seed)),
            (Some(1.0), None) => {
                let mut seed = [0; 32];
                getrandom::fill(&mut seed)
                    .map_err(|_| ApiError::from_code(Code::Internal, PHASE))?;
                Mode::Seeded(seed)
            }
            (Some(_), _) => {
                return Err(ApiError::unsupported(
                    "temperature",
                    "temperature must be 0 (greedy) or 1 (sampling from the model's distribution); omit it for greedy decoding.",
                ));
            }
        };
        // Greedy always picks a token inside any nucleus.
        if matches!(mode, Mode::Seeded(_)) && top_p.is_some_and(|p| p != 1.0) {
            return Err(ApiError::unsupported(
                "top_p",
                "top_p must be 1 when sampling: nucleus sampling is not supported.",
            ));
        }
        Ok(mode)
    }

    fn limit(&self) -> Result<Option<u32>> {
        let read = |name: &str| match self.get(name) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .filter(|&n| n != 0)
                .and_then(|n| u32::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| {
                    ApiError::invalid(format!("{name} must be an integer from 1 to {}.", u32::MAX))
                }),
        };
        match (read("max_tokens")?, read("max_completion_tokens")?) {
            (Some(a), Some(b)) if a != b => Err(ApiError::invalid(
                "max_tokens and max_completion_tokens differ. Send one of them.",
            )),
            (a, b) => Ok(a.or(b)),
        }
    }

    /// Generation always ends at the template's stop IDs. A stop sequence
    /// naming one of them is already honored; any other one is refused.
    fn stop(&self) -> Result<()> {
        let stops: Vec<&Json> = match self.get("stop") {
            None => return Ok(()),
            Some(stop @ Json::String(_)) => vec![stop],
            Some(Json::Array(stops)) if stops.len() <= 4 => stops.iter().collect(),
            Some(_) => {
                return Err(ApiError::invalid(
                    "stop must be a string or up to 4 strings.",
                ));
            }
        };
        for stop in stops {
            match stop.as_str() {
                Some(stop) if TEMPLATE_STOPS.contains(&stop) => {}
                Some(_) => {
                    return Err(ApiError::unsupported(
                        "stop",
                        "Custom stop sequences are not supported. Generation stops at the chat template's own stop tokens (<|endoftext|>, <|user|>, <|observation|>).",
                    ));
                }
                None => return Err(ApiError::invalid("stop must be a string or strings.")),
            }
        }
        Ok(())
    }

    fn stream(&self) -> Result<(bool, bool)> {
        let stream = match self.get("stream") {
            None => false,
            Some(Json::Bool(stream)) => *stream,
            Some(_) => return Err(ApiError::invalid("stream must be a boolean.")),
        };
        let Some(options) = self.get("stream_options") else {
            return Ok((stream, false));
        };
        if !stream {
            return Err(ApiError::invalid(
                "stream_options is only allowed when stream is true.",
            ));
        }
        let options = options
            .as_object()
            .ok_or_else(|| ApiError::invalid("stream_options must be an object."))?;
        let mut include_usage = false;
        for (key, value) in options {
            match (key.as_str(), value) {
                ("include_usage", Json::Bool(value)) => include_usage = *value,
                // Padding against network observers; the reply never leaves loopback.
                ("include_obfuscation", Json::Bool(_)) => {}
                ("include_usage" | "include_obfuscation", Json::Null) => {}
                ("include_usage" | "include_obfuscation", _) => {
                    return Err(ApiError::invalid(format!(
                        "stream_options.{key} must be a boolean."
                    )));
                }
                _ => {
                    return Err(ApiError::unknown_parameter(&format!(
                        "stream_options.{key}"
                    )));
                }
            }
        }
        Ok((stream, include_usage))
    }

    fn tools(&self) -> Result<Vec<Json>> {
        let tools = match self.get("tools") {
            None => return Ok(Vec::new()),
            Some(Json::Array(tools)) => tools,
            Some(_) => return Err(ApiError::invalid("tools must be an array.")),
        };
        if tools.len() > TOOLS {
            return Err(ApiError::too_large(format!(
                "The local chat operation accepts at most {TOOLS} tools."
            )));
        }
        tools
            .iter()
            .enumerate()
            .map(|(index, tool)| tool_definition(index, tool))
            .collect()
    }

    fn tool_choice(&self, no_tools: bool) -> Result<()> {
        match self.get("tool_choice") {
            None => {}
            Some(Json::String(choice)) if choice == "auto" => {}
            Some(Json::String(choice)) if choice == "none" && no_tools => {}
            Some(_) => {
                return Err(ApiError::unsupported(
                    "tool_choice",
                    "Only tool_choice \"auto\" is supported: the model decides whether to call a tool.",
                ));
            }
        }
        match self.get("parallel_tool_calls") {
            None | Some(Json::Bool(true)) => Ok(()),
            Some(Json::Bool(false)) => Err(ApiError::unsupported(
                "parallel_tool_calls",
                "parallel_tool_calls false is not supported: the model may call several tools.",
            )),
            Some(_) => Err(ApiError::invalid("parallel_tool_calls must be a boolean.")),
        }
    }

    fn messages(&self) -> Result<Vec<Json>> {
        let messages = match self.get("messages") {
            Some(Json::Array(messages)) if !messages.is_empty() => messages,
            _ => return Err(ApiError::invalid("messages must be a non-empty array.")),
        };
        if messages.len() > MESSAGES {
            return Err(ApiError::too_large(format!(
                "The local chat operation accepts at most {MESSAGES} messages."
            )));
        }
        messages
            .iter()
            .enumerate()
            .map(|(index, message)| self::message(index, message))
            .collect()
    }
}

fn tool_definition(index: usize, tool: &Json) -> Result<Json> {
    let at = format!("tools[{index}]");
    let tool = object(&at, tool, &["type", "function"])?;
    if tool.get("type").and_then(Json::as_str) != Some("function") {
        return Err(ApiError::unsupported(
            &format!("{at}.type"),
            "Only function tools are supported.",
        ));
    }
    let at = format!("{at}.function");
    let function = object(
        &at,
        tool.get("function")
            .ok_or_else(|| ApiError::invalid(format!("{at} is required.")))?,
        &["name", "description", "parameters", "strict"],
    )?;
    let name = label(&format!("{at}.name"), function.get("name"))?;
    let description = match function.get("description") {
        None | Some(Json::Null) => "",
        Some(Json::String(description)) => {
            text(&format!("{at}.description"), description)?;
            description
        }
        Some(_) => {
            return Err(ApiError::invalid(format!(
                "{at}.description must be a string."
            )));
        }
    };
    match function.get("strict") {
        None | Some(Json::Null | Json::Bool(false)) => {}
        Some(_) => {
            return Err(ApiError::unsupported(
                &format!("{at}.strict"),
                "strict schemas are not supported: arguments are checked for their declared types only.",
            ));
        }
    }
    // OpenAI: omitted parameters declare a function without arguments.
    let parameters = match function.get("parameters") {
        None | Some(Json::Null) => json!({}),
        Some(parameters @ Json::Object(_)) => parameters.clone(),
        Some(_) => {
            return Err(ApiError::invalid(format!(
                "{at}.parameters must be an object."
            )));
        }
    };
    Ok(json!({"type":"function","function":{
        "name": name, "description": description, "parameters": parameters,
    }}))
}

/// One OpenAI message as a chat/complete `Message`.
fn message(index: usize, message: &Json) -> Result<Json> {
    let at = format!("messages[{index}]");
    let role = message
        .get("role")
        .and_then(Json::as_str)
        .ok_or_else(|| ApiError::invalid(format!("{at}.role is required.")))?;
    let (role, allowed): (&str, &[&str]) = match role {
        // OpenAI's developer messages are the system messages of newer models.
        "system" | "developer" => ("system", &["role", "content", "name"]),
        "user" => ("user", &["role", "content", "name"]),
        "assistant" => (
            "assistant",
            &[
                "role",
                "content",
                "name",
                "tool_calls",
                "reasoning_content",
                "refusal",
                "audio",
                "function_call",
                "annotations",
            ],
        ),
        "tool" => ("tool", &["role", "content", "tool_call_id"]),
        "function" => {
            return Err(ApiError::unsupported(
                &format!("{at}.role"),
                "function messages are deprecated and not supported. Use tool messages.",
            ));
        }
        _ => return Err(ApiError::invalid(format!("{at}.role is not a chat role."))),
    };
    let fields = object(&at, message, allowed)?;
    let mut mapped = Map::new();
    mapped.insert("role".into(), json!(role));
    if let Some(name) = fields.get("name").filter(|name| !name.is_null()) {
        mapped.insert(
            "name".into(),
            json!(label(&format!("{at}.name"), Some(name))?),
        );
    }
    let content = match fields.get("content") {
        None | Some(Json::Null) if role == "assistant" => String::new(),
        None | Some(Json::Null) => {
            return Err(ApiError::invalid(format!("{at}.content is required.")));
        }
        Some(content) => visible(&format!("{at}.content"), content)?,
    };
    let content = if role == "assistant" {
        for (field, neutral) in [
            ("refusal", Json::Null),
            ("audio", Json::Null),
            ("function_call", Json::Null),
        ] {
            if fields.get(field).is_some_and(|value| *value != neutral) {
                return Err(ApiError::unsupported(
                    &format!("{at}.{field}"),
                    format!("Assistant {field} values are not supported in the history."),
                ));
            }
        }
        if fields
            .get("annotations")
            .is_some_and(|value| !value.is_null() && *value != json!([]))
        {
            return Err(ApiError::unsupported(
                &format!("{at}.annotations"),
                "Annotations are not supported in the history.",
            ));
        }
        if let Some(calls) = fields.get("tool_calls").filter(|calls| !calls.is_null()) {
            mapped.insert("tool_calls".into(), tool_calls(&at, calls)?);
        }
        match fields.get("reasoning_content") {
            None | Some(Json::Null) => content,
            // The profile 0 template renders an assistant turn as <think>reasoning</think>content
            // and splits a content holding </think> the same way, which is how
            // the chat operation's Message carries earlier reasoning.
            Some(Json::String(reasoning)) => {
                if reasoning.contains("<think>") || reasoning.contains("</think>") {
                    return Err(ApiError::invalid(format!(
                        "{at}.reasoning_content may not contain thinking tags."
                    )));
                }
                format!("{reasoning}</think>{content}")
            }
            Some(_) => {
                return Err(ApiError::invalid(format!(
                    "{at}.reasoning_content must be a string."
                )));
            }
        }
    } else {
        content
    };
    text(&format!("{at}.content"), &content)?;
    mapped.insert("content".into(), json!(content));
    if role == "tool" {
        let id = label(&format!("{at}.tool_call_id"), fields.get("tool_call_id"))?;
        mapped.insert("tool_call_id".into(), json!(id));
    }
    Ok(Json::Object(mapped))
}

fn tool_calls(at: &str, calls: &Json) -> Result<Json> {
    let calls = calls
        .as_array()
        .ok_or_else(|| ApiError::invalid(format!("{at}.tool_calls must be an array.")))?;
    if calls.len() > CALLS {
        return Err(ApiError::too_large(format!(
            "{at}.tool_calls has more than {CALLS} calls."
        )));
    }
    calls
        .iter()
        .enumerate()
        .map(|(index, call)| {
            let at = format!("{at}.tool_calls[{index}]");
            let call = object(&at, call, &["id", "type", "function"])?;
            let id = label(&format!("{at}.id"), call.get("id"))?;
            if call.get("type").and_then(Json::as_str) != Some("function") {
                return Err(ApiError::unsupported(
                    &format!("{at}.type"),
                    "Only function tool calls are supported.",
                ));
            }
            let function = object(
                &format!("{at}.function"),
                call.get("function")
                    .ok_or_else(|| ApiError::invalid(format!("{at}.function is required.")))?,
                &["name", "arguments"],
            )?;
            let name = label(&format!("{at}.function.name"), function.get("name"))?;
            let arguments = function
                .get("arguments")
                .and_then(Json::as_str)
                .ok_or_else(|| {
                    ApiError::invalid(format!("{at}.function.arguments must be a JSON string."))
                })?;
            text(&format!("{at}.function.arguments"), arguments)?;
            Ok(json!({"id": id, "type": "function", "function": {
                "name": name, "arguments": arguments,
            }}))
        })
        .collect()
}

/// A string, or text parts joined as the profile 0 template joins content blocks.
fn visible(at: &str, content: &Json) -> Result<String> {
    match content {
        Json::String(text) => Ok(text.clone()),
        Json::Array(parts) => {
            let mut joined = String::new();
            for (index, part) in parts.iter().enumerate() {
                let at = format!("{at}[{index}]");
                let kind = part.get("type").and_then(Json::as_str);
                match kind {
                    Some("text") => {
                        let part = object(&at, part, &["type", "text"])?;
                        joined.push_str(part.get("text").and_then(Json::as_str).ok_or_else(
                            || ApiError::invalid(format!("{at}.text must be a string.")),
                        )?);
                    }
                    Some(kind @ ("image_url" | "input_audio" | "file" | "refusal" | "image")) => {
                        return Err(ApiError::unsupported(
                            &at,
                            format!(
                                "{kind} content parts are not supported: this endpoint is text only."
                            ),
                        ));
                    }
                    _ => {
                        return Err(ApiError::invalid(format!(
                            "{at} is not a text content part."
                        )));
                    }
                }
            }
            Ok(joined)
        }
        _ => Err(ApiError::invalid(format!(
            "{at} must be a string or text parts."
        ))),
    }
}

fn object<'a>(at: &str, value: &'a Json, allowed: &[&str]) -> Result<&'a Map<String, Json>> {
    let object = value
        .as_object()
        .ok_or_else(|| ApiError::invalid(format!("{at} must be an object.")))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ApiError::unknown_parameter(&format!("{at}.{key}")));
    }
    Ok(object)
}

/// A required name or ID within the chat operation's Label bound.
fn label<'a>(at: &str, value: Option<&'a Json>) -> Result<&'a str> {
    let value = value
        .and_then(Json::as_str)
        .ok_or_else(|| ApiError::invalid(format!("{at} is required and must be a string.")))?;
    if value.len() > LABEL_BYTES {
        return Err(ApiError::too_large(format!(
            "{at} is {} bytes; the local chat operation accepts at most {LABEL_BYTES}.",
            value.len()
        )));
    }
    Ok(value)
}

/// The chat operation's Text bound.
fn text(at: &str, value: &str) -> Result<()> {
    if value.len() > TEXT_BYTES {
        return Err(ApiError::too_large(format!(
            "{at} is {} bytes; the local chat operation accepts at most {TEXT_BYTES} bytes per text.",
            value.len()
        )));
    }
    Ok(())
}

fn seed_bytes(seed: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes
}

/// A JSON value that refuses duplicate object keys at any depth.
struct Strict(Json);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Json, E> {
        Ok(Json::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Json, E> {
        Ok(Json::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Json, E> {
        serde_json::Number::from_f64(value)
            .map(Json::Number)
            .ok_or_else(|| E::custom("a non-finite number"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Json, E> {
        Ok(Json::String(value.into()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Json, E> {
        Ok(Json::String(value))
    }

    fn visit_unit<E>(self) -> std::result::Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Json, A::Error> {
        let mut object = Map::new();
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let Strict(value) = map.next_value()?;
            if !keys.insert(key.clone()) {
                return Err(de::Error::custom(format_args!("duplicate key `{key}`")));
            }
            object.insert(key, value);
        }
        Ok(Json::Object(object))
    }
}
