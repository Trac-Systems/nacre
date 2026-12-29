//! Private local profile 0 generation over a checked release.
//!
//! Every chat entry resolves its release through the shared selector in
//! `stable`: stable by default, latest only on explicit request. A job pins
//! that exact Release and stops when it leaves the checked branch or, for a
//! stable selection, when a new finding excludes it.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Hash, VarU64};
use nacre_crypto::Net;
use nacre_order::node::{At, ReadPin};
use nacre_scorer::{Generation, Mode, Reason, Scorer, T};
use nacre_text::{ArgumentKind, ArgumentSpec, FunctionSpec, JsonValue, Tokenizer};

use crate::status::Objects;

use super::{
    admit::{Admission, Authorized, Check, Identity, LocalJobPermit},
    branch::at_value,
    codec::{Value, write_value},
    daemon::Node,
    head::Intent,
    jobs::{Caps, operations::local_limits},
    manifest::schema::{Code, TEXT_BYTES},
    registry::Start,
    source::install,
    stable::{self, Refusal, Selection, Source, Wait},
};

pub(super) const OPERATION: &str = "chat/complete";

type Result<T> = std::result::Result<T, Code>;

pub(super) struct Chat {
    pub(super) openai_port: Option<u16>,
    tokenizer: Arc<Tokenizer>,
    model: PathBuf,
    pending: VecDeque<(LocalJobPermit, Arc<Plan>)>,
    ready: Arc<tokio::sync::Notify>,
    // One generation at a time across chat/complete jobs and the local
    // OpenAI-compatible listener.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// The configured stable wait.
    wait: Wait,
    #[cfg(test)]
    scripted_generation: Option<Generation>,
}

/// What a generation shares with the OpenAI-compatible adapter.
pub(super) struct Engine {
    pub(super) tokenizer: Arc<Tokenizer>,
    pub(super) model: PathBuf,
    pub(super) turn: Arc<tokio::sync::Mutex<()>>,
}

impl Chat {
    pub(super) fn new(tokenizer: Arc<Tokenizer>, model: PathBuf) -> Self {
        Self {
            openai_port: None,
            tokenizer,
            model,
            pending: VecDeque::new(),
            ready: Arc::default(),
            turn: Arc::default(),
            wait: Wait::DEFAULT,
            #[cfg(test)]
            scripted_generation: None,
        }
    }

    /// Use the configured stable wait from the node start.
    pub(super) fn set_wait(&mut self, wait: Wait) {
        self.wait = wait;
    }

    /// The configured stable wait, shared with default paid purchases.
    pub(super) fn wait(&self) -> Wait {
        self.wait
    }

    /// Resolve a chat source with the configured wait and checked eligibility.
    pub(super) fn select(
        &self,
        chain: &nacre_order::node::Coordinator<Objects>,
        net: Net,
        source: Source,
    ) -> std::result::Result<Selection, Refusal> {
        stable::select(chain, net, source, self.wait).map(|(selection, _)| selection)
    }

    #[cfg(test)]
    pub(super) fn script_generation(&mut self, text: &str, reason: Reason) -> usize {
        let ids = self.tokenizer.encode(text).unwrap();
        let len = ids.len();
        self.scripted_generation = Some(Generation { ids, reason });
        len
    }

    pub(super) fn engine(&self) -> Engine {
        Engine {
            tokenizer: Arc::clone(&self.tokenizer),
            model: self.model.clone(),
            turn: Arc::clone(&self.turn),
        }
    }

    pub(super) fn encode_text(&self, text: &str) -> Result<Vec<u32>> {
        self.tokenizer.encode(text).map_err(text_error)
    }

    pub(super) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let (ready, turn, mut stop) = admission.update(|_, node| {
            (
                Arc::clone(&node.15.ready),
                Arc::clone(&node.15.turn),
                node.6.subscribe(),
            )
        })?;
        let admission = Arc::clone(admission);
        Ok(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    () = ready.notified() => {}
                }
                let turn = tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    turn = Arc::clone(&turn).lock_owned() => turn,
                };
                let admission = Arc::clone(&admission);
                if tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    Self::run_next(&admission)
                })
                .await
                .is_err()
                {
                    break;
                }
            }
        }))
    }

    pub(super) fn run_next(admission: &Admission<Node>) -> Option<Result<()>> {
        let (permit, plan) = admission
            .update(|_, node| {
                let item = node.15.pending.pop_front();
                if !node.15.pending.is_empty() {
                    node.15.ready.notify_one();
                }
                item
            })
            .ok()??;
        let result = plan.run(admission, &permit);
        if let Err(code) = result {
            let _ = admission.update(|_, node| {
                node.6.check_open()?;
                node.7.fail(&plan.principal, permit.binding().id, code)
            });
        }
        Some(result)
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Plan {
    selection: Selection,
    principal: String,
    request: Request,
    #[cfg(test)]
    scripted_generation: Option<Generation>,
}

/// Admits a finished prefix of a generation. The job path uses `()`.
pub(super) trait Sink {
    /// Every check passed and generation is about to start.
    fn ready(&mut self) {}

    /// One generated ID the generator feeds back, in order. The final ID of a
    /// generation is only in its result.
    fn token(&mut self, _id: u32) -> Result<()> {
        Ok(())
    }
}

impl Sink for () {}

/// How the memory bound applies to the generation limit.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Limit {
    /// The requested limit must fit, as for chat/complete.
    Exact,
    /// The largest limit that fits, at most the requested one.
    Fit,
}

/// The parsed generation: visible content, the thinking span and validated
/// calls with their canonical arguments JSON. The calls are response data.
pub(super) struct Parsed {
    pub(super) reasoning: String,
    pub(super) content: String,
    pub(super) calls: Vec<(String, String)>,
    pub(super) finish: &'static str,
}

impl Plan {
    /// Resolve the source once with the shared selector and parse the
    /// request exactly as chat/complete admits a new job.
    pub(super) fn resolve(
        node: &Node,
        net: Net,
        principal: &str,
        chat: &Value,
    ) -> std::result::Result<Self, Refusal> {
        let source = Source::parse(chat.get("source"))?;
        let request = Request::parse(&node.15.tokenizer, chat)?;
        let selection = node.15.select(&node.0, net, source)?;
        Ok(Self {
            selection,
            principal: principal.into(),
            request,
            #[cfg(test)]
            scripted_generation: node.15.scripted_generation.clone(),
        })
    }

    /// Raise the limit to the rest of the context window.
    pub(super) fn extend_to_context(&mut self) {
        self.request.limit = u32::try_from(T - self.request.prompt.len()).unwrap_or(u32::MAX);
    }

    pub(super) fn selection(&self) -> &Selection {
        &self.selection
    }

    pub(super) fn prompt_len(&self) -> usize {
        self.request.prompt.len()
    }

    /// Revalidate the pinned selection on the current checked publication.
    pub(super) fn reopen<'a>(&self, node: &'a Node) -> Result<ReadPin<'a>> {
        stable::revalidate(&node.0, &self.selection)
    }

    fn run(&self, admission: &Admission<Node>, permit: &LocalJobPermit) -> Result<()> {
        let id = permit.binding().id;
        let (tokenizer, model) = admission.execute_local_job(permit, |node| {
            self.reopen(node)?;
            node.7.begin(&self.principal, id)?;
            Ok((Arc::clone(&node.15.tokenizer), node.15.model.clone()))
        })?;
        let check = || {
            admission.execute_local_job(permit, |node| {
                self.reopen(node)?;
                node.7.check_running(&self.principal, id)
            })
        };
        let output = self.generate(&model, Limit::Exact, check, &mut ())?;
        let message = self.request.message(&tokenizer, &output, id)?;
        let prompt = prompt_bytes(&self.request.prompt);
        let generation = output.encode_to_vec();
        admission.execute_local_job(permit, |node| {
            self.reopen(node)?;
            let at = At::from(self.selection.release);
            let selection = self.selection.value();
            node.7.finish_chat(
                &self.principal,
                id,
                &node.0,
                &prompt,
                &generation,
                |reference| {
                    Ok(object([
                        ("at", at_value(at)),
                        ("message", message.0),
                        ("finish_reason", string(message.1)),
                        ("generation", reference.into_value()),
                        ("selection", selection),
                    ]))
                },
            )
        })
    }
}

impl Plan {
    /// Pin the release, apply the memory bound and generate. The sink never
    /// changes the result, so a job and the adapter generate the same IDs.
    pub(super) fn generate(
        &self,
        model: &Path,
        limit: Limit,
        check: impl Fn() -> Result<()>,
        sink: &mut impl Sink,
    ) -> Result<Generation> {
        let store = install::open(model)?;
        let version = store
            .pin(&self.selection.release, |_| Ok(()))
            .map_err(install::store_failure)?;
        let config = version.manifest().config();
        let memory = nacre_scorer::forward::prefill_memory(config);
        let packed = nacre_scorer::cost::packed_bytes(config).map_err(score_error)?;
        let fixed = packed + memory.per_sequence + memory.per_forward_row + 16 * 1024 * 1024;
        let available = u128::from(nacre_host::available_memory().map_err(|_| Code::Unavailable)?);
        let prompt = self.request.prompt.len() as u128;
        let limit = match limit {
            Limit::Exact => self.request.limit,
            Limit::Fit => {
                let room = available.checked_sub(fixed).ok_or(Code::LimitExceeded)?;
                let positions = room.checked_div(memory.per_context_id).unwrap_or(u128::MAX);
                let fit = positions
                    .saturating_sub(prompt)
                    .min(u128::from(self.request.limit));
                u32::try_from(fit)
                    .ok()
                    .filter(|&fit| fit != 0)
                    .ok_or(Code::LimitExceeded)?
            }
        };
        let positions = prompt + u128::from(limit);
        if fixed + positions * memory.per_context_id > available {
            return Err(Code::LimitExceeded);
        }
        check()?;
        #[cfg(test)]
        if let Some(output) = &self.scripted_generation {
            // Replace inference only. Match the generator's sink protocol:
            // the final ID arrives in the result rather than the prefix.
            assert!(output.ids.len() <= limit as usize);
            let (_, prefix) = output.ids.split_last().expect("scripted output IDs");
            sink.ready();
            for &id in prefix {
                check()?;
                sink.token(id)?;
            }
            return Ok(output.clone());
        }
        let scorer = Scorer::from_pinned(&version).map_err(score_error)?;
        sink.ready();
        self.request.generate(&scorer, limit, check, sink)
    }

    /// Parse a finished generation with the chat/complete rules.
    pub(super) fn parse_output(
        &self,
        tokenizer: &Tokenizer,
        generation: &Generation,
    ) -> Result<Parsed> {
        self.request.parsed(tokenizer, generation)
    }
}

pub(super) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, ()>> {
    let limits = local_limits(check)?;
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let plan = if let Some(Intent::Chat(plan)) = check.pinned {
        plan.reopen(node)?;
        Arc::clone(plan)
    } else {
        let chat = check.input.get("chat").ok_or(Code::InvalidArgument)?;
        Arc::new(
            Plan::resolve(node, check.net, invoking.principal, chat)
                .map_err(Refusal::request_code)?,
        )
    };
    Ok(Authorized {
        intent: Intent::Chat(plan),
        limits,
        authority: (),
        debit: Default::default(),
    })
}

pub(super) fn start(call: Start<'_>) -> Result<Value> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Chat(plan) = intent else {
        return Err(Code::Internal);
    };
    let permit = control.local_job.ok_or(Code::Internal)?;
    let binding = permit.binding();
    let pin = stable::revalidate(&node.0, &plan.selection)?;
    node.15
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    node.7.queue(
        (binding, OPERATION),
        &plan.principal,
        &pin,
        Caps {
            requests: permit.requests(),
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        },
        0,
        None,
    )?;
    node.15.pending.push_back((permit, Arc::clone(plan)));
    node.15.ready.notify_one();
    Ok(object([(
        "job_id",
        string(blake3::Hash::from_bytes(binding.id).to_hex().as_str()),
    )]))
}

#[derive(PartialEq, Eq)]
struct Request {
    prompt: Vec<u32>,
    mode: Mode,
    limit: u32,
    functions: Vec<FunctionSpec>,
}

impl Request {
    fn parse(tokenizer: &Tokenizer, chat: &Value) -> Result<Self> {
        let bad = Code::InvalidArgument;
        let limit = chat
            .get("max_tokens")
            .and_then(Value::as_u32)
            .filter(|&n| n != 0)
            .ok_or(bad)?;
        let mode = chat.get("mode").and_then(Value::as_str).ok_or(bad)?;
        let mode =
            Mode::decode_exact(&URL_SAFE_NO_PAD.decode(mode).map_err(|_| bad)?).map_err(|_| bad)?;
        let tools = chat.get("tools").ok_or(bad)?;
        let input = object([
            ("messages", chat.get("messages").ok_or(bad)?.clone()),
            ("tools", tools.clone()),
            ("add_generation_prompt", Value::Bool(true)),
        ]);
        let mut raw = Vec::new();
        write_value(&mut raw, &input, 0).map_err(|_| bad)?;
        let prompt = tokenizer.encode_chat_json(&raw).map_err(text_error)?;
        if !prompt.ends_with(&nacre_text::GENERATION_SUFFIX) {
            return Err(bad);
        }
        if limit as usize > T - prompt.len() {
            return Err(Code::LimitExceeded);
        }
        let mut names = BTreeSet::new();
        let functions = tools
            .as_array()
            .ok_or(bad)?
            .iter()
            .map(|tool| {
                let spec = function(tool)?;
                if !names.insert(spec.name.clone()) {
                    return Err(bad);
                }
                Ok(spec)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            prompt,
            mode,
            limit,
            functions,
        })
    }

    fn generate(
        &self,
        scorer: &Scorer,
        limit: u32,
        check: impl Fn() -> Result<()>,
        sink: &mut impl Sink,
    ) -> Result<Generation> {
        let mut session = scorer.session().map_err(score_error)?;
        let (&last, prefix) = self.prompt.split_last().ok_or(Code::Internal)?;
        for &id in prefix {
            check()?;
            session.push_hidden(id).map_err(score_error)?;
        }
        let mut refusal = None;
        // The first ID fed back is the prompt's last ID. Later ones were generated.
        let mut generated = false;
        nacre_scorer::generate(&[last], limit, self.mode, |id| {
            check()
                .and_then(|()| {
                    if std::mem::replace(&mut generated, true) {
                        sink.token(id)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|code| {
                    refusal = Some(code);
                    nacre_scorer::Error::Projection("local chat authority")
                })?;
            session.push(id)
        })
        .map_err(|error| refusal.unwrap_or_else(|| score_error(error)))
    }

    fn parsed(&self, tokenizer: &Tokenizer, generation: &Generation) -> Result<Parsed> {
        let parsed = if generation.reason == Reason::Length
            && !generation.ids.contains(&nacre_text::THINK_CLOSE)
        {
            // A length limit can fall entirely inside reasoning. Close the
            // span only for validation; publish the untouched output IDs.
            let mut ids = generation.ids.clone();
            ids.push(nacre_text::THINK_CLOSE);
            tokenizer.parse_output(&ids, nacre_text::Thinking::Open, &self.functions)
        } else {
            tokenizer.parse_output(&generation.ids, nacre_text::Thinking::Open, &self.functions)
        }
        .map_err(text_error)?;
        let finish = match (parsed.calls.is_empty(), generation.reason) {
            (false, _) => "tool_calls",
            (true, Reason::Stop) => "stop",
            (true, Reason::Length) => "length",
        };
        let calls = parsed
            .calls
            .into_iter()
            .map(|call| {
                let arguments = JsonValue::Object(call.arguments)
                    .to_json()
                    .map_err(text_error)?;
                if arguments.len() > TEXT_BYTES {
                    return Err(Code::TooLarge);
                }
                Ok((call.name, arguments))
            })
            .collect::<Result<_>>()?;
        Ok(Parsed {
            reasoning: parsed.reasoning,
            content: parsed.content,
            calls,
            finish,
        })
    }

    fn message(
        &self,
        tokenizer: &Tokenizer,
        generation: &Generation,
        id: Hash,
    ) -> Result<(Value, &'static str)> {
        let parsed = self.parsed(tokenizer, generation)?;
        let content = if parsed.content.len() <= TEXT_BYTES {
            parsed.content
        } else {
            "[Content exceeds the display limit. See the raw generation.]".into()
        };
        let mut message = BTreeMap::from([
            ("role".into(), string("assistant")),
            ("content".into(), Value::String(content)),
        ]);
        if !parsed.calls.is_empty() {
            let id = blake3::Hash::from_bytes(id).to_hex();
            let calls = parsed
                .calls
                .into_iter()
                .enumerate()
                .map(|(index, (name, arguments))| {
                    object([
                        ("type", string("function")),
                        ("id", Value::String(format!("call_{id}_{index}"))),
                        (
                            "function",
                            object([
                                ("name", Value::String(name)),
                                ("arguments", Value::String(arguments)),
                            ]),
                        ),
                    ])
                })
                .collect();
            message.insert("tool_calls".into(), Value::Array(calls));
        }
        Ok((Value::Object(message), parsed.finish))
    }
}

fn function(tool: &Value) -> Result<FunctionSpec> {
    let bad = Code::InvalidArgument;
    let tool = tool.get("function").ok_or(bad)?;
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or(bad)?;
    let schema = tool.get("parameters").ok_or(bad)?;
    if let Some(kind) = schema.get("type")
        && kind.as_str() != Some("object")
    {
        return Err(bad);
    }
    let mut required = BTreeSet::new();
    if let Some(keys) = schema.get("required") {
        for key in keys.as_array().ok_or(bad)? {
            if !required.insert(key.as_str().ok_or(bad)?) {
                return Err(bad);
            }
        }
    }
    let mut arguments = BTreeMap::new();
    if let Some(properties) = schema.get("properties") {
        let properties = properties.as_object().ok_or(bad)?;
        if properties.len() > nacre_text::MAX_ARGUMENTS {
            return Err(Code::TooLarge);
        }
        for (key, spec) in properties {
            if key.is_empty() || spec.as_object().is_none() {
                return Err(bad);
            }
            let kind = match spec.get("type").map(Value::as_str) {
                Some(Some("string")) => ArgumentKind::String,
                Some(Some("boolean")) => ArgumentKind::Boolean,
                Some(Some("integer")) => ArgumentKind::Integer,
                Some(Some("number")) => ArgumentKind::Number,
                Some(Some("object")) => ArgumentKind::Object,
                Some(Some("array")) => ArgumentKind::Array,
                Some(Some("null")) => ArgumentKind::Null,
                None => ArgumentKind::Json,
                _ => return Err(bad),
            };
            arguments.insert(
                key.clone(),
                ArgumentSpec {
                    kind,
                    required: required.remove(key.as_str()),
                },
            );
        }
    }
    if !required.is_empty() {
        return Err(bad);
    }
    Ok(FunctionSpec {
        name: name.into(),
        arguments,
    })
}

fn prompt_bytes(ids: &[u32]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(ids.len() * 4 + 3);
    VarU64(ids.len() as u64).encode(&mut raw);
    for id in ids {
        id.encode(&mut raw);
    }
    raw
}

fn score_error(error: nacre_scorer::Error) -> Code {
    match error {
        nacre_scorer::Error::Allocation(_) | nacre_scorer::Error::Resource(_) => {
            Code::LimitExceeded
        }
        _ => Code::Unavailable,
    }
}

fn text_error(error: nacre_text::Error) -> Code {
    match error {
        nacre_text::Error::Allocation(_) => Code::LimitExceeded,
        nacre_text::Error::EncodingLimit | nacre_text::Error::EncodingIdsLimit => Code::TooLarge,
        _ => Code::InvalidArgument,
    }
}

fn string(text: &str) -> Value {
    Value::String(text.into())
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::local::codec::OperationCodec;

    /// The Chat source accepts only the closed ChatSource forms, while other
    /// operations keep their Select.
    #[test]
    fn chat_source_rejects_head_and_mixed_selectors() {
        let chat = |source: Option<&str>| {
            let source = source.map_or(String::new(), |source| format!(r#""source":{source},"#));
            format!(
                r#"{{"chat":{{{source}"messages":[{{"role":"user","content":"Hi"}}],"tools":[],"mode":"AA","max_tokens":1}}}}"#
            )
        };
        let codec = OperationCodec::new(OPERATION).unwrap();
        let decode = |source| {
            codec
                .decode_request(chat(source).as_bytes())
                .and_then(|input| Source::parse(input.get("chat").unwrap().get("source")))
        };
        assert_eq!(decode(None), Ok(Source::Stable));
        assert_eq!(decode(Some(r#"{"stable":true}"#)), Ok(Source::Stable));
        assert_eq!(decode(Some(r#"{"latest":true}"#)), Ok(Source::Latest));
        assert_eq!(decode(Some(r#"{"height":"0"}"#)), Ok(Source::Height(0)));
        for source in [
            r#"{"head":true}"#,
            r#"{"stable":false}"#,
            r#"{"latest":false}"#,
            r#"{"stable":true,"latest":true}"#,
            r#"{"latest":true,"height":"0"}"#,
            "null",
            "{}",
            r#"{"recent":true}"#,
        ] {
            assert_eq!(decode(Some(source)), Err(Code::InvalidArgument), "{source}");
        }
        // Other Select uses keep head.
        let info = OperationCodec::new("model/info").unwrap();
        assert!(info.decode_request(br#"{"source":{"head":true}}"#).is_ok());
    }

    #[test]
    fn local_tools_validate_inert_calls_and_keep_stop_ids() {
        let tokenizer =
            Tokenizer::load(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap()).unwrap();
        let tools = json!([{
            "type":"function",
            "function":{
                "name":"nacre_node_stop",
                "description":"Fixture tool",
                "parameters":{"type":"object","properties":{"count":{"type":"integer"}},"required":["count"]}
            }
        }]);
        let messages = json!([
            {"role":"user","content":"Check this."},
            {"role":"assistant","content":"","tool_calls":[{
                "id":"call1","type":"function","function":{"name":"nacre_node_stop","arguments":"{\"count\":1}"}
            }]},
            {"role":"tool","tool_call_id":"call1","content":"Fixture reply"}
        ]);
        let request = json!({"chat":{
            "source":{"stable":true},"messages":messages,"tools":tools,"mode":"AA","max_tokens":64
        }});
        let input = OperationCodec::new(OPERATION)
            .unwrap()
            .decode_request(&request.to_string().into_bytes())
            .unwrap();
        let request = Request::parse(&tokenizer, input.get("chat").unwrap()).unwrap();
        let expected = tokenizer
            .encode_chat_json(
                json!({
                    "messages":messages,"tools":tools,"add_generation_prompt":true
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
        assert_eq!(request.prompt, expected);
        assert!(request.prompt.ends_with(&nacre_text::GENERATION_SUFFIX));

        let prefix = "</think>Ready<tool_call>nacre_node_stop<arg_key>count</arg_key><arg_value>";
        let suffix = "</arg_value></tool_call>";
        let frame = tokenizer.encode(&format!("{prefix}2{suffix}")).unwrap();
        for stop in nacre_text::STOP_IDS {
            let ids = [frame.as_slice(), &[stop]].concat();
            let original = Generation {
                ids: ids.clone(),
                reason: Reason::Stop,
            };
            let (message, finish) = request.message(&tokenizer, &original, [3; 32]).unwrap();
            assert_eq!(finish, "tool_calls");
            assert_eq!(
                message.get("content").and_then(Value::as_str),
                Some("Ready")
            );
            let calls = message.get("tool_calls").and_then(Value::as_array).unwrap();
            assert_eq!(calls.len(), 1);
            let function = calls[0].get("function").unwrap();
            assert_eq!(
                function.get("name").and_then(Value::as_str),
                Some("nacre_node_stop")
            );
            assert_eq!(
                function.get("arguments").and_then(Value::as_str),
                Some(r#"{"count":2}"#)
            );
            assert_eq!(
                Generation::decode_exact(&original.encode_to_vec())
                    .unwrap()
                    .ids,
                ids
            );
        }
        for args in ["true", "{", "1.5"] {
            let ids = tokenizer
                .encode(&format!("{prefix}{args}{suffix}<|observation|>"))
                .unwrap();
            let generation = Generation {
                ids,
                reason: Reason::Stop,
            };
            assert!(matches!(
                request.message(&tokenizer, &generation, [0; 32]),
                Err(Code::InvalidArgument)
            ));
        }
        for frame in [
            "</think><tool_call>nacre_node_stop</tool_call><|observation|>",
            "</think><tool_call>unknown</tool_call><|observation|>",
            "</think><tool_call>nacre_node_stop<arg_key>count</arg_key><arg_value>2",
        ] {
            let ids = tokenizer.encode(frame).unwrap();
            let reason = if ids.last().is_some_and(|&id| nacre_text::is_stop(id)) {
                Reason::Stop
            } else {
                Reason::Length
            };
            assert!(matches!(
                request.message(&tokenizer, &Generation { ids, reason }, [0; 32]),
                Err(Code::InvalidArgument)
            ));
        }

        let ids = tokenizer
            .encode(&format!(
                "</think>{}<|endoftext|>",
                "word ".repeat(TEXT_BYTES)
            ))
            .unwrap();
        let generation = Generation {
            ids,
            reason: Reason::Stop,
        };
        let (message, finish) = request.message(&tokenizer, &generation, [0; 32]).unwrap();
        assert_eq!(finish, "stop");
        assert!(
            message
                .get("content")
                .and_then(Value::as_str)
                .unwrap()
                .contains("raw generation")
        );
        assert_eq!(
            Generation::decode_exact(&generation.encode_to_vec()).unwrap(),
            generation
        );
    }
}
