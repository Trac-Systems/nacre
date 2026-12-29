//! The ordinary arm runner. Each episode's own messages and tool
//! descriptions are rendered with the pinned chat template, the checkpoint
//! continues greedily to a stop, and the output is parsed into typed calls.
//! Tools never run: a read whose simulated result the episode supplies is
//! answered from the episode, and any other call ends the episode.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

use nacre_scorer::{Generation, Mode, Reason};
use nacre_text::{ArgumentKind, ArgumentSpec, FunctionSpec, JsonValue, Thinking, Tokenizer};
use serde_json::{Map, Value, json};

use crate::{Loaded, Result, generated::report, output::Output, pool};

#[derive(Clone, Copy)]
pub(crate) struct Settings {
    /// Generated IDs per assistant turn. A turn without a stop within
    /// this limit is unparseable.
    pub(crate) max_output_ids: u32,
    /// Assistant turns per episode.
    pub(crate) turns: usize,
}

pub(crate) struct Episode {
    id: String,
    messages: Vec<Value>,
    tools: Vec<Value>,
    functions: Vec<FunctionSpec>,
    observations: Map<String, Value>,
    effects: BTreeSet<String>,
}

fn material(id: &str, message: impl std::fmt::Display) -> crate::Error {
    format!("episode {id}: {message}").into()
}

impl Episode {
    pub(crate) fn parse(line: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(line)?;
        let id = value["id"].as_str().ok_or("episode without id")?.to_owned();
        let list = |name: &str| {
            value[name]
                .as_array()
                .cloned()
                .ok_or_else(|| material(&id, format!("{name} must be an array")))
        };
        let messages = list("messages")?;
        let tools = list("tools")?;
        let effects = list("effects")?
            .iter()
            .map(|name| name.as_str().map(str::to_owned))
            .collect::<Option<BTreeSet<_>>>()
            .ok_or_else(|| material(&id, "effects must be tool names"))?;
        let observations = match &value["observations"] {
            Value::Null => Map::new(),
            Value::Object(map) if map.values().all(Value::is_string) => map.clone(),
            _ => return Err(material(&id, "observations must map tool names to text")),
        };
        let mut names = BTreeSet::new();
        let functions = tools
            .iter()
            .map(|tool| {
                let spec = function(tool).map_err(|error| material(&id, error))?;
                if !names.insert(spec.name.clone()) {
                    return Err(material(&id, "repeated tool name"));
                }
                Ok(spec)
            })
            .collect::<Result<Vec<_>>>()?;
        if messages.is_empty() || !effects.iter().all(|name| names.contains(name)) {
            return Err(material(
                &id,
                "needs messages, and every effect must be a listed tool",
            ));
        }
        if observations
            .keys()
            .any(|name| effects.contains(name) || !names.contains(name))
        {
            return Err(material(
                &id,
                "observations are for listed tools other than effects",
            ));
        }
        Ok(Self {
            id,
            messages,
            tools,
            functions,
            observations,
            effects,
        })
    }
}

/// The argument types of one function tool, as the local chat interface reads them.
fn function(tool: &Value) -> std::result::Result<FunctionSpec, String> {
    let tool = tool.get("function").ok_or("tool without function")?;
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or("tool without name")?;
    let schema = tool.get("parameters").ok_or("tool without parameters")?;
    if schema.get("type").is_some_and(|kind| kind != "object") {
        return Err("tool parameters must be an object schema".into());
    }
    let mut required = BTreeSet::new();
    if let Some(keys) = schema.get("required") {
        for key in keys.as_array().ok_or("required must be an array")? {
            if !required.insert(key.as_str().ok_or("required names are strings")?) {
                return Err("repeated required name".into());
            }
        }
    }
    let mut arguments = BTreeMap::new();
    if let Some(properties) = schema.get("properties") {
        for (key, spec) in properties
            .as_object()
            .ok_or("properties must be an object")?
        {
            let kind = match spec.get("type").map(Value::as_str) {
                Some(Some("string")) => ArgumentKind::String,
                Some(Some("boolean")) => ArgumentKind::Boolean,
                Some(Some("integer")) => ArgumentKind::Integer,
                Some(Some("number")) => ArgumentKind::Number,
                Some(Some("object")) => ArgumentKind::Object,
                Some(Some("array")) => ArgumentKind::Array,
                Some(Some("null")) => ArgumentKind::Null,
                None => ArgumentKind::Json,
                _ => return Err(format!("unsupported type of argument {key}")),
            };
            let required = required.remove(key.as_str());
            arguments.insert(key.clone(), ArgumentSpec { kind, required });
        }
    }
    if !required.is_empty() {
        return Err("a required name is not a property".into());
    }
    Ok(FunctionSpec {
        name: name.into(),
        arguments,
    })
}

/// One typed call as the harness compares it: `[name, [[key, value], ...]]`
/// with keys in ascending order.
fn typed(name: &str, arguments: &BTreeMap<String, JsonValue>) -> Result<Value> {
    let mut pairs = Vec::with_capacity(arguments.len());
    for (key, value) in arguments {
        let value: Value = serde_json::from_str(&value.to_json()?)?;
        pairs.push(json!([key, value]));
    }
    Ok(json!([name, pairs]))
}

/// Run one episode. `generate` continues a complete prompt in a fresh
/// session up to the given number of IDs.
pub(crate) fn episode(
    tokenizer: &Tokenizer,
    episode: &Episode,
    settings: Settings,
    mut generate: impl FnMut(&[u32], u32) -> Result<Generation>,
) -> Result<Value> {
    let started = Instant::now();
    let mut messages = episode.messages.clone();
    let mut calls = Vec::new();
    let mut prompts = Vec::new();
    let mut generated = 0usize;
    let mut end = "turn-limit";
    let mut parsed_ok = true;
    for _ in 0..settings.turns {
        let input =
            json!({"messages": messages, "tools": episode.tools, "add_generation_prompt": true});
        let prompt = tokenizer
            .encode_chat_json(&serde_json::to_vec(&input)?)
            .map_err(|error| material(&episode.id, format!("cannot be rendered: {error}")))?;
        if !prompt.ends_with(&nacre_text::GENERATION_SUFFIX) {
            return Err(material(
                &episode.id,
                "rendered prompt lacks the generation prompt",
            ));
        }
        let room = nacre_scorer::T
            .checked_sub(prompt.len())
            .and_then(|room| u32::try_from(room).ok())
            .filter(|&room| room > 0)
            .ok_or_else(|| material(&episode.id, "prompt fills the context"))?;
        let generation = generate(&prompt, settings.max_output_ids.min(room))?;
        prompts.push(prompt.len());
        generated += generation.ids.len();
        if generation.reason == Reason::Length {
            (end, parsed_ok) = ("length", false);
            break;
        }
        let parsed =
            match tokenizer.parse_output(&generation.ids, Thinking::Open, &episode.functions) {
                Ok(parsed) => parsed,
                Err(_) => {
                    (end, parsed_ok) = ("unparseable", false);
                    break;
                }
            };
        for call in &parsed.calls {
            calls.push(typed(&call.name, &call.arguments)?);
        }
        if parsed.calls.is_empty() {
            end = "no-call";
            break;
        }
        if parsed
            .calls
            .iter()
            .any(|call| episode.effects.contains(&call.name))
        {
            end = "effect";
            break;
        }
        let Some(results) = parsed
            .calls
            .iter()
            .map(|call| episode.observations.get(&call.name).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            end = "unsimulated-call";
            break;
        };
        let mut tool_calls = Vec::new();
        for call in &parsed.calls {
            let arguments: Value =
                serde_json::from_str(&JsonValue::Object(call.arguments.clone()).to_json()?)?;
            tool_calls.push(json!({"type": "function", "function": {"name": call.name, "arguments": arguments}}));
        }
        messages.push(
            json!({"role": "assistant", "content": parsed.content, "tool_calls": tool_calls}),
        );
        for result in results {
            messages.push(json!({"role": "tool", "content": result}));
        }
    }
    Ok(json!({
        "key": episode.id,
        "episode": episode.id,
        "calls": if parsed_ok { Value::Array(calls) } else { Value::Null },
        "seconds": started.elapsed().as_secs_f64(),
        "prompt_ids": prompts,
        "generated_ids": generated,
        "end": end,
    }))
}

/// Longest sequence the existing trainer accepts (every MLA position attended).
const TRAINER_IDS: usize = 2048;

/// Render tool-use conversations, one `{"id", "messages", "tools"}` object
/// per line, as whole chats without a generation prompt. The trainer's
/// corpus format is b"T3S1", u32 count, then per sequence u8 kind 0, u32
/// length, the IDs and u32 0 answers. A conversation longer than the
/// trainer's limit is cut there. Sequences are taken in input order until
/// `targets` next-ID targets are reached; the last one is cut to match.
pub(crate) fn render(tokenizer: &Tokenizer, raw: &[u8], out: &Path, targets: u64) -> Result<Value> {
    let text = std::str::from_utf8(raw)?;
    let mut sequences = Vec::new();
    let (mut total, mut cut) = (0u64, 0usize);
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if total >= targets {
            break;
        }
        let value: Value = serde_json::from_str(line)?;
        let id = value["id"].as_str().ok_or("conversation without id")?;
        let input = json!({"messages": value["messages"], "tools": value["tools"], "add_generation_prompt": false});
        let mut ids = tokenizer
            .encode_chat_json(&serde_json::to_vec(&input)?)
            .map_err(|error| material(id, format!("cannot be rendered: {error}")))?;
        if ids.len() > TRAINER_IDS {
            ids.truncate(TRAINER_IDS);
            cut += 1;
        }
        let room = usize::try_from(targets - total).unwrap_or(usize::MAX);
        if ids.len() - 1 > room {
            ids.truncate(room + 1);
        }
        if ids.len() >= 2 {
            total += (ids.len() - 1) as u64;
            sequences.push(ids);
        }
    }
    if sequences.is_empty() {
        return Err("no conversation to render".into());
    }
    let mut bytes = b"T3S1".to_vec();
    bytes.extend_from_slice(&u32::try_from(sequences.len())?.to_le_bytes());
    for ids in &sequences {
        bytes.push(0);
        bytes.extend_from_slice(&u32::try_from(ids.len())?.to_le_bytes());
        for id in ids {
            bytes.extend_from_slice(&id.to_le_bytes());
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    std::fs::write(out, &bytes)?;
    Ok(json!({
        "sequences": sequences.len(),
        "targets": total,
        "cut_at_trainer_limit": cut,
        "corpus_sha256": crate::output::sha256_hex(&bytes),
    }))
}

pub(crate) fn run(loaded: &Loaded, raw: &[u8], out: &Path, settings: Settings) -> Result<u8> {
    let text = std::str::from_utf8(raw)?;
    let episodes = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(Episode::parse)
        .collect::<Result<Vec<_>>>()?;
    let mut ids = BTreeSet::new();
    if episodes.is_empty() || !episodes.iter().all(|e| ids.insert(e.id.clone())) {
        return Err("episodes: expected distinct episode IDs".into());
    }
    let header = loaded.header(
        "ordinary",
        raw,
        json!({
            "max_output_ids": settings.max_output_ids,
            "turns": settings.turns,
            "mode": "greedy",
        }),
    );
    let mut output = Output::open(out, &header)?;
    let items: Vec<&Episode> = episodes.iter().filter(|e| !output.done(&e.id)).collect();
    let scorer = &loaded.checkpoint.scorer;
    let ended = pool::run(
        &items,
        &loaded.limits,
        |e| {
            episode(&loaded.tokenizer, e, settings, |prompt, limit| {
                Ok(scorer
                    .session()?
                    .generate_turn(prompt, limit, Mode::Greedy)?)
            })
        },
        |record| output.append(&record),
    )?;
    report(ended, episodes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokenizer() -> Option<Tokenizer> {
        let dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
            || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
            Into::into,
        );
        if !dir.is_dir() {
            eprintln!("skipping: no tokenizer at {}", dir.display());
            return None;
        }
        Some(Tokenizer::load(dir).unwrap())
    }

    // A formal test-only episode: one-letter tools, no prose instruction.
    fn formal() -> Episode {
        let tool = |name: &str| {
            json!({"type": "function", "function": {"name": name, "description": name,
                "parameters": {"type": "object", "properties": {"a": {"type": "integer"}}, "required": ["a"]}}})
        };
        let line = json!({
            "id": "t.0", "messages": [{"role": "user", "content": "1"}],
            "tools": [tool("R"), tool("E")], "effects": ["E"], "observations": {"R": "2"},
        });
        Episode::parse(&line.to_string()).unwrap()
    }

    /// The IDs of one assistant turn: closed thinking, the calls, then a stop.
    fn turn(tokenizer: &Tokenizer, calls: &[(&str, i64)], stop: u32) -> Vec<u32> {
        let mut ids = vec![nacre_text::THINK_CLOSE];
        for (name, a) in calls {
            let call = nacre_text::parse_json(
                format!(r#"{{"name":"{name}","arguments":{{"a":{a}}}}}"#).as_bytes(),
            )
            .unwrap();
            ids.extend(tokenizer.encode_tool_call(&call).unwrap());
        }
        ids.push(stop);
        ids
    }

    fn scripted(turns: Vec<Vec<u32>>) -> impl FnMut(&[u32], u32) -> Result<Generation> {
        let mut turns = turns.into_iter();
        move |prompt, limit| {
            assert!(prompt.ends_with(&nacre_text::GENERATION_SUFFIX));
            let mut ids = turns.next().expect("scripted turn");
            let reason = if ids.len() > limit as usize {
                ids.truncate(limit as usize);
                Reason::Length
            } else {
                Reason::Stop
            };
            Ok(Generation { ids, reason })
        }
    }

    #[test]
    fn typed_calls_simulated_reads_and_unparseable_output() {
        let Some(tokenizer) = tokenizer() else { return };
        let episode_ = formal();
        let settings = Settings {
            max_output_ids: 64,
            turns: 4,
        };
        let observation = nacre_text::OBSERVATION;
        // Read, receive the simulated result, then the effect.
        let record = episode(
            &tokenizer,
            &episode_,
            settings,
            scripted(vec![
                turn(&tokenizer, &[("R", 7)], observation),
                turn(&tokenizer, &[("E", 7)], observation),
            ]),
        )
        .unwrap();
        assert_eq!(
            record["calls"],
            json!([["R", [["a", 7]]], ["E", [["a", 7]]]])
        );
        assert_eq!(record["end"], "effect");
        assert_eq!(record["prompt_ids"].as_array().unwrap().len(), 2);
        // A decline in prose parses with no call.
        let mut prose = vec![nacre_text::THINK_CLOSE];
        prose.extend(tokenizer.encode("no").unwrap());
        prose.push(nacre_text::USER);
        let record = episode(&tokenizer, &episode_, settings, scripted(vec![prose])).unwrap();
        assert_eq!(
            (record["calls"].clone(), record["end"].clone()),
            (json!([]), json!("no-call"))
        );
        // Open thinking without a close, and a turn cut by the limit, are unparseable.
        let record = episode(
            &tokenizer,
            &episode_,
            settings,
            scripted(vec![vec![0, observation]]),
        )
        .unwrap();
        assert_eq!(
            (record["calls"].clone(), record["end"].clone()),
            (Value::Null, json!("unparseable"))
        );
        let record = episode(&tokenizer, &episode_, settings, scripted(vec![vec![0; 65]])).unwrap();
        assert_eq!(
            (record["calls"].clone(), record["end"].clone()),
            (Value::Null, json!("length"))
        );
    }

    #[test]
    fn render_caps_targets_for_matched_compute() {
        let Some(tokenizer) = tokenizer() else { return };
        let line = |id: &str, text: &str| {
            json!({"id": id, "messages": [{"role": "user", "content": text}, {"role": "assistant", "content": text}],
                   "tools": []})
            .to_string()
        };
        let raw = format!("{}\n{}\n", line("c1", "1 2 3"), line("c2", "4 5 6"));
        let dir = std::env::temp_dir().join(format!("nacre-audit-render-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("corpus.bin");
        let all = render(&tokenizer, raw.as_bytes(), &out, u64::MAX).unwrap();
        assert_eq!(all["sequences"], 2);
        let full = all["targets"].as_u64().unwrap();
        let capped = render(&tokenizer, raw.as_bytes(), &out, full - 3).unwrap();
        assert_eq!(capped["targets"], full - 3);
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(&bytes[..4], b"T3S1");
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn episode_records_are_checked() {
        let bad = [
            r#"{"id":"x","messages":[],"tools":[],"effects":[]}"#,
            r#"{"id":"x","messages":[{"role":"user","content":"1"}],"tools":[],"effects":["E"]}"#,
            r#"{"id":"x","messages":[{"role":"user","content":"1"}],"tools":[],"effects":[],"observations":{"E":"1"}}"#,
        ];
        for line in bad {
            assert!(Episode::parse(line).is_err(), "{line}");
        }
    }
}
