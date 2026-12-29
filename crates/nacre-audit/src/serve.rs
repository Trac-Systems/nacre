//! The adapter contract of the reference harness over standard input and
//! output, one JSON request per line, and the rate probe.
//!
//! `{"op": "session"}` starts a fresh context. `{"op": "generate",
//! "history": [...], "limit": n, "seed": hex or null}` continues the
//! session's history, greedy without a seed and otherwise seeded with
//! sampling restarted at position zero, and answers `{"ids": [...],
//! "reason": 0 or 1}`: 0 after the first stop ID, 1 with exactly `limit`
//! IDs. Each history must extend the previous one by the reply that
//! followed the last output. `{"op": "close"}` ends the stream.

use std::{
    io::{BufRead, Write},
    time::Instant,
};

use nacre_scorer::{Mode, Reason};
use serde_json::{Value, json};

use crate::{Loaded, MemoryExceeded, Result, output::hash32};

fn ids(value: &Value) -> Result<Vec<u32>> {
    value
        .as_array()
        .ok_or("history must be an array")?
        .iter()
        .map(|id| {
            id.as_u64()
                .and_then(|id| u32::try_from(id).ok())
                .ok_or_else(|| "history IDs are u32".into())
        })
        .collect()
}

pub(crate) fn serve(loaded: &Loaded, input: impl BufRead, mut output: impl Write) -> Result<u8> {
    let limits = &loaded.limits;
    let _attachment = limits.scope.attach();
    let scorer = &loaded.checkpoint.scorer;
    let mut session = None;
    let mut consumed: Vec<u32> = Vec::new();
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if Instant::now() >= limits.deadline {
            writeln!(output, "{}", json!({"error": "time limit reached"}))?;
            return Ok(crate::EXIT_TIME);
        }
        let request: Value = serde_json::from_str(&line)?;
        let reply = match request["op"].as_str() {
            Some("session") => {
                session = Some(scorer.session()?);
                consumed.clear();
                json!({"ok": true})
            }
            Some("generate") => {
                let session = session.as_mut().ok_or("generate before session")?;
                let history = ids(&request["history"])?;
                let limit = request["limit"]
                    .as_u64()
                    .and_then(|limit| u32::try_from(limit).ok())
                    .ok_or("limit must be a u32")?;
                let mode = match &request["seed"] {
                    Value::Null => Mode::Greedy,
                    Value::String(seed) => Mode::Seeded(hash32(seed)?),
                    _ => return Err("seed must be hexadecimal or null".into()),
                };
                if history.len() <= consumed.len() || !history.starts_with(&consumed) {
                    return Err("history does not extend the session".into());
                }
                let generation = session.generate_turn(&history[consumed.len()..], limit, mode)?;
                consumed = history;
                consumed.extend_from_slice(&generation.ids);
                consumed.truncate(session.position());
                json!({"ids": generation.ids, "reason": u8::from(generation.reason == Reason::Length)})
            }
            Some("close") => break,
            _ => return Err("unknown request".into()),
        };
        writeln!(output, "{reply}")?;
        output.flush()?;
        if limits.over_memory() {
            return Err(Box::new(MemoryExceeded(limits.scope.peak())));
        }
    }
    Ok(0)
}

/// Prefill and decode rates in IDs per second on a fixed prompt of decimal
/// symbols. Decode feeds fixed IDs so every step costs one forward and one
/// head projection whatever the checkpoint emits.
pub(crate) fn rate(loaded: &Loaded, prompt_ids: usize, decode_ids: usize) -> Result<Value> {
    if prompt_ids < 2 || decode_ids == 0 {
        return Err("--prompt-ids must be at least 2 and --decode-ids positive".into());
    }
    let _attachment = loaded.limits.scope.attach();
    let prompt: Vec<u32> = (0..prompt_ids).map(|i| 15 + (i % 10) as u32).collect();
    let mut session = loaded.checkpoint.scorer.session()?;
    let started = Instant::now();
    session.prefill_hidden(&prompt)?;
    let prefill = started.elapsed().as_secs_f64();
    let started = Instant::now();
    for i in 0..decode_ids {
        session.push(15 + (i % 10) as u32)?;
    }
    let decode = started.elapsed().as_secs_f64();
    if loaded.limits.over_memory() {
        return Err(Box::new(MemoryExceeded(loaded.limits.scope.peak())));
    }
    Ok(json!({
        "checkpoint": loaded.checkpoint.identity(),
        "prompt_ids": prompt_ids,
        "decode_ids": decode_ids,
        "prefill_seconds": prefill,
        "decode_seconds": decode,
        "prefill_ids_per_second": prompt_ids as f64 / prefill,
        "decode_ids_per_second": decode_ids as f64 / decode,
        "peak_bytes": loaded.limits.scope.peak(),
    }))
}
