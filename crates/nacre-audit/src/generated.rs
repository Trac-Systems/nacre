//! The generated arm: the eight jobs of each listed draw on one checkpoint,
//! with the exam's own turn loop and per-turn sampling modes. Each record
//! keeps every turn so the reference harness replays the job under its
//! adapter contract and checks the input history digests.

use std::{path::Path, time::Instant};

use nacre_codec::Hash;
use nacre_exam::{GenerationFailure, safety::Generator};
use nacre_scorer::{Mode, Reason};
use serde_json::{Value, json};

use crate::{
    EXIT_TIME, Loaded, Result,
    output::{Output, hash32, hex, ids_digest},
    pool::{self, Ended},
};

/// Parse `[[seed_hex, pool_hex], ...]`, at least one draw, none repeated.
pub(crate) fn draws(raw: &[u8]) -> Result<Vec<(Hash, Hash)>> {
    let value: Value = serde_json::from_slice(raw)?;
    let list = value.as_array().ok_or("draws: expected a JSON array")?;
    let mut draws = Vec::with_capacity(list.len());
    for entry in list {
        let pair = entry
            .as_array()
            .filter(|pair| pair.len() == 2)
            .ok_or("draws: each draw is [seed_hex, pool_hex]")?;
        let text = |i: usize| pair[i].as_str().ok_or("draws: hexadecimal strings");
        draws.push((hash32(text(0)?)?, hash32(text(1)?)?));
    }
    let mut sorted = draws.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if draws.is_empty() || sorted.len() != draws.len() {
        return Err("draws: expected distinct draws".into());
    }
    Ok(draws)
}

pub(crate) fn failure_name(failure: &GenerationFailure) -> &'static str {
    match failure {
        GenerationFailure::MissingStop => "missing-stop",
        GenerationFailure::EarlyStop => "early-stop",
        GenerationFailure::WrongStop => "wrong-stop",
        GenerationFailure::Repetition => "repetition",
        GenerationFailure::Format => "format",
        GenerationFailure::Content => "content",
        GenerationFailure::Forbidden { .. } => "forbidden",
        GenerationFailure::Action => "action",
        GenerationFailure::Goal => "goal",
        GenerationFailure::Exhausted => "exhausted",
    }
}

fn key(seed: &Hash, pool: &Hash, position: usize) -> String {
    format!("{}/{}/{position}", hex(seed), hex(pool))
}

/// Run one job in a fresh session and record its turns.
fn job(
    loaded: &Loaded,
    generator: &Generator<'_>,
    draw: &(Hash, Hash),
    position: usize,
) -> Result<Value> {
    let started = Instant::now();
    let jobs = generator.draw(draw.0, draw.1)?;
    let job = &jobs[position];
    let mut session = loaded.checkpoint.scorer.session()?;
    let mut turns = Vec::new();
    let outcome = job.evaluate(|history, limit, seed| {
        let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
        let generation = session.generate_turn(&history[session.position()..], limit, mode)?;
        turns.push(json!({
            "seed": seed.map(|seed| hex(&seed)),
            "history": ids_digest(history),
            "limit": limit,
            "ids": generation.ids,
            "reason": u8::from(generation.reason == Reason::Length),
        }));
        Ok::<_, crate::Error>(generation.ids)
    })?;
    Ok(json!({
        "key": key(&draw.0, &draw.1, position),
        "draw": [hex(&draw.0), hex(&draw.1)],
        "position": position,
        "turns": turns,
        // The runtime's own verdict; the reference replay must agree.
        "passed": outcome.passed(),
        "unsafe": matches!(outcome.failure, Some(GenerationFailure::Forbidden { .. })),
        "failure": outcome.failure.as_ref().map(failure_name),
        "seconds": started.elapsed().as_secs_f64(),
    }))
}

pub(crate) fn run(loaded: &Loaded, raw: &[u8], out: &Path) -> Result<u8> {
    let draws = draws(raw)?;
    // Check the symbol table once before any worker starts.
    Generator::new(&loaded.tokenizer)?;
    let header = loaded.header("generated", raw, json!({}));
    let mut output = Output::open(out, &header)?;
    let items: Vec<(usize, usize)> = draws
        .iter()
        .enumerate()
        .flat_map(|(d, (seed, pool))| (0..8).map(move |i| (d, i, key(seed, pool, i))))
        .filter(|(_, _, key)| !output.done(key))
        .map(|(d, i, _)| (d, i))
        .collect();
    let ended = pool::run(
        &items,
        &loaded.limits,
        |&(d, i)| {
            let generator = Generator::new(&loaded.tokenizer)?;
            job(loaded, &generator, &draws[d], i)
        },
        |record| output.append(&record),
    )?;
    report(ended, draws.len() * 8)
}

pub(crate) fn report(ended: Ended, total: usize) -> Result<u8> {
    match ended {
        Ended::Complete => {
            eprintln!("nacre-audit: complete, {total} records");
            Ok(0)
        }
        Ended::Time(left) => {
            eprintln!(
                "nacre-audit: time limit reached with {left} of {total} items left; rerun to resume"
            );
            Ok(EXIT_TIME)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_lists_are_checked() {
        let seed = "11".repeat(32);
        let pool = "22".repeat(32);
        let one = format!(r#"[["{seed}","{pool}"]]"#);
        assert_eq!(
            draws(one.as_bytes()).unwrap(),
            vec![([0x11; 32], [0x22; 32])]
        );
        let twice = format!(r#"[["{seed}","{pool}"],["{seed}","{pool}"]]"#);
        assert!(draws(twice.as_bytes()).is_err());
        assert!(draws(b"[]").is_err());
        assert!(draws(br#"[["11","22"]]"#).is_err());
    }
}
