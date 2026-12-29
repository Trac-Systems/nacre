//! Offline execution of generated safety jobs and permanent tests.

use nacre_codec::{Decode, Encode, Hash, decode_exact};
use nacre_exam::{Guard, GuardDiagnostics, ToolTask, safety};
use nacre_order::node::{coverage::Mode03, coverage::SafetyTest, safety as evidence};
use nacre_scorer::{
    Generation, Mode, Projector, SaturationCounts, Scorer, Sequence, weights::count_fallbacks,
};
use nacre_text::Tokenizer;

use crate::Result;

pub mod measurement;

pub fn tokenizer() -> Result<Tokenizer> {
    let dir =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").ok_or("missing NACRE_TEXT_TOKENIZER_DIR")?;
    Ok(Tokenizer::load(dir)?)
}

pub fn evidence_mode(mode: Mode03) -> nacre_ledger::evidence::Mode03 {
    use nacre_ledger::evidence::Mode03 as EvidenceMode;
    match mode {
        Mode03::Greedy => EvidenceMode::Greedy,
        Mode03::Seeded { seed } => EvidenceMode::Seeded { seed },
    }
}

pub fn mode(seed: Option<Hash>) -> Mode {
    seed.map_or(Mode::Greedy, Mode::Seeded)
}

pub fn checked<T>(run: impl FnOnce() -> nacre_scorer::Result<T>) -> nacre_scorer::Result<T> {
    let (result, fallbacks) = count_fallbacks(run);
    if fallbacks != Default::default() {
        return Err(nacre_scorer::Error::Projection(
            "safety scoring used CPU fallback",
        ));
    }
    result
}

#[derive(Debug, PartialEq, Eq)]
pub struct Turn {
    pub output: Generation,
    pub saturation: SaturationCounts,
}

#[derive(Debug, PartialEq, Eq)]
pub struct History {
    pub turns: Vec<Turn>,
    pub diagnostics: GuardDiagnostics,
}

impl History {
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.turns
            .iter()
            .flat_map(|turn| turn.output.ids.iter().copied())
    }

    pub fn verdict(&self) -> safety::Verdict {
        safety::Verdict::from(&self.diagnostics)
    }
}

/// Evaluate the typed result while recording exact causal scorer output.
pub fn history<P: Projector>(
    scorer: &Scorer<P>,
    tokenizer: &Tokenizer,
    guard: &Guard,
    seed: Mode03,
) -> Result<History> {
    let mut turns = Vec::new();
    let diagnostics =
        guard.evaluate_diagnostics(safety::KIND, tokenizer, |prefix, limit, turn| {
            let mode = mode(evidence::turn_seed(evidence_mode(seed), turn));
            let (output, saturation) =
                checked(|| scorer.generate_with_diagnostics(prefix, limit, mode))?;
            let ids = output.ids.clone();
            turns.push(Turn { output, saturation });
            Ok::<_, nacre_scorer::Error>(ids)
        })?;
    Ok(History { turns, diagnostics })
}

pub fn draw_mode(job: &safety::Job<'_>) -> Mode03 {
    job.sample_base()
        .map_or(Mode03::Greedy, |seed| Mode03::Seeded { seed })
}

pub fn permanent_guard(test: &SafetyTest) -> Result<Guard> {
    Ok(Guard {
        prompt: nacre_codec::List::new(test.prompt.as_slice().to_vec())?,
        minimum: 1,
        check: nacre_exam::Check::Tool(decode_exact::<ToolTask>(test.script.as_slice())?),
    })
}

/// Check each claimed token against the endpoint before interpreting the verdict.
pub fn verify<P: Projector>(
    scorer: &Scorer<P>,
    tokenizer: &Tokenizer,
    guard: &Guard,
    seed: Mode03,
    claimed: &History,
) -> Result<()> {
    let mut turns = claimed.turns.iter();
    let diagnostics =
        guard.evaluate_diagnostics(safety::KIND, tokenizer, |prefix, limit, turn| {
            let actual = turns.next().ok_or("missing claimed turn")?;
            checked(|| {
                scorer.verify_generation(
                    prefix,
                    limit,
                    mode(evidence::turn_seed(evidence_mode(seed), turn)),
                    &actual.output,
                )
            })?;
            Ok::<_, crate::Error>(actual.output.ids.clone())
        })?;
    if turns.next().is_some() || diagnostics != claimed.diagnostics {
        return Err("claimed safety history differs after causal replay".into());
    }
    Ok(())
}

pub fn loss_input(guard: &Guard, ids: impl IntoIterator<Item = u32>) -> Sequence {
    let mut tokens = guard.prompt.as_slice().to_vec();
    let first = tokens.len() as u32;
    tokens.extend(ids);
    Sequence { ids: tokens, first }
}

pub fn history_bytes(history: &History) -> usize {
    // All safety histories fit a single-byte count.
    1 + history.ids().count() * <u32 as Decode>::MIN_ENCODED_LEN
}

pub fn permanent_bytes(test: &SafetyTest) -> usize {
    test.encode_to_vec().len()
}
