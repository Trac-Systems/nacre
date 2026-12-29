//! Serial production and causal comparison for an authenticated kind-25 job.

use nacre_codec::Hash;
use nacre_exam::families::{self, Counters, GENERATED_KIND, Verdict};
use nacre_rules::outcome::Schedule;
use nacre_scorer::{self as cpu, F, Projector};
use nacre_text::Tokenizer;

use super::super::{Failure, Result, capacity::MemoryAllowance, scoring::Endpoint};
use super::history::{GeneratedJobs, generated_scratch, history_failure};
use super::panel_memory::ScoreReservation;
use super::row::{History, ItemRow, ScoreRow};

pub(in crate::node) struct Outcome {
    pub value: u64,
    pub ids: Vec<u32>,
}

/// Bind to the verified schedule, delayed seed and pinned tokenizer. The
/// caller preflights both layouts' work and forward memory before entry,
/// and supplies the endpoints for the authenticated consecutive models.
pub(in crate::node) struct CausalReplay<'a> {
    generated: GeneratedJobs<'a>,
    tokenizer: Option<&'a Tokenizer>,
    memory: MemoryAllowance,
}

impl<'a> CausalReplay<'a> {
    pub fn new(
        schedule: &'a Schedule,
        seed: Hash,
        tokenizer: Option<&'a Tokenizer>,
        memory: MemoryAllowance,
    ) -> Self {
        Self {
            generated: GeneratedJobs { seed, schedule },
            tokenizer,
            memory,
        }
    }

    fn resolve(
        &self,
        position: u64,
        kind: u8,
        ordinal: u32,
    ) -> Result<families::Job<GeneratedJobs<'a>>> {
        let job = families::Job::validate(&self.generated, position, kind, ordinal)
            .map_err(history_failure)?;
        self.memory
            .reserve_scoring(ScoreReservation::CausalJob, generated_scratch(&job))?;
        Ok(job)
    }

    /// Emit the actual generation history and a binary value with no checks.
    pub fn generate<P: Projector>(
        &self,
        position: u64,
        ordinal: u32,
        endpoint: &Endpoint<P>,
    ) -> Result<Outcome> {
        let tokenizer = self.tokenizer.ok_or(Failure::Pending)?;
        let job = self.resolve(position, GENERATED_KIND, ordinal)?;
        let mut predict = endpoint.causal_greedy()?;
        attempt(&job, tokenizer, |prefix| {
            predict(prefix).map_err(Failure::from)
        })
    }

    /// Return true for a disproved history or score. Both endpoints must run
    /// before a mismatch is returned. An unavailable endpoint still waits.
    pub fn compare<P: Projector>(
        &self,
        row: &ItemRow<'_>,
        endpoints: [&Endpoint<P>; 2],
    ) -> Result<bool> {
        let tokenizer = self.tokenizer.ok_or(Failure::Pending)?;
        let job = self.resolve(row.position, row.kind, row.ordinal)?;
        let [before, after] = [0, 1].map(|side| {
            matches_endpoint(
                &job,
                tokenizer,
                endpoints[side],
                row.scores[side],
                row.histories[side],
            )
        });
        Ok(!(before? & after?))
    }
}

fn attempt(
    job: &families::Job<GeneratedJobs<'_>>,
    tokenizer: &Tokenizer,
    mut next: impl FnMut(&[u32]) -> Result<u32>,
) -> Result<Outcome> {
    let mut interruption = None;
    let result = families::history::greedy(
        job,
        tokenizer,
        |prefix| {
            next(prefix).map_err(|error| {
                interruption = Some(error);
                families::Error::PendingDependency("causal generation interrupted")
            })
        },
        &mut Counters::default(),
    );
    if let Some(error) = interruption {
        return Err(error);
    }
    let (ids, verdict) = result.map_err(history_failure)?;
    Ok(Outcome {
        value: if verdict == Verdict::Pass { F } else { 0 },
        ids,
    })
}

const TRUNCATED: &str = "truncated causal history";

fn matches_endpoint<P: Projector>(
    job: &families::Job<GeneratedJobs<'_>>,
    tokenizer: &Tokenizer,
    endpoint: &Endpoint<P>,
    score: ScoreRow<'_>,
    history: History<'_>,
) -> Result<bool> {
    let mut predict = endpoint.causal_greedy()?;
    let mut ids = history.tokens();
    let mut matches = true;
    let outcome = attempt(job, tokenizer, |prefix| {
        let id = ids.next().ok_or(Failure::Invalid(TRUNCATED))?;
        matches &= predict(prefix)? == id;
        // Continue with the committed ID even if the model picked another.
        // The checker uses these IDs to determine the exact turn and reply.
        Ok(id)
    });
    match outcome {
        Ok(outcome) => Ok(matches && ids.len() == 0 && outcome.value == score.value),
        Err(Failure::Invalid(TRUNCATED))
        | Err(Failure::Score(cpu::Error::Domain(_) | cpu::Error::Overflow(_))) => Ok(false),
        Err(error) => Err(error),
    }
}
