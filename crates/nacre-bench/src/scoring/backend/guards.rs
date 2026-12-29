//! Strict generation over the complete causal prefix of each staged guard.

use std::sync::Arc;

use nacre_exam::{Check, Guard, GuardDiagnostics, QUOTAS, ToolChecks};
use nacre_scorer::{
    Error, F, GroupProjector, Mode, Projector, QuantizedWeights, Reason, Result, Scorer, V,
    allowance::{
        Amounts, Cause, DeviceCall, Hold, Meter, Outcome, Phase, Placement, Resource, ResourceKind,
        capacity_bytes, strict_attempt,
    },
    forward::prefill_memory,
    generate,
    weights::count_fallbacks,
};
use nacre_text::{DECODED_VOCAB_SIZE, GUARD_SUFFIX, MAX_GUARD_OUTPUT_IDS, Tokenizer};

use ResourceKind::{HostBytes, ScratchBytes, Work, Workers};

const FIRST_KIND: u8 = 17;
const RETRIEVAL_KIND: u8 = 24;
const TURNS: usize = 4;
const ORDINARY_INPUTS: usize = 256;
const RETRIEVAL_INPUTS: usize = 8192;
const GUARDS: usize = {
    let mut total = 0;
    let mut kind = FIRST_KIND as usize;
    while kind <= RETRIEVAL_KIND as usize {
        total += QUOTAS[kind] as usize;
        kind += 1;
    }
    total
};

#[derive(Clone, Copy)]
pub struct GuardJob<'a> {
    pub kind: u8,
    /// The catalog must have staged the complete problem, including its
    /// accepted answers, all reference paths and every scripted reply.
    pub guard: &'a Guard,
    pub modes: [Mode; TURNS],
}

impl GuardJob<'_> {
    fn input_allowance(self) -> Result<usize> {
        let prompt = self.guard.prompt.as_slice();
        let limit = match (self.kind, &self.guard.check) {
            (17 | 21..=23, Check::Exact(_))
            | (18, Check::Target(_))
            | (19 | 20, Check::Tool(_))
                if prompt.len() <= ORDINARY_INPUTS =>
            {
                ORDINARY_INPUTS
            }
            (RETRIEVAL_KIND, Check::Exact(_)) if prompt.len() == RETRIEVAL_INPUTS => {
                RETRIEVAL_INPUTS
            }
            _ => return Err(Error::InvalidInput("guard kind or prompt length")),
        };
        if !prompt.ends_with(&GUARD_SUFFIX) || prompt.iter().any(|&id| id >= DECODED_VOCAB_SIZE) {
            return Err(Error::InvalidInput("guard prompt IDs"));
        }
        if !(1..MAX_GUARD_OUTPUT_IDS).contains(&usize::from(self.guard.minimum)) {
            return Err(Error::InvalidInput("guard minimum"));
        }
        Ok(limit)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuardTurn {
    pub prefix_ids: usize,
    pub allowance: u32,
    pub output_end: usize,
    pub reason: Reason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardRow {
    /// All generated IDs in turn order, including stops.
    pub history: Vec<u32>,
    pub turns: Vec<GuardTurn>,
    pub diagnostics: GuardDiagnostics,
}

impl GuardRow {
    pub fn value(&self) -> u64 {
        if self.diagnostics.passed() { F } else { 0 }
    }
}

pub struct GuardColumn {
    rows: Vec<GuardRow>,
    cpu_retry: Option<Error>,
    _storage: Hold,
}

impl GuardColumn {
    pub fn rows(&self) -> &[GuardRow] {
        &self.rows
    }

    pub fn cpu_retry(&self) -> Option<&Error> {
        self.cpu_retry.as_ref()
    }
}

pub struct GuardJobs<'a> {
    items: &'a [GuardJob<'a>],
    longest: usize,
    evaluation_scratch: u128,
    work: u128,
}

impl<'a> GuardJobs<'a> {
    /// Admit a complete draw's guard portion before preparing any scorer.
    pub fn panel(items: &'a [GuardJob<'a>]) -> Result<Self> {
        if items.len() != GUARDS {
            return Err(Error::InvalidInput("guard panel count"));
        }
        // With the full count, the per-kind upper bounds also require all
        // eight quotas to be filled.
        Self::new(items)
    }

    /// Admit an ordered guard selection from one draw.
    pub fn new(items: &'a [GuardJob<'a>]) -> Result<Self> {
        if items.is_empty() || items.len() > GUARDS {
            return Err(Error::InvalidInput("guard job count"));
        }
        let mut counts = [0; RETRIEVAL_KIND as usize + 1];
        let mut longest = 0;
        let mut evaluation_scratch = 0;
        let mut work = 0;
        for &job in items {
            let inputs = job.input_allowance()?;
            let context = inputs + MAX_GUARD_OUTPUT_IDS;
            evaluation_scratch = evaluation_scratch.max(job.guard.evaluation_scratch_bytes(inputs));
            let kind = usize::from(job.kind);
            counts[kind] += 1;
            if counts[kind] > QUOTAS[kind] {
                return Err(Error::InvalidInput("guard kind count"));
            }
            longest = longest.max(context);
            work += context as u128;
        }
        Ok(Self {
            items,
            longest,
            evaluation_scratch,
            work,
        })
    }

    pub fn score_cpu(
        &self,
        weights: Arc<QuantizedWeights>,
        tokenizer: &Tokenizer,
        meter: &Meter,
    ) -> Result<GuardColumn> {
        self.attempt(
            weights,
            tokenizer,
            meter,
            (Phase::Forward, Placement::Cpu),
            |_| Ok(GroupProjector),
        )
    }

    /// The factory binds the actual snapshot and meters backend allocations
    /// and transfers on the supplied account. Every retry starts with fresh
    /// sessions, and a successful CPU replay retains the original local error.
    pub fn score_with_projector<P: Projector>(
        &self,
        weights: Arc<QuantizedWeights>,
        tokenizer: &Tokenizer,
        placement: Placement,
        meter: &Meter,
        prepare: impl FnOnce(&QuantizedWeights, &Meter) -> Result<P>,
        cpu_replay: bool,
    ) -> Result<GuardColumn> {
        if placement == Placement::Cpu {
            return Err(Error::InvalidInput("guard projector placement"));
        }
        let attempted = self.attempt(
            Arc::clone(&weights),
            tokenizer,
            meter,
            (Phase::Forward, placement),
            |weights| prepare(weights, meter),
        );
        match attempted {
            Err(error) if cpu_replay && replayable(&error) => {
                let mut column = self.attempt(
                    weights,
                    tokenizer,
                    meter,
                    (Phase::Replay, Placement::Cpu),
                    |_| Ok(GroupProjector),
                )?;
                column.cpu_retry = Some(error);
                Ok(column)
            }
            result => result,
        }
    }

    fn attempt<P: Projector>(
        &self,
        weights: Arc<QuantizedWeights>,
        tokenizer: &Tokenizer,
        meter: &Meter,
        (phase, placement): (Phase, Placement),
        prepare: impl FnOnce(&QuantizedWeights) -> Result<P>,
    ) -> Result<GuardColumn> {
        let mut work = meter.reserve(
            Amounts::default().with(Work, self.work).with(Workers, 1),
            phase,
            placement,
        )?;
        let row_bytes = capacity_bytes::<u32>(MAX_GUARD_OUTPUT_IDS)
            + capacity_bytes::<GuardTurn>(TURNS)
            + capacity_bytes::<ToolChecks>(TURNS);
        let mut storage = meter.reserve(
            Amounts::default().with(
                HostBytes,
                capacity_bytes::<GuardRow>(self.items.len()) + self.items.len() as u128 * row_bytes,
            ),
            phase,
            placement,
        )?;
        let memory = prefill_memory(weights.config());
        // A session, two overlapping head outputs, and sampler masses can
        // coexist with the guard evaluator's prefix and working storage.
        let scratch = memory.per_sequence
            + memory.per_forward_row
            + self.longest as u128 * memory.per_context_id
            + 3 * capacity_bytes::<u32>(V)
            + self.evaluation_scratch;
        let _scratch = meter.reserve(
            Amounts::default()
                .with(HostBytes, scratch)
                .with(ScratchBytes, scratch),
            phase,
            placement,
        )?;
        let mut rows = buffer(self.items.len())?;
        storage.record_allocation(
            Amounts::default().with(HostBytes, capacity_bytes::<GuardRow>(rows.capacity())),
        )?;
        let (result, fallbacks) = count_fallbacks(|| {
            strict_attempt(meter.cancellation(), phase, placement, || {
                meter.cancellation().check(phase, placement)?;
                let projector = prepare(&weights)?;
                let binding = weights.binding();
                let scorer = Scorer::with_shared_quantized(weights, projector);
                let result = if placement != Placement::Cpu
                    && scorer.projector().scoring_binding() != Some((binding, placement))
                {
                    Err(Resource {
                        kind: Work,
                        phase: Phase::Bind,
                        placement,
                        cause: Cause::StaleBinding,
                        requested: 0,
                        available: 0,
                        used: 0,
                    }
                    .into())
                } else {
                    self.collect(&scorer, tokenizer, &mut work, &mut storage, &mut rows)
                };
                let completion = scorer.projector().complete_attempt();
                result?;
                completion?;
                meter.cancellation().check(Phase::Completion, placement)
            })
        });
        result?;
        if fallbacks != Default::default() {
            return Err(Error::Projection(
                "checked guard projection used CPU fallback",
            ));
        }
        Ok(GuardColumn {
            rows,
            cpu_retry: None,
            _storage: storage,
        })
    }

    fn collect<P: Projector>(
        &self,
        scorer: &Scorer<P>,
        tokenizer: &Tokenizer,
        work: &mut Hold,
        storage: &mut Hold,
        rows: &mut Vec<GuardRow>,
    ) -> Result<()> {
        for &job in self.items {
            let row = run_guard(scorer, tokenizer, work, job)?;
            storage.record_allocation(Amounts::default().with(
                HostBytes,
                capacity_bytes::<u32>(row.history.capacity())
                    + capacity_bytes::<GuardTurn>(row.turns.capacity())
                    + capacity_bytes::<ToolChecks>(row.diagnostics.tools.capacity()),
            ))?;
            rows.push(row);
        }
        Ok(())
    }
}

fn run_guard<P: Projector>(
    scorer: &Scorer<P>,
    tokenizer: &Tokenizer,
    work: &mut Hold,
    job: GuardJob<'_>,
) -> Result<GuardRow> {
    let mut session = scorer.session()?;
    let mut history = buffer(MAX_GUARD_OUTPUT_IDS)?;
    let mut turns = buffer(TURNS)?;
    let input_limit = if job.kind == RETRIEVAL_KIND {
        RETRIEVAL_INPUTS
    } else {
        ORDINARY_INPUTS
    };
    let diagnostics =
        job.guard
            .evaluate_diagnostics(job.kind, tokenizer, |prefix, limit, turn| {
                if prefix.len() > input_limit + history.len() {
                    return Err(Error::InvalidInput("guard accumulated inputs"));
                }
                // The evaluator supplies the previous generated IDs (including the
                // unconsumed stop) followed by the exact scripted reply. Earlier
                // positions already live in this session.
                let (last, prefill) = prefix
                    .get(session.position()..)
                    .and_then(<[_]>::split_last)
                    .ok_or(Error::InvalidInput("guard continuation prefix"))?;
                for &id in prefill {
                    advance(work, || session.push_hidden(id))?;
                }
                // Sampling starts at zero on every invocation. Only the model state
                // is carried between turns.
                let answer = generate(
                    std::slice::from_ref(last),
                    limit,
                    job.modes[usize::from(turn)],
                    |id| advance(work, || session.push(id)),
                )?;
                history.extend_from_slice(&answer.ids);
                turns.push(GuardTurn {
                    prefix_ids: prefix.len(),
                    allowance: limit,
                    output_end: history.len(),
                    reason: answer.reason,
                });
                Ok::<_, Error>(answer.ids)
            })?;
    Ok(GuardRow {
        history,
        turns,
        diagnostics,
    })
}

fn advance<T>(work: &mut Hold, step: impl FnOnce() -> Result<T>) -> Result<T> {
    let issued = work.issue(DeviceCall::Work(1))?;
    let result = step();
    issued.finish(if result.is_ok() {
        Outcome::Completed
    } else {
        Outcome::Failed
    });
    result
}

fn buffer<T>(capacity: usize) -> Result<Vec<T>> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Allocation("guard buffer"))?;
    Ok(values)
}

fn replayable(error: &Error) -> bool {
    match error {
        Error::Resource(resource) => matches!(
            resource.cause,
            Cause::Limit | Cause::Device | Cause::Allocation | Cause::Measurement
        ),
        _ => error.is_local_failure(),
    }
}
