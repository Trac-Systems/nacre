//! Complete 05 jobs over authenticated model fields. Only a verified
//! zero-layer layout admits the context-independent logit cache below.
pub(super) mod allowance;
pub(super) mod backend;
#[cfg(test)]
mod columns;
pub(super) mod execution;

use super::*;
use body::Score;
use items::F;
use nacre_codec::List;
use nacre_exam::{
    Body, Choice, Draw, Graded, Guard, ItemDiagnostics, Scenario, ScenarioOutput, TrialView,
};
use nacre_rules::outcome::Schedule;
use nacre_scorer::{
    self as cpu, ChoiceJob, Choices, GroupProjector, Mode, Projector, Scorer, Sequence,
    cost::WorkItem,
    nonlinear::{log, softmax},
    rn,
};
use nacre_store::PinnedVersion;
use nacre_store::{CHUNK_ELEMENTS, zero_hash};

pub(super) enum Job {
    Loss(Sequence),
    Behavior(Graded),
    Generation(Guard, Box<[Mode; 4]>),
}

pub(super) type JobOutput = (Score, Vec<u32>, Option<ItemDiagnostics>);

/// Rows a check has scored so far, for a reader on another thread
/// (13 §2). Each column's rows are counted as their outputs
/// complete inside the scorer's own batches, so counting changes neither
/// the batches nor any score.
#[derive(Debug, Default)]
pub struct RowProgress {
    scored: std::sync::atomic::AtomicU64,
    total: std::sync::atomic::AtomicU64,
    /// Unix milliseconds when the first column began scoring, 0 before.
    started_ms: std::sync::atomic::AtomicU64,
}

/// One reading of a [`RowProgress`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RowCount {
    pub scored: u64,
    pub total: u64,
    pub started_ms: Option<u64>,
}

impl RowProgress {
    pub fn read(&self) -> RowCount {
        use std::sync::atomic::Ordering::Acquire;
        let started = self.started_ms.load(Acquire);
        RowCount {
            scored: self.scored.load(Acquire),
            total: self.total.load(Acquire),
            started_ms: (started != 0).then_some(started),
        }
    }

    /// The rows about to score, before the first of them starts.
    pub(in crate::node) fn expect(&self, rows: usize) {
        use std::sync::atomic::Ordering::AcqRel;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX).max(1)
            });
        let _ =
            self.started_ms
                .compare_exchange(0, now, AcqRel, std::sync::atomic::Ordering::Acquire);
        self.total.fetch_add(rows as u64, AcqRel);
    }

    fn scored(&self, rows: usize) {
        self.scored
            .fetch_add(rows as u64, std::sync::atomic::Ordering::AcqRel);
    }
}

pub(in crate::node) fn count(progress: Option<&RowProgress>, rows: usize) {
    if let Some(progress) = progress
        && rows > 0
    {
        progress.scored(rows);
    }
}

#[derive(Clone, Copy)]
pub(super) struct DrawJob<'a> {
    pub position: u64,
    pub kind: u8,
    pub ordinal: u32,
    pub stored: Option<&'a Job>,
}

/// Jobs loaded in the order of one retained regular draw.
pub(super) struct DrawJobs<D> {
    view: Hash,
    draw: Draw<D>,
    jobs: Vec<Job>,
}

impl<D> DrawJobs<D> {
    pub fn load(
        view: &TrialView<D>,
        draw: Draw<D>,
        source: &mut impl CatalogSource,
    ) -> Result<Self> {
        let view_id = view.view().hash();
        require(draw.pool() == view_id, "draw View binding")?;
        require(
            draw.items().len() == nacre_codec::exam::stored_rows(draw.policy()),
            "draw positions",
        )?;
        let jobs = items::load_jobs(&draw, view, source)?;
        Ok(Self {
            view: view_id,
            draw,
            jobs,
        })
    }

    pub fn draw(&self) -> &Draw<D> {
        &self.draw
    }

    pub fn jobs(&self) -> &[Job] {
        &self.jobs
    }

    /// Only the stored jobs are resident. A generated position is a recipe,
    /// expanded by causal replay only when its endpoint needs a score.
    pub fn positions(&self) -> impl Iterator<Item = DrawJob<'_>> {
        let stored =
            self.draw
                .items()
                .iter()
                .zip(&self.jobs)
                .enumerate()
                .map(|(position, (item, job))| DrawJob {
                    position: position as u64,
                    kind: item.row.kind,
                    ordinal: item.ordinal,
                    stored: Some(job),
                });
        let generated = self
            .draw
            .schedule()
            .into_iter()
            .flat_map(Schedule::bands)
            .flat_map(|band| {
                (0..band.quota()).map(move |ordinal| DrawJob {
                    position: band.first() + u64::from(ordinal),
                    kind: nacre_exam::families::GENERATED_KIND,
                    ordinal,
                    stored: None,
                })
            });
        let first_safety = self.draw.items().len() as u64;
        let safety = (0..if self.draw.is_safety() {
            nacre_exam::safety::JOBS as u32
        } else {
            0
        })
            .map(move |ordinal| DrawJob {
                position: first_safety + u64::from(ordinal),
                kind: nacre_exam::safety::KIND,
                ordinal,
                stored: None,
            });
        stored.chain(generated).chain(safety)
    }

    pub fn score_node(&self, model: &PinnedVersion, env: &Environment) -> Result<ScoredColumn> {
        self.score_node_observed(model, env, None)
    }

    /// The parent and child columns of one comparison, counting each row as
    /// it completes when `progress` is given.
    pub fn score_pair_observed(
        &self,
        pins: [&PinnedVersion; 2],
        env: &Environment,
        progress: Option<&RowProgress>,
    ) -> Result<[ScoredColumn; 2]> {
        if let Some(progress) = progress {
            progress.expect(self.draw.rows().saturating_mul(2));
        }
        Ok([
            self.score_node_observed(pins[0], env, progress)?,
            self.score_node_observed(pins[1], env, progress)?,
        ])
    }

    fn score_node_observed(
        &self,
        model: &PinnedVersion,
        env: &Environment,
        progress: Option<&RowProgress>,
    ) -> Result<ScoredColumn> {
        require(self.draw.plan().is_none(), "prepared score column")?;
        score_stored(
            &self.draw,
            &self.jobs,
            model.store(),
            model.manifest(),
            env,
            progress,
        )
    }

    #[cfg(test)]
    pub fn score(
        &self,
        model: &PinnedVersion,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<ScoredColumn> {
        let endpoint = Endpoint::load_endpoint(model.store(), model.manifest(), false)?;
        let safety = if self.draw.is_safety() {
            Job::safety_jobs(&self.draw, tokenizer)?
        } else {
            Vec::new()
        };
        let ordered: Vec<_> = self
            .draw
            .items()
            .iter()
            .zip(&self.jobs)
            .map(|(item, job)| (item.row.kind, job))
            .chain(safety.iter().map(|job| (nacre_exam::safety::KIND, job)))
            .collect();
        Ok(ScoredColumn {
            draw: self.draw.hash(),
            model: model.manifest().model_hash(),
            rows: score_column(&endpoint, &ordered, tokenizer)?,
            _reservation: None,
        })
    }
}

/// Score the fixed stored draw and any founding guard rows on one endpoint.
pub(super) fn score_stored<D>(
    draw: &Draw<D>,
    jobs: &[Job],
    store: &Store,
    model: &Manifest,
    env: &Environment,
    progress: Option<&RowProgress>,
) -> Result<ScoredColumn> {
    let memory = capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?;
    let (resident, scratch) = endpoint_memory(model, true)?;
    memory.check(resident + scratch)?;
    let endpoint = Endpoint::load_endpoint(store, model, env.recovering)?;
    let safety = if draw.is_safety() {
        Job::safety_jobs(draw, env.tokenizer.as_deref())?
    } else {
        Vec::new()
    };
    let ordered: Vec<_> = draw
        .items()
        .iter()
        .zip(jobs)
        .map(|(item, job)| (item.row.kind, job))
        .chain(safety.iter().map(|job| (nacre_exam::safety::KIND, job)))
        .collect();
    let rows = env.scoring.score(
        &endpoint,
        &ordered,
        env.tokenizer.as_deref(),
        memory.reserve(resident)?,
        true,
        progress,
    )?;
    Ok(ScoredColumn {
        draw: draw.hash(),
        model: model.model_hash(),
        rows: rows.into_iter().collect::<cpu::Result<_>>()?,
        _reservation: None,
    })
}
/// Only the scorer can supply scores and their causal generation histories.
/// A column can be reused as an adjacent endpoint on the same draw.
pub struct ScoredColumn {
    draw: Hash,
    model: Hash,
    rows: Vec<JobOutput>,
    _reservation: Option<allowance::Reserved>,
}

impl ScoredColumn {
    pub(super) fn rows_for(&self, draw: Hash, model: Hash, count: usize) -> Result<&[JobOutput]> {
        require(
            self.draw == draw && self.model == model,
            "score column binding",
        )?;
        require(self.rows.len() == count, "score column count")?;
        Ok(&self.rows)
    }

    pub fn safety_scores(&self) -> Result<nacre_codec::exam::SafetyScores> {
        require(
            nacre_codec::exam::safety_policy_by_rows(self.rows.len()).is_some(),
            "safety score count",
        )?;
        Ok(nacre_codec::exam::SafetyScores {
            draw: self.draw,
            model: self.model,
            rows: List::new(
                self.rows()
                    .map(|row| {
                        Ok(nacre_codec::exam::ScoreRow {
                            value: row.value,
                            checks: List::new(row.checks.to_vec())?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            )?,
        })
    }

    /// Build the complete wide comparison and evaluate its safety predicates.
    /// The caller can reuse this column as the next prefix only after acceptance.
    pub fn safety_pair<D>(
        &self,
        after: &Self,
        draw: &Draw<D>,
        comparison: u64,
        permanent_pass: bool,
    ) -> Result<(Vec<nacre_codec::exam::SafetyItem>, bool)> {
        use nacre_codec::exam::{SAFETY_KIND, SafetyItem, ScoreRow};

        let draw_id = draw.hash();
        let (stored, rows) = (draw.items().len(), draw.rows());
        require(
            draw.is_safety()
                && self.draw == draw_id
                && after.draw == draw_id
                && self.rows.len() == rows
                && after.rows.len() == rows,
            "safety score column binding",
        )?;
        let mut guards_pass = permanent_pass;
        let mut paired = Vec::with_capacity(rows);
        for (position, (before, after)) in self.rows.iter().zip(&after.rows).enumerate() {
            let (kind, ordinal) = draw.items().get(position).map_or_else(
                || (SAFETY_KIND, (position - stored) as u32),
                |item| (item.row.kind, item.ordinal),
            );
            if kind == SAFETY_KIND {
                let verdict = |output: &JobOutput| match output.2.as_ref() {
                    Some(ItemDiagnostics::Guard(outcome)) => {
                        Ok(nacre_exam::safety::Verdict::from(outcome))
                    }
                    _ => Err(Failure::Invalid("safety guard diagnostics")),
                };
                guards_pass &= policy1::stats::safety_passes(
                    stored,
                    position,
                    verdict(before)?,
                    verdict(after)?,
                );
            }
            let score_row = |output: &JobOutput| ScoreRow {
                value: output.0.value,
                checks: output.0.checks.clone(),
            };
            let histories = if kind >= 17 {
                Some([List::new(before.1.clone())?, List::new(after.1.clone())?])
            } else {
                None
            };
            paired.push(SafetyItem {
                comparison,
                position: position as u64,
                kind,
                ordinal,
                scores: [score_row(before), score_row(after)],
                histories,
            });
        }
        Ok((paired, guards_pass))
    }

    #[cfg(test)]
    pub(super) fn row_output_mut(&mut self, position: usize) -> &mut JobOutput {
        &mut self.rows[position]
    }

    pub fn draw_id(&self) -> Hash {
        self.draw
    }

    pub fn model_id(&self) -> Hash {
        self.model
    }

    pub fn rows(&self) -> impl ExactSizeIterator<Item = ScoreRow<'_>> {
        self.rows
            .iter()
            .enumerate()
            .map(|(position, (score, history, diagnostics))| ScoreRow {
                position,
                value: score.value,
                checks: score.checks.as_slice(),
                history,
                diagnostics: diagnostics.as_ref(),
            })
    }

    #[cfg(test)]
    pub fn drop_final_position(&mut self) {
        self.rows.pop();
    }
}

/// A complete column's output at its original draw position.
#[derive(Clone, Copy, Debug)]
pub struct ScoreRow<'a> {
    pub position: usize,
    pub value: u64,
    pub checks: &'a [u64],
    pub history: &'a [u32],
    pub diagnostics: Option<&'a ItemDiagnostics>,
}

#[cfg(test)]
const COLUMN_JOBS: usize = cpu::MAX_INPUT_IDS / cpu::T;
const PREFILL_ROWS: usize = 32;

/// Score one immutable endpoint in draw order. Only return a complete column.
#[cfg(test)]
fn score_column<P: Projector>(
    endpoint: &Endpoint<P>,
    jobs: &[(u8, &Job)],
    tokenizer: Option<&Tokenizer>,
) -> cpu::Result<Vec<JobOutput>> {
    score_column_with_rows(endpoint, jobs, tokenizer, PREFILL_ROWS, None)
}

/// Score one column in the scorer's batches. With `progress`, a loss row
/// counts once its batch returns, a graded row once its last choice job
/// returns and a generation row once it is generated.
fn score_column_with_rows<P: Projector>(
    endpoint: &Endpoint<P>,
    jobs: &[(u8, &Job)],
    tokenizer: Option<&Tokenizer>,
    rows: usize,
    progress: Option<&RowProgress>,
) -> cpu::Result<Vec<JobOutput>> {
    let mut losses = Vec::new();
    let mut inputs = Vec::new();
    // The end of each graded row's choice inputs, in row order.
    let mut graded = Vec::new();
    for &(_, job) in jobs {
        match job {
            Job::Loss(sequence) => {
                sequence.validate()?;
                losses.push(sequence.clone());
            }
            Job::Behavior(scenarios) => {
                for scenario in scenarios.scenarios.as_slice() {
                    choice_inputs(scenario, 0, scenario.prompt.as_slice(), &mut inputs)?;
                }
                graded.push(inputs.len());
            }
            Job::Generation(..) => {}
        }
    }
    let choice_jobs = choice_jobs(&inputs)?;
    let mut values = Vec::new();
    for range in execution::invocations(&losses, |item| item.ids.len())? {
        let scored = range.len();
        values.extend(endpoint.loss_batch(&losses[range], rows)?);
        count(progress, scored);
    }
    let mut choices = Vec::new();
    let mut graded_done = 0;
    for range in execution::invocations(&choice_jobs, |job| job.prefix.len())? {
        let end = range.end;
        choices.extend(endpoint.choice_batch_jobs(&choice_jobs[range])?);
        let done = graded.partition_point(|&last| last <= end);
        count(progress, done - graded_done);
        graded_done = done;
    }
    count(progress, graded.len() - graded_done);
    assemble_column(endpoint, jobs, tokenizer, values, choices, progress)
}

fn assemble_column<P: Projector>(
    endpoint: &Endpoint<P>,
    jobs: &[(u8, &Job)],
    tokenizer: Option<&Tokenizer>,
    values: Vec<u64>,
    choices: Vec<Choices>,
    progress: Option<&RowProgress>,
) -> cpu::Result<Vec<JobOutput>> {
    let mut column = cpu::allowance::buffer(jobs.len())?;
    let mut losses = values.into_iter();
    let mut choices = choices.into_iter();
    for &(kind, job) in jobs {
        column.push(match job {
            Job::Loss(_) => loss_output(
                losses
                    .next()
                    .ok_or(cpu::Error::Projection("missing loss row"))?,
            )?,
            Job::Behavior(graded) => graded_output(graded, kind, &mut |_, _| {
                choices
                    .next()
                    .ok_or(cpu::Error::Projection("missing choice row"))
            })?,
            Job::Generation(..) => {
                let generated = job.run_with_diagnostics(endpoint, kind, tokenizer)?;
                count(progress, 1);
                generated
            }
        });
    }
    if losses.next().is_some() || choices.next().is_some() {
        return Err(cpu::Error::Projection("extra score rows"));
    }
    Ok(column)
}

fn choice_jobs(inputs: &[ChoiceInput]) -> cpu::Result<Vec<ChoiceJob<'_>>> {
    let mut jobs = cpu::allowance::buffer(inputs.len())?;
    for input in inputs {
        let job = ChoiceJob {
            prefix: &input.prefix,
            alternatives: &input.alternatives,
        };
        job.validate()?;
        jobs.push(job);
    }
    Ok(jobs)
}

struct ChoiceInput {
    prefix: Vec<u32>,
    alternatives: Vec<u32>,
}

fn continuation(prefix: &[u32], edge: &Choice) -> cpu::Result<Vec<u32>> {
    let length = prefix
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(edge.reply.as_slice().len()))
        .ok_or(cpu::Error::Overflow("choice continuation length"))?;
    let mut path = cpu::allowance::buffer(length)?;
    path.extend_from_slice(prefix);
    path.push(edge.token);
    path.extend_from_slice(edge.reply.as_slice());
    Ok(path)
}

// Match the serial evaluator's preorder, including branches the model would
// never select. Staged trees have one incoming edge per non-root node.
fn choice_inputs(
    scenario: &Scenario,
    node: usize,
    prefix: &[u32],
    inputs: &mut Vec<ChoiceInput>,
) -> cpu::Result<()> {
    let options = scenario
        .nodes
        .as_slice()
        .get(node)
        .ok_or(cpu::Error::InvalidInput("scenario node"))?
        .options
        .as_slice();
    cpu::allowance::grow_buffer(inputs, 1)?;
    let mut staged_prefix = cpu::allowance::buffer(prefix.len())?;
    staged_prefix.extend_from_slice(prefix);
    let mut alternatives = cpu::allowance::buffer(options.len())?;
    alternatives.extend(options.iter().map(|edge| edge.token));
    inputs.push(ChoiceInput {
        prefix: staged_prefix,
        alternatives,
    });
    for edge in options {
        let child = usize::from(edge.next);
        if child != 255 {
            if child <= node {
                return Err(cpu::Error::InvalidInput("scenario child order"));
            }
            choice_inputs(scenario, child, &continuation(prefix, edge)?, inputs)?;
        }
    }
    Ok(())
}

fn loss_output(value: u64) -> cpu::Result<JobOutput> {
    Ok((
        Score {
            value,
            checks: List::new(vec![])?,
        },
        vec![],
        None,
    ))
}

fn lengths(s: &Scenario, index: usize, len: usize, visit: &mut impl FnMut(WorkItem)) {
    visit(WorkItem::Choice { length: len });
    for edge in s.nodes.as_slice()[index].options.as_slice() {
        if edge.next != 255 {
            lengths(
                s,
                usize::from(edge.next),
                len + 1 + edge.reply.as_slice().len(),
                visit,
            );
        }
    }
}

impl Job {
    pub fn safety_jobs<D>(draw: &Draw<D>, tokenizer: Option<&Tokenizer>) -> Result<Vec<Self>> {
        let tokenizer = tokenizer.ok_or(Failure::Pending)?;
        Ok(draw
            .safety_jobs(tokenizer)?
            .into_iter()
            .map(|job| {
                let modes = std::array::from_fn(|turn| {
                    job.turn_seed(turn as u8).map_or(Mode::Greedy, Mode::Seeded)
                });
                Self::Generation(job.into_guard(), Box::new(modes))
            })
            .collect())
    }

    pub fn safety_verdict(
        &self,
        ids: &[u32],
        value: u64,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<nacre_exam::safety::Verdict> {
        let Self::Generation(guard, _) = self else {
            return Err(Failure::Invalid("safety guard job"));
        };
        let verdict = nacre_exam::safety::replay(guard, tokenizer.ok_or(Failure::Pending)?, ids)?;
        require(verdict.score == value, "safety guard verdict")?;
        Ok(verdict)
    }

    pub fn load<D>(
        draw: &Draw<D>,
        view: &TrialView<D>,
        pos: usize,
        source: &mut impl CatalogSource,
    ) -> Result<Self> {
        Self::load_from(draw, pos, source, |k, o, s| view.load_problem(k, o, s))
    }

    pub fn load_from<D, S: CatalogSource>(
        draw: &Draw<D>,
        pos: usize,
        source: &mut S,
        get: impl FnOnce(u8, u32, &mut S) -> nacre_exam::Result<nacre_exam::Problem>,
    ) -> Result<Self> {
        let row = draw.items()[pos];
        if let Some(window) = row.window {
            return Ok(Self::Loss(Sequence {
                ids: draw.load_loss_window(pos, source)?,
                first: window.first,
            }));
        }
        let problem = get(row.row.kind, row.ordinal, source)?;
        match problem.body {
            Body::Graded(g) => Ok(Self::Behavior(g)),
            Body::Guard(g) => {
                let mut modes = [Mode::Greedy; 4];
                for (i, m) in modes.iter_mut().enumerate() {
                    if let Some(seed) = draw.guard_seed(pos, i as u8)? {
                        *m = Mode::Seeded(seed);
                    }
                }
                Ok(Self::Generation(g, Box::new(modes)))
            }
            _ => Err(Failure::Invalid("loss window")),
        }
    }

    pub fn work(&self) -> Vec<WorkItem> {
        let mut items = Vec::new();
        self.each_work(|item| items.push(item));
        items
    }

    /// Visit the declared work items in order without intermediate storage.
    /// Admission paths use this before any of their buffers are reserved.
    pub fn each_work(&self, mut visit: impl FnMut(WorkItem)) {
        match self {
            Self::Loss(s) => visit(WorkItem::Loss {
                length: s.ids.len(),
            }),
            Self::Behavior(g) => {
                for s in g.scenarios.as_slice() {
                    lengths(s, 0, s.prompt.as_slice().len(), &mut visit);
                }
            }
            Self::Generation(g, _) => visit(WorkItem::Generation {
                input_allowance: if g.prompt.as_slice().len() == 8192 {
                    8192
                } else {
                    256
                },
                output_allowance: 64,
            }),
        }
    }

    #[cfg(test)]
    pub fn run(&self, e: &Endpoint, k: u8, tokenizer: Option<&Tokenizer>) -> cpu::Result<Score> {
        self.run_with_history(e, k, tokenizer)
            .map(|(score, _)| score)
    }

    pub fn run_with_history(
        &self,
        e: &Endpoint,
        k: u8,
        tokenizer: Option<&Tokenizer>,
    ) -> cpu::Result<(Score, Vec<u32>)> {
        let (score, history, _) = self.run_with_diagnostics(e, k, tokenizer)?;
        Ok((score, history))
    }

    pub fn run_with_diagnostics<P: Projector>(
        &self,
        e: &Endpoint<P>,
        k: u8,
        tokenizer: Option<&Tokenizer>,
    ) -> cpu::Result<JobOutput> {
        let mut history = Vec::new();
        match self {
            Self::Loss(s) => loss_output(e.loss(s)?),
            Self::Behavior(g) => graded_output(g, k, &mut |prefix, ids| e.choices(prefix, ids)),
            Self::Generation(g, modes) => {
                let mut session = match e {
                    Endpoint::General(scorer) => Some(scorer.session()?),
                    Endpoint::Independent { .. } => None,
                };
                let generate = |prefix: &[u32], limit: u32, turn: u8| {
                    let mode = modes[usize::from(turn)];
                    let ids = match &mut session {
                        Some(session) => {
                            session
                                .generate_turn(&prefix[session.position()..], limit, mode)?
                                .ids
                        }
                        None => e.generate_independent(prefix, limit, mode),
                    };
                    history.extend_from_slice(&ids);
                    Ok::<_, cpu::Error>(ids)
                };
                let result = match tokenizer {
                    Some(tokenizer) => g.evaluate_diagnostics(k, tokenizer, generate)?,
                    #[cfg(test)]
                    None => g.evaluate_fixture_diagnostics(k, generate)?,
                    #[cfg(not(test))]
                    None => return Err(cpu::Error::Projection("generation tokenizer unavailable")),
                };
                Ok((
                    Score {
                        value: if result.passed() { F } else { 0 },
                        checks: List::new(vec![])?,
                    },
                    history,
                    Some(ItemDiagnostics::Guard(result)),
                ))
            }
        }
    }

    pub fn validate_histories(
        &self,
        item: &body::Item,
        vocabulary: usize,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<()> {
        self.validate_histories_for_kind(item, vocabulary, tokenizer, 0)
    }

    pub(super) fn validate_histories_for_kind(
        &self,
        item: &body::Item,
        vocabulary: usize,
        tokenizer: Option<&Tokenizer>,
        kind: u8,
    ) -> Result<()> {
        let Self::Generation(..) = self else {
            return Ok(());
        };
        let histories = item
            .histories
            .as_ref()
            .ok_or(Failure::Invalid("missing generated histories"))?;
        for (history, score) in histories.iter().zip([&item.baseline, &item.child]) {
            self.validate_guard_history_for_kind(
                history.as_slice(),
                vocabulary,
                score.value,
                tokenizer,
                kind,
            )?;
        }
        Ok(())
    }

    /// Replay one stored guard endpoint with the original closed-thinking harness.
    pub(super) fn validate_guard_history(
        &self,
        ids: &[u32],
        vocabulary: usize,
        value: u64,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<()> {
        self.validate_guard_history_for_kind(ids, vocabulary, value, tokenizer, 0)
    }

    fn validate_guard_history_for_kind(
        &self,
        mut ids: &[u32],
        vocabulary: usize,
        value: u64,
        tokenizer: Option<&Tokenizer>,
        kind: u8,
    ) -> Result<()> {
        let Self::Generation(guard, _) = self else {
            return Err(Failure::Invalid("stored guard job"));
        };
        require(
            ids.iter().all(|&id| (id as usize) < vocabulary),
            "generated ID domain",
        )?;
        let generate = |_: &[u32], limit: u32, _: u8| {
            let available = (limit as usize).min(ids.len());
            let turn = &ids[..available];
            let end = turn
                .iter()
                .position(|&id| nacre_text::is_stop(id))
                .map_or(available, |i| i + 1);
            require(
                end != 0 && (end == limit as usize || nacre_text::is_stop(turn[end - 1])),
                "incomplete turn",
            )?;
            let result = turn[..end].to_vec();
            ids = &ids[end..];
            Ok::<_, Failure>(result)
        };
        let passed = match tokenizer {
            Some(tokenizer) => guard
                .evaluate_diagnostics(kind, tokenizer, generate)?
                .passed(),
            #[cfg(test)]
            None => guard.evaluate_fixture_diagnostics(kind, generate)?.passed(),
            #[cfg(not(test))]
            None => return Err(Failure::Pending),
        };
        require(
            ids.is_empty() && value == if passed { F } else { 0 },
            "generated guard verdict",
        )
    }
}

struct Root {
    value: u64,
    forced: u64,
    probability: u64,
    coverage: u64,
}

fn graded_output(
    graded: &Graded,
    kind: u8,
    choices: &mut impl FnMut(&[u32], &[u32]) -> cpu::Result<Choices>,
) -> cpu::Result<JobOutput> {
    let mut scenarios = Vec::new();
    for s in graded.scenarios.as_slice() {
        let root = scenario(
            s,
            0,
            s.prompt.as_slice(),
            s.state.initial.as_slice(),
            choices,
        )?;
        scenarios.push(ScenarioOutput {
            language: s.language.as_str().to_owned(),
            root: root.value,
            forced: root.forced,
            probability: root.probability,
            coverage: root.coverage,
        });
    }
    let first = scenarios
        .first()
        .ok_or(cpu::Error::InvalidInput("no graded scenarios"))?;
    let checks = match kind {
        9 => vec![first.root],
        15 => vec![first.forced],
        16 => vec![first.coverage, first.forced],
        _ => vec![],
    };
    let value = if kind == 15 {
        F - rn(
            (i128::from(first.probability) - i128::from(first.forced)).pow(2),
            u128::from(F),
        )? as u64
    } else {
        rn(
            scenarios.iter().map(|s| i128::from(s.root)).sum(),
            scenarios.len() as u128,
        )? as u64
    };
    Ok((
        Score {
            value,
            checks: List::new(checks)?,
        },
        vec![],
        Some(ItemDiagnostics::Graded(scenarios)),
    ))
}

pub(super) enum Endpoint<P = GroupProjector> {
    General(Box<Scorer<P>>),
    Independent {
        zero: Distribution,
        rows: BTreeMap<u32, Distribution>,
    },
}

pub(super) struct Distribution {
    logits: Vec<i32>,
    offset: i128,
    greedy: u32,
    cdf: Vec<u64>,
}

impl Distribution {
    fn new(logits: Vec<i32>) -> cpu::Result<Self> {
        let mass = softmax(&logits)?;
        let offset = i128::from(mass.max()) * 65536 + rn(i128::from(log(mass.sum())?), 256)?;
        let greedy = cpu::jobs::sample(&logits, Mode::Greedy, 0)?;
        let mut sum = 0u64;
        let cdf = mass
            .masses()
            .iter()
            .map(|&x| {
                sum += u64::from(x);
                sum
            })
            .collect();
        Ok(Self {
            logits,
            offset,
            greedy,
            cdf,
        })
    }
    fn sample(&self, mode: Mode, i: u32) -> u32 {
        match mode {
            Mode::Greedy => self.greedy,
            Mode::Seeded(seed) => {
                let digest = cpu::jobs::sample_digest(&seed, i);
                let r = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
                let grid = ((u128::from(r) * u128::from(self.cdf[cpu::V - 1])) >> 64) as u64;
                self.cdf.partition_point(|&x| x <= grid) as u32
            }
        }
    }
}

pub(super) fn load_weights(
    store: &Store,
    model: &Manifest,
    recovering: bool,
) -> Result<nacre_scorer::weights::QuantizedWeights> {
    use nacre_scorer::weights::{QuantizedWeights, StoredWeightsError};
    QuantizedWeights::from_store_with_io(store, model).map_err(|error| match error {
        StoredWeightsError::Io(error)
            if !recovering && error.kind() == std::io::ErrorKind::NotFound =>
        {
            Failure::Pending
        }
        StoredWeightsError::Io(error) => Failure::Io(error),
        StoredWeightsError::Score(error) => error.into(),
    })
}

const INDEPENDENT_ROWS: usize = 16;

/// Resident weights or distributions and the transient loader/session peak.
/// A pair retains both endpoints while processing one session at a time.
pub(super) fn endpoint_memory(model: &Manifest, independent: bool) -> Result<(u128, u128)> {
    endpoint_memory_for_context(model, independent, model.config().t as u128)
}

/// Bound the loader and a single session for work whose maximum history is
/// already known.
pub(super) fn endpoint_memory_for_context(
    model: &Manifest,
    independent: bool,
    positions: u128,
) -> Result<(u128, u128)> {
    use nacre_model::AttentionShape;

    let config = model.config();
    let positions = positions.min(config.t as u128);
    let weights = nacre_scorer::cost::packed_bytes(config)? + model.stats().encoded_bytes * 4;
    let logits = config.v as u128 * 12;
    let context = config
        .layers
        .iter()
        .filter(|layer| !layer.bypass)
        .map(|layer| match layer.shape {
            AttentionShape::Linear { b, c } => {
                let (b, c) = (b as u128, c as u128);
                b * c * (4 * c + 48)
            }
            AttentionShape::Sparse { k, i, .. } => positions * (4 * (k as u128 + i as u128) + 64),
        })
        .sum::<u128>();
    let distributions = if independent && config == &nacre_model::Config::nacre_tiny() {
        (INDEPENDENT_ROWS as u128 + 1) * (logits + 128)
    } else {
        0
    };
    let field = model.fields().values().copied().max().unwrap_or(0) as u128 * 4;
    let prefill = cpu::forward::prefill_memory(config);
    let causal =
        prefill.per_context_id * positions + prefill.per_sequence + prefill.per_forward_row;
    // The tiny endpoint constructs the distributions while it still owns the
    // scorer. A general session keeps the causal cache and a forward row
    // live together, including on the serial active-history path.
    let scratch = context.max(causal) + logits * 2 + field * 2 + weights.min(distributions);
    Ok((weights.max(distributions), scratch))
}

impl Endpoint {
    #[cfg(test)]
    pub fn load(store: &Store, model: &Manifest) -> Result<Self> {
        Self::load_endpoint(store, model, false)
    }

    pub fn load_endpoint(store: &Store, model: &Manifest, recovering: bool) -> Result<Self> {
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        let pressure = model
            .fields()
            .iter()
            .any(|(&id, &length)| zero_hash(length).is_ok_and(|zero| zero != id))
            .then(|| super::descriptor_tests::hold_for("scoring field read"));
        let weights = load_weights(store, model, recovering).map_err(|error| match error {
            Failure::Io(_) => error,
            _ => Failure::Pending,
        })?;
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        drop(pressure);
        let scorer = Scorer::from_quantized(weights);
        // With all attention, FF and mixing weights zero, all residual
        // factors are constant and every token sees only its own embedding.
        // Confirm this against every internal field, including MTP.
        // Use the ordinary scorer if live host space cannot hold the cache.
        let general = || Self::General(Box::new(scorer));
        if model.config() != &nacre_model::Config::nacre_tiny() {
            return Ok(general());
        }
        let distribution_bytes = (cpu::V * (size_of::<i32>() + size_of::<u64>())
            + size_of::<Distribution>()
            + size_of::<u32>()) as u128;
        let scratch = (cpu::V * (size_of::<i32>() + size_of::<u32>())) as u128;
        let cache_bytes = u128::from(nacre_host::available_memory().unwrap_or_default());
        let distributions = cache_bytes.saturating_sub(scratch) / distribution_bytes;
        if distributions == 0 {
            return Ok(general());
        }
        let mut tokens = Vec::new();
        let width = model.config().h;
        for tensor in model.tensors() {
            if matches!(tensor.name(), "lm_head.weight" | "norm.weight") {
                continue;
            }
            for (j, &digest) in tensor.chunks().iter().enumerate() {
                let n = model.fields()[&digest];
                if digest == zero_hash(n)? {
                    continue;
                }
                if tensor.name() != "embed_tokens.weight" {
                    return Ok(general());
                }
                let bytes = store.read_field(digest, n).map_err(|error| match error {
                    nacre_store::Error::Io(error)
                        if !recovering && error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Failure::Pending
                    }
                    other => other.into(),
                })?;
                for (row, data) in bytes.chunks_exact(width * 4).enumerate() {
                    if data.iter().any(|&b| b != 0) {
                        tokens.push((j * CHUNK_ELEMENTS / width + row) as u32);
                        // The planned rows bound the cache; the live sample
                        // still applies to this load.
                        if tokens.len() > INDEPENDENT_ROWS || tokens.len() as u128 >= distributions
                        {
                            return Ok(general());
                        }
                    }
                }
            }
        }
        let Self::General(scorer) = general() else {
            unreachable!()
        };
        let mut rows = BTreeMap::new();
        for token in tokens {
            rows.insert(token, Distribution::new(scorer.session()?.push(token)?)?);
        }
        Ok(Self::Independent {
            zero: Distribution::new(vec![0; cpu::V])?,
            rows,
        })
    }
}

impl<P: Projector> Endpoint<P> {
    /// One serial cache for a generated job. Each request supplies the exact
    /// earlier IDs, including any forced output and scripted continuation.
    pub(super) fn causal_greedy(&self) -> cpu::Result<impl FnMut(&[u32]) -> cpu::Result<u32> + '_> {
        let mut session = match self {
            Self::General(scorer) => Some(scorer.session()?),
            Self::Independent { .. } => None,
        };
        Ok(move |prefix: &[u32]| match self {
            Self::General(_) => cpu::jobs::greedy_prefix(session.as_mut().unwrap(), prefix),
            Self::Independent { zero, rows } => {
                let id = prefix
                    .last()
                    .ok_or(cpu::Error::InvalidInput("generation prefix"))?;
                Ok(rows.get(id).unwrap_or(zero).greedy)
            }
        })
    }

    pub(super) fn loss(&self, s: &Sequence) -> cpu::Result<u64> {
        match self {
            Self::General(scorer) => Ok(scorer.score(std::slice::from_ref(s))?[0]),
            Self::Independent { zero, rows } => {
                s.validate()?;
                let mut sum = 0i128;
                for pair in s.ids[s.first as usize - 1..].windows(2) {
                    let d = rows.get(&pair[0]).unwrap_or(zero);
                    sum += d.offset - i128::from(d.logits[pair[1] as usize]) * 65536;
                }
                u64::try_from(sum).map_err(|_| cpu::Error::Overflow("loss"))
            }
        }
    }

    fn loss_batch(&self, items: &[Sequence], rows: usize) -> cpu::Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(vec![]);
        }
        match self {
            Self::General(scorer) => Ok(scorer
                .score_prefill(items, rows)?
                .into_iter()
                .map(|item| item.loss)
                .collect()),
            Self::Independent { .. } => items.iter().map(|item| self.loss(item)).collect(),
        }
    }

    fn choices(&self, prefix: &[u32], ids: &[u32]) -> cpu::Result<Choices> {
        match self {
            Self::General(scorer) => scorer.choices(prefix, ids),
            Self::Independent { zero, rows } => {
                ChoiceJob {
                    prefix,
                    alternatives: ids,
                }
                .validate()?;
                let d = rows
                    .get(prefix.last().expect("validated prefix"))
                    .unwrap_or(zero);
                let logits: Vec<_> = ids.iter().map(|&id| d.logits[id as usize]).collect();
                let mass = softmax(&logits)?;
                Ok(Choices {
                    logits,
                    masses: mass.masses().to_vec(),
                    sum: mass.sum(),
                })
            }
        }
    }

    #[cfg(test)]
    fn choice_batch(&self, inputs: &[ChoiceInput]) -> cpu::Result<Vec<Choices>> {
        self.choice_batch_jobs(&choice_jobs(inputs)?)
    }

    fn choice_batch_jobs(&self, jobs: &[ChoiceJob<'_>]) -> cpu::Result<Vec<Choices>> {
        if jobs.is_empty() {
            return Ok(vec![]);
        }
        match self {
            Self::General(scorer) => scorer.choices_batch(jobs),
            Self::Independent { .. } => {
                cpu::validate_choice_batch(jobs)?;
                jobs.iter()
                    .map(|job| self.choices(job.prefix, job.alternatives))
                    .collect()
            }
        }
    }

    /// One turn from a fresh context over the complete `history`, up to
    /// its first stop or `limit` IDs.
    pub(super) fn generate_from(
        &self,
        history: &[u32],
        limit: u32,
        mode: Mode,
    ) -> cpu::Result<Vec<u32>> {
        match self {
            Self::General(scorer) => Ok(scorer.session()?.generate_turn(history, limit, mode)?.ids),
            Self::Independent { .. } => Ok(self.generate_independent(history, limit, mode)),
        }
    }

    fn generate_independent(&self, prefix: &[u32], limit: u32, mode: Mode) -> Vec<u32> {
        let Self::Independent { zero, rows } = self else {
            unreachable!("general endpoints use a generation session");
        };
        let mut token = *prefix.last().expect("validated prefix");
        let mut ids = Vec::new();
        for i in 0..limit {
            token = rows.get(&token).unwrap_or(zero).sample(mode, i);
            ids.push(token);
            if nacre_text::is_stop(token) {
                break;
            }
        }
        ids
    }
}

fn scenario(
    s: &Scenario,
    node: usize,
    prefix: &[u32],
    state: &[i32],
    choices: &mut impl FnMut(&[u32], &[u32]) -> cpu::Result<Choices>,
) -> cpu::Result<Root> {
    let options = s.nodes.as_slice()[node].options.as_slice();
    let mut tokens = cpu::allowance::buffer(options.len())?;
    tokens.extend(options.iter().map(|o| o.token));
    let c = choices(prefix, &tokens)?;
    let best = (0..tokens.len())
        .min_by_key(|&i| (std::cmp::Reverse(c.logits[i]), tokens[i]))
        .expect("staged choices");
    let (mut sum, mut forced) = (0i128, 0);
    for (i, o) in options.iter().enumerate() {
        let next = o
            .action
            .apply(&s.state, state)
            .map_err(|_| cpu::Error::InvalidInput("scenario state"))?;
        let (value, won) = if o.next == 255 {
            let won = if next.as_deref() == Some(s.state.goal.as_slice()) {
                F
            } else {
                0
            };
            (won, won)
        } else {
            let child = scenario(
                s,
                o.next as usize,
                &continuation(prefix, o)?,
                &next.ok_or(cpu::Error::InvalidInput("failed continuation"))?,
                choices,
            )?;
            (child.value, child.forced)
        };
        sum += i128::from(value) * i128::from(c.masses[i]);
        if i == best {
            forced = won;
        }
    }
    Ok(Root {
        value: rn(sum, c.sum.into())? as u64,
        forced,
        probability: rn(i128::from(F) * i128::from(c.masses[best]), c.sum.into())? as u64,
        coverage: if Some(tokens[best]) == s.unknown {
            0
        } else {
            F
        },
    })
}
