use std::{
    num::NonZeroUsize,
    ops::Range,
    thread::{self, ScopedJoinHandle},
    time::{Duration, Instant},
};

use nacre_rules::{Formats, RuleSet};
use nacre_scorer::{
    QuantizedWeights, ScoredLoss, ScorerDefinitions,
    allowance::{
        Amounts, Cause, DeviceCall, HostAllocations, Meter, Outcome, Phase, Placement,
        PrefillGrant, ResourceKind, buffer, capacity_bytes, check_heap, grow_buffer,
        strict_attempt,
    },
    forward::{LogitScratch, PrefillWorkspace, StageCounters, prefill_memory},
    weights::{FallbackCounts, SnapshotBinding, count_fallbacks},
};

use super::{allowance::*, *};
use ResourceKind::{HostBytes, ScratchBytes, Work, Workers};

/// Scorer commitments from a RuleSet and its authenticated format catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedScoreRules {
    id: Hash,
    scorer: Hash,
    tokenizer: Hash,
    definitions: ScorerDefinitions,
}

impl CheckedScoreRules {
    pub fn check(id: Hash, rules: &RuleSet, formats: &Formats) -> Result<Self> {
        require(
            rules.hash() == id && rules.formats == formats.hash(),
            "score rules binding",
        )?;
        let selectors = [1, 2, 3].map(|file| formats.catalog()[file].version);
        let definitions = [ScorerDefinitions::CURRENT, ScorerDefinitions::FILES_3_4_4]
            .into_iter()
            .find(|definitions| definitions.selectors() == selectors)
            .ok_or(Failure::Unsupported)?;
        require(
            [cpu::SCORER_ID, cpu::PRODUCTION_SCORER_ID].contains(&rules.scorer),
            "unsupported scorer bundle",
        )?;
        Ok(Self {
            id,
            scorer: rules.scorer,
            tokenizer: rules.tokenizer,
            definitions,
        })
    }

    pub(in crate::node) fn id(self) -> Hash {
        self.id
    }

    fn check_model(self, pin: &PinnedVersion) -> Result<()> {
        let manifest = pin.manifest();
        let format_matches = if self.definitions == ScorerDefinitions::FILES_3_4_4 {
            manifest.format() == 1
        } else {
            !manifest.config().is_historical()
        };
        require(
            cpu::ScorerBundle::for_manifest(manifest)?.hash() == self.scorer && format_matches,
            "model scorer definitions",
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreSide {
    Baseline,
    Child,
}

impl ScoreSide {
    fn index(self) -> usize {
        match self {
            Self::Baseline => 0,
            Self::Child => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointBinding {
    pub view: Hash,
    pub draw: Hash,
    pub comparison: u64,
    pub releases: [Release; 2],
    pub side: ScoreSide,
    pub rules: Hash,
    pub scorer_bundle: Hash,
    pub tokenizer: Hash,
    pub definitions: ScorerDefinitions,
}

impl EndpointBinding {
    pub fn model(self) -> Hash {
        self.releases[self.side.index()].point.model
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScoreFamilies {
    pub loss: bool,
    pub choices: bool,
    pub guards: bool,
}

impl ScoreFamilies {
    pub const ALL: Self = Self {
        loss: true,
        choices: true,
        guards: true,
    };
    pub const LOSS: Self = Self {
        loss: true,
        choices: false,
        guards: false,
    };
}

#[derive(Clone, Copy, Debug)]
pub struct ScoreExecution {
    pub placement: Placement,
    pub families: ScoreFamilies,
    pub cpu_replay: bool,
    /// An exact request. Automatic scheduling uses a measured host sample
    /// and admits only nonempty shards that fit live supply.
    pub workers: Option<NonZeroUsize>,
    pub slab_rows: Option<NonZeroUsize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProjectorBinding {
    endpoint: EndpointBinding,
    snapshot: SnapshotBinding,
    placement: Placement,
    families: ScoreFamilies,
    grant: PrefillGrant,
    range: Range<usize>,
}

/// A factory builds each projector on the worker that will use it.
pub struct ProjectorInput<'a> {
    pub weights: &'a QuantizedWeights,
    pub endpoint: EndpointBinding,
    pub grant: PrefillGrant,
    pub families: ScoreFamilies,
    pub placement: Placement,
    pub shard: Range<usize>,
    pub meter: &'a Meter,
}

impl ProjectorInput<'_> {
    pub fn bind<P: Projector>(&self, projector: P) -> PreparedProjector<P> {
        PreparedProjector {
            binding: self.binding(),
            projector,
            prefill_kda: None,
        }
    }

    fn binding(&self) -> ProjectorBinding {
        ProjectorBinding {
            endpoint: self.endpoint,
            snapshot: self.weights.binding(),
            placement: self.placement,
            families: self.families,
            grant: self.grant,
            range: self.shard.clone(),
        }
    }
}

pub struct PreparedProjector<P> {
    binding: ProjectorBinding,
    projector: P,
    prefill_kda: Option<fn(&P) -> &dyn cpu::kda::PrefillBackend>,
}

impl<P: Projector> PreparedProjector<P> {
    pub fn with_prefill_kda(mut self, backend: fn(&P) -> &dyn cpu::kda::PrefillBackend) -> Self {
        self.prefill_kda = Some(backend);
        self
    }
}

/// Read-only inputs at a checked draw position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossJob<'a> {
    pub position: usize,
    pub kind: u8,
    pub ordinal: u32,
    pub ids: &'a [u32],
    pub first: u32,
}

impl LossJob<'_> {
    pub fn mask(self) -> impl ExactSizeIterator<Item = bool> {
        (0..self.ids.len()).map(move |position| position >= self.first as usize)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct LossRow {
    position: usize,
    score: ScoredLoss,
    ticks: Vec<u64>,
}

impl LossRow {
    pub fn position(&self) -> usize {
        self.position
    }
    pub fn score(&self) -> ScoredLoss {
        self.score
    }
    pub fn ticks(&self) -> &[u64] {
        &self.ticks
    }
}

pub struct ScoredLossSlice {
    binding: EndpointBinding,
    rows: Vec<LossRow>,
    _reservation: Reserved,
}

impl ScoredLossSlice {
    pub fn binding(&self) -> EndpointBinding {
        self.binding
    }
    pub fn rows(&self) -> &[LossRow] {
        &self.rows
    }
}

pub struct ScoreRun<T> {
    pub result: Result<T>,
    pub usage: cpu::allowance::Usage,
    pub report: ScoreReport,
}

#[derive(Debug, Default)]
pub struct ScoreReport {
    pub replays: Vec<(EndpointBinding, cpu::Error)>,
    pub attempts: Vec<WorkerScoreReport>,
    pub quantization: Vec<(EndpointBinding, cpu::QuantizationMeasurement)>,
    pub failure: Option<cpu::Error>,
    pub calibrations: Vec<ScoreCalibration>,
    pub last_producer_candidate: Option<ProducerCandidateReport>,
    /// Final checked template replay, which uses the CPU checker.
    pub producer_replay: Option<ProducerReplayReport>,
}

#[derive(Clone, Copy, Debug)]
pub struct ProducerCandidateReport {
    pub commitment: Hash,
    pub quality_pass: bool,
    pub guards_pass: bool,
    pub accepted: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProducerReplayReport {
    pub elapsed: Duration,
    /// Each row compares two CPU endpoints.
    pub attempted_rows: u64,
    pub completed_rows: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ScoreCalibration {
    pub phase: Phase,
    pub placement: Placement,
    pub first_head_row: usize,
    pub head_rows: usize,
    pub warmup: Duration,
    pub single: Duration,
    pub pair: Duration,
    pub single_samples: [Duration; CALIBRATION_TRIALS],
    pub pair_samples: [Duration; CALIBRATION_TRIALS],
    pub worker_start: Duration,
}

impl ScoreReport {
    pub fn fallbacks(&self) -> FallbackCounts {
        self.attempts.iter().map(|worker| worker.fallbacks).fold(
            FallbackCounts::default(),
            |mut total, count| {
                total.embeddings += count.embeddings;
                total.projections += count.projections;
                total.batches += count.batches;
                total.batch_rows += count.batch_rows;
                total
            },
        )
    }
}

#[derive(Debug)]
pub struct WorkerScoreReport {
    pub endpoint: EndpointBinding,
    pub phase: Phase,
    pub placement: Placement,
    pub worker: usize,
    pub shard: Range<usize>,
    pub families: ScoreFamilies,
    pub grant: PrefillGrant,
    pub stages: Vec<StageCounters>,
    pub fallbacks: FallbackCounts,
    pub error: Option<cpu::Error>,
    pub storage: Option<ScoreScratch>,
}

#[derive(Clone, Copy, Debug)]
pub struct ScoreScratch {
    pub logical_bytes: u64,
    pub allocated_bytes: u128,
    pub completed_rows: usize,
}

/// Checked jobs from a resolved View and two immutable release pins. Producer
/// construction follows parent, trial, cost and candidate checks.
pub struct CheckedScoring<'a, D = Public> {
    jobs: DrawJobs<D>,
    pins: [&'a PinnedVersion; 2],
    rules: CheckedScoreRules,
}

pub(in crate::node) fn check_pins(
    pins: [&PinnedVersion; 2],
    rules: CheckedScoreRules,
) -> Result<()> {
    let left = *pins[0].release();
    let mut right = *pins[1].release();
    right.point.model = left.point.model;
    require(left == right, "comparison release pins")?;
    for pin in pins {
        require(
            pin.release().point.model == pin.manifest().model_hash(),
            "endpoint model pin",
        )?;
        rules.check_model(pin)?;
    }
    Ok(())
}

impl<D> DrawJobs<D> {
    pub(in crate::node) fn endpoint_binding(
        &self,
        pins: [&PinnedVersion; 2],
        rules: CheckedScoreRules,
        side: ScoreSide,
    ) -> EndpointBinding {
        EndpointBinding {
            view: self.view,
            draw: self.draw.hash(),
            comparison: 1,
            releases: pins.map(|pin| *pin.release()),
            side,
            rules: rules.id,
            scorer_bundle: rules.scorer,
            tokenizer: rules.tokenizer,
            definitions: rules.definitions,
        }
    }
}

impl<'a, D> CheckedScoring<'a, D> {
    pub fn load(
        view: &TrialView<D>,
        seed: Hash,
        source: &mut impl CatalogSource,
        pins: [&'a PinnedVersion; 2],
        rules: CheckedScoreRules,
    ) -> Result<Self> {
        check_pins(pins, rules)?;
        let jobs = DrawJobs::load(view, view.draw(seed)?, source)?;
        Ok(Self { jobs, pins, rules })
    }

    pub fn binding(&self, side: ScoreSide) -> EndpointBinding {
        self.jobs.endpoint_binding(self.pins, self.rules, side)
    }

    pub fn loss_jobs(&self) -> impl Iterator<Item = LossJob<'_>> {
        self.jobs
            .jobs
            .iter()
            .enumerate()
            .filter_map(|(position, job)| {
                let Job::Loss(sequence) = job else {
                    return None;
                };
                let item = &self.jobs.draw.items()[position];
                Some(LossJob {
                    position,
                    kind: item.row.kind,
                    ordinal: item.ordinal,
                    ids: &sequence.ids,
                    first: sequence.first,
                })
            })
    }

    pub fn execute_loss<P: Projector>(
        &self,
        side: ScoreSide,
        positions: &[usize],
        options: ScoreExecution,
        allowance: &ScoreAllowance,
        factory: impl Fn(ProjectorInput<'_>) -> cpu::Result<PreparedProjector<P>> + Sync,
    ) -> ScoreRun<ScoredLossSlice> {
        let binding = self.binding(side);
        let mut report = ScoreReport::default();
        let result = allowance.with_heap_admission(|| {
            let mut seen = [false; nacre_exam::DRAW_ROWS];
            for &position in positions {
                require(
                    matches!(self.jobs.jobs.get(position), Some(Job::Loss(_))),
                    "loss position",
                )?;
                require(
                    !std::mem::replace(&mut seen[position], true),
                    "repeated loss position",
                )?;
            }
            let request_hold =
                record_result(&mut report, reserve_request(allowance, positions.len()))?;
            let (mut request, _request) = record_result(
                &mut report,
                request_hold.allocations(false).vector(positions.len()),
            )?;
            request.extend(positions.iter().map(|&position| RequestRow {
                position,
                kind: self.jobs.draw.items()[position].row.kind,
                job: &self.jobs.jobs[position],
            }));
            let execution = Execution {
                pins: self.pins,
                binding,
                options,
                allowance,
                factory: &factory,
                tokenizer: None,
                loss_only: true,
            };
            let (rows, reservation) = execution.run_recorded(&request, &mut report)?;
            let assembling = record_result(
                &mut report,
                reservation
                    .allocations(false)
                    .track(capacity_bytes::<RowOutput>(rows.capacity())),
            )?;
            let (mut output, output_capacity) = record_result(
                &mut report,
                reservation.allocations(false).vector(rows.len()),
            )?;
            for row in rows {
                match row {
                    RowOutput::Loss(loss) => output.push(loss),
                    RowOutput::Column { .. } => return Err(Failure::Invalid("loss-only output")),
                }
            }
            drop(assembling);
            output_capacity.retain();
            record_result(
                &mut report,
                allowance.check_host_heap(Phase::Completion, options.placement),
            )?;
            Ok(ScoredLossSlice {
                binding,
                rows: output,
                _reservation: reservation,
            })
        });
        ScoreRun {
            result,
            usage: allowance.usage(),
            report,
        }
    }

    pub fn score_column<P: Projector>(
        &self,
        side: ScoreSide,
        tokenizer: Option<&Tokenizer>,
        options: ScoreExecution,
        allowance: &ScoreAllowance,
        factory: impl Fn(ProjectorInput<'_>) -> cpu::Result<PreparedProjector<P>> + Sync,
    ) -> ScoreRun<ScoredColumn> {
        self.jobs.score_with_factory(
            self.pins,
            self.binding(side),
            tokenizer,
            (options, allowance),
            &factory,
        )
    }
}

#[derive(Clone, Copy)]
struct RequestRow<'a> {
    position: usize,
    kind: u8,
    job: &'a Job,
}

fn reserve_request(allowance: &ScoreAllowance, rows: usize) -> cpu::Result<Reserved> {
    allowance.reserve(
        capacity_bytes::<RequestRow<'_>>(rows),
        0,
        0,
        Phase::Bind,
        Placement::Cpu,
    )
}

fn record_result<T>(report: &mut ScoreReport, result: cpu::Result<T>) -> Result<T> {
    result.map_err(|error| {
        report.failure = Some(error.clone());
        error.into()
    })
}

enum RowOutput {
    Loss(LossRow),
    Column { position: usize, row: JobOutput },
}

impl RowOutput {
    fn position(&self) -> usize {
        match self {
            Self::Loss(row) => row.position,
            Self::Column { position, .. } => *position,
        }
    }
}

impl<D> DrawJobs<D> {
    pub(in crate::node) fn score_with_factory<P: Projector>(
        &self,
        pins: [&PinnedVersion; 2],
        binding: EndpointBinding,
        tokenizer: Option<&Tokenizer>,
        (options, allowance): (ScoreExecution, &ScoreAllowance),
        factory: &(impl Fn(ProjectorInput<'_>) -> cpu::Result<PreparedProjector<P>> + Sync),
    ) -> ScoreRun<ScoredColumn> {
        let mut report = ScoreReport::default();
        let result = allowance.with_heap_admission(|| {
            require(
                self.view == binding.view
                    && self.draw.hash() == binding.draw
                    && pins.map(|pin| *pin.release()) == binding.releases,
                "score request binding",
            )?;
            require(
                tokenizer.is_none_or(|tokenizer| tokenizer.id() == binding.tokenizer),
                "endpoint tokenizer binding",
            )?;
            let request_hold =
                record_result(&mut report, reserve_request(allowance, self.jobs.len()))?;
            let (mut rows, _request) = record_result(
                &mut report,
                request_hold.allocations(false).vector(self.jobs.len()),
            )?;
            rows.extend(self.draw.items().iter().zip(&self.jobs).enumerate().map(
                |(position, (item, job))| RequestRow {
                    position,
                    kind: item.row.kind,
                    job,
                },
            ));
            let execution = Execution {
                pins,
                binding,
                options,
                allowance,
                factory,
                tokenizer,
                loss_only: false,
            };
            let (rows, reservation) = execution.run_recorded(&rows, &mut report)?;
            let assembling = record_result(
                &mut report,
                reservation
                    .allocations(false)
                    .track(capacity_bytes::<RowOutput>(rows.capacity())),
            )?;
            let (mut output, output_capacity) = record_result(
                &mut report,
                reservation.allocations(false).vector(rows.len()),
            )?;
            for row in rows {
                match row {
                    RowOutput::Column { row, .. } => output.push(row),
                    RowOutput::Loss(..) => return Err(Failure::Invalid("complete column output")),
                }
            }
            drop(assembling);
            output_capacity.retain();
            record_result(
                &mut report,
                allowance.check_host_heap(Phase::Completion, options.placement),
            )?;
            Ok(ScoredColumn {
                draw: binding.draw,
                model: binding.model(),
                rows: output,
                _reservation: Some(reservation),
            })
        });
        ScoreRun {
            result,
            usage: allowance.usage(),
            report,
        }
    }
}

/// Partition already validated sequences between whole jobs, charging actual
/// input IDs including unscored context.
pub(super) fn invocations<T>(
    jobs: &[T],
    ids: impl Fn(&T) -> usize,
) -> cpu::Result<Vec<Range<usize>>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut count = 0;
    for (index, job) in jobs.iter().enumerate() {
        let length = ids(job);
        if length == 0 || length > cpu::MAX_INPUT_IDS {
            return Err(cpu::Error::InvalidInput("individual invocation ID count"));
        }
        if index - start == cpu::MAX_JOBS || length > cpu::MAX_INPUT_IDS - count {
            grow_buffer(&mut ranges, 1)?;
            ranges.push(start..index);
            start = index;
            count = 0;
        }
        count += length;
    }
    if start < jobs.len() {
        grow_buffer(&mut ranges, 1)?;
        ranges.push(start..jobs.len());
    }
    Ok(ranges)
}

struct Execution<'a, F> {
    pins: [&'a PinnedVersion; 2],
    binding: EndpointBinding,
    options: ScoreExecution,
    allowance: &'a ScoreAllowance,
    factory: &'a F,
    tokenizer: Option<&'a Tokenizer>,
    loss_only: bool,
}

#[derive(Clone, Copy)]
struct Demand {
    longest: usize,
    targets: usize,
    rows: usize,
    work: u128,
    staged: u128,
    loss_rows: usize,
    sample_target: Option<u32>,
}

fn request_demand(rows: &[RequestRow<'_>], tokenizer: Option<&Tokenizer>) -> cpu::Result<Demand> {
    if rows.is_empty() {
        return Err(cpu::Error::InvalidInput("empty score request"));
    }
    let mut demand = Demand {
        longest: 0,
        targets: 0,
        rows: rows.len(),
        work: 0,
        staged: 0,
        loss_rows: 0,
        sample_target: None,
    };
    for row in rows {
        match row.job {
            Job::Loss(sequence) => {
                sequence.validate()?;
                demand.loss_rows += 1;
                demand
                    .sample_target
                    .get_or_insert(sequence.ids[sequence.first as usize]);
                demand.targets += sequence.ids.len() - sequence.first as usize;
                demand.staged +=
                    size_of_val(sequence.ids.as_slice()) as u128 + size_of::<Sequence>() as u128;
            }
            Job::Behavior(graded) => {
                let mut inputs = Vec::new();
                for scenario in graded.scenarios.as_slice() {
                    choice_inputs(scenario, 0, scenario.prompt.as_slice(), &mut inputs)?;
                }
                choice_jobs(&inputs)?;
                for input in inputs {
                    demand.staged += size_of_val(input.prefix.as_slice()) as u128
                        + size_of_val(input.alternatives.as_slice()) as u128
                        + (size_of::<ChoiceInput>() + size_of::<ChoiceJob>() + size_of::<Choices>())
                            as u128
                        + input.alternatives.len() as u128 * 2 * size_of::<u32>() as u128;
                }
            }
            Job::Generation(..) => {
                if !cfg!(test) && tokenizer.is_none() {
                    return Err(cpu::Error::Projection("generation tokenizer unavailable"));
                }
            }
        }
        row.job.each_work(|item| {
            let length = declared_positions(item);
            demand.longest = demand.longest.max(length as usize);
            demand.work += length;
        });
    }
    Ok(demand)
}

struct Admitted {
    workers: usize,
    grant: PrefillGrant,
    reservation: Reserved,
    spill_words: usize,
}

#[derive(Clone, Copy)]
struct WorkerPlan<'a> {
    phase: Phase,
    options: ScoreExecution,
    grant: PrefillGrant,
    scratch: HostAllocations<'a>,
    staging: HostAllocations<'a>,
    spill_words: usize,
}

struct WorkerScorers<'a, P> {
    cpu: &'a Endpoint,
    accelerated: Option<&'a Endpoint<P>>,
    selected: ScoreFamilies,
}

pub(in crate::node) fn declared_positions(item: WorkItem) -> u128 {
    match item {
        WorkItem::Loss { length } | WorkItem::Choice { length } => length as u128,
        WorkItem::Generation {
            input_allowance,
            output_allowance,
        } => input_allowance as u128 + output_allowance as u128,
    }
}

fn replayable(error: &cpu::Error) -> bool {
    match error {
        cpu::Error::Resource(resource) => matches!(
            resource.cause,
            Cause::Limit | Cause::Device | Cause::Allocation | Cause::Measurement,
        ),
        cpu::Error::Projection(_) | cpu::Error::Allocation(_) => true,
        _ => false,
    }
}

impl<P: Projector, F: Fn(ProjectorInput<'_>) -> cpu::Result<PreparedProjector<P>> + Sync>
    Execution<'_, F>
{
    fn run_recorded(
        &self,
        rows: &[RequestRow<'_>],
        report: &mut ScoreReport,
    ) -> Result<(Vec<RowOutput>, Reserved)> {
        let result = self.run(rows, report);
        record_result(report, result)
    }

    fn run(
        &self,
        rows: &[RequestRow<'_>],
        report: &mut ScoreReport,
    ) -> cpu::Result<(Vec<RowOutput>, Reserved)> {
        let meter = self.allowance.meter();
        meter
            .cancellation()
            .check(Phase::Bind, self.options.placement)?;
        let demand = request_demand(rows, self.tokenizer)?;
        let pin = self.pins[self.binding.side.index()];
        let manifest = pin.manifest();
        let space = QuantizedWeights::quantization_space(manifest)?;
        let manifest_bytes = |pin: &PinnedVersion| {
            let stats = pin.manifest().stats();
            stats.encoded_bytes
                + stats.chunk_references as u128 * size_of::<(Hash, usize)>() as u128
        };
        let pin_bytes = manifest_bytes(self.pins[0])
            + if std::ptr::eq(self.pins[0].manifest(), self.pins[1].manifest()) {
                0
            } else {
                manifest_bytes(self.pins[1])
            };
        let outputs = demand.staged
            + demand.targets as u128 * size_of::<u64>() as u128
            + demand.rows as u128
                * (size_of::<RowOutput>()
                    + size_of::<JobOutput>()
                    + size_of::<LossRow>()
                    + size_of::<usize>()) as u128;
        let result_space = self
            .allowance
            .reserve(outputs, 0, 0, Phase::Setup, Placement::Cpu)?;
        let resident = space.resident + pin_bytes;
        let mut packed = self
            .allowance
            .reserve(resident, 0, 0, Phase::Setup, Placement::Cpu)?;
        let (weights, measurement) = {
            grow_buffer(&mut report.quantization, 1)?;
            let _cold = self.allowance.reserve(
                space.scratch,
                space.scratch,
                1,
                Phase::Setup,
                Placement::Cpu,
            )?;
            strict_attempt(
                meter.cancellation(),
                Phase::Setup,
                Placement::Cpu,
                || -> cpu::Result<_> {
                    let (weights, measurement) = QuantizedWeights::from_store_measured(
                        pin.store(),
                        manifest,
                        self.binding.definitions,
                    )?;
                    Ok((cpu::allowance::shared(weights)?, measurement))
                },
            )?
        };
        packed.record_allocation(measurement.resident_weight_bytes)?;
        packed
            .mark_materialized(measurement.resident_weight_bytes.try_into().map_err(|_| {
                size_error(
                    Phase::Setup,
                    Placement::Cpu,
                    measurement.resident_weight_bytes,
                )
            })?)
            .map_err(|_| {
                local(
                    HostBytes,
                    Phase::Setup,
                    Placement::Cpu,
                    Cause::Measurement,
                    resident,
                    0,
                    0,
                )
            })?;
        report.quantization.push((self.binding, measurement));
        if weights.model_hash() != self.binding.model()
            || weights.config() != manifest.config()
            || weights.definitions() != self.binding.definitions
        {
            return Err(stale(self.options.placement));
        }
        let staging = result_space.allocations(false);
        let result = match self.attempt(rows, demand, &weights, report, Phase::Forward, staging) {
            Err(error)
                if self.options.cpu_replay
                    && self.options.placement != Placement::Cpu
                    && replayable(&error) =>
            {
                meter.cancellation().check(Phase::Replay, Placement::Cpu)?;
                grow_buffer(&mut report.replays, 1)?;
                report.replays.push((self.binding, error));
                self.attempt(rows, demand, &weights, report, Phase::Replay, staging)?
            }
            other => other?,
        };
        result_space.allocations(false).retain(
            result
                .iter()
                .map(|row| match row {
                    RowOutput::Loss(loss) => capacity_bytes::<u64>(loss.ticks.capacity()),
                    RowOutput::Column { row, .. } => capacity_bytes::<u32>(row.1.capacity()),
                })
                .sum(),
        )?;
        Ok((result, result_space))
    }

    fn attempt(
        &self,
        rows: &[RequestRow<'_>],
        demand: Demand,
        weights: &Arc<QuantizedWeights>,
        report: &mut ScoreReport,
        phase: Phase,
        staging: HostAllocations<'_>,
    ) -> cpu::Result<Vec<RowOutput>> {
        let mut options = self.options;
        if phase == Phase::Replay {
            options.placement = Placement::Cpu;
            options.families = ScoreFamilies::default();
            options.workers = None;
        }
        let meter = self.allowance.meter();
        let work_hold = meter.reserve(
            Amounts::default().with(Work, demand.work),
            phase,
            options.placement,
        )?;
        let calibration = self.calibrate(weights, demand, phase, options)?;
        if let Some(sample) = calibration {
            grow_buffer(&mut report.calibrations, 1)?;
            report.calibrations.push(sample);
        }
        let admitted = self.admit(weights.config(), demand, phase, options, calibration)?;
        let workers = admitted.workers;
        worker_placement(options.placement, workers - 1, phase)?;
        let work = std::sync::Mutex::new(work_hold);
        let scratch = admitted.reservation.allocations(true);
        let run = |worker, shard: Range<usize>, worker_options: ScoreExecution| {
            let input = &rows[shard.clone()];
            self.run_worker(
                input,
                (worker, shard),
                weights,
                WorkerPlan {
                    phase,
                    options: worker_options,
                    grant: admitted.grant,
                    scratch,
                    staging,
                    spill_words: admitted.spill_words,
                },
                &work,
            )
        };
        let (mut ran, _results) = scratch.vector(workers)?;
        let (mut shards, _shards) = scratch.vector(workers)?;
        grow_buffer(&mut report.attempts, workers)?;
        let launch = if workers == 1 {
            ran.push(run(None, 0..rows.len(), options));
            Ok(())
        } else {
            // Each projector is created inside its worker and never crosses
            // threads. Scoped joins keep reservations alive on all exits.
            thread::scope(|scope| {
                let (mut handles, _handles) = scratch.vector(workers)?;
                let mut start = 0;
                let mut launch = Ok(());
                for worker in 0..workers {
                    let end = start + (rows.len() - start).div_ceil(workers - worker);
                    let shard = start..end;
                    let mut worker_options = options;
                    worker_options.placement = worker_placement(options.placement, worker, phase)
                        .expect("checked scoring worker range");
                    let handle = spawn_score_worker(self.allowance, scope, move || {
                        run(Some(worker), shard, worker_options)
                    });
                    match handle {
                        Ok(handle) => handles.push(handle),
                        Err(_) => {
                            launch = Err(local(
                                Workers,
                                phase,
                                worker_options.placement,
                                Cause::Allocation,
                                1,
                                0,
                                worker as u128,
                            ));
                            break;
                        }
                    }
                    start = end;
                }
                for handle in handles {
                    match handle.join() {
                        Ok(output) => ran.push(output),
                        Err(_) => {
                            launch = Err(cpu::Error::Projection("scoring worker panic"));
                        }
                    }
                }
                launch
            })
        };
        let mut error = None;
        for (result, worker) in ran {
            let start = worker.shard.start;
            let count = worker.shard.len();
            report.attempts.push(worker);
            match result {
                Ok(output) if output.len() == count => shards.push((start, output)),
                Ok(_) => {
                    error.get_or_insert(cpu::Error::Projection("score shard count"));
                }
                Err(failed) => {
                    error.get_or_insert(failed);
                }
            }
        }
        launch?;
        if let Some(error) = error {
            return Err(error);
        }
        meter
            .cancellation()
            .check(Phase::Completion, options.placement)?;
        join_shards(rows, shards)
    }

    fn calibrate(
        &self,
        weights: &QuantizedWeights,
        demand: Demand,
        phase: Phase,
        options: ScoreExecution,
    ) -> cpu::Result<Option<ScoreCalibration>> {
        let placement = Placement::Cpu;
        if options.slab_rows.is_some() && (options.workers.is_some() || demand.rows == 1) {
            return Ok(None);
        }
        let meter = self.allowance.meter();
        let mut head = weights.matrix("lm_head.weight")?;
        // A real vocabulary band from the verified snapshot. The calibration
        // uses CPU work even when a backend will handle the requested rows.
        let vocabulary = head.rows;
        head.rows = head.group_width().min(vocabulary);
        head.first_row = (demand.sample_target.unwrap_or(0) as usize / head.rows * head.rows)
            .min(vocabulary - head.rows);
        let bytes = capacity_bytes::<i32>(head.columns)
            + 2 * capacity_bytes::<i32>(head.rows)
            + 2 * capacity_bytes::<cpu::ProjectionOutput>(1)
            // Packing holds copies of the input and per-group peaks.
            + 4 * capacity_bytes::<i64>(head.columns);
        let reserve = |host, workers| {
            self.allowance
                .reserve(host, bytes, workers, phase, placement)
        };
        let Some(mut work) = optional_calibration(meter.reserve(
            Amounts::default().with(Work, CALIBRATION_WORK),
            phase,
            placement,
        ))?
        else {
            return Ok(None);
        };
        let Some(reservation) = optional_calibration(reserve(bytes, 1))? else {
            return Ok(None);
        };
        let account = reservation.allocations(true);
        let (mut input, input_capacity) = account.vector(head.columns)?;
        input.resize(head.columns, cpu::A);
        let mut sample = |rows: usize| -> cpu::Result<Duration> {
            let attempt = work.issue(DeviceCall::Work(rows as u128))?;
            let start = Instant::now();
            let inputs = [input.as_slice(); 2];
            let output = GroupProjector.project_batch(head, &inputs[..rows]);
            let elapsed = start.elapsed();
            let measured = output.and_then(|output| {
                let _values = account.track(
                    capacity_bytes::<cpu::ProjectionOutput>(output.capacity())
                        + output
                            .iter()
                            .map(|row| capacity_bytes::<i32>(row.values.capacity()))
                            .sum::<u128>(),
                )?;
                std::hint::black_box(output);
                Ok(elapsed)
            });
            attempt.finish(if measured.is_ok() {
                Outcome::Completed
            } else {
                Outcome::Failed
            });
            measured
        };
        let warmup = sample(1)? + sample(2)?;
        let mut single_samples = [Duration::ZERO; CALIBRATION_TRIALS];
        let mut pair_samples = [Duration::ZERO; CALIBRATION_TRIALS];
        for index in 0..CALIBRATION_TRIALS {
            if index % 2 == 0 {
                single_samples[index] = sample(1)?;
                pair_samples[index] = sample(2)?;
            } else {
                pair_samples[index] = sample(2)?;
                single_samples[index] = sample(1)?;
            }
        }
        drop(input);
        drop(input_capacity);
        drop(reservation);
        let workers = self
            .allowance
            .capacity(phase, placement)?
            .0
            .min(demand.rows);
        let mut worker_start = Duration::ZERO;
        if options.workers.is_none() && workers > 1 {
            let measure = self
                .allowance
                .reserve(WORKER_STACK as u128, 0, 1, phase, placement);
            if let Some(_slot) = optional_calibration(measure)? {
                let start = Instant::now();
                thread::scope(|scope| {
                    spawn_score_worker(self.allowance, scope, || {
                        verify_worker(phase, placement, Some(0))
                    })
                    .map_err(|_| local(Workers, phase, placement, Cause::Allocation, 1, 0, 0))?
                    .join()
                    .map_err(|_| cpu::Error::Projection("calibration worker panic"))?
                })?;
                worker_start = start.elapsed();
            }
        }
        Ok(Some(ScoreCalibration {
            phase,
            placement,
            first_head_row: head.first_row,
            head_rows: head.rows,
            warmup,
            single: median_calibration(single_samples),
            pair: median_calibration(pair_samples),
            single_samples,
            pair_samples,
            worker_start,
        }))
    }

    fn admit(
        &self,
        config: &nacre_model::Config,
        demand: Demand,
        phase: Phase,
        options: ScoreExecution,
        calibration: Option<ScoreCalibration>,
    ) -> cpu::Result<Admitted> {
        let placement = options.placement;
        let (available_workers, host) = self.allowance.capacity(phase, placement)?;
        let available_workers = available_workers.min(demand.rows);
        let requested = options
            .workers
            .map_or(available_workers.max(1), NonZeroUsize::get);
        if requested > available_workers {
            return Err(local(
                Workers,
                phase,
                placement,
                Cause::Limit,
                requested as u128,
                available_workers as u128,
                0,
            ));
        }
        let scratch = self.allowance.meter().remaining(ScratchBytes);
        let memory = prefill_memory(config);
        let longest = demand.longest;
        let logit_per_row = (cpu::V * size_of::<i32>()) as u128;
        let state_and_forward =
            memory.per_forward_row + memory.per_sequence + memory.per_context_id * longest as u128;
        let per_row = logit_per_row + state_and_forward;
        // Hold one vocabulary distribution for host reduction and sample.
        let fixed = (cpu::V * size_of::<u32>()) as u128;
        let max_rows = options
            .slab_rows
            .map_or(longest, NonZeroUsize::get)
            .min(longest);
        let can_spill = placement == Placement::Cpu
            && demand.rows == demand.loss_rows
            && options.workers.is_none_or(|value| value.get() == 1)
            && options.slab_rows.is_none_or(|value| value.get() == 1)
            && self.allowance.scratch_directory().is_some();
        let capacity_rows = |workers: usize| {
            let stack = if workers > 1 { WORKER_STACK as u128 } else { 0 };
            let bytes = (host / workers as u128)
                .saturating_sub(stack)
                .min(scratch / workers as u128);
            ((bytes.saturating_sub(fixed)) / per_row).min(max_rows as u128) as usize
        };
        let automatic_rows = |rows: usize| match (options.slab_rows, calibration) {
            (None, None) => rows.min(1),
            (None, Some(sample)) if sample.pair >= sample.single.saturating_mul(2) => rows.min(1),
            _ => rows,
        };
        let worker_target = if options.workers.is_none() {
            calibration
                .and_then(|sample| {
                    (1..=requested)
                        .filter_map(|workers| {
                            let rows = automatic_rows(capacity_rows(workers));
                            (rows > 0 && (options.slab_rows.is_none() || rows == max_rows))
                                .then(|| (estimate_ns(sample, demand.work, workers, rows), workers))
                        })
                        .min()
                        .map(|(_, workers)| workers)
                })
                .unwrap_or(if options.slab_rows.is_none() {
                    1
                } else {
                    requested
                })
        } else {
            requested
        };
        let mut worker_limit = worker_target;
        'workers: for workers in (1..=requested).rev() {
            if workers > worker_limit {
                continue;
            }
            if options.workers.is_some() && workers != requested {
                break;
            }
            let stack = if workers > 1 { WORKER_STACK as u128 } else { 0 };
            let mut rows = automatic_rows(capacity_rows(workers));
            if rows == 0 || (options.slab_rows.is_some() && rows != max_rows) {
                continue;
            }
            let reservation = loop {
                let scratch = (fixed + per_row * rows as u128) * workers as u128;
                let host = scratch + stack * workers as u128;
                match self
                    .allowance
                    .reserve(host, scratch, workers, phase, placement)
                {
                    Ok(reservation) => break reservation,
                    Err(cpu::Error::Resource(resource))
                        if options.workers.is_none()
                            && resource.kind == Workers
                            && resource.cause == Cause::Contention
                            && (1..workers as u128).contains(&resource.available) =>
                    {
                        worker_limit = resource.available as usize;
                        continue 'workers;
                    }
                    Err(cpu::Error::Resource(resource))
                        if options.slab_rows.is_none()
                            && matches!(resource.kind, HostBytes | ScratchBytes)
                            && resource.cause == Cause::Limit
                            && rows > 1 =>
                    {
                        // A newer reading refused the plan. Each retry reduces
                        // the positive row extent before another admission.
                        rows /= 2;
                    }
                    Err(cpu::Error::Resource(resource))
                        if matches!(resource.kind, HostBytes | ScratchBytes)
                            && resource.cause == Cause::Limit
                            && options.workers.is_none()
                            && workers > 1 =>
                    {
                        continue 'workers;
                    }
                    Err(cpu::Error::Resource(resource))
                        if can_spill
                            && matches!(resource.kind, HostBytes | ScratchBytes)
                            && resource.cause == Cause::Limit =>
                    {
                        break 'workers;
                    }
                    Err(error) => return Err(error),
                }
            };
            let state_ids = demand.work.min(longest as u128 * rows as u128);
            let state_bytes =
                memory.per_context_id * state_ids + memory.per_sequence * rows as u128;
            let grant = PrefillGrant {
                rows,
                logit_bytes: usize::try_from(logit_per_row * rows as u128)
                    .map_err(|_| size_error(phase, placement, logit_per_row * rows as u128))?,
                state_ids: usize::try_from(state_ids)
                    .map_err(|_| size_error(phase, placement, state_ids))?,
                state_bytes,
            };
            return Ok(Admitted {
                workers,
                grant,
                reservation,
                spill_words: 0,
            });
        }
        if can_spill {
            let (_, host) = self.allowance.capacity(phase, placement)?;
            let scratch = self.allowance.meter().remaining(ScratchBytes);
            let bytes_per_word = capacity_bytes::<i32>(2);
            let available = host.min(scratch);
            let mut tile = (available.saturating_sub(state_and_forward) / bytes_per_word)
                .min((cpu::V - 1) as u128) as usize;
            while tile > 0 {
                let bytes = state_and_forward + bytes_per_word * tile as u128;
                let reservation = match self.allowance.reserve(bytes, bytes, 1, phase, placement) {
                    Ok(reservation) => reservation,
                    Err(cpu::Error::Resource(resource))
                        if tile > 1
                            && matches!(resource.kind, HostBytes | ScratchBytes)
                            && resource.cause == Cause::Limit =>
                    {
                        tile /= 2;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                return Ok(Admitted {
                    workers: 1,
                    grant: PrefillGrant {
                        rows: 1,
                        logit_bytes: tile * size_of::<i32>(),
                        state_ids: longest,
                        state_bytes: memory.per_sequence + memory.per_context_id * longest as u128,
                    },
                    reservation,
                    spill_words: tile,
                });
            }
            let kind = if host <= scratch {
                HostBytes
            } else {
                ScratchBytes
            };
            return Err(local(
                kind,
                phase,
                placement,
                Cause::Limit,
                state_and_forward + bytes_per_word,
                available,
                0,
            ));
        }
        let minimum_workers = options.workers.map_or(1, NonZeroUsize::get) as u128;
        let minimum_rows = options.slab_rows.map_or(1, |_| max_rows) as u128;
        let scratch_needed = (fixed + per_row * minimum_rows) * minimum_workers;
        let host_needed = scratch_needed
            + if minimum_workers > 1 {
                WORKER_STACK as u128 * minimum_workers
            } else {
                0
            };
        let (kind, needed, available) = if host_needed > host {
            (HostBytes, host_needed, host)
        } else {
            (ScratchBytes, scratch_needed, scratch)
        };
        Err(local(
            kind,
            phase,
            placement,
            Cause::Limit,
            needed,
            available,
            0,
        ))
    }

    fn run_worker(
        &self,
        rows: &[RequestRow<'_>],
        (worker, shard): (Option<usize>, Range<usize>),
        weights: &Arc<QuantizedWeights>,
        plan: WorkerPlan<'_>,
        work: &std::sync::Mutex<cpu::allowance::Hold>,
    ) -> (cpu::Result<Vec<RowOutput>>, WorkerScoreReport) {
        let WorkerPlan {
            phase,
            options,
            grant,
            scratch,
            spill_words,
            ..
        } = plan;
        let meter = self.allowance.meter();
        let placement = options.placement;
        let mut stages = Vec::new();
        let mut selected = ScoreFamilies::default();
        let mut storage = None;
        let (result, fallbacks) = count_fallbacks(|| {
            strict_attempt(meter.cancellation(), phase, placement, || {
                meter.cancellation().check(phase, placement)?;
                verify_worker(phase, placement, worker)?;
                selected = ScoreFamilies {
                    loss: options.families.loss
                        && rows.iter().any(|row| matches!(row.job, Job::Loss(_))),
                    choices: options.families.choices
                        && rows.iter().any(|row| matches!(row.job, Job::Behavior(_))),
                    guards: options.families.guards
                        && rows
                            .iter()
                            .any(|row| matches!(row.job, Job::Generation(..))),
                };
                let cpu = Endpoint::General(Box::new(Scorer::with_shared_quantized(
                    Arc::clone(weights),
                    GroupProjector,
                )));
                let _cpu = scratch.track(size_of::<Scorer>() as u128)?;
                let accelerated =
                    if placement != Placement::Cpu && selected != ScoreFamilies::default() {
                        let input = ProjectorInput {
                            weights,
                            endpoint: self.binding,
                            grant,
                            families: selected,
                            placement,
                            shard: shard.clone(),
                            meter,
                        };
                        let expected = input.binding();
                        let prepared = (self.factory)(input)?;
                        if prepared.binding != expected
                            || prepared.projector.scoring_binding()
                                != Some((expected.snapshot, placement))
                        {
                            let _completion = prepared.projector.complete_attempt();
                            return Err(stale(placement));
                        }
                        let mut scorer =
                            Scorer::with_shared_quantized(Arc::clone(weights), prepared.projector);
                        if let Some(backend) = prepared.prefill_kda {
                            scorer = scorer.with_prefill_kda(backend);
                        }
                        Some(Endpoint::General(Box::new(scorer)))
                    } else {
                        None
                    };
                let _accelerated = scratch.track(if accelerated.is_some() {
                    size_of::<Scorer<P>>() as u128
                } else {
                    0
                })?;
                let mut spill = if spill_words > 0 {
                    Some(ScratchFile::open(
                        self.allowance
                            .scratch_directory()
                            .expect("admitted scratch directory"),
                        meter,
                        phase,
                        (cpu::V * size_of::<i32>()) as u64,
                    )?)
                } else {
                    None
                };
                let mut completed_rows = 0;
                let issued = work
                    .lock()
                    .expect("scoring work hold")
                    .issue(DeviceCall::Work({
                        let mut positions = 0;
                        for row in rows {
                            row.job
                                .each_work(|item| positions += declared_positions(item));
                        }
                        positions
                    }));
                let result = issued.as_ref().map_err(Clone::clone).and_then(|_| {
                    self.score_rows(
                        rows,
                        WorkerScorers {
                            cpu: &cpu,
                            accelerated: accelerated.as_ref(),
                            selected,
                        },
                        plan,
                        spill.as_mut().map(|scratch| LogitScratch {
                            file: &mut scratch.file,
                            tile_words: spill_words,
                            completed_rows: &mut completed_rows,
                        }),
                        &mut stages,
                    )
                });
                let scratch_result = if let Some(spill) = spill {
                    storage = Some(ScoreScratch {
                        logical_bytes: spill.logical_bytes,
                        allocated_bytes: spill.allocated_bytes,
                        completed_rows,
                    });
                    spill.finish(completed_rows, phase)
                } else {
                    Ok(())
                };
                let completion = match &accelerated {
                    Some(Endpoint::General(scorer)) => scorer.projector().complete_attempt(),
                    _ => Ok(()),
                };
                let result = result.and_then(|rows| {
                    scratch_result?;
                    completion?;
                    meter.cancellation().check(Phase::Completion, placement)?;
                    Ok(rows)
                });
                if let Ok(issued) = issued {
                    issued.finish(if result.is_ok() {
                        Outcome::Completed
                    } else {
                        Outcome::Failed
                    });
                }
                result
            })
        });
        let record = WorkerScoreReport {
            endpoint: self.binding,
            phase,
            placement,
            worker: worker.unwrap_or(0),
            shard,
            families: selected,
            grant,
            stages,
            fallbacks,
            error: result.as_ref().err().cloned(),
            storage,
        };
        (result, record)
    }

    fn score_rows(
        &self,
        rows: &[RequestRow<'_>],
        WorkerScorers {
            cpu,
            accelerated,
            selected,
        }: WorkerScorers<'_, P>,
        plan: WorkerPlan<'_>,
        mut spill: Option<LogitScratch<'_>>,
        stages: &mut Vec<StageCounters>,
    ) -> cpu::Result<Vec<RowOutput>> {
        let staging = plan.staging;
        let (mut losses, _loss_inputs) = staging.vector(
            rows.iter()
                .filter(|row| matches!(row.job, Job::Loss(_)))
                .count(),
        )?;
        let mut inputs = Vec::new();
        for row in rows {
            match row.job {
                Job::Loss(sequence) => losses.push((row.position, sequence)),
                Job::Behavior(graded) => {
                    for scenario in graded.scenarios.as_slice() {
                        choice_inputs(scenario, 0, scenario.prompt.as_slice(), &mut inputs)?;
                    }
                }
                Job::Generation(..) => {}
            }
        }
        let chosen = accelerated.filter(|_| selected.loss);
        let mut loss_rows = buffer(losses.len())?;
        let loss_invocations = invocations(&losses, |(_, sequence)| sequence.ids.len())?;
        grow_buffer(stages, loss_invocations.len())?;
        for range in loss_invocations {
            let batch = &losses[range];
            let mut sequences_capacity = staging.track(
                capacity_bytes::<Sequence>(batch.len())
                    + batch
                        .iter()
                        .map(|(_, item)| capacity_bytes::<u32>(item.ids.len()))
                        .sum::<u128>(),
            )?;
            let mut sequences = buffer(batch.len())?;
            for (_, item) in batch {
                let mut ids = buffer(item.ids.len())?;
                ids.extend_from_slice(&item.ids);
                sequences.push(Sequence {
                    ids,
                    first: item.first,
                });
            }
            sequences_capacity.resize(
                capacity_bytes::<Sequence>(sequences.capacity())
                    + sequences
                        .iter()
                        .map(|item| capacity_bytes::<u32>(item.ids.capacity()))
                        .sum::<u128>(),
            )?;
            let mut counters = StageCounters::default();
            let workspace = PrefillWorkspace {
                scratch: plan.scratch,
                logits: spill.as_mut().map(|s| LogitScratch {
                    file: s.file,
                    tile_words: s.tile_words,
                    completed_rows: s.completed_rows,
                }),
            };
            let result = if let Some(Endpoint::General(scorer)) = chosen {
                scorer.score_prefill_workspace(
                    &sequences,
                    plan.grant,
                    self.loss_only,
                    &mut counters,
                    workspace,
                )
            } else {
                let Endpoint::General(scorer) = cpu else {
                    unreachable!("admitted CPU scorer")
                };
                scorer.score_prefill_workspace(
                    &sequences,
                    plan.grant,
                    self.loss_only,
                    &mut counters,
                    workspace,
                )
            };
            let ticks = std::mem::take(&mut counters.target_ticks);
            stages.push(counters);
            let scores = result?;
            if scores.len() != batch.len() || (self.loss_only && ticks.len() != batch.len()) {
                return Err(cpu::Error::Projection("scorer loss row count"));
            }
            let mut ticks = ticks.into_iter();
            for ((position, sequence), score) in batch.iter().zip(scores) {
                let ticks = ticks.next().unwrap_or_default();
                if self.loss_only
                    && (ticks.len() != sequence.ids.len() - sequence.first as usize
                        || ticks
                            .iter()
                            .try_fold(0u64, |sum, &tick| sum.checked_add(tick))
                            != Some(score.loss))
                {
                    return Err(cpu::Error::Projection("loss tick count or total"));
                }
                loss_rows.push(LossRow {
                    position: *position,
                    score,
                    ticks,
                });
            }
        }
        let mut output = buffer(rows.len())?;
        if self.loss_only {
            output.extend(loss_rows.into_iter().map(RowOutput::Loss));
            return Ok(output);
        }
        let jobs = choice_jobs(&inputs)?;
        let mut choices = buffer(jobs.len())?;
        for range in invocations(&jobs, |job| job.prefix.len())? {
            let result = if let Some(endpoint) = accelerated.filter(|_| selected.choices) {
                endpoint.choice_batch_jobs(&jobs[range])?
            } else {
                cpu.choice_batch_jobs(&jobs[range])?
            };
            choices.extend(result);
        }
        let mut values = buffer(loss_rows.len())?;
        values.extend(loss_rows.into_iter().map(|row| row.score.loss));
        let mut ordered = buffer(rows.len())?;
        ordered.extend(rows.iter().map(|row| (row.kind, row.job)));
        let column_bytes = capacity_bytes::<JobOutput>(rows.len());
        let mut column_capacity = staging.track(column_bytes)?;
        let result = if let Some(endpoint) = accelerated.filter(|_| selected.guards) {
            assemble_column(endpoint, &ordered, self.tokenizer, values, choices, None)?
        } else {
            assemble_column(cpu, &ordered, self.tokenizer, values, choices, None)?
        };
        check_heap(0)?;
        column_capacity.resize(capacity_bytes::<JobOutput>(result.capacity()))?;
        output.extend(
            result
                .into_iter()
                .zip(rows)
                .map(|(row, request)| RowOutput::Column {
                    position: request.position,
                    row,
                }),
        );
        Ok(output)
    }
}

pub(super) const WORKER_STACK: usize = 2 * 1024 * 1024;

pub(super) fn spawn_score_worker<'scope, 'env, T: Send + 'scope>(
    allowance: &'scope ScoreAllowance,
    scope: &'scope thread::Scope<'scope, 'env>,
    work: impl FnOnce() -> T + Send + 'scope,
) -> std::io::Result<ScopedJoinHandle<'scope, T>> {
    thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn_scoped(scope, move || allowance.measure_worker(work))
}
const CALIBRATION_TRIALS: usize = 3;
const CALIBRATION_WORK: u128 = (CALIBRATION_TRIALS as u128 + 1) * (1 + 2);

fn median_calibration(mut samples: [Duration; CALIBRATION_TRIALS]) -> Duration {
    samples.sort_unstable();
    samples[CALIBRATION_TRIALS / 2]
}

fn optional_calibration<T>(result: cpu::Result<T>) -> cpu::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(cpu::Error::Resource(resource))
            if matches!(resource.cause, Cause::Limit | Cause::Contention) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn estimate_ns(sample: ScoreCalibration, work: u128, workers: usize, rows: usize) -> u128 {
    let single = sample.single.as_nanos().max(1);
    let pair = sample.pair.as_nanos().clamp(single, 2 * single);
    let per_row = pair - single;
    let per_slab = single - per_row;
    let worker_work = work.div_ceil(workers as u128);
    let head_time = per_slab
        .saturating_mul(worker_work.div_ceil(rows as u128))
        .saturating_add(per_row.saturating_mul(worker_work));
    head_time
        .saturating_mul(cpu::V.div_ceil(sample.head_rows) as u128)
        .saturating_add(
            sample
                .worker_start
                .as_nanos()
                .saturating_mul(if workers > 1 { workers as u128 } else { 0 }),
        )
}

fn worker_placement(placement: Placement, worker: usize, phase: Phase) -> cpu::Result<Placement> {
    let offset = |initial: u32| {
        u32::try_from(worker)
            .ok()
            .and_then(|worker| initial.checked_add(worker))
            .ok_or_else(|| size_error(phase, placement, worker as u128))
    };
    Ok(match placement {
        Placement::Cpu => Placement::Cpu,
        Placement::Simulated { worker } => Placement::Simulated {
            worker: offset(worker)?,
        },
        Placement::Cuda { ordinal, stream } => Placement::Cuda {
            ordinal,
            stream: offset(stream)?,
        },
        Placement::Metal { registry_id, queue } => Placement::Metal {
            registry_id,
            queue: offset(queue)?,
        },
    })
}

fn stale(placement: Placement) -> cpu::Error {
    local(Work, Phase::Bind, placement, Cause::StaleBinding, 0, 0, 0)
}

fn join_shards(
    request: &[RequestRow<'_>],
    mut shards: Vec<(usize, Vec<RowOutput>)>,
) -> cpu::Result<Vec<RowOutput>> {
    let count = request.len();
    shards.sort_unstable_by_key(|(start, _)| *start);
    let mut rows = buffer(count)?;
    for (start, mut shard) in shards {
        if start != rows.len() || shard.is_empty() || shard.len() > count - rows.len() {
            return Err(cpu::Error::Projection("score shard binding"));
        }
        if shard
            .iter()
            .zip(&request[start..start + shard.len()])
            .any(|(output, request)| output.position() != request.position)
        {
            return Err(cpu::Error::Projection("score row position binding"));
        }
        rows.append(&mut shard);
    }
    if rows.len() != count {
        return Err(cpu::Error::Projection("missing score shard"));
    }
    Ok(rows)
}

#[cfg(test)]
pub(super) fn check_allocation_endpoint() {
    use cpu::allowance::{Cancellation, ResourceKind::StorageBytes};
    use nacre_exam::{Catalog, CatalogPins};
    use std::{fs, path::PathBuf};

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let root = std::env::temp_dir().join(format!(
        "nacre-allocation-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    let temp = Temp(root);
    let scratch = temp.0.join("scratch");
    fs::create_dir(&scratch).unwrap();
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .expect("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer bundle");
    Tokenizer::load(tokenizer).expect("load the checked tokenizer bundle");
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let trace = nacre_replay::fixture_genesis_objects(&repo).unwrap();
    let genesis =
        nacre_rules::Genesis::decode_exact(trace.get("Genesis", &trace.tip()).unwrap().wire())
            .unwrap();
    let rules =
        RuleSet::decode_exact(trace.get("RuleSet", &genesis.rules).unwrap().wire()).unwrap();
    let formats =
        Formats::decode_exact(trace.get("Formats", &rules.formats).unwrap().wire()).unwrap();
    let checked = CheckedScoreRules::check(genesis.rules, &rules, &formats).unwrap();
    let mut source = |key: nacre_exam::ObjectKey, max| {
        Ok(trace.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    };
    let catalog = Catalog::stage_fixture(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        genesis.network,
        genesis.zero_model,
        &mut source,
    )
    .unwrap();
    let mut history = ExamHistory::new(catalog);
    let view = history
        .record_view(
            ExamTrial {
                anchor: trace.tip(),
                start: 1,
                trial: 1,
                draw_height: 4,
            },
            &[],
            |_| Ok(None),
        )
        .unwrap();
    let seed = [23; 32];
    let draw = view.draw(seed).unwrap();
    let position = |length| {
        draw.items()
            .iter()
            .position(|row| row.window.is_some_and(|window| window.length == length))
            .unwrap()
    };
    let short = position(160);
    let long = position(2048);
    let window = draw.items()[short].window.unwrap();
    let ids = draw.load_loss_window(short, &mut source).unwrap();
    let input_id = ids[window.first as usize - 1] as usize;
    let target_id = ids[window.first as usize] as usize;
    let store = Store::open(temp.0.join("store")).unwrap();
    let config = nacre_model::Config::nacre_tiny();
    let width = config.h;
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let len = geometry.chunk_elements(chunk)?;
        let word = match spec.name.as_str() {
            "embed_tokens.weight" => input_id * width,
            "norm.weight" => 0,
            "lm_head.weight" => target_id * width,
            _ => return zero_hash(len),
        };
        let (selected, offset) = geometry.locate(word as u128)?;
        if chunk != selected {
            return zero_hash(len);
        }
        let mut bytes = vec![0; len * size_of::<f32>()];
        bytes[offset * 4..][..4].copy_from_slice(&1.0f32.to_le_bytes());
        store.put_field(&bytes)
    })
    .unwrap();
    let model = store.put_manifest(&manifest).unwrap();
    let release = Release {
        network: genesis.network,
        fork: 0,
        block_id: trace.tip(),
        point: Point { height: 0, model },
    };
    let pin = store
        .pin(&release, |value| {
            assert_eq!(value, &release);
            Ok(())
        })
        .unwrap();
    let endpoint = CheckedScoring::load(view, seed, &mut source, [&pin, &pin], checked).unwrap();
    let oracle = Scorer::from_store(&store, &manifest).unwrap();
    let input = Sequence {
        ids,
        first: window.first,
    };
    let expected = oracle
        .score_with_diagnostics(std::slice::from_ref(&input))
        .unwrap()[0];
    let mut serial = oracle.session().unwrap();
    let mut ticks = Vec::new();
    for (index, &id) in input.ids[..input.ids.len() - 1].iter().enumerate() {
        let row = serial.push_hidden(id).unwrap();
        if index + 1 >= input.first as usize {
            ticks.push(
                cpu::token_loss(&serial.logits_for(&row).unwrap(), input.ids[index + 1]).unwrap(),
            );
        }
    }
    let uniform = cpu::token_loss(&vec![0; cpu::V], target_id as u32).unwrap();
    assert!(
        ticks.iter().any(|&value| value != uniform),
        "nonzero aligned vocabulary fixture"
    );
    assert_eq!(ticks.iter().sum::<u64>(), expected.loss);
    let options = ScoreExecution {
        placement: Placement::Cpu,
        families: ScoreFamilies::LOSS,
        cpu_replay: false,
        workers: NonZeroUsize::new(1),
        slab_rows: NonZeroUsize::new(1),
    };
    let limits = Amounts::default()
        .with(Workers, 2)
        .with(HostBytes, 400_000_000)
        .with(ScratchBytes, 200_000_000)
        .with(Work, 200_000);
    // Keep the storage and scratch boundaries independent of other tests
    // drawing from the production process-wide worker budget.
    let fixture_workers = NonZeroUsize::new(usize::try_from(limits.get(Workers)).unwrap()).unwrap();
    let test_allowance = |limits| {
        let host = Arc::new(nacre_host::Budget::new(move || {
            Ok(nacre_host::Capacity {
                parallelism: fixture_workers,
                available_bytes: u64::MAX,
                byte_limit: u64::MAX,
            })
        }));
        ScoreAllowance::with_budget(host, limits, Cancellation::default())
    };
    let run = |positions: &[usize], options, allowance: &ScoreAllowance| {
        endpoint.execute_loss(
            ScoreSide::Child,
            positions,
            options,
            allowance,
            |input| -> cpu::Result<PreparedProjector<GroupProjector>> {
                panic!(
                    "CPU scorer unexpectedly requested a factory at {:?}",
                    input.placement
                );
            },
        )
    };
    // Supply exactly the request row's native block. Work estimation must
    // not allocate beside it under the bind measurement, and the request is
    // then refused when setup asks for more.
    let row_bytes = {
        let probe = test_allowance(limits);
        probe
            .measure_worker(|| cpu::allowance::buffer::<RequestRow<'_>>(1).map(drop))
            .unwrap();
        probe.measured_host_peak()
    };
    let bind = test_allowance(limits.with(HostBytes, row_bytes as u128));
    let refused = run(&[short], options, &bind);
    assert!(
        matches!(refused.report.failure, Some(cpu::Error::Resource(reason))
            if reason.kind == HostBytes && reason.phase == Phase::Setup),
        "{:?}",
        refused.report
    );
    assert!(
        bind.measured_host_peak() <= row_bytes,
        "bind peak {} for a {row_bytes}-byte request row",
        bind.measured_host_peak()
    );
    // Kinds 0 through 5 share the 160-ID window with 32 excluded IDs.
    let item = endpoint.jobs.draw.items()[short];
    println!(
        "Kind {} loss request of {} IDs: {row_bytes}-byte request row, bind peak {}",
        item.row.kind,
        item.window.map_or(0, |window| window.length),
        bind.measured_host_peak()
    );
    let clean = run(&[short], options, &test_allowance(limits));
    let memory = clean.usage.peak_held.get(ScratchBytes);
    let host_memory = clean.usage.peak_held.get(HostBytes);
    let clean = clean.result.unwrap();
    let compare = |rows: &ScoredLossSlice| {
        assert_eq!(rows.rows()[0].position(), short);
        assert_eq!(rows.rows()[0].score(), expected);
        assert_eq!(rows.rows()[0].ticks(), ticks);
        assert_eq!(rows.rows(), clean.rows());
    };
    compare(&clean);
    for bytes in [memory - 1, memory, memory + 1] {
        let allowance = test_allowance(limits.with(ScratchBytes, bytes));
        let result = run(&[short], options, &allowance);
        if bytes < memory {
            assert!(
                matches!(result.report.failure, Some(cpu::Error::Resource(reason))
                if reason.kind == ScratchBytes && reason.requested == memory && reason.available == bytes),
                "{:?}",
                result.report
            );
            assert_eq!(result.usage.attempted.get(Work), 0);
        } else {
            compare(&result.result.unwrap());
        }
    }
    let state = prefill_memory(manifest.config());
    let state_and_forward =
        state.per_forward_row + state.per_sequence + state.per_context_id * input.ids.len() as u128;
    let disk_memory = (state_and_forward + capacity_bytes::<i32>(cpu::V)).max(
        QuantizedWeights::quantization_space(&manifest)
            .unwrap()
            .scratch,
    );
    assert!(
        disk_memory < memory,
        "disk memory {disk_memory}, full memory {memory}"
    );
    let disk_limits = limits.with(ScratchBytes, disk_memory);
    let ample_disk =
        test_allowance(disk_limits.with(StorageBytes, u128::MAX)).with_scratch_directory(&scratch);
    let start = Instant::now();
    let spilled = run(&[short], options, &ample_disk);
    let receipt = spilled.report.attempts[0]
        .storage
        .unwrap_or_else(|| panic!("file-backed scratch receipt: {:?}", spilled.report));
    compare(&spilled.result.unwrap());
    let elapsed = start.elapsed();
    let extent = receipt.allocated_bytes;
    assert!(extent >= receipt.logical_bytes.into());
    assert_eq!(receipt.completed_rows, ticks.len());
    assert_eq!(spilled.usage.peak_live.get(StorageBytes), extent);
    assert_eq!(spilled.usage.live.get(StorageBytes), 0);
    assert_eq!(
        spilled.usage.reused.get(StorageBytes),
        extent * (ticks.len() - 1) as u128
    );
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    for bytes in [0, extent - 1, extent, extent + 1] {
        let allowance =
            test_allowance(disk_limits.with(StorageBytes, bytes)).with_scratch_directory(&scratch);
        let result = run(&[short], options, &allowance);
        if bytes < extent {
            assert!(
                matches!(result.report.failure, Some(cpu::Error::Resource(reason))
                if reason.kind == StorageBytes && reason.requested == extent && reason.available == bytes),
                "measured extent {extent} (logical {}): {:?}",
                receipt.logical_bytes,
                result.report
            );
            assert_eq!(result.usage.allocated.get(StorageBytes), 0);
            assert_eq!(result.usage.attempted.get(Work), 0);
        } else {
            assert!(
                result.result.is_ok(),
                "file-backed score at {bytes} storage bytes: {:?}",
                result.report
            );
            compare(&result.result.unwrap());
            assert_eq!(result.usage.peak_live.get(StorageBytes), extent);
        }
        assert_eq!(allowance.usage().live.get(StorageBytes), 0);
        assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    }
    println!(
        "CPU endpoint memory {memory}; disk plan memory {disk_memory}; disk extent {extent}, logical {}, {} exact target ticks through comparison in {elapsed:?}",
        receipt.logical_bytes, receipt.completed_rows
    );

    let host_cap = u64::try_from(host_memory - memory + disk_memory).unwrap();
    let host = Arc::new(nacre_host::Budget::new(move || {
        Ok(nacre_host::Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: u64::MAX,
            byte_limit: host_cap,
        })
    }));
    let constrained = ScoreAllowance::with_budget(
        host,
        limits.with(StorageBytes, extent),
        Cancellation::default(),
    )
    .with_scratch_directory(&scratch);
    let adjusted = run(&[short], options, &constrained);
    compare(&adjusted.result.unwrap());
    assert_eq!(
        adjusted.report.attempts[0].storage.unwrap().allocated_bytes,
        extent
    );
    let granted = adjusted.report.attempts[0].grant;
    let admitted_bytes = host_memory - memory + state_and_forward + 2 * granted.logit_bytes as u128;
    assert!(
        admitted_bytes <= host_cap as u128,
        "{admitted_bytes} > {host_cap}"
    );
    assert!(adjusted.usage.peak_live.get(HostBytes) <= host_cap as u128);
    let provisional = adjusted.usage.peak_held.get(HostBytes);
    assert!(
        provisional > host_cap as u128,
        "{provisional} <= {host_cap}"
    );
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    println!(
        "CPU endpoint replanned to {admitted_bytes} host bytes after host admission refused {provisional} bytes at a {host_cap}-byte limit"
    );

    let automatic = ScoreExecution {
        workers: None,
        slab_rows: None,
        ..options
    };
    let pair = [long, short];
    let small = run(&pair, automatic, &test_allowance(limits.with(Workers, 1)));
    let large = run(&pair, automatic, &test_allowance(limits));
    for observed in [&small, &large] {
        let calibration = observed.report.calibrations[0];
        assert!(calibration.head_rows > 0);
        assert!(!calibration.single.is_zero() && !calibration.pair.is_zero());
        assert_eq!(
            observed.usage.completed.get(Work),
            2048 + 160 + CALIBRATION_WORK
        );
        for attempt in &observed.report.attempts {
            assert_eq!(attempt.fallbacks, FallbackCounts::default());
        }
        println!(
            "automatic calibration {calibration:?}, plans {:?}",
            observed
                .report
                .attempts
                .iter()
                .map(|worker| (&worker.shard, worker.grant.rows))
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(small.report.attempts.len(), 1);
    assert_eq!(small.result.unwrap().rows(), large.result.unwrap().rows());
}
