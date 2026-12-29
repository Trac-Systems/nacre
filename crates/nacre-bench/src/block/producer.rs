//! Timing at the checked producer boundary. Use a fresh caller-owned archive
//! per cold sample. Corpus verification and nonce search run separately.

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_exam::CatalogSource;
use nacre_order::{
    TrialProof,
    node::{
        BranchSnapshot, CheckedScoreRules, Coordinator, Failure, PreparedProjector, ProjectorInput,
        ScoreAllowance, ScoreExecution, ScoreFamilies, ScoreReport, ScoreRun, ScoredBudget,
        ScoredPreview, ScoredTransactionTemplate, Select, TransactionBudget, TransactionOutcome,
        TransactionTemplate,
    },
};
use nacre_scorer::{
    Projector,
    allowance::{Amounts, Cancellation, Phase, Placement, Usage},
};

#[derive(Clone, Copy)]
pub struct Child {
    pub parent: BranchSnapshot,
    pub payout: Hash,
    pub time_ms: u64,
}

pub struct Ordinary<'a> {
    pub registrations: &'a [&'a [u8]],
    pub transactions: &'a [&'a [u8]],
    pub registration_budget: TransactionBudget,
    pub transaction_budget: TransactionBudget,
}

pub struct Scored<'a> {
    pub trial: &'a TrialProof,
    pub reveals: &'a [&'a [u8]],
    pub payloads: &'a BTreeMap<Hash, Vec<u8>>,
    pub rules: CheckedScoreRules,
    pub execution: ScoreExecution,
    pub allowance: Amounts,
}

pub struct ScoredTransactions<'a> {
    pub trial: &'a TrialProof,
    pub reveals: &'a [&'a [u8]],
    pub payloads: &'a BTreeMap<Hash, Vec<u8>>,
    pub transactions: &'a [&'a [u8]],
    pub budget: (ScoredBudget, TransactionBudget),
}

#[derive(Debug)]
pub enum Error {
    Producer(Failure),
    InputBytes { required: u128, available: u128 },
    InputSizeOverflow,
    IncompleteBackend,
    MiningScopeRetiring,
    Interrupted(Interruption),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interruption {
    Deadline,
    Cancelled,
    Clock,
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Producer(error)
    }
}

impl From<Interruption> for Error {
    fn from(interruption: Interruption) -> Self {
        Self::Interrupted(interruption)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// Use a new control for each sample. Keep the same cutoff for every
/// endpoint, including an explicitly enabled CPU replay.
pub struct Control {
    deadline: Instant,
    pub input_bytes: u128,
    cancellation: Cancellation,
}

impl Control {
    pub fn new(deadline: Instant, input_bytes: u128) -> Self {
        Self {
            deadline,
            input_bytes,
            cancellation: Cancellation::with_deadline(deadline),
        }
    }

    /// The caller can stop scoring before its next checkpoint. Work already
    /// inside the producer is timed through return and its result is discarded.
    pub fn cancellation(&self) -> Cancellation {
        self.cancellation.clone()
    }

    fn check(&self, now: Instant) -> Result<(), Interruption> {
        if now >= self.deadline {
            return Err(Interruption::Deadline);
        }
        self.cancellation
            .check(Phase::Completion, Placement::Cpu)
            .map_err(|_| Interruption::Cancelled)
    }
}

/// Public producer measurements that are required for per-stage attribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unavailable {
    ProducerStageDurations,
    ProducerIoAndScratch,
    IndependentPackDuration,
    FinalReplayResources,
    DiscardedCandidateResources,
    MiningScopeDrain,
}

const MISSING: &[Unavailable] = &[
    Unavailable::ProducerStageDurations,
    Unavailable::ProducerIoAndScratch,
    Unavailable::IndependentPackDuration,
    Unavailable::FinalReplayResources,
    Unavailable::DiscardedCandidateResources,
    Unavailable::MiningScopeDrain,
];

pub struct Measurement<T> {
    pub result: Result<T, Error>,
    /// Elapsed time across input admission and the complete synchronous call.
    pub elapsed: Option<Duration>,
    /// Also records a cutoff when the producer itself returned a failure.
    pub interruption: Option<Interruption>,
    /// Whether a successful producer result was discarded at the cutoff.
    pub discarded: bool,
    /// Sum of supplied record and payload lengths, including duplicate records.
    pub input_bytes: Option<u128>,
    pub scoring: Option<Scoring>,
    pub unavailable: &'static [Unavailable],
}

pub struct Scoring {
    pub requested: Placement,
    /// Attempted, completed and failed credits from the shared scorer meter.
    /// Work credits are declared positions. Elapsed time is reported separately.
    pub usage: Usage,
    /// The allocator's observed high water, when the process tracks this scope.
    pub measured_host_peak: Option<NonZeroUsize>,
    /// Upstream observations. The pack duration in `quantization` is the
    /// upstream elapsed interval with field reads subtracted.
    pub report: ScoreReport,
}

/// Charge the complete logical input size before dispatching production work.
pub fn input_bytes(
    lengths: impl IntoIterator<Item = u128>,
    available: u128,
) -> Result<u128, Error> {
    let required = lengths.into_iter().try_fold(0u128, |total, length| {
        total.checked_add(length).ok_or(Error::InputSizeOverflow)
    })?;
    if required > available {
        return Err(Error::InputBytes {
            required,
            available,
        });
    }
    Ok(required)
}

fn measure<S: CatalogSource, D: Clone, T>(
    node: &Coordinator<S, D>,
    child: Child,
    control: &Control,
    clock: impl Fn() -> Instant,
    lengths: impl IntoIterator<Item = u128>,
    prepare: impl FnOnce() -> (Result<T, Error>, Option<Scoring>),
) -> Measurement<T> {
    let start = clock();
    let mut before_prepare = None;
    let mut admitted = None;
    let mut scoring = None;
    let mut returned = false;
    let result = (|| {
        control.check(start)?;
        admitted = Some(input_bytes(lengths, control.input_bytes)?);
        if node.read(Select::Head)?.snapshot() != child.parent {
            return Err(Failure::WrongBranch.into());
        }
        if node.try_bind_mining_scope().is_none() {
            return Err(Error::MiningScopeRetiring);
        }
        let now = clock();
        before_prepare = Some(now);
        if now < start {
            return Err(Interruption::Clock.into());
        }
        control.check(now)?;
        let (result, observed) = prepare();
        scoring = observed;
        returned = true;
        result
    })();
    let end = clock();
    let elapsed = if before_prepare.is_some_and(|middle| middle < start || end < middle) {
        None
    } else {
        end.checked_duration_since(start)
    };
    let cutoff = if elapsed.is_none() {
        Err(Interruption::Clock)
    } else {
        control.check(end)
    };
    let discarded = returned && result.is_ok() && cutoff.is_err();
    Measurement {
        result: if cutoff == Err(Interruption::Clock) {
            Err(Interruption::Clock.into())
        } else {
            result.and_then(|value| cutoff.map(|()| value).map_err(Error::from))
        },
        elapsed,
        interruption: cutoff.err(),
        discarded,
        input_bytes: admitted,
        scoring,
        unavailable: MISSING,
    }
}

/// Assemble the ordinary child through the production intake and journal
/// owners. The producer replays the survivors when transaction inputs exist.
pub fn ordinary<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    child: Child,
    request: Ordinary<'_>,
    control: &Control,
    clock: impl Fn() -> Instant,
) -> Measurement<TransactionTemplate> {
    measure(
        node,
        child,
        control,
        clock,
        request
            .registrations
            .iter()
            .chain(request.transactions)
            .map(|wire| wire.len() as u128),
        || {
            (
                node.prepare_transaction_block_with_budget(
                    child.parent,
                    child.payout,
                    child.time_ms,
                    request.registrations.iter().copied(),
                    request.transactions.iter().copied(),
                    request.registration_budget.entries,
                    request.registration_budget.bytes,
                    request.transaction_budget,
                )
                .map_err(Error::from),
                None,
            )
        },
    )
}

fn scored_lengths<'a>(
    reveals: &'a [&[u8]],
    payloads: &'a BTreeMap<Hash, Vec<u8>>,
) -> impl Iterator<Item = u128> + 'a {
    reveals
        .iter()
        .map(|wire| wire.len() as u128)
        .chain(payloads.values().map(|wire| wire.len() as u128))
}

/// Time the budgeted CPU preparation, including transactions that follow
/// the comparison. This producer exports the survivor receipts and template.
pub fn scored_transactions<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    child: Child,
    request: ScoredTransactions<'_>,
    control: &Control,
    clock: impl Fn() -> Instant,
) -> Measurement<Option<ScoredTransactionTemplate>> {
    let lengths = scored_lengths(request.reveals, request.payloads)
        .chain(request.transactions.iter().map(|wire| wire.len() as u128));
    measure(node, child, control, clock, lengths, || {
        (
            node.prepare_scored_transaction_block(
                child.parent,
                child.payout,
                child.time_ms,
                request.trial,
                request.reveals,
                request.payloads,
                request.transactions,
                Some(request.budget),
            )
            .map_err(Error::from),
            None,
        )
    })
}

/// Select the backend for both scoring endpoints and keep its work and
/// stage records even on rejection. Final template replay is synchronous and
/// included in elapsed time. Its CPU work is outside the scoring allowance.
pub fn scored<S: CatalogSource, D: Clone, P: Projector>(
    node: &Coordinator<S, D>,
    child: Child,
    request: Scored<'_>,
    control: &Control,
    clock: impl Fn() -> Instant,
    factory: impl Fn(ProjectorInput<'_>) -> nacre_scorer::Result<PreparedProjector<P>> + Sync,
) -> Measurement<Option<ScoredPreview>> {
    let lengths = scored_lengths(request.reveals, request.payloads);
    measure(node, child, control, clock, lengths, || {
        observe_scoring(&request, control, |allowance| {
            node.prepare_scored_block_with_factory(
                child.parent,
                child.payout,
                child.time_ms,
                request.trial,
                request.reveals,
                request.payloads,
                request.rules,
                request.execution,
                allowance,
                factory,
            )
        })
    })
}

/// Time the selected scoring backend with the producer's preparation budgets and
/// transactions admitted and replayed by the production producer.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit benchmark inputs and controls"
)]
pub fn scored_with_transactions<S: CatalogSource, D: Clone, P: Projector>(
    node: &Coordinator<S, D>,
    child: Child,
    request: Scored<'_>,
    transactions: &[&[u8]],
    budget: (ScoredBudget, TransactionBudget),
    control: &Control,
    clock: impl Fn() -> Instant,
    factory: impl Fn(ProjectorInput<'_>) -> nacre_scorer::Result<PreparedProjector<P>> + Sync,
) -> Measurement<Option<(ScoredPreview, TransactionOutcome)>> {
    let lengths = scored_lengths(request.reveals, request.payloads)
        .chain(transactions.iter().map(|wire| wire.len() as u128));
    measure(node, child, control, clock, lengths, || {
        observe_scoring(&request, control, |allowance| {
            node.prepare_scored_transaction_block_with_factory(
                child.parent,
                child.payout,
                child.time_ms,
                request.trial,
                request.reveals,
                request.payloads,
                transactions,
                Some(budget),
                request.rules,
                request.execution,
                allowance,
                factory,
            )
        })
    })
}

fn observe_scoring<T>(
    request: &Scored<'_>,
    control: &Control,
    run: impl FnOnce(&ScoreAllowance) -> ScoreRun<T>,
) -> (Result<T, Error>, Option<Scoring>) {
    if request.execution.placement != Placement::Cpu
        && request.execution.families != ScoreFamilies::ALL
    {
        return (Err(Error::IncompleteBackend), None);
    }
    let allowance = ScoreAllowance::new(request.allowance, control.cancellation());
    let run = run(&allowance);
    (
        run.result.map_err(Error::from),
        Some(Scoring {
            requested: request.execution.placement,
            usage: run.usage,
            measured_host_peak: NonZeroUsize::new(allowance.measured_host_peak()),
            report: run.report,
        }),
    )
}
