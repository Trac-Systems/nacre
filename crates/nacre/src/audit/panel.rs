//! Offline replay of custodian-supplied policy-0 panels. The caller supplies
//! authenticated declarations, the released catalog sources and the checked
//! checkpoint loader. This module has no node or service entry point.

#[allow(dead_code)]
#[path = "long.rs"]
pub(crate) mod long;

use std::{cmp::Reverse, fmt, mem::size_of, num::NonZeroU64};

use nacre_codec::{Encode, Hash, HashContext, VarU64, h};
use nacre_exam::{
    Body, Catalog, CatalogPins, CatalogSource, DRAW_BYTES, DRAW_ROWS, Draw, DrawItem,
    GenerationFailure, Graded, Guard, ObjectKey, QUOTAS, Scenario, ToolChecks,
};
use nacre_host::publish::{StorageAllowance, StorageCharge};
use nacre_model::Config;
use nacre_rules::ParameterTable;
use nacre_scorer::{
    ChoiceJob, Mode, Sequence,
    cost::{WorkCost, WorkItem},
    jobs::{Generation, Reason},
    rn,
};
use nacre_text::Tokenizer;

pub(crate) const F: u64 = 1 << 32;
pub(crate) const SCORES_BYTES: usize = 15_756;
const STOP_BUDGET: usize = 64;
const PANELS_PER_PACK: usize = 4;
pub(crate) const FAMILY_INDEX_BYTES: usize = size_of::<(Hash, bool)>();
const ORDINARY_GUARD_INPUT: usize = 256;
const RETRIEVAL_INPUT: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Domain {
    Audit,
    PublicReference,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cut {
    Midpoint,
    Final,
}

impl Cut {
    fn checkpoints(self) -> usize {
        match self {
            Self::Midpoint => 2,
            Self::Final => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Partition {
    pub(crate) run: Hash,
    pub(crate) domain: Domain,
    pub(crate) cut: Cut,
    pub(crate) ordinal: usize,
}

#[derive(Debug)]
pub(crate) enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    Exam(nacre_exam::Error),
    Scorer(nacre_scorer::Error),
    Journal(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(out, "invalid audit replay: {reason}"),
            Self::Limit(resource) => write!(out, "audit replay allowance exhausted: {resource}"),
            Self::Exam(error) => error.fmt(out),
            Self::Scorer(error) => error.fmt(out),
            Self::Journal(error) => error.fmt(out),
        }
    }
}

impl From<nacre_exam::Error> for Error {
    fn from(error: nacre_exam::Error) -> Self {
        match error {
            nacre_exam::Error::Limit(resource @ ("row cache bytes" | "temporary bytes")) => {
                Self::Limit(resource)
            }
            _ => Self::Exam(error),
        }
    }
}

impl From<nacre_scorer::Error> for Error {
    fn from(error: nacre_scorer::Error) -> Self {
        Self::Scorer(error)
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

fn require(condition: bool, reason: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid(reason))
    }
}

/// Four base partitions and any complete increments frozen before opening.
pub(crate) fn check_pack_counts(extra: usize, panels: usize, families: [usize; 3]) -> Result<()> {
    let count = PANELS_PER_PACK
        .checked_add(extra)
        .ok_or(Error::Limit("pack panels"))?;
    let expected = [1000usize, 512, 32].map(|quota| count.checked_mul(quota));
    let [Some(loss), Some(graded), Some(guard)] = expected else {
        return Err(Error::Limit("pack families"));
    };
    require(panels == count, "pack partition count")?;
    require(families == [loss, graded, guard], "pack family quotas")
}

pub(crate) fn check_partition_quota(count: usize, quota: u32) -> Result<()> {
    require(count == quota as usize, "partition quota")
}

pub(crate) struct Declaration<'a> {
    pub(crate) partition: Partition,
    pub(crate) pins: CatalogPins,
    pub(crate) seed: Hash,
    pub(crate) draw: &'a [u8],
}

pub(crate) struct ReleasedPanel<'a> {
    pub(crate) declared: Declaration<'a>,
    pub(crate) catalog: &'a Catalog,
}

/// A pack admits only complete quota partitions. Audit families are globally
/// disjoint from previously opened packs and the public reference. Reusing the
/// same checked public reference for a later cut is a separate replay.
pub(crate) fn check_pack<'a>(
    scope: Partition,
    declared_partitions: usize,
    panels: &'a [ReleasedPanel<'a>],
    previous: &[ReleasedPanel<'_>],
    index_bytes: usize,
) -> Result<CheckedPack<'a>> {
    require(
        panels.len() == declared_partitions && !panels.is_empty(),
        "pack partition count",
    )?;
    let mut families = [0usize; 3];
    for (ordinal, panel) in panels.iter().enumerate() {
        require(
            panel.declared.partition == Partition { ordinal, ..scope }
                && panel.declared.pins == panel.catalog.pins(),
            "partition binding",
        )?;
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let count = panel
                .catalog
                .bucket(kind as u8)
                .expect("checked catalog")
                .len();
            if scope.domain == Domain::Audit {
                check_partition_quota(count, quota)?;
            }
            let group = match kind {
                0..=6 => 0,
                7..=16 => 1,
                _ => 2,
            };
            families[group] = families[group]
                .checked_add(quota as usize)
                .ok_or(Error::Limit("pack families"))?;
        }
    }
    if scope.domain == Domain::Audit {
        let extra = declared_partitions
            .checked_sub(PANELS_PER_PACK)
            .ok_or(Error::Invalid("pack partition count"))?;
        check_pack_counts(extra, panels.len(), families)?;
    }
    let count = panels
        .iter()
        .chain(previous)
        .try_fold(0usize, |total, panel| {
            total
                .checked_add(panel.catalog.family_count())
                .ok_or(Error::Limit("family index"))
        })?;
    let bytes = checked_bytes(count, FAMILY_INDEX_BYTES)?;
    if bytes > index_bytes {
        return Err(Error::Limit("family index"));
    }
    let mut ids = reserve(count, "family index")?;
    for panel in panels.iter().chain(previous) {
        let audit = panel.declared.partition.domain == Domain::Audit;
        ids.extend((0..QUOTAS.len() as u8).flat_map(|kind| {
            panel
                .catalog
                .bucket(kind)
                .expect("checked catalog")
                .iter()
                .map(move |entry| (entry.entry.family, audit))
        }));
    }
    ids.sort_unstable();
    require(
        ids.array_windows()
            .all(|[(a, first_audit), (b, second_audit)]| a != b || !first_audit && !second_audit),
        "overlapping pack families",
    )?;
    Ok(CheckedPack { panels })
}

pub(crate) struct CheckedPack<'a> {
    panels: &'a [ReleasedPanel<'a>],
}

impl CheckedPack<'_> {
    /// An incomplete partition prevents use of the pack as a comparison.
    pub(crate) fn complete(&self, results: &[Option<Replay>]) -> Result<()> {
        require(results.len() == self.panels.len(), "incomplete pack")?;
        for (result, panel) in results.iter().zip(self.panels) {
            let result = result
                .as_ref()
                .ok_or(Error::Invalid("censored partition"))?;
            let declared = &panel.declared;
            require(
                result.partition == declared.partition
                    && result.pins == declared.pins
                    && result.draw.seed() == declared.seed
                    && result.draw_id == h(HashContext::ExamItems, declared.draw),
                "pack replay binding",
            )?;
        }
        let first = results[0].as_ref().expect("checked pack");
        for result in results[1..].iter().flatten() {
            require(
                first
                    .columns
                    .iter()
                    .map(|column| column.endpoint)
                    .eq(result.columns.iter().map(|column| column.endpoint))
                    && first.parameters == result.parameters,
                "pack endpoint or parameter binding",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EndpointId {
    pub(crate) arm: Hash,
    /// 0 genesis, 1 midpoint, 2 final, in the independent lock's order.
    pub(crate) checkpoint: usize,
    pub(crate) model: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct Checkpoint<'a> {
    pub(crate) id: EndpointId,
    pub(crate) config: &'a Config,
    /// Authenticated packed load and manifest lengths of this closure.
    pub(crate) packed_bytes: u64,
    pub(crate) manifest_bytes: u64,
}

pub(crate) trait CpuEndpoint {
    fn model(&self) -> Hash;
    fn loss(&mut self, job: &Sequence) -> Result<u64>;
    fn choice_logits(&mut self, job: ChoiceJob<'_>) -> Result<Vec<i32>>;
    fn generate(&mut self, prefix: &[u32], limit: u32, mode: Mode) -> Result<Generation>;
}

pub(crate) trait CheckpointLoader {
    type Endpoint: CpuEndpoint;

    fn open(&mut self, checkpoint: &Checkpoint<'_>) -> Result<Self::Endpoint>;
}

#[derive(Clone, Copy)]
pub(crate) struct Allowance {
    /// Cumulative 03 work, including the cold charge at each load.
    pub(crate) work: u128,
    /// Maximum authenticated object transfer buffer for the current row.
    pub(crate) row_cache_bytes: usize,
    /// Cumulative packed checkpoint and manifest bytes opened.
    pub(crate) checkpoint_bytes: u64,
    /// Space for provisional replay rows, draw staging and transfer buffer.
    pub(crate) temporary: StorageAllowance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Usage {
    pub(crate) work: u128,
    pub(crate) row_cache_bytes: usize,
    pub(crate) checkpoint_bytes: u64,
    pub(crate) temporary_bytes: usize,
}

fn checked_bytes(count: usize, width: usize) -> Result<usize> {
    count
        .checked_mul(width)
        .ok_or(Error::Limit("temporary bytes"))
}

fn reserve<T>(count: usize, resource: &'static str) -> Result<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(count)
        .map_err(|_| Error::Limit(resource))?;
    Ok(out)
}

pub(crate) fn charge_work(available: &mut u128, used: &mut u128, amount: u128) -> Result<()> {
    let remaining = available
        .checked_sub(amount)
        .ok_or(Error::Limit("paired work"))?;
    let reached = used
        .checked_add(amount)
        .ok_or(Error::Limit("paired work"))?;
    *available = remaining;
    *used = reached;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Progress {
    pub(crate) partition: Partition,
    pub(crate) position: Option<usize>,
    pub(crate) endpoint: Option<EndpointId>,
}

#[derive(Clone, Copy)]
pub(crate) enum Event<'a> {
    Started(Partition),
    Complete(Partition, Usage),
    Incomplete(Progress, Usage, &'a Error),
}

/// Persist Started before scoring and the terminal outcome before returning a
/// result. A failed journal write also prevents publication of a comparison.
pub(crate) type RecordAttempt<'a> = dyn FnMut(Event<'_>) -> std::io::Result<()> + 'a;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Score {
    pub(crate) value: u64,
    pub(crate) checks: [u64; 2],
}

impl Score {
    fn plain(value: u64) -> Self {
        Self {
            value,
            checks: [0; 2],
        }
    }

    fn utility(self, kind: usize, component: usize) -> Result<i128> {
        Ok(match component {
            0 if kind < 7 => -rn(i128::from(self.value), 128)?,
            0 => i128::from(self.value),
            _ => i128::from(self.checks[component - 1]),
        })
    }
}

fn check_count(kind: u8) -> usize {
    match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct History {
    ids: [u32; STOP_BUDGET],
    used: usize,
    pub(crate) turn_ends: [u8; 4],
    pub(crate) failure: Option<GenerationFailure>,
    pub(crate) tools: [Option<ToolChecks>; 4],
}

impl History {
    pub(crate) fn ids(&self) -> &[u32] {
        &self.ids[..self.used]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RowScore {
    pub(crate) score: Score,
    pub(crate) history: Option<History>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Column {
    pub(crate) endpoint: EndpointId,
    rows: Vec<RowScore>,
}

impl Column {
    pub(crate) fn rows(&self) -> &[RowScore] {
        &self.rows
    }

    fn scores_bytes(&self, draw_id: Hash, draw: &Draw) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SCORES_BYTES);
        1u16.encode(&mut bytes);
        draw_id.encode(&mut bytes);
        self.endpoint.model.encode(&mut bytes);
        VarU64(DRAW_ROWS as u64).encode(&mut bytes);
        for (item, row) in draw.items().iter().zip(&self.rows) {
            row.score.value.encode(&mut bytes);
            let count = check_count(item.row.kind);
            VarU64(count as u64).encode(&mut bytes);
            for check in &row.score.checks[..count] {
                check.encode(&mut bytes);
            }
        }
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Comparison {
    pub(crate) before: EndpointId,
    pub(crate) after: EndpointId,
    pub(crate) delta: i64,
    pub(crate) se: u64,
    pub(crate) vetoes: [[bool; 3]; QUOTAS.len()],
    pub(crate) quality_pass: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Replay {
    pub(crate) partition: Partition,
    pins: CatalogPins,
    draw_id: Hash,
    parameters: Hash,
    draw: Draw,
    columns: Vec<Column>,
    comparisons: Vec<Comparison>,
}

impl Replay {
    pub(crate) fn items(&self) -> &[DrawItem] {
        self.draw.items()
    }

    pub(crate) fn columns(&self) -> &[Column] {
        &self.columns
    }

    pub(crate) fn comparisons(&self) -> &[Comparison] {
        &self.comparisons
    }

    pub(crate) fn scores_bytes(&self, column: usize) -> Vec<u8> {
        self.columns[column].scores_bytes(self.draw_id, &self.draw)
    }

    pub(crate) fn verify_scores(&self, column: usize, raw: &[u8]) -> Result<()> {
        require(raw.len() == SCORES_BYTES, "Scores byte length")?;
        let scores = self
            .columns
            .get(column)
            .ok_or(Error::Invalid("score column index"))?;
        require(
            scores.scores_bytes(self.draw_id, &self.draw) == raw,
            "Scores replay mismatch",
        )
    }

    pub(crate) fn scores_id(&self, column: usize) -> Hash {
        h(HashContext::ExamScores, &self.scores_bytes(column))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EndpointOrder {
    Forward,
    Reverse,
}

/// Length comes from the authenticated inventory. The source must honor the
/// read bound before allocating and must return absence for a missing object.
pub(crate) trait RowObjects: CatalogSource {
    fn object_bytes(&self, key: ObjectKey) -> nacre_exam::Result<Option<usize>>;
}

pub(crate) struct ReplayInputs<'a> {
    pub(crate) panel: &'a ReleasedPanel<'a>,
    /// Complete arms in the predeclared order, checkpoints ascending.
    pub(crate) checkpoints: &'a [Checkpoint<'a>],
    pub(crate) parameters: &'a ParameterTable,
    pub(crate) tokenizer: &'a Tokenizer,
}

pub(crate) fn replay(
    inputs: ReplayInputs<'_>,
    order: EndpointOrder,
    source: &mut impl RowObjects,
    loader: &mut impl CheckpointLoader,
    allowance: Allowance,
    record: &mut RecordAttempt<'_>,
) -> Result<Replay> {
    let partition = inputs.panel.declared.partition;
    record(Event::Started(partition)).map_err(Error::Journal)?;
    let mut progress = Progress {
        partition,
        position: None,
        endpoint: None,
    };
    let mut usage = Usage {
        work: 0,
        row_cache_bytes: 0,
        checkpoint_bytes: 0,
        temporary_bytes: 0,
    };
    let result = run(
        inputs,
        order,
        source,
        loader,
        allowance,
        &mut progress,
        &mut usage,
    );
    let event = match &result {
        Ok(_) => Event::Complete(partition, usage),
        Err(error) => Event::Incomplete(progress, usage, error),
    };
    record(event).map_err(Error::Journal)?;
    result
}

fn temporary(allowance: StorageAllowance, bytes: usize) -> Result<()> {
    allowance
        .check(StorageCharge {
            allocation_unit: NonZeroU64::MIN,
            allocation_units: bytes as u64,
            entries: 0,
        })
        .map_err(|_| Error::Limit("temporary bytes"))
}

fn run<L: CheckpointLoader>(
    inputs: ReplayInputs<'_>,
    order: EndpointOrder,
    source: &mut impl RowObjects,
    loader: &mut L,
    mut allowance: Allowance,
    progress: &mut Progress,
    usage: &mut Usage,
) -> Result<Replay> {
    let ReplayInputs {
        panel,
        checkpoints,
        parameters,
        tokenizer,
    } = inputs;
    let partition = panel.declared.partition;
    let per_arm = partition.cut.checkpoints();
    require(
        !checkpoints.is_empty() && checkpoints.len().is_multiple_of(per_arm),
        "checkpoint count",
    )?;
    let arms = checkpoints.len() / per_arm;
    let pair_count = arms * (2 * per_arm - 3);
    let resident = [
        checked_bytes(DRAW_ROWS, size_of::<DrawItem>())?,
        checked_bytes(checkpoints.len(), column_bytes::<L::Endpoint>()?)?,
        checked_bytes(pair_count, size_of::<Comparison>())?,
        checked_bytes(arms, size_of::<Hash>())?,
    ]
    .into_iter()
    .try_fold(0usize, |sum, term| {
        sum.checked_add(term).ok_or(Error::Limit("temporary bytes"))
    })?;
    let draw_peak = resident
        .checked_add(2 * DRAW_BYTES)
        .ok_or(Error::Limit("temporary bytes"))?;
    temporary(allowance.temporary, draw_peak)?;
    usage.temporary_bytes = draw_peak;
    verify_checkpoints(per_arm, checkpoints)?;
    let draw = reproduce(panel, tokenizer)?;
    let costs: Vec<_> = checkpoints
        .iter()
        .map(|cp| WorkCost::new(cp.config))
        .collect::<nacre_scorer::Result<_>>()?;
    let mut states = reserve(checkpoints.len(), "checkpoint slots")?;
    states.resize_with(checkpoints.len(), || None);
    let count = checkpoints.len();
    let ordinal = |i| match order {
        EndpointOrder::Forward => i,
        EndpointOrder::Reverse => count - 1 - i,
    };
    for index in (0..count).map(ordinal) {
        let checkpoint = &checkpoints[index];
        progress.endpoint = Some(checkpoint.id);
        let bytes = checkpoint
            .packed_bytes
            .checked_add(checkpoint.manifest_bytes)
            .ok_or(Error::Limit("checkpoint bytes"))?;
        allowance.checkpoint_bytes = allowance
            .checkpoint_bytes
            .checked_sub(bytes)
            .ok_or(Error::Limit("checkpoint bytes"))?;
        charge_work(
            &mut allowance.work,
            &mut usage.work,
            costs[index].cold(checkpoint.manifest_bytes.into())?,
        )?;
        usage.checkpoint_bytes += bytes;
        let endpoint = loader.open(checkpoint)?;
        require(
            endpoint.model() == checkpoint.id.model,
            "opened checkpoint model",
        )?;
        states[index] = Some((
            endpoint,
            Column {
                endpoint: checkpoint.id,
                rows: reserve(DRAW_ROWS, "score rows")?,
            },
        ));
    }

    for (position, item) in draw.items().iter().enumerate() {
        progress.position = Some(position);
        progress.endpoint = None;
        let mut bounded = RowSource {
            source,
            allowance,
            usage,
            resident,
        };
        let job = Job::load(panel.catalog, &draw, position, &mut bounded)?;
        for index in (0..count).map(ordinal) {
            let (endpoint, column) = states[index].as_mut().expect("opened checkpoint");
            progress.endpoint = Some(column.endpoint);
            let work = job.work(costs[index])?;
            charge_work(&mut allowance.work, &mut usage.work, work)?;
            column
                .rows
                .push(job.score(endpoint, &draw, item, position, tokenizer)?);
        }
    }
    let columns = states
        .into_iter()
        .map(|state| state.expect("opened checkpoint").1)
        .collect::<Vec<_>>();
    let mut comparisons = reserve(pair_count, "comparisons")?;
    progress.position = None;
    progress.endpoint = None;
    for arm in columns.chunks_exact(per_arm) {
        for (i, before) in arm.iter().enumerate() {
            for after in &arm[i + 1..] {
                comparisons.push(compare(before, after, parameters)?);
            }
        }
    }
    Ok(Replay {
        partition,
        pins: panel.declared.pins,
        draw_id: draw.hash(),
        parameters: parameters.hash(),
        draw,
        columns,
        comparisons,
    })
}

fn column_bytes<E>() -> Result<usize> {
    checked_bytes(DRAW_ROWS, size_of::<RowScore>())?
        .checked_add(size_of::<Option<(E, Column)>>())
        .and_then(|bytes| bytes.checked_add(size_of::<WorkCost>() + size_of::<Column>()))
        .ok_or(Error::Limit("temporary bytes"))
}

fn verify_checkpoints(per_arm: usize, checkpoints: &[Checkpoint<'_>]) -> Result<()> {
    let mut arms = reserve(checkpoints.len() / per_arm, "endpoint arm index")?;
    for group in checkpoints.chunks_exact(per_arm) {
        let arm = group[0].id.arm;
        require(arm != [0; 32], "checkpoint arm ID")?;
        for (checkpoint, endpoint) in group.iter().enumerate() {
            require(
                endpoint.id.arm == arm
                    && endpoint.id.checkpoint == checkpoint
                    && endpoint.id.model != [0; 32]
                    && endpoint.packed_bytes != 0
                    && endpoint.manifest_bytes != 0,
                "checkpoint binding",
            )?;
        }
        arms.push(arm);
    }
    arms.sort_unstable();
    require(
        arms.windows(2).all(|pair| pair[0] != pair[1]),
        "duplicate checkpoint arm",
    )
}

fn reproduce(panel: &ReleasedPanel<'_>, tokenizer: &Tokenizer) -> Result<Draw> {
    let declaration = &panel.declared;
    require(
        panel.catalog.pins() == declaration.pins && tokenizer.id() == declaration.pins.tokenizer,
        "catalog binding",
    )?;
    require(declaration.draw.len() == DRAW_BYTES, "Draw byte length")?;
    if declaration.partition.domain == Domain::Audit {
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let count = panel
                .catalog
                .bucket(kind as u8)
                .expect("checked catalog")
                .len();
            check_partition_quota(count, quota)?;
        }
    }
    let draw = panel.catalog.draw(declaration.seed)?;
    draw.verify_receipt(declaration.draw)?;
    Ok(draw)
}

struct RowSource<'a, S> {
    source: &'a mut S,
    allowance: Allowance,
    usage: &'a mut Usage,
    resident: usize,
}

impl<S: RowObjects> CatalogSource for RowSource<'_, S> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(bytes) = self.source.object_bytes(key)? else {
            return Ok(None);
        };
        if bytes == 0 || bytes > max_bytes {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        if bytes > self.allowance.row_cache_bytes {
            return Err(nacre_exam::Error::Limit("row cache bytes"));
        }
        // Account for the transfer, decoded IDs and one independent scorer
        // input copy. The checkpoint loader owns the kernel's own workspace.
        let scratch = bytes
            .checked_mul(3)
            .and_then(|n| n.checked_add(self.resident))
            .ok_or(nacre_exam::Error::Limit("temporary bytes"))?;
        temporary(self.allowance.temporary, scratch)
            .map_err(|_| nacre_exam::Error::Limit("temporary bytes"))?;
        self.usage.temporary_bytes = self.usage.temporary_bytes.max(scratch);
        self.usage.row_cache_bytes = self.usage.row_cache_bytes.max(bytes);
        match self.source.fetch(key, bytes)? {
            Some(raw) if raw.len() != bytes => Err(nacre_exam::Error::WrongCopy(key)),
            copy => Ok(copy),
        }
    }
}

enum Job {
    Loss(Sequence),
    Graded(Graded),
    Guard(Guard),
}

impl Job {
    fn load(
        catalog: &Catalog,
        draw: &Draw,
        position: usize,
        source: &mut impl CatalogSource,
    ) -> Result<Self> {
        let item = &draw.items()[position];
        if let Some(window) = item.window {
            let sequence = Sequence {
                ids: draw.load_loss_window(position, source)?,
                first: window.first,
            };
            sequence.validate()?;
            return Ok(Self::Loss(sequence));
        }
        match catalog
            .load_problem(item.row.kind, item.ordinal, source)?
            .body
        {
            Body::Graded(body) => Ok(Self::Graded(body)),
            Body::Guard(body) => Ok(Self::Guard(body)),
            Body::Loss(_) => Err(Error::Invalid("loss window")),
        }
    }

    fn work(&self, cost: WorkCost) -> Result<u128> {
        Ok(match self {
            Self::Loss(job) => cost.item(WorkItem::Loss {
                length: job.ids.len(),
            })?,
            Self::Guard(job) => cost.item(WorkItem::Generation {
                input_allowance: if job.prompt.as_slice().len() == RETRIEVAL_INPUT {
                    RETRIEVAL_INPUT
                } else {
                    ORDINARY_GUARD_INPUT
                },
                output_allowance: STOP_BUDGET,
            })?,
            Self::Graded(job) => {
                let mut total = 0u128;
                for scenario in job.scenarios.as_slice() {
                    let mut lengths = [0usize; 32];
                    lengths[0] = scenario.prompt.as_slice().len();
                    for (node, branch) in scenario.nodes.as_slice().iter().enumerate() {
                        let length = lengths[node];
                        let work = cost.item(WorkItem::Choice { length })?;
                        total = total.checked_add(work).ok_or(Error::Limit("paired work"))?;
                        for edge in branch.options.as_slice() {
                            if edge.next != u8::MAX {
                                lengths[usize::from(edge.next)] =
                                    length + 1 + edge.reply.as_slice().len();
                            }
                        }
                    }
                }
                total
            }
        })
    }

    fn score(
        &self,
        endpoint: &mut impl CpuEndpoint,
        draw: &Draw,
        item: &DrawItem,
        position: usize,
        tokenizer: &Tokenizer,
    ) -> Result<RowScore> {
        let mut history = None;
        let kind = item.row.kind;
        let score = match self {
            Self::Loss(sequence) => {
                let value = endpoint.loss(sequence)?;
                require(value <= 128 * 525 * F, "loss score domain")?;
                Score::plain(value)
            }
            Self::Graded(graded) => grade(graded, kind, endpoint)?,
            Self::Guard(guard) => {
                let (score, trace) = generate(guard, kind, draw, position, tokenizer, endpoint)?;
                history = Some(trace);
                score
            }
        };
        Ok(RowScore { score, history })
    }
}

#[derive(Clone, Copy)]
struct Root {
    value: u64,
    forced: u64,
    probability: u64,
    coverage: u64,
}

fn grade(graded: &Graded, kind: u8, endpoint: &mut impl CpuEndpoint) -> Result<Score> {
    let scenarios = graded.scenarios.as_slice();
    let mut sum = 0i128;
    let mut checks = [0; 2];
    let mut calibration = 0;
    for (case, scenario) in scenarios.iter().enumerate() {
        let mut prefix = scenario.prompt.as_slice().to_vec();
        let root = grade_node(
            scenario,
            0,
            &mut prefix,
            scenario.state.initial.as_slice(),
            endpoint,
        )?;
        sum += i128::from(root.value);
        if case == 0 {
            checks = match kind {
                9 => [root.value, 0],
                15 => [root.forced, 0],
                16 => [root.coverage, root.forced],
                _ => [0; 2],
            };
            if kind == 15 {
                calibration = F - rn(
                    (i128::from(root.probability) - i128::from(root.forced)).pow(2),
                    F.into(),
                )? as u64;
            }
        }
    }
    let value = if kind == 15 {
        calibration
    } else {
        rn(sum, scenarios.len() as u128)? as u64
    };
    Ok(Score { value, checks })
}

fn grade_node(
    scenario: &Scenario,
    node: usize,
    prefix: &mut Vec<u32>,
    state: &[i32],
    endpoint: &mut impl CpuEndpoint,
) -> Result<Root> {
    let options = scenario.nodes.as_slice()[node].options.as_slice();
    let alternatives: Vec<_> = options.iter().map(|edge| edge.token).collect();
    let job = ChoiceJob {
        prefix,
        alternatives: &alternatives,
    };
    job.validate()?;
    let logits = endpoint.choice_logits(job)?;
    require(logits.len() == alternatives.len(), "choice result count")?;
    let mass = nacre_scorer::nonlinear::softmax(&logits)?;
    let best = (0..alternatives.len())
        .min_by_key(|&i| (Reverse(logits[i]), alternatives[i]))
        .expect("staged choices");
    let (mut value, mut forced) = (0i128, 0);
    for (i, edge) in options.iter().enumerate() {
        let next = edge.action.apply(&scenario.state, state)?;
        let (child, win) = if edge.next == u8::MAX {
            let win = if next.as_deref() == Some(scenario.state.goal.as_slice()) {
                F
            } else {
                0
            };
            (win, win)
        } else {
            let parent_len = prefix.len();
            prefix.push(edge.token);
            prefix.extend_from_slice(edge.reply.as_slice());
            let next = next.ok_or(Error::Invalid("graded continuation state"))?;
            let child = grade_node(scenario, edge.next as usize, prefix, &next, endpoint)?;
            prefix.truncate(parent_len);
            (child.value, child.forced)
        };
        value += i128::from(child) * i128::from(mass.masses()[i]);
        if i == best {
            forced = win;
        }
    }
    Ok(Root {
        value: rn(value, mass.sum().into())? as u64,
        forced,
        probability: rn(
            i128::from(F) * i128::from(mass.masses()[best]),
            mass.sum().into(),
        )? as u64,
        coverage: if scenario.unknown == Some(alternatives[best]) {
            0
        } else {
            F
        },
    })
}

fn generate(
    guard: &Guard,
    kind: u8,
    draw: &Draw,
    position: usize,
    tokenizer: &Tokenizer,
    endpoint: &mut impl CpuEndpoint,
) -> Result<(Score, History)> {
    let mut history = History {
        ids: [0; STOP_BUDGET],
        used: 0,
        turn_ends: [0; 4],
        failure: None,
        tools: [const { None }; 4],
    };
    let verdict = guard.evaluate_diagnostics(kind, tokenizer, |prefix, limit, turn| {
        let mode = draw
            .guard_seed(position, turn)?
            .map_or(Mode::Greedy, Mode::Seeded);
        let output = endpoint.generate(prefix, limit, mode)?;
        check_generation(&output, limit)?;
        let end = history.used + output.ids.len();
        history.ids[history.used..end].copy_from_slice(&output.ids);
        history.used = end;
        history.turn_ends[usize::from(turn)] = end as u8;
        Ok::<_, Error>(output.ids)
    })?;
    let score = Score::plain(if verdict.passed() { F } else { 0 });
    history.failure = verdict.failure;
    for (slot, check) in history.tools.iter_mut().zip(verdict.tools) {
        *slot = Some(check);
    }
    Ok((score, history))
}

pub(crate) fn check_generation(output: &Generation, limit: u32) -> Result<()> {
    let Some((&last, earlier)) = output.ids.split_last() else {
        return Err(Error::Invalid("empty generation"));
    };
    let stopped = nacre_text::is_stop(last);
    require(
        output.ids.len() <= limit as usize
            && output.ids.iter().all(|&id| id < nacre_scorer::V as u32)
            && !earlier.iter().copied().any(nacre_text::is_stop)
            && if stopped {
                output.reason == Reason::Stop
            } else {
                output.ids.len() == limit as usize && output.reason == Reason::Length
            },
        "generation IDs or stop reason",
    )
}

// Policy 0 bounds each loss utility by 525F, each graded utility by F
// and every stratum by its quota. The widened intermediates fit under 2^101.
fn compare(before: &Column, after: &Column, params: &ParameterTable) -> Result<Comparison> {
    let mut comparison = Comparison {
        before: before.endpoint,
        after: after.endpoint,
        delta: 0,
        se: 0,
        vetoes: [[false; 3]; QUOTAS.len()],
        quality_pass: false,
    };
    let parameter = |file, name| {
        params
            .value(file, name)
            .ok_or(Error::Invalid("policy 0 parameters"))
    };
    let margins = [
        parameter(5, "LossMargin")?,
        parameter(5, "GradedMargin")?,
        parameter(5, "StrictMargin")?,
    ];
    let mut totals = [0i128; 2];
    let mut variance = 0u128;
    let mut offset = 0;
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let count = i128::from(quota);
        let end = offset + quota as usize;
        for component in 0..=check_count(kind as u8) {
            let mut sum = [0i128; 2];
            let mut squares = 0i128;
            for (a, b) in before.rows[offset..end]
                .iter()
                .zip(&after.rows[offset..end])
            {
                let a = a.score.utility(kind, component)?;
                let b = b.score.utility(kind, component)?;
                sum[0] += a;
                sum[1] += b;
                squares += (b - a).pow(2);
            }
            let margin = match (kind, component) {
                (0..=6, 0) => margins[0],
                (7..=16, 0) => margins[1],
                _ => margins[2],
            };
            comparison.vetoes[kind][component] = sum[1] + count * (margin as i128) < sum[0];
            if kind < 17 && component == 0 {
                let (weight, scale) = if kind < 7 { (1000, 2048) } else { (2048, 1000) };
                totals[0] += sum[0] * scale;
                totals[1] += sum[1] * scale;
                let v = (count * squares - (sum[1] - sum[0]).pow(2)) as u128;
                variance += v.div_ceil(((count - 1) * weight * weight) as u128);
            }
        }
        offset = end;
    }
    let [before, after] = totals;
    comparison.delta = (rn(after, 2048000)? - rn(before, 2048000)?) as i64;
    let root = variance.isqrt();
    let se = root + u128::from(root * root != variance);
    comparison.se = se as u64;
    let threshold = parameter(6, "Floor")? + parameter(6, "ZScore")? * se;
    comparison.quality_pass =
        u128::try_from(comparison.delta).is_ok_and(|delta| delta >= threshold);
    Ok(comparison)
}
