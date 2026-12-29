//! Separate final-cut loss observations on a custodian's locked long set.

use std::{collections::BTreeSet, mem::size_of, num::NonZeroUsize, time::Duration};

use nacre_codec::{Decode, Hash};
use nacre_exam::{CatalogSource, Document, DrawKey, LossWindow, ObjectKey, ObjectKind, pick};
use nacre_host::{Budget, Request, Reservation};
use nacre_scorer::{
    Sequence, T,
    cost::{WorkCost, WorkItem},
};

use super::{
    Allowance, EndpointId, Error, Result, RowObjects, RowSource, Usage, checked_bytes, require,
    reserve, temporary,
};

pub(crate) const FAMILIES: usize = 60;
pub(crate) const TARGETS: u32 = 128;
const KIND: u8 = 6;
const MAX_IDS: u32 = (2 * T) as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Slice {
    Document,
    Retrieval,
    ToolTranscript,
}

/// Authenticated by the custodian and split reviewer. Project identity comes
/// from the reviewed inventory, since the wire Document has no project field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Member {
    pub(crate) family: Hash,
    pub(crate) project: Hash,
    pub(crate) document: Hash,
    pub(crate) ids: u32,
    pub(crate) start: u32,
    pub(crate) slice: Slice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope {
    pub(crate) run: Hash,
    /// Identity of the final long opening.
    pub(crate) inventory: Hash,
    /// The separately locked catalog ID in the 05 DrawKey.
    pub(crate) catalog: Hash,
    pub(crate) seed: Hash,
    /// Number of context IDs immediately preceding the common 128 targets.
    pub(crate) short_context: u32,
}

pub(crate) struct LockedSet<'a> {
    pub(crate) scope: Scope,
    /// Final long catalog members in its locked draw order.
    pub(crate) ordered: &'a [Member],
}

pub(crate) struct ReleasedSet<'a> {
    /// The authenticated identity of the opened final long inventory.
    pub(crate) inventory: Hash,
    pub(crate) ordered: &'a [Member],
}

pub(crate) struct Exclusions<'a> {
    pub(crate) families: &'a BTreeSet<Hash>,
    pub(crate) projects: &'a BTreeSet<Hash>,
    pub(crate) documents: &'a BTreeSet<Hash>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Costs {
    pub(crate) work: u128,
    pub(crate) cache_bytes: usize,
    pub(crate) reserved_bytes: usize,
    pub(crate) indexed_rows: usize,
    pub(crate) indexing: Duration,
    pub(crate) elapsed: Duration,
}

/// One cumulative attempt. Supply a monotonic reading relative to the cold
/// attempt start, for example a closure over Instant::elapsed.
pub(crate) struct Attempt<'a> {
    allowance: Allowance,
    host: &'a Budget,
    clock: &'a dyn Fn() -> Duration,
    elapsed_limit: Duration,
    costs: Costs,
    row_usage: Usage,
}

#[derive(Debug)]
pub(crate) struct Outcome<T> {
    pub(crate) result: Result<T>,
    pub(crate) costs: Costs,
}

impl<'a> Attempt<'a> {
    pub(crate) fn new(
        allowance: Allowance,
        host: &'a Budget,
        elapsed_limit: Duration,
        clock: &'a dyn Fn() -> Duration,
    ) -> Self {
        Self {
            allowance,
            host,
            clock,
            elapsed_limit,
            costs: Costs::default(),
            row_usage: Usage {
                work: 0,
                row_cache_bytes: 0,
                temporary_bytes: 0,
                checkpoint_bytes: 0,
            },
        }
    }

    fn tick(&mut self) -> Result<()> {
        let elapsed = (self.clock)();
        require(elapsed >= self.costs.elapsed, "long clock moved backwards")?;
        self.costs.elapsed = elapsed;
        if elapsed > self.elapsed_limit {
            return Err(Error::Limit("long elapsed"));
        }
        Ok(())
    }

    fn finish<T>(&mut self, result: Result<T>) -> Outcome<T> {
        let time = self.tick();
        self.costs.cache_bytes = self.row_usage.row_cache_bytes;
        Outcome {
            result: result.and_then(|value| time.map(|()| value)),
            costs: self.costs,
        }
    }

    fn memory(&mut self, bytes: usize) -> Result<Reservation> {
        self.tick()?;
        temporary(self.allowance.temporary, bytes)?;
        let grant = self
            .host
            .try_reserve(&Request {
                fixed_bytes: u64::try_from(bytes).map_err(|_| Error::Limit("long memory"))?,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .map_err(Error::Journal)?
            .ok_or(Error::Limit("long host capacity"))?;
        self.costs.reserved_bytes = self.costs.reserved_bytes.max(bytes);
        Ok(grant)
    }

    fn account_indexing(&mut self, began: Duration) -> Result<()> {
        let time = self.tick();
        let elapsed = self
            .costs
            .elapsed
            .checked_sub(began)
            .ok_or(Error::Invalid("long clock"))?;
        self.costs.indexing = self
            .costs
            .indexing
            .checked_add(elapsed)
            .ok_or(Error::Limit("long indexing time"))?;
        time
    }

    pub(crate) fn reopen<'r>(
        &mut self,
        lock: LockedSet<'r>,
        released: ReleasedSet<'_>,
        excluded: Exclusions<'_>,
    ) -> Outcome<Index<'r>> {
        let result = self.index(lock, released, excluded);
        self.finish(result)
    }

    fn index<'r>(
        &mut self,
        lock: LockedSet<'r>,
        released: ReleasedSet<'_>,
        excluded: Exclusions<'_>,
    ) -> Result<Index<'r>> {
        self.tick()?;
        let began = self.costs.elapsed;
        let result = self.check_index(&lock, released, excluded);
        let time = self.account_indexing(began);
        result.and(time)?;
        Ok(Index { lock })
    }

    fn check_index(
        &mut self,
        lock: &LockedSet<'_>,
        released: ReleasedSet<'_>,
        excluded: Exclusions<'_>,
    ) -> Result<()> {
        require(
            released.inventory == lock.scope.inventory,
            "long inventory changed",
        )?;
        let released = released.ordered;
        require(
            lock.ordered.len() == FAMILIES && released.len() == FAMILIES,
            "long family count",
        )?;
        require(
            [lock.scope.run, lock.scope.inventory, lock.scope.catalog]
                .iter()
                .all(|id| *id != [0; 32]),
            "long opening identity",
        )?;
        let short = lock
            .scope
            .short_context
            .checked_add(TARGETS)
            .ok_or(Error::Limit("long short context"))?;
        require(
            lock.scope.short_context > 0 && short < T as u32,
            "long short context",
        )?;
        let count = released.len();
        let _memory = self.memory(index_bytes(count)?)?;
        let mut ids = reserve(count, "long index allocation")?;
        for (position, (&expected, &actual)) in lock.ordered.iter().zip(released).enumerate() {
            self.tick()?;
            require(actual.project == expected.project, "long project changed")?;
            require(actual == expected, "long roster order or member changed")?;
            require(
                [actual.family, actual.project, actual.document]
                    .iter()
                    .all(|id| *id != [0; 32]),
                "missing long member identity",
            )?;
            require(
                !excluded.families.contains(&actual.family)
                    && !excluded.projects.contains(&actual.project)
                    && !excluded.documents.contains(&actual.document),
                "overlap with an excluded audit input",
            )?;
            reproduce(lock.scope, position, actual, T as u32)?;
            self.costs.indexed_rows = self
                .costs
                .indexed_rows
                .checked_add(1)
                .ok_or(Error::Limit("long row index"))?;
        }
        for (select, reason) in [
            (
                (|row: &Member| row.family) as fn(&Member) -> Hash,
                "duplicate long family",
            ),
            (|row| row.project, "duplicate long project"),
            (|row| row.document, "duplicate long document"),
        ] {
            self.tick()?;
            ids.clear();
            ids.extend(released.iter().map(select));
            ids.sort_unstable();
            require(ids.windows(2).all(|pair| pair[0] != pair[1]), reason)?;
        }
        Ok(())
    }
}

pub(crate) fn index_bytes(count: usize) -> Result<usize> {
    checked_bytes(count, size_of::<Hash>())
}

pub(crate) struct Index<'a> {
    lock: LockedSet<'a>,
}

impl Index<'_> {
    pub(crate) fn row(&self, position: usize) -> Result<IndexedRow> {
        let member = self
            .lock
            .ordered
            .get(position)
            .ok_or(Error::Invalid("long row index"))?;
        reproduce(self.lock.scope, position, *member, T as u32)
    }
}

/// Checked arithmetic used by both production indexing and short context jobs.
pub(crate) fn span(total: u32, length: u32, start: u32, targets: u32) -> Result<LossWindow> {
    require(total <= MAX_IDS && total >= length, "long document length")?;
    require(
        targets == TARGETS && length > targets && length <= T as u32,
        "long target count or context length",
    )?;
    let end = start
        .checked_add(length)
        .ok_or(Error::Limit("long window end"))?;
    require(end <= total, "long start outside document")?;
    Ok(LossWindow {
        document: [0; 32],
        document_ids: total,
        start,
        length,
        first: length - targets,
    })
}

pub(crate) fn ordinal(position: usize) -> Result<u32> {
    let i = u32::try_from(position).map_err(|_| Error::Limit("long position"))?;
    require(i < FAMILIES as u32, "long position")?;
    Ok(i)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IndexedRow {
    scope: Scope,
    position: u32,
    member: Member,
    window: LossWindow,
}

pub(crate) fn reproduce(
    scope: Scope,
    position: usize,
    member: Member,
    length: u32,
) -> Result<IndexedRow> {
    let i = ordinal(position)?;
    let mut window = span(member.ids, length, member.start, TARGETS)?;
    let key = DrawKey {
        seed: scope.seed,
        pool: scope.catalog,
        purpose: 1,
        kind: KIND,
        i,
    };
    let choices = u64::from(member.ids - length) + 1;
    require(
        pick(key.hash(), choices)? == member.start,
        "long start differs from draw",
    )?;
    window.document = member.document;
    Ok(IndexedRow {
        scope,
        position: i,
        member,
        window,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Context {
    Selected,
    Shorter,
}

impl IndexedRow {
    pub(crate) fn window(self) -> LossWindow {
        self.window
    }

    pub(crate) fn context(self, context: Context) -> Result<LossWindow> {
        if context == Context::Selected {
            return Ok(self.window);
        }
        let length = self
            .scope
            .short_context
            .checked_add(TARGETS)
            .ok_or(Error::Limit("long short context"))?;
        let trim = self
            .window
            .length
            .checked_sub(length)
            .filter(|&trim| trim > 0)
            .ok_or(Error::Invalid("long short context"))?;
        let start = self
            .window
            .start
            .checked_add(trim)
            .ok_or(Error::Limit("long short start"))?;
        Ok(LossWindow {
            document: self.window.document,
            ..span(self.window.document_ids, length, start, TARGETS)?
        })
    }
}

/// The checked endpoint adapter owns the model load and declares its live
/// workspace. During loss it must honor the supplied deadline check between
/// bounded chunks, including while building causal context.
pub(crate) trait Endpoint {
    fn id(&self) -> EndpointId;
    fn loss(&mut self, job: &Sequence, check_time: &mut dyn FnMut() -> Result<()>) -> Result<u64>;
}

#[derive(Clone, Copy)]
pub(crate) struct Scoring {
    pub(crate) work: WorkCost,
    pub(crate) workspace_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PathScore {
    row: IndexedRow,
    endpoint: EndpointId,
    context: Context,
    loss: u64,
    elapsed: Duration,
    indexing: Duration,
    work: u128,
    cache_bytes: usize,
}

/// The row loader can have the raw wire, decoded document and input copy
/// alive together. Once it returns, only scorer input is retained.
pub(crate) fn path_bytes(raw: usize, workspace: usize, length: usize) -> Result<usize> {
    let transfer = checked_bytes(raw, 3)?;
    let scoring = checked_bytes(length, size_of::<u32>())?
        .checked_add(workspace)
        .ok_or(Error::Limit("long memory"))?;
    Ok(transfer.max(scoring))
}

impl Attempt<'_> {
    pub(crate) fn score(
        &mut self,
        row: IndexedRow,
        context: Context,
        source: &mut impl RowObjects,
        endpoint: &mut impl Endpoint,
        scoring: Scoring,
    ) -> Outcome<PathScore> {
        let result = self.score_path(row, context, source, endpoint, scoring);
        self.finish(result)
    }

    fn score_path(
        &mut self,
        row: IndexedRow,
        context: Context,
        source: &mut impl RowObjects,
        endpoint: &mut impl Endpoint,
        scoring: Scoring,
    ) -> Result<PathScore> {
        self.tick()?;
        let began = self.costs.elapsed;
        let model = endpoint.id();
        require(
            model.arm != [0; 32] && model.model != [0; 32] && model.checkpoint < 3,
            "long endpoint binding",
        )?;
        let window = row.context(context)?;
        let length = window.length as usize;
        let work = scoring.work.item(WorkItem::Loss { length })?;
        let next_work = admit_work(self.costs.work, work, self.allowance.work)?;
        let old_index = self.costs.indexing;
        let prepared = self.prepare(source, window, scoring.workspace_bytes);
        let indexed = self.account_indexing(began);
        let (sequence, _memory, raw) = prepared?;
        indexed?;
        self.costs.work = next_work;
        let loss = endpoint.loss(&sequence, &mut || self.tick());
        let time = self.tick();
        let loss = loss?;
        time?;
        require(
            endpoint.id() == model,
            "long endpoint changed during scoring",
        )?;
        Ok(PathScore {
            row,
            endpoint: model,
            context,
            loss,
            indexing: self.costs.indexing - old_index,
            elapsed: self.costs.elapsed - began,
            work,
            cache_bytes: raw,
        })
    }

    fn prepare(
        &mut self,
        source: &mut impl RowObjects,
        window: LossWindow,
        workspace_bytes: usize,
    ) -> Result<(Sequence, Reservation, usize)> {
        let key = ObjectKey::new(ObjectKind::Document, window.document);
        let raw = source
            .object_bytes(key)?
            .ok_or(nacre_exam::Error::Missing(key))?;
        if raw == 0 || raw > key.kind.max_bytes() {
            return Err(nacre_exam::Error::WrongCopy(key).into());
        }
        if raw > self.allowance.row_cache_bytes {
            return Err(Error::Limit("row cache bytes"));
        }
        let memory = self.memory(path_bytes(raw, workspace_bytes, window.length as usize)?)?;
        let cache_allowance = Allowance {
            row_cache_bytes: raw,
            ..self.allowance
        };
        let row_source = RowSource {
            allowance: cache_allowance,
            source,
            usage: &mut self.row_usage,
            resident: 0,
        };
        let sequence = load_sequence(row_source, key, window, raw)?;
        Ok((sequence, memory, raw))
    }
}

pub(crate) fn admit_work(used: u128, demand: u128, allowance: u128) -> Result<u128> {
    used.checked_add(demand)
        .filter(|&next| next <= allowance)
        .ok_or(Error::Limit("long work"))
}

fn load_sequence(
    mut source: impl CatalogSource,
    key: ObjectKey,
    window: LossWindow,
    expected_bytes: usize,
) -> Result<Sequence> {
    let raw = source
        .fetch(key, key.kind.max_bytes())?
        .ok_or(nacre_exam::Error::Missing(key))?;
    if raw.len() != expected_bytes || ObjectKey::from_wire(key.kind, &raw) != key {
        return Err(nacre_exam::Error::WrongCopy(key).into());
    }
    let document = Document::decode_exact(&raw).map_err(nacre_exam::Error::Codec)?;
    let ids = document.tokens.as_slice();
    require(
        ids.len() == window.document_ids as usize,
        "long document length differs from lock",
    )?;
    let end = window
        .start
        .checked_add(window.length)
        .ok_or(Error::Limit("long window end"))?;
    let slice = ids
        .get(window.start as usize..end as usize)
        .ok_or(Error::Invalid("missing long tail"))?;
    let mut job = Sequence {
        ids: reserve(slice.len(), "long sequence allocation")?,
        first: window.first,
    };
    job.ids.extend_from_slice(slice);
    job.validate()?;
    Ok(job)
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Comparison {
    pub(crate) slice: Slice,
    pub(crate) family: Hash,
    pub(crate) selected_length: u32,
    pub(crate) before: EndpointId,
    pub(crate) after: EndpointId,
    pub(crate) selected_loss_change: i128,
    pub(crate) shorter_loss_change: i128,
}

pub(crate) fn compare(
    [before, before_short]: [PathScore; 2],
    [after, after_short]: [PathScore; 2],
) -> Result<Comparison> {
    require(
        before.row == before_short.row
            && before.row == after.row
            && before.row == after_short.row
            && before.endpoint == before_short.endpoint
            && after.endpoint == after_short.endpoint
            && before.endpoint.arm == after.endpoint.arm
            && before.endpoint.checkpoint < after.endpoint.checkpoint
            && before.context == Context::Selected
            && after.context == Context::Selected
            && before_short.context == Context::Shorter
            && after_short.context == Context::Shorter,
        "long paired rows or endpoints differ",
    )?;
    Ok(Comparison {
        slice: before.row.member.slice,
        family: before.row.member.family,
        selected_length: before.row.window.length,
        before: before.endpoint,
        after: after.endpoint,
        selected_loss_change: i128::from(before.loss) - i128::from(after.loss),
        shorter_loss_change: i128::from(before_short.loss) - i128::from(after_short.loss),
    })
}

/// The host observer must measure peak resident memory during the same cold,
/// completed path as the score. Logical row memory cannot stand in for RSS.
pub(crate) struct ColdSample {
    pub(crate) first_path: PathScore,
    pub(crate) peak_resident_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Estimate {
    pub(crate) endpoint: EndpointId,
    pub(crate) paths: usize,
    pub(crate) peak_resident_bytes: u64,
    pub(crate) cache_bytes_for_sample: usize,
    pub(crate) work: u128,
    pub(crate) elapsed: Duration,
    pub(crate) indexing: Duration,
}

impl Index<'_> {
    /// Serial planning estimate for other T paths on the same cold host and
    /// endpoint. Each actual path still checks its own resource demands.
    pub(crate) fn estimate_remaining(&self, sample: Option<ColdSample>) -> Result<Estimate> {
        let sample = sample.ok_or(Error::Invalid("full-context path not measured"))?;
        let path = sample.first_path;
        require(
            path.row == self.row(0)?
                && path.context == Context::Selected
                && sample.peak_resident_bytes != 0
                && !path.indexing.is_zero()
                && path.elapsed >= path.indexing
                && path.work != 0,
            "full-context path not measured",
        )?;
        let paths = self.lock.ordered.len() - 1;
        Ok(Estimate {
            endpoint: path.endpoint,
            paths,
            peak_resident_bytes: sample.peak_resident_bytes,
            cache_bytes_for_sample: path.cache_bytes,
            work: path
                .work
                .checked_mul(paths as u128)
                .ok_or(Error::Limit("long estimated work"))?,
            elapsed: scale_time(path.elapsed, paths)?,
            indexing: scale_time(path.indexing, paths)?,
        })
    }
}

pub(crate) fn scale_time(duration: Duration, paths: usize) -> Result<Duration> {
    u32::try_from(paths)
        .ok()
        .and_then(|count| duration.checked_mul(count))
        .ok_or(Error::Limit("long estimated time"))
}
