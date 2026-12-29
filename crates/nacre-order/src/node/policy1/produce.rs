//! Private producer output for a selected v7 edit prefix.

use std::{
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
};

use nacre_codec::{Hasher, List, MerkleFrontier, VarU64};
use nacre_rules::{capacity::POSITION_COST, outcome::Schedule};
use nacre_scorer::allowance::{Cancellation, Phase, Placement};
use nacre_store::PinnedVersion;

use crate::{
    BlockVersion, ComparisonShape,
    outcome_settlement::{Claim, ComparisonBinding, PairedStatistics, Statistic},
};

use super::{
    super::{
        Failure, Result, Rules, Tokenizer,
        capacity::{self, Category, MemoryAllowance},
        items, require,
        scoring::{self, DrawJob, DrawJobs, Endpoint, Job},
    },
    admit,
    causal::CausalReplay,
    columns::ComparisonColumns,
    history::{GeneratedJobs, generated_scratch, history_failure},
    limits,
    panel_memory::ScoreReservation,
    row::RowLayout,
    stats::Accumulator,
};
use nacre_codec::{Encode, Hash, HashContext};

const BUFFER: usize = 8192;

#[cfg(not(windows))]
type Spool = std::fs::File;
#[cfg(windows)]
type Spool = super::super::archive::windows::PinnedStream;

#[cfg(not(windows))]
fn spool(root: &Path) -> io::Result<Spool> {
    use std::{
        fs::{self, OpenOptions},
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = root.join(format!(
            ".nacre-item-stage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = match options.open(&path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            result => result?,
        };
        // The open handle pins the data. A crash or cancellation closes it
        // without leaving a named score or history file to recover.
        fs::remove_file(path)?;
        return Ok(file);
    }
}

/// Windows creates scratch files only in a private directory. The root must
/// already exist, as on Unix; it is opened privately, not created (12 §6).
#[cfg(windows)]
fn spool(root: &Path) -> io::Result<Spool> {
    use super::super::archive::windows::{Directory, absolute_path, scratch};
    scratch(&Directory::open_private(&absolute_path(root)?)?)
}

pub(in crate::node) struct Terms<'a> {
    pub rules: &'a Rules,
    pub source: &'a dyn capacity::Source,
    pub tokenizer: Option<&'a Tokenizer>,
    pub cancellation: &'a Cancellation,
    pub scratch: &'a Path,
    pub parent: Hash,
    pub minimum: u128,
    pub demand: u64,
    pub slots: u64,
    /// The tighter of the landing budget and remaining block budget,
    /// including the work for the selected prefix's charged positions.
    pub score_budget: u128,
    pub positions: u128,
    pub effective: nacre_rules::capacity::Exponents,
    /// A check-trial job's row counter: every column row counts once its
    /// output is emitted (13 §2). Rows and scores are unchanged.
    pub progress: Option<&'a scoring::RowProgress>,
}

/// Only completed, qualifying item bytes are exposed, as a pinned range.
/// The caller joins them to the accepted reveals and prepares the remainder
/// of the block. Each comparison offset is relative to the counted list.
pub(in crate::node) struct Produced {
    pub draw: Hash,
    pub item_count: u64,
    pub root: Hash,
    pub gain: u64,
    pub minimum: u128,
    pub claims: Vec<Claim>,
    pub statistics: Vec<PairedStatistics>,
    pub work: u128,
    comparisons: Vec<ComparisonColumns>,
    items: Spool,
    length: u64,
}

impl Produced {
    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn comparisons(&self) -> &[ComparisonColumns] {
        &self.comparisons
    }

    pub fn copy_items(&mut self, to: &mut impl Write) -> Result<()> {
        self.copy(0..self.length, to)
    }

    pub fn copy_comparison(&mut self, index: usize, to: &mut impl Write) -> Result<()> {
        let comparison = self.comparisons.get(index).ok_or(Failure::NotFound)?;
        self.copy(comparison.start..comparison.end, to)
    }

    fn copy(&mut self, range: Range<u64>, to: &mut impl Write) -> Result<()> {
        let length = range.end - range.start;
        self.items.seek(SeekFrom::Start(range.start))?;
        let copied = io::copy(&mut (&mut self.items).take(length), to)?;
        require(copied == length, "short producer item range")
    }
}

pub(super) enum ComparisonEvent {
    Statistic(Statistic),
    Decided(ComparisonBinding, admit::Decision, items::RowTally),
}

#[cfg(test)]
pub(in crate::node) fn produce<D>(
    jobs: &DrawJobs<D>,
    models: &[PinnedVersion],
    terms: &Terms<'_>,
    mut observe: impl FnMut(u64, Statistic),
) -> Result<Option<Produced>> {
    produce_with_decisions(jobs, models, terms, |comparison, event| {
        if let ComparisonEvent::Statistic(statistic) = event {
            observe(comparison, statistic);
        }
    })
}

/// Produce the columns of the exact selected prefix. The observer sees the
/// complete measurement and the admission decision even when it refuses.
pub(super) fn produce_with_decisions<D>(
    jobs: &DrawJobs<D>,
    models: &[PinnedVersion],
    terms: &Terms<'_>,
    observe: impl FnMut(u64, ComparisonEvent),
) -> Result<Option<Produced>> {
    produce_inner(jobs, models, terms, observe).map_err(|error| match error {
        Failure::Io(error)
            if matches!(
                error.kind(),
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
            ) =>
        {
            Failure::Pending
        }
        other => other,
    })
}

fn produce_inner<D>(
    jobs: &DrawJobs<D>,
    models: &[PinnedVersion],
    terms: &Terms<'_>,
    mut observe: impl FnMut(u64, ComparisonEvent),
) -> Result<Option<Produced>> {
    if models.len() <= 1 {
        return Ok(None);
    }
    let schedule = jobs
        .draw()
        .schedule()
        .ok_or(Failure::Invalid("producer requires Draw 2"))?;
    let draw = jobs.draw().hash();
    let first = &models[0];
    let size = |model: &PinnedVersion| model.manifest().stats().parameters;
    require(
        first.manifest().model_hash() == terms.parent
            && terms.minimum > 0
            && terms.minimum <= size(first)
            && terms.demand > 0,
        "producer parent or minimum",
    )?;
    let pair_count = models.len() - 1;
    let pairs = pair_count as u64;
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(schedule), pairs)?;
    if pairs > terms.slots {
        return Ok(None);
    }
    terms.cancellation.check(Phase::Setup, Placement::Cpu)?;
    let Some(work) = production_work(jobs, models, terms, schedule)? else {
        return Ok(None);
    };

    let memory = MemoryAllowance::sample(terms.source)?;
    memory.check(capacity::report_workspace() + 32 * nacre_exam::DRAW_ROWS as u128)?;
    let max_history = schedule
        .bands()
        .iter()
        .map(|band| band.output_ids())
        .max()
        .unwrap_or(64)
        .max(64);
    let ordinals: Vec<_> = jobs
        .draw()
        .items()
        .iter()
        .map(|item| item.ordinal)
        .collect();
    let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals)?;
    let (_, pair_bytes) = layout.pair_bounds();
    let count = VarU64(shape.item_count()).encode_to_vec();
    let disk_bytes = pair_bytes * u128::from(pairs) + count.len() as u128;
    // Both the native file cursor and the Windows pinned stream use signed
    // offsets. This bound is local to the scratch file.
    i64::try_from(disk_bytes).map_err(|_| Failure::StagingCapacity("producer item spool bytes"))?;

    let mut plan = capacity::Plan::default();
    plan.writes(terms.scratch, Category::Staging, disk_bytes)?;
    plan.writes_repeated(
        terms.scratch,
        Category::Staging,
        pair_bytes,
        1 + u128::from(pairs > 1),
    )?;
    // Bound a row and both histories, two column buffers, the item buffer,
    // a per-band accumulator and the metadata of the already selected prefix.
    let metadata_per_pair =
        size_of::<ComparisonColumns>() + size_of::<PairedStatistics>() + size_of::<Claim>();
    let workspace = capacity::report_workspace()
        + 3 * BUFFER as u128
        + 32 * max_history as u128
        + 32 * nacre_exam::DRAW_ROWS as u128
        + 256 * schedule.bands().len() as u128
        + metadata_per_pair as u128 * u128::from(pairs);
    plan.category(Category::Staging).additional_memory = workspace;
    plan.report_with_memory(terms.source, memory.remaining())?
        .admit()?;
    let memory = memory.reserve_scoring(ScoreReservation::ProducerRows, workspace)?;
    // Validate one recipe per band to size its scratch without expanding any
    // tasks. Every member of a band has the same parser and work limits.
    let generated = GeneratedJobs {
        seed: jobs.draw().seed(),
        schedule,
    };
    let mut job_scratch = 0;
    for band in schedule.bands() {
        let job = nacre_exam::families::Job::validate(
            &generated,
            band.first(),
            nacre_exam::families::GENERATED_KIND,
            0,
        )
        .map_err(history_failure)?;
        job_scratch = job_scratch.max(generated_scratch(&job));
    }
    for job in jobs.jobs() {
        if let Job::Generation(guard, _) = job {
            job_scratch = job_scratch.max(guard.evaluation_scratch_bytes(8192) + 64 * 4);
        }
    }
    let with_job = memory.reserve_scoring(ScoreReservation::ProducerJob, job_scratch)?;
    for model in models {
        let (resident, scratch) = scoring::endpoint_memory(model.manifest(), true)?;
        with_job.check(resident + scratch)?;
    }
    let runner = Runner {
        schedule,
        seed: jobs.draw().seed(),
        terms,
        memory,
    };
    let allocation = |_| nacre_codec::Error::AllocationFailed;
    let mut comparisons = Vec::new();
    let mut statistics = Vec::new();
    let mut claims = Vec::new();
    comparisons
        .try_reserve_exact(pair_count)
        .map_err(allocation)?;
    statistics
        .try_reserve_exact(pair_count)
        .map_err(allocation)?;
    claims.try_reserve_exact(pair_count).map_err(allocation)?;

    if let Some(progress) = terms.progress {
        progress.expect(jobs.positions().count().saturating_mul(models.len()));
    }
    let mut baseline = BufWriter::with_capacity(BUFFER, spool(terms.scratch)?);
    runner.score_column(jobs, first, |_, score, ids| {
        write_endpoint(&mut baseline, &score, &ids)
    })?;
    baseline.flush()?;
    let mut baseline = baseline.into_parts().0;

    let mut output = BufWriter::with_capacity(BUFFER, spool(terms.scratch)?);
    output.write_all(&count)?;
    let mut length = count.len() as u64;
    let mut frontier = MerkleFrontier::new();
    let mut minimum = terms.minimum;
    let mut gain = 0u64;
    let mut raw = Vec::with_capacity(43 + 8 * max_history);

    for (index, models) in models.windows(2).enumerate() {
        let [before, after] = models else {
            unreachable!()
        };
        let comparison = index as u64 + 1;
        let binding = ComparisonBinding {
            draw,
            before: before.manifest().model_hash(),
            after: after.manifest().model_hash(),
        };
        let mut result = Hasher::new(HashContext::ExamResult);
        result.update(&3u16.to_le_bytes());
        result.update(&draw);
        result.update(&binding.before);
        result.update(&binding.after);
        let mut endpoints =
            [binding.before, binding.after].map(|model| scores(draw, model, schedule.rows()));
        let mut accumulator = Accumulator::new(Some(schedule), comparison);
        let start = length;
        baseline.rewind()?;
        let mut reader = BufReader::with_capacity(BUFFER, &mut baseline);
        let mut successor = (comparison < pairs)
            .then(|| spool(terms.scratch).map(|file| BufWriter::with_capacity(BUFFER, file)))
            .transpose()?;
        runner.score_column(jobs, after, |job, after, right| {
            let (before, left) = read_endpoint(&mut reader, max_history)?;
            let values = [
                (before.value, before.checks.as_slice()),
                (after.value, after.checks.as_slice()),
            ];
            accumulator.push_row(comparison, job.position, job.kind, job.ordinal, values)?;
            raw.clear();
            layout.write_row(&mut raw, comparison, job.position, values, [&left, &right])?;
            let row = layout.read_exact_row(&raw, comparison, job.position)?;
            for (endpoint, score) in endpoints.iter_mut().zip(row.scores) {
                endpoint.update(score.raw);
            }
            let mut item = result.clone();
            item.update(&raw);
            frontier.push(&item.finalize())?;
            output.write_all(&raw)?;
            length += raw.len() as u64;
            if let Some(writer) = &mut successor {
                write_endpoint(writer, &after, &right)?;
            }
            Ok(())
        })?;
        require(reader.read(&mut [0])? == 0, "producer column tail")?;
        let tally = accumulator.tally();
        let stats = accumulator.finish(binding, &terms.rules.order, |stat| {
            observe(comparison, ComparisonEvent::Statistic(stat));
        })?;
        terms.cancellation.check(Phase::Forward, Placement::Cpu)?;
        let Some((claim, next_minimum)) = items::pair::active_claim(
            &stats,
            [size(before), size(after)],
            minimum,
            &terms.rules.order,
            |decision| {
                observe(
                    comparison,
                    ComparisonEvent::Decided(binding, decision, tally),
                )
            },
        )?
        else {
            return Ok(None);
        };
        minimum = next_minimum;
        gain = gain
            .checked_add(claim.gain)
            .ok_or(Failure::Invalid("producer gain range"))?;
        claims.push(claim);
        statistics.push(stats);
        let [before_scores, after_scores] = endpoints.map(|hasher| hasher.finalize());
        comparisons.push(ComparisonColumns {
            comparison,
            start,
            end: length,
            before: binding.before,
            after: binding.after,
            before_scores,
            after_scores,
        });
        if let Some(mut writer) = successor {
            writer.flush()?;
            baseline = writer.into_parts().0;
        }
    }

    terms
        .cancellation
        .check(Phase::Completion, Placement::Cpu)?;
    if gain < terms.demand {
        return Ok(None);
    }
    shape.check_counts(frontier.count(), frontier.count())?;
    output.flush()?;
    terms
        .cancellation
        .check(Phase::Completion, Placement::Cpu)?;
    let (items, _) = output.into_parts();
    Ok(Some(Produced {
        draw,
        item_count: shape.item_count(),
        root: frontier.root(),
        gain,
        minimum,
        claims,
        statistics,
        comparisons,
        work,
        items,
        length,
    }))
}

fn production_work<D>(
    jobs: &DrawJobs<D>,
    models: &[PinnedVersion],
    terms: &Terms<'_>,
    schedule: &Schedule,
) -> Result<Option<u128>> {
    let overflow = Failure::Invalid("producer score work overflow");
    let mut work = terms.positions.checked_mul(POSITION_COST).ok_or(overflow)?;
    for model in models {
        let model = model.manifest();
        let stored = items::cost(model, jobs.jobs())?;
        let generated =
            limits::outcome_work(terms.rules, schedule, model.config(), terms.effective)?;
        work = work
            .checked_add(stored)
            .and_then(|work| work.checked_add(generated))
            .ok_or(Failure::Invalid("producer score work overflow"))?;
    }
    Ok((work <= terms.score_budget).then_some(work))
}

fn scores(draw: Hash, model: Hash, rows: u64) -> Hasher {
    let mut hash = Hasher::new(HashContext::ExamScores);
    hash.update(&2u16.to_le_bytes());
    hash.update(&draw);
    hash.update(&model);
    hash.update(&VarU64(rows).encode_to_vec());
    hash
}

struct Runner<'a> {
    schedule: &'a Schedule,
    seed: Hash,
    terms: &'a Terms<'a>,
    memory: MemoryAllowance,
}

impl Runner<'_> {
    fn score_column<D>(
        &self,
        jobs: &DrawJobs<D>,
        model: &PinnedVersion,
        mut emit: impl FnMut(DrawJob<'_>, super::super::body::Score, Vec<u32>) -> Result<()>,
    ) -> Result<()> {
        use super::super::body::Score;

        self.terms
            .cancellation
            .check(Phase::Setup, Placement::Cpu)?;
        let (resident, scratch) = scoring::endpoint_memory(model.manifest(), true)?;
        let memory = self
            .memory
            .reserve_scoring(ScoreReservation::ProducerBackend, resident + scratch)?;
        let endpoint = Endpoint::load_endpoint(model.store(), model.manifest(), false)?;
        let causal = CausalReplay::new(self.schedule, self.seed, self.terms.tokenizer, memory);
        for job in jobs.positions() {
            self.terms
                .cancellation
                .check(Phase::Forward, Placement::Cpu)?;
            let (score, ids) = if let Some(stored) = job.stored {
                stored.run_with_history(&endpoint, job.kind, self.terms.tokenizer)?
            } else {
                let outcome = causal.generate(job.position, job.ordinal, &endpoint)?;
                (
                    Score {
                        value: outcome.value,
                        checks: List::new(Vec::new())?,
                    },
                    outcome.ids,
                )
            };
            emit(job, score, ids)?;
            scoring::count(self.terms.progress, 1);
        }
        Ok(())
    }
}

/// One private endpoint record. The history length here is an internal u16;
/// the public row codec writes the minimal NBE count for each side.
fn write_endpoint(
    sink: &mut impl Write,
    score: &super::super::body::Score,
    ids: &[u32],
) -> Result<()> {
    sink.write_all(&score.value.to_le_bytes())?;
    sink.write_all(&[score.checks.as_slice().len() as u8])?;
    for check in score.checks.as_slice() {
        sink.write_all(&check.to_le_bytes())?;
    }
    let count =
        u16::try_from(ids.len()).map_err(|_| Failure::Invalid("producer history length"))?;
    sink.write_all(&count.to_le_bytes())?;
    for id in ids {
        sink.write_all(&id.to_le_bytes())?;
    }
    Ok(())
}

fn read_endpoint(
    source: &mut impl Read,
    max_history: usize,
) -> Result<(super::super::body::Score, Vec<u32>)> {
    use super::super::body::Score;

    fn read<const N: usize>(source: &mut impl Read) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        source.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    let value = u64::from_le_bytes(read(source)?);
    let [checks] = read(source)?;
    require(checks <= 2, "producer score checks")?;
    let checks = (0..checks)
        .map(|_| read(source).map(u64::from_le_bytes))
        .collect::<io::Result<Vec<_>>>()?;
    let count = usize::from(u16::from_le_bytes(read(source)?));
    require(count <= max_history, "producer history length")?;
    let ids = (0..count)
        .map(|_| read(source).map(u32::from_le_bytes))
        .collect::<io::Result<Vec<_>>>()?;
    Ok((
        Score {
            value,
            checks: List::new(checks)?,
        },
        ids,
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    struct Root(std::path::PathBuf);

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The producer's spool opens its root privately and keeps concurrent
    /// unnamed files apart. Windows requires a private spool directory.
    #[test]
    fn windows_producer_spools_in_a_private_scratch_directory() {
        use super::super::super::archive::windows::private_spool_dir;

        let root = Root(private_spool_dir(&std::env::temp_dir()).unwrap());
        let mut first = spool(&root.0).unwrap();
        let mut second = spool(&root.0).unwrap();
        first.write_all(b"baseline columns").unwrap();
        second.write_all(b"child").unwrap();
        for (file, expected) in [
            (&mut first, &b"baseline columns"[..]),
            (&mut second, b"child"),
        ] {
            file.seek(SeekFrom::Start(0)).unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
        }
    }
}
