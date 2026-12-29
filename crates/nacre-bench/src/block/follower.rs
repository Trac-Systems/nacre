//! Cold, full-check follower samples from an isolated archive. The node checks
//! and publishes blocks. Timings cover complete node calls wherever finer timing
//! boundaries are unavailable.

use std::{
    cell::RefCell,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use nacre_codec::{Encode, Hash, HashContext, merkle_root_iter};
use nacre_exam::{CatalogSource, ExamTrial};
use nacre_order::{
    Rejection, Switch,
    node::{At, Check, Coordinator, Failure, Publication, Select},
};
use nacre_rules::{GenesisBundle, ParameterTable};
use nacre_text::Tokenizer;
use serde_json::{Value, json};

use super::Pin;

pub const TRANSFER_TARGET: Duration = Duration::from_secs(120);
pub const REPLAY_TARGET: Duration = Duration::from_secs(480);

pub(super) fn note_model_use() -> bool {
    static USED: AtomicBool = AtomicBool::new(false);
    USED.swap(true, Ordering::AcqRel)
}

pub fn before_deadline(elapsed: Duration, limit: Duration) -> bool {
    elapsed < limit
}

pub fn within_target(elapsed: Duration, target: Duration) -> bool {
    elapsed <= target
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Admission,
    Transfer,
    Load,
    Assemble,
    CheckAndStage,
    Publish,
    UndoAndPublish,
    Reopen,
    Verify,
}

#[derive(Debug)]
pub enum Error {
    Missing(io::Error),
    WrongCopy(Hash),
    Invalid(Failure),
    OwnerPending(Failure),
    OwnerResource(&'static str),
    OwnerRuntime(Failure),
    Io(io::Error),
    Runtime(crate::Error),
    Resource {
        name: &'static str,
        required: u64,
        available: u64,
    },
    Overflow,
    StaleDestination,
    WarmProcess,
    Unavailable(&'static str),
    Plan(&'static str),
    Receipt(&'static str),
    Interrupted,
    Deadline {
        phase: Phase,
        reached: Option<Box<Error>>,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            Self::Missing(error)
        } else {
            Self::Io(error)
        }
    }
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        match error {
            Failure::Pending | Failure::MissingData | Failure::Unverified | Failure::NotFound => {
                Self::OwnerPending(error)
            }
            Failure::StagingCapacity(name) => Self::OwnerResource(name),
            Failure::Io(error) => Self::from(error),
            Failure::Invalid(_)
            | Failure::Encoding(_)
            | Failure::Mismatch(_)
            | Failure::Ledger(_)
            | Failure::Edit(_)
            | Failure::Exam(_)
            | Failure::Model(_)
            | Failure::Score(_) => Self::Invalid(error),
            _ => Self::OwnerRuntime(error),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug)]
pub struct Interval {
    pub phase: Phase,
    pub calls: u64,
    pub elapsed: Duration,
}

#[derive(Debug)]
pub struct Sample<T> {
    pub elapsed: Duration,
    pub intervals: Vec<Interval>,
    pub result: Result<T>,
}

struct Timer {
    start: Instant,
    limit: Duration,
    target: Duration,
    intervals: Vec<Interval>,
    last: Phase,
}

impl Timer {
    fn new(limit: Duration, target: Duration) -> Self {
        Self {
            start: Instant::now(),
            limit,
            target,
            intervals: Vec::new(),
            last: Phase::Admission,
        }
    }

    fn check<T>(&self, elapsed: Duration, result: Result<T>) -> Result<T> {
        if (before_deadline(elapsed, self.limit) && within_target(elapsed, self.target))
            || matches!(result, Err(Error::Deadline { .. }))
        {
            result
        } else {
            Err(Error::Deadline {
                phase: self.last,
                reached: result.err().map(Box::new),
            })
        }
    }

    fn run<T>(&mut self, phase: Phase, run: impl FnOnce() -> Result<T>) -> Result<T> {
        self.last = phase;
        let start = Instant::now();
        self.check(start.duration_since(self.start), Ok(()))?;
        let result = run();
        let end = Instant::now();
        let elapsed = end.duration_since(start);
        if let Some(interval) = self
            .intervals
            .iter_mut()
            .find(|interval| interval.phase == phase)
        {
            interval.calls += 1;
            interval.elapsed += elapsed;
        } else {
            self.intervals.push(Interval {
                phase,
                calls: 1,
                elapsed,
            });
        }
        self.check(end.duration_since(self.start), result)
    }

    fn finish<T>(self, result: Result<T>) -> Sample<T> {
        let elapsed = self.start.elapsed();
        let result = self.check(elapsed, result);
        Sample {
            elapsed,
            intervals: self.intervals,
            result,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CopyPin {
    pub context: HashContext,
    pub pin: Pin,
}

pub fn copy_path(root: &Path, context: HashContext, id: Hash) -> PathBuf {
    root.join(super::content_name(context.as_str(), id))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CopyAllowance {
    pub transfer_bytes: u64,
    /// Logical bytes and entries in the new copy set.
    pub storage_bytes: u64,
    pub entries: u64,
}

impl CopyAllowance {
    pub fn demand(lengths: impl IntoIterator<Item = u64>) -> Result<Self> {
        lengths
            .into_iter()
            .try_fold(Self::default(), |mut demand, len| {
                demand.transfer_bytes = demand
                    .transfer_bytes
                    .checked_add(len)
                    .ok_or(Error::Overflow)?;
                demand.storage_bytes = demand.transfer_bytes;
                demand.entries = demand.entries.checked_add(1).ok_or(Error::Overflow)?;
                Ok(demand)
            })
    }

    #[cfg(unix)]
    fn check(self, limit: Self) -> Result<()> {
        for (name, required, available) in [
            ("transfer bytes", self.transfer_bytes, limit.transfer_bytes),
            (
                "copy storage bytes",
                self.storage_bytes,
                limit.storage_bytes,
            ),
            ("copy entries", self.entries, limit.entries),
        ] {
            if required > available {
                return Err(Error::Resource {
                    name,
                    required,
                    available,
                });
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
struct CopyDirectory<'a> {
    path: &'a Path,
    installed: bool,
}

#[cfg(unix)]
impl Drop for CopyDirectory<'_> {
    fn drop(&mut self) {
        if !self.installed {
            let _ = fs::remove_dir_all(self.path);
        }
    }
}

/// Spool an exact local transfer into a new private directory. The caller owns
/// its parent exclusively and uses the directory only after a successful return.
/// This measures filesystem transfer on the given host.
pub fn transfer(
    source: &Path,
    destination: &Path,
    objects: &[CopyPin],
    allowance: CopyAllowance,
    timeout: Duration,
) -> (Sample<CopyAllowance>, u64) {
    let mut timer = Timer::new(timeout, TRANSFER_TARGET);
    let mut bytes_read = 0;
    let result = copy_set(
        &mut timer,
        source,
        destination,
        objects,
        allowance,
        &mut bytes_read,
    );
    #[cfg(unix)]
    let sample = {
        let Sample {
            elapsed,
            intervals,
            result,
        } = timer.finish(result);
        let result = result.map(|(mut directory, demand)| {
            directory.installed = true;
            demand
        });
        Sample {
            elapsed,
            intervals,
            result,
        }
    };
    #[cfg(not(unix))]
    let sample = timer.finish(result);
    (sample, bytes_read)
}

#[cfg(unix)]
fn copy_set<'a>(
    timer: &mut Timer,
    source: &Path,
    destination: &'a Path,
    objects: &[CopyPin],
    allowance: CopyAllowance,
    bytes_read: &mut u64,
) -> Result<(CopyDirectory<'a>, CopyAllowance)> {
    use nacre_codec::Hasher;
    use std::{collections::HashSet, io::Write};

    let parent = destination
        .parent()
        .ok_or(Error::Plan("copy destination parent"))?;
    let demand = timer.run(Phase::Admission, || {
        let demand = CopyAllowance::demand(objects.iter().map(|object| object.pin.bytes))?;
        demand.check(allowance)?;
        if objects.is_empty() {
            return Err(Error::Plan("empty transfer"));
        }
        let disk = nacre_store::available_disk_bytes(parent)
            .map_err(|error| Error::Runtime(error.into()))?
            .ok_or(Error::Unavailable("copy storage capacity"))?;
        demand.check(CopyAllowance {
            storage_bytes: allowance
                .storage_bytes
                .min(u64::try_from(disk).unwrap_or(u64::MAX)),
            ..allowance
        })?;
        let mut keys = HashSet::new();
        keys.try_reserve(objects.len())
            .map_err(|error| Error::Runtime(error.into()))?;
        if !objects
            .iter()
            .all(|object| keys.insert((object.context, object.pin.id)))
        {
            return Err(Error::Plan("duplicate transfer pin"));
        }
        Ok(demand)
    })?;
    let (start, limit, target) = (timer.start, timer.limit, timer.target);
    timer.run(Phase::Transfer, || {
        create_fresh(destination)?;
        let directory = CopyDirectory {
            path: destination,
            installed: false,
        };
        let mut buffer = [0; 8192];
        for object in objects {
            let CopyPin { context, pin } = *object;
            let mut input = open_copy(&copy_path(source, context, pin.id))?;
            if input.metadata()?.len() != pin.bytes {
                return Err(Error::WrongCopy(pin.id));
            }
            let mut digest = Hasher::new(context);
            let mut output = File::create_new(copy_path(destination, context, pin.id))?;
            let mut left = pin.bytes;
            while left != 0 {
                let elapsed = start.elapsed();
                if !before_deadline(elapsed, limit) || !within_target(elapsed, target) {
                    return Err(Error::Deadline {
                        phase: Phase::Transfer,
                        reached: None,
                    });
                }
                let request = left.min(buffer.len() as u64) as usize;
                let count = input.read(&mut buffer[..request])?;
                if count == 0 {
                    return Err(Error::WrongCopy(pin.id));
                }
                *bytes_read += count as u64;
                left -= count as u64;
                digest.update(&buffer[..count]);
                output.write_all(&buffer[..count])?;
            }
            let extra = input.read(&mut buffer[..1])?;
            *bytes_read = bytes_read
                .checked_add(extra as u64)
                .ok_or(Error::Overflow)?;
            if extra != 0 || digest.finalize() != pin.id {
                return Err(Error::WrongCopy(pin.id));
            }
            output.sync_all()?;
        }
        File::open(destination)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok((directory, demand))
    })
}

#[cfg(not(unix))]
fn copy_set(
    _timer: &mut Timer,
    _source: &Path,
    _destination: &Path,
    _objects: &[CopyPin],
    _allowance: CopyAllowance,
    _bytes_read: &mut u64,
) -> Result<CopyAllowance> {
    Err(Error::Unavailable("Unix directory sync for local transfer"))
}

fn create_fresh(path: &Path) -> Result<()> {
    #[cfg(not(windows))]
    let result = {
        let mut directory = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(path)
    };
    #[cfg(windows)]
    let result = {
        use nacre_host::windows::files::{Directory, Name};
        let parent = path.parent().ok_or(Error::Plan("archive parent"))?;
        let name = path.file_name().ok_or(Error::Plan("archive name"))?;
        Directory::open(&std::path::absolute(parent)?)?
            .create_private_child(&Name::native(name)?)
            .map(drop)
    };
    result.map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Error::StaleDestination
        } else {
            error.into()
        }
    })
}

fn open_copy(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular owner copy",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "opened an irregular owner copy",
        ));
    }
    Ok(file)
}

struct CopyReader<'a> {
    file: File,
    problem: &'a RefCell<Option<io::Error>>,
}

impl Read for CopyReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file
            .read(buffer)
            .inspect_err(|error| record_io(self.problem, error))
    }
}

fn record_io(problem: &RefCell<Option<io::Error>>, error: &io::Error) {
    problem.replace(Some(error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )));
}

#[derive(Clone, Copy, Debug)]
pub struct Package {
    pub parent: Hash,
    pub child: Hash,
}

#[derive(Clone, Copy, Debug)]
pub struct Batch<'a> {
    pub packages: &'a [Package],
    pub selected: At,
    pub undo: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct PackageAllowance {
    /// Cumulative, including the owner's EOF probes.
    pub read_bytes: u64,
    /// Peak for one package, as in the checked package owner.
    pub retained_bytes: u64,
    pub scratch_bytes: u64,
}

/// Inputs to construct an archive in this process. Tokenizer and model state
/// are loaded inside the sample by their owners.
pub struct Base<S> {
    pub bundle: GenesisBundle,
    pub parameters: ParameterTable,
    pub tokenizer: PathBuf,
    pub catalog: S,
    pub splits: Vec<Rejection>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Cold,
    InterruptBeforePublish,
    Resume,
    Reopen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Cpu,
    Device,
}

pub struct Replay<'a> {
    pub archive: &'a Path,
    pub copies: &'a Path,
    pub batches: &'a [Batch<'a>],
    pub allowance: PackageAllowance,
    pub expected: &'a Value,
    pub operation: Operation,
    pub backend: Backend,
    pub timeout: Duration,
}

#[derive(Debug)]
pub struct Replayed {
    pub operation: Operation,
    pub receipt: Value,
    pub switches: Vec<Switch>,
}

#[derive(Debug)]
pub struct ReplaySample {
    pub sample: Sample<Replayed>,
    pub package_read_bytes: u64,
    pub staged: u64,
    pub reopened_snapshot: Option<nacre_order::node::BranchSnapshot>,
}

impl ReplaySample {
    pub fn cold_pass(&self) -> bool {
        let Ok(replayed) = &self.sample.result else {
            return false;
        };
        let undo = replayed
            .switches
            .iter()
            .filter(|switch| !switch.detach.is_empty())
            .count() as u64;
        replayed.operation == Operation::Cold
            && within_target(self.sample.elapsed, REPLAY_TARGET)
            && self.staged > 0
            && replayed
                .switches
                .iter()
                .any(|switch| !switch.attach.is_empty())
            && self.complete_intervals(&[
                (Phase::Admission, 1),
                (Phase::Load, 2),
                (Phase::Assemble, self.staged),
                (Phase::CheckAndStage, self.staged),
                (Phase::Publish, replayed.switches.len() as u64 - undo),
                (Phase::UndoAndPublish, undo),
                (Phase::Reopen, 1),
                (Phase::Verify, 1),
            ])
    }

    fn complete_intervals(&self, expected: &[(Phase, u64)]) -> bool {
        let expected = expected.iter().filter(|(_, calls)| *calls != 0);
        if self.sample.intervals.len() != expected.clone().count() {
            return false;
        }
        let mut total = Duration::ZERO;
        for (phase, calls) in expected {
            let mut matching = self.sample.intervals.iter().filter(|i| i.phase == *phase);
            let Some(interval) = matching.next() else {
                return false;
            };
            if matching.next().is_some() || interval.calls != *calls || interval.elapsed.is_zero() {
                return false;
            }
            let Some(sum) = total.checked_add(interval.elapsed) else {
                return false;
            };
            total = sum;
        }
        total <= self.sample.elapsed
    }
}

/// Run cold measurements in a freshly launched, dedicated process. Admission
/// checks for prior use of the benchmark or node. The caller supplies process
/// isolation from other model and archive users.
/// The result includes a full reopen with the original catalog source detached.
/// A resumed sample keeps its operation tag even when its receipt matches.
pub fn replay<S: CatalogSource>(
    request: Replay<'_>,
    load: impl FnOnce() -> crate::Result<Base<S>>,
) -> ReplaySample {
    replay_with_publication_observer(request, load, |_| {})
}

/// Run the same replay with observations inside the publisher's timed call.
pub fn replay_with_publication_observer<S: CatalogSource>(
    request: Replay<'_>,
    load: impl FnOnce() -> crate::Result<Base<S>>,
    observe: impl FnMut(Publication),
) -> ReplaySample {
    replay_loaded(
        request,
        || {
            let base = load().map_err(|error| {
                error
                    .downcast::<io::Error>()
                    .map_or_else(Error::Runtime, |error| Error::from(*error))
            })?;
            let tokenizer = Tokenizer::load(&base.tokenizer).map_err(|error| match error {
                nacre_text::Error::Io(error) => Error::from(error),
                error => Error::Runtime(error.into()),
            })?;
            Ok((base, Arc::new(tokenizer)))
        },
        observe,
    )
}

pub(super) fn replay_loaded<S: CatalogSource>(
    request: Replay<'_>,
    load: impl FnOnce() -> Result<(Base<S>, Arc<Tokenizer>)>,
    mut observe: impl FnMut(Publication),
) -> ReplaySample {
    let mut timer = Timer::new(request.timeout, REPLAY_TARGET);
    let mut left = request.allowance.read_bytes;
    let mut staged = 0;
    let mut reopened_snapshot = None;
    let previously_started = note_model_use();
    let result = (|| {
        timer.run(Phase::Admission, || {
            if request.backend != Backend::Cpu {
                return Err(Error::Unavailable("follower device completion receipt"));
            }
            if request.operation == Operation::Reopen && !request.batches.is_empty() {
                return Err(Error::Plan("reopen with packages"));
            }
            if request.operation != Operation::Reopen
                && (request.batches.is_empty()
                    || request
                        .batches
                        .iter()
                        .any(|batch| batch.packages.is_empty()))
            {
                return Err(Error::Plan("empty replay batch"));
            }
            if request.operation == Operation::Cold
                && (previously_started || Coordinator::<S>::started_in_process())
            {
                return Err(Error::WarmProcess);
            }
            if matches!(
                request.operation,
                Operation::Cold | Operation::InterruptBeforePublish
            ) {
                create_fresh(request.archive)?;
                // The archive sees an existing directory and syncs its own
                // entries. Account for the new name in its parent here.
                #[cfg(unix)]
                File::open(
                    request
                        .archive
                        .parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )?
                .sync_all()?;
                #[cfg(windows)]
                {
                    use nacre_host::publish::{Directory, sync_directory};
                    let parent = request
                        .archive
                        .parent()
                        .ok_or(Error::Plan("archive parent"))?;
                    sync_directory(&Directory::open(&std::path::absolute(parent)?)?)?;
                }
            } else if !fs::symlink_metadata(request.archive)?.is_dir() {
                return Err(Error::Plan("expected a retained archive directory"));
            }
            Ok(())
        })?;
        let (base, tokenizer) = timer.run(Phase::Load, || {
            let (base, tokenizer) = load()?;
            if !matches!(
                base.bundle.genesis.network,
                nacre_codec::Network::Private(_)
            ) {
                return Err(Error::Plan("private follower definition"));
            }
            Ok((base, tokenizer))
        })?;
        let Base {
            bundle,
            parameters,
            catalog,
            splits,
            ..
        } = base;
        let mut switches = Vec::new();
        if request.operation != Operation::Reopen {
            let mut node = timer.run(Phase::Load, || {
                Ok(Coordinator::open(
                    request.archive,
                    &bundle,
                    &parameters,
                    tokenizer.clone(),
                    catalog,
                    splits.clone(),
                    Check::All,
                )?)
            })?;
            for (index, batch) in request.batches.iter().enumerate() {
                for package in batch.packages {
                    let input = timer.run(Phase::Assemble, || {
                        let problem = RefCell::new(None);
                        node.assemble_package(
                            package.parent,
                            package.child,
                            &mut left,
                            request.allowance.retained_bytes,
                            request.allowance.scratch_bytes,
                            |context, id| {
                                let file = open_copy(&copy_path(request.copies, context, id))
                                    .inspect_err(|error| record_io(&problem, error))?;
                                Ok(CopyReader {
                                    file,
                                    problem: &problem,
                                })
                            },
                        )
                        .map_err(|error| {
                            problem
                                .into_inner()
                                .map_or_else(|| error.into(), Error::from)
                        })
                    })?;
                    timer.run(Phase::CheckAndStage, || {
                        let id = node.stage(input)?;
                        staged += 1;
                        if id != package.child {
                            return Err(Error::Plan("staged child ID"));
                        }
                        Ok(())
                    })?;
                }
                if request.operation == Operation::InterruptBeforePublish
                    && index + 1 == request.batches.len()
                {
                    return Err(Error::Interrupted);
                }
                let phase = if batch.undo {
                    Phase::UndoAndPublish
                } else {
                    Phase::Publish
                };
                let switch = timer.run(phase, || {
                    let switch = node.follow_with_publication_observer([], &mut observe)?;
                    let undone = !switch.detach.is_empty();
                    if node.read(Select::Head)?.at() != batch.selected || undone != batch.undo {
                        return Err(Error::Plan("published branch or undo extent"));
                    }
                    Ok(switch)
                })?;
                switches.push(switch);
            }
        }
        let node = timer.run(Phase::Reopen, || {
            Ok(Coordinator::open(
                request.archive,
                &bundle,
                &parameters,
                tokenizer,
                absent_catalog,
                splits,
                Check::All,
            )?)
        })?;
        let actual = timer.run(Phase::Verify, || {
            reopened_snapshot = Some(node.read(Select::Head)?.snapshot());
            let actual = receipt(&node)?;
            for key in [
                "branch",
                "state",
                "history",
                "active_starts",
                "delivery",
                "checkpoint",
                "model",
            ] {
                if actual.get(key) != request.expected.get(key) {
                    return Err(Error::Receipt(key));
                }
            }
            Ok(actual)
        })?;
        Ok(Replayed {
            operation: request.operation,
            receipt: actual,
            switches,
        })
    })();
    ReplaySample {
        sample: timer.finish(result),
        package_read_bytes: request.allowance.read_bytes - left,
        staged,
        reopened_snapshot,
    }
}

fn absent_catalog(_: nacre_exam::ObjectKey, _: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
    Ok(None)
}

/// Compare owner values across processes. The history binds checked block IDs
/// (and thus exact headers and their item and part roots), state and ordered
/// receipts. The branch revision is local to each process.
pub fn receipt<S: CatalogSource>(node: &Coordinator<S>) -> Result<Value> {
    let head = node.read(Select::Head)?;
    let branch = head.snapshot();
    let tip = node.tip();
    let model = node.model()?;
    let budget = node.budget_status(None)?;
    let active = head
        .trial_starts()
        .map(|start| {
            let trial = head.trial(start)?;
            let heights = trial.heights;
            let view = tip.exams.view(ExamTrial {
                anchor: trial.anchor,
                start,
                trial: heights.j,
                draw_height: heights.s,
            });
            Ok(json!([
                trial.anchor,
                [
                    heights.r, heights.j, heights.a, heights.c, heights.s, heights.f, heights.b
                ],
                view.map(|view| view.view().encode_to_vec()),
            ]))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut history_error = None;
    let history = merkle_root_iter((0..=branch.head.height).map_while(|height| {
        let read = match node.read(Select::Height(height)) {
            Ok(read) => read,
            Err(error) => {
                history_error = Some(error);
                return None;
            }
        };
        let state = read.ledger().state();
        let receipts = merkle_root_iter(read.receipts().iter().map(Encode::encode_to_vec));
        Some(
            [read.at().block_id, state.hash(), state.ledger, receipts]
                .as_flattened()
                .to_owned(),
        )
    }));
    if let Some(error) = history_error {
        return Err(error.into());
    }
    let delivery = tip.delivery;
    let points = |points: nacre_order::node::DeliveryPoints| {
        [
            points.full.map(|v| v.to_string()),
            points.backed.map(|v| v.to_string()),
        ]
    };
    let exponents = budget.exponents;
    Ok(json!({
        "branch": [json!(branch.head.network), json!(branch.head.fork), json!(branch.head.height),
            json!(branch.head.block_id), json!(branch.split_id), json!(tip.chainwork.to_string())],
        "state": [tip.ledger.state().hash(), tip.ledger.state().ledger],
        "history": history,
        "active_starts": active,
        "delivery": {
            "total": ([delivery.score_work, delivery.bytes, delivery.positions, delivery.registrations,
                delivery.productive_destinations, delivery.productive_bytes, delivery.draw_positions].map(|v| v.to_string())),
            "points": points(budget.window_points),
            "previous": budget.previous_window_points.map(points),
            "exponents": [exponents.score, exponents.data, exponents.positions, exponents.registration],
            "score_work": tip.score_work.to_string(),
            "improvements": tip.ledger.improvements(),
            "operations": budget.operation_delivery.iter().map(|op| json!([
                op.comparison, op.operation, op.effective_bytes.to_string(), op.encoded_bytes.to_string(),
            ])).collect::<Vec<_>>(),
        },
        "checkpoint": node.export_checkpoint()?.encode_to_vec(),
        "model": model.manifest().model_hash(),
    }))
}
