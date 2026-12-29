//! Runtime selection and admission for the node's regular scoring jobs.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use nacre_host::{Budget, Request, Reservation};
use nacre_scorer::{
    Crew, ProjectionOutput, ProjectionWeights, QuantizedWeights, SplitProjector,
    allowance::{
        Amounts, Cancellation, Meter, Placement,
        ResourceKind::{self, DeviceBytes, HostBytes, PinnedBytes, ScratchBytes, StorageBytes},
    },
    forward::prefill_memory,
};

use super::*;

type Jobs<'a> = [(u8, &'a Job)];
type Outputs = Vec<cpu::Result<JobOutput>>;

/// The last admitted scoring operation, or the selected backend before any run.
#[derive(Clone, Copy, Debug)]
pub struct ScoringStatus {
    pub backend: &'static str,
    pub workers: usize,
    pub fallback: Option<&'static str>,
}

pub(in crate::node) struct NodeScoring {
    requested: String,
    worker_limit: usize,
    selected: OnceLock<(Placement, Option<&'static str>)>,
    budget: Arc<Budget>,
    last: Arc<Mutex<Option<(u64, ScoringStatus)>>>,
    /// The parity latch (03 Backends and node scoring): once a device result
    /// differs from the CPU reference, every scorer of this node scores on
    /// the CPU until it reopens. A job's scorer on its own backend shares it.
    mismatch: Arc<AtomicBool>,
    /// A test's hold on the next scoring call: a slow scorer.
    #[cfg(any(test, feature = "fixture-replay"))]
    hold: Arc<Mutex<Option<Hold>>>,
}

#[cfg(any(test, feature = "fixture-replay"))]
type Hold = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

impl NodeScoring {
    pub fn new() -> Self {
        let backend = std::env::var("NACRE_SCORE_BACKEND").unwrap_or_else(|_| "auto".into());
        let workers = std::env::var("NACRE_SCORE_WORKERS")
            .ok()
            .and_then(|value| value.parse::<NonZeroUsize>().ok())
            .map_or(usize::MAX, NonZeroUsize::get);
        Self::configured(backend, workers)
    }

    pub(in crate::node::scoring) fn configured(requested: String, worker_limit: usize) -> Self {
        Self {
            requested,
            worker_limit,
            selected: OnceLock::new(),
            budget: allowance::process_budget(),
            last: Arc::new(Mutex::new(None)),
            mismatch: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "fixture-replay"))]
            hold: Arc::new(Mutex::new(None)),
        }
    }

    /// The same worker limit and process budget on another requested
    /// backend, for one job that names its backend (13 §2). The backend
    /// selection is the job's own; the parity latch is the node's (03
    /// Backends and node scoring), so a mismatch seen by either scorer holds
    /// for both.
    pub(in crate::node) fn with_backend(&self, backend: &str) -> Self {
        Self {
            budget: Arc::clone(&self.budget),
            mismatch: Arc::clone(&self.mismatch),
            ..Self::configured(backend.into(), self.worker_limit)
        }
    }

    /// This scorer with `worker_limit` workers: the same backend selection,
    /// budget, parity latch, status and test hold.
    fn view(&self, worker_limit: usize) -> Self {
        let selected = OnceLock::new();
        let _ = selected.set(self.selected());
        Self {
            requested: self.requested.clone(),
            worker_limit,
            selected,
            budget: Arc::clone(&self.budget),
            last: Arc::clone(&self.last),
            mismatch: Arc::clone(&self.mismatch),
            #[cfg(any(test, feature = "fixture-replay"))]
            hold: Arc::clone(&self.hold),
        }
    }

    /// Two independent scoring calls at once, each on half of the worker
    /// limit (`first` takes the odd one), sharing this scorer's budget,
    /// parity latch and status. The second runs on a thread whose stack is
    /// held on the process account. If `rerun` holds for both results, the
    /// second runs again alone after the first, as a sequential run would
    /// have admitted it then. With one worker, or without room for the
    /// stack, they run in order on this thread.
    pub(in crate::node) fn pair<A, B: Send>(
        &self,
        first: impl FnOnce(&Self) -> A,
        second: impl Fn(&Self) -> B + Sync,
        rerun: impl FnOnce(&A, &B) -> bool,
    ) -> (A, B) {
        let limit = nacre_host::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(self.worker_limit);
        let request = Request {
            fixed_bytes: execution::WORKER_STACK as u64,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let stack = (limit >= 2)
            .then(|| {
                let mut wait = allowance::busy_account_wait();
                allowance::reserve_host(&self.budget, &request, &mut wait)
                    .ok()?
                    .ok()
            })
            .flatten();
        let Some(stack) = stack else {
            let a = first(self);
            return (a, second(self));
        };
        let halves = [self.view(limit.div_ceil(2)), self.view(limit / 2)];
        let (a, b) = thread::scope(|scope| {
            let (half, second) = (&halves[1], &second);
            let b = thread::Builder::new()
                .stack_size(execution::WORKER_STACK)
                .spawn_scoped(scope, move || second(half));
            let a = first(&halves[0]);
            (a, b.ok().map(|b| b.join()))
        });
        drop(stack);
        let b = match b {
            Some(Ok(b)) if !rerun(&a, &b) => b,
            Some(Err(panic)) => std::panic::resume_unwind(panic),
            _ => second(self),
        };
        (a, b)
    }

    /// Whether this scorer was asked for a device backend.
    pub(in crate::node) fn requests_device(&self) -> bool {
        matches!(self.requested.as_str(), "metal" | "cuda")
    }

    /// Hold the next scoring call: `started` receives once it begins, and it
    /// goes on once `resume` sends or is dropped.
    #[cfg(any(test, feature = "fixture-replay"))]
    pub(in crate::node) fn hold_next(
        &self,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (started, scoring) = std::sync::mpsc::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        *self.hold.lock().expect("scoring hold") = Some((started, resumed));
        (scoring, resume)
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    fn held(&self) {
        let hold = self.hold.lock().expect("scoring hold").take();
        if let Some((started, resume)) = hold {
            let _ = started.send(());
            let _ = resume.recv();
        }
    }

    /// CPU scoring on a caller's account instead of the process account.
    #[cfg(test)]
    pub(in crate::node) fn with_budget(budget: Arc<Budget>) -> Self {
        Self {
            budget,
            ..Self::configured("cpu".into(), usize::MAX)
        }
    }

    fn selected(&self) -> (Placement, Option<&'static str>) {
        *self.selected.get_or_init(|| {
            let backend = match self.requested.as_str() {
                // `auto` selects the CPU (03 Backends and node scoring): a
                // checked device worker also runs the CPU reference for every
                // projection, so the device cannot be faster.
                "auto" | "cpu" => return (Placement::Cpu, None),
                "metal" | "cuda" => self.requested.as_str(),
                _ => return (Placement::Cpu, Some("invalid-backend")),
            };
            let placement = match backend {
                #[cfg(target_os = "macos")]
                "metal" => nacre_scorer_metal::MetalProjector::system_placement(0).ok(),
                #[cfg(target_os = "linux")]
                "cuda" => nacre_scorer_cuda::benchmark::device_available(0)
                    .ok()
                    .filter(|found| *found)
                    .map(|_| Placement::Cuda {
                        ordinal: 0,
                        stream: 0,
                    }),
                _ => None,
            };
            placement.map_or((Placement::Cpu, Some("backend-unavailable")), |placement| {
                (placement, None)
            })
        })
    }

    pub fn status(&self) -> ScoringStatus {
        let last = self
            .last
            .lock()
            .expect("scoring status")
            .map(|(_, status)| status);
        let mut status = last.unwrap_or_else(|| {
            let (placement, fallback) = self.selected();
            ScoringStatus {
                backend: label(placement),
                workers: 0,
                fallback,
            }
        });
        if self.mismatch.load(Ordering::Acquire) {
            status.backend = "cpu";
            status.fallback = Some("parity-mismatch");
        }
        status
    }

    fn record(&self, placement: Placement, workers: usize, fallback: Option<&'static str>) -> u64 {
        let mut last = self.last.lock().expect("scoring status");
        let admission = last.map_or(0, |(id, _)| id.wrapping_add(1));
        *last = Some((
            admission,
            ScoringStatus {
                backend: label(placement),
                workers,
                fallback,
            },
        ));
        admission
    }

    fn device_failed(&self, admission: u64) {
        if let Some((id, status)) = self.last.lock().expect("scoring status").as_mut()
            && *id == admission
        {
            status.backend = "cpu";
            status.fallback = Some("backend-unavailable");
        }
    }

    /// Keep a shard on the thread that owns its projector. The baseline and
    /// child each share one CPU snapshot across their workers.
    pub fn score(
        &self,
        endpoint: &Endpoint,
        jobs: &Jobs<'_>,
        tokenizer: Option<&Tokenizer>,
        memory: capacity::MemoryAllowance,
        batch: bool,
        progress: Option<&RowProgress>,
    ) -> Result<Outputs> {
        if jobs.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(any(test, feature = "fixture-replay"))]
        self.held();
        let Endpoint::General(reference) = endpoint else {
            let bytes = cached_workspace(jobs);
            memory.check(bytes)?;
            let request = Request {
                fixed_bytes: u64::try_from(bytes).map_err(|_| Failure::Pending)?,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            };
            let _grant =
                allowance::reserve_host(&self.budget, &request, allowance::busy_account_wait())?
                    .map_err(|_| Failure::Pending)?;
            self.record(Placement::Cpu, 1, self.selected().1);
            return Ok(evaluate_jobs(
                endpoint,
                jobs,
                tokenizer,
                batch,
                PREFILL_ROWS,
                progress,
            )?);
        };
        let (preferred, mut fallback) = self.selected();
        let placement = if self.mismatch.load(Ordering::Acquire) {
            Placement::Cpu
        } else {
            preferred
        };
        let (device_bytes, unified) = device_capacity(placement);
        let config = reference.config();
        let device_worker = if device_bytes == 0 {
            0
        } else {
            device_worker_memory(config)?
        };
        let device_workers = device_bytes
            .checked_div(device_worker)
            .unwrap_or_default()
            .min(jobs.len() as u128) as usize;
        let (grant, rows, prefill_rows, gpu_workers) = self.admit(
            config,
            jobs,
            memory,
            device_workers,
            if unified { device_worker } else { 0 },
        )?;
        let workers = grant.workers();
        if placement != Placement::Cpu && gpu_workers == 0 {
            fallback = Some("backend-memory");
        }
        let admission = self.record(
            if gpu_workers > 0 {
                placement
            } else {
                Placement::Cpu
            },
            workers,
            fallback,
        );
        let unified_bytes = if unified {
            device_worker * gpu_workers as u128
        } else {
            0
        };
        let host_bytes = u128::from(grant.bytes()) - unified_bytes;
        let device_bytes = if unified {
            unified_bytes.min(device_bytes)
        } else {
            device_bytes
        };
        let limits = ResourceKind::ALL
            .into_iter()
            .fold(Amounts::default(), |limits, kind| {
                limits.with(
                    kind,
                    match kind {
                        HostBytes | ScratchBytes | PinnedBytes => host_bytes,
                        DeviceBytes => device_bytes,
                        StorageBytes => 0,
                        _ => u128::MAX,
                    },
                )
            });
        let allowance = allowance::ScoreAllowance::new(limits, Cancellation::default());
        let run = |worker, jobs: &Jobs<'_>, crew: Option<&Arc<Crew>>| {
            let evaluate_shard = || {
                if worker < gpu_workers && !self.mismatch.load(Ordering::Acquire) {
                    let projector = CheckedProjector::new(
                        self,
                        placement,
                        reference,
                        allowance.meter(),
                        worker,
                        admission,
                    );
                    if let Some(projector) = projector {
                        let accelerated =
                            Endpoint::General(Box::new(reference.with_projector(projector)));
                        return evaluate_jobs(&accelerated, jobs, tokenizer, batch, rows, progress);
                    }
                }
                if let Some(crew) = crew {
                    let split =
                        Endpoint::General(Box::new(reference.with_projector(crew.projector())));
                    return evaluate_jobs(&split, jobs, tokenizer, batch, rows, progress);
                }
                evaluate_jobs(endpoint, jobs, tokenizer, batch, rows, progress)
            };
            // A generation job's prompt is prefilled in the admitted rows.
            cpu::forward::with_prefill_rows(prefill_rows, || {
                if nacre_host::alloc::installed() {
                    allowance.measure_worker(evaluate_shard)
                } else {
                    evaluate_shard()
                }
            })
        };
        // With fewer jobs than the worker limit, spare workers hold only a
        // stack and divide the CPU shards' projections.
        let spare = self.admit_spare(workers, jobs.len(), gpu_workers);
        let helpers = spare.as_ref().map_or(0, Reservation::workers);
        if workers == 1 && helpers == 0 {
            return Ok(run(0, jobs, None)?);
        }
        // Every CPU worker's crew is listed before any worker starts, so a
        // worker that ends its shard early helps every shard still running.
        let running = Running::default();
        let crew = crew_for();
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            let shards = balanced_shards(config, jobs, workers);
            let crews: Vec<_> = (0..workers)
                .map(|worker| {
                    (worker >= gpu_workers)
                        .then(|| running.listed(crew(reference.shared_quantized())))
                })
                .collect();
            for _ in 0..helpers {
                let running = &running;
                thread::Builder::new()
                    .stack_size(execution::WORKER_STACK)
                    .spawn_scoped(scope, move || running.help())?;
            }
            for (worker, (shard, crew)) in shards.into_iter().zip(crews).enumerate() {
                let (run, running) = (&run, &running);
                let handle = thread::Builder::new()
                    .stack_size(execution::WORKER_STACK)
                    .spawn_scoped(scope, move || {
                        let output = (|| {
                            allowance::verify_worker(
                                cpu::allowance::Phase::Forward,
                                placement,
                                Some(worker),
                            )?;
                            run(worker, shard, crew.as_ref().map(Listed::crew))
                        })();
                        drop(crew);
                        running.help();
                        output
                    })?;
                handles.push(handle);
            }
            let mut output = Vec::with_capacity(jobs.len());
            for handle in handles {
                output.extend(
                    handle
                        .join()
                        .map_err(|_| cpu::Error::Projection("scoring worker panic"))??,
                );
            }
            Ok(output)
        })
    }

    /// Stack-only workers beside `workers` job workers for `jobs` CPU jobs,
    /// up to the worker limit and the available processors, as one grant
    /// the process account admits at once. None while a device scores, or
    /// when every allowed worker already has a job.
    fn admit_spare(&self, workers: usize, jobs: usize, gpu_workers: usize) -> Option<Reservation> {
        let limit = nacre_host::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(self.worker_limit);
        let spare = NonZeroUsize::new(limit.saturating_sub(workers))
            .filter(|_| gpu_workers == 0 && workers == jobs)?;
        let request = Request {
            fixed_bytes: (execution::WORKER_STACK as u64).saturating_mul(spare.get() as u64),
            setup_bytes: 0,
            workers: spare,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let mut wait = allowance::busy_account_wait();
        allowance::reserve_host(&self.budget, &request, &mut wait)
            .ok()?
            .ok()
    }

    fn admit(
        &self,
        config: &nacre_model::Config,
        jobs: &Jobs<'_>,
        memory: capacity::MemoryAllowance,
        device_workers: usize,
        unified_per_worker: u128,
    ) -> Result<(Reservation, usize, usize, usize)> {
        let max_workers = nacre_host::available_parallelism()?
            .get()
            .min(self.worker_limit)
            .min(jobs.len());
        let mut longest = 1;
        let mut positions = 0;
        for (_, job) in jobs {
            job.each_work(|work| {
                let length = execution::declared_positions(work);
                longest = longest.max(length);
                positions += length;
            });
        }
        // Inputs can be staged per job before the forward slabs are filled.
        let staged = positions * size_of::<u32>() as u128
            + jobs.len() as u128 * size_of::<cpu::Result<JobOutput>>() as u128;
        let space = prefill_memory(config);
        let logits = config.v as u128 * size_of::<i32>() as u128;
        let row_bytes = space.per_forward_row
            + space.per_sequence
            + space.per_context_id * longest
            + 3 * logits;
        // A generation job's session prefill holds forward rows within its
        // worker's slab bytes, beside one sequence's state and logits. A
        // device worker's checked projections hold at most the device slab.
        let prefill_rows = |rows: usize, gpu: usize| {
            let held = row_bytes * rows as u128 - (row_bytes - space.per_forward_row);
            let most = if gpu > 0 {
                PREFILL_ROWS
            } else {
                cpu::forward::session_prefill_rows(config)
            };
            (held / space.per_forward_row.max(1)).clamp(1, most as u128) as usize
        };
        // Hold one vocabulary distribution per worker, plus the per-row
        // state and logits. Shrink slabs before giving up a worker slot.
        // A busy account is waited out once for the whole admission.
        let mut wait = allowance::busy_account_wait();
        let mut smallest = 0;
        for workers in (1..=max_workers).rev() {
            let slots = NonZeroUsize::new(workers).expect("positive score workers");
            let fixed = staged
                + (logits
                    + if workers == 1 {
                        0
                    } else {
                        execution::WORKER_STACK as u128
                    })
                    * workers as u128;
            smallest = fixed + row_bytes * workers as u128;
            let available = memory.remaining().unwrap_or_default();
            if smallest > available {
                continue;
            }
            let preferred_gpu = (available - smallest)
                .checked_div(unified_per_worker)
                .unwrap_or(u128::MAX)
                .min(device_workers.min(workers) as u128) as usize;
            for gpu in [preferred_gpu, 0] {
                let fixed = fixed + unified_per_worker * gpu as u128;
                let rows = ((available - fixed) / (row_bytes * workers as u128))
                    .min(PREFILL_ROWS as u128) as usize;
                for rows in (1..=rows).rev() {
                    let bytes = fixed + row_bytes * workers as u128 * rows as u128;
                    let request = Request {
                        fixed_bytes: bytes.try_into().unwrap_or(u64::MAX),
                        setup_bytes: 0,
                        workers: slots,
                        max_buffers: 0,
                        bytes_per_buffer: 0,
                    };
                    match allowance::reserve_host(&self.budget, &request, &mut wait)? {
                        Ok(grant) => return Ok((grant, rows, prefill_rows(rows, gpu), gpu)),
                        Err(std::io::ErrorKind::OutOfMemory) => {}
                        Err(_) => break,
                    }
                }
                if gpu == 0 {
                    break;
                }
            }
        }
        memory.check(smallest)?;
        Err(Failure::Pending)
    }
}

type CrewFor = fn(Arc<QuantizedWeights>) -> Arc<Crew>;

/// The crew of one call's workers, chosen on the calling thread: a test
/// can make every projection divide, so small models take that path.
fn crew_for() -> CrewFor {
    #[cfg(test)]
    if DIVIDE_ALL.get() {
        return Crew::dividing_all;
    }
    Crew::new
}

#[cfg(test)]
thread_local! {
    /// Divide every projection of the next scoring calls on this thread.
    pub(in crate::node) static DIVIDE_ALL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// A worker's endpoint for independent jobs: the shared CPU reference, the
/// reference with large projections divided among idle workers, or the
/// reference beside this worker's checked device projector. Only the
/// reference result leaves any of them.
pub(in crate::node) enum WorkerEndpoint<'a> {
    Reference(&'a Endpoint),
    Split(Endpoint<SplitProjector>),
    Checked(Endpoint<CheckedProjector<'a>>),
}

impl WorkerEndpoint<'_> {
    /// The reference of `endpoint` whose projections this worker's crew
    /// divides, or the reference itself when it has no weights.
    fn split(endpoint: &Endpoint, crew: CrewFor) -> WorkerEndpoint<'_> {
        match endpoint {
            Endpoint::General(reference) => WorkerEndpoint::Split(Endpoint::General(Box::new(
                reference.with_projector(crew(reference.shared_quantized()).projector()),
            ))),
            Endpoint::Independent { .. } => WorkerEndpoint::Reference(endpoint),
        }
    }

    fn crew(&self) -> Option<Arc<Crew>> {
        match self {
            Self::Split(Endpoint::General(scorer)) => Some(Arc::clone(scorer.projector().crew())),
            _ => None,
        }
    }

    pub(in crate::node) fn generate_from(
        &self,
        history: &[u32],
        limit: u32,
        mode: Mode,
    ) -> cpu::Result<Vec<u32>> {
        match self {
            Self::Reference(endpoint) => endpoint.generate_from(history, limit, mode),
            Self::Split(endpoint) => endpoint.generate_from(history, limit, mode),
            Self::Checked(endpoint) => endpoint.generate_from(history, limit, mode),
        }
    }
}

impl NodeScoring {
    /// Workers for `count` independent jobs that each hold `scratch` host
    /// bytes: at most the worker limit and the available processors, with
    /// every concurrent job's scratch and every worker's stack, plus
    /// `unified` bytes per device worker, held on the process account. With
    /// `divides`, workers beyond the job count are admitted too: they hold
    /// only a stack and divide the running jobs' projections. A job's
    /// session prefill may hold up to `prefill.0` forward rows of `prefill.1`
    /// bytes each, the first of them in `scratch`; fewer rows (by halves)
    /// are tried before fewer workers, until the account admits them. One
    /// worker runs unadmitted, exactly as a sequential run does, and holds
    /// only its further prefill rows. Returns the workers, the device
    /// workers among them, the prefill rows and the grant to hold while
    /// they run.
    fn admit_each(
        &self,
        count: usize,
        scratch: u128,
        unified: u128,
        device_workers: usize,
        divides: bool,
        prefill: (usize, u128),
    ) -> (usize, usize, usize, Option<Reservation>) {
        let jobs = count.max(1);
        let max_workers = nacre_host::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(self.worker_limit)
            .min(if divides && count > 0 {
                usize::MAX
            } else {
                jobs
            })
            .max(1);
        let (most_rows, row_bytes) = prefill;
        let mut wait = allowance::busy_account_wait();
        for workers in (1..=max_workers).rev() {
            let gpu = device_workers.min(workers);
            for gpu in [gpu, 0] {
                // A device worker's checked projections hold at most the
                // device slab its memory was measured for.
                let most_rows = if gpu > 0 {
                    most_rows.min(PREFILL_ROWS)
                } else {
                    most_rows
                };
                let mut rows = most_rows.max(1);
                loop {
                    if workers == 1 && gpu == 0 && rows == 1 {
                        return (1, 0, 1, None);
                    }
                    let stacks = if workers == 1 { 0 } else { workers };
                    let rows_bytes = row_bytes * (rows as u128 - 1);
                    let bytes = if workers == 1 && gpu == 0 {
                        rows_bytes
                    } else {
                        (scratch + rows_bytes) * workers.min(jobs) as u128
                            + execution::WORKER_STACK as u128 * stacks as u128
                            + unified * gpu as u128
                    };
                    let request = Request {
                        fixed_bytes: bytes.try_into().unwrap_or(u64::MAX),
                        setup_bytes: 0,
                        workers: NonZeroUsize::new(workers).expect("positive workers"),
                        max_buffers: 0,
                        bytes_per_buffer: 0,
                    };
                    if let Ok(Ok(grant)) =
                        allowance::reserve_host(&self.budget, &request, &mut wait)
                    {
                        return (workers, gpu, rows, Some(grant));
                    }
                    if rows == 1 {
                        break;
                    }
                    rows /= 2;
                }
                if gpu == 0 {
                    break;
                }
            }
        }
        (1, 0, 1, None)
    }

    /// Run `count` independent jobs on `endpoint` across the admitted
    /// workers. A device worker checks each projection against the CPU
    /// reference and returns the reference; the parity latch moves every
    /// later projection to the CPU. Outputs return in index order and end
    /// at the first output that `stops`, as a sequential run does.
    pub(in crate::node) fn each<R: Send>(
        &self,
        endpoint: &Endpoint,
        count: usize,
        scratch: u128,
        job: impl Fn(&WorkerEndpoint<'_>, usize) -> R + Sync,
        stops: impl Fn(&R) -> bool + Sync,
    ) -> Vec<R> {
        let reference = match endpoint {
            Endpoint::General(reference) => Some(&**reference),
            Endpoint::Independent { .. } => None,
        };
        let (preferred, fallback) = self.selected();
        let placement = if reference.is_none() || self.mismatch.load(Ordering::Acquire) {
            Placement::Cpu
        } else {
            preferred
        };
        let (device_bytes, unified) = device_capacity(placement);
        let device_worker = match reference {
            Some(reference) if device_bytes != 0 => {
                device_worker_memory(reference.config()).unwrap_or(u128::MAX)
            }
            _ => 0,
        };
        let device_workers = device_bytes
            .checked_div(device_worker)
            .unwrap_or_default()
            .min(count as u128) as usize;
        let prefill = reference.map_or((1, 0), |reference| {
            let config = reference.config();
            (
                cpu::forward::session_prefill_rows(config),
                prefill_memory(config).per_forward_row,
            )
        });
        let (workers, gpu_workers, rows, grant) = self.admit_each(
            count,
            scratch,
            if unified { device_worker } else { 0 },
            device_workers,
            reference.is_some() && device_workers == 0,
            prefill,
        );
        // Each job's session prefill holds the forward rows admitted for it.
        let job = |endpoint: &WorkerEndpoint<'_>, index| {
            cpu::forward::with_prefill_rows(rows, || job(endpoint, index))
        };
        let crew = crew_for();
        let Some(reference) = reference.filter(|_| gpu_workers > 0) else {
            if placement != Placement::Cpu {
                self.record(Placement::Cpu, workers, Some("backend-memory"));
            }
            let outputs = run_indexed(
                workers,
                count,
                WorkerEndpoint::split(endpoint, crew),
                |_| Some(WorkerEndpoint::split(endpoint, crew)),
                WorkerEndpoint::crew,
                job,
                stops,
                drop,
            );
            drop(grant);
            return outputs;
        };
        let admission = self.record(placement, workers, fallback);
        let unified_bytes = if unified {
            device_worker * gpu_workers as u128
        } else {
            0
        };
        let host_bytes = grant
            .as_ref()
            .map_or(0, |grant| u128::from(grant.bytes()))
            .saturating_sub(unified_bytes);
        let limits = ResourceKind::ALL
            .into_iter()
            .fold(Amounts::default(), |limits, kind| {
                limits.with(
                    kind,
                    match kind {
                        HostBytes | ScratchBytes | PinnedBytes => host_bytes,
                        DeviceBytes if unified => unified_bytes.min(device_bytes),
                        DeviceBytes => device_bytes,
                        StorageBytes => 0,
                        _ => u128::MAX,
                    },
                )
            });
        let allowance = allowance::ScoreAllowance::new(limits, Cancellation::default());
        let worker = |worker| {
            if worker >= gpu_workers || self.mismatch.load(Ordering::Acquire) {
                return WorkerEndpoint::split(endpoint, crew);
            }
            CheckedProjector::new(
                self,
                placement,
                reference,
                allowance.meter(),
                worker,
                admission,
            )
            .map_or_else(
                || WorkerEndpoint::split(endpoint, crew),
                |projector| {
                    WorkerEndpoint::Checked(Endpoint::General(Box::new(
                        reference.with_projector(projector),
                    )))
                },
            )
        };
        let first = worker(0);
        let outputs = run_indexed(
            workers,
            count,
            first,
            |index| Some(worker(index)),
            WorkerEndpoint::crew,
            job,
            stops,
            drop,
        );
        drop(grant);
        outputs
    }
}

/// The node's scoring workers as its safety paths run independent jobs, for
/// offline runs of those jobs: the worker limit (`NACRE_SCORE_WORKERS`), the
/// available processors and the process account.
pub struct JobWorkers(NodeScoring);

impl Default for JobWorkers {
    fn default() -> Self {
        Self(NodeScoring::new())
    }
}

impl JobWorkers {
    /// Run independent jobs as the node's safety paths run them, on at most
    /// these workers, with each concurrent job's `scratch` bytes held on the
    /// process account. The calling thread is worker 0 with `first`;
    /// `worker` builds each other worker's state on its own thread, or
    /// `None` to leave its jobs to the others. `crew` gives a state's
    /// projection crew, if its projections can be divided: a worker without
    /// a job left serves the crews of jobs still running, and with `divides`
    /// workers beyond the job count are admitted for that alone. `finish`
    /// receives each state on its thread after its last job. A job's session
    /// prefill holds up to the forward rows of `config` that the account
    /// admits beside `scratch`, which counts the first
    /// ([`nacre_scorer::forward::with_prefill_rows`]). Returns the outputs in
    /// index order, ending at the first that `stops`, the admitted worker
    /// count and the prefill rows.
    #[allow(clippy::too_many_arguments)]
    pub fn concurrent_jobs<W, R: Send>(
        &self,
        count: usize,
        scratch: u128,
        config: &nacre_model::Config,
        divides: bool,
        first: W,
        worker: impl Fn(usize) -> Option<W> + Sync,
        crew: impl Fn(&W) -> Option<Arc<Crew>> + Sync,
        job: impl Fn(&W, usize) -> R + Sync,
        stops: impl Fn(&R) -> bool + Sync,
        finish: impl Fn(W) + Sync,
    ) -> (Vec<R>, usize, usize) {
        let prefill = (
            cpu::forward::session_prefill_rows(config),
            prefill_memory(config).per_forward_row,
        );
        let (workers, _, rows, grant) = self.0.admit_each(count, scratch, 0, 0, divides, prefill);
        let job = |state: &W, index| cpu::forward::with_prefill_rows(rows, || job(state, index));
        let outputs = run_indexed(workers, count, first, worker, crew, job, stops, finish);
        drop(grant);
        (outputs, workers, rows)
    }

    /// Two independent runs at once, each on half of these workers, as the
    /// node scores the two endpoints of a pair. Without room for the second
    /// run's stack, or with one worker, they run in order on this thread.
    pub fn pair<A, B: Send>(
        &self,
        first: impl FnOnce(&Self) -> A,
        second: impl Fn(&Self) -> B + Sync,
    ) -> (A, B) {
        self.0.pair(
            |half| first(&Self(half.view(half.worker_limit))),
            |half| second(&Self(half.view(half.worker_limit))),
            |_, _| false,
        )
    }
}

/// Contiguous shards of `jobs` in job order, one per worker and each
/// nonempty, whose summed 03 work prices are as even as contiguous cuts
/// allow. Outputs join in shard order, so they stay in job order.
fn balanced_shards<'a, 'b>(
    config: &nacre_model::Config,
    jobs: &'a Jobs<'b>,
    workers: usize,
) -> Vec<&'a Jobs<'b>> {
    let cost = cpu::cost::WorkCost::new(config).ok();
    let prices: Vec<u128> = jobs
        .iter()
        .map(|(_, job)| {
            let mut price = 0u128;
            job.each_work(|work| {
                let item = cost.as_ref().and_then(|cost| cost.item(work).ok());
                price = price.saturating_add(item.unwrap_or(execution::declared_positions(work)));
            });
            price.max(1)
        })
        .collect();
    let total = prices
        .iter()
        .fold(0u128, |sum, price| sum.saturating_add(*price));
    let mut shards = Vec::with_capacity(workers);
    let (mut start, mut reached) = (0, 0u128);
    for worker in 0..workers {
        let left = workers - worker - 1;
        // Cut where the running total comes closest to this worker's share
        // of the total, keeping one job for every later worker.
        let target = total / workers as u128 * (worker as u128 + 1)
            + total % workers as u128 * (worker as u128 + 1) / workers as u128;
        let mut end = start + 1;
        let mut sum = reached + prices[start];
        while end + left < jobs.len()
            && (left == 0 || sum.abs_diff(target) > (sum + prices[end]).abs_diff(target))
        {
            sum += prices[end];
            end += 1;
        }
        if left == 0 {
            end = jobs.len();
        }
        shards.push(&jobs[start..end]);
        (start, reached) = (end, sum);
    }
    shards
}

/// The crews of jobs still running on one executor's workers.
#[derive(Default)]
pub(super) struct Running(Mutex<Vec<Arc<Crew>>>);

/// A listed crew. Dropping it, even while unwinding, closes the crew and
/// unlists it, so its helpers never wait on a job that has ended.
pub(super) struct Listed<'a> {
    running: &'a Running,
    crew: Arc<Crew>,
}

impl Listed<'_> {
    pub(super) fn crew(&self) -> &Arc<Crew> {
        &self.crew
    }
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.running
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|running| !Arc::ptr_eq(running, &self.crew));
        self.crew.close();
    }
}

impl Running {
    pub(super) fn listed(&self, crew: Arc<Crew>) -> Listed<'_> {
        self.0
            .lock()
            .expect("running crews")
            .push(Arc::clone(&crew));
        Listed {
            running: self,
            crew,
        }
    }

    /// Serve running crews, the least helped first, until none is left. A
    /// crew only ends, so no job can start once this returns.
    pub(super) fn help(&self) {
        loop {
            let crew = self
                .0
                .lock()
                .expect("running crews")
                .iter()
                .min_by_key(|crew| crew.helpers())
                .cloned();
            match crew {
                Some(crew) => crew.serve(),
                None => return,
            }
        }
    }
}

/// A test's delay before one job, by job index.
#[cfg(test)]
type JobDelay = fn(usize) -> std::time::Duration;

#[cfg(test)]
thread_local! {
    /// A test's delay before each job of the next concurrent run started on
    /// this thread: it reorders completion, never inputs.
    pub(in crate::node) static JOB_DELAY: std::cell::Cell<Option<JobDelay>> =
        const { std::cell::Cell::new(None) };
}

/// Each worker takes the lowest unstarted index and keeps its output in that
/// index's slot. Once an output stops, no later index starts; every earlier
/// index has started by then and completes. The calling thread is worker 0
/// with `first`, so it drains the queue if no other worker starts. A worker
/// with no index left divides the projections of jobs still running (its
/// crew is joined before it takes an index, so every running job's crew is
/// listed once the queue is empty); outputs do not depend on it.
#[allow(clippy::too_many_arguments)]
fn run_indexed<W, R: Send>(
    workers: usize,
    count: usize,
    first: W,
    worker: impl Fn(usize) -> Option<W> + Sync,
    crew: impl Fn(&W) -> Option<Arc<Crew>> + Sync,
    job: impl Fn(&W, usize) -> R + Sync,
    stops: impl Fn(&R) -> bool + Sync,
    finish: impl Fn(W) + Sync,
) -> Vec<R> {
    use std::sync::atomic::AtomicUsize;

    #[cfg(test)]
    let delay = JOB_DELAY.get();
    let next = AtomicUsize::new(0);
    let stop = AtomicUsize::new(usize::MAX);
    let slots: Vec<Mutex<Option<R>>> = (0..count).map(|_| Mutex::new(None)).collect();
    let running = Running::default();
    let drain = |state: W| {
        let own = crew(&state)
            .filter(|_| workers > 1)
            .map(|own| running.listed(own));
        loop {
            let index = next.fetch_add(1, Ordering::AcqRel);
            if index >= count || index > stop.load(Ordering::Acquire) {
                break;
            }
            #[cfg(test)]
            if let Some(delay) = delay {
                thread::sleep(delay(index));
            }
            let output = job(&state, index);
            if stops(&output) {
                stop.fetch_min(index, Ordering::AcqRel);
            }
            *slots[index].lock().expect("job slot") = Some(output);
        }
        drop(own);
        if workers > 1 {
            running.help();
        }
        finish(state);
    };
    if workers <= 1 {
        drain(first);
    } else {
        thread::scope(|scope| {
            for worker_index in 1..workers {
                let (drain, worker, next, running) = (&drain, &worker, &next, &running);
                // A worker that cannot start leaves its jobs to the others.
                let _ = thread::Builder::new()
                    .stack_size(execution::WORKER_STACK)
                    .spawn_scoped(scope, move || {
                        let placed = allowance::verify_worker(
                            cpu::allowance::Phase::Forward,
                            Placement::Cpu,
                            Some(worker_index),
                        );
                        if placed.is_err() {
                            return;
                        }
                        if next.load(Ordering::Acquire) < count
                            && let Some(state) = worker(worker_index)
                        {
                            drain(state);
                        } else {
                            running.help();
                        }
                    });
            }
            drain(first);
        });
    }
    let end = stop.into_inner().saturating_add(1).min(count);
    slots
        .into_iter()
        .take(end)
        .map(|slot| {
            slot.into_inner()
                .expect("job slot")
                .expect("every index up to the first stop completes")
        })
        .collect()
}

pub(super) fn device_worker_memory(config: &nacre_model::Config) -> cpu::Result<u128> {
    let workspace =
        prefill_memory(config).per_forward_row + 3 * config.v as u128 * size_of::<i32>() as u128;
    Ok(cpu::cost::packed_bytes(config)? + workspace * PREFILL_ROWS as u128)
}

/// The cached distributions are already resident. Charge the staged inputs,
/// collected results and the serial job evaluator's temporary buffers.
fn cached_workspace(jobs: &Jobs<'_>) -> u128 {
    let ids = size_of::<u32>() as u128;
    let mut bytes =
        jobs.len() as u128 * (size_of::<JobOutput>() + size_of::<cpu::Result<JobOutput>>()) as u128;
    for (_, job) in jobs {
        match job {
            Job::Loss(sequence) => {
                bytes += sequence.ids.len() as u128 * ids
                    + (2 * size_of::<Sequence>() + 3 * size_of::<u64>()) as u128;
            }
            Job::Behavior(graded) => {
                job.each_work(|work| {
                    let prefix = execution::declared_positions(work);
                    // Staged choice vectors can grow geometrically. Each node
                    // has up to 32 alternatives, logits and masses.
                    bytes += 2 * prefix * ids
                        + 32 * 4 * ids
                        + (2 * size_of::<ChoiceInput>()
                            + size_of::<ChoiceJob>()
                            + 3 * size_of::<Choices>()) as u128;
                });
                bytes += graded.scenarios.as_slice().len() as u128
                    * 2
                    * (size_of::<ScenarioOutput>() + 32) as u128;
            }
            Job::Generation(guard, _) => {
                // History growth, up to three 256-ID tool replies, generated
                // histories, decoded output and the guard's tool diagnostics.
                bytes += 2 * (guard.prompt.as_slice().len() as u128 + 3 * 256 + 2 * 64) * ids
                    + (64 << 10);
            }
        }
    }
    bytes
}

fn evaluate_jobs(
    endpoint: &Endpoint<impl Projector>,
    jobs: &Jobs<'_>,
    tokenizer: Option<&Tokenizer>,
    batch: bool,
    rows: usize,
    progress: Option<&RowProgress>,
) -> cpu::Result<Outputs> {
    if batch {
        Ok(
            score_column_with_rows(endpoint, jobs, tokenizer, rows, progress)?
                .into_iter()
                .map(Ok)
                .collect(),
        )
    } else {
        Ok(jobs
            .iter()
            .map(|&(kind, job)| {
                let output = job.run_with_diagnostics(endpoint, kind, tokenizer);
                count(progress, 1);
                output
            })
            .collect())
    }
}

fn label(placement: Placement) -> &'static str {
    match placement {
        Placement::Metal { .. } => "metal",
        Placement::Cuda { .. } => "cuda",
        _ => "cpu",
    }
}

/// Device bytes this node may use and whether they are unified with host
/// memory. The operator's graphics headroom stays free: an unmeasured
/// device yields nothing, so scoring stays on the CPU.
fn device_capacity(placement: Placement) -> (u128, bool) {
    let (free, unified): (u128, bool) = match placement {
        #[cfg(target_os = "macos")]
        Placement::Metal { .. } => (
            nacre_scorer_metal::MetalProjector::system_capacity().unwrap_or_default() as u128,
            true,
        ),
        #[cfg(target_os = "linux")]
        Placement::Cuda { ordinal, .. } => {
            nacre_scorer_cuda::CudaProjector::device_capacity(ordinal as usize)
                .map_or((0, false), |device| {
                    (device.free_bytes as u128, device.integrated)
                })
        }
        _ => (0, false),
    };
    (
        free.saturating_sub(u128::from(nacre_host::service::gpu_headroom())),
        unified,
    )
}

#[cfg(target_os = "macos")]
type Device = nacre_scorer_metal::MetalProjector;
#[cfg(target_os = "linux")]
type Device = nacre_scorer_cuda::CudaProjector;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
type Device = GroupProjector;

fn prepare_device(
    placement: Placement,
    weights: &QuantizedWeights,
    meter: &Meter,
    worker: usize,
) -> cpu::Result<Device> {
    let queue = u32::try_from(worker).map_err(|_| cpu::Error::Overflow("scoring worker"))?;
    match placement {
        #[cfg(target_os = "macos")]
        Placement::Metal { registry_id, .. } => Device::new_metered(
            weights,
            meter.clone(),
            Placement::Metal { registry_id, queue },
            &mut Default::default(),
        ),
        #[cfg(target_os = "linux")]
        Placement::Cuda { ordinal, .. } => Device::for_metered_strict_projections(
            weights,
            meter,
            Placement::Cuda {
                ordinal,
                stream: queue,
            },
            false,
        )
        .map(|(device, _)| device)
        .map_err(Into::into),
        _ => {
            let _ = (queue, weights, meter);
            Err(cpu::Error::Projection("scoring backend unavailable"))
        }
    }
}

/// Smallest projection, in rows × columns × inputs, that a checked Metal
/// worker also sends to the device (03 Backends and node scoring). The CPU
/// reference runs for every projection and is the result either way. A
/// smaller Metal call costs about 0.4 ms in fixed submissions, far more than
/// its reference, even beside it.
/// CUDA is unmeasured and keeps checking every projection.
#[cfg(target_os = "macos")]
const CHECKED_DEVICE_CELLS: usize = 1 << 20;
#[cfg(not(target_os = "macos"))]
const CHECKED_DEVICE_CELLS: usize = 0;

pub(in crate::node) struct CheckedProjector<'a, P = Device> {
    owner: &'a NodeScoring,
    admission: u64,
    device: P,
    minimum_cells: usize,
    failed: std::cell::Cell<bool>,
}

impl<'a> CheckedProjector<'a> {
    fn new(
        owner: &'a NodeScoring,
        placement: Placement,
        reference: &Scorer,
        meter: &Meter,
        worker: usize,
        admission: u64,
    ) -> Option<Self> {
        let device = prepare_device(placement, reference.quantized_weights(), meter, worker)
            .map_err(|_| owner.device_failed(admission))
            .ok()?;
        let sample = cpu::jobs::parity_sample();
        let expected = reference.score_with_diagnostics(&sample);
        let check = reference.with_projector(device);
        let observed = check.score_with_diagnostics(&sample);
        let complete = check.projector().complete_attempt();
        match (expected, observed, complete) {
            (Ok(expected), Ok(observed), Ok(())) if expected == observed => {
                let device = check.into_projector();
                Some(Self {
                    owner,
                    admission,
                    device,
                    minimum_cells: CHECKED_DEVICE_CELLS,
                    failed: std::cell::Cell::new(false),
                })
            }
            (Ok(_), Ok(_), Ok(())) => {
                owner.mismatch.store(true, Ordering::Release);
                None
            }
            _ => {
                owner.device_failed(admission);
                None
            }
        }
    }
}

type Projected = cpu::Result<Vec<ProjectionOutput>>;

/// A device worker's view of one checked projection: the CPU reference and,
/// unless the reference failed, the device result. The default runs the
/// reference first. Metal runs it while the device computes (03 Backends and
/// node scoring).
trait CheckedDevice: Projector {
    fn project_beside(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[i32],
        reference: impl FnOnce() -> cpu::Result<ProjectionOutput>,
    ) -> (
        cpu::Result<ProjectionOutput>,
        Option<cpu::Result<ProjectionOutput>>,
    ) {
        let expected = reference();
        let observed = expected.is_ok().then(|| self.project(weights, input));
        (expected, observed)
    }

    fn project_batch_beside(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        reference: impl FnOnce() -> Projected,
    ) -> (Projected, Option<Projected>) {
        let expected = reference();
        let observed = expected
            .is_ok()
            .then(|| self.project_batch(weights, inputs));
        (expected, observed)
    }
}

impl CheckedDevice for GroupProjector {}

#[cfg(target_os = "linux")]
impl CheckedDevice for nacre_scorer_cuda::CudaProjector {}

#[cfg(target_os = "macos")]
impl CheckedDevice for nacre_scorer_metal::MetalProjector {
    fn project_beside(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[i32],
        reference: impl FnOnce() -> cpu::Result<ProjectionOutput>,
    ) -> (
        cpu::Result<ProjectionOutput>,
        Option<cpu::Result<ProjectionOutput>>,
    ) {
        let (observed, expected) = nacre_scorer_metal::MetalProjector::project_batch_beside(
            self,
            weights,
            &[input],
            reference,
        );
        let observed = observed.and_then(|mut outputs| match (outputs.pop(), outputs.is_empty()) {
            (Some(output), true) => Ok(output),
            _ => Err(cpu::Error::Projection("Metal projection output count")),
        });
        (expected, Some(observed))
    }

    fn project_batch_beside(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        reference: impl FnOnce() -> Projected,
    ) -> (Projected, Option<Projected>) {
        let (observed, expected) = nacre_scorer_metal::MetalProjector::project_batch_beside(
            self, weights, inputs, reference,
        );
        (expected, Some(observed))
    }
}

impl<P: Projector> CheckedProjector<'_, P> {
    /// Whether this projection also goes to the device.
    fn checks(&self, weights: ProjectionWeights<'_>, inputs: usize) -> bool {
        weights
            .rows
            .saturating_mul(weights.columns)
            .saturating_mul(inputs)
            >= self.minimum_cells
            && !self.failed.get()
            && !self.owner.mismatch.load(Ordering::Acquire)
    }

    fn compare<T: Eq>(
        &self,
        expected: cpu::Result<T>,
        observe: impl FnOnce(&P) -> cpu::Result<T>,
    ) -> cpu::Result<T> {
        if expected.is_err() || self.failed.get() || self.owner.mismatch.load(Ordering::Acquire) {
            return expected;
        }
        let observed = observe(&self.device);
        self.settle(expected, Some(observed))
    }

    /// Only the reference can enter a score. A device result that differs
    /// latches the node's mismatch, and a device failure ends this worker's
    /// device use.
    fn settle<T: Eq>(
        &self,
        expected: cpu::Result<T>,
        observed: Option<cpu::Result<T>>,
    ) -> cpu::Result<T> {
        let Some(observed) = observed else {
            return expected;
        };
        let observed = observed.and_then(|output| {
            self.device.complete_attempt()?;
            Ok(output)
        });
        if observed.is_err() {
            let _ = self.device.complete_attempt();
        }
        let expected = expected?;
        match observed {
            Ok(observed) if observed == expected => return Ok(observed),
            Ok(_) => self.owner.mismatch.store(true, Ordering::Release),
            Err(_) => self.owner.device_failed(self.admission),
        }
        self.failed.set(true);
        Ok(expected)
    }
}

impl<P: CheckedDevice> Projector for CheckedProjector<'_, P> {
    fn batches_prefill_layers(&self) -> bool {
        true
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[i32],
    ) -> cpu::Result<ProjectionOutput> {
        let reference = || GroupProjector.project(weights, input);
        if !self.checks(weights, 1) {
            return reference();
        }
        let (expected, observed) = self.device.project_beside(weights, input, reference);
        self.settle(expected, observed)
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> cpu::Result<Vec<ProjectionOutput>> {
        let reference = || GroupProjector.project_batch(weights, inputs);
        if !self.checks(weights, inputs.len()) {
            return reference();
        }
        let (expected, observed) = self.device.project_batch_beside(weights, inputs, reference);
        self.settle(expected, observed)
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> cpu::Result<Vec<ProjectionOutput>> {
        let expected = GroupProjector.project_depthwise_batch(weights, inputs);
        // Metal's ordinary projector has no batched four-tap kernel.
        if cfg!(target_os = "linux") {
            self.compare(expected, |gpu| gpu.project_depthwise_batch(weights, inputs))
        } else {
            expected
        }
    }
}

#[cfg(test)]
#[test]
fn node_scoring_parity_mismatch_latches_cpu() {
    let owner = NodeScoring::configured("cpu".into(), 2);
    let admission = owner.record(
        Placement::Metal {
            registry_id: 0,
            queue: 0,
        },
        2,
        None,
    );
    let projector = CheckedProjector {
        owner: &owner,
        admission,
        device: GroupProjector,
        minimum_cells: 0,
        failed: std::cell::Cell::new(false),
    };
    assert_eq!(projector.compare(Ok(7), |_| Ok(8)).unwrap(), 7);
    let status = owner.status();
    assert_eq!(status.backend, "cpu");
    assert_eq!(status.fallback, Some("parity-mismatch"));
    assert_eq!(status.workers, 2);

    let next = CheckedProjector {
        owner: &owner,
        admission,
        device: GroupProjector,
        minimum_cells: 0,
        failed: std::cell::Cell::new(false),
    };
    assert_eq!(
        next.compare(Ok(7), |_| panic!("device disabled")).unwrap(),
        7
    );
}

/// A job's scorer on its own backend shares the
/// node's parity latch. A mismatch the job's device check finds sends the
/// node to the CPU, and a job that names the device after a mismatch on
/// the node never consults it. The backend choice stays the job's own.
#[cfg(test)]
#[test]
fn job_backends_share_the_node_parity_latch() {
    let metal = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    let checked = |owner| CheckedProjector {
        owner,
        admission: 0,
        device: GroupProjector,
        minimum_cells: 0,
        failed: std::cell::Cell::new(false),
    };

    // A mismatch during the job's override holds for the node.
    let node = NodeScoring::configured("cpu".into(), 2);
    let job = node.with_backend("metal");
    assert_eq!(
        (node.requested.as_str(), job.requested.as_str()),
        ("cpu", "metal")
    );
    assert!(job.requests_device() && !node.requests_device());
    job.record(metal, 2, None);
    assert_eq!(checked(&job).compare(Ok(7), |_| Ok(8)).unwrap(), 7);
    assert_eq!(job.status().fallback, Some("parity-mismatch"));
    let status = node.status();
    assert_eq!(
        (status.backend, status.fallback),
        ("cpu", Some("parity-mismatch"))
    );
    assert_eq!(
        checked(&node)
            .compare(Ok(7), |_| panic!("device disabled on the node"))
            .unwrap(),
        7
    );

    // A job that names the device after the node's mismatch stays on the CPU.
    let node = NodeScoring::configured("metal".into(), 2);
    node.record(metal, 2, None);
    assert_eq!(checked(&node).compare(Ok(7), |_| Ok(8)).unwrap(), 7);
    let job = node.with_backend("metal");
    let status = job.status();
    assert_eq!(
        (status.backend, status.fallback),
        ("cpu", Some("parity-mismatch"))
    );
    assert_eq!(
        checked(&job)
            .compare(Ok(7), |_| panic!("device disabled for the job"))
            .unwrap(),
        7
    );
    assert!(Arc::ptr_eq(&node.budget, &job.budget));
}

#[cfg(test)]
#[test]
fn auto_selects_the_cpu_reference() {
    for requested in ["auto", "cpu"] {
        let status = NodeScoring::configured(requested.into(), 1).status();
        assert_eq!(
            (status.backend, status.workers, status.fallback),
            ("cpu", 0, None)
        );
    }
    let status = NodeScoring::configured("tpu".into(), 1).status();
    assert_eq!(
        (status.backend, status.fallback),
        ("cpu", Some("invalid-backend"))
    );
}

/// A small projection returns the CPU reference without a device call, and
/// a projection at the size rule still reaches the device check.
#[cfg(test)]
#[test]
fn small_projections_skip_the_device_check() {
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;

    // Every device answer differs from the reference in its first value, so
    // a consulted device latches a parity mismatch.
    struct Wrong(std::cell::Cell<usize>);
    impl CheckedDevice for Wrong {}
    impl Projector for Wrong {
        fn project(
            &self,
            weights: ProjectionWeights<'_>,
            input: &[i32],
        ) -> cpu::Result<ProjectionOutput> {
            self.0.set(self.0.get() + 1);
            let mut output = GroupProjector.project(weights, input)?;
            output.values[0] ^= 1;
            Ok(output)
        }
    }

    let matrix = |rows: usize, columns: usize| {
        let values: Vec<f32> = (0..rows * columns)
            .map(|cell| (cell % 13) as f32 / 16.0 - 0.375)
            .collect();
        QuantizedMatrix::new(
            "fixture.weight",
            Geometry::linear(&[rows, columns]).unwrap(),
            &values,
        )
        .unwrap()
    };
    let owner = NodeScoring::configured("cpu".into(), 1);
    let placement = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    let admission = owner.record(placement, 1, None);
    let minimum_cells = 16 * 64 * 8;
    let projector = CheckedProjector {
        owner: &owner,
        admission,
        device: Wrong(std::cell::Cell::new(0)),
        minimum_cells,
        failed: std::cell::Cell::new(false),
    };
    let small = matrix(16, 64);
    let input: Vec<i32> = (0..64).map(|column| column * 4_099 - 131_072).collect();
    let inputs = vec![input.as_slice(); 7];
    assert_eq!(
        projector.project(small.view(), &input).unwrap(),
        GroupProjector.project(small.view(), &input).unwrap()
    );
    assert_eq!(
        projector.project_batch(small.view(), &inputs).unwrap(),
        GroupProjector.project_batch(small.view(), &inputs).unwrap()
    );
    assert_eq!(projector.device.0.get(), 0);
    assert_eq!(owner.status().fallback, None);

    // Eight inputs reach the rule. The reference result is still returned.
    let inputs = vec![input.as_slice(); 8];
    assert_eq!(
        projector.project_batch(small.view(), &inputs).unwrap(),
        GroupProjector.project_batch(small.view(), &inputs).unwrap()
    );
    assert_eq!(projector.device.0.get(), 8);
    let status = owner.status();
    assert_eq!(
        (status.backend, status.fallback),
        ("cpu", Some("parity-mismatch"))
    );
}

/// A job's session prefill rows step down by halves until the account
/// admits them, before a worker is given up, and one worker with one row
/// runs unadmitted, as a sequential run does.
#[cfg(test)]
#[test]
fn session_prefill_rows_step_down_until_the_account_admits_them() {
    let limited = |workers: usize, bytes: u128| {
        let mut owner = NodeScoring::configured("cpu".into(), workers);
        let bytes = bytes as u64;
        owner.budget = Arc::new(Budget::new(move || {
            Ok(nacre_host::Capacity {
                parallelism: NonZeroUsize::new(64).unwrap(),
                available_bytes: bytes,
                byte_limit: bytes,
            })
        }));
        owner
    };
    let (scratch, row) = (1u128 << 24, 1u128 << 20);
    let admit = |owner: &NodeScoring, jobs| {
        let (workers, gpu, rows, grant) = owner.admit_each(jobs, scratch, 0, 0, false, (64, row));
        assert_eq!(gpu, 0);
        (workers, rows, grant.map(|grant| u128::from(grant.bytes())))
    };
    // Two jobs on two workers: each job holds its scratch and rows, and
    // rows shrink by halves before the second worker goes.
    let stacks = 2 * execution::WORKER_STACK as u128;
    let full = 2 * (scratch + 63 * row) + stacks;
    assert_eq!(admit(&limited(2, 1 << 40), 2), (2, 64, Some(full)));
    let two = 2 * (scratch + row) + stacks;
    assert_eq!(admit(&limited(2, two + row), 2), (2, 2, Some(two)));
    // One worker runs unadmitted as before and holds only its further rows:
    // room for 5 of them admits 4 rows (64, 32, 16 and 8 do not fit).
    assert_eq!(admit(&limited(2, 5 * row), 2), (1, 4, Some(3 * row)));
    assert_eq!(admit(&limited(1, 1 << 40), 1), (1, 64, Some(63 * row)));
    // No room for a further row: one worker on one row, unadmitted.
    assert_eq!(admit(&limited(2, row / 2), 2), (1, 1, None));
}

#[cfg(test)]
#[test]
fn older_device_failure_preserves_latest_status() {
    let owner = NodeScoring::configured("cpu".into(), 2);
    let placement = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    let admission = owner.record(placement, 1, None);
    let older = CheckedProjector {
        owner: &owner,
        admission,
        device: GroupProjector,
        minimum_cells: 0,
        failed: std::cell::Cell::new(false),
    };
    owner.record(placement, 2, None);
    assert_eq!(
        older
            .compare(Ok(7), |_| Err(cpu::Error::Projection("test device")))
            .unwrap(),
        7
    );
    let status = owner.status();
    assert_eq!(
        (status.backend, status.workers, status.fallback),
        ("metal", 2, None)
    );
}

#[cfg(test)]
#[test]
fn cached_scores_require_shared_worker_and_workspace() {
    let mut owner = NodeScoring::configured("cpu".into(), 1);
    owner.budget = Arc::new(Budget::new(|| {
        Ok(nacre_host::Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: 1 << 20,
            byte_limit: 1 << 20,
        })
    }));
    let endpoint = Endpoint::Independent {
        zero: Distribution::new(vec![0; cpu::V]).unwrap(),
        rows: BTreeMap::new(),
    };
    let job = Job::Loss(Sequence {
        ids: vec![0, 1],
        first: 1,
    });
    let jobs = [(0, &job)];
    let held = owner
        .budget
        .try_reserve(&Request {
            fixed_bytes: 0,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .unwrap()
        .unwrap();
    let memory = capacity::MemoryAllowance::new(Some(1 << 20));
    assert!(matches!(
        owner.score(&endpoint, &jobs, None, memory, true, None),
        Err(Failure::Pending)
    ));
    assert_eq!(owner.status().workers, 0);
    drop(held);
    let too_small = capacity::MemoryAllowance::new(Some(cached_workspace(&jobs) - 1));
    assert!(matches!(
        owner.score(&endpoint, &jobs, None, too_small, true, None),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(owner.status().workers, 0);
    assert!(
        owner
            .score(&endpoint, &jobs, None, memory, true, None)
            .unwrap()[0]
            .is_ok()
    );
    assert_eq!(owner.status().workers, 1);
}

#[cfg(test)]
#[test]
fn staged_check_waits_out_a_busy_process_account() {
    let mut owner = NodeScoring::configured("cpu".into(), 1);
    let account = allowance::BusyAccount::new(NonZeroUsize::MIN, 1 << 20, None);
    owner.budget = Arc::clone(&account.budget);
    let endpoint = Endpoint::Independent {
        zero: Distribution::new(vec![0; cpu::V]).unwrap(),
        rows: BTreeMap::new(),
    };
    let job = Job::Loss(Sequence {
        ids: vec![0, 1],
        first: 1,
    });
    let jobs = [(0, &job)];
    let memory = capacity::MemoryAllowance::new(Some(1 << 20));
    // Another scoring operation finishes while this check samples the
    // shared account. The check is admitted on the next sample instead of
    // returning the local wait that staging reported as `Pending`.
    account.release_during_next_reading();
    let before = account.readings();
    assert!(
        owner
            .score(&endpoint, &jobs, None, memory, true, None)
            .unwrap()[0]
            .is_ok()
    );
    assert!(account.released());
    assert_eq!(account.readings() - before, 2);
    assert_eq!(owner.status().workers, 1);
}

/// This measurement compares the CPU reference, the metered Metal worker and
/// the overlapped check on every matrix shape of nacre-tiny with
/// deterministic dense weights, then on growing row ranges of the head.
#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "measurement: native Metal on an otherwise idle device"]
fn projection_timings() {
    use std::{collections::BTreeMap, time::Instant};

    let mut weights = nacre_model::Weights::zero(nacre_model::Config::nacre_tiny()).unwrap();
    let names: Vec<_> = weights
        .table()
        .iter()
        .map(|spec| spec.name.clone())
        .collect();
    let mut state = 0x1234_5678_u64;
    for name in names {
        for value in weights.tensor_mut(&name).unwrap() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *value = ((state >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.25;
        }
    }
    let quantized = QuantizedWeights::new(&weights).unwrap();
    let placement = nacre_scorer_metal::MetalProjector::system_placement(0).unwrap();
    let limits = ResourceKind::ALL
        .into_iter()
        .fold(Amounts::default(), |limits, kind| {
            limits.with(kind, u128::MAX)
        });
    let allowance = allowance::ScoreAllowance::new(limits, Cancellation::default());
    let device = prepare_device(placement, &quantized, allowance.meter(), 0).unwrap();
    let mut views = BTreeMap::new();
    for (name, shape) in quantized.tensor_shapes() {
        let view = match *shape {
            [_, _] => quantized.matrix(name),
            [_, 1, 4] => quantized.convolution(name).map(|mut view| {
                view.rows = 1;
                view
            }),
            _ => continue,
        };
        if let Ok(view) = view {
            views.entry((view.rows, view.columns)).or_insert(view);
        }
    }
    let head = quantized.matrix("lm_head.weight").unwrap();
    // The embedding table has the head's shape. Measure the head itself.
    views.insert((head.rows, head.columns), head);
    for rows in [1 << 10, 1 << 12, 1 << 14, 1 << 16] {
        let mut view = head;
        view.rows = rows;
        views.insert((rows, head.columns), view);
    }
    for ((rows, columns), view) in views {
        for count in [1, 8] {
            let inputs: Vec<Vec<i32>> = (0..count)
                .map(|token| {
                    (0..columns)
                        .map(|column| ((column * 7 + token * 13) % 101) as i32 * 1_297 - 65_000)
                        .collect()
                })
                .collect();
            let inputs: Vec<&[i32]> = inputs.iter().map(Vec::as_slice).collect();
            let cells = rows * columns * count;
            let repeats = (50_000_000 / cells).clamp(5, 2_000) as u32;
            let expected = GroupProjector.project_batch(view, &inputs).unwrap();
            let time = |run: &dyn Fn()| {
                let start = Instant::now();
                for _ in 0..repeats {
                    run();
                }
                (start.elapsed() / repeats).as_secs_f64() * 1e6
            };
            let cpu = time(&|| {
                GroupProjector.project_batch(view, &inputs).unwrap();
            });
            assert_eq!(device.project_batch(view, &inputs).unwrap(), expected);
            let metal = time(&|| {
                device.project_batch(view, &inputs).unwrap();
            });
            let (expected_beside, observed) =
                CheckedDevice::project_batch_beside(&device, view, &inputs, || {
                    GroupProjector.project_batch(view, &inputs)
                });
            assert_eq!(expected_beside.unwrap(), expected);
            assert_eq!(observed.unwrap().unwrap(), expected);
            let beside = time(&|| {
                let (cpu, metal) =
                    CheckedDevice::project_batch_beside(&device, view, &inputs, || {
                        GroupProjector.project_batch(view, &inputs)
                    });
                cpu.unwrap();
                metal.unwrap().unwrap();
            });
            eprintln!(
                "projection {} {rows}x{columns} inputs {count}: cells {cells}, cpu {cpu:.1} us, metal {metal:.1} us, checked in turn {:.1} us, checked beside {beside:.1} us",
                view.name,
                cpu + metal,
            );
        }
    }
}
