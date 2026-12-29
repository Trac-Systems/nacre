use std::{
    alloc::Layout,
    cell::Cell,
    fs::{self, File, OpenOptions},
    io,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use nacre_host::{
    Budget, Request, Reservation,
    alloc::{self, Attachment, Scope},
};
use nacre_scorer::{
    Error, Result,
    allowance::{
        Amounts, Cancellation, Cause, HeapAdmission, HeapAllocation, Hold, HostAllocations, Meter,
        Phase, Placement, Resource, ResourceKind, Usage, with_heap_admission,
    },
};

use ResourceKind::{HostBytes, ScratchBytes, StorageBytes, Workers};

/// Local supply for one scoring operation. The host account is shared with
/// other work on the process, while the meter follows this operation.
pub struct ScoreAllowance {
    accounts: Accounts,
    scratch_directory: Option<PathBuf>,
}

#[derive(Clone)]
struct Accounts {
    host: Arc<Budget>,
    meter: Meter,
    heap: Arc<ScoreHeap>,
}

/// Operation admissions in flight on one heap. Each thread counts its own
/// on a separate cache line, so concurrent workers write no shared line to
/// enter or leave an admission. A process-level admission closes the gate,
/// waits until no operation admission is in flight and runs alone; an
/// operation admission arriving meanwhile waits for it.
struct Admissions {
    exclusive: Mutex<()>,
    closed: AtomicBool,
    active: [Slot; ADMISSION_SLOTS],
}

const ADMISSION_SLOTS: usize = 64;

/// One counter per 128-byte line, the cache line of Apple cores and the
/// adjacent-line prefetch pair of x86 cores.
#[derive(Default)]
#[repr(align(128))]
struct Slot(AtomicUsize);

thread_local! {
    static ADMISSION_SLOT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// This thread's counter. Threads beyond the slot count share counters,
/// which costs only contention.
fn admission_slot() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    ADMISSION_SLOT
        .try_with(|slot| {
            if slot.get() == usize::MAX {
                slot.set(NEXT.fetch_add(1, Ordering::Relaxed) % ADMISSION_SLOTS);
            }
            slot.get()
        })
        .unwrap_or(0)
}

impl Admissions {
    fn new() -> Self {
        let exclusive = Mutex::new(());
        // Some platforms allocate the mutex backing store on first lock.
        // Initialize the measurement machinery before any worker attaches.
        drop(exclusive.lock().expect("scoring heap admission"));
        Self {
            exclusive,
            closed: AtomicBool::new(false),
            active: std::array::from_fn(|_| Slot::default()),
        }
    }

    /// Enter one operation admission. The count is published before the
    /// gate is read and a process-level admission closes the gate before
    /// it reads the counts, so at least one of the two sees the other.
    fn operation(&self) -> OperationAdmission<'_> {
        let count = &self.active[admission_slot()].0;
        loop {
            count.fetch_add(1, Ordering::SeqCst);
            if !self.closed.load(Ordering::SeqCst) {
                return OperationAdmission(count);
            }
            count.fetch_sub(1, Ordering::SeqCst);
            // The gate stays closed only while the process-level admission
            // holds the mutex.
            drop(self.exclusive.lock().expect("scoring heap admission"));
        }
    }

    fn exclusive(&self) -> ExclusiveAdmission<'_> {
        let guard = self.exclusive.lock().expect("scoring heap admission");
        self.closed.store(true, Ordering::SeqCst);
        let admission = ExclusiveAdmission {
            closed: &self.closed,
            _guard: guard,
        };
        while self
            .active
            .iter()
            .any(|slot| slot.0.load(Ordering::SeqCst) != 0)
        {
            std::thread::yield_now();
        }
        admission
    }
}

struct OperationAdmission<'a>(&'a AtomicUsize);

impl Drop for OperationAdmission<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Opens the gate again before the mutex is released, also on unwind.
struct ExclusiveAdmission<'a> {
    closed: &'a AtomicBool,
    _guard: MutexGuard<'a, ()>,
}

impl Drop for ExclusiveAdmission<'_> {
    fn drop(&mut self) {
        self.closed.store(false, Ordering::SeqCst);
    }
}

/// The live heap account of one scoring operation. The counting allocator
/// charges every block of an admission against the scope's limit with one
/// atomic update before the block exists, so the workers of an operation
/// admit their buffers concurrently and together never exceed the limit.
/// Only a process-level admission sizes its own scope from the operation's
/// headroom and runs exclusively.
struct ScoreHeap {
    scope: Scope,
    admissions: Admissions,
}

impl ScoreHeap {
    fn new(limit: usize) -> Self {
        Self {
            scope: Scope::new(limit),
            admissions: Admissions::new(),
        }
    }
    fn allocate(
        &self,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        layout: Option<Layout>,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        // Concurrent with the other operation admissions, excluding only a
        // process-level admission that is sizing its headroom.
        let _admission = self.admissions.operation();
        let used = self.scope.live();
        let available = self.scope.limit().saturating_sub(used);
        let error = |cause, requested| {
            local(
                HostBytes,
                phase,
                placement,
                cause,
                requested as u128,
                available as u128,
                used as u128,
            )
        };
        if bytes > available || used > self.scope.limit() {
            return Err(error(Cause::Limit, bytes));
        }
        // The global allocator reconciles the native block before returning
        // it to this callback.
        let work = || allocate(&|| Ok(()));
        let allocation = if let Some(layout) = layout {
            self.scope.try_allocate_layout(layout, work)
        } else {
            self.scope.try_allocate(work)
        };
        allocation.map_err(|failure| allocation_error(failure, error, phase, placement, bytes))
    }
}

fn allocation_error(
    failure: alloc::AllocationError<Error>,
    error: impl Fn(Cause, usize) -> Error,
    phase: Phase,
    placement: Placement,
    bytes: usize,
) -> Error {
    match failure {
        alloc::AllocationError::Limit(refusal) => local(
            HostBytes,
            phase,
            placement,
            Cause::Limit,
            refusal.requested as u128,
            refusal.available as u128,
            refusal.used as u128,
        ),
        alloc::AllocationError::Failed(Error::Allocation(_)) => error(Cause::Allocation, bytes),
        alloc::AllocationError::Failed(other) => other,
        alloc::AllocationError::Unavailable => error(Cause::Allocation, bytes),
        // A missing global allocator or a changed block layout leaves the
        // buffer without a live measurement.
        alloc::AllocationError::LayoutMismatch | alloc::AllocationError::Unmeasured => {
            error(Cause::Measurement, bytes)
        }
    }
}

/// Scorer storage kept by the process for later callers, such as the exact
/// nonlinear tables. A buffer is admitted against the calling operation's
/// remaining live allowance, then held in its own process-level scope. No
/// operation's scope keeps the charge after the buffer is published.
struct ProcessHeap {
    scopes: Mutex<Vec<Scope>>,
}

impl ProcessHeap {
    fn get() -> &'static Self {
        static HEAP: OnceLock<ProcessHeap> = OnceLock::new();
        HEAP.get_or_init(|| Self {
            scopes: Mutex::new(Vec::new()),
        })
    }

    fn reserve(
        &self,
        operation: &ScoreHeap,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        // No operation admission runs while this buffer fills the
        // operation's present headroom from a separate scope.
        let _admission = operation.admissions.exclusive();
        let used = operation.scope.live();
        let available = operation.scope.limit().saturating_sub(used);
        let error = |cause, requested| {
            local(
                HostBytes,
                phase,
                placement,
                cause,
                requested as u128,
                available as u128,
                used as u128,
            )
        };
        if bytes > available || used > operation.scope.limit() {
            return Err(error(Cause::Limit, bytes));
        }
        // The native block must fit the headroom the operation has now.
        let scope = alloc::unattributed(|| Scope::new(available));
        scope
            .try_allocate(|| allocate(&|| Ok(())))
            .map_err(|failure| match failure {
                alloc::AllocationError::Limit(refusal) => error(Cause::Limit, refusal.requested),
                failure => allocation_error(failure, error, phase, placement, bytes),
            })?;
        alloc::unattributed(|| {
            self.scopes.lock().expect("process scorer heap").push(scope);
        });
        Ok(())
    }

    /// Native bytes of process-level scorer storage.
    #[cfg(test)]
    fn live(&self) -> usize {
        self.buffers().iter().map(|&(live, _)| live).sum()
    }

    /// Live and peak native bytes of each published buffer.
    #[cfg(test)]
    fn buffers(&self) -> Vec<(usize, usize)> {
        alloc::unattributed(|| {
            let scopes = self.scopes.lock().expect("process scorer heap");
            scopes
                .iter()
                .map(|scope| (scope.live(), scope.peak()))
                .collect()
        })
    }
}

impl HeapAdmission for ScoreHeap {
    fn reserve(
        &self,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        self.allocate(bytes, phase, placement, None, allocate)
    }

    fn reserve_layout(
        &self,
        layout: Layout,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        self.allocate(layout.size(), phase, placement, Some(layout), allocate)
    }

    fn reserve_persistent(
        &self,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        ProcessHeap::get().reserve(self, bytes, phase, placement, allocate)
    }
}

/// The process-wide host budget shared by scoring operations.
pub(super) fn process_budget() -> Arc<Budget> {
    static HOST: OnceLock<Arc<Budget>> = OnceLock::new();
    Arc::clone(alloc::unattributed(|| {
        HOST.get_or_init(|| Arc::new(host_budget()))
    }))
}

/// How long one scoring admission waits out a busy process account (03
/// Backends and node scoring).
const BUSY_ACCOUNT_WAIT: Duration = Duration::from_secs(1);
const BUSY_ACCOUNT_POLL: Duration = Duration::from_millis(1);

/// The remaining wait of one scoring admission for `reserve_host`.
pub(super) fn busy_account_wait() -> impl FnMut() -> Duration {
    let deadline = Instant::now() + BUSY_ACCOUNT_WAIT;
    move || deadline.saturating_duration_since(Instant::now())
}

/// Reserve from the shared process account. A busy account (another reading
/// in flight, or a reservation taken or released during this one) says
/// nothing about supply, so the identical request is measured again until
/// the account answers or the wait expires (03 Backends and node scoring).
/// Exhausted workers, a short host and a failed reading return at once. An
/// expired wait keeps the busy answer, which the caller reports as its local
/// wait.
pub(super) fn reserve_host(
    budget: &Budget,
    request: &Request,
    mut remaining: impl FnMut() -> Duration,
) -> io::Result<std::result::Result<Reservation, io::ErrorKind>> {
    loop {
        let grant = budget.try_reserve_with_status(request)?;
        if !matches!(grant, Err(io::ErrorKind::WouldBlock)) {
            return Ok(grant);
        }
        let time = remaining();
        if time.is_zero() {
            return Ok(grant);
        }
        std::thread::sleep(time.min(BUSY_ACCOUNT_POLL));
    }
}

impl ScoreAllowance {
    pub fn new(limit: Amounts, cancellation: Cancellation) -> Self {
        Self::with_budget(process_budget(), limit, cancellation)
    }

    pub fn with_budget(host: Arc<Budget>, limit: Amounts, cancellation: Cancellation) -> Self {
        Self {
            accounts: Accounts {
                host,
                meter: Meter::new(limit, cancellation),
                heap: Arc::new(ScoreHeap::new(
                    usize::try_from(limit.get(HostBytes)).unwrap_or(usize::MAX),
                )),
            },
            scratch_directory: (limit.get(StorageBytes) != 0).then(std::env::temp_dir),
        }
    }

    /// Use this existing volume for CPU loss scratch. By default a nonzero
    /// storage allowance enables scratch in the system temporary directory.
    pub fn with_scratch_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.scratch_directory = Some(directory.into());
        self
    }

    pub(super) fn scratch_directory(&self) -> Option<&Path> {
        self.scratch_directory.as_deref()
    }

    pub fn usage(&self) -> Usage {
        let usage = self.accounts.meter.usage();
        #[cfg(test)]
        if usage.allocated.get(StorageBytes) != 0 {
            DISK_HEAP.with(|record| {
                if let Some((0, _)) = record.get() {
                    record.set(Some((
                        self.measured_host_peak(),
                        usage.peak_held.get(HostBytes),
                    )));
                }
            });
        }
        usage
    }

    /// Peak backing bytes attributed to this allowance by the global allocator.
    /// This follows allocations retained in the returned score.
    pub fn measured_host_peak(&self) -> usize {
        self.accounts.heap.scope.peak()
    }

    pub(super) fn with_heap_admission<T>(&self, work: impl FnOnce() -> T) -> T {
        if alloc::SUPPORTED {
            with_heap_admission(self.accounts.heap.clone(), work)
        } else {
            work()
        }
    }

    pub(super) fn measure_worker<T>(&self, work: impl FnOnce() -> T) -> T {
        self.with_heap_admission(|| {
            let _attachment = alloc::SUPPORTED.then(|| self.accounts.heap.scope.attach());
            work()
        })
    }

    /// Check that this process measures live scorer buffers. On a host with
    /// native usable sizes that requires `CountingAllocator` as the global
    /// allocator. Every scoring admission makes the same check and refuses
    /// with this `HostBytes / Measurement` error instead of running unmeasured.
    pub fn check_live_accounting(phase: Phase, placement: Placement) -> Result<()> {
        if alloc::SUPPORTED && !alloc::installed() {
            return Err(local(
                HostBytes,
                phase,
                placement,
                Cause::Measurement,
                0,
                0,
                0,
            ));
        }
        Ok(())
    }

    pub(super) fn check_host_heap(&self, phase: Phase, placement: Placement) -> Result<()> {
        Self::check_live_accounting(phase, placement)?;
        let used = self.accounts.heap.scope.live();
        let limit = self.accounts.heap.scope.limit();
        if used > limit {
            return Err(local(
                HostBytes,
                phase,
                placement,
                Cause::Limit,
                (used - limit) as u128,
                0,
                used as u128,
            ));
        }
        Ok(())
    }

    pub fn meter(&self) -> &Meter {
        &self.accounts.meter
    }

    pub(super) fn capacity(&self, phase: Phase, placement: Placement) -> Result<(usize, u128)> {
        self.check_host_heap(phase, placement)?;
        let map =
            |kind| move |_: io::Error| local(kind, phase, placement, Cause::Measurement, 0, 0, 0);
        let workers = nacre_host::available_parallelism()
            .map_err(map(Workers))?
            .get();
        #[cfg(not(windows))]
        let host = nacre_host::available_memory().map_err(map(HostBytes))?;
        #[cfg(windows)]
        let host = {
            let headroom = nacre_host::windows::capacity::memory_measurement()
                .map_err(map(HostBytes))?
                .bytes;
            headroom
                .physical
                .min(headroom.commit)
                .min(headroom.address_space)
        };
        Ok((
            workers.min(
                self.accounts
                    .meter
                    .remaining(Workers)
                    .try_into()
                    .unwrap_or(usize::MAX),
            ),
            u128::from(host).min(
                self.accounts
                    .meter
                    .remaining(HostBytes)
                    .saturating_sub(self.accounts.unreserved_heap()),
            ),
        ))
    }

    pub(super) fn reserve(
        &self,
        host: u128,
        scratch: u128,
        workers: usize,
        phase: Phase,
        placement: Placement,
    ) -> Result<Reserved> {
        self.check_host_heap(phase, placement)?;
        let (meter, host) = self
            .accounts
            .reserve(host, scratch, workers, phase, placement)?;
        let meter = Mutex::new(meter);
        // Some platforms allocate the lock's backing store on first use.
        // Do that before the bind measurement attaches, so the measured
        // reservation holds only admitted buffers.
        drop(meter.lock().expect("host allocation hold"));
        Ok(Reserved {
            _measurement: (phase == Phase::Bind && alloc::SUPPORTED)
                .then(|| self.accounts.heap.scope.attach()),
            heap_source: (phase == Phase::Setup).then(|| (self.accounts.clone(), placement)),
            heap_charge: None,
            meter,
            host,
        })
    }
}

impl Accounts {
    fn unreserved_heap(&self) -> u128 {
        (self.heap.scope.live() as u128).saturating_sub(self.meter.usage().held.get(HostBytes))
    }

    fn reserve_heap(&self, phase: Phase, placement: Placement) -> Result<Option<HeapCharge>> {
        let bytes = self.unreserved_heap();
        if bytes == 0 {
            return Ok(None);
        }
        let (mut meter, host) = self.reserve(bytes, 0, 0, phase, placement)?;
        meter.record_allocation(Amounts::default().with(HostBytes, bytes))?;
        Ok(Some(HeapCharge {
            _meter: meter,
            _host: host,
        }))
    }

    fn reserve(
        &self,
        host: u128,
        scratch: u128,
        workers: usize,
        phase: Phase,
        placement: Placement,
    ) -> Result<(Hold, Reservation)> {
        let demand = Amounts::default()
            .with(HostBytes, host)
            .with(ScratchBytes, scratch)
            .with(Workers, workers as u128);
        let meter = self.meter.reserve(demand, phase, placement)?;
        let bytes = u64::try_from(host).map_err(|_| size_error(phase, placement, host))?;
        // A reservation with memory but no new worker splits off the memory
        // from the transient host reservation immediately.
        let requested_workers = workers.max(1);
        let request = Request {
            fixed_bytes: bytes,
            setup_bytes: 0,
            workers: NonZeroUsize::new(requested_workers).expect("positive worker request"),
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let cancellation = self.meter.cancellation();
        let mut wait = busy_account_wait();
        let grant = reserve_host(&self.host, &request, || {
            if cancellation.check(phase, placement).is_err() {
                Duration::ZERO
            } else {
                wait()
            }
        })
        .map_err(|_| {
            local(
                HostBytes,
                phase,
                placement,
                Cause::Measurement,
                u128::from(bytes),
                0,
                0,
            )
        })?;
        let mut host = match grant {
            Ok(host) => host,
            Err(kind) => {
                if kind == io::ErrorKind::WouldBlock {
                    cancellation.check(phase, placement)?;
                }
                let (resource, cause, requested) = match kind {
                    io::ErrorKind::OutOfMemory => (HostBytes, Cause::Limit, u128::from(bytes)),
                    _ => (Workers, Cause::Contention, workers as u128),
                };
                return Err(local(resource, phase, placement, cause, requested, 0, 0));
            }
        };
        if host.workers() < requested_workers {
            return Err(local(
                Workers,
                phase,
                placement,
                Cause::Contention,
                requested_workers as u128,
                host.workers() as u128,
                0,
            ));
        }
        if workers == 0 {
            host = host.split(bytes, 0);
        }
        Ok((meter, host))
    }
}

struct HeapCharge {
    _meter: Hold,
    _host: Reservation,
}

pub(super) struct Reserved {
    // The request reservation lives through endpoint assembly on this thread.
    _measurement: Option<Attachment>,
    heap_source: Option<(Accounts, Placement)>,
    heap_charge: Option<HeapCharge>,
    meter: Mutex<Hold>,
    host: Reservation,
}

impl Reserved {
    pub(super) fn record_allocation(&mut self, bytes: u128) -> Result<()> {
        self.meter
            .get_mut()
            .expect("host allocation hold")
            .record_allocation(Amounts::default().with(HostBytes, bytes))?;
        if let Some((accounts, placement)) = self.heap_source.take() {
            // Keep the measured packed-weight shortfall with the weights.
            // Forward and replay share the same resident reservation.
            self.heap_charge = accounts.reserve_heap(Phase::Setup, placement)?;
        }
        Ok(())
    }

    pub(super) fn allocations(&self, scratch: bool) -> HostAllocations<'_> {
        HostAllocations::new(&self.meter, scratch)
    }

    #[cfg(windows)]
    pub(super) fn mark_materialized(&mut self, bytes: u64) -> io::Result<()> {
        use nacre_host::windows::capacity::MemoryBytes;
        if !self.host.has_separate_memory() {
            self.host.set_resident(bytes);
            return Ok(());
        }
        self.host.set_memory_reflected(MemoryBytes {
            physical: bytes,
            commit: bytes,
            address_space: bytes,
        })
    }

    #[cfg(not(windows))]
    pub(super) fn mark_materialized(&mut self, bytes: u64) -> io::Result<()> {
        self.host.set_resident(bytes);
        Ok(())
    }
}

struct ScratchPath(Option<PathBuf>);

impl ScratchPath {
    fn remove(&mut self) -> io::Result<()> {
        if let Some(path) = &self.0 {
            fs::remove_dir_all(path)?;
            #[cfg(test)]
            if let Some(observe) = AFTER_SCRATCH_REMOVE.get() {
                observe();
            }
            self.0 = None;
        }
        Ok(())
    }
}

impl Drop for ScratchPath {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

pub(super) struct ScratchFile {
    // Close the file before removing its directory, including on failure.
    pub file: File,
    _directory: ScratchPath,
    hold: Hold,
    pub logical_bytes: u64,
    pub allocated_bytes: u128,
}

impl ScratchFile {
    pub(super) fn open(
        root: &Path,
        meter: &Meter,
        phase: Phase,
        logical_bytes: u64,
    ) -> Result<Self> {
        let kind = StorageBytes;
        let placement = Placement::Cpu;
        let io_error = |error: io::Error| {
            let cause = match error.kind() {
                io::ErrorKind::StorageFull => Cause::Limit,
                io::ErrorKind::InvalidInput => Cause::SizeOverflow,
                _ => Cause::Allocation,
            };
            local(kind, phase, placement, cause, logical_bytes.into(), 0, 0)
        };
        let root = root.canonicalize().map_err(io_error)?;
        #[cfg(not(windows))]
        let _writer = {
            // Serialize free-space sampling and materialization among local
            // scorers. Reads after the lock is released see the dense file.
            static WRITERS: Mutex<()> = Mutex::new(());
            WRITERS.lock().expect("score scratch writers")
        };
        let available = nacre_store::available_disk_bytes(&root)
            .ok()
            .flatten()
            .ok_or_else(|| {
                local(
                    kind,
                    phase,
                    placement,
                    Cause::Measurement,
                    logical_bytes.into(),
                    0,
                    0,
                )
            })?;
        #[cfg(windows)]
        let (parent, budget, mut disk) = {
            use nacre_host::windows::{capacity::DiskBudget, files::Directory};
            let parent = Directory::open(&root).map_err(io_error)?;
            let budget = DiskBudget::new(parent.handle().try_clone_to_owned().map_err(io_error)?)
                .map_err(io_error)?;
            let capacity = budget.measure().map_err(io_error)?;
            let extent = capacity
                .allocation_bytes([logical_bytes])
                .map_err(io_error)?;
            let reservation = budget
                .try_reserve(&[logical_bytes])
                .map_err(io_error)?
                .ok_or_else(|| {
                    local(
                        kind,
                        phase,
                        placement,
                        Cause::Limit,
                        extent.into(),
                        available,
                        0,
                    )
                })?;
            (parent, budget, reservation)
        };
        #[cfg(windows)]
        let extent = disk.bytes();
        #[cfg(unix)]
        let extent = {
            use std::os::unix::fs::MetadataExt;
            let block = root.metadata().map_err(io_error)?.blksize();
            if block == 0 {
                return Err(local(
                    kind,
                    phase,
                    placement,
                    Cause::Measurement,
                    logical_bytes.into(),
                    0,
                    0,
                ));
            }
            logical_bytes
                .div_ceil(block)
                .checked_mul(block)
                .ok_or_else(|| {
                    local(
                        kind,
                        phase,
                        placement,
                        Cause::SizeOverflow,
                        logical_bytes.into(),
                        0,
                        0,
                    )
                })?
        };
        #[cfg(not(any(unix, windows)))]
        let extent = logical_bytes;
        #[cfg(not(windows))]
        if u128::from(extent) > available {
            return Err(local(
                kind,
                phase,
                placement,
                Cause::Limit,
                extent.into(),
                available,
                0,
            ));
        }
        let mut hold = meter.reserve(
            Amounts::default().with(kind, extent.into()),
            phase,
            placement,
        )?;
        #[cfg(not(windows))]
        let _store_reservation = {
            let mut store = super::super::archive::DiskReservation::default();
            store.reserve(&root, extent).map_err(|_| {
                local(
                    kind,
                    phase,
                    placement,
                    Cause::Limit,
                    extent.into(),
                    available,
                    0,
                )
            })?;
            store
        };
        static NAMES: AtomicU64 = AtomicU64::new(0);
        let sequence = NAMES.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let name = format!("nacre-score-{}-{time}-{sequence}", std::process::id());
        let path = root.join(&name);
        #[cfg(windows)]
        drop(
            parent
                .create_private_child(
                    &nacre_host::windows::files::Name::text(&name).map_err(io_error)?,
                )
                .map_err(io_error)?,
        );
        #[cfg(not(windows))]
        {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&path).map_err(io_error)?;
        }
        let file_path = path.join("logits");
        let directory = ScratchPath(Some(path));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(file_path)
            .map_err(io_error)?;
        let materialize = |file: &mut File| -> io::Result<()> {
            use std::io::Read;
            #[cfg(test)]
            if let Some(observe) = BEFORE_SCRATCH_WRITE.get() {
                observe(file);
            }
            io::copy(&mut io::repeat(0).take(logical_bytes), file)?;
            #[cfg(test)]
            if let Some(adjust) = AFTER_SCRATCH_WRITE.get() {
                adjust(file);
            }
            file.sync_data()
        };
        #[cfg(windows)]
        let (allocated, written) = {
            use nacre_host::windows::capacity::{DiskGrowth, allocated_bytes, set_file_allocation};
            use std::os::windows::io::AsHandle;
            let mut observed = 0;
            let written = disk.account_write_with_physical_overage(&budget, || {
                // Give NTFS the measured, cluster-rounded extent explicitly
                // before writing, so cached writes stay inside that allocation.
                let result = set_file_allocation(&file, extent)
                    .and_then(|()| file.set_len(logical_bytes))
                    .and_then(|()| materialize(&mut file));
                let growth = (|| {
                    observed = allocated_bytes(file.as_handle())?;
                    Ok(DiskGrowth {
                        physical_bytes: observed,
                        stream_bytes: file.metadata()?.len(),
                    })
                })();
                (result, growth)
            });
            (u128::from(observed), written)
        };
        #[cfg(unix)]
        let (allocated, written) = {
            use std::os::unix::fs::MetadataExt;
            // Allocate before writing. When a busy host slows the writes,
            // write-behind flushes the growing file and APFS can then
            // allocate past the planned extent.
            nacre_host::preallocate(&file, logical_bytes).map_err(io_error)?;
            let written = materialize(&mut file);
            (
                u128::from(file.metadata().map_err(io_error)?.blocks()) * 512,
                written,
            )
        };
        #[cfg(not(any(unix, windows)))]
        let (allocated, written) = {
            let written = materialize(&mut file);
            (
                u128::from(file.metadata().map_err(io_error)?.len()),
                written,
            )
        };
        // The planned hold stays in scope until the file and directory are
        // removed, including when the measured allocation is refused.
        hold.grow_storage(allocated)?;
        hold.record_allocation(Amounts::default().with(kind, allocated))?;
        written.map_err(io_error)?;
        Ok(Self {
            file,
            _directory: directory,
            hold,
            logical_bytes,
            allocated_bytes: allocated,
        })
    }

    pub(super) fn finish(mut self, completed_rows: usize, phase: Phase) -> Result<()> {
        let reused = self.hold.record_repeated_reuse(
            Amounts::default().with(StorageBytes, self.allocated_bytes),
            completed_rows.saturating_sub(1) as u128,
        );
        let Self {
            file,
            _directory: mut directory,
            hold,
            allocated_bytes,
            ..
        } = self;
        drop(file);
        let removed = directory.remove().map_err(|_| {
            local(
                StorageBytes,
                phase,
                Placement::Cpu,
                Cause::Allocation,
                allocated_bytes,
                0,
                allocated_bytes,
            )
        });
        drop(directory);
        drop(hold);
        reused.and(removed)
    }
}

pub(super) fn local(
    kind: ResourceKind,
    phase: Phase,
    placement: Placement,
    cause: Cause,
    requested: u128,
    available: u128,
    used: u128,
) -> Error {
    Resource {
        kind,
        phase,
        placement,
        cause,
        requested,
        available,
        used,
    }
    .into()
}

pub(super) fn size_error(phase: Phase, placement: Placement, requested: u128) -> Error {
    local(
        HostBytes,
        phase,
        placement,
        Cause::SizeOverflow,
        requested,
        usize::MAX as u128,
        0,
    )
}

#[cfg(not(windows))]
fn host_budget() -> Budget {
    Budget::new(|| {
        Ok(nacre_host::Capacity {
            parallelism: nacre_host::available_parallelism()?,
            available_bytes: nacre_host::available_memory()?,
            byte_limit: u64::MAX,
        })
    })
}

#[cfg(windows)]
fn host_budget() -> Budget {
    Budget::new_with_memory_measurement(|| {
        Ok((
            nacre_host::windows::capacity::memory_measurement()?,
            nacre_host::available_parallelism()?,
            u64::MAX,
        ))
    })
}

pub(super) fn verify_worker(
    phase: Phase,
    placement: Placement,
    worker: Option<usize>,
) -> Result<()> {
    #[cfg(windows)]
    let workers = (|| {
        use nacre_host::windows::capacity::{available_cpu, available_cpu_for_current_thread};
        if let Some(worker) = worker {
            available_cpu()?.place_current_worker(worker)?;
        }
        available_cpu_for_current_thread()?.workers()
    })();
    #[cfg(not(windows))]
    let workers = {
        let _ = worker;
        nacre_host::available_parallelism()
    };
    workers.map(|_| ()).map_err(|error| {
        let cause = match error.kind() {
            io::ErrorKind::ResourceBusy => Cause::Contention,
            _ => Cause::Measurement,
        };
        local(Workers, phase, placement, cause, 1, 0, 0)
    })
}

#[cfg(test)]
thread_local! {
    static DISK_HEAP: std::cell::Cell<Option<(usize, u128)>> = const { std::cell::Cell::new(None) };
    // Runs on the scoring thread after preallocation and before the dense write.
    static BEFORE_SCRATCH_WRITE: std::cell::Cell<Option<fn(&File)>> = const { std::cell::Cell::new(None) };
    static AFTER_SCRATCH_WRITE: std::cell::Cell<Option<fn(&File)>> = const { std::cell::Cell::new(None) };
    static AFTER_SCRATCH_REMOVE: std::cell::Cell<Option<fn()>> = const { std::cell::Cell::new(None) };
}

// The test executable's global allocator is `tests::input_allocations`,
// which forwards to `alloc::CountingAllocator`.

#[cfg(test)]
pub(super) fn check_buffer_limit<T: std::fmt::Debug + PartialEq, I>(
    label: &str,
    phase: Phase,
    prepare: impl Fn() -> I,
    run: impl Fn(I) -> Result<T>,
) {
    let placement = Placement::Cpu;
    let probe = |limit| {
        let allowance = ScoreAllowance::new(
            Amounts::default().with(HostBytes, limit as u128),
            Cancellation::default(),
        );
        let input = prepare();
        let result = allowance.measure_worker(|| {
            nacre_scorer::allowance::strict_attempt(
                allowance.meter().cancellation(),
                phase,
                placement,
                || run(input),
            )
        });
        (allowance, result)
    };
    let (measured, result) = probe(usize::MAX);
    let expected = result.unwrap();
    let demand = measured.measured_host_peak();
    assert!(demand > 1, "{label}");
    drop(expected);
    assert_eq!(measured.accounts.heap.scope.live(), 0, "{label}");

    let refusal = |error| {
        assert!(
            matches!(error, Error::Resource(resource)
            if resource.kind == HostBytes && resource.cause == Cause::Limit
                && resource.phase == phase && resource.placement == placement),
            "{label}: {error:?}"
        );
    };
    let (empty, result) = probe(0);
    refusal(result.unwrap_err());
    assert_eq!(empty.accounts.heap.scope.live(), 0, "{label}");

    // Establish the adjacent limits on every target with native usable sizes.
    // Darwin admits a published size class and Linux the layout's planning
    // bound. Other targets admit the requested block and reconcile the
    // pointer's usable size before the buffer is returned. The ample rerun
    // checks that this host's demand is stable before the one-byte
    // boundaries are compared.
    if alloc::SUPPORTED {
        let (measured, result) = probe(usize::MAX);
        let expected = result.unwrap();
        assert_eq!(measured.measured_host_peak(), demand, "{label}");
        for limit in [demand - 1, demand, demand + 1] {
            let (allowance, result) = probe(limit);
            if limit < demand {
                refusal(result.unwrap_err());
            } else {
                assert_eq!(result.unwrap(), expected, "{label}");
            }
            assert!(allowance.measured_host_peak() <= limit, "{label}");
            assert_eq!(allowance.accounts.heap.scope.live(), 0, "{label}");
        }
    }
    println!("{label}: {demand} peak backing bytes");
}

#[test]
fn pilot_order_scoring_buffers() {
    use nacre_scorer::{A, P, SaturationCounter, kda, quantize_activations};

    let no_fixture = || ();
    check_buffer_limit("shared scorer buffer", Phase::Forward, no_fixture, |()| {
        let mut values = nacre_scorer::allowance::buffer(113)?;
        values.resize(113, 7_u32);
        Ok(values)
    });
    check_buffer_limit("activation packing", Phase::Forward, no_fixture, |()| {
        quantize_activations(&[A; 128], 32)
    });
    let inputs = [A; 8];
    check_buffer_limit("KDA normalization", Phase::Forward, no_fixture, |()| {
        kda::normalize(&inputs, &inputs)
    });
    check_buffer_limit("KDA forgetting gates", Phase::Forward, no_fixture, |()| {
        kda::decays(0, &inputs)
    });
    check_buffer_limit("KDA state", Phase::Forward, no_fixture, |()| {
        kda::HeadState::new(8)
    });
    let normalized = kda::normalize(&inputs, &inputs).unwrap();
    for (label, values) in [("KDA zero step", [0; 8]), ("KDA update", inputs)] {
        check_buffer_limit(
            label,
            Phase::Forward,
            || kda::HeadState::from_cells(8, vec![0; 64]).unwrap(),
            |mut state| {
                let mut counts = SaturationCounter::default();
                let read = state.step(&normalized, &values, &[P; 8], P as u32, &mut counts);
                if read.is_err() {
                    assert_eq!(state.cells(), &[0; 64]);
                    assert_eq!(counts, SaturationCounter::default());
                }
                Ok((read?, state))
            },
        );
    }
    super::columns::check_choice_and_pack_limits();
}

#[test]
fn pilot_order_scoring_workers() {
    use std::{hint::black_box, thread, time::Instant};

    use nacre_scorer::{
        Scorer, Sequence, V,
        allowance::{buffer, grow_buffer, strict_attempt},
    };

    use super::execution::spawn_score_worker;

    const WORKERS: usize = 3;
    const ROWS: usize = 8;
    let words = V * ROWS;
    let phase = Phase::Forward;
    let placement = Placement::Cpu;
    let allowance = |limit| {
        ScoreAllowance::new(
            Amounts::default().with(HostBytes, limit as u128),
            Cancellation::default(),
        )
    };
    let run = |words, limit, successes| {
        let operation = allowance(usize::MAX);
        let unrelated = allowance(usize::MAX);
        let capacity = Amounts::default().with(HostBytes, limit);
        let meter = Meter::new(capacity, Cancellation::default());
        let hold = Mutex::new(meter.reserve(capacity, phase, placement).unwrap());
        drop(hold.lock().unwrap());
        let account = HostAllocations::new(&hold, false);
        thread::scope(|scope| {
            let other = spawn_score_worker(&unrelated, scope, || buffer::<i32>(words).unwrap())
                .unwrap()
                .join()
                .unwrap();
            // Hold the slabs concurrently while ordering the reserves. The
            // exact buffer sizes do not include contention on the heap mutex.
            let slabs: [_; WORKERS] = std::array::from_fn(|_| {
                spawn_score_worker(&operation, scope, || {
                    strict_attempt(operation.meter().cancellation(), phase, placement, || {
                        let before = operation.accounts.heap.scope.live();
                        let (slab, charge) = account.vector::<i32>(words)?;
                        let bytes = operation.accounts.heap.scope.live() - before;
                        Ok((slab, charge, bytes))
                    })
                })
                .unwrap()
                .join()
                .unwrap()
            });
            let mut retained = 0;
            let mut native_bytes = 0;
            let logical = words * size_of::<i32>();
            for slab in &slabs {
                match slab {
                    Ok((slab, _, bytes)) => {
                        assert_eq!(slab.capacity(), words);
                        assert!(*bytes >= logical);
                        retained += 1;
                        native_bytes += bytes;
                    }
                    Err(Error::Resource(error)) => {
                        assert_eq!(error.kind, HostBytes);
                        assert_eq!(error.cause, Cause::Limit);
                        assert_eq!(error.phase, phase);
                        assert_eq!(error.placement, placement);
                    }
                    Err(error) => panic!("unexpected worker error {error:?}"),
                }
            }
            assert_eq!(retained, successes);
            assert_eq!(operation.accounts.heap.scope.live(), native_bytes);
            assert_eq!(operation.measured_host_peak(), native_bytes);
            assert!(unrelated.measured_host_peak() >= logical);
            assert_eq!(
                unrelated.accounts.heap.scope.live(),
                unrelated.measured_host_peak()
            );
            drop((other, slabs));
        });
        assert_eq!(operation.accounts.heap.scope.live(), 0);
        assert_eq!(unrelated.accounts.heap.scope.live(), 0);
        assert_eq!(meter.usage().live.get(HostBytes), 0);
        (
            meter.usage().peak_live.get(HostBytes),
            operation.measured_host_peak(),
        )
    };
    let logical = words * size_of::<i32>();
    let (demand, _) = run(words, u128::MAX, WORKERS);
    assert_eq!(demand, (logical * WORKERS) as u128);
    let (refused, refused_peak) = run(words, demand - 1, WORKERS - 1);
    assert_eq!(refused, demand - logical as u128);
    let (exact, measured_peak) = run(words, demand, WORKERS);
    let (extra, _) = run(words, demand + 1, WORKERS);
    assert_eq!((exact, extra), (demand, demand));
    let (larger, larger_peak) = run(words * 2, demand * 2, WORKERS);
    assert_eq!(larger, demand * 2);

    if alloc::SUPPORTED {
        // Darwin may reuse oversized blocks for multi-megabyte allocations.
        // Use a small native class for the byte-exact concurrent check on
        // every target with native usable sizes. The full slabs above
        // exercise the same worker path at the logical limit.
        let native_words = 19;
        let (_, native_demand) = run(native_words, u128::MAX, WORKERS);
        let probe = |limit, expected| {
            use std::sync::Barrier;

            let operation = allowance(limit);
            let start = Barrier::new(WORKERS);
            thread::scope(|scope| {
                let workers: [_; WORKERS] = std::array::from_fn(|_| {
                    scope.spawn(|| {
                        // Barrier initialization may allocate on the first
                        // wait. Attribute only the slab to the worker.
                        start.wait();
                        operation.measure_worker(|| buffer::<i32>(native_words))
                    })
                });
                let slabs = workers.map(|worker| worker.join().unwrap());
                assert_eq!(
                    slabs.iter().filter(|result| result.is_ok()).count(),
                    expected,
                    "native cap {limit}, live {}, independent demand {native_demand}",
                    operation.accounts.heap.scope.live()
                );
                for error in slabs.iter().filter_map(|result| result.as_ref().err()) {
                    assert!(matches!(error, Error::Resource(resource)
                        if resource.kind == HostBytes && resource.cause == Cause::Limit));
                }
                assert_eq!(
                    operation.accounts.heap.scope.live(),
                    expected * (native_demand / WORKERS)
                );
                assert!(operation.measured_host_peak() <= limit);
                drop(slabs);
            });
            assert_eq!(operation.accounts.heap.scope.live(), 0);
        };
        probe(native_demand - 1, WORKERS - 1);
        probe(native_demand, WORKERS);
        probe(native_demand + 1, WORKERS);
        println!(
            "{WORKERS} simultaneous small native buffers: {native_demand} usable bytes, with the last buffer refused at one byte below demand"
        );
    }

    let short = allowance(logical - 1);
    let mut reached = false;
    let refusal = short
        .accounts
        .heap
        .reserve(logical, phase, placement, &mut |_| {
            reached = true;
            panic!("shortfall reached the allocation")
        });
    assert_eq!(
        refusal,
        Err(local(
            HostBytes,
            phase,
            placement,
            Cause::Limit,
            logical as u128,
            (logical - 1) as u128,
            0
        ))
    );
    assert!(!reached);
    short.measure_worker(|| {
        assert!(buffer::<i32>(0).unwrap().is_empty());
        assert!(matches!(
            buffer::<i32>(usize::MAX),
            Err(Error::Resource(error)) if error.cause == Cause::SizeOverflow
        ));
        let mut original = buffer::<i32>(1).unwrap();
        original.push(17);
        let live = short.accounts.heap.scope.live();
        assert!(
            matches!(grow_buffer(&mut original, words), Err(Error::Resource(error))
            if error.kind == HostBytes && error.cause == Cause::Limit)
        );
        assert_eq!(original, [17]);
        assert_eq!(short.accounts.heap.scope.live(), live);
        for _ in 0..10 {
            drop(buffer::<i32>(V).unwrap());
            assert_eq!(short.accounts.heap.scope.live(), live);
        }
    });

    let config = nacre_model::Config::nacre_tiny();
    let mut weights = nacre_model::Weights::zero(config).unwrap();
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let scorer = Scorer::from_weights(&weights).unwrap();
    drop(weights);
    let item = [Sequence {
        ids: vec![0; ROWS + 1],
        first: 1,
    }];
    // Warm process-wide nonlinear tables before measuring live request
    // buffers or timing individual operations.
    let score = || scorer.score_prefill(black_box(&item), ROWS).unwrap();
    let expected = score();
    let short_forward = allowance(logical - 1);
    let refused = short_forward.measure_worker(|| scorer.score_prefill(&item, ROWS));
    assert!(matches!(refused, Err(Error::Resource(error))
        if error.kind == HostBytes && error.cause == Cause::Limit && error.requested >= logical as u128));
    assert!(short_forward.measured_host_peak() < logical);
    assert_eq!(short_forward.accounts.heap.scope.live(), 0);
    let timed = |measured| {
        let operation = allowance(usize::MAX);
        let start = Instant::now();
        thread::scope(|scope| {
            let workers: [_; WORKERS] = std::array::from_fn(|_| {
                if measured {
                    spawn_score_worker(&operation, scope, score)
                } else {
                    thread::Builder::new()
                        .stack_size(super::execution::WORKER_STACK)
                        .spawn_scoped(scope, score)
                }
                .unwrap()
            });
            for worker in workers {
                assert_eq!(worker.join().unwrap(), expected);
            }
        });
        assert_eq!(operation.accounts.heap.scope.live(), 0);
        (start.elapsed().as_nanos(), operation.measured_host_peak())
    };
    timed(false);
    timed(true);
    let mut baseline = [0; 5];
    let mut measured = [0; 5];
    let mut score_peaks = [0; 5];
    for sample in 0..baseline.len() {
        if sample % 2 == 0 {
            baseline[sample] = timed(false).0;
            (measured[sample], score_peaks[sample]) = timed(true);
        } else {
            (measured[sample], score_peaks[sample]) = timed(true);
            baseline[sample] = timed(false).0;
        }
    }
    baseline.sort_unstable();
    measured.sort_unstable();
    assert!(score_peaks.iter().all(|&peak| peak >= logical));
    println!(
        "{WORKERS} workers, {ROWS} rows of {V} logits per slab: {logical} requested bytes per slab, {demand} logically live and {measured_peak} usable bytes simultaneously. One-byte logical shortfall peak {refused_peak} usable bytes. Larger simultaneous demand {larger} logical and {larger_peak} usable bytes.",
    );
    println!(
        "Full CPU forward, median ns for {WORKERS} workers: unmeasured {}, measured {}; measured peaks {:?} bytes",
        baseline[2], measured[2], score_peaks,
    );
}

#[cfg(test)]
fn check_measured_host_reservation() {
    fn buffers(size: usize) -> [Vec<u8>; 4] {
        std::array::from_fn(|index| vec![index as u8; size + index])
    }

    let phase = Phase::Forward;
    let placement = Placement::Cpu;
    let probe = Scope::new(usize::MAX);
    let sample = probe.run(|| buffers(113));
    let demand = probe.peak();
    assert_eq!(demand, probe.live());
    drop(sample);
    assert_eq!(probe.live(), 0);

    let run = |size, demand, caller_bytes, host_bytes| {
        let budget = Arc::new(Budget::new(move || {
            Ok(nacre_host::Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: host_bytes,
                byte_limit: host_bytes,
            })
        }));
        let allowance = ScoreAllowance::with_budget(
            budget,
            Amounts::default().with(HostBytes, caller_bytes as u128),
            Cancellation::default(),
        );
        let _request = allowance.reserve(0, 0, 0, Phase::Bind, placement).unwrap();
        for _ in 0..2 {
            let actual = buffers(size);
            assert_eq!(allowance.accounts.heap.scope.live(), demand);
            let held = allowance.accounts.reserve_heap(phase, placement);
            if demand > caller_bytes || demand as u64 > host_bytes {
                assert!(matches!(held, Err(Error::Resource(error))
                    if error.kind == HostBytes && error.cause == Cause::Limit));
            } else {
                let held = held.unwrap().unwrap();
                assert_eq!(held._host.bytes(), demand as u64);
                assert_eq!(allowance.usage().held.get(HostBytes), demand as u128);
                assert!(
                    actual
                        .iter()
                        .enumerate()
                        .all(|(i, row)| row.len() == size + i)
                );
            }
            drop(actual);
            assert_eq!(allowance.accounts.heap.scope.live(), 0);
            assert_eq!(allowance.usage().held.get(HostBytes), 0);
        }
        // The host query itself can allocate while the buffers are live.
        assert!(allowance.measured_host_peak() >= demand);
    };

    for limit in [demand - 1, demand, demand + 1] {
        run(113, demand, limit, u64::MAX);
        run(113, demand, demand, limit as u64);
    }
    let larger = probe.run(|| buffers(1024));
    let larger_demand = probe.peak();
    assert!(larger_demand > demand);
    drop(larger);
    run(1024, larger_demand, demand, u64::MAX);
    run(1024, larger_demand, larger_demand, larger_demand as u64);
    println!(
        "Measured simultaneous host buffers require {demand} bytes, larger buffers require {larger_demand} bytes"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn pilot_order_scoring_scratch_extent() {
    use std::cell::{Cell, RefCell};
    #[cfg(unix)]
    use std::os::unix::fs::{FileExt, MetadataExt};

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    thread_local! {
        #[cfg(unix)]
        static BEFORE: Cell<Option<u128>> = const { Cell::new(None) };
        static PAST: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
        static METER: RefCell<Option<Meter>> = const { RefCell::new(None) };
        static HELD_AT_REMOVAL: Cell<Option<u128>> = const { Cell::new(None) };
    }
    #[cfg(unix)]
    fn observe(file: &File) {
        BEFORE.set(Some(u128::from(file.metadata().unwrap().blocks()) * 512));
    }
    #[cfg(unix)]
    fn past_plan(file: &File) {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};

        let (offset, extra) = PAST.get();
        // Fill the extra extent with data that a compressed filesystem will
        // store even if it compressed the zero-filled scratch row.
        let hash = BuildHasherDefault::<DefaultHasher>::new();
        let data: Vec<_> = (0..extra.div_ceil(8))
            .flat_map(|index| hash.hash_one(index).to_ne_bytes())
            .collect();
        file.write_all_at(&data[..extra as usize], offset).unwrap();
    }
    #[cfg(windows)]
    fn past_plan(file: &File) {
        let (offset, extra) = PAST.get();
        let len = file.metadata().unwrap().len();
        nacre_host::windows::capacity::fixture_set_file_allocation(file, offset + extra).unwrap();
        assert_eq!(file.metadata().unwrap().len(), len);
    }
    fn observe_removal() {
        METER.with_borrow(|meter| {
            HELD_AT_REMOVAL.set(Some(meter.as_ref().unwrap().usage().held.get(StorageBytes)));
        });
    }

    let root = std::env::temp_dir().join(format!(
        "nacre-scratch-extent-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    let temp = Temp(root);
    let phase = Phase::Forward;
    let logical = (nacre_scorer::V * size_of::<i32>()) as u64;
    #[cfg(unix)]
    let block = temp.0.canonicalize().unwrap().metadata().unwrap().blksize();
    #[cfg(windows)]
    let block = {
        use nacre_host::windows::{capacity::DiskBudget, files::Directory};

        let root = Directory::open(&temp.0.canonicalize().unwrap()).unwrap();
        let budget = DiskBudget::new(root.handle().try_clone_to_owned().unwrap()).unwrap();
        budget.measure().unwrap().allocation_unit.get()
    };
    let extent = logical.div_ceil(block) * block;
    let planned = u128::from(extent);
    let open = |limit: u128, sibling: u128| {
        let meter = Meter::new(
            Amounts::default().with(StorageBytes, limit),
            Cancellation::default(),
        );
        let sibling = meter
            .reserve(
                Amounts::default().with(StorageBytes, sibling),
                phase,
                Placement::Cpu,
            )
            .unwrap();
        METER.with_borrow_mut(|current| *current = Some(meter.clone()));
        HELD_AT_REMOVAL.set(None);
        let scratch = ScratchFile::open(&temp.0, &meter, phase, logical);
        (meter, sibling, scratch)
    };
    let empty = || fs::read_dir(&temp.0).unwrap().next().is_none();
    AFTER_SCRATCH_REMOVE.set(Some(observe_removal));

    #[cfg(unix)]
    let probe_bytes = {
        let path = temp.0.join("preallocation-probe");
        let file = File::create_new(&path).unwrap();
        nacre_host::preallocate(&file, logical).unwrap();
        let bytes = u128::from(file.metadata().unwrap().blocks()) * 512;
        drop(file);
        fs::remove_file(path).unwrap();
        BEFORE_SCRATCH_WRITE.set(Some(observe));
        bytes
    };
    let (meter, _, scratch) = open(u128::MAX, 0);
    let scratch = scratch.unwrap();
    #[cfg(unix)]
    {
        if probe_bytes > 0 {
            assert_eq!(BEFORE.get(), Some(scratch.allocated_bytes));
        }
        println!(
            "Preallocation probe {probe_bytes} bytes, before write {:?}",
            BEFORE.get()
        );
        BEFORE_SCRATCH_WRITE.set(None);
    }
    assert_eq!(
        meter.usage().peak_live.get(StorageBytes),
        scratch.allocated_bytes
    );
    let normal = u64::try_from(scratch.allocated_bytes).unwrap();
    #[cfg(windows)]
    assert_eq!(normal, extent);
    scratch.finish(1, phase).unwrap();
    assert_eq!(meter.usage().live.get(StorageBytes), 0);
    assert!(empty());

    // A filesystem allocation past the plan is charged as measured. It is
    // refused only when the caller's storage allowance cannot cover it.
    PAST.set((extent.max(normal), extent.saturating_sub(normal) + block));
    AFTER_SCRATCH_WRITE.set(Some(past_plan));
    let (meter, _, scratch) = open(u128::MAX, 0);
    let scratch = scratch.expect("file-backed scratch receipt past the plan");
    let measured = scratch.allocated_bytes;
    assert!(measured > planned, "{measured} <= {planned}");
    let usage = meter.usage();
    assert_eq!(usage.live.get(StorageBytes), measured);
    assert_eq!(usage.peak_held.get(StorageBytes), measured);
    scratch.finish(1, phase).unwrap();
    assert_eq!(meter.usage().live.get(StorageBytes), 0);
    assert!(empty());
    for (available, competing) in [
        (planned - 1, 0),
        (planned, 0),
        (measured - 1, 0),
        (measured - 1, planned),
        (measured, 0),
        (measured, planned),
        (measured + 1, 0),
    ] {
        let (meter, sibling, scratch) = open(available + competing, competing);
        if available < measured {
            let requested = if available < planned {
                planned
            } else {
                measured
            };
            assert!(
                matches!(&scratch, Err(Error::Resource(error))
                    if error.kind == StorageBytes && error.cause == Cause::Limit
                        && error.requested == requested && error.available == available
                        && error.used == competing && error.phase == phase
                        && error.placement == Placement::Cpu),
                "{available} available, {competing} already held: {:?}",
                scratch.err()
            );
            assert_eq!(meter.usage().allocated.get(StorageBytes), 0);
            assert_eq!(
                HELD_AT_REMOVAL.get(),
                (available >= planned).then_some(planned + competing)
            );
        } else {
            let scratch = scratch.unwrap();
            assert_eq!(scratch.allocated_bytes, measured);
            scratch.finish(3, phase).unwrap();
            let usage = meter.usage();
            assert_eq!(usage.peak_live.get(StorageBytes), measured);
            assert_eq!(usage.peak_held.get(StorageBytes), measured + competing);
            assert_eq!(usage.released.get(StorageBytes), measured);
            assert_eq!(usage.reused.get(StorageBytes), 2 * measured);
            assert_eq!(HELD_AT_REMOVAL.get(), Some(measured + competing));
        }
        assert_eq!(meter.usage().live.get(StorageBytes), 0);
        assert_eq!(meter.usage().held.get(StorageBytes), competing);
        drop(sibling);
        assert_eq!(meter.usage().held.get(StorageBytes), 0);
        assert!(empty(), "{available} available, {competing} already held");
    }
    AFTER_SCRATCH_WRITE.set(None);
    AFTER_SCRATCH_REMOVE.set(None);
    METER.with_borrow_mut(|meter| *meter = None);
    println!(
        "Scratch row {logical} logical bytes, planned extent {planned}, ordinary allocation {normal}, past-plan allocation {measured}"
    );
}

#[test]
fn pilot_order_scoring_allocation() {
    use nacre_scorer::allowance::capacity_bytes;
    use std::sync::Barrier;

    let phase = Phase::Forward;
    let placement = Placement::Cpu;
    let mut buffer = vec![0u8];
    let original = capacity_bytes::<u8>(buffer.capacity());
    buffer.try_reserve(1).unwrap();
    buffer.push(1);
    let grown = capacity_bytes::<u8>(buffer.capacity());
    assert!(grown > buffer.len() as u128);
    for available in [grown - 1, grown, grown + 1] {
        let demand = Amounts::default().with(HostBytes, available);
        let meter = Meter::new(demand, Cancellation::default());
        let hold = Mutex::new(meter.reserve(demand, phase, placement).unwrap());
        let mut live = HostAllocations::new(&hold, false).track(original).unwrap();
        if available < grown {
            assert_eq!(
                live.resize(grown),
                Err(local(
                    HostBytes,
                    phase,
                    placement,
                    Cause::Limit,
                    grown - original,
                    available - original,
                    original
                ))
            );
            assert_eq!(meter.usage().live.get(HostBytes), original);
        } else {
            live.resize(grown).unwrap();
            assert_eq!(meter.usage().peak_live.get(HostBytes), grown);
        }
        drop(live);
        assert_eq!(
            meter.usage().released.get(HostBytes),
            meter.usage().allocated.get(HostBytes)
        );
        assert_eq!(meter.usage().live.get(HostBytes), 0);
    }

    let shared = [3u8; 11].to_vec();
    let worker = [4u8; 13].to_vec();
    let shared_bytes = capacity_bytes::<u8>(shared.capacity());
    let worker_bytes = capacity_bytes::<u8>(worker.capacity());
    let simultaneous = shared_bytes + 2 * worker_bytes;
    let limit = Amounts::default()
        .with(HostBytes, simultaneous)
        .with(ScratchBytes, 2 * worker_bytes);
    let meter = Meter::new(limit, Cancellation::default());
    let shared_hold = Mutex::new(
        meter
            .reserve(
                Amounts::default().with(HostBytes, shared_bytes),
                Phase::Setup,
                placement,
            )
            .unwrap(),
    );
    let hold = Mutex::new(
        meter
            .reserve(
                Amounts::default()
                    .with(HostBytes, 2 * worker_bytes)
                    .with(ScratchBytes, 2 * worker_bytes),
                phase,
                placement,
            )
            .unwrap(),
    );
    let shared_live = HostAllocations::new(&shared_hold, false)
        .track(shared_bytes)
        .unwrap();
    let account = HostAllocations::new(&hold, true);
    let barrier = Barrier::new(3);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let mut bytes = vec![0; worker.len()];
                bytes.copy_from_slice(&worker);
                let _live = account
                    .track(capacity_bytes::<u8>(bytes.capacity()))
                    .unwrap();
                barrier.wait();
                barrier.wait();
            });
        }
        barrier.wait();
        let usage = meter.usage();
        let extra = account.track(1);
        barrier.wait();
        assert_eq!(usage.live.get(HostBytes), simultaneous);
        assert_eq!(usage.peak_live.get(HostBytes), simultaneous);
        assert_eq!(
            usage.allocations(Phase::Setup).peak_live.get(HostBytes),
            shared_bytes
        );
        assert_eq!(
            usage.allocations(phase).peak_live.get(HostBytes),
            worker_bytes * 2
        );
        assert_eq!(usage.live.get(ScratchBytes), worker_bytes * 2);
        assert!(matches!(extra, Err(Error::Resource(error)) if error.cause == Cause::Limit));
    });
    assert_eq!(meter.usage().live.get(HostBytes), shared_bytes);
    drop(shared_live);
    assert_eq!(meter.usage().live.get(HostBytes), 0);
    assert!(account.track(worker_bytes * 2).is_ok());

    let limit = Amounts::default().with(HostBytes, u128::MAX);
    let meter = Meter::new(limit, Cancellation::default());
    let hold = Mutex::new(meter.reserve(limit, phase, placement).unwrap());
    let account = HostAllocations::new(&hold, false);
    drop(account.track(u128::MAX).unwrap());
    assert!(
        matches!(account.track(1), Err(Error::Resource(error)) if error.cause == Cause::SizeOverflow)
    );
    println!(
        "CPU allocation meters, zero real device work, capacity growth {original} to {grown}, shared and simultaneous peak {simultaneous}"
    );

    check_measured_host_reservation();
    DISK_HEAP.set(Some((0, 0)));
    super::execution::check_allocation_endpoint();
    let (peak, plan) = DISK_HEAP.take().unwrap();
    assert!(peak > 0);
    println!("File-backed CPU score usable heap peak {peak} bytes, host plan charge {plan} bytes");
}

/// Run `case` in a separate test process so process-wide storage starts
/// uninitialized. The parent test checks the child's exact pass.
#[cfg(test)]
fn fresh_process_case(name: &str, case: impl FnOnce()) {
    const CHILD: &str = "NACRE_TEST_FRESH_PROCESS";
    if std::env::var_os(CHILD).is_some_and(|value| value == name) {
        case();
        return;
    }
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, path)| path);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            &format!("{module}::{name}"),
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD, name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    assert!(output.status.success(), "{name} child: {}", output.status);
    assert!(stdout.contains("test result: ok. 1 passed"), "{name} child");
}

#[cfg(test)]
const TABLE_ENTRIES: usize = 4 * nacre_scorer::A as usize + 1;

#[cfg(test)]
fn prepare_tables() -> (usize, usize) {
    use nacre_scorer::nonlinear::{prepare_activation_exp_cache, prepare_activation_sigmoid_cache};
    (
        prepare_activation_exp_cache(),
        prepare_activation_sigmoid_cache(),
    )
}

#[test]
fn pilot_order_scoring_tables() {
    fresh_process_case("pilot_order_scoring_tables", || {
        use nacre_scorer::allowance::buffer;

        let allowance = |limit: u128| {
            ScoreAllowance::new(
                Amounts::default().with(HostBytes, limit),
                Cancellation::default(),
            )
        };
        let table = TABLE_ENTRIES * size_of::<u32>();
        let process = ProcessHeap::get();
        assert_eq!(process.live(), 0);

        // Without headroom for a table the caller keeps the polynomial path
        // and initialization stays available.
        let short = allowance(table as u128 - 1);
        assert_eq!(short.measure_worker(prepare_tables), (0, 0));
        assert_eq!(short.accounts.heap.scope.live(), 0);
        assert_eq!(process.live(), 0);

        let operation = allowance(3_000_000);
        assert_eq!(
            operation.measure_worker(prepare_tables),
            (TABLE_ENTRIES, TABLE_ENTRIES)
        );
        // The tables belong to the process. The first operation keeps none
        // of their charge after its callback returns.
        assert_eq!(operation.accounts.heap.scope.live(), 0);
        let tables = process.live();
        assert!(tables >= 2 * table, "{tables}");
        let later = operation.measure_worker(|| buffer::<u8>(1_100_000));
        assert!(later.is_ok(), "{later:?}");
        drop(later);
        assert_eq!(operation.accounts.heap.scope.live(), 0);
        assert!(operation.measured_host_peak() <= 3_000_000);
        assert_eq!(process.live(), tables);
        println!(
            "Nonlinear tables: {tables} process bytes for {TABLE_ENTRIES} entries each, first operation peak {}",
            operation.measured_host_peak()
        );
    });
}

#[test]
fn pilot_order_scoring_tables_concurrent() {
    fresh_process_case("pilot_order_scoring_tables_concurrent", || {
        use std::{sync::Barrier, thread};

        const WORKERS: usize = 4;
        let table = TABLE_ENTRIES * size_of::<u32>();
        let round = || {
            let allowances: [_; WORKERS] = std::array::from_fn(|_| {
                ScoreAllowance::new(
                    Amounts::default().with(HostBytes, 3_000_000),
                    Cancellation::default(),
                )
            });
            let start = Barrier::new(WORKERS);
            let prepared = thread::scope(|scope| {
                allowances
                    .each_ref()
                    .map(|allowance| {
                        let start = &start;
                        scope.spawn(move || {
                            start.wait();
                            allowance.measure_worker(prepare_tables)
                        })
                    })
                    .map(|worker| worker.join().unwrap())
            });
            let operation_peaks = allowances
                .iter()
                .map(ScoreAllowance::measured_host_peak)
                .sum::<usize>();
            let operation_live = allowances
                .iter()
                .map(|allowance| allowance.accounts.heap.scope.live())
                .sum::<usize>();
            (prepared, operation_peaks, operation_live)
        };

        // Cold concurrent first calls build one copy of each table. A caller
        // that finds a build in progress uses the polynomial path and holds
        // no provisional copy.
        let (cold, cold_peaks, cold_live) = round();
        assert!(
            cold_peaks < table,
            "operations peaked at {cold_peaks} bytes"
        );
        assert_eq!(cold_live, 0);
        for (exps, sigmoids) in cold {
            assert!(exps == 0 || exps == TABLE_ENTRIES);
            assert!(sigmoids == 0 || sigmoids == TABLE_ENTRIES);
        }
        let buffers = ProcessHeap::get().buffers();
        assert_eq!(buffers.len(), 2, "{buffers:?}");
        for &(live, peak) in &buffers {
            assert!(live >= table);
            assert_eq!(live, peak);
        }
        let tables = ProcessHeap::get().live();

        let (warm, warm_peaks, warm_live) = round();
        assert_eq!(warm, [(TABLE_ENTRIES, TABLE_ENTRIES); WORKERS]);
        assert_eq!((warm_peaks, warm_live), (0, 0));
        assert_eq!(ProcessHeap::get().buffers(), buffers);
        println!(
            "{WORKERS} cold concurrent callers: {} table builds, {tables} process bytes, {cold_peaks} operation peak bytes",
            buffers.len()
        );
    });
}

/// The workers of one operation are inside their heap admissions at the
/// same time: the allocator's atomic charge enforces the limit, not a lock
/// held across each admission. A process-level admission, which sizes its
/// scope from the operation's headroom, waits until no operation admission
/// is in flight, and an operation admission waits for it.
#[test]
fn operation_admissions_overlap_and_tables_wait_for_them() {
    fresh_process_case(
        "operation_admissions_overlap_and_tables_wait_for_them",
        || {
            use std::{
                sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
                thread,
            };

            if !alloc::SUPPORTED {
                return;
            }
            const WORKERS: usize = 4;
            const WAIT: Duration = Duration::from_secs(10);
            let (phase, placement) = (Phase::Forward, Placement::Cpu);
            let heap = ScoreHeap::new(usize::MAX);
            // No callback below allocates, so nothing is charged while a worker
            // waits inside its admission.
            let inside = AtomicUsize::new(0);
            let seen = thread::scope(|scope| {
                let workers: [_; WORKERS] = std::array::from_fn(|_| {
                    scope.spawn(|| {
                        let mut seen = 0;
                        heap.reserve(1, phase, placement, &mut |_| {
                            inside.fetch_add(1, SeqCst);
                            let deadline = Instant::now() + WAIT;
                            while inside.load(SeqCst) < WORKERS && Instant::now() < deadline {
                                thread::yield_now();
                            }
                            seen = inside.load(SeqCst);
                            Ok(())
                        })
                        .unwrap();
                        seen
                    })
                });
                workers.map(|worker| worker.join().unwrap())
            });
            assert_eq!(seen, [WORKERS; WORKERS]);
            assert_eq!(heap.scope.live(), 0);

            let entered = AtomicBool::new(false);
            let left = AtomicBool::new(false);
            let mut overlapped = None;
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    heap.reserve(1, phase, placement, &mut |_| {
                        entered.store(true, SeqCst);
                        thread::sleep(Duration::from_millis(200));
                        left.store(true, SeqCst);
                        Ok(())
                    })
                });
                while !entered.load(SeqCst) {
                    thread::yield_now();
                }
                heap.reserve_persistent(1, phase, placement, &mut |_| {
                    overlapped = Some(!left.load(SeqCst));
                    Ok(())
                })
                .unwrap();
                worker.join().unwrap().unwrap();
            });
            assert_eq!(overlapped, Some(false));

            // An operation admission that arrives during a table admission
            // waits until the table admission has left.
            let (entered, left) = (AtomicBool::new(false), AtomicBool::new(false));
            let mut overlapped = None;
            thread::scope(|scope| {
                let table = scope.spawn(|| {
                    heap.reserve_persistent(1, phase, placement, &mut |_| {
                        entered.store(true, SeqCst);
                        thread::sleep(Duration::from_millis(200));
                        left.store(true, SeqCst);
                        Ok(())
                    })
                });
                while !entered.load(SeqCst) {
                    thread::yield_now();
                }
                heap.reserve(1, phase, placement, &mut |_| {
                    overlapped = Some(!left.load(SeqCst));
                    Ok(())
                })
                .unwrap();
                table.join().unwrap().unwrap();
            });
            assert_eq!(overlapped, Some(false));
            println!(
                "{WORKERS} operation admissions overlapped; table and operation admissions excluded each other"
            );
        },
    );
}

/// A process account on which another scoring operation releases its
/// reservation while the next reading is in flight. That moves the account
/// under the reading, which then answers busy (`WouldBlock`) for any request.
#[cfg(test)]
pub(in crate::node) struct BusyAccount {
    pub budget: Arc<Budget>,
    other: Arc<Mutex<Option<Reservation>>>,
    readings: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl BusyAccount {
    /// `on_release` is cancelled together with the release.
    pub fn new(parallelism: NonZeroUsize, bytes: u64, on_release: Option<Cancellation>) -> Self {
        let other = Arc::<Mutex<Option<Reservation>>>::default();
        let readings = Arc::<std::sync::atomic::AtomicUsize>::default();
        let (release, counted) = (Arc::clone(&other), Arc::clone(&readings));
        let budget = Arc::new(Budget::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            if let Some(held) = release.lock().unwrap().take() {
                drop(held);
                if let Some(cancellation) = &on_release {
                    cancellation.cancel();
                }
            }
            Ok(nacre_host::Capacity {
                parallelism,
                available_bytes: bytes,
                byte_limit: bytes,
            })
        }));
        Self {
            budget,
            other,
            readings,
        }
    }

    pub fn request(bytes: u64) -> Request {
        Request {
            fixed_bytes: bytes,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        }
    }

    /// Hold one worker for the other operation until the next reading.
    pub fn release_during_next_reading(&self) {
        let held = self.budget.try_reserve(&Self::request(0)).unwrap().unwrap();
        assert!(self.other.lock().unwrap().replace(held).is_none());
    }

    pub fn released(&self) -> bool {
        self.other.lock().unwrap().is_none()
    }

    pub fn readings(&self) -> usize {
        self.readings.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
#[test]
fn only_a_busy_account_is_measured_again() {
    use io::ErrorKind::{OutOfMemory, ResourceBusy, WouldBlock};

    let account = BusyAccount::new(NonZeroUsize::MIN, 1 << 20, None);
    let request = BusyAccount::request(1 << 10);
    // The bare account answers busy: this is what admission reported as a wait.
    account.release_during_next_reading();
    let before = account.readings();
    let busy = account.budget.try_reserve_with_status(&request).unwrap();
    assert_eq!(busy.err(), Some(WouldBlock));
    assert!(account.released());
    assert_eq!(account.readings() - before, 1);

    // The same request is measured again on a fresh sample and admitted.
    account.release_during_next_reading();
    let before = account.readings();
    let mut waits = 0;
    let grant = reserve_host(&account.budget, &request, || {
        waits += 1;
        Duration::from_millis(1)
    })
    .unwrap()
    .unwrap();
    assert_eq!((grant.bytes(), grant.workers()), (1 << 10, 1));
    assert_eq!((account.readings() - before, waits), (2, 1));

    // Exhausted workers and a short host are answers, never retried. The
    // wait is not even consulted.
    let before = account.readings();
    let busy = reserve_host(&account.budget, &request, || unreachable!()).unwrap();
    assert_eq!(busy.err(), Some(ResourceBusy));
    drop(grant);
    let short = reserve_host(
        &account.budget,
        &BusyAccount::request(1 << 21),
        || unreachable!(),
    )
    .unwrap();
    assert_eq!(short.err(), Some(OutOfMemory));
    assert_eq!(account.readings() - before, 2);

    // An expired wait keeps the busy answer and holds nothing.
    account.release_during_next_reading();
    let before = account.readings();
    let expired = reserve_host(&account.budget, &request, || Duration::ZERO).unwrap();
    assert_eq!(expired.err(), Some(WouldBlock));
    assert_eq!(account.readings() - before, 1);
    let all = account.budget.try_reserve(&BusyAccount::request(1 << 20));
    assert_eq!(all.unwrap().unwrap().bytes(), 1 << 20);
}

#[cfg(test)]
#[test]
fn scoring_phase_waits_out_a_busy_account_until_cancelled() {
    let placement = Placement::Cpu;
    let limit = Amounts::default().with(HostBytes, 1 << 10);
    let account = BusyAccount::new(NonZeroUsize::MIN, 1 << 20, None);
    let allowance =
        ScoreAllowance::with_budget(Arc::clone(&account.budget), limit, Cancellation::default());
    account.release_during_next_reading();
    let before = account.readings();
    let reserved = allowance.reserve(1 << 10, 0, 0, Phase::Forward, placement);
    let reserved = reserved.unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(reserved.host.bytes(), 1 << 10);
    assert_eq!(account.readings() - before, 2);
    drop(reserved);

    // A cancellation during the wait ends it with the cancellation, not a
    // contended worker.
    let cancellation = Cancellation::default();
    let account = BusyAccount::new(NonZeroUsize::MIN, 1 << 20, Some(cancellation.clone()));
    let allowance = ScoreAllowance::with_budget(Arc::clone(&account.budget), limit, cancellation);
    account.release_during_next_reading();
    let before = account.readings();
    let cancelled = allowance.reserve(1 << 10, 0, 0, Phase::Forward, placement);
    assert!(matches!(cancelled, Err(Error::Resource(error))
        if error.cause == Cause::Cancelled));
    assert_eq!(account.readings() - before, 1);
    assert_eq!(allowance.usage().held.get(HostBytes), 0);
}
