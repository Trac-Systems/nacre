use std::{
    io,
    num::NonZeroUsize,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

/// A fresh reading of the process's available resources.
pub struct Capacity {
    pub parallelism: NonZeroUsize,
    pub available_bytes: u64,
    pub byte_limit: u64,
}

/// Memory bytes in the three independently measured Windows dimensions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryBytes {
    pub physical: u64,
    pub commit: u64,
    pub address_space: u64,
}

impl MemoryBytes {
    fn uniform(bytes: u64, separate: bool) -> Self {
        Self {
            physical: bytes,
            commit: if separate { bytes } else { 0 },
            address_space: if separate { bytes } else { 0 },
        }
    }

    fn zip(self, other: Self, op: impl Fn(u64, u64) -> u64) -> Self {
        Self {
            physical: op(self.physical, other.physical),
            commit: op(self.commit, other.commit),
            address_space: op(self.address_space, other.address_space),
        }
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            physical: self.physical.checked_add(other.physical)?,
            commit: self.commit.checked_add(other.commit)?,
            address_space: self.address_space.checked_add(other.address_space)?,
        })
    }

    fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            physical: self.physical.checked_sub(other.physical)?,
            commit: self.commit.checked_sub(other.commit)?,
            address_space: self.address_space.checked_sub(other.address_space)?,
        })
    }

    #[cfg(windows)]
    fn covers(self, demand: Self) -> bool {
        demand.zip(self, u64::saturating_sub) == Self::default()
    }
}

// The account's usage lock protects updates to all three credits. Relaxed
// atomics retain shared access without another lock inside a reservation.
#[derive(Default)]
struct ReflectedMemory {
    physical: AtomicU64,
    commit: AtomicU64,
    address_space: AtomicU64,
}

impl ReflectedMemory {
    fn load(&self) -> MemoryBytes {
        MemoryBytes {
            physical: self.physical.load(Ordering::Relaxed),
            commit: self.commit.load(Ordering::Relaxed),
            address_space: self.address_space.load(Ordering::Relaxed),
        }
    }

    fn store(&self, bytes: MemoryBytes) {
        self.physical.store(bytes.physical, Ordering::Relaxed);
        self.commit.store(bytes.commit, Ordering::Relaxed);
        self.address_space
            .store(bytes.address_space, Ordering::Relaxed);
    }
}

/// Whether the Windows reading includes the full outer job chain.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobVisibility {
    Complete,
    Incomplete,
    Unspecified,
}

/// Live supply and the visibility of the job limits that contributed to it.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryMeasurement {
    pub bytes: MemoryBytes,
    pub jobs: JobVisibility,
}

struct Sample {
    memory: MemoryBytes,
    #[cfg(windows)]
    jobs: JobVisibility,
    parallelism: NonZeroUsize,
    byte_limit: u64,
}

#[derive(Clone, Copy)]
enum MemoryPromise {
    All,
    CommitOnly,
}

/// Work with a fixed resident cost and two successive phases. Setup and the
/// worker buffers share the same space. A request reserves at least one worker.
#[derive(Clone, Copy)]
pub struct Request {
    pub fixed_bytes: u64,
    pub setup_bytes: u64,
    pub workers: NonZeroUsize,
    pub max_buffers: usize,
    pub bytes_per_buffer: u64,
}

#[derive(Default)]
struct Usage {
    revision: u64,
    dataset_revision: u64,
    bytes: u64,
    pending: MemoryBytes,
    workers: usize,
    dataset_writers: usize,
    #[cfg(windows)]
    active_ranges: usize,
    parked_writers: usize,
    window: Option<WindowPhase>,
}

impl Usage {
    fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowPhase {
    Gathering,
    Reading,
}

struct Account {
    usage: Mutex<Usage>,
    measuring: AtomicBool,
    writers_ready: Condvar,
    #[cfg(windows)]
    memory_changed: Condvar,
    window_released: Condvar,
    measure: Box<dyn Fn() -> io::Result<Sample> + Send + Sync>,
    separate_memory: bool,
    reclaim_idle: OnceLock<fn() -> bool>,
}

/// One admission account shared by the work that uses this allowance.
pub struct Budget(Arc<Account>);

impl Budget {
    pub fn new(measure: impl Fn() -> io::Result<Capacity> + Send + Sync + 'static) -> Self {
        Self::with_sample(false, move || {
            let capacity = measure()?;
            Ok(Sample {
                memory: MemoryBytes {
                    physical: capacity.available_bytes,
                    ..Default::default()
                },
                #[cfg(windows)]
                jobs: JobVisibility::Unspecified,
                parallelism: capacity.parallelism,
                byte_limit: capacity.byte_limit,
            })
        })
    }

    /// Build a Windows account from a live memory reading, worker allowance
    /// and independent caller byte ceiling, in that order.
    #[cfg(windows)]
    pub fn new_with_memory(
        measure: impl Fn() -> io::Result<(MemoryBytes, NonZeroUsize, u64)> + Send + Sync + 'static,
    ) -> Self {
        Self::new_with_memory_measurement(move || {
            let (bytes, parallelism, byte_limit) = measure()?;
            Ok((
                MemoryMeasurement {
                    bytes,
                    jobs: JobVisibility::Unspecified,
                },
                parallelism,
                byte_limit,
            ))
        })
    }

    /// Build a Windows account that preserves job visibility in its grants.
    #[cfg(windows)]
    pub fn new_with_memory_measurement(
        measure: impl Fn() -> io::Result<(MemoryMeasurement, NonZeroUsize, u64)> + Send + Sync + 'static,
    ) -> Self {
        Self::with_sample(true, move || {
            let (memory, parallelism, byte_limit) = measure()?;
            Ok(Sample {
                memory: memory.bytes,
                jobs: memory.jobs,
                parallelism,
                byte_limit,
            })
        })
    }

    /// Verify supply before launching and again with the suspended process's
    /// actual commit visible. Return the native result even if the second
    /// check fails so the caller can drain it before returning its credit.
    #[cfg(windows)]
    pub(crate) fn with_revalidated_launch<T>(
        &self,
        launch: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        use io::ErrorKind::{OutOfMemory, ResourceBusy, WouldBlock};

        let account = &self.0;
        let _reading = Reading::begin(account).ok_or(WouldBlock)?;
        let validate = || {
            let snapshot = Snapshot::from(&*account.try_usage()?.ok_or(WouldBlock)?);
            let sample = (account.measure)()?;
            let usage = account.try_usage()?.ok_or(WouldBlock)?;
            if usage.revision != snapshot.revision
                || usage.dataset_revision != snapshot.dataset_revision
            {
                return Err(WouldBlock.into());
            }
            if usage.workers > sample.parallelism.get() {
                return Err(ResourceBusy.into());
            }
            if !sample.memory.covers(snapshot.pending) || sample.byte_limit < usage.bytes {
                return Err(if usage.active_ranges != 0 {
                    WouldBlock
                } else {
                    OutOfMemory
                }
                .into());
            }
            Ok(())
        };
        validate()?;
        let result = launch()?;
        Ok((result, validate()))
    }

    fn with_sample(
        separate_memory: bool,
        measure: impl Fn() -> io::Result<Sample> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Account {
            usage: Mutex::default(),
            measuring: AtomicBool::new(false),
            writers_ready: Condvar::new(),
            #[cfg(windows)]
            memory_changed: Condvar::new(),
            window_released: Condvar::new(),
            measure: Box::new(measure),
            separate_memory,
            reclaim_idle: OnceLock::new(),
        }))
    }

    /// Register the cache pool's idle-only reclaim function.
    pub fn set_idle_reclaimer(&self, reclaim: fn() -> bool) {
        let _ = self.0.reclaim_idle.set(reclaim);
    }

    /// Try releasing one idle allocation before retrying an admission.
    pub fn reclaim_idle(&self) -> bool {
        self.0.reclaim_idle.get().is_some_and(|reclaim| reclaim())
    }

    /// Measure and reserve together. A contended or exhausted account yields
    /// no reservation and can be retried. Measurement failures are explicit.
    pub fn try_reserve(&self, request: &Request) -> io::Result<Option<Reservation>> {
        Ok(self.try_reserve_with_status(request)?.ok())
    }

    /// Rejections distinguish a busy account (`WouldBlock`), exhausted worker
    /// slots (`ResourceBusy`) and insufficient memory (`OutOfMemory`).
    /// The outer error reports a failed capacity reading or account failure.
    pub fn try_reserve_with_status(
        &self,
        request: &Request,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        self.reserve(request, MemoryPromise::All, None, || Duration::MAX)
    }

    /// Measure and reserve within the caller's remaining wait budget.
    /// An expired wait returns `Interrupted`, while an in-flight sample retains its permit.
    pub fn try_reserve_within(
        &self,
        request: &Request,
        remaining: impl FnMut() -> Duration,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        self.reserve(request, MemoryPromise::All, None, remaining)
    }

    /// Reserve commit and address space for work that will first touch its
    /// pages later. A single-dimension account reserves memory as usual.
    /// Rejections use the same error kinds as `try_reserve_with_status`.
    pub fn try_reserve_commit_only(
        &self,
        request: &Request,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        self.reserve(request, MemoryPromise::CommitOnly, None, || Duration::MAX)
    }

    /// Retry after a changing dataset made the prior reading inconclusive.
    /// Keep a separate retry flag, initially false, for each pending admission.
    /// Report the caller's remaining wait budget, or zero to stop waiting.
    pub fn try_reserve_retrying(
        &self,
        request: &Request,
        retry: &mut bool,
        remaining: impl FnMut() -> Duration,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        self.reserve(request, MemoryPromise::All, Some(retry), remaining)
    }

    fn reserve(
        &self,
        request: &Request,
        promise: MemoryPromise,
        retry: Option<&mut bool>,
        mut remaining: impl FnMut() -> Duration,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        use io::ErrorKind::{OutOfMemory, WouldBlock};

        let Some(reading) = Reading::begin(&self.0) else {
            return Ok(Err(WouldBlock));
        };
        let Some(mut usage) = self.0.try_usage()? else {
            return Ok(Err(WouldBlock));
        };
        if retry.as_deref() == Some(&true) && usage.dataset_writers != 0 {
            if usage.parked_writers != 0 {
                return Ok(Err(WouldBlock));
            }
            usage.window = Some(WindowPhase::Gathering);
            #[cfg(windows)]
            self.0.memory_changed.notify_all();
            drop(usage);
            let grant = reading.measure_window(request, remaining)?;
            *retry.expect("coordinated retry") = matches!(grant, Err(WouldBlock));
            return Ok(grant);
        }

        let snapshot = Snapshot::from(&*usage);
        drop(usage);
        let capacity = if retry.is_none() {
            match remaining() {
                Duration::ZERO => return Err(io::ErrorKind::Interrupted.into()),
                Duration::MAX => (self.0.measure)()?,
                _ => reading.measure_bounded(&mut remaining)?,
            }
        } else {
            (self.0.measure)()?
        };
        let Some(mut usage) = self.0.try_usage()? else {
            return Ok(Err(WouldBlock));
        };
        let dataset_advanced = usage.dataset_revision != snapshot.dataset_revision;
        let grant = self
            .0
            .reserve_sample(request, promise, &mut usage, snapshot, capacity);
        if let Some(retry) = retry {
            // A native write can precede its completion callback. Verify an
            // apparent shortfall with the writers parked before evicting.
            *retry = dataset_advanced
                || (usage.dataset_writers != 0 && matches!(grant, Err(OutOfMemory)));
            if *retry {
                return Ok(Err(WouldBlock));
            }
        }
        Ok(grant)
    }
}

struct Snapshot {
    revision: u64,
    dataset_revision: u64,
    pending: MemoryBytes,
}

impl From<&Usage> for Snapshot {
    fn from(usage: &Usage) -> Self {
        Self {
            revision: usage.revision,
            dataset_revision: usage.dataset_revision,
            pending: usage.pending,
        }
    }
}

impl Account {
    fn try_usage(&self) -> io::Result<Option<MutexGuard<'_, Usage>>> {
        match self.usage.try_lock() {
            Ok(usage) => Ok(Some(usage)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => Err(io::Error::other("work resource account")),
        }
    }

    fn lock_usage(&self) -> MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(|error| error.into_inner())
    }

    #[cfg(windows)]
    fn wait_for_reading(&self, time: Duration, writer: bool) {
        let usage = self.lock_usage();
        if self.measuring.load(Ordering::Acquire) && (!writer || usage.window.is_none()) {
            drop(
                self.memory_changed
                    .wait_timeout(usage, time)
                    .unwrap_or_else(|error| error.into_inner()),
            );
        }
    }

    fn release_window(&self, usage: &mut Usage) {
        if usage.window.take().is_some() {
            self.writers_ready.notify_one();
            self.window_released.notify_all();
        }
    }

    fn notify_if_ready(&self, usage: &Usage) {
        if usage.window == Some(WindowPhase::Gathering)
            && usage.dataset_writers == usage.parked_writers
        {
            self.writers_ready.notify_one();
        }
    }

    fn reserve_sample(
        self: &Arc<Self>,
        request: &Request,
        promise: MemoryPromise,
        usage: &mut Usage,
        snapshot: Snapshot,
        capacity: Sample,
    ) -> Result<Reservation, io::ErrorKind> {
        use io::ErrorKind::{OutOfMemory, ResourceBusy, WouldBlock};

        if usage.revision != snapshot.revision
            || usage.dataset_revision != snapshot.dataset_revision
        {
            return Err(WouldBlock);
        }
        let workers = request
            .workers
            .get()
            .min(capacity.parallelism.get().saturating_sub(usage.workers));
        if workers == 0 {
            return Err(ResourceBusy);
        }
        let remaining = capacity.memory.zip(snapshot.pending, u64::saturating_sub);
        let physical_promised = !self.separate_memory || matches!(promise, MemoryPromise::All);
        let mut available = capacity.byte_limit.saturating_sub(usage.bytes);
        if physical_promised {
            available = available.min(remaining.physical);
        }
        if self.separate_memory {
            available = available.min(remaining.commit).min(remaining.address_space);
        }
        let Some(spare) = available.checked_sub(request.fixed_bytes) else {
            return Err(OutOfMemory);
        };
        if spare < request.setup_bytes {
            return Err(OutOfMemory);
        }

        let buffers = request.max_buffers.min(workers).min(
            spare
                .checked_div(request.bytes_per_buffer)
                .map_or(usize::MAX, |count| {
                    usize::try_from(count).unwrap_or(usize::MAX)
                }),
        );
        if request.max_buffers != 0 && buffers == 0 {
            return Err(OutOfMemory);
        }
        let bytes = request.fixed_bytes
            + request
                .setup_bytes
                .max(buffers as u64 * request.bytes_per_buffer);
        usage.bytes += bytes;
        usage.workers += workers;
        let reservation = Reservation {
            account: Arc::clone(self),
            bytes,
            #[cfg(windows)]
            jobs: capacity.jobs,
            physical_promised: AtomicBool::new(physical_promised),
            #[cfg(windows)]
            page_padding: AtomicU64::new(0),
            #[cfg(windows)]
            in_flight_physical: AtomicU64::new(0),
            #[cfg(windows)]
            handoff_credit: ReflectedMemory::default(),
            reflected: ReflectedMemory::default(),
            workers,
            buffers,
        };
        usage.pending = usage
            .pending
            .zip(reservation.promised_memory(), |a, b| a + b);
        Ok(reservation)
    }
}

// Poll cancellation while waiting for a range or a host query. This
// interval does not limit how long a live writer has to report its range.
const WINDOW_POLL: Duration = Duration::from_millis(5);

struct Reading(Arc<Account>);

impl Reading {
    fn begin(account: &Arc<Account>) -> Option<Arc<Self>> {
        account
            .measuring
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Arc::new(Self(Arc::clone(account))))
    }

    #[cfg(windows)]
    fn wait(
        account: &Arc<Account>,
        remaining: &mut dyn FnMut() -> Duration,
    ) -> io::Result<Arc<Self>> {
        loop {
            let time = remaining();
            if time.is_zero() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if let Some(reading) = Self::begin(account) {
                return Ok(reading);
            }
            account.wait_for_reading(time.min(WINDOW_POLL), false);
        }
    }

    #[cfg(windows)]
    fn check_memory(
        self: &Arc<Self>,
        remaining: &mut dyn FnMut() -> Duration,
        demand: impl Fn(&Usage) -> io::Result<MemoryBytes>,
    ) -> io::Result<MutexGuard<'_, Usage>> {
        use io::ErrorKind::{Interrupted, OutOfMemory};

        let account = &self.0;
        loop {
            let time = remaining();
            if time.is_zero() {
                return Err(Interrupted.into());
            }
            let usage = account.lock_usage();
            let pending = demand(&usage)?;
            let snapshot = Snapshot::from(&*usage);
            drop(usage);
            let sample = if time != Duration::MAX {
                self.measure_bounded(remaining)?
            } else {
                (account.measure)()?
            };
            let usage = account.lock_usage();
            if usage.revision == snapshot.revision
                && usage.dataset_revision == snapshot.dataset_revision
            {
                if sample.memory.covers(pending) && sample.byte_limit >= usage.bytes {
                    return Ok(usage);
                }
                if usage.active_ranges == 0 {
                    return Err(OutOfMemory.into());
                }
            }
            // A shortfall with an outstanding write may include pages both
            // in the sample and in pending. No new ranges start while this
            // reader is held. Allow the live ranges to report their credit.
            let mut writing = usage.active_ranges != 0;
            drop(usage);
            loop {
                let time = remaining();
                if time.is_zero() {
                    return Err(Interrupted.into());
                }
                if !writing {
                    break;
                }
                let usage = account.lock_usage();
                if usage.active_ranges == 0 {
                    break;
                }
                let (usage, _) = account
                    .memory_changed
                    .wait_timeout(usage, time.min(WINDOW_POLL))
                    .unwrap_or_else(|error| error.into_inner());
                writing = usage.active_ranges != 0;
            }
        }
    }

    fn measure_window(
        self: Arc<Self>,
        request: &Request,
        mut remaining: impl FnMut() -> Duration,
    ) -> io::Result<Result<Reservation, io::ErrorKind>> {
        use io::ErrorKind::{Interrupted, WouldBlock};

        let account = &self.0;
        let _window = Window(account);
        let snapshot = loop {
            let time = remaining();
            if time.is_zero() {
                return Err(Interrupted.into());
            }
            let mut usage = account.lock_usage();
            if usage.window.is_none() {
                return Ok(Err(WouldBlock));
            }
            if usage.dataset_writers == usage.parked_writers {
                usage.window = Some(WindowPhase::Reading);
                break Snapshot::from(&*usage);
            }
            drop(
                account
                    .writers_ready
                    .wait_timeout(usage, time.min(WINDOW_POLL))
                    .unwrap_or_else(|error| error.into_inner()),
            );
        };

        let result = self.measure_bounded(&mut remaining)?;
        let mut usage = account.lock_usage();
        if usage.window.is_none() {
            return Ok(Err(WouldBlock));
        }
        Ok(account.reserve_sample(request, MemoryPromise::All, &mut usage, snapshot, result))
    }

    fn measure_bounded(
        self: &Arc<Self>,
        remaining: &mut dyn FnMut() -> Duration,
    ) -> io::Result<Sample> {
        use io::ErrorKind::Interrupted;

        if remaining().is_zero() {
            return Err(Interrupted.into());
        }

        // An in-flight query retains its permit even if the caller stops waiting.
        let (send, receive) = mpsc::channel();
        let worker = Arc::clone(self);
        thread::Builder::new()
            .name("nacre-memory-reading".into())
            .spawn(move || {
                let result = (worker.0.measure)();
                drop(worker);
                let _ = send.send(result);
            })?;
        loop {
            let time = remaining();
            if time.is_zero() {
                return Err(Interrupted.into());
            }
            match receive.recv_timeout(time.min(WINDOW_POLL)) {
                Ok(result) => {
                    if remaining().is_zero() {
                        return Err(Interrupted.into());
                    }
                    return result;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("work capacity reading stopped"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        #[cfg(windows)]
        let _usage = self.0.separate_memory.then(|| self.0.lock_usage());
        self.0.measuring.store(false, Ordering::Release);
        #[cfg(windows)]
        self.0.memory_changed.notify_all();
    }
}

struct Window<'a>(&'a Account);

impl Drop for Window<'_> {
    fn drop(&mut self) {
        self.0.release_window(&mut self.0.lock_usage());
    }
}

/// A live dataset range loop. Register before its first native write and
/// keep the guard until the loop exits, including on failure or unwind.
pub struct DatasetWriter<'a>(&'a Reservation);

impl DatasetWriter<'_> {
    /// Credit the range and wait for release unless the writer group stopped.
    /// The owner sets the stop flag before invalidating the window.
    pub fn credit(&self, bytes: u64, stopped: &AtomicBool) {
        self.park(self.credit_range(bytes), stopped);
    }

    /// Checkpoint after a metered range has published its physical credit.
    #[cfg(windows)]
    pub fn metered_checkpoint(&self, stopped: &AtomicBool) {
        self.park(self.0.account.lock_usage(), stopped);
    }

    fn park(&self, mut usage: MutexGuard<'_, Usage>, stopped: &AtomicBool) {
        let account = &self.0.account;
        if usage.window.is_some() && !stopped.load(Ordering::Acquire) {
            usage.parked_writers += 1;
            account.notify_if_ready(&usage);
            usage = account
                .window_released
                .wait_while(usage, |usage| usage.window.is_some())
                .unwrap_or_else(|error| error.into_inner());
            usage.parked_writers -= 1;
        }
    }

    /// Credit the range on a caller-thread writer that must poll its own stop.
    pub fn credit_while(&self, bytes: u64, mut keep_running: impl FnMut() -> bool) -> bool {
        self.credit_within(bytes, || running_time(keep_running()))
    }

    /// Credit a range and wait for a reading window only while time remains.
    pub fn credit_within(&self, bytes: u64, remaining: impl FnMut() -> Duration) -> bool {
        self.checkpoint(self.credit_range(bytes), remaining)
    }

    /// Checkpoint after a metered range on a caller-thread writer.
    #[cfg(windows)]
    pub fn metered_checkpoint_while(&self, mut keep_running: impl FnMut() -> bool) -> bool {
        self.metered_checkpoint_within(|| running_time(keep_running()))
    }

    /// Wait for a reading window after a metered range within the caller's allowance.
    #[cfg(windows)]
    pub fn metered_checkpoint_within(&self, remaining: impl FnMut() -> Duration) -> bool {
        self.checkpoint(self.0.account.lock_usage(), remaining)
    }

    fn checkpoint<'a>(
        &'a self,
        mut usage: MutexGuard<'a, Usage>,
        mut remaining: impl FnMut() -> Duration,
    ) -> bool {
        let account = &self.0.account;
        if usage.window.is_none() {
            return true;
        }
        usage.parked_writers += 1;
        let parked = ParkedWriter(account);
        account.notify_if_ready(&usage);
        while usage.window.is_some() {
            drop(usage);
            let time = remaining();
            if time.is_zero() {
                return false;
            }
            usage = account.lock_usage();
            if usage.window.is_none() {
                break;
            }
            let (waiting, _) = account
                .window_released
                .wait_timeout(usage, time.min(WINDOW_POLL))
                .unwrap_or_else(|error| error.into_inner());
            usage = waiting;
        }
        drop(usage);
        drop(parked);
        true
    }

    /// Revalidate the outstanding demand before a native dataset write. A
    /// cancelled writer can leave while another operation owns the reader.
    /// Each newly touched page contributes to exactly one range's cost.
    #[cfg(windows)]
    pub fn begin_range(
        &self,
        physical: u64,
        keep_running: &mut dyn FnMut() -> bool,
    ) -> io::Result<Option<DatasetRange<'_>>> {
        if !keep_running() {
            return Ok(None);
        }
        self.begin_range_within(physical, keep_running, || Duration::MAX)
    }

    /// Revalidate a range within the same allowance used for dataset allocation.
    /// Progress checks run while waiting for the reading permit.
    #[cfg(windows)]
    pub fn begin_range_within(
        &self,
        physical: u64,
        keep_running: &mut dyn FnMut() -> bool,
        mut remaining: impl FnMut() -> Duration,
    ) -> io::Result<Option<DatasetRange<'_>>> {
        use io::ErrorKind::InvalidInput;

        let charge = self.0;
        let account = &charge.account;
        let mut reading = Reading::begin(account);
        while reading.is_none() {
            let mut available = || {
                if keep_running() {
                    remaining()
                } else {
                    Duration::ZERO
                }
            };
            if !self.checkpoint(account.lock_usage(), &mut available) {
                return Ok(None);
            }
            let time = available();
            if time.is_zero() {
                return Ok(None);
            }
            account.wait_for_reading(time.min(WINDOW_POLL), true);
            reading = Reading::begin(account);
        }
        let reading = reading.expect("writer owns reading permit");
        let mut stopped = false;
        let mut check_wait = || {
            let time = remaining();
            stopped = time.is_zero();
            time
        };
        // A meter can also return Interrupted, so track who requested a stop.
        let mut usage = match reading.check_memory(&mut check_wait, |usage| {
            let own = charge.promised_memory().physical - charge.reflected.load().physical;
            let in_flight = charge.in_flight_physical.load(Ordering::Relaxed);
            let ranges = in_flight
                .checked_add(physical)
                .filter(|&ranges| ranges <= own)
                .ok_or(InvalidInput)?;
            let other = usage.pending.physical - own;
            let payload = own.saturating_sub(charge.page_padding.load(Ordering::Relaxed));
            // Edge padding is charged to competing admissions. For this
            // writer, validate the outstanding payload and all pages that
            // it and its active siblings can fault in.
            Ok(MemoryBytes {
                physical: other + payload.max(ranges),
                ..MemoryBytes::default()
            })
        }) {
            Ok(usage) => usage,
            Err(_) if stopped => return Ok(None),
            Err(error) => return Err(error),
        };
        usage.active_ranges += 1;
        charge
            .in_flight_physical
            .fetch_add(physical, Ordering::Relaxed);
        Ok(Some(DatasetRange {
            charge,
            physical,
            complete: false,
        }))
    }

    fn credit_range(&self, bytes: u64) -> MutexGuard<'_, Usage> {
        let mut usage = self.0.account.lock_usage();
        if !self
            .0
            .update_resident_with(&mut usage, true, |resident| resident.checked_add(bytes))
        {
            drop(usage);
            panic!("dataset range exceeds reservation");
        }
        usage
    }
}

fn running_time(keep_running: bool) -> Duration {
    if keep_running {
        Duration::MAX
    } else {
        Duration::ZERO
    }
}

impl Drop for DatasetWriter<'_> {
    fn drop(&mut self) {
        let account = &self.0.account;
        let mut usage = account.lock_usage();
        usage.dataset_writers -= 1;
        account.notify_if_ready(&usage);
    }
}

struct ParkedWriter<'a>(&'a Account);

impl Drop for ParkedWriter<'_> {
    fn drop(&mut self) {
        let mut usage = self.0.lock_usage();
        usage.parked_writers -= 1;
        // A stop or a panicking stop callback invalidates the reading before
        // the writer leaves its range loop.
        self.0.release_window(&mut usage);
    }
}

/// A native range whose physical cost was checked before it started.
#[cfg(windows)]
pub struct DatasetRange<'a> {
    charge: &'a Reservation,
    physical: u64,
    complete: bool,
}

#[cfg(windows)]
impl DatasetRange<'_> {
    /// Transfer the newly touched pages to the host reading before the next
    /// checkpoint. A range error or unwind releases the in-flight marker.
    pub fn complete(mut self) {
        self.complete = true;
    }
}

#[cfg(windows)]
impl Drop for DatasetRange<'_> {
    fn drop(&mut self) {
        let charge = self.charge;
        let mut usage = charge.account.lock_usage();
        if self.complete {
            let reflected = charge.reflected.load();
            let updated = MemoryBytes {
                physical: reflected.physical + self.physical,
                ..reflected
            };
            // The range reserved these bytes before starting, so no other
            // credit can have consumed them.
            charge
                .update_reflected(&mut usage, reflected, updated)
                .expect("reserved dataset range credit");
        }
        usage.active_ranges -= 1;
        charge
            .in_flight_physical
            .fetch_sub(self.physical, Ordering::Relaxed);
        usage.dataset_revision = usage.dataset_revision.wrapping_add(1);
        self.charge.account.memory_changed.notify_all();
    }
}

/// A charge held until its owner releases the work or native allocation.
pub struct Reservation {
    account: Arc<Account>,
    #[cfg(windows)]
    jobs: JobVisibility,
    bytes: u64,
    physical_promised: AtomicBool,
    #[cfg(windows)]
    page_padding: AtomicU64,
    #[cfg(windows)]
    in_flight_physical: AtomicU64,
    #[cfg(windows)]
    handoff_credit: ReflectedMemory,
    reflected: ReflectedMemory,
    workers: usize,
    buffers: usize,
}

impl Reservation {
    pub fn workers(&self) -> usize {
        self.workers
    }

    pub fn buffers(&self) -> usize {
        self.buffers
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Job visibility of the sample that admitted this provisional promise.
    #[cfg(windows)]
    pub fn job_visibility(&self) -> JobVisibility {
        self.jobs
    }

    fn promised_memory(&self) -> MemoryBytes {
        let mut memory = MemoryBytes::uniform(self.bytes, self.account.separate_memory);
        if !self.physical_promised.load(Ordering::Relaxed) {
            memory.physical = 0;
        }
        #[cfg(windows)]
        {
            memory.physical += self.page_padding.load(Ordering::Relaxed);
        }
        memory
    }

    /// Move uninitialized bytes or worker slots to an independent owner.
    pub fn split(&mut self, bytes: u64, workers: usize) -> Self {
        let reflected = self.reflected.load();
        let initialized = reflected
            .physical
            .max(reflected.commit)
            .max(reflected.address_space);
        #[cfg(windows)]
        assert_eq!(
            *self.page_padding.get_mut(),
            0,
            "dataset charge is dedicated"
        );
        assert!(bytes <= self.bytes - initialized && workers <= self.workers);
        self.bytes -= bytes;
        self.workers -= workers;
        Self {
            account: Arc::clone(&self.account),
            #[cfg(windows)]
            jobs: self.jobs,
            bytes,
            physical_promised: AtomicBool::new(*self.physical_promised.get_mut()),
            #[cfg(windows)]
            page_padding: AtomicU64::new(0),
            #[cfg(windows)]
            in_flight_physical: AtomicU64::new(0),
            #[cfg(windows)]
            handoff_credit: ReflectedMemory::default(),
            reflected: ReflectedMemory::default(),
            workers,
            buffers: 0,
        }
    }

    /// Record fully resident bytes now reflected in the host reading. Reset
    /// before freeing resident memory if the reservation will be reused.
    /// Use the separate Windows credits for allocations that are partly touched.
    pub fn set_resident(&mut self, bytes: u64) {
        assert!(self.update_resident(false, |_| Some(bytes)));
    }

    /// Credit a completed part of this allocation as resident.
    pub fn add_resident(&self, bytes: u64) {
        assert!(self.try_add_resident(bytes));
    }

    /// Record a completed dataset range. A concurrent reading must retry.
    pub fn credit_dataset_range(&self, bytes: u64) {
        assert!(self.update_resident(true, |resident| resident.checked_add(bytes)));
    }

    /// Register a writer just before its range loop begins.
    pub fn dataset_writer(&self) -> DatasetWriter<'_> {
        let mut usage = self.account.lock_usage();
        usage.dataset_writers += 1;
        if usage.window == Some(WindowPhase::Reading) {
            self.account.release_window(&mut usage);
        }
        DatasetWriter(self)
    }

    /// Release parked writers after signalling a dataset build to stop.
    pub fn stop_dataset_writers(&self) {
        self.account.release_window(&mut self.account.lock_usage());
    }

    /// Credit resident bytes if the reservation covers them.
    pub fn try_add_resident(&self, bytes: u64) -> bool {
        self.update_resident(false, |resident| resident.checked_add(bytes))
    }

    /// Return a resident part to the pending charge before freeing it.
    /// Return false if the reservation does not hold that many resident bytes.
    pub fn remove_resident(&self, bytes: u64) -> bool {
        self.update_resident(false, |resident| resident.checked_sub(bytes))
    }

    fn update_resident(
        &self,
        dataset_range: bool,
        update: impl FnOnce(u64) -> Option<u64>,
    ) -> bool {
        self.update_resident_with(&mut self.account.lock_usage(), dataset_range, update)
    }

    fn update_resident_with(
        &self,
        usage: &mut Usage,
        dataset_range: bool,
        update: impl FnOnce(u64) -> Option<u64>,
    ) -> bool {
        let reflected = self.reflected.load();
        let Some(physical) =
            update(reflected.physical).filter(|&new| new <= self.promised_memory().physical)
        else {
            return false;
        };
        let next = if physical >= reflected.physical {
            // Fully resident bytes have also been committed and mapped. Keep
            // any earlier credit for pages that have yet to be touched.
            reflected.zip(
                MemoryBytes::uniform(physical, self.account.separate_memory),
                u64::max,
            )
        } else {
            reflected.zip(
                MemoryBytes::uniform(reflected.physical - physical, self.account.separate_memory),
                u64::saturating_sub,
            )
        };
        #[cfg(windows)]
        {
            let mut in_flight = self.handoff_credit.load();
            let Some(physical_in_flight) = in_flight
                .physical
                .checked_add(self.in_flight_physical.load(Ordering::Relaxed))
            else {
                return false;
            };
            in_flight.physical = physical_in_flight;
            let available = self.promised_memory().zip(in_flight, u64::saturating_sub);
            if !available.covers(next) {
                return false;
            }
        }
        if self.update_reflected(usage, reflected, next).is_none() {
            return false;
        }
        if dataset_range {
            usage.dataset_revision = usage.dataset_revision.wrapping_add(1);
        } else {
            usage.changed();
        }
        true
    }

    fn update_reflected(
        &self,
        usage: &mut Usage,
        old: MemoryBytes,
        new: MemoryBytes,
    ) -> Option<()> {
        let promised = self.promised_memory();
        let old_pending = promised.checked_sub(old)?;
        let new_pending = promised.checked_sub(new)?;
        usage.pending = usage
            .pending
            .checked_sub(old_pending)?
            .checked_add(new_pending)?;
        self.reflected.store(new);
        Some(())
    }

    /// Replace the credits for this reservation, relative to its start. To
    /// reuse a reservation, restore pending demand before releasing pages.
    #[cfg(windows)]
    pub fn set_memory_reflected(&mut self, reflected: MemoryBytes) -> io::Result<()> {
        if !self.has_separate_memory() || !self.promised_memory().covers(reflected) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut usage = self.account.lock_usage();
        self.update_reflected(&mut usage, self.reflected.load(), reflected)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        usage.changed();
        Ok(())
    }

    /// Whether this reservation uses independent Windows memory dimensions.
    #[cfg(windows)]
    pub fn has_separate_memory(&self) -> bool {
        self.account.separate_memory
    }

    /// Recheck pending demand, perform one allocation or first-touch step,
    /// then credit only the bytes made visible by that step and recheck.
    /// The operation must leave demand unchanged on error and must not call
    /// back into this account or otherwise mutate this reservation.
    /// A failed post-check returns ownership of the successful result.
    #[cfg(windows)]
    pub fn with_memory_handoff<T>(
        &self,
        consumed: MemoryBytes,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.memory_handoff(consumed, HandoffKind::Credit, None, || {
            Ok((operation()?, 0))
        })
    }

    /// Commit a private mapping under this provisional grant. The allocation
    /// must return a native commit error on failure and release partial work.
    /// A successful allocation is charged from its live post-commit reading,
    /// including mapping costs that reduced the remaining job supply.
    #[cfg(windows)]
    pub fn with_native_commit<T>(
        &self,
        bytes: u64,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.with_memory_handoff(
            MemoryBytes {
                commit: bytes,
                address_space: bytes,
                physical: 0,
            },
            || crate::windows::capacity::with_commit_admission(bytes, operation),
        )
    }

    /// The same metered step with a caller-provided wait budget.
    #[cfg(windows)]
    pub fn with_memory_handoff_while<T>(
        &self,
        consumed: MemoryBytes,
        mut remaining: impl FnMut() -> Duration,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.memory_handoff(consumed, HandoffKind::Credit, Some(&mut remaining), || {
            Ok((operation()?, 0))
        })
    }

    /// Add the reservation's physical promise and check it before first touch.
    /// A refused check or failed operation leaves the original promise intact.
    #[cfg(windows)]
    pub fn with_first_touch<T>(
        &self,
        physical: u64,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.first_touch(physical, None, operation)
    }

    /// First touch with a caller-provided wait budget.
    #[cfg(windows)]
    pub fn with_first_touch_while<T>(
        &self,
        physical: u64,
        mut remaining: impl FnMut() -> Duration,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.first_touch(physical, Some(&mut remaining), operation)
    }

    #[cfg(windows)]
    fn first_touch<T>(
        &self,
        physical: u64,
        remaining: Option<&mut dyn FnMut() -> Duration>,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.memory_handoff(
            MemoryBytes {
                physical,
                ..MemoryBytes::default()
            },
            HandoffKind::FirstTouch,
            remaining,
            || Ok((operation()?, 0)),
        )
    }

    /// Record a dataset allocation and the extra bytes in its physical page
    /// span, replacing any previous span. The allocation itself leaves the
    /// dataset payload untouched.
    #[cfg(windows)]
    pub fn with_dataset_allocation<T>(
        &self,
        payload: u64,
        operation: impl FnOnce() -> io::Result<(T, u64)>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.with_dataset_allocation_while(payload, || Duration::MAX, operation)
    }

    /// Record a dataset allocation within the caller's remaining wait budget.
    #[cfg(windows)]
    pub fn with_dataset_allocation_while<T>(
        &self,
        payload: u64,
        mut remaining: impl FnMut() -> Duration,
        operation: impl FnOnce() -> io::Result<(T, u64)>,
    ) -> io::Result<(T, io::Result<()>)> {
        self.memory_handoff(
            MemoryBytes {
                physical: 0,
                commit: payload,
                address_space: payload,
            },
            HandoffKind::DatasetAllocation,
            Some(&mut remaining),
            operation,
        )
    }

    /// Size of a base page on the Windows host.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn page_size(&self) -> u64 {
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

        let mut info = SYSTEM_INFO::default();
        // SAFETY: The buffer has the type and size required by GetSystemInfo.
        unsafe { GetSystemInfo(&mut info) };
        u64::from(info.dwPageSize)
    }

    #[cfg(windows)]
    fn memory_handoff<T>(
        &self,
        consumed: MemoryBytes,
        kind: HandoffKind,
        remaining: Option<&mut dyn FnMut() -> Duration>,
        operation: impl FnOnce() -> io::Result<(T, u64)>,
    ) -> io::Result<(T, io::Result<()>)> {
        use io::ErrorKind::{InvalidInput, OutOfMemory, WouldBlock};

        if !self.has_separate_memory() {
            return Err(InvalidInput.into());
        }
        let mut unlimited = || Duration::MAX;
        let (reading, remaining) = match remaining {
            Some(remaining) => (Reading::wait(&self.account, remaining)?, remaining),
            None => (
                Reading::begin(&self.account).ok_or(WouldBlock)?,
                &mut unlimited as &mut dyn FnMut() -> Duration,
            ),
        };
        let old_padding = self.page_padding.load(Ordering::Relaxed);
        let dataset_allocation = kind == HandoffKind::DatasetAllocation;
        let first_touch = kind == HandoffKind::FirstTouch;
        let checked_padding = if dataset_allocation { 0 } else { old_padding };
        let project = |usage: &Usage, completed: bool, padding: u64| {
            let old_promise = self.promised_memory();
            let reflected = self.reflected.load();
            let ranges = self.in_flight_physical.load(Ordering::Relaxed);
            if dataset_allocation && (ranges != 0 || reflected.physical != 0) {
                return Err(InvalidInput.into());
            }
            let mut promised = old_promise;
            let physical = if first_touch {
                self.bytes
            } else {
                old_promise
                    .physical
                    .checked_sub(old_padding)
                    .ok_or(InvalidInput)?
            };
            promised.physical = physical.checked_add(padding).ok_or(OutOfMemory)?;
            let credited = reflected.checked_add(consumed).ok_or(InvalidInput)?;
            let outstanding = promised.checked_sub(credited).ok_or(InvalidInput)?;
            if outstanding.physical < ranges {
                return Err(InvalidInput.into());
            }
            let old_pending = old_promise.checked_sub(reflected).ok_or(InvalidInput)?;
            let next = if completed { credited } else { reflected };
            let next_pending = promised.checked_sub(next).ok_or(InvalidInput)?;
            let pending = usage
                .pending
                .checked_sub(old_pending)
                .ok_or(InvalidInput)?
                .checked_add(next_pending)
                .ok_or(OutOfMemory)?;
            Ok((pending, next))
        };
        let usage = reading.check_memory(remaining, |usage| {
            project(usage, false, checked_padding).map(|(pending, _)| pending)
        })?;
        // The reading permit excludes other handoffs. Reserve the credit
        // under the balance lock against resident updates and active ranges.
        self.handoff_credit.store(consumed);
        let mut credit = HandoffCredit(Some(self));
        drop(usage);
        if remaining().is_zero() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let (result, padding) = operation()?;
        let padding = if dataset_allocation {
            padding
        } else {
            old_padding
        };

        // Check the dataset's payload on allocation. Its page padding is
        // charged to competing admissions and checked before ranges touch it.
        let status = reading.check_memory(remaining, |usage| {
            project(usage, true, checked_padding).map(|(pending, _)| pending)
        });
        let (mut usage, status) = match status {
            Ok(usage) => (usage, Ok(())),
            Err(error) => (self.account.lock_usage(), Err(error)),
        };
        credit.release(&mut usage);
        let (pending, reflected) = match project(&usage, true, padding) {
            Ok(balance) => balance,
            Err(error) => return Ok((result, Err(error))),
        };
        if first_touch {
            self.physical_promised.store(true, Ordering::Relaxed);
        }
        self.page_padding.store(padding, Ordering::Relaxed);
        usage.pending = pending;
        self.reflected.store(reflected);
        usage.changed();
        Ok((result, status))
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoffKind {
    Credit,
    FirstTouch,
    DatasetAllocation,
}

#[cfg(windows)]
struct HandoffCredit<'a>(Option<&'a Reservation>);

#[cfg(windows)]
impl HandoffCredit<'_> {
    fn release(&mut self, _usage: &mut Usage) {
        if let Some(charge) = self.0.take() {
            charge.handoff_credit.store(MemoryBytes::default());
        }
    }
}

#[cfg(windows)]
impl Drop for HandoffCredit<'_> {
    fn drop(&mut self) {
        if let Some(charge) = self.0 {
            self.release(&mut charge.account.lock_usage());
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut usage = self.account.lock_usage();
        usage.bytes -= self.bytes;
        let reflected = self.reflected.load();
        let pending = self.promised_memory().zip(reflected, |a, b| a - b);
        usage.pending = usage.pending.zip(pending, |a, b| a - b);
        usage.workers -= self.workers;
        usage.changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn commit_only_request_keeps_the_scalar_limit() {
        let available = Arc::new(AtomicU64::new(0));
        let reading = Arc::clone(&available);
        let budget = Budget::new(move || {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: reading.load(Ordering::Relaxed),
                byte_limit: u64::MAX,
            })
        });
        let request = Request {
            fixed_bytes: 10,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        for bytes in [9, 10, 11] {
            available.store(bytes, Ordering::Relaxed);
            assert_eq!(
                budget.try_reserve_commit_only(&request).unwrap().is_ok(),
                bytes >= 10
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn native_commit_accounts_for_mapping_cost_and_keeps_job_visibility() {
        let room = Arc::new(AtomicU64::new(2 * 4096));
        let observed = Arc::clone(&room);
        let budget = Budget::new_with_memory_measurement(move || {
            Ok((
                MemoryMeasurement {
                    bytes: MemoryBytes {
                        commit: observed.load(Ordering::Relaxed),
                        ..MemoryBytes::uniform(u64::MAX, true)
                    },
                    jobs: JobVisibility::Incomplete,
                },
                NonZeroUsize::new(2).unwrap(),
                u64::MAX,
            ))
        });
        let request = Request {
            fixed_bytes: 4096,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let first = budget.try_reserve_commit_only(&request).unwrap().unwrap();
        let second = budget.try_reserve_commit_only(&request).unwrap().unwrap();
        assert_eq!(first.job_visibility(), JobVisibility::Incomplete);
        let (mapping, checked) = first
            .with_native_commit(4096, || {
                // Commit the payload and observed mapping overhead in this fixture.
                room.store(4095, Ordering::Relaxed);
                Ok(Box::new(42))
            })
            .unwrap();
        assert_eq!(*mapping, 42);
        assert_eq!(checked.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
        drop((mapping, first));
        room.store(2 * 4096, Ordering::Relaxed);
        assert!(budget.try_reserve_commit_only(&request).unwrap().is_ok());
        drop(second);
    }

    #[cfg(windows)]
    #[test]
    fn commit_only_promise_checks_dimensions_and_rolls_back_first_touch() {
        use io::ErrorKind::OutOfMemory;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        const VM: u64 = 2_162_688;
        const SCRATCHPAD: u64 = 2_097_152;
        let supply = Arc::new(Mutex::new(MemoryBytes::uniform(VM, true)));
        let reading = Arc::clone(&supply);
        let budget =
            Budget::new_with_memory(move || Ok((*reading.lock().unwrap(), NonZeroUsize::MIN, VM)));
        let request = Request {
            fixed_bytes: 0,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 1,
            bytes_per_buffer: VM,
        };
        for bound in ["commit", "address space"] {
            for bytes in [VM - 1, VM, VM + 1] {
                *supply.lock().unwrap() = MemoryBytes {
                    physical: VM - 1,
                    commit: if bound == "commit" { bytes } else { VM },
                    address_space: if bound == "address space" { bytes } else { VM },
                };
                let observed = budget
                    .try_reserve_commit_only(&request)
                    .unwrap()
                    .map(|charge| {
                        assert_eq!((charge.bytes(), charge.buffers()), (VM, 1));
                        assert_eq!(budget.0.lock_usage().pending.physical, 0);
                    });
                assert_eq!(
                    observed,
                    if bytes == VM - 1 {
                        Err(OutOfMemory)
                    } else {
                        Ok(())
                    }
                );
                eprintln!("commit-only VM at {bytes} {bound} bytes: {observed:?}");
            }
        }
        let mut charge = budget.try_reserve_commit_only(&request).unwrap().unwrap();
        let vm = charge.split(VM, 1);
        drop(charge);
        for physical in [VM - 1, VM, VM + 1] {
            supply.lock().unwrap().physical = physical;
            if physical == VM - 1 {
                let error = vm
                    .with_first_touch(SCRATCHPAD, || -> io::Result<()> {
                        panic!("refused touch must not run");
                    })
                    .unwrap_err();
                assert_eq!(error.kind(), OutOfMemory);
            } else if physical == VM {
                let result = vm.with_first_touch(SCRATCHPAD, || -> io::Result<()> {
                    Err(io::ErrorKind::Interrupted.into())
                });
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            } else {
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        let _ = vm.with_first_touch(SCRATCHPAD, || -> io::Result<()> {
                            panic!("injected first-touch unwind");
                        });
                    }))
                    .is_err()
                );
            }
            assert_eq!(vm.promised_memory().physical, 0);
            assert_eq!(budget.0.lock_usage().pending.physical, 0);
            assert_eq!(vm.reflected.load(), MemoryBytes::default());
        }
        supply.lock().unwrap().physical = VM;
        let ((), status) = vm
            .with_first_touch(SCRATCHPAD, || {
                supply.lock().unwrap().physical -= SCRATCHPAD;
                Ok(())
            })
            .unwrap();
        status.unwrap();
        assert_eq!(budget.0.lock_usage().pending.physical, VM - SCRATCHPAD);
        drop(vm);
        let usage = budget.0.lock_usage();
        assert_eq!(
            (usage.bytes, usage.workers, usage.pending),
            (0, 0, MemoryBytes::default())
        );
    }

    #[cfg(windows)]
    #[test]
    fn handoff_holds_its_credit_during_the_post_check() {
        const TIMEOUT: Duration = Duration::from_secs(2);
        let request = Request {
            fixed_bytes: 128,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        for bytes in [63, 64, 65] {
            let (measuring, post_check) = mpsc::channel();
            let (updated, resume) = mpsc::channel();
            let resume = Mutex::new(resume);
            let reads = AtomicUsize::new(0);
            let budget = Budget::new_with_memory(move || {
                if reads.fetch_add(1, Ordering::Relaxed) == 2 {
                    measuring.send(()).unwrap();
                    resume.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                }
                Ok((MemoryBytes::uniform(128, true), NonZeroUsize::MIN, 128))
            });
            let charge = budget.try_reserve(&request).unwrap().unwrap();
            let (value, status) = thread::scope(|scope| {
                let charge = &charge;
                scope.spawn(move || {
                    post_check.recv_timeout(TIMEOUT).unwrap();
                    let credited = charge.try_add_resident(bytes);
                    updated.send(()).unwrap();
                    assert_eq!(credited, bytes <= 64);
                });
                charge
                    .with_memory_handoff(MemoryBytes::uniform(64, true), || Ok([0; 64]))
                    .unwrap()
            });
            assert_eq!(value.len(), 64);
            status.unwrap();
            let reflected = if bytes <= 64 { 64 + bytes } else { 64 };
            assert_eq!(
                charge.reflected.load(),
                MemoryBytes::uniform(reflected, true)
            );
            assert_eq!(
                budget.0.lock_usage().pending,
                MemoryBytes::uniform(128 - reflected, true)
            );
            drop(charge);
            assert_eq!(budget.0.lock_usage().pending, MemoryBytes::default());
            assert!(budget.try_reserve(&request).unwrap().is_some());
        }
    }

    #[cfg(windows)]
    #[test]
    fn dataset_reuse_replaces_padding_and_returns_allocation_if_it_cannot_fit() {
        const PAYLOAD: u64 = 8192;
        const LIMIT: u64 = PAYLOAD + 8192;
        let budget = Budget::new_with_memory(|| {
            Ok((MemoryBytes::uniform(LIMIT, true), NonZeroUsize::MIN, LIMIT))
        });
        let request = Request {
            fixed_bytes: PAYLOAD,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        for initial in [0, 64, 4160] {
            let mut charge = budget.try_reserve(&request).unwrap().unwrap();
            for padding in [initial, 64, 0] {
                charge
                    .with_dataset_allocation(PAYLOAD, || Ok(((), padding)))
                    .unwrap()
                    .1
                    .unwrap();
                assert_eq!(
                    budget.0.lock_usage().pending,
                    MemoryBytes {
                        physical: PAYLOAD + padding,
                        ..MemoryBytes::default()
                    }
                );
                charge.set_memory_reflected(MemoryBytes::default()).unwrap();
            }
            let (value, status) = charge
                .with_dataset_allocation(PAYLOAD, || Ok((Box::new(42), u64::MAX)))
                .unwrap();
            assert_eq!(*value, 42);
            assert_eq!(status.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
            assert_eq!(
                budget.0.lock_usage().pending,
                MemoryBytes::uniform(PAYLOAD, true)
            );
            drop((value, charge));
            assert_eq!(budget.0.lock_usage().pending, MemoryBytes::default());
            for demand in [LIMIT - 1, LIMIT, LIMIT + 1] {
                assert_eq!(
                    budget
                        .try_reserve(&Request {
                            fixed_bytes: demand,
                            ..request
                        })
                        .unwrap()
                        .is_some(),
                    demand <= LIMIT
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn in_flight_ranges_share_the_physical_limit_at_a_partial_page() {
        const PAGE: u64 = 4096;
        let supply = Arc::new(AtomicU64::new(2 * PAGE));
        let reading = supply.clone();
        let budget = Budget::new_with_memory(move || {
            Ok((
                MemoryBytes {
                    physical: reading.load(Ordering::SeqCst),
                    ..MemoryBytes::uniform(u64::MAX, true)
                },
                NonZeroUsize::new(2).unwrap(),
                u64::MAX,
            ))
        });
        let request = Request {
            fixed_bytes: PAGE + 1,
            setup_bytes: 0,
            workers: NonZeroUsize::new(2).unwrap(),
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let dataset = budget.try_reserve(&request).unwrap().unwrap();
        let ((), status) = dataset
            .with_dataset_allocation(PAGE + 1, || Ok(((), PAGE - 1)))
            .unwrap();
        status.unwrap();
        supply.store(PAGE + 1, Ordering::SeqCst);
        let first = dataset.dataset_writer();
        let last = dataset.dataset_writer();
        let first_range = first.begin_range(PAGE, &mut || true).unwrap().unwrap();
        assert!(last.begin_range(PAGE, &mut || false).unwrap().is_none());
        first_range.complete();
        for physical in [PAGE - 1, PAGE, PAGE + 1] {
            supply.store(physical, Ordering::SeqCst);
            let result = last.begin_range(PAGE, &mut || true);
            assert_eq!(result.is_ok(), physical >= PAGE);
            if let Err(error) = result {
                assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            }
            eprintln!("last partial dataset page with {physical} free bytes");
        }
        last.begin_range(PAGE, &mut || true)
            .unwrap()
            .unwrap()
            .complete();
        assert_eq!(budget.0.lock_usage().pending, MemoryBytes::default());
        drop((first, last));
        drop(dataset);
        let usage = budget.0.lock_usage();
        assert_eq!(
            (usage.pending, usage.bytes, usage.workers),
            (MemoryBytes::default(), 0, 0)
        );
    }

    #[cfg(windows)]
    #[test]
    fn inconsistent_touch_reading_expires_without_holding_the_account() {
        use io::ErrorKind::{Interrupted, WouldBlock};
        use std::time::Instant;

        const PAGE: u64 = 4096;
        let calls = Arc::new(AtomicUsize::new(0));
        let retry_started = Arc::new(AtomicBool::new(false));
        let physical = Arc::new(AtomicU64::new(2 * PAGE));
        let (release, gate) = mpsc::channel();
        let meter = Budget::new_with_memory({
            let (calls, retry_started, physical) =
                (calls.clone(), retry_started.clone(), physical.clone());
            let gate = Mutex::new(gate);
            move || {
                if calls.fetch_add(1, Ordering::SeqCst) == 4 {
                    retry_started.store(true, Ordering::SeqCst);
                    gate.lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                }
                Ok((
                    MemoryBytes {
                        physical: physical.load(Ordering::SeqCst),
                        commit: u64::MAX,
                        address_space: u64::MAX,
                    },
                    NonZeroUsize::new(3).unwrap(),
                    u64::MAX,
                ))
            }
        });
        let request = Request {
            fixed_bytes: PAGE,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let dataset = meter.try_reserve(&request).unwrap().unwrap();
        let vm = meter.try_reserve(&request).unwrap().unwrap();
        let writer = dataset.dataset_writer();
        let mut range = writer.begin_range(PAGE, &mut || true).unwrap();
        physical.store(PAGE, Ordering::SeqCst);

        let deadline = Instant::now() + Duration::from_secs(5);
        let refused = vm.with_first_touch_while(
            PAGE,
            || {
                if calls.load(Ordering::SeqCst) >= 4
                    && let Some(range) = range.take()
                {
                    range.complete();
                }
                if retry_started.load(Ordering::SeqCst) {
                    Duration::ZERO
                } else {
                    deadline.saturating_duration_since(Instant::now())
                }
            },
            || -> io::Result<()> { panic!("expired first touch") },
        );
        assert_eq!(refused.unwrap_err().kind(), Interrupted);
        assert!(retry_started.load(Ordering::SeqCst));
        assert_eq!(meter.0.lock_usage().active_ranges, 0);
        assert_eq!(
            meter.try_reserve_with_status(&request).unwrap().err(),
            Some(WouldBlock)
        );
        release.send(()).unwrap();
        let ((), status) = vm
            .with_first_touch_while(
                PAGE,
                || deadline.saturating_duration_since(Instant::now()),
                || {
                    physical.store(0, Ordering::SeqCst);
                    Ok(())
                },
            )
            .unwrap();
        status.unwrap();
        drop(range);
        drop(writer);
        drop(dataset);
        drop(vm);
        let usage = meter.0.lock_usage();
        assert_eq!(usage.pending, MemoryBytes::default());
        assert_eq!((usage.bytes, usage.workers), (0, 0));
    }

    #[test]
    fn falling_headroom_distinguishes_pending_and_resident_bytes() {
        let available = Arc::new(AtomicU64::new(10));
        let reading = Arc::clone(&available);
        let budget = Budget::new(move || {
            Ok(Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: reading.load(Ordering::Relaxed),
                byte_limit: 10,
            })
        });
        let request = Request {
            fixed_bytes: 0,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 1,
            bytes_per_buffer: 5,
        };
        let mut first = budget.try_reserve(&request).unwrap().unwrap();
        available.store(9, Ordering::Relaxed);
        assert!(budget.try_reserve(&request).unwrap().is_none());
        available.store(5, Ordering::Relaxed);
        first.set_resident(5);
        for free in [4, 5, 6] {
            available.store(free, Ordering::Relaxed);
            assert_eq!(budget.try_reserve(&request).unwrap().is_some(), free >= 5);
        }
        available.store(4, Ordering::Relaxed);
        drop(first);
        assert!(budget.try_reserve(&request).unwrap().is_none());
    }

    #[test]
    fn account_rejects_a_reading_that_overlaps_a_residency_change() {
        use std::{io::ErrorKind::WouldBlock, sync::mpsc, thread, time::Duration};

        let (measuring, started) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        let calls = AtomicU64::new(0);
        let budget = Budget::new(move || {
            if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                measuring.send(()).unwrap();
                paused
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap();
            }
            Ok(Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: 10,
                byte_limit: 10,
            })
        });
        let request = Request {
            fixed_bytes: 5,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let charge = budget.try_reserve(&request).unwrap().unwrap();
        thread::scope(|scope| {
            let reading = scope.spawn(|| budget.try_reserve_with_status(&request).unwrap().err());
            started.recv_timeout(Duration::from_secs(2)).unwrap();
            charge.add_resident(5);
            let contender = budget.try_reserve_with_status(&request).unwrap().err();
            resume.send(()).unwrap();
            assert_eq!(contender, Some(WouldBlock));
            assert_eq!(reading.join().unwrap(), Some(WouldBlock));
        });
    }

    #[test]
    fn dataset_retry_pairs_pending_with_free_memory_in_both_orders() {
        for after_credit in [false, true] {
            check_dataset_retry(after_credit, false);
        }
    }

    #[test]
    fn dataset_retry_survives_another_requests_refusal() {
        check_dataset_retry(false, true);
    }

    #[test]
    fn cancelled_dataset_retry_releases_writers_during_the_reading() {
        check_open_window(true);
    }

    #[test]
    fn ordinary_changes_invalidate_a_dataset_retry() {
        check_open_window(false);
    }

    fn check_open_window(cancel: bool) {
        use io::ErrorKind::{Interrupted, WouldBlock};

        const TIMEOUT: Duration = Duration::from_secs(2);
        let (measuring, started) = mpsc::channel();
        let (resume, end_reading) = mpsc::channel();
        let end_reading = Mutex::new(end_reading);
        let readings = AtomicUsize::new(0);
        let budget = Budget::new(move || {
            if readings.fetch_add(1, Ordering::Relaxed) == 1 {
                measuring.send(()).unwrap();
                end_reading.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
            Ok(Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: 256,
                byte_limit: 256,
            })
        });
        let request = Request {
            fixed_bytes: 128,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let dataset = budget.try_reserve(&request).unwrap().unwrap();
        let cancelled = AtomicBool::new(false);
        let (ready, ready_to_write) = mpsc::channel();
        let (write, start_range) = mpsc::channel();
        let (resumed, writer_resumed) = mpsc::channel();
        let (finished, result) = mpsc::channel();
        thread::scope(|scope| {
            let dataset = &dataset;
            scope.spawn(move || {
                let stopped = AtomicBool::new(false);
                // This writer has already exited when the retry starts.
                dataset.dataset_writer().credit(32, &stopped);
                let writer = dataset.dataset_writer();
                ready.send(()).unwrap();
                start_range.recv_timeout(TIMEOUT).unwrap();
                writer.credit(32, &stopped);
                resumed.send(()).unwrap();
            });
            ready_to_write.recv_timeout(TIMEOUT).unwrap();
            let (budget, cancelled) = (&budget, &cancelled);
            scope.spawn(move || {
                let mut write = Some(write);
                let mut retry = true;
                let grant = budget.try_reserve_retrying(&request, &mut retry, || {
                    if let Some(write) = write.take() {
                        write.send(()).unwrap();
                    }
                    if cancelled.load(Ordering::Acquire) {
                        Duration::ZERO
                    } else {
                        TIMEOUT
                    }
                });
                finished.send(grant.map(|grant| grant.err())).unwrap();
            });
            started.recv_timeout(TIMEOUT).unwrap();
            if cancel {
                cancelled.store(true, Ordering::Release);
                let outcome = result.recv_timeout(TIMEOUT);
                let writer = writer_resumed.recv_timeout(TIMEOUT);
                // Even with the window closed, the query owns the read permit.
                let contending = budget.try_reserve_with_status(&request).unwrap();
                resume.send(()).unwrap();
                assert_eq!(outcome.unwrap().unwrap_err().kind(), Interrupted);
                writer.unwrap();
                assert_eq!(contending.err(), Some(WouldBlock));
            } else {
                dataset.add_resident(1);
                resume.send(()).unwrap();
                assert_eq!(
                    result.recv_timeout(TIMEOUT).unwrap().unwrap(),
                    Some(WouldBlock)
                );
                writer_resumed.recv_timeout(TIMEOUT).unwrap();
            }
        });
    }

    #[test]
    fn staggered_dataset_retry_waits_for_both_live_ranges() {
        use io::ErrorKind::OutOfMemory;

        const LIGHT: u64 = 270_663_680;
        const DATASET: u64 = 256;
        const WAIT: Duration = Duration::from_millis(250);
        const TIMEOUT: Duration = Duration::from_secs(2);
        for spare in [LIGHT - 1, LIGHT, LIGHT + 1] {
            let touched = AtomicU64::new(0);
            let reads = Arc::new(AtomicUsize::new(0));
            let budget = Budget::new({
                let reads = Arc::clone(&reads);
                move || {
                    let touched = if reads.fetch_add(1, Ordering::Relaxed) == 0 {
                        0
                    } else {
                        128
                    };
                    Ok(Capacity {
                        parallelism: NonZeroUsize::new(3).unwrap(),
                        available_bytes: DATASET + spare - touched,
                        byte_limit: u64::MAX,
                    })
                }
            });
            let request = Request {
                fixed_bytes: LIGHT,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            };
            let dataset = budget
                .try_reserve(&Request {
                    fixed_bytes: DATASET,
                    workers: NonZeroUsize::new(2).unwrap(),
                    ..request
                })
                .unwrap()
                .unwrap();
            let stopped = AtomicBool::new(false);
            let (ready, registered) = mpsc::channel();
            let (fast_go, fast_range) = mpsc::channel();
            let (slow_go, slow_range) = mpsc::channel();
            thread::scope(|scope| {
                for range in [fast_range, slow_range] {
                    let (dataset, touched, stopped) = (&dataset, &touched, &stopped);
                    let ready = ready.clone();
                    scope.spawn(move || {
                        let writer = dataset.dataset_writer();
                        ready.send(()).unwrap();
                        range.recv_timeout(TIMEOUT).unwrap();
                        touched.fetch_add(64, Ordering::Relaxed);
                        writer.credit(64, stopped);
                    });
                }
                registered.recv_timeout(TIMEOUT).unwrap();
                registered.recv_timeout(TIMEOUT).unwrap();
                let mut fast = Some(fast_go);
                let mut slow = Some(slow_go);
                let mut elapsed = Duration::ZERO;
                let result = budget
                    .try_reserve_retrying(&request, &mut true, || {
                        if let Some(go) = fast.take() {
                            go.send(()).unwrap();
                        } else if slow.is_some() && budget.0.lock_usage().parked_writers == 1 {
                            // The fast writer is still parked when the slow
                            // range finishes beyond the previous group cutoff.
                            assert_eq!(touched.load(Ordering::Relaxed), 64);
                            assert_eq!(reads.load(Ordering::Relaxed), 1);
                            elapsed = Duration::from_millis(115);
                            slow.take().unwrap().send(()).unwrap();
                        }
                        WAIT - elapsed
                    })
                    .unwrap();
                assert_eq!(result.err(), (spare < LIGHT).then_some(OutOfMemory));
                assert_eq!(elapsed, Duration::from_millis(115));
                assert_eq!(reads.load(Ordering::Relaxed), 2);
            });
        }
    }

    #[test]
    fn writer_stop_invalidates_an_in_flight_reading() {
        use io::ErrorKind::WouldBlock;

        const TIMEOUT: Duration = Duration::from_secs(2);
        let (measuring, started) = mpsc::channel();
        let (resume, end_reading) = mpsc::channel();
        let end_reading = Mutex::new(end_reading);
        let reads = AtomicUsize::new(0);
        let budget = Budget::new(move || {
            if reads.fetch_add(1, Ordering::Relaxed) == 1 {
                measuring.send(()).unwrap();
                end_reading.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
            Ok(Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: 256,
                byte_limit: 256,
            })
        });
        let request = Request {
            fixed_bytes: 128,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        let dataset = budget.try_reserve(&request).unwrap().unwrap();
        let stopped = AtomicBool::new(false);
        let (ready, registered) = mpsc::channel();
        let (write, range) = mpsc::channel();
        let (drained, writer_done) = mpsc::channel();
        thread::scope(|scope| {
            let (dataset, stopped) = (&dataset, &stopped);
            scope.spawn(move || {
                let writer = dataset.dataset_writer();
                ready.send(()).unwrap();
                range.recv_timeout(TIMEOUT).unwrap();
                assert!(!writer.credit_while(64, || !stopped.load(Ordering::Acquire)));
                drop(writer);
                drained.send(()).unwrap();
            });
            registered.recv_timeout(TIMEOUT).unwrap();
            let reading = scope.spawn(|| {
                let mut write = Some(write);
                budget.try_reserve_retrying(&request, &mut true, || {
                    if let Some(write) = write.take() {
                        write.send(()).unwrap();
                    }
                    TIMEOUT
                })
            });
            started.recv_timeout(TIMEOUT).unwrap();
            stopped.store(true, Ordering::Release);
            let drained = writer_done.recv_timeout(TIMEOUT);
            let competing = budget.try_reserve_with_status(&request).unwrap();
            resume.send(()).unwrap();
            drained.unwrap();
            assert_eq!(competing.err(), Some(WouldBlock));
            assert_eq!(reading.join().unwrap().unwrap().err(), Some(WouldBlock));
        });
        assert!(budget.try_reserve(&request).unwrap().is_some());
    }

    fn check_dataset_retry(after_credit: bool, compete: bool) {
        use io::ErrorKind::{OutOfMemory, WouldBlock};
        use std::sync::mpsc;

        const LIGHT: u64 = 270_663_680;
        const DATASET: u64 = 256;
        const TIMEOUT: Duration = Duration::from_secs(2);
        for spare in [LIGHT - 1, LIGHT, LIGHT + 1] {
            let (start_first, first) = mpsc::channel();
            let (done_first, first_done) = mpsc::channel();
            let first_done = Mutex::new(first_done);
            let phase = Arc::new(AtomicUsize::new(0));
            let free = Arc::new(AtomicU64::new(DATASET + spare));
            let resumed = Arc::new(AtomicBool::new(false));
            let budget = Budget::new({
                let free = Arc::clone(&free);
                let phase = Arc::clone(&phase);
                let resumed = Arc::clone(&resumed);
                move || {
                    let before = free.load(Ordering::Relaxed);
                    let available_bytes = match phase.load(Ordering::Relaxed) {
                        1 => {
                            start_first.send(()).unwrap();
                            first_done.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                            if after_credit {
                                free.load(Ordering::Relaxed)
                            } else {
                                before
                            }
                        }
                        3 => {
                            assert_eq!(before, DATASET + spare - 128);
                            assert!(!resumed.load(Ordering::Relaxed));
                            before
                        }
                        _ => before,
                    };
                    Ok(Capacity {
                        parallelism: NonZeroUsize::new(2).unwrap(),
                        available_bytes,
                        byte_limit: u64::MAX,
                    })
                }
            });
            let request = Request {
                fixed_bytes: LIGHT,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            };
            let dataset = budget
                .try_reserve(&Request {
                    fixed_bytes: DATASET,
                    ..request
                })
                .unwrap()
                .unwrap();
            let (ready, registered) = mpsc::channel();
            let (start_second, second) = mpsc::channel();
            thread::scope(|scope| {
                let (dataset, free, resumed) = (&dataset, &free, &resumed);
                scope.spawn(move || {
                    let writer = dataset.dataset_writer();
                    let stopped = AtomicBool::new(false);
                    ready.send(()).unwrap();
                    first.recv_timeout(TIMEOUT).unwrap();
                    free.fetch_sub(64, Ordering::Relaxed);
                    writer.credit(64, &stopped);
                    done_first.send(()).unwrap();
                    second.recv_timeout(TIMEOUT).unwrap();
                    free.fetch_sub(64, Ordering::Relaxed);
                    writer.credit(64, &stopped);
                    resumed.store(true, Ordering::Relaxed);
                });
                registered.recv_timeout(TIMEOUT).unwrap();
                phase.store(1, Ordering::Relaxed);
                let mut retry = false;
                assert_eq!(
                    budget
                        .try_reserve_retrying(&request, &mut retry, || TIMEOUT)
                        .unwrap()
                        .err(),
                    Some(WouldBlock),
                );
                if compete {
                    phase.store(2, Ordering::Relaxed);
                    let oversized = Request {
                        fixed_bytes: LIGHT + 2,
                        ..request
                    };
                    assert_eq!(
                        budget.try_reserve_with_status(&oversized).unwrap().err(),
                        Some(OutOfMemory),
                    );
                }
                phase.store(3, Ordering::Relaxed);
                let mut signal = Some(start_second);
                assert_eq!(
                    budget
                        .try_reserve_retrying(&request, &mut retry, || {
                            if let Some(start) = signal.take() {
                                start.send(()).unwrap();
                            }
                            TIMEOUT
                        })
                        .unwrap()
                        .err(),
                    (spare < LIGHT).then_some(OutOfMemory),
                    "after_credit={after_credit} compete={compete} spare={spare}",
                );
            });
            assert!(resumed.load(Ordering::Relaxed));
        }
    }
}
