//! Header work. Each resident light VM stays on its owning thread.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use nacre_codec::{Error, Hash};
use nacre_host::{Budget, Request, Reservation};
use nacre_randomx::{Cache, Vm};

const EPOCH: u128 = 2048;
const PREPARATION: u128 = 64;

/// Local failure or missing key ancestry. The caller can retry verification.
pub const WORK_UNAVAILABLE: Error = Error::InvalidValue("header work unavailable");

/// Height of the key on the parent branch for a non-genesis candidate.
pub fn work_key_height(height: u64) -> Result<u64, Error> {
    let prior = u128::from(height)
        .checked_sub(1)
        .ok_or(Error::InvalidValue("genesis has no header work"))?;
    let boundary = prior / EPOCH * EPOCH;
    u64::try_from(boundary.saturating_sub(PREPARATION))
        .map_err(|_| Error::InvalidValue("work key height"))
}

pub fn preparation_height(height: u64) -> bool {
    u128::from(height) % EPOCH == EPOCH - PREPARATION
}

/// Key to prepare once its block is checked and before that key takes effect.
pub fn prepared_key_height(height: u64) -> Option<u64> {
    let height = u128::from(height);
    let offset = height % EPOCH;
    let preparation = EPOCH - PREPARATION;
    if offset < preparation {
        return None;
    }
    u64::try_from(height - offset + preparation).ok()
}

const LIGHT_WAIT: Duration = Duration::from_secs(30);
const LIGHT_POLL: Duration = Duration::from_millis(25);

/// Reservation for one light cache, shared by all light VMs for that key.
pub const WORK_LIGHT_CACHE_BYTES: u64 = Cache::MEMORY_BYTES;
/// Reservation for one light VM, including its scratchpad.
pub const WORK_LIGHT_VM_BYTES: u64 = Vm::MEMORY_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkVmState {
    Preparing,
    Ready,
    Failed,
}

/// Engine calls and elapsed time since this VM was created.
#[derive(Clone, Copy, Debug)]
pub struct WorkTiming {
    pub attempts: u128,
    pub hashes: u128,
    pub elapsed: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct WorkVmSample {
    pub state: WorkVmState,
    pub sampled_at: SystemTime,
    pub preparation: Option<Duration>,
    pub timing: Option<WorkTiming>,
}

/// One admission and its VM lifetime. A failed setup has no remaining VM charge.
#[derive(Clone, Copy, Debug)]
pub struct WorkVmObservation {
    /// Process-local identity shared by samples from the same admission.
    pub lifetime: u64,
    pub charged_bytes: u64,
    pub sample: WorkVmSample,
}

/// The shared cache charge and individual VM observations for one key.
#[derive(Debug)]
pub struct WorkKeyObservation {
    pub cache_bytes: u64,
    pub vms: Vec<WorkVmObservation>,
}

struct Lifetime {
    observation: Mutex<WorkVmObservation>,
    cancelled: AtomicBool,
}

impl Lifetime {
    fn new(lifetime: u64) -> Self {
        Self {
            observation: Mutex::new(WorkVmObservation {
                lifetime,
                charged_bytes: WORK_LIGHT_VM_BYTES,
                sample: WorkVmSample {
                    state: WorkVmState::Preparing,
                    sampled_at: SystemTime::now(),
                    preparation: None,
                    timing: None,
                },
            }),
            cancelled: AtomicBool::new(false),
        }
    }

    fn observe(&self) -> WorkVmObservation {
        *self
            .observation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn record_setup(&self, start: Instant, state: WorkVmState) {
        let mut observation = self
            .observation
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        observation.sample.state = state;
        observation.sample.preparation = Some(start.elapsed());
        observation.sample.sampled_at = SystemTime::now();
    }

    fn record_hash(&self, succeeded: bool, elapsed: Duration) {
        let mut observation = self
            .observation
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let sample = &mut observation.sample;
        let timing = sample.timing.get_or_insert(WorkTiming {
            attempts: 0,
            hashes: 0,
            elapsed: Duration::ZERO,
        });
        timing.attempts = timing.attempts.saturating_add(1);
        timing.hashes = timing.hashes.saturating_add(u128::from(succeeded));
        timing.elapsed = timing.elapsed.saturating_add(elapsed);
        sample.sampled_at = SystemTime::now();
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

struct ChargedCache {
    // Drop the native cache before returning its credit.
    cache: Cache,
    _charge: Reservation,
}

struct LightCache {
    key: Hash,
    cache: Option<Arc<ChargedCache>>,
    workers: Vec<Arc<Lifetime>>,
    idle: Option<Worker>,
}

#[derive(Default)]
struct LightState {
    caches: VecDeque<LightCache>,
    current: Option<Hash>,
    prepared: Option<Hash>,
    failures: Vec<(Hash, WorkVmObservation)>,
    next_lifetime: u64,
}

impl LightState {
    fn index(&self, key: &Hash) -> Option<usize> {
        self.caches.iter().position(|entry| &entry.key == key)
    }

    fn preferred(&self, key: &Hash) -> bool {
        self.current.as_ref() == Some(key) || self.prepared.as_ref() == Some(key)
    }

    fn prune_failures(&mut self, replaced: Option<&Hash>) {
        let current = self.current.as_ref();
        let prepared = self.prepared.as_ref();
        self.failures.retain(|(key, _)| {
            Some(key) != replaced && (Some(key) == current || Some(key) == prepared)
        });
    }

    fn take_idle(&mut self, keep: Option<&Hash>, obsolete_only: bool) -> Option<Worker> {
        let (index, _) = self
            .caches
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                let preferred = self.preferred(&entry.key);
                keep != Some(&entry.key)
                    && (!obsolete_only || !preferred)
                    && entry.idle.as_ref().is_some_and(|worker| {
                        obsolete_only || worker.life.observe().sample.state == WorkVmState::Ready
                    })
            })
            .min_by_key(|(_, entry)| self.preferred(&entry.key))?;
        let worker = self.caches[index].idle.take()?;
        worker.life.cancelled.store(true, Ordering::Release);
        Some(worker)
    }
}

/// A native worker owns its VM and this cache lease until its thread exits.
struct CacheLease {
    state: Weak<Mutex<LightState>>,
    key: Hash,
    life: Arc<Lifetime>,
    cache: Option<Arc<ChargedCache>>,
    setup_started: Option<Instant>,
    #[cfg(test)]
    cache_builds: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    before_vm_creation: Option<SetupHook>,
}

impl CacheLease {
    fn initialize(
        &mut self,
        charge: Option<Reservation>,
        remaining: &mut impl FnMut() -> Duration,
    ) -> Result<(), Error> {
        if remaining().is_zero() {
            return Err(WORK_UNAVAILABLE);
        }
        if let Some(mut charge) = charge {
            #[cfg(test)]
            self.cache_builds.fetch_add(1, Ordering::Relaxed);
            let cache = Cache::new_reserved_while(&self.key, &mut charge, &mut *remaining)
                .map_err(|_| WORK_UNAVAILABLE)?;
            let cache = Arc::new(ChargedCache {
                cache,
                _charge: charge,
            });
            if remaining().is_zero() {
                return Err(WORK_UNAVAILABLE);
            }
            let state = self.state.upgrade().ok_or(WORK_UNAVAILABLE)?;
            let mut state = state.lock().map_err(|_| WORK_UNAVAILABLE)?;
            let index = state.index(&self.key).expect("leased light key");
            state.caches[index].cache = Some(Arc::clone(&cache));
            self.cache = Some(cache);
        }
        Ok(())
    }
}

impl Drop for CacheLease {
    fn drop(&mut self) {
        drop(self.cache.take());
        let Some(pool) = self.state.upgrade() else {
            return;
        };
        let lock = || pool.lock().unwrap_or_else(|error| error.into_inner());
        let mut state = lock();
        let index = state.index(&self.key).expect("leased light key");
        let was_preferred = state.preferred(&self.key);
        let entry = &mut state.caches[index];
        entry.workers.retain(|life| !Arc::ptr_eq(life, &self.life));
        // A failed worker may still be parked by asynchronous preparation.
        let worker = entry
            .idle
            .take_if(|worker| Arc::ptr_eq(&worker.life, &self.life));
        let failed = self.setup_started.filter(|_| {
            !self.life.cancelled() && self.life.observe().sample.state == WorkVmState::Preparing
        });
        if entry.workers.is_empty() {
            // Keep the key and its charge visible until native cache teardown.
            // A new admission for this key waits while the cache slot is empty.
            let cache = entry.cache.take();
            drop(state);
            drop(cache);
            state = lock();
            let index = state.index(&self.key).expect("retiring light key");
            state.caches.remove(index);
        }
        if let Some(start) = failed
            && (!was_preferred || state.preferred(&self.key))
        {
            self.life.record_setup(start, WorkVmState::Failed);
            let mut observation = self.life.observe();
            observation.charged_bytes = 0;
            state.prune_failures(Some(&self.key));
            if state.failures.try_reserve(1).is_ok() {
                state.failures.push((self.key, observation));
            }
        }
        drop(state);
        drop(worker);
    }
}

#[cfg(test)]
type TestHash = Box<dyn FnOnce(&mut Vm<'_>) -> Result<Hash, nacre_randomx::Error> + Send>;

#[cfg(test)]
type SetupHook = Arc<dyn Fn(&Hash) -> Result<(), Error> + Send + Sync>;

enum HashInput {
    Header(Vec<u8>),
    #[cfg(test)]
    Test(TestHash),
}

impl HashInput {
    fn hash(self, vm: &mut Vm<'_>) -> Result<Hash, nacre_randomx::Error> {
        match self {
            Self::Header(bytes) => vm.hash(&bytes),
            #[cfg(test)]
            Self::Test(hash) => hash(vm),
        }
    }
}

struct Job {
    input: HashInput,
    reply: mpsc::SyncSender<Result<Hash, nacre_randomx::Error>>,
    // The active worker credit stays on the native thread on cancellation.
    charge: Arc<Reservation>,
}

struct Worker {
    life: Arc<Lifetime>,
    endpoint: Option<(mpsc::SyncSender<Job>, JoinHandle<()>)>,
}

impl Worker {
    fn start(
        setup: WorkerSetup,
        worker_charge: Arc<Reservation>,
        start: Instant,
        wait: Duration,
    ) -> Result<Self, Error> {
        let WorkerSetup {
            cache_charge,
            vm_charge,
            mut lease,
        } = setup;
        let life = Arc::clone(&lease.life);
        let observation = Arc::clone(&life);
        let (jobs, queue) = mpsc::sync_channel::<Job>(1);
        let setup_start = Instant::now();
        lease.setup_started = Some(setup_start);
        let worker = thread::Builder::new()
            .name("nacre-randomx-light".into())
            .spawn(move || {
                let mut remaining = || {
                    if observation.cancelled() {
                        Duration::ZERO
                    } else {
                        wait.saturating_sub(start.elapsed())
                    }
                };
                #[cfg(test)]
                let hook = lease.before_vm_creation.clone();
                #[cfg(test)]
                let key = lease.key;
                let setup = lease
                    .initialize(cache_charge, &mut remaining)
                    .and_then(|()| {
                        #[cfg(test)]
                        if let Some(hook) = hook {
                            hook(&key)?;
                        }
                        if remaining().is_zero() {
                            return Err(WORK_UNAVAILABLE);
                        }
                        let cache = &lease.cache.as_ref().expect("initialized light cache").cache;
                        let mut vm = Vm::light_reserved_while(cache, vm_charge, &mut remaining)
                            .map_err(|_| WORK_UNAVAILABLE)?;
                        vm.prepare_hash_while(&mut remaining)
                            .map_err(|_| WORK_UNAVAILABLE)?;
                        if remaining().is_zero() {
                            return Err(WORK_UNAVAILABLE);
                        }
                        Ok(vm)
                    });
                drop(worker_charge);
                let Ok(mut vm) = setup else {
                    return;
                };
                observation.record_setup(setup_start, WorkVmState::Ready);
                let active = serve(&observation, &queue, |input| input.hash(&mut vm));
                drop(vm);
                drop(active);
            })
            .map_err(|_| WORK_UNAVAILABLE)?;
        Ok(Self {
            life,
            endpoint: Some((jobs, worker)),
        })
    }

    fn jobs(&self) -> &mpsc::SyncSender<Job> {
        &self.endpoint.as_ref().expect("live light worker").0
    }

    fn running(&self) -> bool {
        self.endpoint
            .as_ref()
            .is_some_and(|(_, thread)| !thread.is_finished())
    }

    fn close(mut self) {
        self.life.cancelled.store(true, Ordering::Release);
        if let Some((jobs, thread)) = self.endpoint.take() {
            drop(jobs);
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.life.cancelled.store(true, Ordering::Release);
    }
}

fn serve(
    life: &Lifetime,
    queue: &mpsc::Receiver<Job>,
    mut hash: impl FnMut(HashInput) -> Result<Hash, nacre_randomx::Error>,
) -> Option<Arc<Reservation>> {
    for Job {
        input,
        reply,
        charge,
    } in queue
    {
        if life.cancelled() {
            return Some(charge);
        }
        let start = Instant::now();
        let result = hash(input);
        life.record_hash(result.is_ok(), start.elapsed());
        if life.cancelled() {
            return Some(charge);
        }
        drop(charge);
        let _ = reply.send(result);
    }
    None
}

struct LightPool<'a> {
    budget: &'a Budget,
    state: Arc<Mutex<LightState>>,
    // Selection changes serialize with promotion under the state lock.
    // A verifier can read the starting generation without waiting for it.
    selection_generation: AtomicU64,
    #[cfg(test)]
    cache_builds: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    before_vm_creation: Option<SetupHook>,
}

enum Admission {
    Granted(Box<Acquired>),
    Pending,
    MemoryPressure,
}

struct Acquired {
    worker_charge: Reservation,
    worker: WorkerSource,
}

enum WorkerSource {
    Idle(Worker),
    New(Box<WorkerSetup>),
}

struct WorkerSetup {
    cache_charge: Option<Reservation>,
    vm_charge: Reservation,
    lease: CacheLease,
}

impl Acquired {
    fn start(self, start: Instant, wait: Duration) -> Result<(Worker, Arc<Reservation>), Error> {
        let charge = Arc::new(self.worker_charge);
        let worker = match self.worker {
            WorkerSource::Idle(worker) => worker,
            WorkerSource::New(setup) => Worker::start(*setup, Arc::clone(&charge), start, wait)?,
        };
        Ok((worker, charge))
    }
}

impl LightPool<'_> {
    fn new(budget: &Budget) -> LightPool<'_> {
        LightPool {
            budget,
            state: Arc::default(),
            selection_generation: AtomicU64::new(0),
            #[cfg(test)]
            cache_builds: Arc::default(),
            #[cfg(test)]
            before_vm_creation: None,
        }
    }

    fn try_state(&self) -> Result<Option<MutexGuard<'_, LightState>>, Error> {
        match self.state.try_lock() {
            Ok(state) => Ok(Some(state)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => Err(WORK_UNAVAILABLE),
        }
    }

    fn reserve_with(
        &self,
        key: &Hash,
        prepare: bool,
        measure: impl FnOnce(&Request) -> std::io::Result<Result<Reservation, ErrorKind>>,
    ) -> Result<Admission, Error> {
        let layout = |state: &LightState| {
            if prepare && !state.preferred(key) {
                return None;
            }
            match state.index(key) {
                Some(i) if prepare || state.caches[i].cache.is_none() => None,
                Some(i) => Some((
                    0,
                    !state.caches[i].idle.as_ref().is_some_and(|worker| {
                        worker.life.observe().sample.state == WorkVmState::Ready
                    }),
                )),
                None => Some((WORK_LIGHT_CACHE_BYTES, true)),
            }
        };
        let Some((cache_bytes, new_vm)) = self.try_state()?.and_then(|state| layout(&state)) else {
            return Ok(Admission::Pending);
        };
        let request = Request {
            fixed_bytes: cache_bytes,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: usize::from(new_vm),
            bytes_per_buffer: WORK_LIGHT_VM_BYTES,
        };
        let grant = measure(&request).map_err(|_| WORK_UNAVAILABLE)?;
        let Some(mut state) = self.try_state()? else {
            return Ok(Admission::Pending);
        };
        if layout(&state) != Some((cache_bytes, new_vm)) {
            return Ok(Admission::Pending);
        }
        let mut charge = match grant {
            Ok(charge) => charge,
            Err(ErrorKind::OutOfMemory) => return Ok(Admission::MemoryPressure),
            Err(_) => return Ok(Admission::Pending),
        };
        let index = state.index(key);
        let worker = if new_vm {
            let lifetime = state.next_lifetime;
            state.next_lifetime = lifetime.checked_add(1).ok_or(WORK_UNAVAILABLE)?;
            let life = Arc::new(Lifetime::new(lifetime));
            let (entry, cache_charge) = if let Some(index) = index {
                let entry = &mut state.caches[index];
                entry.workers.try_reserve(1).map_err(|_| WORK_UNAVAILABLE)?;
                (entry, None)
            } else {
                state.caches.try_reserve(1).map_err(|_| WORK_UNAVAILABLE)?;
                let mut workers = Vec::new();
                workers.try_reserve(1).map_err(|_| WORK_UNAVAILABLE)?;
                state.caches.push_back(LightCache {
                    key: *key,
                    cache: None,
                    workers,
                    idle: None,
                });
                (
                    state.caches.back_mut().expect("reserved light key"),
                    Some(charge.split(cache_bytes, 0)),
                )
            };
            entry.workers.push(Arc::clone(&life));
            let lease = CacheLease {
                state: Arc::downgrade(&self.state),
                key: *key,
                life,
                cache: entry.cache.clone(),
                setup_started: None,
                #[cfg(test)]
                cache_builds: Arc::clone(&self.cache_builds),
                #[cfg(test)]
                before_vm_creation: self.before_vm_creation.clone(),
            };
            state.failures.retain(|(failed, _)| failed != key);
            WorkerSource::New(Box::new(WorkerSetup {
                lease,
                cache_charge,
                vm_charge: charge.split(WORK_LIGHT_VM_BYTES, 0),
            }))
        } else {
            let entry = &mut state.caches[index.expect("resident light key")];
            WorkerSource::Idle(entry.idle.take().expect("resident light VM"))
        };
        Ok(Admission::Granted(Box::new(Acquired {
            worker_charge: charge,
            worker,
        })))
    }

    fn evict_idle(&self, keep: Option<&Hash>) -> bool {
        let evicted = self
            .try_state()
            .ok()
            .flatten()
            .and_then(|mut state| state.take_idle(keep, false));
        if let Some(worker) = evicted {
            worker.close();
            return true;
        }
        false
    }

    fn retire_obsolete(&self) {
        loop {
            let obsolete = self.state.lock().ok().and_then(|mut state| {
                state.prune_failures(None);
                state.take_idle(None, true)
            });
            let Some(worker) = obsolete else {
                return;
            };
            if worker.life.observe().sample.state == WorkVmState::Ready {
                worker.close();
            }
            // Cancelled native setup may still be running with its leases.
        }
    }

    fn park(&self, key: &Hash, worker: Worker) {
        if let Ok(mut state) = self.state.lock()
            && state.preferred(key)
            && let Some(index) = state.index(key)
        {
            let entry = &mut state.caches[index];
            if entry.idle.is_none()
                && entry
                    .workers
                    .iter()
                    .any(|life| Arc::ptr_eq(life, &worker.life))
            {
                entry.idle = Some(worker);
            }
        }
    }

    fn prepare(&self, key: &Hash) {
        if let Ok(mut state) = self.state.lock() {
            if state.current.is_none() && state.prepared.is_none() {
                state.current = Some(*key);
            } else if state.current != Some(*key) {
                state.prepared = Some(*key);
            }
            self.selection_generation.fetch_add(1, Ordering::Relaxed);
        }
        self.retire_obsolete();
        self.prepare_key(key);
    }

    fn prepare_keys(&self, current: Option<&Hash>, upcoming: Option<&Hash>) {
        let upcoming = upcoming.filter(|key| Some(*key) != current);
        if let Ok(mut state) = self.state.lock() {
            state.current = current.copied();
            state.prepared = upcoming.copied();
            self.selection_generation.fetch_add(1, Ordering::Relaxed);
        }
        self.retire_obsolete();
        for key in current.into_iter().chain(upcoming) {
            self.prepare_key(key);
        }
    }

    fn prepare_key(&self, key: &Hash) {
        let start = Instant::now();
        if let Ok(Admission::Granted(lease)) = self.reserve_with(key, true, |request| {
            self.budget.try_reserve_with_status(request)
        }) && let Ok((worker, charge)) = lease.start(start, LIGHT_WAIT)
        {
            drop(charge);
            self.park(key, worker);
        }
    }

    #[cfg(test)]
    fn reserve(&self, key: &Hash) -> Result<Admission, Error> {
        self.reserve_with(key, false, |request| {
            self.budget.try_reserve_with_status(request)
        })
    }

    #[cfg(test)]
    fn acquire(
        &self,
        key: &Hash,
        wait: Duration,
        keep_running: impl FnMut() -> bool,
    ) -> Result<Acquired, Error> {
        let start = Instant::now();
        self.acquire_with_clock(key, wait, keep_running, || start.elapsed())
    }

    fn acquire_with_clock(
        &self,
        key: &Hash,
        wait: Duration,
        mut keep_running: impl FnMut() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<Acquired, Error> {
        let mut retry = false;
        loop {
            if !keep_running() || elapsed() >= wait {
                return Err(WORK_UNAVAILABLE);
            }
            let admission = self.reserve_with(key, false, |request| {
                let grant = self.budget.try_reserve_retrying(request, &mut retry, || {
                    if keep_running() {
                        wait.saturating_sub(elapsed())
                    } else {
                        Duration::ZERO
                    }
                })?;
                if grant.is_ok() && (!keep_running() || elapsed() >= wait) {
                    return Err(ErrorKind::Interrupted.into());
                }
                Ok(grant)
            })?;
            match admission {
                Admission::Granted(lease) => return Ok(*lease),
                Admission::MemoryPressure => {
                    if !keep_running() || elapsed() >= wait {
                        return Err(WORK_UNAVAILABLE);
                    }
                    if self.evict_idle(Some(key)) {
                        continue;
                    }
                }
                Admission::Pending => {}
            }
            thread::sleep(wait.saturating_sub(elapsed()).min(LIGHT_POLL));
        }
    }

    fn hash_while(
        &self,
        key: &Hash,
        input: HashInput,
        mut keep_running: impl FnMut() -> bool,
    ) -> Result<Hash, Error> {
        let start = Instant::now();
        let selection_generation = self.selection_generation.load(Ordering::Relaxed);
        let lease =
            self.acquire_with_clock(key, LIGHT_WAIT, &mut keep_running, || start.elapsed())?;
        let (worker, charge) = lease.start(start, LIGHT_WAIT)?;
        loop {
            let state = worker.life.observe().sample.state;
            if !keep_running() || start.elapsed() >= LIGHT_WAIT {
                if state == WorkVmState::Ready {
                    self.park(key, worker);
                }
                return Err(WORK_UNAVAILABLE);
            }
            match state {
                WorkVmState::Ready => break,
                WorkVmState::Failed => return Err(WORK_UNAVAILABLE),
                WorkVmState::Preparing if !worker.running() => return Err(WORK_UNAVAILABLE),
                WorkVmState::Preparing => {
                    thread::sleep(LIGHT_WAIT.saturating_sub(start.elapsed()).min(LIGHT_POLL))
                }
            }
        }
        if !keep_running() || start.elapsed() >= LIGHT_WAIT {
            self.park(key, worker);
            return Err(WORK_UNAVAILABLE);
        }
        {
            let mut state = self.state.lock().map_err(|_| WORK_UNAVAILABLE)?;
            if start.elapsed() >= LIGHT_WAIT {
                return Err(WORK_UNAVAILABLE);
            }
            if self.selection_generation.load(Ordering::Relaxed) == selection_generation {
                state.current = Some(*key);
                if state.prepared == Some(*key) {
                    state.prepared = None;
                }
            }
        }
        self.retire_obsolete();

        let (reply, result) = mpsc::sync_channel(1);
        worker
            .jobs()
            .try_send(Job {
                input,
                reply,
                charge,
            })
            .map_err(|_| WORK_UNAVAILABLE)?;
        while keep_running() {
            match result.recv_timeout(LIGHT_POLL) {
                Ok(result) => {
                    if !keep_running() {
                        break;
                    }
                    self.park(key, worker);
                    return result.map_err(|_| WORK_UNAVAILABLE);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(WORK_UNAVAILABLE),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        Err(WORK_UNAVAILABLE)
    }
}

fn light_pool() -> &'static LightPool<'static> {
    static LIGHT_POOL: OnceLock<LightPool<'static>> = OnceLock::new();
    LIGHT_POOL.get_or_init(|| {
        let budget = Vm::work_budget();
        budget.set_idle_reclaimer(|| light_pool().evict_idle(None));
        LightPool::new(budget)
    })
}

/// Observe the cache charge and each admitted VM lifetime for this exact key.
/// A retired or cancelled VM no longer contributes a sample.
pub fn work_key_observation(key: &Hash) -> Option<WorkKeyObservation> {
    let state = light_pool().try_state().ok()??;
    state.observe(key)
}

/// Observe the most recently sampled ready VM, or the current setup state.
pub fn work_vm_sample(key: &Hash) -> Option<WorkVmSample> {
    let state = light_pool().try_state().ok()??;
    state
        .samples(key)
        .map(|observation| observation.sample)
        .max_by_key(|sample| (sample.state == WorkVmState::Ready, sample.sampled_at))
}

/// Bytes currently charged for light caches and VMs, including in-flight setup
/// and teardown. A busy observation returns unknown.
pub fn work_light_charged_bytes() -> Option<u64> {
    let state = light_pool().try_state().ok()??;
    state.charged_bytes()
}

impl LightState {
    fn samples(&self, key: &Hash) -> impl Iterator<Item = WorkVmObservation> {
        let live = self.index(key).into_iter().flat_map(|index| {
            self.caches[index]
                .workers
                .iter()
                .filter(|life| !life.cancelled())
                .map(|life| life.observe())
        });
        live.chain(
            self.failures
                .iter()
                .find(|(failed, _)| failed == key)
                .map(|(_, observation)| *observation),
        )
    }

    fn observe(&self, key: &Hash) -> Option<WorkKeyObservation> {
        let mut vms = Vec::new();
        let workers = self
            .index(key)
            .map_or(0, |index| self.caches[index].workers.len());
        vms.try_reserve_exact(workers.checked_add(1)?).ok()?;
        vms.extend(self.samples(key));
        if vms.is_empty() {
            return None;
        }
        let cache_bytes = if self.index(key).is_some() {
            WORK_LIGHT_CACHE_BYTES
        } else {
            0
        };
        Some(WorkKeyObservation { cache_bytes, vms })
    }

    fn charged_bytes(&self) -> Option<u64> {
        self.caches.iter().try_fold(0u64, |total, entry| {
            let bytes = u64::try_from(entry.workers.len())
                .ok()?
                .checked_mul(WORK_LIGHT_VM_BYTES)?;
            total
                .checked_add(WORK_LIGHT_CACHE_BYTES)?
                .checked_add(bytes)
        })
    }
}

/// Prepare a VM for a key derived from checked ancestry.
pub fn prepare_work(key: &Hash) {
    light_pool().prepare(key);
}

/// Prepare the current and upcoming keys from one checked branch observation.
/// Preparation is advisory when the process account is temporarily occupied.
pub fn prepare_work_keys(current: Option<&Hash>, upcoming: Option<&Hash>) {
    light_pool().prepare_keys(current, upcoming);
}

/// Hash the complete canonical header using the pinned RandomX light engine.
/// A local engine failure gives no work verdict.
pub fn work_hash(key: &Hash, header: &[u8]) -> Result<Hash, Error> {
    work_hash_while(key, header, || true)
}

/// Hash a header while the caller still needs the result.
pub fn work_hash_while(
    key: &Hash,
    header: &[u8],
    keep_running: impl FnMut() -> bool,
) -> Result<Hash, Error> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(header.len())
        .map_err(|_| WORK_UNAVAILABLE)?;
    bytes.extend_from_slice(header);
    light_pool().hash_while(key, HashInput::Header(bytes), keep_running)
}

/// Exclusive proof-of-work threshold, widened to represent 2^64 at W=1.
pub fn work_threshold(work: u64) -> Result<u128, Error> {
    if !(1..=1 << 63).contains(&work) {
        return Err(Error::InvalidValue("block work range"));
    }
    Ok((1u128 << 64) / u128::from(work))
}

fn solves(digest: Hash, threshold: u128) -> bool {
    let low = u64::from_le_bytes(digest[..8].try_into().expect("low eight bytes"));
    u128::from(low) < threshold
}

/// Completed header proof checks for a process-local work key. A local
/// engine error or cancelled check supplies no proof verdict.
#[derive(Clone, Copy, Default)]
pub struct WorkProofSample {
    pub checked: u128,
    pub failed: u128,
}

const PROOF_SAMPLE_KEYS: usize = 8;
static PROOF_SAMPLES: Mutex<VecDeque<(Hash, WorkProofSample)>> = Mutex::new(VecDeque::new());

pub fn work_proof_sample(key: &Hash) -> Option<WorkProofSample> {
    let samples = PROOF_SAMPLES.lock().ok()?;
    samples
        .iter()
        .find(|(sample_key, _)| sample_key == key)
        .map(|(_, sample)| *sample)
}

fn record_proof(key: Hash, failed: bool) {
    let Ok(mut samples) = PROOF_SAMPLES.lock() else {
        return;
    };
    let mut sample = samples
        .iter()
        .position(|(sample_key, _)| *sample_key == key)
        .and_then(|index| samples.remove(index))
        .map_or_else(WorkProofSample::default, |(_, sample)| sample);
    if samples.len() == PROOF_SAMPLE_KEYS {
        samples.pop_front();
    }
    sample.checked = sample.checked.saturating_add(1);
    sample.failed = sample.failed.saturating_add(u128::from(failed));
    samples.push_back((key, sample));
}

/// Verify work over the original canonical bytes from a work header decoder.
pub fn verify_work_bytes(key: &Hash, header: &[u8], work: u64) -> Result<(), Error> {
    verify_work_bytes_while(key, header, work, || true)
}

/// Verify canonical header bytes while the caller still needs a verdict.
pub fn verify_work_bytes_while(
    key: &Hash,
    header: &[u8],
    work: u64,
    keep_running: impl FnMut() -> bool,
) -> Result<(), Error> {
    let threshold = work_threshold(work)?;
    let result = check_digest(work_hash_while(key, header, keep_running)?, threshold);
    record_proof(*key, result.is_err());
    result
}

fn check_digest(digest: Hash, threshold: u128) -> Result<(), Error> {
    if !solves(digest, threshold) {
        return Err(Error::InvalidValue("block puzzle"));
    }
    Ok(())
}

/// Apply the strict work target to a complete RandomX output.
pub fn check_work_digest(digest: Hash, work: u64) -> Result<(), Error> {
    check_digest(digest, work_threshold(work)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn measured_backend_proof_failures_are_keyed() {
        let old = [0x71; 32];
        let new = [0x72; 32];
        assert!(work_proof_sample(&old).is_none());
        record_proof(old, true);
        record_proof(old, false);
        let sample = work_proof_sample(&old).unwrap();
        assert_eq!((sample.checked, sample.failed), (2, 1));
        assert!(work_proof_sample(&new).is_none());
        record_proof(new, false);
        let sample = work_proof_sample(&new).unwrap();
        assert_eq!((sample.checked, sample.failed), (1, 0));
    }

    fn budget(cores: usize, memory: u64) -> Budget {
        Budget::new(move || {
            Ok(nacre_host::Capacity {
                parallelism: NonZeroUsize::new(cores).unwrap(),
                available_bytes: memory,
                byte_limit: memory,
            })
        })
    }

    #[test]
    fn light_capacity_at_each_vm_boundary() {
        let key = [1; 32];

        for slots in 1..=4 {
            let boundary = Cache::MEMORY_BYTES + slots * Vm::MEMORY_BYTES;
            for (memory, expected) in [
                (boundary - 1, slots - 1),
                (boundary, slots),
                (boundary + 1, slots),
            ] {
                let budget = budget(8, memory);
                let pool = LightPool::new(&budget);
                let mut charge = budget
                    .try_reserve(&Request {
                        fixed_bytes: Cache::MEMORY_BYTES,
                        setup_bytes: 0,
                        workers: NonZeroUsize::MIN,
                        max_buffers: 0,
                        bytes_per_buffer: 0,
                    })
                    .unwrap()
                    .unwrap();
                drop(charge.split(0, 1));
                let cache = Cache::new_reserved(&key, &mut charge).unwrap();
                pool.state.lock().unwrap().caches.push_back(LightCache {
                    key,
                    cache: Some(Arc::new(ChargedCache {
                        cache,
                        _charge: charge,
                    })),
                    workers: Vec::new(),
                    idle: None,
                });
                let leases: Vec<_> = (0..expected)
                    .map(|_| pool.acquire(&key, Duration::from_secs(1), || true).unwrap())
                    .collect();
                assert!(matches!(
                    pool.acquire(&key, Duration::from_millis(1), || true),
                    Err(WORK_UNAVAILABLE)
                ));
                drop(leases);
            }
        }
    }

    #[test]
    fn public_verifier_cancels_when_admission_lock_is_busy() {
        let _held = light_pool().state.lock().unwrap();
        let mut polls = 0;
        assert_eq!(
            verify_work_bytes_while(&[42; 32], b"occupied", 1, || {
                polls += 1;
                polls < 2
            }),
            Err(WORK_UNAVAILABLE)
        );
        assert_eq!(polls, 2);
    }

    #[test]
    fn light_admission_obeys_deadline_during_lock_contention() {
        let key = [42; 32];
        let budget = budget(1, Cache::MEMORY_BYTES + Vm::MEMORY_BYTES);
        let pool = LightPool::new(&budget);
        warm(&pool, &key);
        for (wait, hold, granted) in [
            (Duration::from_secs(2), Duration::from_millis(5), true),
            (Duration::from_millis(50), Duration::from_millis(100), false),
        ] {
            let lock = pool.state.lock().unwrap();
            let (proceed, started) = mpsc::channel();
            let pool = &pool;
            thread::scope(|scope| {
                let waiter = scope.spawn(move || {
                    pool.acquire(&key, wait, || {
                        let _ = proceed.send(());
                        true
                    })
                    .is_ok()
                });
                started.recv_timeout(Duration::from_secs(2)).unwrap();
                thread::sleep(hold);
                drop(lock);
                assert_eq!(waiter.join().unwrap(), granted);
            });
        }
    }

    #[test]
    fn light_admission_does_not_grant_after_a_slow_measurement() {
        let budget = Budget::new(|| {
            thread::sleep(Duration::from_millis(50));
            Ok(nacre_host::Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: Cache::MEMORY_BYTES + Vm::MEMORY_BYTES,
                byte_limit: u64::MAX,
            })
        });
        let pool = LightPool::new(&budget);
        assert!(matches!(
            pool.acquire(&[42; 32], Duration::from_millis(25), || true),
            Err(WORK_UNAVAILABLE)
        ));
        assert_eq!(pool.cache_builds.load(Ordering::Relaxed), 0);
        assert!(pool.state.lock().unwrap().caches.is_empty());
    }

    #[test]
    fn cancelled_lease_drops_while_another_verifier_measures() {
        let (measure, start) = mpsc::channel();
        let (measuring, started) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        let readings = AtomicUsize::new(0);
        let budget = Budget::new(move || {
            if readings.fetch_add(1, Ordering::Relaxed) == 1 {
                measuring.send(()).unwrap();
                paused
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap();
            }
            Ok(nacre_host::Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: 1 << 30,
                byte_limit: 1 << 30,
            })
        });
        let pool = LightPool::new(&budget);
        thread::scope(|scope| {
            let pool = &pool;
            let other = scope.spawn(move || {
                start.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(pool.reserve(&[2; 32]), Ok(Admission::Pending)));
            });
            let (finished, result) = mpsc::channel();
            scope.spawn(move || {
                let mut polls = 0;
                let result = pool.acquire(&[1; 32], LIGHT_WAIT, || {
                    polls += 1;
                    if polls == 1 {
                        return true;
                    }
                    measure.send(()).unwrap();
                    started.recv_timeout(Duration::from_secs(2)).unwrap();
                    false
                });
                finished.send(result.map(|_| ())).unwrap();
            });
            let cancelled = result.recv_timeout(Duration::from_secs(1));
            resume.send(()).unwrap();
            assert_eq!(cancelled.unwrap(), Err(WORK_UNAVAILABLE));
            other.join().unwrap();
        });
        assert!(pool.state.lock().unwrap().caches.is_empty());
        assert_eq!(pool.cache_builds.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn cancelled_cache_initialization_keeps_the_newer_current_key() {
        let budget = budget(2, 1 << 30);
        let mut pool = LightPool::new(&budget);
        let cancelled = [1; 32];
        let current = [2; 32];
        let (entered, pending) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        pool.before_vm_creation = Some(Arc::new(move |key| {
            if *key == cancelled {
                entered.send(()).unwrap();
                paused
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
            Ok(())
        }));
        let keep_running = AtomicBool::new(true);
        thread::scope(|scope| {
            let verifier = scope.spawn(|| {
                pool.hash_while(&cancelled, HashInput::Header(Vec::new()), || {
                    keep_running.load(Ordering::Acquire)
                })
            });
            pending.recv_timeout(Duration::from_secs(10)).unwrap();
            warm(&pool, &current);
            keep_running.store(false, Ordering::Release);
            assert_eq!(verifier.join().unwrap(), Err(WORK_UNAVAILABLE));
            assert!(pool.state.lock().unwrap().observe(&cancelled).is_none());
            resume.send(()).unwrap();
        });
        wait_for(|| pool.state.lock().unwrap().index(&cancelled).is_none());
        let state = pool.state.lock().unwrap();
        assert_eq!(state.current, Some(current));
        assert_eq!(
            state.charged_bytes(),
            Some(WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES)
        );
    }

    #[test]
    fn ready_verifier_keeps_a_newer_selection() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(2, 2 * cost);
        let pool = LightPool::new(&budget);
        let verifying = [1; 32];
        let selected = [2; 32];
        warm(&pool, &selected);

        for cancel in [true, false] {
            let mut selected_again = false;
            let hashed = Arc::new(AtomicBool::new(false));
            let input = HashInput::Test(Box::new({
                let hashed = Arc::clone(&hashed);
                move |_| {
                    hashed.store(true, Ordering::Release);
                    Ok([0; 32])
                }
            }));
            let result = pool.hash_while(&verifying, input, || {
                if selected_again {
                    return !cancel;
                }
                if current_sample(&pool, &verifying) == Some(WorkVmState::Ready) {
                    if cancel {
                        pool.prepare_keys(Some(&selected), None);
                    } else {
                        pool.prepare(&selected);
                    }
                    assert_eq!(current_sample(&pool, &selected), Some(WorkVmState::Ready));
                    selected_again = true;
                }
                true
            });
            assert!(selected_again);
            if cancel {
                assert_eq!(result, Err(WORK_UNAVAILABLE));
            } else {
                assert!(result.is_ok());
            }
            assert_eq!(current_sample(&pool, &selected), Some(WorkVmState::Ready));
            assert_eq!(current_sample(&pool, &verifying), None);
            wait_for(|| pool.state.lock().unwrap().index(&verifying).is_none());
            assert_eq!(hashed.load(Ordering::Acquire), !cancel);
            assert_eq!(pool.state.lock().unwrap().current, Some(selected));
        }
    }

    #[test]
    fn account_contention_preserves_idle_cache_and_polls() {
        let current = [1; 32];
        let next = [2; 32];
        for cancel in [true, false] {
            let measuring = Arc::new(Barrier::new(2));
            let readings = Arc::new(AtomicUsize::new(0));
            let budget = Budget::new({
                let measuring = Arc::clone(&measuring);
                let readings = Arc::clone(&readings);
                move || {
                    if readings.fetch_add(1, Ordering::Relaxed) == 1 {
                        measuring.wait();
                        thread::sleep(Duration::from_millis(250));
                    }
                    Ok(nacre_host::Capacity {
                        parallelism: NonZeroUsize::new(4).unwrap(),
                        available_bytes: 1 << 30,
                        byte_limit: 1 << 30,
                    })
                }
            });
            let pool = LightPool::new(&budget);
            warm(&pool, &current);
            thread::scope(|scope| {
                let holder = scope.spawn(|| {
                    budget.try_reserve(&Request {
                        fixed_bytes: 1,
                        setup_bytes: 0,
                        workers: NonZeroUsize::MIN,
                        max_buffers: 0,
                        bytes_per_buffer: 0,
                    })
                });
                measuring.wait();
                let start = Instant::now();
                let deadline = Duration::from_millis(50);
                let result = pool.acquire(&next, deadline, || {
                    !cancel || start.elapsed() < Duration::from_millis(5)
                });
                let elapsed = start.elapsed();
                assert!(matches!(result, Err(WORK_UNAVAILABLE)));
                assert!(
                    elapsed
                        >= if cancel {
                            Duration::from_millis(5)
                        } else {
                            deadline
                        }
                );
                assert!(!holder.is_finished(), "cancel={cancel}, {elapsed:?}");
                assert_eq!(readings.load(Ordering::Relaxed), 2);
                let state = pool.state.lock().unwrap();
                assert_eq!(state.caches.len(), 1);
                assert_eq!(state.caches[0].key, current);
            });
        }
    }

    #[test]
    fn light_admission_has_an_exclusive_deadline() {
        let key = [1; 32];
        for resident in [false, true] {
            let budget = budget(1, Cache::MEMORY_BYTES + Vm::MEMORY_BYTES);
            let pool = LightPool::new(&budget);
            if resident {
                warm(&pool, &key);
            }
            for nanos in [49_999_999, 50_000_000, 50_000_001] {
                let elapsed = Cell::new(Duration::ZERO);
                let mut polls = 0;
                let deadline = Duration::from_millis(50);
                let result = pool.acquire_with_clock(
                    &key,
                    deadline,
                    || {
                        polls += 1;
                        if polls == 2 {
                            elapsed.set(Duration::from_nanos(nanos));
                        }
                        true
                    },
                    || elapsed.get(),
                );
                assert_eq!(result.is_ok(), nanos < 50_000_000, "{nanos} ns");
                if resident && let Ok(lease) = result {
                    let (worker, charge) = lease.start(Instant::now(), LIGHT_WAIT).unwrap();
                    drop(charge);
                    pool.park(&key, worker);
                }
                assert_eq!(polls, 2);
            }
            assert_eq!(
                pool.state.lock().unwrap().caches.len(),
                usize::from(resident)
            );
        }
    }

    #[test]
    fn light_admission_shares_the_cold_full_search_allowance() {
        const COLD: u64 = 2_449_539_008;
        const FULL_AND_LIGHT: u64 = 2_720_202_688;
        let dataset_bytes = nacre_randomx::Dataset::memory_bytes();
        let request = Request {
            fixed_bytes: dataset_bytes,
            setup_bytes: Cache::MEMORY_BYTES,
            workers: NonZeroUsize::MIN,
            max_buffers: 1,
            bytes_per_buffer: Vm::MEMORY_BYTES,
        };
        assert_eq!(COLD, dataset_bytes + Cache::MEMORY_BYTES);
        assert_eq!(
            FULL_AND_LIGHT,
            COLD + Cache::MEMORY_BYTES + Vm::MEMORY_BYTES
        );
        for (cores, boundary, cold_fits, light_fits) in [
            (1, COLD, [false, true, true], [false; 3]),
            (2, FULL_AND_LIGHT, [true; 3], [false, true, true]),
            (1, FULL_AND_LIGHT, [true; 3], [false; 3]),
        ] {
            for ((memory, cold_fits), light_fits) in [boundary - 1, boundary, boundary + 1]
                .into_iter()
                .zip(cold_fits)
                .zip(light_fits)
            {
                let budget = budget(cores, memory);
                let pool = LightPool::new(&budget);
                let cold = budget.try_reserve(&request).unwrap();
                assert_eq!(cold.is_some(), cold_fits, "{cores} cores, {memory} bytes");
                if let Some(mut cold) = cold {
                    let _dataset = cold.split(dataset_bytes, 0);
                    cold.set_resident(Cache::MEMORY_BYTES);
                    let admission = pool.reserve(&[2; 32]).unwrap();
                    assert_eq!(
                        matches!(admission, Admission::Granted(_)),
                        light_fits,
                        "{cores} cores, {memory} bytes with full setup"
                    );
                }
            }
        }
    }

    #[test]
    fn prepared_cache_threshold() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        for memory in [
            WORK_LIGHT_CACHE_BYTES - 1,
            WORK_LIGHT_CACHE_BYTES,
            WORK_LIGHT_CACHE_BYTES + 1,
            cost - 1,
            cost,
            cost + 1,
        ] {
            let budget = budget(1, memory);
            let pool = LightPool::new(&budget);
            let key = [1; 32];
            pool.prepare(&key);
            if memory < cost {
                assert!(pool.state.lock().unwrap().observe(&key).is_none());
                continue;
            }
            wait_for(|| current_sample(&pool, &key) == Some(WorkVmState::Ready));
            assert_eq!(pool.state.lock().unwrap().charged_bytes(), Some(cost));
            pool.prepare(&key);
            assert_eq!(pool.cache_builds.load(Ordering::Relaxed), 1);
            // Reclaim the preparation and prove that its entire charge returned.
            assert!(pool.evict_idle(None));
            assert!(pool.state.lock().unwrap().observe(&key).is_none());
            assert!(budget.try_reserve(&request(memory)).unwrap().is_some());
        }
    }

    #[test]
    fn preparation_waits_for_vm_creation_and_records_failure() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(1, cost);
        let mut pool = LightPool::new(&budget);
        let key = [1; 32];
        let next = [2; 32];
        let (entered, pending) = mpsc::channel();
        let (fail, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        pool.before_vm_creation = Some(Arc::new(move |candidate| {
            if *candidate == key {
                entered.send(()).unwrap();
                paused
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
            Err(WORK_UNAVAILABLE)
        }));
        pool.prepare(&key);
        pending.recv_timeout(Duration::from_secs(10)).unwrap();
        let preparing = pool.state.lock().unwrap().observe(&key).unwrap();
        assert_eq!(preparing.cache_bytes, WORK_LIGHT_CACHE_BYTES);
        assert_eq!(preparing.vms[0].charged_bytes, WORK_LIGHT_VM_BYTES);
        let sample = preparing.vms[0].sample;
        assert_eq!(sample.state, WorkVmState::Preparing);
        assert!(sample.preparation.is_none());
        assert!(sample.timing.is_none());
        assert!(budget.try_reserve(&request(0)).unwrap().is_none());

        fail.send(()).unwrap();
        wait_for(|| current_sample(&pool, &key) == Some(WorkVmState::Failed));
        let failed = pool.state.lock().unwrap().observe(&key).unwrap();
        assert_eq!(failed.cache_bytes, 0);
        assert_eq!(failed.vms[0].charged_bytes, 0);
        assert_eq!(failed.vms[0].lifetime, preparing.vms[0].lifetime);
        assert!(failed.vms[0].sample.preparation.is_some());
        assert!(failed.vms[0].sample.timing.is_none());
        wait_for(|| budget.try_reserve(&request(cost)).unwrap().is_some());

        pool.prepare(&next);
        wait_for(|| current_sample(&pool, &next) == Some(WorkVmState::Failed));
        assert_eq!(current_sample(&pool, &key), Some(WorkVmState::Failed));

        pool.before_vm_creation = None;
        warm(&pool, &key);
        let ready = pool.state.lock().unwrap().observe(&key).unwrap();
        assert_eq!(ready.vms.len(), 1);
        assert_ne!(ready.vms[0].lifetime, failed.vms[0].lifetime);
        assert_eq!(ready.vms[0].sample.state, WorkVmState::Ready);
        assert!(pool.evict_idle(None));
        assert!(pool.state.lock().unwrap().observe(&key).is_none());
    }

    #[test]
    fn a_failed_hash_measures_zero_successes() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(1, cost);
        let pool = LightPool::new(&budget);
        let key = [2; 32];
        assert_eq!(
            pool.hash_while(
                &key,
                HashInput::Test(Box::new(|_| Err(nacre_randomx::Error::Hash))),
                || true,
            ),
            Err(WORK_UNAVAILABLE)
        );
        let failed = pool.state.lock().unwrap().observe(&key).unwrap();
        let sample = failed.vms[0].sample;
        assert_eq!(sample.state, WorkVmState::Ready);
        assert!(sample.preparation.is_some());
        let timing = sample.timing.unwrap();
        assert_eq!(timing.attempts, 1);
        assert_eq!(timing.hashes, 0);
        warm(&pool, &key);
        let retried = pool.state.lock().unwrap().observe(&key).unwrap();
        assert_eq!(retried.vms[0].lifetime, failed.vms[0].lifetime);
        let timing = retried.vms[0].sample.timing.unwrap();
        assert_eq!(timing.attempts, 2);
        assert_eq!(timing.hashes, 1);
        assert!(!timing.elapsed.is_zero());
        assert!(pool.evict_idle(None));
        assert!(budget.try_reserve(&request(cost)).unwrap().is_some());
    }

    #[test]
    fn cancelled_hash_keeps_its_charge_until_native_exit() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(1, cost);
        let pool = LightPool::new(&budget);
        let key = [3; 32];
        let keep_running = AtomicBool::new(true);
        let (entered, pending) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        thread::scope(|scope| {
            let pool = &pool;
            let keep_running = &keep_running;
            let verifier = scope.spawn(move || {
                pool.hash_while(
                    &key,
                    HashInput::Test(Box::new(move |vm| {
                        entered.send(()).unwrap();
                        paused.recv_timeout(Duration::from_secs(10)).unwrap();
                        vm.hash(b"cancelled")
                    })),
                    || keep_running.load(Ordering::Acquire),
                )
            });
            pending.recv_timeout(Duration::from_secs(10)).unwrap();
            keep_running.store(false, Ordering::Release);
            assert_eq!(verifier.join().unwrap(), Err(WORK_UNAVAILABLE));
            assert!(pool.state.lock().unwrap().observe(&key).is_none());
            assert_eq!(pool.state.lock().unwrap().charged_bytes(), Some(cost));
            assert!(budget.try_reserve(&request(0)).unwrap().is_none());
            resume.send(()).unwrap();
        });
        wait_for(|| pool.state.lock().unwrap().charged_bytes() == Some(0));
        assert!(budget.try_reserve(&request(cost)).unwrap().is_some());
    }

    #[test]
    fn rotation_releases_the_old_current_and_reuses_the_prepared_vm() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(1, 2 * cost);
        let pool = LightPool::new(&budget);
        let current = [1; 32];
        let upcoming = [2; 32];
        warm(&pool, &current);
        pool.prepare(&upcoming);
        wait_for(|| current_sample(&pool, &upcoming) == Some(WorkVmState::Ready));
        let prepared = pool.state.lock().unwrap().observe(&upcoming).unwrap();
        assert_eq!(pool.state.lock().unwrap().charged_bytes(), Some(2 * cost));
        assert!(budget.try_reserve(&request(0)).unwrap().is_some());
        warm(&pool, &upcoming);
        let state = pool.state.lock().unwrap();
        assert!(state.observe(&current).is_none());
        let rotated = state.observe(&upcoming).unwrap();
        assert_eq!(rotated.vms[0].lifetime, prepared.vms[0].lifetime);
        assert_eq!(rotated.vms[0].sample.timing.unwrap().hashes, 1);
        assert_eq!(state.charged_bytes(), Some(cost));
        drop(state);
        assert!(budget.try_reserve(&request(cost)).unwrap().is_some());
    }

    #[test]
    fn branch_preparation_retains_both_checked_keys() {
        let cost = WORK_LIGHT_CACHE_BYTES + WORK_LIGHT_VM_BYTES;
        let budget = budget(1, 2 * cost);
        let pool = LightPool::new(&budget);
        let current = [1; 32];
        let upcoming = [2; 32];
        let replacement = [3; 32];
        let new_current = [4; 32];
        pool.prepare(&current);
        wait_for(|| current_sample(&pool, &current) == Some(WorkVmState::Ready));
        pool.prepare(&upcoming);
        wait_for(|| current_sample(&pool, &upcoming) == Some(WorkVmState::Ready));
        pool.prepare(&current);
        {
            let state = pool.state.lock().unwrap();
            assert_eq!(state.current, Some(current));
            assert_eq!(state.prepared, Some(upcoming));
            assert_eq!(state.charged_bytes(), Some(2 * cost));
        }

        pool.prepare_keys(Some(&current), Some(&replacement));
        wait_for(|| current_sample(&pool, &replacement) == Some(WorkVmState::Ready));
        assert!(pool.state.lock().unwrap().observe(&upcoming).is_none());
        pool.prepare_keys(Some(&new_current), Some(&replacement));
        wait_for(|| current_sample(&pool, &new_current) == Some(WorkVmState::Ready));
        let state = pool.state.lock().unwrap();
        assert!(state.observe(&current).is_none());
        assert_eq!(state.current, Some(new_current));
        assert_eq!(state.prepared, Some(replacement));
        assert_eq!(state.charged_bytes(), Some(2 * cost));
        assert_eq!(pool.cache_builds.load(Ordering::Relaxed), 4);
    }

    fn request(bytes: u64) -> Request {
        Request {
            fixed_bytes: bytes,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        }
    }

    fn current_sample(pool: &LightPool<'_>, key: &Hash) -> Option<WorkVmState> {
        pool.state
            .lock()
            .unwrap()
            .samples(key)
            .next()
            .map(|vm| vm.sample.state)
    }

    fn wait_for(mut condition: impl FnMut() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(start.elapsed() < Duration::from_secs(15));
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn warm(pool: &LightPool<'_>, key: &Hash) {
        pool.hash_while(key, HashInput::Header(vec![1]), || true)
            .unwrap();
    }

    #[test]
    fn light_workers_overlap_and_share_one_cache_per_key() {
        const CORES: usize = 3;
        let memory = 2 * Cache::MEMORY_BYTES + 4 * Vm::MEMORY_BYTES;
        let budget = budget(CORES, memory);
        let pool = LightPool::new(&budget);
        let input = b"parallel light verification";
        for (index, key) in [[1; 32], [2; 32]].into_iter().enumerate() {
            let start_hashes = Arc::new(Barrier::new(CORES));
            thread::scope(|scope| {
                let (entered, observed) = mpsc::channel();
                let (timed, intervals) = mpsc::channel();
                let mut release = Vec::new();
                let mut workers = Vec::new();
                let pool = &pool;
                for _ in 0..CORES {
                    let entered = entered.clone();
                    let timed = timed.clone();
                    let start_hashes = Arc::clone(&start_hashes);
                    let (go, proceed) = mpsc::channel();
                    release.push(go);
                    workers.push(scope.spawn(move || {
                        pool.hash_while(
                            &key,
                            HashInput::Test(Box::new(move |vm| {
                                // All three real VMs must reach this point before any
                                // may finish its verification and release the lease.
                                entered.send(()).unwrap();
                                proceed.recv_timeout(Duration::from_secs(10)).unwrap();
                                start_hashes.wait();
                                let start = Instant::now();
                                let hash = vm.hash(input);
                                timed.send((start, Instant::now())).unwrap();
                                hash
                            })),
                            || true,
                        )
                        .unwrap()
                    }));
                }
                for _ in 0..CORES {
                    observed.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                assert_eq!(pool.cache_builds.load(Ordering::Relaxed), index + 1);
                let active = pool.state.lock().unwrap().observe(&key).unwrap();
                assert_eq!(active.cache_bytes, WORK_LIGHT_CACHE_BYTES);
                assert_eq!(active.vms.len(), CORES);
                for (i, vm) in active.vms.iter().enumerate() {
                    assert_eq!(vm.charged_bytes, WORK_LIGHT_VM_BYTES);
                    assert_eq!(vm.sample.state, WorkVmState::Ready);
                    assert!(vm.sample.timing.is_none());
                    assert!(
                        active.vms[..i]
                            .iter()
                            .all(|other| other.lifetime != vm.lifetime)
                    );
                }
                let since = Instant::now();
                let wait = Duration::from_millis(50);
                assert!(matches!(
                    pool.acquire(&key, wait, || true),
                    Err(WORK_UNAVAILABLE)
                ));
                assert!(since.elapsed() >= wait);

                let polls = AtomicUsize::new(0);
                assert!(matches!(
                    pool.acquire(&key, LIGHT_WAIT, || polls.fetch_add(1, Ordering::Relaxed)
                        == 0),
                    Err(WORK_UNAVAILABLE)
                ));
                assert_eq!(polls.load(Ordering::Relaxed), 2);

                let (waiting, started) = mpsc::channel();
                let queued = scope.spawn(move || {
                    pool.hash_while(&key, HashInput::Header(input.to_vec()), || {
                        let _ = waiting.send(());
                        true
                    })
                    .unwrap()
                });
                started.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(!queued.is_finished());
                for go in release {
                    go.send(()).unwrap();
                }
                let intervals: Vec<_> = (0..CORES)
                    .map(|_| intervals.recv_timeout(Duration::from_secs(10)).unwrap())
                    .collect();
                let latest_start = intervals.iter().map(|(start, _)| *start).max().unwrap();
                let earliest_end = intervals.iter().map(|(_, end)| *end).min().unwrap();
                assert!(
                    latest_start < earliest_end,
                    "the native hashes did not overlap"
                );
                eprintln!(
                    "key {index}: {CORES} native light hashes overlapped for {:?}",
                    earliest_end - latest_start
                );
                let expected = queued.join().unwrap();
                for worker in workers {
                    assert_eq!(worker.join().unwrap(), expected);
                }
                assert_eq!(pool.cache_builds.load(Ordering::Relaxed), index + 1);
            });
        }
    }
}
