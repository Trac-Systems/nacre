use std::ffi::{c_ulong, c_void};
use std::fmt;
#[cfg(windows)]
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::ptr::{NonNull, null_mut};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

#[cfg(windows)]
use nacre_host::windows::capacity::{MemoryBytes, memory_headroom, with_commit_admission};
use nacre_host::{Budget, Capacity, Reservation};
use std::thread;
use std::time::{Duration, Instant};

const DATASET_ITEM_BYTES: u64 = 64;
const DATASET_POLL_INTERVAL: Duration = Duration::from_millis(25);

unsafe extern "C" {
    fn nacre_rx_cache_allocate() -> NativeAllocation;
    fn nacre_rx_cache_initialize(cache: *mut c_void, key: *const u8) -> bool;
    fn randomx_release_cache(cache: *mut c_void);

    fn nacre_rx_dataset_allocate() -> NativeAllocation;
    fn randomx_dataset_item_count() -> c_ulong;
    #[cfg(windows)]
    fn randomx_get_dataset_memory(dataset: *mut c_void) -> *mut c_void;
    fn nacre_rx_dataset_initialize(
        dataset: *mut c_void,
        cache: *mut c_void,
        start: c_ulong,
        count: c_ulong,
    ) -> bool;
    fn randomx_release_dataset(dataset: *mut c_void);

    fn nacre_rx_vm_create(cache: *mut c_void, dataset: *mut c_void) -> NativeAllocation;
    fn nacre_rx_hash(vm: *mut c_void, input: *const u8, length: usize, output: *mut u8) -> bool;
    fn randomx_destroy_vm(vm: *mut c_void);
    #[cfg(windows)]
    fn randomx_calculate_hash_first(vm: *mut c_void, input: *const u8, length: usize);

    fn nacre_rx_light_create(key: *const u8) -> *mut c_void;
    fn nacre_rx_light_hash(
        handle: *mut c_void,
        input: *const u8,
        length: usize,
        output: *mut u8,
    ) -> bool;
    fn nacre_rx_light_destroy(handle: *mut c_void);
}

/// A local failure that yields no work verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Host resources could not be measured or do not cover the work.
    Resources,
    /// Cache allocation or initialization failed.
    Cache,
    /// Dataset allocation or initialization failed.
    Dataset,
    /// A dataset initialization worker could not start or panicked.
    DatasetWorker,
    /// VM allocation or construction failed.
    Vm,
    /// The caller stopped RandomX work.
    Cancelled,
    /// The RandomX work deadline expired.
    Timeout,
    /// Hash computation or floating-point environment isolation failed.
    Hash,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Resources => "RandomX host resource allowance unavailable or insufficient",
            Self::Cache => "RandomX cache allocation or initialization failed",
            Self::Dataset => "RandomX dataset allocation or initialization failed",
            Self::DatasetWorker => "RandomX dataset initialization worker failed",
            Self::Vm => "RandomX VM allocation or construction failed",
            Self::Cancelled => "RandomX work cancelled",
            Self::Timeout => "RandomX work deadline expired",
            Self::Hash => "RandomX hash or floating-point environment isolation failed",
        })
    }
}

impl std::error::Error for Error {}

// Matches Allocation in shim.cpp.
#[repr(C)]
struct NativeAllocation {
    pointer: *mut c_void,
    bytes: u64,
    status: u32,
    native_error: u32,
}

impl NativeAllocation {
    fn into_result(self, failure: Error) -> Result<NonNull<c_void>, Error> {
        const SUCCESS: u32 = 0;
        if self.status == SUCCESS {
            return NonNull::new(self.pointer).ok_or(failure);
        }
        #[cfg(windows)]
        {
            const REFUSED: u32 = 1;
            if self.status == REFUSED {
                let error = if self.native_error == 0 {
                    // The CRT reports bad_alloc without a Win32 commit error.
                    io::ErrorKind::OutOfMemory.into()
                } else {
                    io::Error::from_raw_os_error(self.native_error as i32)
                };
                // The shim has released any partial object. Use the failed
                // request size, independent of the reservation's payload credit.
                return with_commit_admission(self.bytes, || Err(error)).map_err(|error| {
                    if error.kind() == io::ErrorKind::OutOfMemory {
                        Error::Resources
                    } else {
                        failure
                    }
                });
            }
        }
        Err(failure)
    }
}

/// An initialized 256 MiB cache for one raw 32-byte key.
pub struct Cache(NonNull<c_void>);

impl Cache {
    const PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

    /// Cache reservation, including space for the native cache object.
    pub const MEMORY_BYTES: u64 = Self::PAYLOAD_BYTES + 64 * 1024;

    /// Initialize a reference Argon2d cache with the Nacre salt and the supplied key.
    pub fn new(key: &[u8; 32]) -> Result<Self, Error> {
        let mut cache = Self::allocate()?;
        cache.initialize(key)?;
        Ok(cache)
    }

    /// Build a cache from an uninitialized reservation covering its storage.
    /// The caller holds the reservation until it releases the cache.
    pub fn new_reserved(key: &[u8; 32], charge: &mut Reservation) -> Result<Self, Error> {
        Self::new_reserved_while(key, charge, || Duration::MAX)
    }

    /// Build a cache while the caller still has time to wait for its memory checks.
    pub fn new_reserved_while(
        key: &[u8; 32],
        charge: &mut Reservation,
        mut remaining: impl FnMut() -> Duration,
    ) -> Result<Self, Error> {
        if remaining().is_zero() {
            return Err(Error::Timeout);
        }
        if charge.bytes() < Self::MEMORY_BYTES {
            return Err(Error::Resources);
        }
        #[cfg(windows)]
        if charge.has_separate_memory() {
            return Self::new_with_memory(
                charge,
                Self::allocate,
                |cache| cache.initialize(key),
                remaining,
            );
        }
        let mut cache = Self::allocate()?;
        if remaining().is_zero() {
            return Err(Error::Timeout);
        }
        cache.initialize(key)?;
        if remaining().is_zero() {
            return Err(Error::Timeout);
        }
        charge.set_resident(Self::MEMORY_BYTES);
        Ok(cache)
    }

    #[cfg(windows)]
    fn new_with_memory(
        charge: &mut Reservation,
        allocate: impl FnOnce() -> Result<Self, Error>,
        initialize: impl FnOnce(&mut Self) -> Result<(), Error>,
        mut remaining: impl FnMut() -> Duration,
    ) -> Result<Self, Error> {
        struct CacheCredit<'a> {
            charge: &'a mut Reservation,
            keep: bool,
        }

        impl Drop for CacheCredit<'_> {
            fn drop(&mut self) {
                if !self.keep {
                    self.charge
                        .set_memory_reflected(MemoryBytes::default())
                        .expect("cache reservation");
                }
            }
        }

        let (mut cache, status) = memory_step_while(
            charge,
            MemoryStep::Credit(allocation_credit(Self::PAYLOAD_BYTES)),
            &mut remaining,
            allocate,
        )?;
        // On failure or unwind, restore pending demand before freeing the cache.
        let mut credit = CacheCredit {
            charge,
            keep: false,
        };
        status?;
        // RandomX initializes the payload in one native call. Hold the
        // reading permit through it and credit the touched pages on return.
        let ((), status) = memory_step_while(
            credit.charge,
            MemoryStep::Credit(MemoryBytes {
                physical: Self::PAYLOAD_BYTES,
                ..MemoryBytes::default()
            }),
            remaining,
            || initialize(&mut cache),
        )?;
        status?;
        credit.keep = true;
        Ok(cache)
    }

    fn allocate() -> Result<Self, Error> {
        // SAFETY: The shim returns a unique cache on success and catches native exceptions.
        unsafe { nacre_rx_cache_allocate() }
            .into_result(Error::Cache)
            .map(Self)
    }

    fn initialize(&mut self, key: &[u8; 32]) -> Result<(), Error> {
        // SAFETY: The new cache is exclusively held and the key lives through the call.
        let ok = unsafe { nacre_rx_cache_initialize(self.0.as_ptr(), key.as_ptr()) };
        ok.then_some(()).ok_or(Error::Cache)
    }
}

// SAFETY: The cache is immutable after construction. VMs and dataset builders
// read its memory, programs and reciprocal table. Only its owner releases it.
unsafe impl Send for Cache {}
unsafe impl Sync for Cache {}

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: The pointer owns the cache and any Rust borrows have ended.
        unsafe { randomx_release_cache(self.0.as_ptr()) };
    }
}

/// An initialized full-memory dataset for the key used to build its cache.
pub struct Dataset(NonNull<c_void>, #[cfg(windows)] Option<DatasetPages>);

#[cfg(windows)]
#[derive(Clone, Copy)]
struct DatasetPages {
    offset: u64,
    page: u64,
}

#[cfg(windows)]
impl DatasetPages {
    fn span(self, items: usize) -> u64 {
        (self.offset + items as u64 * DATASET_ITEM_BYTES).next_multiple_of(self.page)
    }

    fn worker_end(self, items: usize, workers: usize, worker: usize) -> usize {
        let pages = self.span(items) / self.page;
        let end_page = pages / workers as u64 * (worker as u64 + 1)
            + (pages % workers as u64).min(worker as u64 + 1);
        (((end_page * self.page - self.offset) / DATASET_ITEM_BYTES) as usize).min(items)
    }

    fn newly_touched(self, worker_start: usize, start: usize, count: usize) -> u64 {
        let first = self.offset + start as u64 * DATASET_ITEM_BYTES;
        let before = if start == worker_start {
            first / self.page * self.page
        } else {
            first.next_multiple_of(self.page)
        };
        self.span(start + count) - before
    }
}

impl Dataset {
    /// Number of bytes in the pinned full-memory dataset.
    pub fn memory_bytes() -> u64 {
        // SAFETY: The upstream API returns the constant number of 64-byte items.
        dataset_items() as u64 * DATASET_ITEM_BYTES
    }

    /// Allocate the dataset and initialize all items using up to `workers` scoped workers.
    pub fn new(cache: &Cache, workers: NonZeroUsize) -> Result<Self, Error> {
        Ok(Self::new_while(cache, workers, || true)?.expect("uninterrupted dataset"))
    }

    /// Poll on the calling thread before allocation, between writer launches,
    /// and during initialization.
    /// Cancellation returns only after all writers have left the allocation.
    pub fn new_while(
        cache: &Cache,
        workers: NonZeroUsize,
        keep_running: impl FnMut() -> bool,
    ) -> Result<Option<Self>, Error> {
        Self::new_while_with_progress(cache, workers, keep_running, |_| {})
    }

    /// Report the byte length of each successfully initialized range.
    /// The callback can run concurrently on the dataset writers.
    pub fn new_while_with_progress(
        cache: &Cache,
        workers: NonZeroUsize,
        mut keep_running: impl FnMut() -> bool,
        initialized: impl Fn(u64) + Sync,
    ) -> Result<Option<Self>, Error> {
        if !keep_running() {
            return Ok(None);
        }
        let dataset = Self::allocate()?;
        dataset.initialize(cache, workers, keep_running, &initialized, None, &|| {
            Duration::MAX
        })
    }

    /// Build with the caller's dedicated dataset charge held through allocation
    /// and writer join. Windows uses a dimensional charge.
    pub fn new_while_reserved(
        cache: &Cache,
        workers: NonZeroUsize,
        keep_running: impl FnMut() -> bool,
        charge: &Reservation,
    ) -> Result<Option<Self>, Error> {
        Self::new_while_reserved_within(cache, workers, keep_running, charge, || Duration::MAX)
    }

    /// Allocate and initialize a charged dataset while the caller has time left.
    /// Dataset writers also read the remaining time. Progress stays on the caller.
    pub fn new_while_reserved_within(
        cache: &Cache,
        workers: NonZeroUsize,
        mut keep_running: impl FnMut() -> bool,
        charge: &Reservation,
        remaining: impl Fn() -> Duration + Sync,
    ) -> Result<Option<Self>, Error> {
        if !keep_running() || remaining().is_zero() {
            return Ok(None);
        }
        if charge.bytes() < Self::memory_bytes() {
            return Err(Error::Resources);
        }
        #[cfg(windows)]
        let dataset = if charge.has_separate_memory() {
            let page = charge.page_size();
            if page < DATASET_ITEM_BYTES || !page.is_multiple_of(DATASET_ITEM_BYTES) {
                return Err(Error::Resources);
            }
            let mut native_error = Error::Resources;
            let allocation =
                charge.with_dataset_allocation_while(Self::memory_bytes(), &remaining, || {
                    let mut dataset = Self::allocate().map_err(|error| {
                        native_error = error;
                        io::Error::other(error)
                    })?;
                    // SAFETY: The dataset owns the intact upstream allocation.
                    let memory = unsafe { randomx_get_dataset_memory(dataset.0.as_ptr()) };
                    let pages = DatasetPages {
                        offset: memory.addr() as u64 % page,
                        page,
                    };
                    let padding = pages.span(dataset_items()) - Self::memory_bytes();
                    dataset.1 = Some(pages);
                    Ok((dataset, padding))
                });
            let (dataset, status) =
                allocation.map_err(|error| memory_error(error, native_error))?;
            status.map_err(|error| memory_error(error, Error::Resources))?;
            dataset
        } else {
            Self::allocate()?
        };
        #[cfg(not(windows))]
        let dataset = Self::allocate()?;
        dataset.initialize(
            cache,
            workers,
            keep_running,
            &|_| {},
            Some(charge),
            &remaining,
        )
    }

    fn allocate() -> Result<Self, Error> {
        // SAFETY: The shim returns a unique dataset on success and catches native exceptions.
        let allocation = unsafe { nacre_rx_dataset_allocate() };
        Ok(Self(
            allocation.into_result(Error::Dataset)?,
            #[cfg(windows)]
            None,
        ))
    }

    fn initialize(
        self,
        cache: &Cache,
        workers: NonZeroUsize,
        keep_running: impl FnMut() -> bool,
        initialized: &(impl Fn(u64) + Sync),
        charge: Option<&Reservation>,
        remaining: &(impl Fn() -> Duration + Sync),
    ) -> Result<Option<Self>, Error> {
        let items = dataset_items();
        let workers = dataset_workers(items, workers);
        #[cfg(windows)]
        let workers = self.1.map_or(workers, |pages| {
            workers.min((pages.span(items) / pages.page) as usize)
        });

        let complete = if workers == 1 {
            self.initialize_while(
                cache,
                0..items,
                charge,
                keep_running,
                initialized,
                remaining,
            )?
        } else {
            self.initialize_parallel(cache, workers, keep_running, initialized, charge, remaining)?
        };
        Ok(complete.then_some(self))
    }

    fn initialize_parallel(
        &self,
        cache: &Cache,
        workers: usize,
        mut keep_running: impl FnMut() -> bool,
        initialized: &(impl Fn(u64) + Sync),
        charge: Option<&Reservation>,
        remaining: &(impl Fn() -> Duration + Sync),
    ) -> Result<bool, Error> {
        let items = dataset_items();
        let cancelled = &AtomicBool::new(false);
        let worker_time = || {
            if cancelled.load(Ordering::Acquire) {
                Duration::ZERO
            } else {
                remaining()
            }
        };
        thread::scope(|scope| {
            let stop = || {
                cancelled.store(true, Ordering::Release);
                if let Some(charge) = charge {
                    charge.stop_dataset_writers();
                }
            };
            struct Writers<'a, 'scope> {
                stop: &'a dyn Fn(),
                handles: Vec<thread::ScopedJoinHandle<'scope, Result<bool, Error>>>,
            }
            impl Drop for Writers<'_, '_> {
                fn drop(&mut self) {
                    if !self.handles.is_empty() {
                        (self.stop)();
                    }
                    for handle in self.handles.drain(..) {
                        let _ = handle.join();
                    }
                }
            }
            let mut writers = Writers {
                stop: &stop,
                handles: Vec::new(),
            };
            writers
                .handles
                .try_reserve_exact(workers)
                .map_err(|_| Error::DatasetWorker)?;
            let mut start = 0;
            let mut result = Ok(true);
            for worker in 0..workers {
                if worker_time().is_zero() || !keep_running() {
                    stop();
                    break;
                }
                let end = start + dataset_worker_items(items, workers, worker);
                #[cfg(windows)]
                let end = self
                    .1
                    .map_or(end, |pages| pages.worker_end(items, workers, worker));
                match thread::Builder::new().spawn_scoped(scope, move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.initialize_while(
                            cache,
                            start..end,
                            charge,
                            || true,
                            initialized,
                            worker_time,
                        )
                    }))
                    .unwrap_or(Err(Error::DatasetWorker));
                    if result.is_err() {
                        stop();
                    }
                    result
                }) {
                    Ok(handle) => {
                        writers.handles.push(handle);
                        #[cfg(test)]
                        WRITER_LAUNCHES.set(WRITER_LAUNCHES.get() + 1);
                    }
                    Err(_) => {
                        result = Err(Error::DatasetWorker);
                        stop();
                        break;
                    }
                }
                start = end;
            }
            while writers.handles.iter().any(|handle| !handle.is_finished()) {
                let time = worker_time();
                if time.is_zero() || !keep_running() {
                    stop();
                    break;
                }
                thread::sleep(worker_time().min(DATASET_POLL_INTERVAL));
            }
            // Join even after a failure so every worker stops before the dataset is released.
            for handle in writers.handles.drain(..) {
                let worker_result = handle.join().unwrap_or(Err(Error::DatasetWorker));
                result = result.and_then(|complete| worker_result.map(|done| complete && done));
            }
            Ok(result?
                && !cancelled.load(Ordering::Acquire)
                && keep_running()
                && !remaining().is_zero())
        })
    }

    fn initialize_while(
        &self,
        cache: &Cache,
        range: Range<usize>,
        charge: Option<&Reservation>,
        mut keep_running: impl FnMut() -> bool,
        initialized: &(impl Fn(u64) + Sync),
        remaining: impl Fn() -> Duration,
    ) -> Result<bool, Error> {
        let writer = charge.map(Reservation::dataset_writer);
        let mut start = range.start;
        let end = range.end;
        // Measure a small first call, then size each range from observed
        // throughput on this worker. The interval is a scheduling target.
        let mut batch = 4;
        while start < end && keep_running() && !remaining().is_zero() {
            let count = batch.min(end - start);
            #[cfg(windows)]
            let touch = if let Some((pages, writer)) = self.1.zip(writer.as_ref()) {
                let physical = pages.newly_touched(range.start, start, count);
                let Some(touch) = writer
                    .begin_range_within(physical, &mut keep_running, &remaining)
                    .map_err(|_| Error::Resources)?
                else {
                    return Ok(false);
                };
                Some(touch)
            } else {
                None
            };
            if remaining().is_zero() {
                return Ok(false);
            }
            let since = Instant::now();
            self.initialize_range(cache, start, count)?;
            let elapsed = since.elapsed().as_nanos().max(1);
            #[cfg(windows)]
            if let Some(touch) = touch {
                touch.complete();
            }
            let bytes = count as u64 * DATASET_ITEM_BYTES;
            initialized(bytes);
            if let Some(writer) = &writer {
                let checkpoint = || {
                    if keep_running() {
                        remaining()
                    } else {
                        Duration::ZERO
                    }
                };
                #[cfg(windows)]
                let keep_writing = if self.1.is_some() {
                    writer.metered_checkpoint_within(checkpoint)
                } else {
                    writer.credit_within(bytes, checkpoint)
                };
                #[cfg(not(windows))]
                let keep_writing = writer.credit_within(bytes, checkpoint);
                if !keep_writing {
                    return Ok(false);
                }
            }
            start += count;
            let next = count as u128 * DATASET_POLL_INTERVAL.as_nanos() / elapsed;
            batch = next.clamp(1, count.saturating_mul(2) as u128) as usize;
        }
        Ok(start == end && keep_running() && !remaining().is_zero())
    }

    fn initialize_range(&self, cache: &Cache, start: usize, count: usize) -> Result<(), Error> {
        let (start, count) = dataset_range(start, count, dataset_items()).ok_or(Error::Dataset)?;
        if count == 0 {
            return Ok(());
        }
        // SAFETY: Initialization uses a private allocation. The scope
        // assigns disjoint, in-bounds item ranges and the cache stays live.
        let ok =
            unsafe { nacre_rx_dataset_initialize(self.0.as_ptr(), cache.0.as_ptr(), start, count) };
        ok.then_some(()).ok_or(Error::Dataset)
    }
}

fn dataset_items() -> usize {
    // SAFETY: The upstream function returns the pinned number of dataset items.
    let items = unsafe { randomx_dataset_item_count() };
    usize::try_from(items).expect("dataset item count fits the platform")
}

fn dataset_workers(items: usize, requested: NonZeroUsize) -> usize {
    requested.get().min(items)
}

fn dataset_worker_items(items: usize, workers: usize, worker: usize) -> usize {
    items / workers + usize::from(worker < items % workers)
}

fn dataset_range(start: usize, count: usize, items: usize) -> Option<(c_ulong, c_ulong)> {
    // The pinned implementation takes u32 item indices internally, including
    // the exclusive end. The C wrapper uses unsigned long (32 bits on Windows).
    let end = start.checked_add(count)?;
    if end > items {
        return None;
    }
    u32::try_from(end).ok()?;
    Some((
        c_ulong::try_from(start).ok()?,
        c_ulong::try_from(count).ok()?,
    ))
}

// SAFETY: Once published, the dataset is read-only. During construction only
// scoped workers access it, with disjoint writes as allowed by RandomX.
unsafe impl Send for Dataset {}
unsafe impl Sync for Dataset {}

impl Drop for Dataset {
    fn drop(&mut self) {
        // SAFETY: The pointer owns the dataset. Workers have joined and borrows have ended.
        unsafe { randomx_release_dataset(self.0.as_ptr()) };
    }
}

#[cfg(test)]
thread_local! {
    static WRITER_LAUNCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VM_CREATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[test]
fn dataset_cancellation_stops_writer_launch() {
    let cache = Cache::new(&[8; 32]).unwrap();
    for workers in [2, 3, 4, 5, 8] {
        WRITER_LAUNCHES.set(0);
        let result = Dataset::new_while(&cache, NonZeroUsize::new(workers).unwrap(), || {
            WRITER_LAUNCHES.get() == 0
        });
        assert!(result.unwrap().is_none());
        assert_eq!(WRITER_LAUNCHES.get(), 1, "requested {workers} writers");
    }
}

#[cfg(test)]
#[test]
fn win_dataset_item_range_and_worker_boundaries() {
    let items = dataset_items();
    assert_eq!(Dataset::memory_bytes(), 2_181_038_016);
    for end in [items - 1, items, items + 1] {
        let actual = dataset_range(end - 1, 1, items).is_some();
        eprintln!(
            "dataset end {end} items, expected valid={}, observed {actual}",
            end <= items
        );
        assert_eq!(actual, end <= items);
    }
    for (start, count) in [(0, 0), (0, 1), (items, 0), (items, 1), (usize::MAX, 1)] {
        let actual = dataset_range(start, count, items).is_some();
        let expected = matches!((start, count), (0, 0 | 1)) || (start == items && count == 0);
        eprintln!(
            "dataset start {start} and count {count} items, expected valid={expected}, observed {actual}"
        );
        assert_eq!(actual, expected);
    }
    assert!(0usize.checked_sub(1).is_none());
    let max = u32::MAX as usize;
    for value in [max - 1, max, max + 1] {
        for (start, count) in [(value, 0), (0, value), (1, value - 1)] {
            let actual = dataset_range(start, count, usize::MAX).is_some();
            eprintln!(
                "u32 range start {start}, length {count} and end {value} items, expected valid={}, observed {actual}",
                value <= max
            );
            assert_eq!(actual, value <= max);
        }
    }
    assert!(NonZeroUsize::new(0).is_none());
    for requested in [1, 4, 5, 6, usize::MAX] {
        let used = dataset_workers(5, NonZeroUsize::new(requested).unwrap());
        let expected = match requested {
            1 => vec![5],
            4 => vec![2, 1, 1, 1],
            _ => vec![1; 5],
        };
        let observed: Vec<_> = (0..used)
            .map(|worker| dataset_worker_items(5, used, worker))
            .collect();
        eprintln!(
            "requested {requested} workers for 5 items, expected segments {expected:?}, observed {observed:?}"
        );
        assert_eq!(observed, expected);
    }
}

/// A thread-local RandomX v2 interpreter bound to one cache or dataset.
pub struct Vm<'work> {
    raw: NonNull<c_void>,
    charge: Option<VmCharge<'work>>,
    hash_started: bool,
    scratch_resident: bool,
    #[cfg(windows)]
    memory: VmMemory,
    _work: PhantomData<&'work ()>,
}

#[cfg(windows)]
enum VmMemory {
    Scalar,
    Committed,
    NeedsRecheck,
    Resident,
}

enum VmCharge<'work> {
    Owned(Reservation),
    Scoped(&'work Reservation),
    Worker(&'work mut Reservation),
}

impl VmCharge<'_> {
    fn reservation(&self) -> &Reservation {
        match self {
            Self::Owned(charge) => charge,
            Self::Scoped(charge) => charge,
            Self::Worker(charge) => charge,
        }
    }
}

impl<'work> Vm<'work> {
    const SCRATCHPAD_BYTES: u64 = 2 * 1024 * 1024;

    /// The 2 MiB scratchpad plus a reservation for the interpreter object.
    pub const MEMORY_BYTES: u64 = Self::SCRATCHPAD_BYTES + 64 * 1024;

    /// Measure the host resources available to RandomX. An operator can lower
    /// them with NACRE_RANDOMX_WORKERS and NACRE_RANDOMX_MEMORY_BYTES.
    /// `resident` is work memory already allocated by the caller.
    pub fn host_resources(resident: u64) -> Result<(NonZeroUsize, u64), Error> {
        let capacity = measure().map_err(|_| Error::Resources)?;
        Ok((
            capacity.parallelism,
            capacity
                .available_bytes
                .saturating_add(resident)
                .min(capacity.byte_limit),
        ))
    }

    /// Shared admission account for the process's high-level RandomX work.
    pub fn work_budget() -> &'static Budget {
        static BUDGET: OnceLock<Budget> = OnceLock::new();
        BUDGET.get_or_init(|| {
            #[cfg(windows)]
            {
                Budget::new_with_memory(|| {
                    let (parallelism, byte_limit) = work_limits()?;
                    Ok((memory_headroom()?, parallelism, byte_limit))
                })
            }
            #[cfg(not(windows))]
            Budget::new(measure)
        })
    }

    /// Keep a worker's reservation until after its native VM is destroyed.
    /// A late or repeated attachment releases the supplied reservation and
    /// leaves the VM's original charge in place.
    pub fn with_reservation(mut self, reservation: Reservation) -> Self {
        if !self.hash_started && self.charge.is_none() {
            #[cfg(windows)]
            let reservation = {
                let mut reservation = reservation;
                // A scalar account (also supported on Windows) keeps the old credit path.
                if reservation.bytes() >= Self::MEMORY_BYTES
                    && reservation
                        .set_memory_reflected(allocation_credit(Self::SCRATCHPAD_BYTES))
                        .is_ok()
                {
                    self.memory = VmMemory::Committed;
                }
                reservation
            };
            self.charge = Some(VmCharge::Owned(reservation));
        }
        self
    }

    /// Track this VM's share of a reservation held by the thread scope's caller.
    /// A late or repeated attachment leaves the VM's original charge in place.
    pub fn with_scoped_reservation(mut self, reservation: &'work Reservation) -> Self {
        if !self.hash_started && self.charge.is_none() {
            self.charge = Some(VmCharge::Scoped(reservation));
        }
        self
    }

    /// Create a light VM that derives dataset items on demand from the cache.
    pub fn light(cache: &'work Cache) -> Result<Self, Error> {
        Self::create(cache.0.as_ptr(), null_mut())
    }

    /// Create a light VM with a dedicated charge for its native allocation.
    pub fn light_reserved(cache: &'work Cache, charge: Reservation) -> Result<Self, Error> {
        Self::light_reserved_while(cache, charge, || Duration::MAX)
    }

    /// Create a charged light VM within the caller's memory-check wait budget.
    pub fn light_reserved_while(
        cache: &'work Cache,
        charge: Reservation,
        remaining: impl FnMut() -> Duration,
    ) -> Result<Self, Error> {
        Self::create_charged(VmCharge::Owned(charge), remaining, || Self::light(cache))
    }

    /// Create a full-memory VM from a fully initialized dataset.
    pub fn full(dataset: &'work Dataset) -> Result<Self, Error> {
        Self::create(null_mut(), dataset.0.as_ptr())
    }

    /// Create a full VM and hold its dedicated charge through native destruction.
    /// Windows uses a dimensional charge.
    pub fn full_reserved(dataset: &'work Dataset, charge: Reservation) -> Result<Self, Error> {
        Self::full_reserved_within(dataset, charge, || Ok(Duration::MAX))
    }

    /// Create a charged full VM within the caller's remaining wait budget.
    /// Return zero for timeout or `Error::Cancelled` to stop. If a native
    /// operation is in flight, it finishes and any resulting VM is destroyed.
    pub fn full_reserved_within(
        dataset: &'work Dataset,
        charge: Reservation,
        remaining: impl FnMut() -> Result<Duration, Error>,
    ) -> Result<Self, Error> {
        Self::create_charged_within(VmCharge::Owned(charge), remaining, || Self::full(dataset))
    }

    /// Create a full VM with a dedicated charge the caller keeps through worker join.
    /// Windows uses a dimensional charge.
    pub fn full_scoped(
        dataset: &'work Dataset,
        charge: &'work mut Reservation,
    ) -> Result<Self, Error> {
        Self::full_scoped_within(dataset, charge, || Ok(Duration::MAX))
    }

    /// Create a full VM within the caller's wait budget, keeping its charge
    /// with the caller through worker join. The stop rules match
    /// [Self::full_reserved_within].
    pub fn full_scoped_within(
        dataset: &'work Dataset,
        charge: &'work mut Reservation,
        remaining: impl FnMut() -> Result<Duration, Error>,
    ) -> Result<Self, Error> {
        Self::create_charged_within(VmCharge::Worker(charge), remaining, || Self::full(dataset))
    }

    fn create_charged_within(
        charge: VmCharge<'work>,
        remaining: impl FnMut() -> Result<Duration, Error>,
        create: impl FnOnce() -> Result<Self, Error>,
    ) -> Result<Self, Error> {
        // A late VM drops with its charge, restoring a scoped reservation too.
        within(remaining, |wait| Self::create_charged(charge, wait, create))
    }

    fn create_charged(
        charge: VmCharge<'work>,
        #[cfg_attr(not(windows), allow(unused_variables))] remaining: impl FnMut() -> Duration,
        create: impl FnOnce() -> Result<Self, Error>,
    ) -> Result<Self, Error> {
        if charge.reservation().bytes() < Self::MEMORY_BYTES {
            return Err(Error::Resources);
        }
        #[cfg(windows)]
        if charge.reservation().has_separate_memory() {
            let (mut vm, status) = memory_step_while(
                charge.reservation(),
                MemoryStep::Credit(allocation_credit(Self::SCRATCHPAD_BYTES)),
                remaining,
                create,
            )?;
            vm.charge = Some(charge);
            vm.memory = VmMemory::Committed;
            status?;
            return Ok(vm);
        }
        let mut vm = create()?;
        vm.charge = Some(charge);
        Ok(vm)
    }

    fn create(cache: *mut c_void, dataset: *mut c_void) -> Result<Self, Error> {
        // SAFETY: Callers supply one initialized cache or dataset that outlives the VM.
        let allocation = unsafe { nacre_rx_vm_create(cache, dataset) };
        #[cfg(test)]
        VM_CREATIONS.set(VM_CREATIONS.get() + 1);
        Ok(Self {
            raw: allocation.into_result(Error::Vm)?,
            charge: None,
            hash_started: false,
            scratch_resident: false,
            #[cfg(windows)]
            memory: VmMemory::Scalar,
            _work: PhantomData,
        })
    }

    /// Touch the committed scratchpad before hashing, within the caller's
    /// memory-check wait budget.
    pub fn prepare_hash_while(
        &mut self,
        #[cfg_attr(not(windows), allow(unused_variables))] remaining: impl FnMut() -> Duration,
    ) -> Result<(), Error> {
        #[cfg(windows)]
        {
            let step = match self.memory {
                VmMemory::Committed => MemoryStep::FirstTouch(Self::SCRATCHPAD_BYTES),
                VmMemory::NeedsRecheck => MemoryStep::Credit(MemoryBytes::default()),
                VmMemory::Resident | VmMemory::Scalar => return Ok(()),
            };
            let charge = self
                .charge
                .as_ref()
                .expect("charged Windows VM")
                .reservation();
            let ((), status) = memory_step_while(charge, step, remaining, || {
                if matches!(step, MemoryStep::FirstTouch(_)) {
                    // SAFETY: The VM is exclusively borrowed. The pinned first
                    // phase fills the scratchpad with integer operations only.
                    // The regular hash below initializes it with the real input.
                    let empty = 0u8;
                    unsafe { randomx_calculate_hash_first(self.raw.as_ptr(), &empty, 0) };
                }
                Ok(())
            })?;
            self.memory = VmMemory::NeedsRecheck;
            status?;
            self.memory = VmMemory::Resident;
        }
        Ok(())
    }

    /// Hash the supplied bytes with the VM's key, returning all 32 output bytes.
    pub fn hash(&mut self, input: &[u8]) -> Result<[u8; 32], Error> {
        self.hash_within(input, || Ok(Duration::MAX))
    }

    /// First-touch the scratchpad and hash within a shared allowance.
    /// A native call already in progress can finish before the error is returned.
    pub fn hash_within(
        &mut self,
        input: &[u8],
        remaining: impl FnMut() -> Result<Duration, Error>,
    ) -> Result<[u8; 32], Error> {
        within(remaining, |wait| {
            self.hash_started = true;
            self.prepare_hash_while(&mut *wait)?;
            if wait().is_zero() {
                return Err(Error::Timeout);
            }
            self.hash_prepared(input)
        })
    }

    fn hash_prepared(&mut self, input: &[u8]) -> Result<[u8; 32], Error> {
        #[cfg(windows)]
        if matches!(self.memory, VmMemory::Resident) {
            return Self::hash_native(self.raw, input);
        }
        let digest = Self::hash_native(self.raw, input)?;
        if !self.scratch_resident {
            // The first hash has written the scratchpad, including its lazy pages.
            if self
                .charge
                .as_ref()
                .is_some_and(|charge| !charge.reservation().try_add_resident(Self::MEMORY_BYTES))
            {
                return Err(Error::Resources);
            }
            self.scratch_resident = true;
        }
        Ok(digest)
    }

    fn hash_native(raw: NonNull<c_void>, input: &[u8]) -> Result<[u8; 32], Error> {
        let mut output = [0; 32];
        #[cfg(all(test, windows))]
        memory_tests::NATIVE_HASH.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook(true);
            }
        });
        // SAFETY: The VM is exclusively borrowed. The slice and output are valid for the call.
        let ok = unsafe {
            nacre_rx_hash(
                raw.as_ptr(),
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
            )
        };
        #[cfg(all(test, windows))]
        memory_tests::NATIVE_HASH.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook(false);
            }
        });
        ok.then_some(output).ok_or(Error::Hash)
    }
}

fn within<T>(
    mut remaining: impl FnMut() -> Result<Duration, Error>,
    operation: impl FnOnce(&mut dyn FnMut() -> Duration) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut stopped = None;
    let mut wait = || {
        if stopped.is_some() {
            return Duration::ZERO;
        }
        match remaining() {
            Ok(time) if !time.is_zero() => time,
            result => {
                stopped = Some(result.err().unwrap_or(Error::Timeout));
                Duration::ZERO
            }
        }
    };
    let result = if wait().is_zero() {
        Err(Error::Timeout)
    } else {
        let result = operation(&mut wait);
        wait();
        result
    };
    stopped.map_or(result, Err)
}

#[cfg(test)]
#[test]
fn full_vm_creation_respects_wait_budget() {
    use nacre_host::Request;

    let cache = Cache::new(&[8; 32]).unwrap();
    let dataset = Dataset::new(&cache, nacre_host::available_parallelism().unwrap()).unwrap();
    let input = b"full VM creation";
    let expected = Vm::light(&cache).unwrap().hash(input).unwrap();
    let bytes = Vm::MEMORY_BYTES;
    #[cfg(windows)]
    let (budget, _) = memory_tests::account(bytes);
    #[cfg(not(windows))]
    let budget = Budget::new(|| {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: Vm::MEMORY_BYTES,
            byte_limit: Vm::MEMORY_BYTES,
        })
    });
    let request = Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let reserve = || budget.try_reserve(&request).unwrap().unwrap();

    // Measure successful creation with a logical clock that advances by one
    // tick per completed native call. The deadline is exclusive.
    VM_CREATIONS.set(0);
    drop(Vm::full_reserved(&dataset, reserve()).unwrap());
    let elapsed = VM_CREATIONS.get();
    assert_eq!(elapsed, 1);
    for scoped in [false, true] {
        let run = |remaining: &mut dyn FnMut() -> Result<Duration, Error>| {
            if scoped {
                let mut charge = reserve();
                Vm::full_scoped_within(&dataset, &mut charge, remaining).map(drop)
            } else {
                Vm::full_reserved_within(&dataset, reserve(), remaining).map(drop)
            }
        };
        VM_CREATIONS.set(0);
        assert_eq!(run(&mut || Err(Error::Cancelled)), Err(Error::Cancelled));
        assert_eq!(run(&mut || Ok(Duration::ZERO)), Err(Error::Timeout));
        eprintln!("scoped={scoped}: cancelled or expired before creation, native calls=0");
        assert_eq!(VM_CREATIONS.get(), 0);

        for count in [1, 3] {
            let demand = count * elapsed + 1;
            for available in [demand - 1, demand, demand + 1] {
                VM_CREATIONS.set(0);
                let mut remaining = || {
                    Ok(Duration::from_nanos(
                        available.saturating_sub(VM_CREATIONS.get()),
                    ))
                };
                let result = (0..count).try_for_each(|_| run(&mut remaining));
                let expected = if available < demand {
                    Err(Error::Timeout)
                } else {
                    Ok(())
                };
                eprintln!(
                    "scoped={scoped}, {count} creations at {available}/{demand} ticks: {result:?}"
                );
                assert_eq!(result, expected);
                assert_eq!(VM_CREATIONS.get(), count);
                drop(reserve());
            }
        }
        VM_CREATIONS.set(0);
        assert_eq!(
            run(&mut || if VM_CREATIONS.get() == 0 {
                Ok(Duration::MAX)
            } else {
                Err(Error::Cancelled)
            }),
            Err(Error::Cancelled)
        );
        assert_eq!(VM_CREATIONS.get(), 1);
    }

    let mut charge = reserve();
    let mut vm = Vm::full_scoped_within(&dataset, &mut charge, || Ok(Duration::MAX)).unwrap();
    assert_eq!(vm.hash(input).unwrap(), expected);
    #[cfg(windows)]
    {
        memory_tests::full_vm_creation_stops_while_waiting_for_memory(&dataset);
        memory_tests::cache_dataset_and_scratch_waits_stop(&dataset, input, expected);
    }
}

#[cfg(windows)]
fn allocation_credit(bytes: u64) -> MemoryBytes {
    MemoryBytes {
        physical: 0,
        commit: bytes,
        address_space: bytes,
    }
}

#[cfg(windows)]
fn memory_error(error: std::io::Error, fallback: Error) -> Error {
    if error.kind() == std::io::ErrorKind::Interrupted {
        Error::Timeout
    } else {
        fallback
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum MemoryStep {
    Credit(MemoryBytes),
    FirstTouch(u64),
}

#[cfg(all(test, windows))]
fn memory_step<T>(
    charge: &Reservation,
    step: MemoryStep,
    operation: impl FnOnce() -> Result<T, Error>,
) -> Result<(T, Result<(), Error>), Error> {
    memory_step_while(charge, step, || Duration::MAX, operation)
}

#[cfg(windows)]
fn memory_step_while<T>(
    charge: &Reservation,
    step: MemoryStep,
    remaining: impl FnMut() -> Duration,
    operation: impl FnOnce() -> Result<T, Error>,
) -> Result<(T, Result<(), Error>), Error> {
    let mut native_error = Error::Resources;
    let operation = || {
        operation().map_err(|error| {
            native_error = error;
            std::io::Error::other(error)
        })
    };
    let (result, status) = match step {
        MemoryStep::Credit(consumed) => {
            charge.with_memory_handoff_while(consumed, remaining, operation)
        }
        MemoryStep::FirstTouch(physical) => {
            charge.with_first_touch_while(physical, remaining, operation)
        }
    }
    .map_err(|error| memory_error(error, native_error))?;
    Ok((
        result,
        status.map_err(|error| memory_error(error, Error::Resources)),
    ))
}

fn measure() -> std::io::Result<Capacity> {
    let (parallelism, byte_limit) = work_limits()?;
    Ok(Capacity {
        parallelism,
        available_bytes: nacre_host::available_memory()?,
        byte_limit,
    })
}

fn work_limits() -> std::io::Result<(NonZeroUsize, u64)> {
    let cores = nacre_host::available_parallelism()?;
    Ok((
        cores.min(host_limit("NACRE_RANDOMX_WORKERS", cores)?),
        host_limit("NACRE_RANDOMX_MEMORY_BYTES", u64::MAX)?,
    ))
}

fn host_limit<T: std::str::FromStr>(name: &str, default: T) -> std::io::Result<T> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, name);
    match std::env::var(name) {
        Ok(value) => value.parse().map_err(|_| invalid()),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(_) => Err(invalid()),
    }
}

impl Drop for Vm<'_> {
    fn drop(&mut self) {
        #[cfg(windows)]
        let scalar_credit = if !matches!(self.memory, VmMemory::Scalar) {
            if let Some(VmCharge::Worker(charge)) = &mut self.charge {
                // Return the worker's bytes to pending demand until the scope joins.
                charge
                    .set_memory_reflected(MemoryBytes::default())
                    .expect("dedicated Windows VM charge");
            }
            false
        } else {
            self.scratch_resident
        };
        #[cfg(not(windows))]
        let scalar_credit = self.scratch_resident;
        if scalar_credit
            && let Some(charge @ (VmCharge::Scoped(_) | VmCharge::Worker(_))) = &self.charge
        {
            charge.reservation().remove_resident(Self::MEMORY_BYTES);
        }
        // SAFETY: The VM is owned, and the borrowed cache or dataset still lives.
        unsafe { randomx_destroy_vm(self.raw.as_ptr()) };
    }
}

/// The keyed light interface behind the `nacre-randomx-cdylib` C ABI. See the
/// crate README for C caller pointer and thread ownership requirements.
pub mod light {
    use super::{c_void, nacre_rx_light_create, nacre_rx_light_destroy, nacre_rx_light_hash};

    /// Create a light handle for a 32-byte key; null on failure.
    ///
    /// # Safety
    ///
    /// `key` is null or points to 32 readable bytes.
    pub unsafe fn create(key: *const u8) -> *mut c_void {
        // SAFETY: The caller supplies null or a readable 32-byte key.
        unsafe { nacre_rx_light_create(key) }
    }

    /// Hash `length` input bytes into 32 output bytes; false leaves `output`
    /// untouched.
    ///
    /// # Safety
    ///
    /// `handle` is live, created on this thread and not used concurrently.
    /// `input` points to `length` readable bytes (or is null when `length` is
    /// zero), and `output` to 32 writable bytes disjoint from the input.
    pub unsafe fn hash(
        handle: *mut c_void,
        input: *const u8,
        length: usize,
        output: *mut u8,
    ) -> bool {
        // SAFETY: The caller provides a live, exclusively accessed handle and valid buffers.
        unsafe { nacre_rx_light_hash(handle, input, length, output) }
    }

    /// Destroy a light handle.
    ///
    /// # Safety
    ///
    /// `handle` is null or a live handle whose ownership is transferred; it is
    /// not used afterwards.
    pub unsafe fn destroy(handle: *mut c_void) {
        // SAFETY: The caller supplies null or transfers ownership of a live handle.
        unsafe { nacre_rx_light_destroy(handle) };
    }
}

#[cfg(all(test, windows))]
mod memory_tests {
    use super::*;
    use nacre_host::Request;
    use std::io::ErrorKind::{OutOfMemory, WouldBlock};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    fn limits(bytes: u64) -> MemoryBytes {
        MemoryBytes {
            physical: bytes,
            commit: bytes,
            address_space: bytes,
        }
    }

    pub(super) fn account(bytes: u64) -> (Budget, Arc<Mutex<MemoryBytes>>) {
        let supply = Arc::new(Mutex::new(limits(bytes)));
        let measured = Arc::clone(&supply);
        let budget = Budget::new_with_memory(move || {
            Ok((
                *measured.lock().unwrap(),
                NonZeroUsize::new(2).unwrap(),
                u64::MAX,
            ))
        });
        (budget, supply)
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

    pub(super) fn full_vm_creation_stops_while_waiting_for_memory(dataset: &Dataset) {
        let (budget, _) = account(Vm::MEMORY_BYTES + 1);
        let blocker = budget.try_reserve(&request(1)).unwrap().unwrap();
        let mut charge = budget
            .try_reserve(&request(Vm::MEMORY_BYTES))
            .unwrap()
            .unwrap();
        thread::scope(|scope| {
            let (entered, wait) = mpsc::channel();
            let (release, parked) = mpsc::channel::<()>();
            scope.spawn(move || {
                blocker
                    .with_memory_handoff(MemoryBytes::default(), || {
                        entered.send(()).unwrap();
                        // Dropping the sender also unblocks this on test unwind.
                        let _ = parked.recv();
                        Ok(())
                    })
                    .unwrap()
                    .1
                    .unwrap();
            });
            wait.recv().unwrap();
            for error in [Error::Timeout, Error::Cancelled] {
                VM_CREATIONS.set(0);
                let mut polls = 0;
                let result = Vm::full_scoped_within(dataset, &mut charge, || {
                    polls += 1;
                    match (polls, error) {
                        (1 | 2, _) => Ok(Duration::from_nanos(1)),
                        (_, Error::Timeout) => Ok(Duration::ZERO),
                        _ => Err(error),
                    }
                });
                assert!(matches!(result, Err(actual) if actual == error));
                assert_eq!(polls, 3);
                assert_eq!(VM_CREATIONS.get(), 0);
                eprintln!("dimensional memory wait returned {error:?} before native creation");
            }
            drop(release);
        });
        drop(Vm::full_scoped_within(dataset, &mut charge, || Ok(Duration::MAX)).unwrap());
    }

    pub(super) fn cache_dataset_and_scratch_waits_stop(
        dataset: &Dataset,
        input: &[u8],
        digest: [u8; 32],
    ) {
        let demand = Dataset::memory_bytes() + Cache::MEMORY_BYTES + Vm::MEMORY_BYTES;
        let (budget, _) = account(demand);
        let cache = Cache::new(&[8; 32]).unwrap();
        let blocker = budget.try_reserve(&request(0)).unwrap().unwrap();
        let mut charge = budget.try_reserve(&request(demand)).unwrap().unwrap();
        let mut cache_charge = charge.split(Cache::MEMORY_BYTES, 0);
        let dataset_charge = charge.split(Dataset::memory_bytes(), 0);
        let mut vm = Vm::full_reserved(dataset, charge).unwrap();

        thread::scope(|scope| {
            let (entered, wait) = mpsc::channel();
            let (release, parked) = mpsc::channel::<()>();
            scope.spawn(move || {
                blocker
                    .with_memory_handoff(MemoryBytes::default(), || {
                        entered.send(()).unwrap();
                        let _ = parked.recv_timeout(Duration::from_secs(5));
                        Ok(())
                    })
                    .unwrap()
                    .1
                    .unwrap();
            });
            wait.recv_timeout(Duration::from_secs(1)).unwrap();
            let one = NonZeroUsize::MIN;
            let mut prepare_cache = |remaining: &(dyn Fn() -> Duration + Sync)| {
                Cache::new_reserved_while(&[8; 32], &mut cache_charge, remaining).map(drop)
            };
            let mut allocate_dataset = |remaining: &(dyn Fn() -> Duration + Sync)| {
                Dataset::new_while_reserved_within(&cache, one, || true, &dataset_charge, remaining)
                    .map(drop)
            };
            let mut hash = |remaining: &(dyn Fn() -> Duration + Sync)| {
                vm.hash_within(input, || Ok(remaining())).map(drop)
            };
            type Wait<'a> = &'a mut dyn FnMut(&(dyn Fn() -> Duration + Sync)) -> Result<(), Error>;
            for (name, operation) in [
                ("cache", &mut prepare_cache as Wait<'_>),
                ("dataset", &mut allocate_dataset as Wait<'_>),
                ("scratchpad", &mut hash as Wait<'_>),
            ] {
                let start = Instant::now();
                let allowance = Duration::from_millis(20);
                assert_eq!(
                    operation(&|| allowance.saturating_sub(start.elapsed())),
                    Err(Error::Timeout)
                );
                assert!(start.elapsed() >= allowance && start.elapsed() < Duration::from_secs(1));
                let polls = AtomicU64::new(0);
                assert_eq!(
                    operation(&|| {
                        if polls.fetch_add(1, Ordering::Relaxed) < 2 {
                            Duration::MAX
                        } else {
                            Duration::ZERO
                        }
                    }),
                    Err(Error::Timeout)
                );
                assert_eq!(polls.load(Ordering::Relaxed), 3);
                eprintln!("{name} memory wait observed expiry and stop before native work");
            }
            let mut polls = 0;
            assert_eq!(
                vm.hash_within(input, || {
                    polls += 1;
                    if polls <= 2 {
                        Ok(Duration::MAX)
                    } else {
                        Err(Error::Cancelled)
                    }
                }),
                Err(Error::Cancelled)
            );
            assert_eq!(polls, 3);
            assert!(matches!(vm.memory, VmMemory::Committed));
            drop(release);
        });
        drop(Cache::new_reserved(&[8; 32], &mut cache_charge).unwrap());
        assert_eq!(vm.hash(input).unwrap(), digest);
        drop((vm, cache_charge, dataset_charge));
        assert_eq!(
            budget
                .try_reserve(&request(demand))
                .unwrap()
                .unwrap()
                .bytes(),
            demand
        );
    }

    type NativeHashHook = Box<dyn Fn(bool)>;

    thread_local! {
        pub(super) static NATIVE_HASH: std::cell::RefCell<Option<NativeHashHook>> =
            const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn dimensional_light_vms_overlap_inside_native_hashes() {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        let cache = Cache::new(&[8; 32]).unwrap();
        let input = b"parallel light verification";
        let expected = Vm::light(&cache).unwrap().hash(input).unwrap();
        for n in 1..=3 {
            let workers = NonZeroUsize::new(n).unwrap();
            let budget = Budget::new_with_memory(move || Ok((limits(u64::MAX), workers, u64::MAX)));
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let gate = Barrier::new(n);
            let charges: Vec<_> = (0..n)
                .map(|_| {
                    budget
                        .try_reserve(&request(Vm::MEMORY_BYTES))
                        .unwrap()
                        .unwrap()
                })
                .collect();
            thread::scope(|scope| {
                let mut handles = Vec::new();
                for charge in charges {
                    let (active, peak, gate, cache) = (active.clone(), peak.clone(), &gate, &cache);
                    handles.push(scope.spawn(move || {
                        let vm = Vm::light_reserved(cache, charge);
                        gate.wait();
                        let mut vm = vm?;
                        NATIVE_HASH.with(|hook| {
                            *hook.borrow_mut() = Some(Box::new(move |entering| {
                                if entering {
                                    peak.fetch_max(
                                        active.fetch_add(1, Ordering::SeqCst) + 1,
                                        Ordering::SeqCst,
                                    );
                                } else {
                                    active.fetch_sub(1, Ordering::SeqCst);
                                }
                            }));
                        });
                        vm.hash(input)
                    }));
                }
                for handle in handles {
                    assert_eq!(handle.join().unwrap().unwrap(), expected);
                }
            });
            assert_eq!(active.load(Ordering::SeqCst), 0);
            let observed = peak.load(Ordering::SeqCst);
            assert_eq!(observed, n);
            eprintln!("{n} dimensional light VMs, {observed} overlapping native calls");
            assert!(budget.try_reserve(&request(u64::MAX)).unwrap().is_some());
        }
    }

    #[test]
    fn dataset_page_edges_are_charged_once() {
        let page = 4096;
        let items = 4 * (page / DATASET_ITEM_BYTES) as usize - 1;
        for offset in [0, DATASET_ITEM_BYTES, page - DATASET_ITEM_BYTES] {
            let pages = DatasetPages { offset, page };
            for workers in 1..=4 {
                let mut first = 0;
                let mut total = 0;
                for worker in 0..workers {
                    let end = pages.worker_end(items, workers, worker);
                    if worker != 0 {
                        assert!((offset + first as u64 * DATASET_ITEM_BYTES).is_multiple_of(page));
                    }
                    // One-item ranges deliberately share both interior pages
                    // and the partial first/last page with other callbacks.
                    for start in first..end {
                        total += pages.newly_touched(first, start, 1);
                    }
                    first = end;
                }
                assert_eq!(first, items);
                assert_eq!(total, pages.span(items));
            }
        }
    }

    #[test]
    fn vm_allocation_credits_commit_and_touch_credits_physical() {
        let bytes = Vm::MEMORY_BYTES;
        let scratch = Vm::SCRATCHPAD_BYTES;
        let overhead = bytes - scratch;
        for physical in [bytes - 1, bytes, bytes + 1] {
            let (budget, supply) = account(bytes);
            supply.lock().unwrap().physical = bytes - 1;
            let charge = budget
                .try_reserve_commit_only(&request(bytes))
                .unwrap()
                .unwrap();
            let ((), status) = memory_step(
                &charge,
                MemoryStep::Credit(allocation_credit(scratch)),
                || {
                    let mut sample = supply.lock().unwrap();
                    sample.commit -= scratch;
                    sample.address_space -= scratch;
                    Ok(())
                },
            )
            .unwrap();
            status.unwrap();
            assert_eq!(supply.lock().unwrap().physical, bytes - 1);
            *supply.lock().unwrap() = MemoryBytes {
                physical,
                ..limits(overhead + 1)
            };
            let touched = memory_step(&charge, MemoryStep::FirstTouch(scratch), || {
                supply.lock().unwrap().physical -= scratch;
                Ok(())
            })
            .and_then(|((), status)| status);
            let expected = if physical < bytes {
                Err(Error::Resources)
            } else {
                Ok(())
            };
            eprintln!(
                "VM touch at {physical} physical bytes, expected {expected:?}, observed {touched:?}"
            );
            assert_eq!(touched, expected);
            assert_eq!(
                supply.lock().unwrap().physical,
                if touched.is_ok() {
                    physical - scratch
                } else {
                    physical
                }
            );
            drop(charge);
            *supply.lock().unwrap() = limits(bytes);
            assert!(budget.try_reserve(&request(bytes)).unwrap().is_some());
        }
    }

    #[test]
    fn light_vm_construction_serializes_admission_and_credits_commit() {
        let cache = Cache::new(&[8; 32]).unwrap();
        let bytes = Vm::MEMORY_BYTES;
        let overhead = bytes - Vm::SCRATCHPAD_BYTES;
        let (budget, supply) = account(bytes + 1);
        let expected = Vm::light(&cache)
            .unwrap()
            .hash(b"memory accounting")
            .unwrap();
        for touch in [false, true] {
            let charge = budget.try_reserve(&request(bytes)).unwrap().unwrap();
            let mut vm = Vm::create_charged(
                VmCharge::Owned(charge),
                || Duration::MAX,
                || {
                    let vm = Vm::light(&cache)?;
                    {
                        let mut sample = supply.lock().unwrap();
                        sample.commit -= Vm::SCRATCHPAD_BYTES;
                        sample.address_space -= Vm::SCRATCHPAD_BYTES;
                    }
                    thread::scope(|scope| {
                        let during = scope
                            .spawn(|| budget.try_reserve_with_status(&request(1)).unwrap().err())
                            .join()
                            .unwrap();
                        assert_eq!(during, Some(WouldBlock));
                        eprintln!("light VM with native allocation in progress: {during:?}");
                    });
                    Ok(vm)
                },
            )
            .unwrap();
            assert!(matches!(vm.memory, VmMemory::Committed));
            supply.lock().unwrap().physical = bytes + 3;
            assert_eq!(supply.lock().unwrap().commit, overhead + 1);
            for commit in [overhead, overhead + 1, overhead + 2] {
                supply.lock().unwrap().commit = commit;
                let observed = budget.try_reserve_with_status(&request(1)).unwrap().err();
                let expected = (commit == overhead).then_some(OutOfMemory);
                assert_eq!(observed, expected);
                eprintln!("light VM with {commit} commit bytes free: {observed:?}");
            }
            if touch {
                supply.lock().unwrap().physical = bytes - 1;
                assert_eq!(vm.hash(b"memory accounting"), Err(Error::Resources));
                assert!(matches!(vm.memory, VmMemory::Committed));
                supply.lock().unwrap().physical = bytes;
                assert_eq!(vm.hash(b"memory accounting"), Ok(expected));
            }
            drop(vm);
            *supply.lock().unwrap() = limits(bytes + 1);
            for _ in 0..2 {
                assert!(budget.try_reserve(&request(bytes + 1)).unwrap().is_some());
            }
            eprintln!("light VM touch={touch}, recovered {bytes} bytes in every dimension");
        }
        *supply.lock().unwrap() = MemoryBytes {
            physical: bytes - 1,
            ..limits(bytes)
        };
        let charge = budget
            .try_reserve_commit_only(&request(bytes))
            .unwrap()
            .unwrap();
        let mut vm = Vm::light_reserved(&cache, charge).unwrap();
        assert_eq!(vm.hash(b"memory accounting"), Err(Error::Resources));
        assert!(matches!(vm.memory, VmMemory::Committed));
        supply.lock().unwrap().physical = bytes;
        assert_eq!(vm.hash(b"memory accounting"), Ok(expected));
        drop(vm);
        assert!(budget.try_reserve(&request(bytes)).unwrap().is_some());
        eprintln!(
            "fresh light VM admitted at {} physical bytes and retried its first hash",
            bytes - 1
        );
    }

    #[test]
    fn cache_commits_payload_before_initialization() {
        let payload = Cache::PAYLOAD_BYTES;
        let bytes = Cache::MEMORY_BYTES;
        let overhead = bytes - payload;
        for spare_commit in [payload - 1, payload, payload + 1] {
            let (budget, supply) = account(bytes + 1);
            let mut charge = budget.try_reserve(&request(bytes)).unwrap().unwrap();
            supply.lock().unwrap().commit = overhead + spare_commit;
            let mut allocated = false;
            let mut initialized = false;
            let result = Cache::new_with_memory(
                &mut charge,
                || {
                    let cache = Cache::allocate()?;
                    let mut sample = supply.lock().unwrap();
                    sample.commit -= payload;
                    sample.address_space -= payload;
                    allocated = true;
                    Ok(cache)
                },
                |cache| {
                    initialized = true;
                    // This call is reached only after the commit post-check and
                    // the physical pre-check, with only object overhead pending
                    // on commit. Model the native writes after those checks.
                    let sample = *supply.lock().unwrap();
                    assert_eq!(sample.commit, overhead + spare_commit - payload);
                    assert_eq!(sample.physical, bytes + 1);
                    cache.initialize(&[8; 32])?;
                    supply.lock().unwrap().physical -= payload;
                    Ok(())
                },
                || Duration::MAX,
            );
            let observed = result.as_ref().map(|_| ()).map_err(|error| *error);
            eprintln!("cache payload commit at {spare_commit}, observed {observed:?}");
            assert_eq!(allocated, spare_commit >= payload);
            if spare_commit < payload {
                assert_eq!(observed, Err(Error::Resources));
                assert!(!initialized);
            } else {
                assert_eq!(observed, Ok(()));
                assert!(initialized);
                assert_eq!(
                    budget.try_reserve(&request(1)).unwrap().is_some(),
                    spare_commit > payload
                );
            }
            drop(result);
            drop(charge);
            *supply.lock().unwrap() = limits(bytes + 1);
            for _ in 0..2 {
                assert!(budget.try_reserve(&request(bytes + 1)).unwrap().is_some());
            }
        }
    }

    #[test]
    fn failed_cache_initialization_restores_the_reservation() {
        let bytes = Cache::MEMORY_BYTES;
        let (budget, supply) = account(bytes + 1);
        let exact = request(bytes);
        for unwind in [false, true] {
            let mut charge = budget.try_reserve(&exact).unwrap().unwrap();
            let failed = catch_unwind(AssertUnwindSafe(|| {
                Cache::new_with_memory(
                    &mut charge,
                    Cache::allocate,
                    |_| {
                        assert!(!unwind, "injected cache initialization unwind");
                        Err(Error::Cache)
                    },
                    || Duration::MAX,
                )
            }));
            if unwind {
                assert!(failed.is_err());
            } else {
                assert!(matches!(failed, Ok(Err(Error::Cache))));
            }

            // The held charge is entirely pending again. A leaked credit
            // would let the competing byte through at either exact limit.
            for sample in [
                MemoryBytes {
                    commit: bytes,
                    ..limits(bytes + 1)
                },
                MemoryBytes {
                    address_space: bytes,
                    ..limits(bytes + 1)
                },
            ] {
                *supply.lock().unwrap() = sample;
                let observed = budget.try_reserve_with_status(&request(1)).unwrap().err();
                assert_eq!(observed, Some(OutOfMemory));
            }
            *supply.lock().unwrap() = limits(bytes + 1);
            assert!(budget.try_reserve(&request(1)).unwrap().is_some());
            drop(charge);
            for _ in 0..2 {
                assert!(budget.try_reserve(&request(bytes + 1)).unwrap().is_some());
            }
            eprintln!("cache initialization unwind={unwind}, recovered every dimension");
        }
    }

    #[test]
    fn dataset_allocation_releases_on_refusal_cancellation_and_unwind() {
        let cache = Cache::new(&[8; 32]).unwrap();
        let bytes = Dataset::memory_bytes();
        for stop in 0..=4 {
            let (budget, supply) = account(bytes);
            let exact = request(bytes);
            let charge = budget.try_reserve(&exact).unwrap().unwrap();
            if stop == 0 {
                supply.lock().unwrap().commit -= 1;
            }
            let mut polls = 0;
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                Dataset::new_while_reserved(
                    &cache,
                    NonZeroUsize::MIN,
                    || {
                        polls += 1;
                        if polls > 1 {
                            // The allocation is committed. A first range writes four
                            // 64-byte items, so the two readings diverge by design.
                            let page = charge.page_size();
                            *supply.lock().unwrap() = MemoryBytes {
                                physical: bytes + 2 * page,
                                commit: 1,
                                address_space: 1,
                            };
                            assert!(budget.try_reserve(&request(1)).unwrap().is_some());
                        }
                        assert!(
                            stop != 4 || polls < 3,
                            "intentional unwind after first range"
                        );
                        stop == 0 || polls < stop
                    },
                    &charge,
                )
            }));
            match stop {
                0 => assert!(matches!(outcome, Ok(Err(Error::Resources)))),
                4 => assert!(outcome.is_err()),
                _ => assert!(matches!(outcome, Ok(Ok(None)))),
            }
            assert_eq!(polls, stop.clamp(1, 3));
            drop(charge);
            *supply.lock().unwrap() = limits(bytes);
            for _ in 0..2 {
                assert!(budget.try_reserve(&exact).unwrap().is_some());
            }
            eprintln!(
                "dataset case {stop}, observed {polls} polls and exact charge recovered twice"
            );
        }
    }

    #[test]
    fn dataset_range_reading_respects_setup_deadline() {
        let cache = Cache::new(&[8; 32]).unwrap();
        let bytes = Dataset::memory_bytes();
        for workers in [NonZeroUsize::MIN, NonZeroUsize::new(2).unwrap()] {
            let reads = AtomicU64::new(0);
            let started = Arc::new(Mutex::new(None));
            let meter_start = Arc::clone(&started);
            let (release, parked) = mpsc::channel::<()>();
            let parked = Mutex::new(parked);
            let budget = Budget::new_with_memory(move || {
                // Admission and both allocation probes precede the first range reading.
                if reads.fetch_add(1, Ordering::Relaxed) == 3 {
                    *meter_start.lock().unwrap() = Some(Instant::now());
                    let _ = parked.lock().unwrap().recv_timeout(Duration::from_secs(1));
                }
                Ok((limits(bytes), workers, bytes))
            });
            let charge = budget
                .try_reserve(&Request {
                    workers,
                    ..request(bytes)
                })
                .unwrap()
                .unwrap();
            let allowance = Duration::from_millis(10);
            let result = Dataset::new_while_reserved_within(
                &cache,
                workers,
                || true,
                &charge,
                || {
                    started
                        .lock()
                        .unwrap()
                        .map_or(Duration::from_secs(5), |start| {
                            allowance.saturating_sub(start.elapsed())
                        })
                },
            );
            drop(release);
            assert!(matches!(result, Ok(None)), "{workers} writers");
            assert!(started.lock().unwrap().unwrap().elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn dataset_meter_error_while_caller_continues_is_a_resource_error() {
        use std::io::ErrorKind::{Interrupted, NotFound};
        use std::sync::atomic::AtomicUsize;

        let cache = Cache::new(&[8; 32]).unwrap();
        let bytes = Dataset::memory_bytes();
        for error in [Interrupted, NotFound] {
            let reads = Arc::new(AtomicUsize::new(0));
            let meter_reads = Arc::clone(&reads);
            let budget = Budget::new_with_memory(move || {
                let reading = meter_reads.fetch_add(1, Ordering::Relaxed);
                // Admission and both allocation checks succeed. The range
                // meter fails while the caller continues to request work.
                if reading >= 3 {
                    return Err(error.into());
                }
                Ok((limits(bytes), NonZeroUsize::new(2).unwrap(), bytes))
            });
            let charge = budget.try_reserve(&request(bytes)).unwrap().unwrap();
            let result = Dataset::new_while_reserved(
                &cache,
                NonZeroUsize::new(2).unwrap(),
                || true,
                &charge,
            );
            assert!(matches!(result, Err(Error::Resources)), "{error:?}");
            assert!(reads.load(Ordering::Relaxed) >= 4);
            drop(charge);
            reads.store(0, Ordering::Relaxed);
            assert!(budget.try_reserve(&request(bytes)).unwrap().is_some());
        }
    }

    #[test]
    fn successful_native_step_is_released_after_refused_post_check() {
        let (budget, supply) = account(128);
        let charge = budget.try_reserve(&request(128)).unwrap().unwrap();
        let (allocation, status) =
            memory_step(&charge, MemoryStep::Credit(allocation_credit(128)), || {
                let mut supply = supply.lock().unwrap();
                supply.commit = 0;
                supply.address_space = 0;
                supply.physical -= 1;
                Ok(vec![0_u8; 128])
            })
            .unwrap();
        assert_eq!(allocation.len(), 128);
        assert_eq!(status, Err(Error::Resources));
        drop(allocation);
        drop(charge);
        *supply.lock().unwrap() = limits(128);
        let held = budget.try_reserve(&request(128)).unwrap().unwrap();
        assert_eq!(
            budget.try_reserve_with_status(&request(1)).unwrap().err(),
            Some(OutOfMemory),
        );
        drop(held);
        assert!(budget.try_reserve(&request(128)).unwrap().is_some());
    }

    #[test]
    fn progress_order_and_progress_compete() {
        const DATASET: u64 = 256;
        const LIGHT: u64 = Cache::MEMORY_BYTES + Vm::MEMORY_BYTES;
        const TIMEOUT: Duration = Duration::from_secs(2);
        for (after_credit, compete) in [(false, false), (true, false), (false, true)] {
            let spares: &[u64] = if after_credit {
                &[
                    LIGHT - 1,
                    LIGHT,
                    LIGHT + 1,
                    LIGHT + 63,
                    LIGHT + 64,
                    LIGHT + 65,
                ]
            } else {
                &[LIGHT - 1, LIGHT, LIGHT + 1]
            };
            for &spare in spares {
                let touched = Arc::new(AtomicU64::new(0));
                let phase = Arc::new(AtomicU64::new(0));
                let (start, first) = mpsc::channel();
                let (done, credited) = mpsc::channel();
                let credited = Mutex::new(credited);
                let budget = Budget::new_with_memory({
                    let (touched, phase) = (Arc::clone(&touched), Arc::clone(&phase));
                    move || {
                        let before = touched.load(Ordering::Acquire);
                        let touched = match phase.load(Ordering::Acquire) {
                            1 => {
                                start.send(()).unwrap();
                                credited.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                                if after_credit {
                                    touched.load(Ordering::Acquire)
                                } else {
                                    before
                                }
                            }
                            3 => {
                                assert_eq!(before, 128, "reader must see the writer parked");
                                before
                            }
                            _ => before,
                        };
                        let committed = phase.load(Ordering::Acquire) != 0;
                        Ok((
                            MemoryBytes {
                                physical: DATASET + spare - touched,
                                ..limits(spare + if committed { 0 } else { DATASET })
                            },
                            NonZeroUsize::new(2).unwrap(),
                            u64::MAX,
                        ))
                    }
                });
                let mut dataset = budget.try_reserve(&request(DATASET)).unwrap().unwrap();
                dataset
                    .set_memory_reflected(allocation_credit(DATASET))
                    .unwrap();
                let (advance, second) = mpsc::channel();
                let (ready, registered) = mpsc::channel();
                thread::scope(|scope| {
                    let (dataset, touched) = (&dataset, &touched);
                    scope.spawn(move || {
                        let writer = dataset.dataset_writer();
                        let stopped = AtomicBool::new(false);
                        ready.send(()).unwrap();
                        first.recv_timeout(TIMEOUT).unwrap();
                        touched.store(64, Ordering::Release);
                        writer.credit(64, &stopped);
                        done.send(()).unwrap();
                        second.recv_timeout(TIMEOUT).unwrap();
                        touched.store(128, Ordering::Release);
                        writer.credit(64, &stopped);
                        touched.store(192, Ordering::Release);
                    });
                    registered.recv_timeout(TIMEOUT).unwrap();
                    phase.store(1, Ordering::Release);
                    let mut retry = false;
                    let light = request(LIGHT);
                    assert_eq!(
                        budget
                            .try_reserve_retrying(&light, &mut retry, || TIMEOUT)
                            .unwrap()
                            .err(),
                        Some(WouldBlock),
                    );
                    if compete {
                        phase.store(2, Ordering::Release);
                        assert_eq!(
                            budget
                                .try_reserve_with_status(&request(LIGHT + 2))
                                .unwrap()
                                .err(),
                            Some(OutOfMemory),
                        );
                    }
                    phase.store(3, Ordering::Release);
                    let mut advance = Some(advance);
                    let result = budget
                        .try_reserve_retrying(&light, &mut retry, || {
                            if let Some(advance) = advance.take() {
                                advance.send(()).unwrap();
                            }
                            TIMEOUT
                        })
                        .unwrap()
                        .map(|charge| charge.bytes());
                    let expected = if spare < LIGHT {
                        Err(OutOfMemory)
                    } else {
                        Ok(LIGHT)
                    };
                    eprintln!(
                        "after_credit={after_credit} compete={compete} spare={spare}, observed {result:?}"
                    );
                    assert_eq!(result, expected);
                });
                assert_eq!(touched.load(Ordering::Acquire), 192, "writer must resume");
            }
        }
    }
}
