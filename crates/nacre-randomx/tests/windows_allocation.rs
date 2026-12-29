#![cfg(windows)]
#![allow(unsafe_code)]

use nacre_host::windows::capacity::{job_memory, memory_headroom};
use nacre_host::{Budget, Request, Reservation};
use nacre_randomx::{Cache, Dataset, Error, Vm};
use std::ffi::c_void;
use std::io;
use std::num::NonZeroUsize;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::process::Command;
use std::ptr::null;

const CHILD: &str = "NACRE_TEST_WINDOWS_ALLOCATION";
const ONE: NonZeroUsize = NonZeroUsize::MIN;
const KEY: [u8; 32] = [0; 32];
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

#[repr(C)]
#[derive(Default)]
struct BasicLimits {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimits {
    basic: BasicLimits,
    io_counters: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> RawHandle;
    fn GetCurrentProcess() -> RawHandle;
    fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
    fn SetInformationJobObject(
        job: RawHandle,
        class: i32,
        information: *const c_void,
        length: u32,
    ) -> i32;
    fn QueryInformationJobObject(
        job: RawHandle,
        class: i32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

struct Job(OwnedHandle);

impl Job {
    fn join() -> Self {
        // SAFETY: Null arguments create an unnamed, non-inheritable job.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        assert!(
            !job.is_null(),
            "CreateJobObjectW: {}",
            io::Error::last_os_error()
        );
        // SAFETY: CreateJobObjectW returned a new handle owned by this test process.
        let owned = unsafe { OwnedHandle::from_raw_handle(job) };
        // SAFETY: The job and current process handles stay valid through assignment.
        let assigned = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
        assert_ne!(
            assigned,
            0,
            "AssignProcessToJobObject: {}",
            io::Error::last_os_error()
        );
        Self(owned)
    }

    fn set_limit(&self, bytes: u64) {
        const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x200;
        let info = ExtendedLimits {
            basic: BasicLimits {
                flags: JOB_OBJECT_LIMIT_JOB_MEMORY,
                ..BasicLimits::default()
            },
            job_memory: usize::try_from(bytes).unwrap(),
            ..ExtendedLimits::default()
        };
        // SAFETY: The job is owned and the buffer matches the selected information class.
        let set = unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        };
        assert_ne!(
            set,
            0,
            "{bytes} bytes, SetInformationJobObject: {}",
            io::Error::last_os_error()
        );
    }

    fn remaining(&self) -> u64 {
        job_memory(self.0.as_handle())
            .unwrap()
            .aggregate_available_bytes
            .expect("job memory limit installed")
    }

    fn peak_commit(&self) -> u64 {
        let mut info = ExtendedLimits::default();
        // SAFETY: The job is owned and the writable buffer matches the selected class.
        let queried = unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&raw mut info).cast(),
                size_of_val(&info) as u32,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            queried,
            0,
            "QueryInformationJobObject: {}",
            io::Error::last_os_error()
        );
        info.peak_job_memory as u64
    }
}

fn reserve(budget: &Budget, bytes: u64) -> Reservation {
    budget
        .try_reserve(&Request {
            fixed_bytes: bytes,
            setup_bytes: 0,
            workers: ONE,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .unwrap()
        .expect("reservation before imposing the job limit")
}

fn refused<T>(
    label: &str,
    job_limit: u64,
    payload: u64,
    page: u64,
    allocate: impl FnOnce() -> Result<T, Error>,
) {
    let visible = memory_headroom().unwrap().commit;
    let committed = payload.next_multiple_of(page);
    assert!(
        visible >= committed,
        "{label}: visible commit expected at least {committed} bytes, observed {visible} bytes"
    );
    let error = allocate().err();
    // Read the estimate immediately, before the next recovery probe can run.
    let learned = memory_headroom().unwrap().commit;
    let expected = committed - page;
    eprintln!(
        "{label}: job limit {job_limit} bytes, requested {payload} bytes, expected Resources, observed {error:?}; learned commit expected {expected} bytes, observed {learned} bytes"
    );
    assert_eq!(error, Some(Error::Resources));
    assert!(learned <= job_limit);
    assert_eq!(learned, expected);
}

fn dataset_attempt(cache: &Cache, charge: &Reservation) -> Result<Option<Dataset>, Error> {
    let mut before_allocation = true;
    Dataset::new_while_reserved(
        cache,
        ONE,
        || std::mem::take(&mut before_allocation),
        charge,
    )
}

fn dataset_boundary(
    cache: &Cache,
    job: &Job,
    probe_limit: u64,
    committed: u64,
    page: u64,
    edge: i8,
) {
    let attempt = || {
        let mut before_allocation = true;
        Dataset::new_while(cache, ONE, || std::mem::take(&mut before_allocation))
            .map(|dataset| dataset.is_none())
    };
    let visible = memory_headroom().unwrap().commit;
    assert!(
        visible >= committed,
        "fresh child has {visible} bytes of visible commit for {committed} bytes"
    );
    let warm_baseline = probe_limit - job.remaining();
    // Measure the full job charge of the allocation and cancellation path.
    assert_eq!(
        attempt(),
        Ok(true),
        "dataset allocation under the warm job limit"
    );
    let warm_peak = job.peak_commit();
    assert!(
        warm_peak >= warm_baseline + committed,
        "warm job peak {warm_peak} bytes, expected at least {warm_baseline} baseline + {committed} payload bytes"
    );

    let limit = warm_peak.checked_add_signed(i64::from(edge)).unwrap();
    job.set_limit(limit);
    let remaining_before = job.remaining();
    let observed = attempt();
    let learned = memory_headroom().unwrap().commit;
    let remaining_after = job.remaining();
    let expected = if edge < 0 {
        Err(Error::Resources)
    } else {
        Ok(true)
    };
    eprintln!(
        "dataset job limit {limit} bytes (boundary {edge:+}), warm baseline {warm_baseline} bytes, warm peak {warm_peak} bytes, rounded payload {committed} bytes, job headroom before {remaining_before} bytes and after {remaining_after} bytes, host headroom before {visible} bytes and after {learned} bytes, expected {expected:?}, observed {observed:?}"
    );
    assert_eq!(observed, expected);
    assert!(remaining_after > remaining_before.saturating_sub(committed));
    if edge < 0 {
        assert_eq!(
            learned,
            committed - page,
            "learned commit headroom in bytes"
        );
    }
}

fn child_case(case: &str) {
    let outer = Job::join();
    // The host can discover the immediate job. The outer job's cap is foreign.
    let _inner = Job::join();
    let budget = Budget::new_with_memory(|| Ok((memory_headroom()?, ONE, u64::MAX)));
    let cache_bytes = 256 * 1024 * 1024;
    let vm_bytes = 2 * 1024 * 1024;
    let dataset_bytes = Dataset::memory_bytes();

    let cache = Cache::new(&KEY).unwrap();
    let mut charge = reserve(
        &budget,
        match case {
            "cache" => Cache::MEMORY_BYTES,
            "vm" => Vm::MEMORY_BYTES,
            "dataset" => dataset_bytes,
            _ => 1,
        },
    );
    let page = charge.page_size();
    let committed = dataset_bytes.next_multiple_of(page);
    let probe_limit = 2 * committed;
    outer.set_limit(probe_limit);

    match case {
        "cache" => {
            drop(cache);
            let limit = probe_limit - outer.remaining() + cache_bytes - 1;
            outer.set_limit(limit);
            refused("cache", limit, cache_bytes, page, || {
                Cache::new_reserved(&KEY, &mut charge)
            });
        }
        "vm" => {
            drop(Vm::light(&cache).unwrap());
            let limit = probe_limit - outer.remaining() + vm_bytes - 1;
            outer.set_limit(limit);
            refused("VM", limit, vm_bytes, page, || {
                Vm::light_reserved(&cache, charge)
            });
        }
        "dataset" => {
            let light = Vm::light(&cache).unwrap().hash(b"").unwrap();
            let limit = dataset_bytes - 1;
            outer.set_limit(limit);
            refused("dataset", limit, dataset_bytes, page, || {
                dataset_attempt(&cache, &charge)
            });
            drop(charge);
            let light_charge = reserve(&budget, Vm::MEMORY_BYTES);
            let observed = Vm::light_reserved(&cache, light_charge).and_then(|mut vm| vm.hash(b""));
            eprintln!(
                "light hash after dataset refusal, expected {light:02x?}, observed {observed:02x?}"
            );
            assert_eq!(observed, Ok(light));
        }
        edge => {
            let edge = edge.parse().expect("signed dataset boundary");
            dataset_boundary(&cache, &outer, probe_limit, committed, page, edge);
        }
    }
}

#[test]
fn windows_job_allocation() {
    if let Ok(case) = std::env::var(CHILD) {
        child_case(&case);
        return;
    }
    let exe = std::env::current_exe().unwrap();
    // Each row starts with a fresh process-local learned commit ceiling.
    for case in ["dataset", "cache", "vm", "-1", "0", "1"] {
        let status = Command::new(&exe)
            .args(["--exact", "windows_job_allocation", "--nocapture"])
            .env(CHILD, case)
            .status()
            .unwrap();
        assert!(status.success(), "allocation case {case}: {status}");
    }
}
