//! Live CPU, memory and storage measurements for Windows admission.

use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    mem::{offset_of, size_of},
    num::{NonZeroU64, NonZeroUsize},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
    ptr::null_mut,
    sync::{Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_COMMITMENT_LIMIT, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
        ERROR_NOT_ENOUGH_MEMORY, ERROR_OUTOFMEMORY, ERROR_PAGEFILE_QUOTA,
        ERROR_PAGEFILE_QUOTA_EXCEEDED, FILETIME, HANDLE, MAX_PATH,
    },
    Storage::FileSystem::{
        FILE_ID_INFO, FILE_STANDARD_INFO, FileIdInfo, FileStandardInfo, GetDiskFreeSpaceExW,
        GetDiskFreeSpaceW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        GetVolumeInformationByHandleW, GetVolumeInformationW, VOLUME_NAME_GUID,
    },
    System::{
        JobObjects::{
            IsProcessInJob, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
            JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE,
            JOB_OBJECT_CPU_RATE_CONTROL_VALID_FLAGS, JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS,
            JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
            JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
            JobObjectGroupInformationEx, QueryInformationJobObject,
        },
        ProcessStatus::{
            GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION,
            PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
        },
        SystemInformation::{
            CpuSetInformation, GROUP_AFFINITY, GetSystemCpuSetInformation, GlobalMemoryStatusEx,
            MEMORYSTATUSEX, SYSTEM_CPU_SET_INFORMATION, SYSTEM_CPU_SET_INFORMATION_ALLOCATED,
            SYSTEM_CPU_SET_INFORMATION_ALLOCATED_TO_TARGET_PROCESS,
        },
        Threading::{
            GetActiveProcessorCount, GetActiveProcessorGroupCount, GetCurrentProcess,
            GetCurrentThread, GetProcessAffinityMask, GetProcessDefaultCpuSets,
            GetProcessGroupAffinity, GetProcessHandleCount, GetProcessTimes,
            GetThreadGroupAffinity, GetThreadSelectedCpuSets, OpenProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, SetThreadGroupAffinity,
        },
    },
};

use super::{check, process::owned};

pub use crate::budget::{JobVisibility, MemoryBytes, MemoryMeasurement};

fn invalid_data() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn buffer_short(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA)
    )
}

fn resize<T: Default>(buffer: &mut Vec<T>, len: usize) -> io::Result<()> {
    buffer
        .try_reserve_exact(len.saturating_sub(buffer.len()))
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    buffer.resize_with(len, T::default);
    Ok(())
}

fn count(value: usize) -> io::Result<u32> {
    u32::try_from(value).map_err(|_| invalid_data())
}

/// Live commit ceilings of one job. Each absent field means the job has no
/// ceiling of that kind. A failed measurement is an I/O error.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobMemory {
    pub process_limit_bytes: Option<u64>,
    pub aggregate_available_bytes: Option<u64>,
}

/// Logical processors in one Windows processor group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessorGroup {
    pub number: u16,
    pub mask: u64,
}

/// A job's processor groups and hard CPU ceiling, in units of 1/10,000.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JobCpu {
    pub groups: Vec<ProcessorGroup>,
    pub hard_rate: Option<u32>,
    /// Rate control is active but gives descendants no measurable hard share.
    pub relative_rate_unknown: bool,
}

pub(super) struct JobSamples<T> {
    pub(super) jobs: Vec<T>,
    pub(super) complete: bool,
}

impl<T> JobSamples<T> {
    fn exact(jobs: Vec<T>) -> Self {
        Self {
            jobs,
            complete: true,
        }
    }
}

struct JobAncestorMeasurements {
    memory: Box<dyn Fn() -> io::Result<JobSamples<JobMemory>> + Send + Sync>,
    cpu: Box<dyn Fn() -> io::Result<JobSamples<JobCpu>> + Send + Sync>,
}

static JOB_ANCESTORS: OnceLock<JobAncestorMeasurements> = OnceLock::new();

/// Install live measurements provided by the trusted launcher for all
/// ancestor jobs, outermost first. An empty list means the launcher knows
/// the immediate job is the root. The worker samples its immediate job
/// through the implicit handle. The supervisor can hold sole ownership of
/// a kill-on-close job handle while it supplies measurements to the worker.
pub fn install_job_ancestor_measurements(
    memory: impl Fn() -> io::Result<Vec<JobMemory>> + Send + Sync + 'static,
    cpu: impl Fn() -> io::Result<Vec<JobCpu>> + Send + Sync + 'static,
) -> io::Result<()> {
    install_job_samples(
        move || memory().map(JobSamples::exact),
        move || cpu().map(JobSamples::exact),
    )
}

pub(super) fn install_job_samples(
    memory: impl Fn() -> io::Result<JobSamples<JobMemory>> + Send + Sync + 'static,
    cpu: impl Fn() -> io::Result<JobSamples<JobCpu>> + Send + Sync + 'static,
) -> io::Result<()> {
    JOB_ANCESTORS
        .set(JobAncestorMeasurements {
            memory: Box::new(memory),
            cpu: Box::new(cpu),
        })
        .map_err(|_| io::ErrorKind::AlreadyExists.into())
}

#[allow(unsafe_code)]
fn in_job(process: HANDLE) -> io::Result<bool> {
    let mut member = 0;
    // SAFETY: The process pseudo-handle is live and the output is a BOOL.
    check(unsafe { IsProcessInJob(process, null_mut(), &mut member) })?;
    Ok(member != 0)
}

/// Sample the jobs visible to the current launcher, outermost first.
#[allow(unsafe_code)]
fn child_job_memory() -> io::Result<JobSamples<JobMemory>> {
    // SAFETY: this pseudo-handle refers to the current process.
    child_job_samples(
        unsafe { GetCurrentProcess() },
        |jobs| (jobs.memory)(),
        current_job_memory,
    )
}

/// Sample the jobs visible to the current launcher, outermost first.
#[allow(unsafe_code)]
fn child_job_cpu() -> io::Result<JobSamples<JobCpu>> {
    // SAFETY: this pseudo-handle refers to the current process.
    child_job_samples(
        unsafe { GetCurrentProcess() },
        |jobs| (jobs.cpu)(),
        current_job_cpu,
    )
}

fn child_job_samples<T>(
    process: HANDLE,
    sample: impl FnOnce(&JobAncestorMeasurements) -> io::Result<JobSamples<T>>,
    immediate: impl FnOnce() -> io::Result<T>,
) -> io::Result<JobSamples<T>> {
    if !in_job(process)? {
        return Ok(JobSamples::exact(Vec::new()));
    }
    let mut samples = JOB_ANCESTORS.get().map_or_else(
        || {
            Ok(JobSamples {
                jobs: Vec::new(),
                complete: false,
            })
        },
        sample,
    )?;
    samples
        .jobs
        .try_reserve(1)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    samples.jobs.push(immediate()?);
    Ok(samples)
}

// These records travel on the dedicated channel between a trusted child and
// its launcher. Each request gets a fresh chain, including the launcher's
// immediate job. The child queries its own immediate job separately.
pub(super) fn write_job_ancestors(request: u8, output: &mut impl io::Write) -> io::Result<()> {
    let mut reply = Vec::new();
    let result = match request {
        b'M' => child_job_memory().and_then(|jobs| {
            for job in jobs.jobs {
                write!(
                    reply,
                    " {} {}",
                    encode_limit(job.process_limit_bytes),
                    encode_limit(job.aggregate_available_bytes)
                )?;
            }
            Ok(jobs.complete)
        }),
        b'C' => child_job_cpu().and_then(|jobs| {
            for job in jobs.jobs {
                write!(
                    reply,
                    " {} {} {}",
                    encode_limit(job.hard_rate.map(u64::from)),
                    u8::from(job.relative_rate_unknown),
                    job.groups.len()
                )?;
                for group in job.groups {
                    write!(reply, " {} {}", group.number, group.mask)?;
                }
            }
            Ok(jobs.complete)
        }),
        _ => return Err(invalid_data()),
    };
    match result {
        Ok(complete) => {
            output.write_all(if complete { b"ok" } else { b"partial" })?;
            output.write_all(&reply)?;
            output.write_all(b"\n")
        }
        Err(error) => {
            if let Some(raw) = error.raw_os_error() {
                writeln!(output, "os {raw}")
            } else {
                let kind = match error.kind() {
                    io::ErrorKind::Unsupported => "unsupported",
                    io::ErrorKind::WouldBlock => "changed",
                    io::ErrorKind::OutOfMemory => "memory",
                    io::ErrorKind::ResourceBusy => "busy",
                    io::ErrorKind::InvalidData => "invalid",
                    _ => "other",
                };
                writeln!(output, "error {kind}")
            }
        }
    }
}

fn encode_limit(limit: Option<u64>) -> String {
    limit.map_or_else(|| "-".into(), |limit| limit.to_string())
}

fn sample_field<T: std::str::FromStr>(field: Option<&str>) -> io::Result<T> {
    field
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid_data)
}

fn sample_limit<T: std::str::FromStr>(field: &str) -> io::Result<Option<T>> {
    if field == "-" {
        Ok(None)
    } else {
        sample_field(Some(field)).map(Some)
    }
}

fn ancestor_reply(reply: &str) -> io::Result<(bool, impl Iterator<Item = &str>)> {
    if !reply.ends_with('\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut fields = reply.split_whitespace();
    match fields.next() {
        Some("ok") => Ok((true, fields)),
        Some("partial") => Ok((false, fields)),
        Some("os") => Err(io::Error::from_raw_os_error(sample_field(fields.next())?)),
        Some("error") => Err(match fields.next() {
            Some("unsupported") => io::ErrorKind::Unsupported,
            Some("changed") => io::ErrorKind::WouldBlock,
            Some("memory") => io::ErrorKind::OutOfMemory,
            Some("busy") => io::ErrorKind::ResourceBusy,
            Some("invalid") => io::ErrorKind::InvalidData,
            Some("other") => io::ErrorKind::Other,
            _ => return Err(invalid_data()),
        }
        .into()),
        _ => Err(invalid_data()),
    }
}

pub(super) fn read_job_memory(reply: &str) -> io::Result<JobSamples<JobMemory>> {
    let (complete, mut fields) = ancestor_reply(reply)?;
    let mut jobs = Vec::new();
    while let Some(process) = fields.next() {
        jobs.try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        jobs.push(JobMemory {
            process_limit_bytes: sample_limit(process)?,
            aggregate_available_bytes: sample_limit(fields.next().ok_or_else(invalid_data)?)?,
        });
    }
    Ok(JobSamples { jobs, complete })
}

pub(super) fn read_job_cpu(reply: &str) -> io::Result<JobSamples<JobCpu>> {
    let (complete, mut fields) = ancestor_reply(reply)?;
    let mut jobs = Vec::new();
    while let Some(rate) = fields.next() {
        let hard_rate = sample_limit(rate)?;
        let relative_rate_unknown = match fields.next() {
            Some("0") => false,
            Some("1") => true,
            _ => return Err(invalid_data()),
        };
        let count = sample_field::<u16>(fields.next())?;
        let mut groups = Vec::new();
        groups
            .try_reserve_exact(usize::from(count))
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        for _ in 0..count {
            groups.push(ProcessorGroup {
                number: sample_field(fields.next())?,
                mask: sample_field(fields.next())?,
            });
        }
        jobs.try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        jobs.push(JobCpu {
            groups,
            hard_rate,
            relative_rate_unknown,
        });
    }
    Ok(JobSamples { jobs, complete })
}

/// Sample one job from its owning supervisor.
pub fn job_memory(job: BorrowedHandle<'_>) -> io::Result<JobMemory> {
    measure_job_memory(job.as_raw_handle())
}

/// Sample one job from its owning supervisor. The configured CPU rate is
/// local to this job. Ancestor rates are sampled separately.
pub fn job_cpu(job: BorrowedHandle<'_>) -> io::Result<JobCpu> {
    measure_job_cpu(job.as_raw_handle(), usize::from(active_group_count()?))
}

/// Sample the caller's immediate job using Windows' implicit job handle.
/// Windows reports an error if the caller is outside a job.
pub fn current_job_memory() -> io::Result<JobMemory> {
    measure_job_memory(null_mut())
}

/// Sample the caller's immediate job using Windows' implicit job handle.
/// An uncapped immediate job can have a capped ancestor. Use [available_cpu]
/// for the combined allowance from the visible job chain.
/// Windows reports an error if the caller is outside a job.
pub fn current_job_cpu() -> io::Result<JobCpu> {
    measure_job_cpu(null_mut(), usize::from(active_group_count()?))
}

#[allow(unsafe_code)]
fn active_group_count() -> io::Result<u16> {
    // SAFETY: This takes no arguments and reads the system's group count.
    let count = unsafe { GetActiveProcessorGroupCount() };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(count)
}

/// Current process private commit and working set, peak working set and
/// cumulative CPU time in 100 ns units. Handle count measures usage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessUsage {
    pub private_commit_bytes: u64,
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub kernel_100ns: u64,
    pub user_100ns: u64,
    pub handles: u32,
}

#[allow(unsafe_code)]
pub fn current_process_usage() -> io::Result<ProcessUsage> {
    // SAFETY: The pseudo-handle is valid for this process.
    process_usage_raw(unsafe { GetCurrentProcess() })
}

pub fn process_usage(process: BorrowedHandle<'_>) -> io::Result<ProcessUsage> {
    process_usage_raw(process.as_raw_handle())
}

#[allow(unsafe_code)]
fn process_memory(process: HANDLE) -> io::Result<PROCESS_MEMORY_COUNTERS_EX> {
    let len = count(size_of::<PROCESS_MEMORY_COUNTERS_EX>())?;
    let mut memory = PROCESS_MEMORY_COUNTERS_EX {
        cb: len,
        ..Default::default()
    };
    // SAFETY: The process handle is live and the buffer has the stated EX size.
    check(unsafe {
        GetProcessMemoryInfo(
            process,
            (&mut memory as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
            len,
        )
    })?;
    Ok(memory)
}

#[allow(unsafe_code)]
fn process_usage_raw(process: HANDLE) -> io::Result<ProcessUsage> {
    let memory = process_memory(process)?;
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let mut handles = 0;
    // SAFETY: The process handle is live and each output has the API's size.
    check(unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) })?;
    check(unsafe { GetProcessHandleCount(process, &mut handles) })?;
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    Ok(ProcessUsage {
        private_commit_bytes: memory.PrivateUsage as u64,
        working_set_bytes: memory.WorkingSetSize as u64,
        peak_working_set_bytes: memory.PeakWorkingSetSize as u64,
        kernel_100ns: ticks(kernel),
        user_100ns: ticks(user),
        handles,
    })
}

pub fn available_memory() -> io::Result<u64> {
    let headroom = memory_headroom()?;
    Ok(headroom
        .physical
        .min(headroom.commit)
        .min(headroom.address_space))
}

/// Read the independent headroom for first touch, commit and address space.
pub fn memory_headroom() -> io::Result<MemoryBytes> {
    Ok(memory_measurement()?.bytes)
}

/// Windows headroom with the completeness of outer job accounting.
pub fn memory_measurement() -> io::Result<MemoryMeasurement> {
    let sample = sample_memory_headroom()?;
    Ok(MemoryMeasurement {
        bytes: MemoryBytes {
            physical: sample.physical,
            commit: sample.visible_commit().min(sample.learned_commit),
            address_space: sample.address_space,
        },
        jobs: sample.jobs,
    })
}

pub(super) fn commit_refusal(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(
            ERROR_COMMITMENT_LIMIT
                | ERROR_NOT_ENOUGH_MEMORY
                | ERROR_OUTOFMEMORY
                | ERROR_PAGEFILE_QUOTA
                | ERROR_PAGEFILE_QUOTA_EXCEEDED
        )
    )
}

/// Run an operation that commits new private pages. A Windows memory refusal
/// feeds the foreign-job estimate and returns the account's retryable error.
/// The operation must capture the native error before any other Win32 call.
pub fn with_commit_admission<T>(
    bytes: u64,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    operation().map_err(|error| {
        if bytes != 0 && commit_refusal(&error) {
            learn_commit_refusal(bytes);
            io::Error::new(io::ErrorKind::OutOfMemory, error)
        } else {
            error
        }
    })
}

pub(super) const RETRY_HIDDEN_LIMIT: Duration = Duration::from_secs(1);

struct CommitCeiling {
    limit: u64,
    probe_after: Instant,
}

static COMMIT_CEILING: Mutex<Option<CommitCeiling>> = Mutex::new(None);

fn commit_ceiling() -> MutexGuard<'static, Option<CommitCeiling>> {
    COMMIT_CEILING
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn learn_commit_refusal(bytes: u64) {
    // The failed operation must have released any partial allocation. Use
    // fresh accounting and keep the original OS failure if sampling fails.
    let Ok((sample, Some(usage))) = visible_memory_headroom() else {
        return;
    };
    let page = sample.page_size;
    let refused = bytes.div_ceil(page);
    if refused == 0 || refused > sample.visible_commit() / page {
        return;
    }
    let previous_page = (refused - 1) * page;
    let limit = usage.saturating_add(previous_page);
    let mut ceiling = commit_ceiling();
    *ceiling = Some(CommitCeiling {
        limit: ceiling
            .as_ref()
            .map_or(limit, |prior| prior.limit.min(limit)),
        probe_after: Instant::now() + RETRY_HIDDEN_LIMIT,
    });
}

fn learned_commit(sample: &MemoryHeadroom, usage: u64) -> io::Result<u64> {
    let mut state = commit_ceiling();
    let Some(ceiling) = state.as_mut() else {
        return Ok(u64::MAX);
    };
    let remaining = ceiling.limit.saturating_sub(usage);
    // A lower visible charge immediately frees room in the estimate. An
    // external job may also change without affecting our counters. Retest
    // the first excluded page-aligned size at most once per retry interval.
    let next = (remaining / sample.page_size)
        .checked_add(1)
        .and_then(|pages| pages.checked_mul(sample.page_size));
    let visible = sample.visible_commit().min(sample.address_space);
    if let Some(next) = next.filter(|&next| next <= visible)
        && Instant::now() >= ceiling.probe_after
    {
        ceiling.probe_after = Instant::now() + RETRY_HIDDEN_LIMIT;
        if probe_commit(next)? {
            // The old refusal no longer bounds this scope. Let real demand
            // use the live measurements and let any new refusal retarget.
            *state = None;
            return Ok(u64::MAX);
        }
    }
    Ok(remaining)
}

#[allow(unsafe_code)]
fn probe_commit(bytes: u64) -> io::Result<bool> {
    use std::{ffi::c_void, ptr::null};
    // These kernel32 entry points use the same ABI as the dev-only
    // Win32_System_Memory binding used by the native fixture.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            address: *const c_void,
            bytes: usize,
            flags: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, bytes: usize, flags: u32) -> i32;
    }
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    let bytes = usize::try_from(bytes).map_err(|_| invalid_data())?;
    // SAFETY: Null lets Windows pick the base. This private range is never
    // dereferenced, so commit is tested without touching physical pages.
    let base = unsafe { VirtualAlloc(null(), bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    if base.is_null() {
        let error = io::Error::last_os_error();
        return if commit_refusal(&error) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // SAFETY: base is still owned and releasing the entire reservation uses size zero.
    check(unsafe { VirtualFree(base, 0, MEM_RELEASE) })?;
    Ok(true)
}

pub(super) struct MemoryHeadroom {
    jobs: JobVisibility,
    physical: u64,
    system_commit: u64,
    aggregate_commit: Option<u64>,
    process_commit: u64,
    reported_commit: u64,
    address_space: u64,
    page_size: u64,
    learned_commit: u64,
}

impl MemoryHeadroom {
    fn visible_commit(&self) -> u64 {
        self.system_commit
            .min(self.aggregate_commit.unwrap_or(u64::MAX))
            .min(self.process_commit)
            .min(self.reported_commit)
    }

    /// Add evidence back to the scopes that include the job's charge. An
    /// unexplained tighter commit reading remains an independent constraint.
    pub(super) fn with_job_usage(
        self,
        reflected: MemoryBytes,
        inherited_commit: u64,
    ) -> io::Result<MemoryMeasurement> {
        let aggregate = self.aggregate_commit.unwrap_or(u64::MAX);
        let reported_limit = if self.reported_commit < self.system_commit.min(aggregate) {
            self.reported_commit
        } else {
            u64::MAX
        };
        let aggregate = self.aggregate_commit.map_or(Ok(u64::MAX), |available| {
            available
                .checked_add(inherited_commit)
                .ok_or_else(invalid_data)
        })?;
        Ok(MemoryMeasurement {
            jobs: self.jobs,
            bytes: MemoryBytes {
                physical: self
                    .physical
                    .checked_add(reflected.physical)
                    .ok_or_else(invalid_data)?,
                commit: self
                    .system_commit
                    .checked_add(reflected.commit)
                    .ok_or_else(invalid_data)?
                    .min(aggregate)
                    .min(self.process_commit)
                    .min(reported_limit)
                    .min(self.learned_commit.saturating_add(inherited_commit)),
                // The supervisor's virtual address space never includes its children.
                address_space: self.address_space,
            },
        })
    }
}

pub(super) fn sample_memory_headroom() -> io::Result<MemoryHeadroom> {
    let (mut sample, foreign_usage) = visible_memory_headroom()?;
    if let Some(usage) = foreign_usage {
        sample.learned_commit = learned_commit(&sample, usage)?;
    }
    Ok(sample)
}

#[allow(unsafe_code)]
fn visible_memory_headroom() -> io::Result<(MemoryHeadroom, Option<u64>)> {
    // SAFETY: The pseudo-handle is valid for this process.
    let process = unsafe { GetCurrentProcess() };
    let limits = child_job_memory()?;
    let status_len = count(size_of::<MEMORYSTATUSEX>())?;
    let mut status = MEMORYSTATUSEX {
        dwLength: status_len,
        ..Default::default()
    };
    let perf_len = count(size_of::<PERFORMANCE_INFORMATION>())?;
    let mut performance = PERFORMANCE_INFORMATION {
        cb: perf_len,
        ..Default::default()
    };
    // SAFETY: Both output buffers have the sizes required by their APIs.
    check(unsafe { GlobalMemoryStatusEx(&mut status) })?;
    check(unsafe { GetPerformanceInfo(&mut performance, perf_len) })?;

    let system_commit = page_headroom(
        performance.CommitLimit as u64,
        performance.CommitTotal as u64,
        performance.PageSize as u64,
    )?;
    let mut aggregate_commit = None::<u64>;
    let mut process_commit = u64::MAX;
    if !limits.jobs.is_empty() {
        let private = process_memory(process)?.PrivateUsage as u64;
        for job in limits.jobs {
            if let Some(limit) = job.process_limit_bytes {
                process_commit = process_commit.min(limit.saturating_sub(private));
            }
            if let Some(available) = job.aggregate_available_bytes {
                aggregate_commit =
                    Some(aggregate_commit.map_or(available, |prior| prior.min(available)));
            }
        }
    }
    let foreign_usage = (!limits.complete)
        .then(|| job_commit(null_mut()))
        .transpose()?;
    Ok((
        MemoryHeadroom {
            jobs: if limits.complete {
                JobVisibility::Complete
            } else {
                JobVisibility::Incomplete
            },
            physical: status.ullAvailPhys,
            system_commit,
            aggregate_commit,
            process_commit,
            reported_commit: status.ullAvailPageFile,
            address_space: status.ullAvailVirtual,
            page_size: performance.PageSize as u64,
            learned_commit: u64::MAX,
        },
        foreign_usage,
    ))
}

/// A normal CreateProcessW launch inherits the whole job chain when the
/// immediate job disallows silent breakaway.
#[allow(unsafe_code)]
pub(super) fn child_inherits_job_limits() -> io::Result<bool> {
    // SAFETY: this pseudo-handle refers to the current process.
    if !in_job(unsafe { GetCurrentProcess() })? {
        return Ok(false);
    }
    let limits = extended_job_limits(null_mut())?;
    Ok(limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK == 0)
}

/// Record a launch refusal only when a commit of the same size is also
/// refused in the foreign job. The private job can independently reject
/// startup, and the kernel charges startup bytes independently of the grant.
pub(super) fn learn_launch_commit_refusal(bytes: u64) {
    if matches!(visible_memory_headroom(), Ok((sample, Some(_))) if bytes <= sample.visible_commit())
        && matches!(probe_commit(bytes), Ok(false))
    {
        learn_commit_refusal(bytes);
    }
}

#[allow(unsafe_code)]
pub(super) fn foreign_process_count() -> io::Result<Option<u32>> {
    // SAFETY: the current-process pseudo-handle is live.
    if !in_job(unsafe { GetCurrentProcess() })? {
        return Ok(None);
    }
    if let Some(ancestors) = JOB_ANCESTORS.get()
        && (ancestors.memory)()?.complete
    {
        return Ok(None);
    }
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    query_job(null_mut(), JobObjectBasicAccountingInformation, &mut info)?;
    Ok(Some(info.ActiveProcesses))
}

fn extended_job_limits(job: HANDLE) -> io::Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    query_job(job, JobObjectExtendedLimitInformation, &mut limits)?;
    Ok(limits)
}

fn measure_job_memory(job: HANDLE) -> io::Result<JobMemory> {
    let limits = extended_job_limits(job)?;
    let flags = limits.BasicLimitInformation.LimitFlags;
    let process_limit_bytes =
        (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0).then_some(limits.ProcessMemoryLimit as u64);
    let aggregate_available_bytes = if flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
        Some((limits.JobMemoryLimit as u64).saturating_sub(job_commit(job)?))
    } else {
        None
    };
    Ok(JobMemory {
        process_limit_bytes,
        aggregate_available_bytes,
    })
}

fn page_headroom(limit: u64, used: u64, page_size: u64) -> io::Result<u64> {
    if page_size == 0 {
        return Err(invalid_data());
    }
    limit
        .saturating_sub(used)
        .checked_mul(page_size)
        .ok_or_else(invalid_data)
}

// Information class 28 and its two 64-bit counters are also used by
// Microsoft's hcsshim job collector. A failed query propagates as unknown.
const JOB_OBJECT_MEMORY_USAGE_INFORMATION: JOBOBJECTINFOCLASS = 28;

#[repr(C)]
#[derive(Default)]
struct JobMemoryUsage {
    current: u64,
    peak: u64,
}

fn job_commit(job: HANDLE) -> io::Result<u64> {
    let mut usage = JobMemoryUsage::default();
    query_job(job, JOB_OBJECT_MEMORY_USAGE_INFORMATION, &mut usage)?;
    Ok(usage.current)
}

pub(super) fn job_memory_usage(job: BorrowedHandle<'_>) -> MemoryBytes {
    MemoryBytes {
        physical: job_private_working_set(job).unwrap_or(0),
        commit: job_commit(job.as_raw_handle()).unwrap_or(0),
        address_space: 0,
    }
}

#[allow(unsafe_code)]
fn job_private_working_set(job: BorrowedHandle<'_>) -> io::Result<u64> {
    let raw = job.as_raw_handle();
    let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    query_job(raw, JobObjectBasicAccountingInformation, &mut accounting)?;
    if accounting.ActiveProcesses == 0 {
        return Ok(0);
    }
    let offset = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    let slots = (accounting.ActiveProcesses as usize)
        .checked_add(offset / size_of::<usize>())
        .ok_or_else(invalid_data)?;
    let bytes = count(
        slots
            .checked_mul(size_of::<usize>())
            .ok_or_else(invalid_data)?,
    )?;
    let mut buffer = Vec::<usize>::new();
    resize(&mut buffer, slots)?;
    // SAFETY: this aligned buffer holds the list header and the measured
    // number of PID slots. A larger live list fails the query.
    check(unsafe {
        QueryInformationJobObject(
            raw,
            JobObjectBasicProcessIdList,
            buffer.as_mut_ptr().cast(),
            bytes,
            null_mut(),
        )
    })?;
    // SAFETY: a successful query initialized the two header fields and
    // the buffer has room for the header and at least one PID.
    let header = unsafe { &*buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
    let ids = buffer[offset / size_of::<usize>()..]
        .get(..header.NumberOfProcessIdsInList as usize)
        .filter(|ids| ids.len() == header.NumberOfAssignedProcesses as usize)
        .ok_or_else(invalid_data)?;
    let mut resident = 0u64;
    for &pid in ids {
        let pid = count(pid)?;
        // SAFETY: we own the returned handle and verify membership using
        // that handle before measuring, including in the case of PID reuse.
        let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
        let mut member = 0;
        // SAFETY: both owned handles are live and member is writable.
        check(unsafe { IsProcessInJob(process.as_raw_handle(), raw, &mut member) })?;
        if member == 0 {
            return Err(invalid_data());
        }
        let len = count(size_of::<PROCESS_MEMORY_COUNTERS_EX2>())?;
        let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
            cb: len,
            ..Default::default()
        };
        // SAFETY: counters is a writable extended PSAPI buffer of len bytes.
        check(unsafe {
            GetProcessMemoryInfo(
                process.as_raw_handle(),
                (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
                len,
            )
        })?;
        if counters.cb != len {
            return Err(invalid_data());
        }
        resident = resident
            .checked_add(counters.PrivateWorkingSetSize as u64)
            .ok_or_else(invalid_data)?;
    }
    Ok(resident)
}

// SAFETY for the call depends on pairing each class with its output type.
#[allow(unsafe_code)]
fn query_job<T>(job: HANDLE, class: JOBOBJECTINFOCLASS, output: &mut T) -> io::Result<()> {
    let len = count(size_of::<T>())?;
    let mut written = 0;
    // SAFETY: All callers pair the class with its writable ABI structure.
    check(unsafe {
        QueryInformationJobObject(job, class, (output as *mut T).cast(), len, &mut written)
    })?;
    if written != len {
        return Err(invalid_data());
    }
    Ok(())
}

const CPU_RATE_SCALE: u64 = 10_000;
const NANOS_PER_SECOND: u64 = 1_000_000_000;

// The numerator uses little-endian base-10,000 digits, with an implicit
// denominator of 10,000^fractional. Each job multiplies by at most one
// digit and shifts the radix point. This preserves even very deep rates.
#[derive(Debug)]
struct CpuRate {
    digits: Vec<u16>,
    fractional: usize,
    relative_rate_unknown: bool,
}

impl CpuRate {
    fn new(mut cpus: u64) -> io::Result<Self> {
        let mut rate = Self {
            digits: Vec::new(),
            fractional: 0,
            relative_rate_unknown: false,
        };
        while cpus != 0 {
            rate.push((cpus % CPU_RATE_SCALE) as u16)?;
            cpus /= CPU_RATE_SCALE;
        }
        Ok(rate)
    }

    fn push(&mut self, digit: u16) -> io::Result<()> {
        self.digits
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.digits.push(digit);
        Ok(())
    }

    fn apply(&mut self, rate: u32) -> io::Result<()> {
        let rate = u64::from(validate_job_rate(rate)?);
        if rate == CPU_RATE_SCALE {
            return Ok(());
        }
        let mut carry = 0;
        for digit in &mut self.digits {
            let product = u64::from(*digit) * rate + carry;
            *digit = (product % CPU_RATE_SCALE) as u16;
            carry = product / CPU_RATE_SCALE;
        }
        if carry != 0 {
            self.push(carry as u16)?;
        }
        self.fractional = self.fractional.checked_add(1).ok_or_else(invalid_data)?;
        Ok(())
    }

    // Multiply by the requested time or reporting scale, discarding the
    // fractional digits only after multiplication. Duration::MAX in ns
    // times the digit base fits u128, as does the result for all u16 groups.
    fn scaled(&self, multiplier: u128) -> (u128, bool) {
        let scale = u128::from(CPU_RATE_SCALE);
        let mut carry = 0;
        let mut remainder = false;
        for &digit in self.digits.iter().take(self.fractional) {
            let product = u128::from(digit) * multiplier + carry;
            remainder |= !product.is_multiple_of(scale);
            carry = product / scale;
        }
        for _ in self.digits.len()..self.fractional {
            if carry == 0 {
                break;
            }
            remainder |= !carry.is_multiple_of(scale);
            carry /= scale;
        }
        let whole = self
            .digits
            .get(self.fractional..)
            .unwrap_or_default()
            .iter()
            .rev()
            .fold(0, |value, &digit| value * scale + u128::from(digit));
        (whole * multiplier + carry, remainder)
    }
}

/// The processor groups usable by this process and its job-limited CPU rate.
#[derive(Debug)]
pub struct CpuCapacity {
    groups: Vec<u64>,
    rate: CpuRate,
}

impl CpuCapacity {
    /// The measured CPU rate in units of 1/10,000 of one logical CPU,
    /// rounded down for reporting.
    pub fn rate_units(&self) -> u64 {
        self.scaled(u128::from(CPU_RATE_SCALE)).0 as u64
    }

    fn scaled(&self, multiplier: u128) -> (u128, bool) {
        let rate = self.rate.scaled(multiplier);
        let affinity = self.logical_processors() as u128 * multiplier;
        rate.min((affinity, false))
    }

    /// Aggregate CPU time available during an elapsed interval, at the measured
    /// job rate. A worker slot under a fractional quota still uses that quota.
    pub fn cpu_time(&self, elapsed: Duration) -> io::Result<Duration> {
        let nanos = self.scaled(elapsed.as_nanos()).0;
        let seconds =
            u64::try_from(nanos / u128::from(NANOS_PER_SECOND)).map_err(|_| invalid_data())?;
        Ok(Duration::new(
            seconds,
            (nanos % u128::from(NANOS_PER_SECOND)) as u32,
        ))
    }

    pub fn logical_processors(&self) -> usize {
        self.groups
            .iter()
            .map(|group| group.count_ones() as usize)
            .sum()
    }

    /// Round up worker slots so they can use the fractional remainder. The
    /// job enforces aggregate CPU time over its scheduling intervals.
    pub fn workers(&self) -> io::Result<NonZeroUsize> {
        let (whole, fractional) = self.scaled(1);
        NonZeroUsize::new(whole as usize + usize::from(fractional))
            .ok_or_else(|| io::ErrorKind::ResourceBusy.into())
    }

    /// Select one eligible logical processor for each reserved worker.
    ///
    /// This placement bounds the child's CPU time, and a parent's hard cap
    /// still applies to all children together. The child gets no cap of its
    /// own: on a mostly idle Windows host, a job hard cap below 100% can leave
    /// a new process without CPU time for 20 seconds, even with unused quota.
    pub(super) fn job_allocation(&self, workers: usize, occupied: &[u64]) -> io::Result<JobCpu> {
        if self.rate.relative_rate_unknown {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a parent job has rate control without a measurable hard share",
            ));
        }
        let slots = self.workers()?.get();
        if workers == 0 || workers > slots {
            return Err(io::ErrorKind::ResourceBusy.into());
        }

        let mut groups = Vec::new();
        groups
            .try_reserve_exact(self.groups.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut free = 0;
        for (number, &mask) in self.groups.iter().enumerate() {
            free +=
                (mask & !occupied.get(number).copied().unwrap_or_default()).count_ones() as usize;
            let number = u16::try_from(number).map_err(|_| invalid_data())?;
            groups.push(ProcessorGroup { number, mask: 0 });
        }
        if workers > free {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let mut remaining = workers;
        // Visit every group in each round so a small grant can use several groups.
        while remaining != 0 {
            for (group, &available) in groups.iter_mut().zip(&self.groups) {
                let used = occupied
                    .get(usize::from(group.number))
                    .copied()
                    .unwrap_or_default();
                let bit = (available & !(used | group.mask)).isolate_lowest_one();
                if bit != 0 {
                    group.mask |= bit;
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        groups.retain(|group| group.mask != 0);
        Ok(JobCpu {
            groups,
            hard_rate: None,
            relative_rate_unknown: false,
        })
    }

    /// Distribute workers explicitly across usable groups. Call this from a
    /// newly started worker when it needs an explicit group placement.
    #[allow(unsafe_code)]
    pub fn place_current_worker(&self, worker_index: usize) -> io::Result<()> {
        let (group, mask) = self.worker_group(worker_index)?;
        let affinity = GROUP_AFFINITY {
            Group: u16::try_from(group).map_err(|_| invalid_data())?,
            Mask: usize::try_from(mask).map_err(|_| invalid_data())?,
            Reserved: [0; 3],
        };
        // SAFETY: The pseudo-handle is valid on this thread. Affinity is read
        // synchronously and Windows validates the requested mask.
        check(unsafe { SetThreadGroupAffinity(GetCurrentThread(), &affinity, null_mut()) })
    }

    fn worker_group(&self, worker_index: usize) -> io::Result<(usize, u64)> {
        let mut index = worker_index
            .checked_rem(self.logical_processors())
            .ok_or(io::ErrorKind::ResourceBusy)?;
        // Give each group one worker per round until its processors are
        // spoken for. A small group never takes half the work from a large one.
        for round in 0..u64::BITS {
            for (group, &mask) in self.groups.iter().enumerate() {
                if mask.count_ones() > round {
                    if index == 0 {
                        return Ok((group, mask));
                    }
                    index -= 1;
                }
            }
        }
        Err(invalid_data())
    }
}

/// Read the CPU resources available to workers created by this process.
pub fn available_cpu() -> io::Result<CpuCapacity> {
    measure_cpu(false)
}

/// Read the worker allowance using the current thread's primary-group
/// affinity and CPU set assignment. Appropriate for explicitly pinned work.
pub fn available_cpu_for_current_thread() -> io::Result<CpuCapacity> {
    measure_cpu(true)
}

#[allow(unsafe_code)]
fn measure_cpu(thread_only: bool) -> io::Result<CpuCapacity> {
    // SAFETY: Both pseudo-handles are valid for the duration of this call.
    let (process, thread) = unsafe { (GetCurrentProcess(), GetCurrentThread()) };
    let group_count = active_group_count()?;
    let mut active = Vec::new();
    resize(&mut active, usize::from(group_count))?;
    for (group, count) in (0..group_count).zip(&mut active) {
        // SAFETY: The group number comes from the active group enumeration.
        *count = unsafe { GetActiveProcessorCount(group) };
        if *count == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let mut groups = Vec::new();
    resize(&mut groups, usize::from(group_count))?;
    let mut group_len = group_count;
    // SAFETY: The output array has group_len elements and group_len is writable.
    check(unsafe { GetProcessGroupAffinity(process, &mut group_len, groups.as_mut_ptr()) })?;
    let groups = groups
        .get(..usize::from(group_len))
        .ok_or_else(invalid_data)?;

    let mut primary = GROUP_AFFINITY::default();
    let mut process_mask = 0;
    let mut system_mask = 0;
    // SAFETY: These APIs receive live pseudo-handles and their typed outputs.
    check(unsafe { GetThreadGroupAffinity(thread, &mut primary) })?;
    check(unsafe { GetProcessAffinityMask(process, &mut process_mask, &mut system_mask) })?;
    if process_mask == 0 && system_mask == 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }

    let mut selected = if thread_only {
        // SAFETY: Sizing passes null with zero length. Fill receives len
        // initialized writable IDs kept alive through the synchronous call.
        cpu_set_ids(|ids, len, needed| unsafe {
            GetThreadSelectedCpuSets(thread, ids, len, needed)
        })?
    } else {
        HashSet::new()
    };
    if selected.is_empty() {
        // SAFETY: Sizing passes null with zero length. Fill receives len
        // initialized writable IDs kept alive through the synchronous call.
        selected = cpu_set_ids(|ids, len, needed| unsafe {
            GetProcessDefaultCpuSets(process, ids, len, needed)
        })?;
    }

    let mut masks = cpu_set_masks(process, &active, &selected)?;
    for (group, mask) in masks.iter_mut().enumerate() {
        let group = u16::try_from(group).map_err(|_| invalid_data())?;
        if !groups.contains(&group) || (thread_only && group != primary.Group) {
            *mask = 0;
            continue;
        }
        if group == primary.Group {
            *mask &= process_mask as u64;
            if thread_only {
                *mask &= primary.Mask as u64;
            }
        }
    }

    let mut rate = CpuRate::new(active.iter().map(|count| u64::from(*count)).sum())?;
    let limits = child_job_cpu()?;
    for job in limits.jobs {
        if !job.groups.is_empty() {
            let allowed = affinity_masks(masks.len(), &job.groups)?;
            for (mask, allowed) in masks.iter_mut().zip(allowed) {
                *mask &= allowed;
            }
        }
        rate.relative_rate_unknown |= limits.complete && job.relative_rate_unknown;
        if let Some(limit) = job.hard_rate {
            rate.apply(limit)?;
        }
    }
    Ok(CpuCapacity {
        groups: masks,
        rate,
    })
}

#[allow(unsafe_code)]
fn job_cpu_limit(info: &JOBOBJECT_CPU_RATE_CONTROL_INFORMATION) -> io::Result<Option<u32>> {
    let flags = info.ControlFlags;
    if flags & !JOB_OBJECT_CPU_RATE_CONTROL_VALID_FLAGS != 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let hard = flags & JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP != 0;
    let min_max = flags & JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE != 0;
    if flags & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE == 0 || !(hard || min_max) {
        // Weights and advisory rates can yield unused CPU time to this job.
        return Ok(None);
    }
    if (hard && min_max) || flags & JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED != 0 {
        return Err(invalid_data());
    }
    // SAFETY: ControlFlags selects the valid member, both with integer fields.
    let rate = unsafe {
        if min_max {
            let limits = info.Anonymous.Anonymous;
            if limits.MinRate > limits.MaxRate {
                return Err(invalid_data());
            }
            u32::from(limits.MaxRate)
        } else {
            info.Anonymous.CpuRate
        }
    };
    validate_job_rate(rate).map(Some)
}

fn validate_job_rate(rate: u32) -> io::Result<u32> {
    if !(1..=CPU_RATE_SCALE as u32).contains(&rate) {
        return Err(invalid_data());
    }
    Ok(rate)
}

fn measure_job_cpu(job: HANDLE, group_count: usize) -> io::Result<JobCpu> {
    let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
    query_job(job, JobObjectCpuRateControlInformation, &mut info)?;
    let hard_rate = job_cpu_limit(&info)?;
    Ok(JobCpu {
        groups: job_group_affinity(job, group_count)?,
        hard_rate,
        relative_rate_unknown: hard_rate.is_none()
            && info.ControlFlags & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE != 0,
    })
}

#[allow(unsafe_code)]
fn job_group_affinity(job: HANDLE, group_count: usize) -> io::Result<Vec<ProcessorGroup>> {
    let mut groups = Vec::<GROUP_AFFINITY>::new();
    resize(&mut groups, group_count)?;
    let len = count(size_of::<GROUP_AFFINITY>() * groups.len())?;
    let mut written = 0;
    // SAFETY: The writable array is aligned and has len bytes.
    check(unsafe {
        QueryInformationJobObject(
            job,
            JobObjectGroupInformationEx,
            groups.as_mut_ptr().cast(),
            len,
            &mut written,
        )
    })?;
    let entries = complete_entries(written as usize, len as usize, size_of::<GROUP_AFFINITY>())?;
    let mut affinity = Vec::new();
    affinity
        .try_reserve_exact(entries)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    affinity.extend(groups[..entries].iter().map(|group| ProcessorGroup {
        number: group.Group,
        mask: group.Mask as u64,
    }));
    Ok(affinity)
}

fn complete_entries(bytes: usize, capacity: usize, width: usize) -> io::Result<usize> {
    if bytes > capacity || !bytes.is_multiple_of(width) {
        return Err(invalid_data());
    }
    Ok(bytes / width)
}

fn affinity_masks(group_count: usize, affinity: &[ProcessorGroup]) -> io::Result<Vec<u64>> {
    let mut masks = Vec::new();
    resize(&mut masks, group_count)?;
    for group in affinity {
        *masks
            .get_mut(usize::from(group.number))
            .ok_or_else(invalid_data)? |= group.mask;
    }
    Ok(masks)
}

// A zero-size query may succeed when there are no selected CPU sets.
fn output_size(result: i32, written: u32, capacity: u32) -> io::Result<u32> {
    match check(result) {
        Ok(()) => Ok(written),
        Err(error) if buffer_short(&error) => {
            if written > capacity {
                Ok(written)
            } else {
                Err(invalid_data())
            }
        }
        Err(error) => Err(error),
    }
}

fn cpu_set_ids(mut query: impl FnMut(*mut u32, u32, &mut u32) -> i32) -> io::Result<HashSet<u32>> {
    let mut needed = 0;
    let result = query(null_mut(), 0, &mut needed);
    let len = output_size(result, needed, 0)?;
    let mut selected = HashSet::new();
    if len != 0 {
        let mut ids = Vec::new();
        resize(&mut ids, len as usize)?;
        let mut written = 0;
        let result = query(ids.as_mut_ptr(), len, &mut written);
        let written = output_size(result, written, len)?;
        if written > len {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        ids.truncate(written as usize);
        selected
            .try_reserve(ids.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        selected.extend(ids);
    }
    Ok(selected)
}

#[allow(unsafe_code)]
fn cpu_set_masks(process: HANDLE, active: &[u32], selected: &HashSet<u32>) -> io::Result<Vec<u64>> {
    let mut needed = 0;
    // SAFETY: Sizing passes null with zero length. The live process handle
    // and writable needed output remain valid through the call.
    let result = unsafe { GetSystemCpuSetInformation(null_mut(), 0, &mut needed, process, 0) };
    let len = output_size(result, needed, 0)?;
    if len == 0 {
        return parse_cpu_sets(&[], active, selected);
    }
    let mut buffer: Vec<u64> = Vec::new();
    resize(&mut buffer, (len as usize).div_ceil(size_of::<u64>()))?;
    let mut written = 0;
    // SAFETY: The initialized backing buffer is aligned and has at least
    // len writable bytes for the duration of this synchronous call.
    let result = unsafe {
        GetSystemCpuSetInformation(buffer.as_mut_ptr().cast(), len, &mut written, process, 0)
    };
    let written = output_size(result, written, len)?;
    if written > len {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    // SAFETY: The reported bytes are within the initialized backing buffer.
    let bytes =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), written as usize) };
    parse_cpu_sets(bytes, active, selected)
}

#[allow(unsafe_code)]
fn parse_cpu_sets(
    mut bytes: &[u8],
    active: &[u32],
    selected: &HashSet<u32>,
) -> io::Result<Vec<u64>> {
    let mut seen = Vec::<u64>::new();
    let mut allowed = Vec::new();
    resize(&mut seen, active.len())?;
    resize(&mut allowed, active.len())?;
    while !bytes.is_empty() {
        let (header, _) = bytes.split_first_chunk::<8>().ok_or_else(invalid_data)?;
        let (size, kind) = header.split_at(4);
        let size = u32::from_ne_bytes(size.try_into().map_err(|_| invalid_data())?) as usize;
        let kind = i32::from_ne_bytes(kind.try_into().map_err(|_| invalid_data())?);
        if size < header.len() || size > bytes.len() {
            return Err(invalid_data());
        }
        if kind == CpuSetInformation {
            if size < size_of::<SYSTEM_CPU_SET_INFORMATION>() {
                return Err(invalid_data());
            }
            // SAFETY: The complete record is in the slice. The tag selects the
            // CPU set union member, which has integer fields.
            let (cpu, flags) = unsafe {
                let info = bytes
                    .as_ptr()
                    .cast::<SYSTEM_CPU_SET_INFORMATION>()
                    .read_unaligned();
                let cpu = info.Anonymous.CpuSet;
                (cpu, u32::from(cpu.Anonymous1.AllFlags))
            };
            let group = usize::from(cpu.Group);
            let bit = 1_u64
                .checked_shl(u32::from(cpu.LogicalProcessorIndex))
                .ok_or_else(invalid_data)?;
            let seen = seen.get_mut(group).ok_or_else(invalid_data)?;
            if *seen & bit != 0 {
                return Err(invalid_data());
            }
            *seen |= bit;
            let belongs = flags & SYSTEM_CPU_SET_INFORMATION_ALLOCATED == 0
                || flags & SYSTEM_CPU_SET_INFORMATION_ALLOCATED_TO_TARGET_PROCESS != 0;
            if belongs && (selected.is_empty() || selected.contains(&cpu.Id)) {
                allowed[group] |= bit;
            }
        }
        bytes = &bytes[size..];
    }
    if !seen
        .iter()
        .zip(active)
        .all(|(mask, count)| mask.count_ones() == *count)
    {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(allowed)
}

/// Stable identity for counting a file once, including all 128 file ID bits.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FileIdentity {
    pub volume_serial: u64,
    pub id: [u8; 16],
}

#[allow(unsafe_code)]
pub fn file_identity(file: BorrowedHandle<'_>) -> io::Result<FileIdentity> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: The handle is borrowed and the output has the required type.
    check(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            count(size_of::<FILE_ID_INFO>())?,
        )
    })?;
    Ok(FileIdentity {
        volume_serial: info.VolumeSerialNumber,
        id: info.FileId.Identifier,
    })
}

#[allow(unsafe_code)]
fn file_standard_info(file: BorrowedHandle<'_>) -> io::Result<FILE_STANDARD_INFO> {
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: The handle is borrowed and the output has the required type.
    check(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            count(size_of::<FILE_STANDARD_INFO>())?,
        )
    })?;
    Ok(info)
}

/// Allocated bytes from the open file, including sparse-file accounting.
pub fn allocated_bytes(file: BorrowedHandle<'_>) -> io::Result<u64> {
    u64::try_from(file_standard_info(file)?.AllocationSize).map_err(|_| invalid_data())
}

/// Set the file's allocation without changing its EOF. The requested
/// extent must cover the existing stream.
#[allow(unsafe_code)]
pub fn set_file_allocation(file: &std::fs::File, bytes: u64) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ALLOCATION_INFO, FileAllocationInfo, SetFileInformationByHandle,
    };

    let bytes = i64::try_from(bytes).map_err(|_| io::ErrorKind::FileTooLarge)?;
    if bytes < file_standard_info(file.as_handle())?.EndOfFile {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let info = FILE_ALLOCATION_INFO {
        AllocationSize: bytes,
    };
    // The borrowed handle and allocation request stay live for the call.
    check(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileAllocationInfo,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_ALLOCATION_INFO>() as u32,
        )
    })
}

/// Set the allocation of a scratch test file while leaving its EOF intact.
#[cfg(feature = "fixture-file-allocation")]
pub fn fixture_set_file_allocation(file: &std::fs::File, bytes: u64) -> io::Result<()> {
    set_file_allocation(file, bytes)
}

/// Mark a scratch test file sparse, so a later `set_len` leaves the new range
/// unallocated as it is on Unix. NTFS otherwise allocates the whole extent.
#[cfg(feature = "fixture-file-allocation")]
#[allow(unsafe_code)]
pub fn fixture_set_sparse(file: &std::fs::File) -> io::Result<()> {
    use std::ptr::null;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // WinIoCtl.h FSCTL_SET_SPARSE. A null input sets the sparse attribute.
    const FSCTL_SET_SPARSE: u32 = 0x0009_00c4;
    let mut returned = 0;
    // The borrowed synchronous handle and the byte count outlive the call.
    check(unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    })
}

/// Sum allocated bytes once per file identity, across any pinned volumes.
pub fn allocated_bytes_once<'a>(
    files: impl IntoIterator<Item = BorrowedHandle<'a>>,
) -> io::Result<u64> {
    let mut seen = HashSet::new();
    files.into_iter().try_fold(0_u64, |total, file| {
        let identity = file_identity(file)?;
        if seen.contains(&identity) {
            return Ok(total);
        }
        seen.try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        seen.insert(identity);
        total
            .checked_add(allocated_bytes(file)?)
            .ok_or_else(invalid_data)
    })
}

/// Caller-visible capacity on the volume of an already-approved directory.
/// Free space already reflects allocated files. Inode counts are unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskCapacity {
    pub available_bytes: u64,
    pub volume_free_bytes: u64,
    pub allocation_unit: NonZeroU64,
}

impl DiskCapacity {
    /// Round each additional allocation separately. Include metadata, logs
    /// and temporary files as separate items when planning their growth.
    pub fn allocation_bytes(self, files: impl IntoIterator<Item = u64>) -> io::Result<u64> {
        let unit = self.allocation_unit.get();
        files.into_iter().try_fold(0_u64, |total, file| {
            let rounded = file
                .div_ceil(unit)
                .checked_mul(unit)
                .ok_or_else(invalid_data)?;
            total.checked_add(rounded).ok_or_else(invalid_data)
        })
    }
}

#[derive(Clone, Copy, Default)]
struct DiskBytes {
    physical: u64,
    logical: u64,
}

const FILE_SYSTEM_NAME_UNITS: usize = MAX_PATH as usize + 1;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct VolumeIdentity {
    serial: u64,
    file_system: [u16; FILE_SYSTEM_NAME_UNITS],
}

#[derive(Default)]
struct VolumeAccount {
    owners: usize,
    pending: DiskBytes,
}

type VolumeAccounts = HashMap<VolumeIdentity, VolumeAccount>;
static VOLUME_ACCOUNTS: OnceLock<Mutex<VolumeAccounts>> = OnceLock::new();

fn volume_accounts() -> &'static Mutex<VolumeAccounts> {
    VOLUME_ACCOUNTS.get_or_init(Mutex::default)
}

fn lock_volumes() -> io::Result<MutexGuard<'static, VolumeAccounts>> {
    volume_accounts()
        .lock()
        .map_err(|_| io::ErrorKind::Other.into())
}

fn release_volume(identity: &VolumeIdentity, bytes: DiskBytes) {
    let mut volumes = volume_accounts()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let account = volumes.get_mut(identity).expect("live volume account");
    account.pending.physical -= bytes.physical;
    account.pending.logical -= bytes.logical;
    account.owners -= 1;
    if account.owners == 0 {
        volumes.remove(identity);
    }
}

/// Unrounded allocation growth and stream length growth for one file.
/// For a write inside a sparse hole, stream growth can be zero.
/// NTFS fills sparse holes in units of 16 clusters. The caller rounds the
/// physical growth of such a write up to that unit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiskGrowth {
    pub physical_bytes: u64,
    pub stream_bytes: u64,
}

/// An admission account linked to the local volume of its open directory.
/// Accounts on the same volume share pending charges within the process.
pub struct DiskBudget {
    directory: OwnedHandle,
    identity: VolumeIdentity,
    root_serial: u32,
}

impl DiskBudget {
    pub fn new(directory: OwnedHandle) -> io::Result<Self> {
        if !file_standard_info(directory.as_handle())?.Directory {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let (identity, root_serial) = volume_identity(directory.as_handle())?;
        let root = volume_root(directory.as_handle())?;
        check_volume_root(&root, &identity, root_serial)?;
        let mut volumes = lock_volumes()?;
        if !volumes.contains_key(&identity) {
            volumes
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
        }
        let account = volumes.entry(identity).or_default();
        account.owners = account.owners.checked_add(1).ok_or_else(invalid_data)?;
        Ok(Self {
            directory,
            identity,
            root_serial,
        })
    }

    pub fn measure(&self) -> io::Result<DiskCapacity> {
        let root = volume_root(self.directory.as_handle())?;
        self.measure_root(&root)
    }

    pub(super) fn require_volume(&self, directory: BorrowedHandle<'_>) -> io::Result<()> {
        if volume_identity(directory)?.0 != self.identity {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        Ok(())
    }

    fn measure_root(&self, root: &[u16]) -> io::Result<DiskCapacity> {
        check_volume_root(root, &self.identity, self.root_serial)?;
        measure_disk(root)
    }

    /// Measure and reserve dense growth in new files. Include logs,
    /// metadata and temporary files as separate items.
    pub fn try_reserve(&self, files: &[u64]) -> io::Result<Option<DiskReservation>> {
        self.reserve_growth(files.iter().map(|&bytes| DiskGrowth {
            physical_bytes: bytes,
            stream_bytes: bytes,
        }))
    }

    /// Measure and reserve independent allocation and stream growth.
    /// Include the full extent of additional clusters touched in each file.
    pub fn try_reserve_growth(&self, files: &[DiskGrowth]) -> io::Result<Option<DiskReservation>> {
        self.reserve_growth(files.iter().copied())
    }

    fn reserve_growth(
        &self,
        mut files: impl Iterator<Item = DiskGrowth>,
    ) -> io::Result<Option<DiskReservation>> {
        self.reserve(|capacity| {
            files.try_fold(DiskBytes::default(), |total, file| {
                total.add(DiskGrowth {
                    physical_bytes: capacity.allocation_bytes([file.physical_bytes])?,
                    ..file
                })
            })
        })
    }

    /// Reserve dense file end positions, crediting each stream's existing
    /// EOF and allocated space independently. Each tuple is (end, current).
    pub(super) fn reserve_dense<const N: usize>(
        &self,
        files: [(u64, DiskGrowth); N],
        creates_entry: bool,
    ) -> io::Result<(DiskReservation, [DiskGrowth; N])> {
        let mut planned = [DiskGrowth::default(); N];
        let mut namespace = 0;
        let mut reservation = self
            .reserve(|capacity| {
                namespace = if creates_entry {
                    capacity.allocation_unit.get()
                } else {
                    0
                };
                let mut total = DiskBytes {
                    physical: namespace,
                    logical: 0,
                };
                for ((end, current), plan) in files.into_iter().zip(&mut planned) {
                    *plan = dense_growth(capacity, end, current)?;
                    total = total.add(*plan)?;
                }
                Ok(total)
            })?
            .ok_or(io::ErrorKind::StorageFull)?;
        reservation.namespace = namespace;
        Ok((reservation, planned))
    }

    /// Admit a namespace operation with a measured allocation unit. NTFS
    /// reports no per-entry metadata forecast, so the create's OS result
    /// is authoritative. Subsequent admissions see the post-create volume.
    pub(super) fn create_entry<T>(&self, create: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let (mut reservation, _) = self.reserve_dense([], true)?;
        reservation.publish_entry(create)
    }

    fn reserve(
        &self,
        demand: impl FnOnce(DiskCapacity) -> io::Result<DiskBytes>,
    ) -> io::Result<Option<DiskReservation>> {
        let root = volume_root(self.directory.as_handle())?;
        // A free-space reading and its pending balance are sampled together.
        // Resolve the variable-sized path before locking the registry.
        let mut volumes = lock_volumes()?;
        let capacity = self.measure_root(&root)?;
        let account = volumes
            .get_mut(&self.identity)
            .expect("live volume account");
        let bytes = demand(capacity)?;
        let Some(updated) = reserve_disk(capacity, account.pending, bytes) else {
            return Ok(None);
        };
        account.owners = account.owners.checked_add(1).ok_or_else(invalid_data)?;
        account.pending = updated;
        Ok(Some(DiskReservation {
            identity: self.identity,
            bytes,
            allocated: DiskBytes::default(),
            namespace: 0,
        }))
    }
}

fn dense_growth(capacity: DiskCapacity, end: u64, current: DiskGrowth) -> io::Result<DiskGrowth> {
    Ok(DiskGrowth {
        physical_bytes: capacity
            .allocation_bytes([end])?
            .saturating_sub(current.physical_bytes),
        stream_bytes: end.saturating_sub(current.stream_bytes),
    })
}

impl DiskBytes {
    fn add(self, growth: DiskGrowth) -> io::Result<Self> {
        Ok(Self {
            physical: self
                .physical
                .checked_add(growth.physical_bytes)
                .ok_or_else(invalid_data)?,
            logical: self
                .logical
                .checked_add(growth.stream_bytes)
                .ok_or_else(invalid_data)?,
        })
    }
}

impl Drop for DiskBudget {
    fn drop(&mut self) {
        release_volume(&self.identity, DiskBytes::default());
    }
}

#[allow(unsafe_code)]
fn volume_identity(directory: BorrowedHandle<'_>) -> io::Result<(VolumeIdentity, u32)> {
    let mut file_system = [0; FILE_SYSTEM_NAME_UNITS];
    let mut root_serial = 0;
    // SAFETY: The directory is borrowed, the serial and filesystem outputs
    // are writable and the optional unused outputs are null.
    check(unsafe {
        GetVolumeInformationByHandleW(
            directory.as_raw_handle(),
            null_mut(),
            0,
            &mut root_serial,
            null_mut(),
            null_mut(),
            file_system.as_mut_ptr(),
            count(file_system.len())?,
        )
    })?;
    if file_system[0] == 0 || !file_system.contains(&0) {
        return Err(invalid_data());
    }
    let serial = file_identity(directory)?.volume_serial;
    Ok((
        VolumeIdentity {
            serial,
            file_system,
        },
        root_serial,
    ))
}

#[allow(unsafe_code)]
fn check_volume_root(root: &[u16], identity: &VolumeIdentity, root_serial: u32) -> io::Result<()> {
    let mut actual_serial = 0;
    let mut file_system = [0; FILE_SYSTEM_NAME_UNITS];
    // SAFETY: The root is nul-terminated and the requested outputs are live.
    check(unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            &mut actual_serial,
            null_mut(),
            null_mut(),
            file_system.as_mut_ptr(),
            count(file_system.len())?,
        )
    })?;
    if root_serial != actual_serial || identity.file_system != file_system {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn measure_disk(root: &[u16]) -> io::Result<DiskCapacity> {
    let mut available_bytes = 0;
    let mut volume_free_bytes = 0;
    let mut sectors = 0;
    let mut bytes_per_sector = 0;
    let mut free_clusters = 0;
    let mut total_clusters = 0;
    // SAFETY: The GUID root is nul-terminated. Outputs are writable and the
    // optional total-size output may be null.
    check(unsafe {
        GetDiskFreeSpaceExW(
            root.as_ptr(),
            &mut available_bytes,
            null_mut(),
            &mut volume_free_bytes,
        )
    })?;
    // SAFETY: The GUID root is nul-terminated and each output is writable.
    check(unsafe {
        GetDiskFreeSpaceW(
            root.as_ptr(),
            &mut sectors,
            &mut bytes_per_sector,
            &mut free_clusters,
            &mut total_clusters,
        )
    })?;
    let allocation_unit = NonZeroU64::new(u64::from(sectors) * u64::from(bytes_per_sector))
        .ok_or_else(invalid_data)?;
    Ok(DiskCapacity {
        available_bytes,
        volume_free_bytes,
        allocation_unit,
    })
}

fn reserve_disk(capacity: DiskCapacity, pending: DiskBytes, bytes: DiskBytes) -> Option<DiskBytes> {
    // NTFS charges stream lengths to the caller's quota and allocation to the
    // volume. This can differ in either direction for sparse and short files.
    if bytes.physical > capacity.volume_free_bytes.saturating_sub(pending.physical)
        || bytes.logical > capacity.available_bytes.saturating_sub(pending.logical)
    {
        return None;
    }
    Some(DiskBytes {
        physical: pending.physical.checked_add(bytes.physical)?,
        logical: pending.logical.checked_add(bytes.logical)?,
    })
}

/// A volume charge, held until the owner finishes or rolls back its writes.
pub struct DiskReservation {
    identity: VolumeIdentity,
    bytes: DiskBytes,
    allocated: DiskBytes,
    namespace: u64,
}

impl DiskReservation {
    pub fn bytes(&self) -> u64 {
        self.bytes.physical
    }

    /// Credit newly allocated bytes and newly charged stream bytes after
    /// they reach the OS readings. Report progress relative to the start of
    /// this reservation. Before freeing space for reuse, restore its pending
    /// charge so another writer cannot claim it.
    pub fn set_allocated(&mut self, physical: u64, logical: u64) -> io::Result<()> {
        let mut volumes = lock_volumes()?;
        self.credit(&mut volumes, physical, logical)
    }

    /// Run a positioned write and observe both allocation and stream growth
    /// under the volume account lock. The closure must observe growth even
    /// after a partial or failed write and must not reenter any disk account.
    /// Growth is relative to the start of this reservation.
    pub fn account_write(
        &mut self,
        write: impl FnOnce() -> (io::Result<()>, io::Result<DiskGrowth>),
    ) -> io::Result<()> {
        self.account_observed_write(None, write)
    }

    /// Account for a synced write whose observed physical allocation may
    /// exceed the forecast. Recheck volume capacity against the other pending
    /// writes before accepting the measured overage.
    pub fn account_write_with_physical_overage(
        &mut self,
        budget: &DiskBudget,
        write: impl FnOnce() -> (io::Result<()>, io::Result<DiskGrowth>),
    ) -> io::Result<()> {
        if self.identity != budget.identity {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        self.account_observed_write(Some(budget), write)
    }

    fn account_observed_write(
        &mut self,
        overage_budget: Option<&DiskBudget>,
        write: impl FnOnce() -> (io::Result<()>, io::Result<DiskGrowth>),
    ) -> io::Result<()> {
        let mut volumes = lock_volumes()?;
        let (result, observed) = write();
        let credited = observed.and_then(|mut growth| {
            let planned = self.bytes.physical - self.namespace;
            if growth.physical_bytes > planned
                && let Some(budget) = overage_budget
            {
                let capacity = budget.measure()?;
                let own_pending = planned - self.allocated.physical;
                let other_pending = volumes[&self.identity].pending.physical - own_pending;
                if other_pending > capacity.volume_free_bytes {
                    return Err(io::ErrorKind::StorageFull.into());
                }
                // The system reading already includes the full allocation.
                // Only the forecast contributed to the pending balance.
                growth.physical_bytes = planned;
            }
            self.credit(&mut volumes, growth.physical_bytes, growth.stream_bytes)
        });
        result.and(credited)
    }

    /// Retire the namespace allowance at the successful create or rename.
    /// The next admission samples post-publication space with only the
    /// remaining stream demand pending.
    pub(super) fn publish_entry<T>(
        &mut self,
        publish: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let mut volumes = lock_volumes()?;
        let value = publish()?;
        let pending = &mut volumes
            .get_mut(&self.identity)
            .expect("live volume account")
            .pending;
        pending.physical -= self.namespace;
        self.bytes.physical -= self.namespace;
        self.namespace = 0;
        Ok(value)
    }

    fn credit(
        &mut self,
        volumes: &mut VolumeAccounts,
        physical: u64,
        logical: u64,
    ) -> io::Result<()> {
        if physical > self.bytes.physical - self.namespace || logical > self.bytes.logical {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let pending = &mut volumes
            .get_mut(&self.identity)
            .expect("live volume account")
            .pending;
        let physical_pending = update_pending(pending.physical, self.allocated.physical, physical)?;
        let logical_pending = update_pending(pending.logical, self.allocated.logical, logical)?;
        *pending = DiskBytes {
            physical: physical_pending,
            logical: logical_pending,
        };
        self.allocated = DiskBytes { physical, logical };
        Ok(())
    }
}

fn update_pending(pending: u64, old: u64, new: u64) -> io::Result<u64> {
    if new >= old {
        pending.checked_sub(new - old)
    } else {
        pending.checked_add(old - new)
    }
    .ok_or_else(invalid_data)
}

impl Drop for DiskReservation {
    fn drop(&mut self) {
        release_volume(
            &self.identity,
            DiskBytes {
                physical: self.bytes.physical - self.allocated.physical,
                logical: self.bytes.logical - self.allocated.logical,
            },
        );
    }
}

#[allow(unsafe_code)]
fn volume_root(directory: BorrowedHandle<'_>) -> io::Result<Vec<u16>> {
    // SAFETY: Sizing passes null with zero length. The directory is borrowed.
    let len = unsafe {
        GetFinalPathNameByHandleW(directory.as_raw_handle(), null_mut(), 0, VOLUME_NAME_GUID)
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut path = Vec::new();
    resize(&mut path, len as usize)?;
    // SAFETY: The directory remains borrowed and the initialized buffer
    // contains len writable UTF-16 units for the synchronous fill.
    let written = unsafe {
        GetFinalPathNameByHandleW(
            directory.as_raw_handle(),
            path.as_mut_ptr(),
            len,
            VOLUME_NAME_GUID,
        )
    };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    if written > len {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    if written == len {
        return Err(invalid_data());
    }
    path.truncate(written as usize);
    parse_volume_root(path)
}

fn parse_volume_root(mut path: Vec<u16>) -> io::Result<Vec<u16>> {
    let prefix = br"\\?\Volume{".map(u16::from);
    if !path.starts_with(&prefix) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let separator = u16::from(b'\\');
    let end = path[prefix.len()..]
        .iter()
        .position(|ch| *ch == separator)
        .ok_or_else(invalid_data)?
        + prefix.len();
    if path[end - 1] != u16::from(b'}') {
        return Err(invalid_data());
    }
    path.truncate(end + 1);
    // Volume GUID names are ASCII and case-insensitive.
    for ch in &mut path {
        let byte = u8::try_from(*ch).map_err(|_| invalid_data())?;
        *ch = u16::from(byte.to_ascii_lowercase());
    }
    path.try_reserve(1)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    path.push(0);
    Ok(path)
}

/// Bytes occupied on the volume holding an approved directory.
#[allow(unsafe_code)]
pub fn volume_used_bytes(directory: BorrowedHandle<'_>) -> io::Result<u64> {
    let root = volume_root(directory)?;
    let mut total = 0;
    let mut free = 0;
    // SAFETY: The root is nul-terminated and the two outputs are writable.
    check(unsafe { GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &mut total, &mut free) })?;
    total.checked_sub(free).ok_or_else(invalid_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu_capacity(groups: Vec<u64>, nanos_per_second: u64) -> CpuCapacity {
        let mut rate = CpuRate::new(nanos_per_second * 1_000).unwrap();
        rate.fractional = 3;
        CpuCapacity { groups, rate }
    }

    #[test]
    fn win_processor_groups_and_fractional_time() {
        for (masks, expected) in [
            (vec![0, 0], 0),
            (vec![1, 0], 1),
            (vec![u64::MAX >> 1, 0], 63),
            (vec![u64::MAX, 0], 64),
            (vec![u64::MAX, 1], 65),
            (vec![u64::MAX; 3], 192),
        ] {
            let cpu = cpu_capacity(masks, 192 * NANOS_PER_SECOND);
            let observed = cpu.logical_processors();
            eprintln!("processor group masks, expected {expected} CPUs, observed {observed}");
            assert_eq!(observed, expected);
            assert_eq!(cpu.workers().ok().map_or(0, NonZeroUsize::get), expected);
        }
        for (units, expected) in [
            (1, 1),
            (9_999, 1),
            (10_000, 1),
            (10_001, 2),
            (19_999, 2),
            (20_000, 2),
            (20_001, 3),
        ] {
            let cpu = cpu_capacity(
                vec![u64::MAX, 1],
                units * (NANOS_PER_SECOND / CPU_RATE_SCALE),
            );
            let observed = cpu.workers().unwrap().get();
            let elapsed = Duration::from_secs(1);
            let time = cpu.cpu_time(elapsed).unwrap();
            eprintln!(
                "{units} CPU-time units, expected {expected} workers, observed {observed} workers with {time:?} CPU time per second"
            );
            assert_eq!(observed, expected);
            assert_eq!(time.as_micros(), u128::from(units) * 100);
        }
        for (limit, workers) in [(6121, 1), (6122, 2), (6123, 2)] {
            let mut rate = CpuRate::new(2).unwrap();
            for limit in [9577, 8528, limit] {
                rate.apply(limit).unwrap();
            }
            let cpu = CpuCapacity {
                groups: vec![3],
                rate,
            };
            let nanos = cpu.cpu_time(Duration::from_secs(1000)).unwrap().as_nanos();
            assert_eq!(nanos, 2 * 9577 * 8528 * u128::from(limit));
            assert_eq!(cpu.workers().unwrap().get(), workers);
        }
        for limit in [999, 1000, 1001] {
            let mut rate = CpuRate::new(1).unwrap();
            for limit in [1, 1, limit] {
                rate.apply(limit).unwrap();
            }
            let cpu = CpuCapacity {
                groups: vec![1],
                rate,
            };
            assert_eq!(
                cpu.cpu_time(Duration::from_secs(1000)).unwrap().as_nanos(),
                u128::from(limit)
            );
            assert_eq!(cpu.workers().unwrap().get(), 1);
        }
        let mut rate = CpuRate::new(1).unwrap();
        for _ in 0..80 {
            rate.apply(1).unwrap();
        }
        let cpu = CpuCapacity {
            groups: vec![1],
            rate,
        };
        assert_eq!(cpu.cpu_time(Duration::MAX).unwrap(), Duration::ZERO);
        assert_eq!(cpu.workers().unwrap().get(), 1);

        for rate in [0, 1, 2, 9_999, 10_000, 10_001] {
            let observed = validate_job_rate(rate);
            let valid = (1..=10_000).contains(&rate);
            eprintln!("{rate} permyriad job rate, expected valid={valid}, observed {observed:?}");
            assert_eq!(observed.is_ok(), valid);
        }
        use windows_sys::Win32::System::JobObjects::JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0_0;
        let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
        for flags in [
            0,
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED,
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        ] {
            info.ControlFlags = flags;
            info.Anonymous.CpuRate = 5;
            let expected = (flags & JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP != 0).then_some(5);
            let observed = job_cpu_limit(&info).unwrap();
            eprintln!(
                "job CPU flags {flags:#x}, expected limit {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected);
        }
        info.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE;
        for min in [4_999, 5_000, 5_001] {
            info.Anonymous.Anonymous = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0_0 {
                MinRate: min,
                MaxRate: 5_000,
            };
            let cap = job_cpu_limit(&info);
            eprintln!(
                "job CPU min {min}/10000 and max 5000/10000, expected valid={}, observed {cap:?}",
                min <= 5_000
            );
            let expected = if min <= 5_000 {
                Ok(Some(5_000))
            } else {
                Err(io::ErrorKind::InvalidData)
            };
            assert_eq!(cap.map_err(|error| error.kind()), expected);
        }

        let mut rate = CpuRate::new(8).unwrap();
        rate.apply(3_125).unwrap();
        let quota = CpuCapacity {
            groups: vec![0b1011, 0b1100],
            rate,
        };
        for (workers, fits) in [(1, true), (2, true), (3, true), (4, false)] {
            let allocation = quota.job_allocation(workers, &[]);
            eprintln!("parent 2.5 CPUs, reservation {workers} workers: {allocation:?}");
            assert_eq!(allocation.is_ok(), fits);
            if let Ok(cpu) = allocation {
                assert_eq!(cpu.hard_rate, None);
                let masks = cpu
                    .groups
                    .iter()
                    .map(|group| group.mask)
                    .collect::<Vec<_>>();
                assert_eq!(masks, [vec![1], vec![1, 4], vec![3, 4]][workers - 1]);
            } else {
                assert_eq!(allocation.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
            }
        }
        for (occupied, expected) in [(0b0000, Some(1)), (0b0001, Some(2)), (0b1011, None)] {
            let allocation = quota.job_allocation(1, &[occupied, 0b1100]);
            eprintln!("occupied masks [{occupied:#06b}, 0b1100], grant {allocation:?}");
            assert_eq!(
                allocation.as_ref().map(|cpu| cpu.groups[0].mask).ok(),
                expected
            );
            if let Err(error) = allocation {
                assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
            }
        }
        // One worker stays allocatable at any system width.
        for cpus in [9_999, 10_000, 10_001] {
            let affinity = CpuCapacity {
                groups: vec![1],
                rate: CpuRate::new(cpus).unwrap(),
            };
            let allocation = affinity.job_allocation(1, &[]).unwrap();
            eprintln!("{cpus} system CPUs, one eligible worker: {allocation:?}");
            assert_eq!(allocation.groups[0].mask, 1);
            assert_eq!(allocation.hard_rate, None);
        }

        let asymmetric = cpu_capacity(vec![u64::MAX, 1], 65 * NANOS_PER_SECOND);
        let counts = (0..65)
            .map(|index| asymmetric.worker_group(index).unwrap().0)
            .fold([0; 2], |mut counts, group| {
                counts[group] += 1;
                counts
            });
        eprintln!("asymmetric groups, expected [64, 1] placements, observed {counts:?}");
        assert_eq!(counts, [64, 1]);
        assert_eq!(asymmetric.worker_group(65).unwrap().0, 0);
        assert!(cpu_capacity(vec![0], 0).worker_group(0).is_err());

        let small_share = cpu_capacity(vec![3], 50_000);
        assert_eq!(small_share.rate_units(), 0);
        assert_eq!(small_share.workers().unwrap().get(), 1);
        assert_eq!(
            small_share
                .cpu_time(Duration::from_secs(1))
                .unwrap()
                .as_nanos(),
            50_000
        );

        let cpu = cpu_capacity(vec![3], 2 * NANOS_PER_SECOND);
        let seconds = u64::MAX / 2;
        for value in [seconds - 1, seconds, seconds + 1] {
            let observed = cpu.cpu_time(Duration::from_secs(value));
            eprintln!(
                "{value} seconds at 2 CPUs, expected fit={}, observed {observed:?}",
                value <= seconds
            );
            assert_eq!(observed.is_ok(), value <= seconds);
        }
    }

    fn cpu_set_record(id: u32, group: u16, number: u8, flags: u8) -> Vec<u8> {
        use windows_sys::Win32::System::SystemInformation::SYSTEM_CPU_SET_INFORMATION_0_0;

        let mut record = vec![0_u8; size_of::<SYSTEM_CPU_SET_INFORMATION>()];
        let size = (record.len() as u32).to_ne_bytes();
        record[..4].copy_from_slice(&size);
        record[4..8].copy_from_slice(&CpuSetInformation.to_ne_bytes());
        let base = std::mem::offset_of!(SYSTEM_CPU_SET_INFORMATION, Anonymous);
        let id_start = base + std::mem::offset_of!(SYSTEM_CPU_SET_INFORMATION_0_0, Id);
        let group_start = base + std::mem::offset_of!(SYSTEM_CPU_SET_INFORMATION_0_0, Group);
        record[id_start..id_start + 4].copy_from_slice(&id.to_ne_bytes());
        record[group_start..group_start + 2].copy_from_slice(&group.to_ne_bytes());
        record
            [base + std::mem::offset_of!(SYSTEM_CPU_SET_INFORMATION_0_0, LogicalProcessorIndex)] =
            number;
        record[base + std::mem::offset_of!(SYSTEM_CPU_SET_INFORMATION_0_0, Anonymous1)] = flags;
        record
    }

    #[test]
    fn win_cpu_set_records_and_partial_affinity() {
        for capacity in [191, 192, 193] {
            for grow in [false, true] {
                let mut calls = 0;
                let result = cpu_set_ids(|ptr, len, needed| {
                    calls += 1;
                    if calls == 1 {
                        assert!(ptr.is_null());
                        assert_eq!(len, 0);
                        *needed = capacity;
                    } else {
                        assert!(!ptr.is_null());
                        assert_eq!(len, capacity);
                        *needed = capacity + u32::from(grow);
                    }
                    1
                });
                assert_eq!(calls, 2);
                assert_eq!(
                    result.map(|ids| ids.len()).map_err(|error| error.kind()),
                    if grow {
                        Err(io::ErrorKind::WouldBlock)
                    } else {
                        Ok(1)
                    }
                );
            }
        }
        let first = cpu_set_record(1, 0, 0, 0);
        let second = cpu_set_record(2, 0, 63, 2);
        let third = cpu_set_record(3, 1, 0, 2 | 4);
        let records = [first.as_slice(), &second, &third].concat();
        for (selected, expected) in [
            (HashSet::new(), vec![1, 1]),
            (HashSet::from([1, 2]), vec![1, 0]),
            (HashSet::from([2]), vec![0, 0]),
        ] {
            let observed = parse_cpu_sets(&records, &[2, 1], &selected).unwrap();
            eprintln!(
                "CPU set IDs {selected:?}, expected group masks {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected);
        }
        for number in [62, 63, 64] {
            let record = cpu_set_record(1, 0, number, 0);
            let observed = parse_cpu_sets(&record, &[1], &HashSet::new());
            eprintln!(
                "logical processor index {number}, expected valid={}, observed {observed:?}",
                number < 64
            );
            assert_eq!(observed.is_ok(), number < 64);
        }
        for group in [0, 1, 2] {
            let mask = [ProcessorGroup {
                number: group,
                mask: 4,
            }];
            let observed = affinity_masks(2, &mask);
            eprintln!(
                "processor group index {group} in 2 groups, expected valid={}, observed {observed:?}",
                group < 2
            );
            assert_eq!(observed.is_ok(), group < 2);
        }
        let size = first.len();
        for len in [size - 1, size, size + 1] {
            let mut record = first.clone();
            record.resize(len, 0);
            let observed = parse_cpu_sets(&record, &[1], &HashSet::new());
            eprintln!("{len} CPU set buffer bytes, expected exact {size}, observed {observed:?}");
            assert_eq!(observed.is_ok(), len == size);
        }
        for len in [7, 8, 9, size - 1, size, size + 1] {
            let mut record = first.clone();
            record[..4].copy_from_slice(&(len as u32).to_ne_bytes());
            let observed = parse_cpu_sets(&record, &[1], &HashSet::new());
            eprintln!(
                "{len} declared CPU set record bytes, expected exact {size}, observed {observed:?}"
            );
            assert_eq!(observed.is_ok(), len == size);
        }
        let width = size_of::<GROUP_AFFINITY>();
        for len in [width - 1, width, width + 1] {
            let observed = complete_entries(len, width, width);
            eprintln!(
                "{len} job affinity output bytes, expected exact {width}, observed {observed:?}"
            );
            assert_eq!(observed.is_ok(), len == width);
        }
    }

    #[test]
    fn win_commit_and_disk_widths() {
        for used in [9, 10, 11] {
            let expected = 10_u64.saturating_sub(used) * 4096;
            let observed = page_headroom(10, used, 4096).unwrap();
            eprintln!(
                "{used} committed pages of 10, expected {expected} bytes free, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
        for size in [0, 1, 2] {
            let observed = page_headroom(1, 0, size);
            eprintln!(
                "{size} bytes per page, expected valid={}, observed {observed:?}",
                size > 0
            );
            assert_eq!(observed.is_ok(), size > 0);
        }
        let pages = u64::MAX / 4096;
        for free in [pages - 1, pages, pages + 1] {
            let observed = page_headroom(free, 0, 4096);
            eprintln!(
                "{free} available pages, expected fit={}, observed {observed:?}",
                free <= pages
            );
            assert_eq!(observed.is_ok(), free <= pages);
        }
        let disk = DiskCapacity {
            available_bytes: u64::MAX,
            volume_free_bytes: u64::MAX,
            allocation_unit: NonZeroU64::new(4).unwrap(),
        };
        assert_eq!(disk.allocation_bytes([]).unwrap(), 0);
        assert_eq!(disk.allocation_bytes([1]).unwrap(), 4);
        assert_eq!(disk.allocation_bytes([1, 1]).unwrap(), 8);
        let max = u64::MAX / 4 * 4;
        for bytes in [max - 1, max, max + 1] {
            let single = disk.allocation_bytes([bytes]);
            let split = disk.allocation_bytes([bytes - 4, 4]);
            eprintln!(
                "{bytes} disk bytes at 4 per unit, expected fit={}, observed {single:?} and cumulative {split:?}",
                bytes <= max
            );
            assert_eq!(single.is_ok(), bytes <= max);
            assert_eq!(single.as_ref().ok(), split.as_ref().ok());
        }
    }

    #[test]
    fn win_disk_pending_uses_caller_quota_and_volume_independently() {
        let unit = NonZeroU64::MIN;
        let empty = DiskCapacity {
            available_bytes: 0,
            volume_free_bytes: 0,
            allocation_unit: unit,
        };
        for bytes in [0_u64, 1] {
            let demand = DiskBytes {
                physical: bytes,
                logical: bytes,
            };
            let observed = reserve_disk(empty, DiskBytes::default(), demand).is_some();
            eprintln!(
                "empty volume, requested {bytes} bytes, expected admission {}, observed {observed}",
                bytes == 0
            );
            assert_eq!(observed, bytes == 0);
        }
        let demand = DiskBytes {
            physical: 8,
            logical: 9,
        };
        let pending = DiskBytes {
            physical: 7,
            logical: 2,
        };
        for (physical, logical, expected) in [
            (14, 12, false),
            (15, 12, true),
            (16, 12, true),
            (17, 10, false),
            (17, 11, true),
            (17, 12, true),
        ] {
            let capacity = DiskCapacity {
                available_bytes: logical,
                volume_free_bytes: physical,
                allocation_unit: unit,
            };
            let admitted = reserve_disk(capacity, pending, demand).is_some();
            eprintln!(
                "{physical} volume and {logical} caller bytes, expected admission {expected}, observed {admitted}"
            );
            assert_eq!(admitted, expected);
        }

        let capacity = DiskCapacity {
            available_bytes: u64::MAX,
            volume_free_bytes: u64::MAX,
            allocation_unit: unit,
        };
        let pending = DiskBytes {
            physical: u64::MAX - 1,
            logical: u64::MAX - 1,
        };
        for bytes in [0, 1, 2] {
            let added = DiskBytes {
                physical: bytes,
                logical: bytes,
            };
            let observed = reserve_disk(capacity, pending, added).is_some();
            eprintln!(
                "{bytes} promised bytes near u64::MAX, expected admission {}, observed {observed}",
                bytes <= 1
            );
            assert_eq!(observed, bytes <= 1);
        }
        assert_eq!(update_pending(0, 1, 0).unwrap(), 1);
        assert_eq!(update_pending(u64::MAX - 1, 1, 0).unwrap(), u64::MAX);
        assert!(update_pending(u64::MAX, 1, 0).is_err());
    }

    #[test]
    fn win_write_and_credit_serializes_both_resources_even_after_write_error() {
        let unit = NonZeroU64::new(4096).unwrap();
        let demand = DiskBytes {
            physical: unit.get(),
            logical: unit.get(),
        };
        let supply = |bytes| DiskCapacity {
            available_bytes: bytes,
            volume_free_bytes: bytes,
            allocation_unit: unit,
        };
        for fails in [false, true] {
            let identity = VolumeIdentity {
                serial: u64::MAX,
                file_system: [0; FILE_SYSTEM_NAME_UNITS],
            };
            let account = VolumeAccount {
                owners: 1,
                pending: demand,
            };
            assert!(lock_volumes().unwrap().insert(identity, account).is_none());
            let mut reservation = DiskReservation {
                identity,
                bytes: demand,
                allocated: DiskBytes::default(),
                namespace: 0,
            };
            let result = reservation.account_write(|| {
                assert!(matches!(
                    volume_accounts().try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                for available in [4095, 4096, 4097] {
                    assert!(reserve_disk(supply(available), demand, demand).is_none());
                }
                let result = if fails {
                    Err(io::Error::other("partial write"))
                } else {
                    Ok(())
                };
                (
                    result,
                    Ok(DiskGrowth {
                        physical_bytes: 4096,
                        stream_bytes: 4096,
                    }),
                )
            });
            assert_eq!(result.is_err(), fails);
            let pending = lock_volumes().unwrap()[&identity].pending;
            assert_eq!((pending.physical, pending.logical), (0, 0));
            for available in [4095, 4096, 4097] {
                let observed = reserve_disk(supply(available), pending, demand).is_some();
                println!(
                    "write_error={fails}, sibling supply {available}: admitted={observed} after credit"
                );
                assert_eq!(observed, available >= 4096);
            }
        }
    }

    #[test]
    fn win_redo_completion_and_replay_keep_exact_volume_bounds() {
        let unit = NonZeroU64::new(4096).unwrap();
        let roomy = DiskCapacity {
            available_bytes: u64::MAX,
            volume_free_bytes: u64::MAX,
            allocation_unit: unit,
        };
        let flushed = DiskGrowth {
            physical_bytes: 4096,
            stream_bytes: 4096,
        };
        let completion = DiskBytes::default()
            .add(dense_growth(roomy, 4112, flushed).unwrap())
            .unwrap();
        let replay = DiskBytes {
            physical: unit.get(),
            logical: 0,
        }
        .add(dense_growth(roomy, 4196, flushed).unwrap())
        .unwrap()
        .add(dense_growth(roomy, 4003, DiskGrowth::default()).unwrap())
        .unwrap();
        for (limit, demand) in [((4096, 16), completion), ((12_288, 4103), replay)] {
            assert_eq!((demand.physical, demand.logical), limit);
            for delta in [-1, 0, 1] {
                let physical = limit.0.checked_add_signed(delta).unwrap();
                let logical = limit.1.checked_add_signed(delta).unwrap();
                let physical_granted = reserve_disk(
                    DiskCapacity {
                        volume_free_bytes: physical,
                        ..roomy
                    },
                    DiskBytes::default(),
                    demand,
                )
                .is_some();
                let logical_granted = reserve_disk(
                    DiskCapacity {
                        available_bytes: logical,
                        ..roomy
                    },
                    DiskBytes::default(),
                    demand,
                )
                .is_some();
                println!(
                    "demand {limit:?}, supply physical {physical}={physical_granted}, logical {logical}={logical_granted}"
                );
                assert_eq!(
                    (physical_granted, logical_granted),
                    (delta >= 0, delta >= 0)
                );
            }
        }
    }
}
