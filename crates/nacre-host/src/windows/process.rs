//! Launch trusted executables in private, kill-on-close Windows jobs.

use std::{
    cell::Cell,
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque},
    ffi::{OsStr, OsString, c_void},
    fmt,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    mem,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex, OnceLock, TryLockError, Weak,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_PARAMETER, ERROR_MAX_THRDS_REACHED, ERROR_MORE_DATA,
        ERROR_NO_SYSTEM_RESOURCES, ERROR_NOT_ENOUGH_QUOTA, FILETIME, HANDLE, HANDLE_FLAG_INHERIT,
        LocalFree, RtlNtStatusToDosError, STATUS_INFO_LENGTH_MISMATCH, SetHandleInformation,
        UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        EqualSid, GetSecurityDescriptorOwner, IsValidSid, OWNER_SECURITY_INFORMATION, PSID,
    },
    Storage::FileSystem::{READ_CONTROL, SYNCHRONIZE},
    System::{
        Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_AFFINITY,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS,
            JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
            JobObjectExtendedLimitInformation, JobObjectGroupInformationEx,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Pipes::CreatePipe,
        SystemInformation::{
            GROUP_AFFINITY, GetSystemInfo, GetSystemWindowsDirectoryW, SYSTEM_INFO,
        },
        Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW, CreateProcessW,
            DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
            GetCurrentProcess, GetExitCodeProcess, GetProcessId, GetProcessTimes, INFINITE,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, SetEvent, TerminateProcess,
            UpdateProcThreadAttribute, WaitForMultipleObjects, WaitForSingleObject,
        },
    },
};

use crate::budget::{Budget, Request, Reservation};

use super::{
    capacity::{
        CpuCapacity, JobCpu, MemoryBytes, MemoryMeasurement, RETRY_HIDDEN_LIMIT, available_cpu,
        child_inherits_job_limits, commit_refusal, foreign_process_count, install_job_samples,
        job_cpu, job_memory_usage, learn_launch_commit_refusal, read_job_cpu, read_job_memory,
        sample_memory_headroom, write_job_ancestors,
    },
    check,
    console::Pseudoconsole,
    fence::{FenceKeeper, JOB_QUERY, JOB_TERMINATE, JobFence, KEEPER_HANDLES},
    lease::Lease,
    security::with_owner_security,
};

const MAX_COMMAND: usize = 32_767;
const MAX_ENV_STRING: usize = 32_767;

// CompareStringOrdinal has no binding under the enabled windows-sys features.
#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CompareStringOrdinal(
        first: *const u16,
        first_len: i32,
        second: *const u16,
        second_len: i32,
        ignore_case: i32,
    ) -> i32;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[allow(unsafe_code)]
pub(super) fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all callers pass a fresh owned handle returned by a Win32 API.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn wide_string(value: &OsStr, limit: usize) -> io::Result<Vec<u16>> {
    let count = value.encode_wide().count();
    let size = count
        .checked_add(1)
        .filter(|size| *size <= limit)
        .ok_or_else(|| invalid("Windows string exceeds its UTF-16 limit"))?;
    let mut result = Vec::new();
    result.try_reserve_exact(size).map_err(io::Error::other)?;
    for unit in value.encode_wide() {
        if unit == 0 {
            return Err(invalid("Windows string contains NUL"));
        }
        result.push(unit);
    }
    result.push(0);
    Ok(result)
}

fn extend_command(command: &mut Vec<u16>, unit: u16, count: usize) -> io::Result<()> {
    let size = command
        .len()
        .checked_add(count)
        .filter(|size| *size < MAX_COMMAND)
        .ok_or_else(|| invalid("Windows command line exceeds 32767 UTF-16 units including NUL"))?;
    command.resize(size, unit);
    Ok(())
}

fn command_line(application: &[u16], arguments: &[&OsStr]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    // The Windows argv[0] parser treats quotes specially and does not unescape backslashes.
    if application.contains(&QUOTE) {
        return Err(invalid("executable path contains a quote"));
    }
    let mut command = Vec::new();
    extend_command(&mut command, QUOTE, 1)?;
    for &unit in &application[..application.len() - 1] {
        extend_command(&mut command, unit, 1)?;
    }
    extend_command(&mut command, QUOTE, 1)?;
    for argument in arguments {
        extend_command(&mut command, b' ' as u16, 1)?;
        extend_command(&mut command, QUOTE, 1)?;
        let mut slashes = 0;
        for unit in argument.encode_wide() {
            if unit == 0 {
                return Err(invalid("Windows argument contains NUL"));
            }
            if unit == SLASH {
                slashes += 1;
                if slashes >= MAX_COMMAND {
                    return Err(invalid("Windows argument exceeds the command-line limit"));
                }
                continue;
            }
            extend_command(
                &mut command,
                SLASH,
                if unit == QUOTE {
                    2 * slashes + 1
                } else {
                    slashes
                },
            )?;
            extend_command(&mut command, unit, 1)?;
            slashes = 0;
        }
        extend_command(&mut command, SLASH, 2 * slashes)?;
        extend_command(&mut command, QUOTE, 1)?;
    }
    command.push(0);
    Ok(command)
}

struct Environment(Vec<u16>);

impl Drop for Environment {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

#[allow(unsafe_code)]
pub(super) fn wipe<T: Copy + Default>(buffer: &mut [T]) {
    for element in buffer {
        // SAFETY: the slice owns each initialized element for this write.
        unsafe { std::ptr::write_volatile(element, T::default()) };
    }
}

fn environment_block(entries: &[(&OsStr, &OsStr)]) -> io::Result<Environment> {
    let mut names = Vec::new();
    names
        .try_reserve_exact(entries.len())
        .map_err(io::Error::other)?;
    let mut total = 1;
    for &(key, value) in entries {
        let name = wide_string(key, MAX_ENV_STRING)?;
        if name.len() == 1 || name.contains(&(b'=' as u16)) {
            return Err(invalid("invalid Windows environment variable name"));
        }
        let value_len = value.encode_wide().count();
        if value_len >= MAX_ENV_STRING {
            return Err(invalid(
                "Windows environment value exceeds 32767 UTF-16 units including NUL",
            ));
        }
        total = environment_size(total, name.len(), value_len)?;
        names.push((name, value));
    }

    let comparison_error = Cell::new(None);
    let compare = |a: &[u16], b: &[u16]| match compare_environment_names(a, b) {
        Ok(order) => order,
        Err(error) => {
            comparison_error.set(Some(error));
            Ordering::Equal
        }
    };
    names.sort_unstable_by(|a, b| compare(&a.0, &b.0));
    if let Some(error) = comparison_error.take() {
        return Err(error);
    }
    for pair in names.windows(2) {
        let order = compare(&pair[0].0, &pair[1].0);
        if let Some(error) = comparison_error.take() {
            return Err(error);
        }
        if order == Ordering::Equal {
            return Err(invalid("duplicate Windows environment variable name"));
        }
    }

    let mut block = Environment(Vec::new());
    block
        .0
        .try_reserve_exact(total.max(2))
        .map_err(io::Error::other)?;
    for (name, value) in names {
        block.0.extend_from_slice(&name[..name.len() - 1]);
        block.0.push(b'=' as u16);
        for unit in value.encode_wide() {
            if unit == 0 {
                return Err(invalid("Windows environment value contains NUL"));
            }
            block.0.push(unit);
        }
        block.0.push(0);
    }
    if block.0.is_empty() {
        block.0.push(0);
    }
    block.0.push(0);
    Ok(block)
}

/// Build the explicit child environment with the host's actual Windows directory.
fn launch_environment(entries: &[(&OsStr, &OsStr)]) -> io::Result<Environment> {
    let root = system_windows_directory()?;
    let mut native = Vec::new();
    native
        .try_reserve_exact(entries.len().saturating_add(2))
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    let mut windir = false;
    for &(key, value) in entries {
        if key.eq_ignore_ascii_case("WINDIR") {
            windir = true;
        } else if !key.eq_ignore_ascii_case("SystemRoot") {
            native.push((key, value));
        }
    }
    native.push((OsStr::new("SystemRoot"), root.as_os_str()));
    if windir {
        native.push((OsStr::new("WINDIR"), root.as_os_str()));
    }
    environment_block(&native)
}

#[allow(unsafe_code)]
fn system_windows_directory() -> io::Result<OsString> {
    let mut buffer = [0; 260];
    // SAFETY: the UTF-16 output buffer is writable for the supplied capacity.
    let size = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut extended = Vec::new();
    let path = if (size as usize) < buffer.len() {
        &buffer[..size as usize]
    } else {
        extended
            .try_reserve_exact(size as usize)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        extended.resize(size as usize, 0);
        // SAFETY: the first call reported the required capacity with the NUL.
        let written = unsafe { GetSystemWindowsDirectoryW(extended.as_mut_ptr(), size) };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written >= size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        &extended[..written as usize]
    };
    let path = OsString::from_wide(path);
    if !Path::new(&path).is_absolute() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(path)
}

#[allow(unsafe_code)]
fn compare_environment_names(a: &[u16], b: &[u16]) -> io::Result<Ordering> {
    // SAFETY: both slices include their NUL terminator and remain readable for the call.
    match unsafe { CompareStringOrdinal(a.as_ptr(), -1, b.as_ptr(), -1, 1) } {
        1 => Ok(Ordering::Less),
        2 => Ok(Ordering::Equal),
        3 => Ok(Ordering::Greater),
        _ => Err(io::Error::last_os_error()),
    }
}

fn environment_size(total: usize, name_with_nul: usize, value: usize) -> io::Result<usize> {
    total
        .checked_add(name_with_nul)
        .and_then(|n| n.checked_add(value))
        .and_then(|n| n.checked_add(1))
        .filter(|n| *n <= isize::MAX as usize / mem::size_of::<u16>())
        .ok_or_else(|| invalid("Windows environment block exceeds addressable size"))
}

/// A private inheritable duplicate for this launch. Drop the duplicate as soon
/// as creation returns. All process launchers sharing the parent must use
/// explicit inheritance lists while these duplicates exist.
pub struct InheritedHandle(OwnedHandle);

impl InheritedHandle {
    #[allow(unsafe_code)]
    pub fn duplicate(source: BorrowedHandle<'_>) -> io::Result<Self> {
        let mut duplicate = null_mut();
        // SAFETY: the source owner keeps its handle open and duplicate is writable.
        unsafe {
            let current = GetCurrentProcess();
            check(DuplicateHandle(
                current,
                source.as_raw_handle(),
                current,
                &mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            ))?;
        }
        Ok(Self(owned(duplicate)?))
    }

    /// The numeric handle value the trusted child receives through inheritance.
    pub fn child_value(&self) -> usize {
        self.0.as_raw_handle() as usize
    }
}

/// How to attach the new process to a console.
#[derive(Clone, Copy, Default)]
pub enum ConsoleAttachment<'a> {
    /// Start detached from any console. Explicit standard handles still work.
    /// Detachment applies to this launch. A detached process can start a
    /// console program with default flags and Windows may display a new
    /// console window. Select detachment for each controlled console-less
    /// launch, including descendants. Job membership is independent.
    #[default]
    None,
    Parent,
    Pseudo(&'a Pseudoconsole),
}

/// The supervisor's shared resource account and processor placements.
/// Pass the same instance to all launches that share the measured allowance.
pub struct JobBudget {
    account: Budget,
    occupied: Arc<Mutex<Vec<u64>>>,
    jobs: Arc<JobMeasurements>,
}

struct ProcessCeiling {
    active: u32,
    retry_after: Instant,
}

// Windows charges one active process per launch, independent of how many
// workers the account grants that process. Keep this limit separate.
static PROCESS_CEILING: Mutex<Option<ProcessCeiling>> = Mutex::new(None);

fn check_process_ceiling() -> io::Result<()> {
    let active_limit = PROCESS_CEILING
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
        .filter(|ceiling| Instant::now() < ceiling.retry_after)
        .map(|ceiling| ceiling.active);
    if let Some(limit) = active_limit
        && foreign_process_count()?.is_some_and(|active| active >= limit)
    {
        return Err(io::ErrorKind::ResourceBusy.into());
    }
    Ok(())
}

fn launch_error(error: io::Error, bytes: u64) -> io::Error {
    let raw = error.raw_os_error().map(|code| code as u32);
    let kind = if commit_refusal(&error) {
        learn_launch_commit_refusal(bytes);
        io::ErrorKind::OutOfMemory
    } else if matches!(
        raw,
        Some(ERROR_NOT_ENOUGH_QUOTA | ERROR_MAX_THRDS_REACHED | ERROR_NO_SYSTEM_RESOURCES)
    ) {
        if raw == Some(ERROR_NOT_ENOUGH_QUOTA)
            && let Ok(Some(active)) = foreign_process_count()
        {
            let mut ceiling = PROCESS_CEILING
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *ceiling = Some(ProcessCeiling {
                active,
                retry_after: Instant::now() + RETRY_HIDDEN_LIMIT,
            });
        }
        io::ErrorKind::ResourceBusy
    } else {
        return error;
    };
    io::Error::new(kind, error)
}

impl JobBudget {
    /// Use the same byte and worker account for work that runs in the supervisor.
    pub fn account(&self) -> &Budget {
        &self.account
    }

    fn reserve_cpus(&self, capacity: &CpuCapacity, workers: usize) -> io::Result<CpuPlacement> {
        let mut occupied = match self.occupied.try_lock() {
            Ok(occupied) => occupied,
            Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("job processor placements"));
            }
        };
        let cpu = capacity.job_allocation(workers, &occupied)?;
        let len = cpu
            .groups
            .last()
            .map_or(0, |group| usize::from(group.number) + 1);
        let additional = len.saturating_sub(occupied.len());
        occupied
            .try_reserve_exact(additional)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        if additional != 0 {
            occupied.resize(len, 0);
        }
        for group in &cpu.groups {
            occupied[usize::from(group.number)] |= group.mask;
        }
        Ok(CpuPlacement {
            cpu,
            occupied: Arc::clone(&self.occupied),
        })
    }
}

/// Build the shared account with the caller's independent byte ceiling.
pub fn job_budget(byte_limit: u64) -> JobBudget {
    let jobs = Arc::new(JobMeasurements::default());
    let measurements = Arc::clone(&jobs);
    JobBudget {
        account: Budget::new_with_memory_measurement(move || {
            let workers = available_cpu()?.workers()?;
            Ok((measurements.headroom()?, workers, byte_limit))
        }),
        occupied: Arc::new(Mutex::new(Vec::new())),
        jobs,
    }
}

#[derive(Default)]
struct JobMeasurements(Mutex<Vec<Weak<JobAllocation>>>);

impl JobMeasurements {
    fn register(&self, job: &Arc<JobAllocation>) -> io::Result<()> {
        let mut jobs = self.0.lock().unwrap_or_else(|error| error.into_inner());
        jobs.try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        jobs.push(Arc::downgrade(job));
        Ok(())
    }

    fn headroom(&self) -> io::Result<MemoryMeasurement> {
        let mut jobs = self.0.lock().unwrap_or_else(|error| error.into_inner());
        jobs.retain(|job| job.strong_count() != 0);
        let mut before = Vec::new();
        before
            .try_reserve_exact(jobs.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        before.extend(
            jobs.iter()
                .filter_map(Weak::upgrade)
                .map(|job| (job, MemoryBytes::default())),
        );
        drop(jobs);
        for (job, sample) in &mut before {
            *sample = job.memory_usage();
        }
        let headroom = sample_memory_headroom()?;
        // Credits belong only to this sample. Bracket the host reading and
        // take the lower observation for each job and each dimension. The
        // next reading starts with the full pending demand again.
        let mut reflected = MemoryBytes::default();
        let mut inherited_commit = 0u64;
        for (job, first) in before {
            let last = job.memory_usage();
            let commit = first.commit.min(last.commit);
            reflected.physical = reflected
                .physical
                .checked_add(first.physical.min(last.physical))
                .ok_or(io::ErrorKind::InvalidData)?;
            reflected.commit = reflected
                .commit
                .checked_add(commit)
                .ok_or(io::ErrorKind::InvalidData)?;
            if job.inherited_limits {
                inherited_commit = inherited_commit
                    .checked_add(commit)
                    .ok_or(io::ErrorKind::InvalidData)?;
            }
        }
        headroom.with_job_usage(reflected, inherited_commit)
    }
}

struct CpuPlacement {
    cpu: JobCpu,
    occupied: Arc<Mutex<Vec<u64>>>,
}

impl Drop for CpuPlacement {
    fn drop(&mut self) {
        let mut occupied = self
            .occupied
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for group in &self.cpu.groups {
            occupied[usize::from(group.number)] &= !group.mask;
        }
    }
}

struct JobReservation {
    placement: CpuPlacement,
    resources: Reservation,
}

/// The caller must resolve and verify the executable in a trusted directory.
/// The environment contains only these entries, including any independently
/// verified system paths the executable needs. Arguments use Windows CRT
/// quoting. The working directory, if supplied, must be absolute.
pub struct Launch<'a> {
    pub executable: &'a Path,
    pub arguments: &'a [&'a OsStr],
    pub environment: &'a [(&'a OsStr, &'a OsStr)],
    pub directory: Option<&'a Path>,
    pub console: ConsoleAttachment<'a>,
    pub standard: Option<[&'a InheritedHandle; 3]>,
    pub extra_handles: &'a [&'a InheritedHandle],
    /// Supply fresh ancestor samples to a trusted child that installs the
    /// inherited measurement channel during startup.
    pub measure_ancestors: bool,
}

impl<'a> Launch<'a> {
    pub fn new(executable: &'a Path) -> Self {
        Self {
            executable,
            arguments: &[],
            environment: &[],
            directory: None,
            console: ConsoleAttachment::None,
            standard: None,
            extra_handles: &[],
            measure_ancestors: false,
        }
    }

    /// Reserve through the supervisor's shared Windows account, atomically
    /// enroll the child and return it suspended. Dropping the owner requests
    /// tree termination and transfers unfinished cleanup to the supervisor.
    pub fn create(&self, budget: &JobBudget, request: &Request) -> io::Result<SuspendedProcess> {
        self.create_inner(budget, request, None)
    }

    /// Create a suspended child in a root's reopenable job. The keeper must
    /// be ready before enrollment. An earlier job must release its name
    /// within the deadline, otherwise this call returns a retryable refusal.
    pub fn create_fenced(
        &self,
        budget: &JobBudget,
        request: &Request,
        fence: &JobFence,
        keeper: &FenceKeeper<'_>,
        deadline: Instant,
    ) -> io::Result<SuspendedProcess> {
        let _operation = fence.begin()?;
        self.create_inner(budget, request, Some((fence, keeper, deadline)))
    }

    fn create_inner(
        &self,
        budget: &JobBudget,
        request: &Request,
        fenced: Option<(&JobFence, &FenceKeeper<'_>, Instant)>,
    ) -> io::Result<SuspendedProcess> {
        if !self.executable.is_absolute()
            || !self
                .executable
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(invalid(
                "expected an absolute executable path ending in .exe",
            ));
        }
        let application = wide_string(self.executable.as_os_str(), MAX_COMMAND)?;
        let mut command = command_line(&application, self.arguments)?;
        let directory = self
            .directory
            .map(|dir| {
                if !dir.is_absolute() {
                    return Err(invalid("expected an absolute working directory"));
                }
                wide_string(dir.as_os_str(), isize::MAX as usize / mem::size_of::<u16>())
            })
            .transpose()?;

        let channel = self
            .measure_ancestors
            .then(AncestorChannel::new)
            .transpose()?;
        let channel_handles = channel.as_ref().map(AncestorChannel::child_handles);
        let channel_env = channel_handles.as_ref().map(|handles| {
            OsString::from(format!(
                "{} {}",
                handles[0].child_value(),
                handles[1].child_value()
            ))
        });
        let mut entries = self.environment.to_vec();
        if let Some(value) = &channel_env {
            entries.push((OsStr::new(ANCESTOR_ENV), value.as_os_str()));
        }
        let environment = launch_environment(&entries)?;

        let mut handles: Vec<HANDLE> = self
            .extra_handles
            .iter()
            .copied()
            .chain(self.standard.into_iter().flatten())
            .chain(channel_handles.into_iter().flatten())
            .map(|handle| handle.0.as_raw_handle())
            .collect();
        handles.sort_unstable();
        handles.dedup();

        let named_job = fenced
            .map(|(fence, _, deadline)| fence.create_job(deadline))
            .transpose()?;
        let reservation = budget
            .account()
            .try_reserve_with_status(request)?
            .map_err(io::Error::from)?;
        if reservation.workers() != request.workers.get() {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let bytes = usize::try_from(reservation.bytes())
            .ok()
            .and_then(|bytes| enforceable_job_bytes(bytes, page_size()))
            .ok_or_else(|| invalid("a job requires an addressable memory reservation of a page"))?;
        let placement = budget.reserve_cpus(&available_cpu()?, reservation.workers())?;
        let (job, finished) = match named_job {
            Some((job, finished)) => {
                configure_job_memory(job.as_handle(), bytes)?;
                (job, Some(finished))
            }
            None => (new_job(bytes)?, None),
        };
        let job_handles = [job.as_raw_handle()];
        let mut attributes = Attributes::new(
            1 + u32::from(!handles.is_empty())
                + u32::from(matches!(self.console, ConsoleAttachment::Pseudo(_))),
        )?;
        // Windows inherits the parent job chain and adds this private job
        // during creation. Keep membership atomic with process creation.
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_handles)?;
        if !handles.is_empty() {
            attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        }
        let mut flags =
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
        match self.console {
            ConsoleAttachment::None => flags |= DETACHED_PROCESS,
            ConsoleAttachment::Parent => {}
            ConsoleAttachment::Pseudo(console) => {
                attributes.set_pseudoconsole(console)?;
            }
        }

        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.pointer;
        if let Some([input, output, error]) = self.standard {
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = input.0.as_raw_handle();
            startup.StartupInfo.hStdOutput = output.0.as_raw_handle();
            startup.StartupInfo.hStdError = error.0.as_raw_handle();
        }
        let (fence, enrollment) =
            if let (Some((fence, keeper, deadline)), Some(finished)) = (fenced, finished) {
                let (gate, enrollment) =
                    start_fence_keeper(fence, keeper, job.as_handle(), &finished, deadline)?;
                (
                    Some(FenceHold {
                        gate: Mutex::new(Some(gate)),
                        _lease: Arc::clone(&fence.lease),
                        finished,
                    }),
                    Some((enrollment, deadline)),
                )
            } else {
                (None, None)
            };
        let allocation = Arc::new(JobAllocation {
            handle: job,
            fence,
            members: Mutex::default(),
            reservation: Mutex::new(Some(JobReservation {
                placement,
                resources: reservation,
            })),
            defer_cleanup: AtomicBool::new(false),
            inherited_limits: child_inherits_job_limits()?,
        });
        let mut owner = JobOwner(None);
        let created = budget.account().with_revalidated_launch(|| {
            check_process_ceiling()?;
            budget.jobs.register(&allocation)?;
            owner.0 = Some(allocation);
            create_suspended(
                &application,
                &mut command,
                &environment,
                directory.as_deref(),
                !handles.is_empty(),
                flags,
                &startup,
            )
            .map_err(|error| launch_error(error, bytes as u64))
        });
        drop(attributes);
        let ((process, primary), admitted) = created.map_err(|error| {
            if owner.0.is_some() {
                owner.rollback(error, None)
            } else {
                error
            }
        })?;
        if let Err(error) = admitted {
            return Err(owner.rollback(error, Some(process)));
        }
        let job = owner.allocation().handle.as_handle();
        if let Err(error) = verify_membership(process.as_handle(), job) {
            return Err(owner.rollback(error, Some(process)));
        }
        if let ConsoleAttachment::Pseudo(console) = self.console {
            console.release_startup_pipes();
        }
        let setup = (|| {
            let identity = ProcessIdentity::read(process.as_handle())?;
            let witness = process.try_clone()?;
            let mut members = owner.allocation().members();
            members.launched = Some(identity);
            members
                .handles
                .pending
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            members.handles.pending.insert(
                identity.pid,
                Member::new(identity, witness, MemberSource::Launch),
            );
            drop(members);
            if let Some(((enrolled, keeper), deadline)) = enrollment {
                wait_ready_or(enrolled.as_handle(), deadline, Some(keeper.as_handle()))?;
            }
            let charge = owner
                .allocation()
                .reservation
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let cpu = charge
                .as_ref()
                .ok_or(io::ErrorKind::InvalidData)?
                .placement
                .cpu
                .clone();
            drop(charge);
            configure_job_cpu(job, &cpu)?;
            verify_job_limits(job, bytes, &cpu)?;
            if let Some(channel) = channel {
                channel.serve()?;
            }
            Ok(identity)
        })();
        let identity = setup.map_err(|error| owner.rollback(error, None))?;
        Ok(SuspendedProcess {
            child: JobProcess {
                owner,
                process,
                identity,
            },
            primary,
        })
    }
}

#[allow(unsafe_code)]
fn create_suspended(
    application: &[u16],
    command: &mut [u16],
    environment: &Environment,
    directory: Option<&[u16]>,
    inherit: bool,
    flags: u32,
    startup: &STARTUPINFOEXW,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: buffers, the startup attribute list, and all referenced handles
    // are owned by the caller through this synchronous call. The output is writable.
    // Null security attributes make the returned process and thread handles private.
    unsafe {
        check(CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            i32::from(inherit),
            flags,
            environment.0.as_ptr().cast(),
            directory.map_or(null(), |dir| dir.as_ptr()),
            &startup.StartupInfo,
            &mut info,
        ))?;
    }
    Ok((owned(info.hProcess)?, owned(info.hThread)?))
}

fn verify_membership(process: BorrowedHandle<'_>, job: BorrowedHandle<'_>) -> io::Result<()> {
    if !is_job_member(process, job)? {
        return Err(io::Error::other("process missing from its startup job"));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn is_job_member(process: BorrowedHandle<'_>, job: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut member = 0;
    // SAFETY: both owners keep their handles live and member is a writable BOOL.
    check(unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut member) })?;
    Ok(member != 0)
}

const ANCESTOR_ENV: &str = "NACRE_JOB_ANCESTOR_CHANNEL";

struct AncestorChannel {
    request: File,
    reply: File,
    child_request: InheritedHandle,
    child_reply: InheritedHandle,
}

impl AncestorChannel {
    fn new() -> io::Result<Self> {
        let (request, request_writer) = anonymous_pipe()?;
        let (reply_reader, reply) = anonymous_pipe()?;
        Ok(Self {
            request,
            reply,
            child_request: InheritedHandle::duplicate(request_writer.as_handle())?,
            child_reply: InheritedHandle::duplicate(reply_reader.as_handle())?,
        })
    }

    fn child_handles(&self) -> [&InheritedHandle; 2] {
        [&self.child_request, &self.child_reply]
    }

    fn serve(self) -> io::Result<()> {
        let Self {
            mut request,
            mut reply,
            child_request,
            child_reply,
        } = self;
        drop((child_request, child_reply));
        thread::Builder::new().spawn(move || {
            let mut command = [0];
            while matches!(request.read(&mut command), Ok(1)) {
                if write_job_ancestors(command[0], &mut reply).is_err() {
                    break;
                }
            }
        })?;
        Ok(())
    }
}

#[allow(unsafe_code)]
fn anonymous_pipe() -> io::Result<(File, File)> {
    let (mut reader, mut writer) = (null_mut(), null_mut());
    // SAFETY: the two output slots are writable. Success transfers both
    // synchronous, noninheritable pipe handles to the caller.
    check(unsafe { CreatePipe(&mut reader, &mut writer, null(), 0) })?;
    Ok((owned(reader)?.into(), owned(writer)?.into()))
}

// Only the keeper receives the query handle and the reader. The job
// members receive neither, so their exit can release the job's name.
#[allow(unsafe_code)]
fn start_fence_keeper(
    fence: &JobFence,
    keeper: &FenceKeeper<'_>,
    job: BorrowedHandle<'_>,
    finished: &Cancellation,
    deadline: Instant,
) -> io::Result<(File, (Cancellation, OwnedHandle))> {
    if !keeper.executable.is_absolute()
        || !keeper
            .executable
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid(
            "expected an absolute keeper executable path ending in .exe",
        ));
    }
    let application = wide_string(keeper.executable.as_os_str(), MAX_COMMAND)?;
    let mut command = command_line(&application, keeper.arguments)?;
    let (reader, writer) = anonymous_pipe()?;
    let ready = Cancellation::new()?;
    let enrolled = Cancellation::new()?;
    let child_enrolled = InheritedHandle::duplicate(enrolled.as_handle())?;
    let child_finished = InheritedHandle::duplicate(finished.as_handle())?;
    let child_ready = InheritedHandle::duplicate(ready.as_handle())?;
    let child_reader = InheritedHandle::duplicate(reader.as_handle())?;
    let mut child_job = null_mut();
    // SAFETY: The job remains open and child_job is a writable output slot.
    unsafe {
        let current = GetCurrentProcess();
        check(DuplicateHandle(
            current,
            job.as_raw_handle(),
            current,
            &mut child_job,
            JOB_QUERY | JOB_TERMINATE,
            1,
            0,
        ))?;
    }
    let child_job = InheritedHandle(owned(child_job)?);
    let mut values = format!(
        "{} {} {} {} {}",
        child_job.child_value(),
        child_reader.child_value(),
        child_ready.child_value(),
        child_enrolled.child_value(),
        child_finished.child_value(),
    );
    let leases = fence.handoff_leases();
    let mut child_leases = Vec::new();
    child_leases
        .try_reserve_exact(leases.len())
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    let digits_and_separator = usize::MAX.ilog10() as usize + 2;
    let extra_units = leases
        .len()
        .checked_mul(digits_and_separator)
        .ok_or(io::ErrorKind::OutOfMemory)?;
    values
        .try_reserve(extra_units)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    for lease in leases {
        use fmt::Write as _;
        let lease = InheritedHandle::duplicate(lease)?;
        write!(values, " {}", lease.child_value()).expect("write to string");
        child_leases.push(lease);
    }
    let environment = launch_environment(&[(OsStr::new(KEEPER_HANDLES), OsStr::new(&values))])?;
    let fixed = [
        child_job.0.as_raw_handle(),
        child_reader.0.as_raw_handle(),
        child_ready.0.as_raw_handle(),
        child_enrolled.0.as_raw_handle(),
        child_finished.0.as_raw_handle(),
    ];
    let job_value = child_job.child_value();
    let finished_value = child_finished.child_value();
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(fixed.len().saturating_add(child_leases.len()))
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    handles.extend(fixed);
    handles.extend(child_leases.iter().map(|handle| handle.0.as_raw_handle()));
    let mut attributes = Attributes::new(1)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.pointer;
    let (keeper, _) = create_suspended(
        &application,
        &mut command,
        &environment,
        None,
        true,
        CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS,
        &startup,
    )?;
    drop((
        attributes,
        child_job,
        child_reader,
        child_ready,
        child_enrolled,
        child_finished,
        child_leases,
    ));
    if let Err(error) = wait_ready_or(ready.as_handle(), deadline, Some(keeper.as_handle())) {
        // SAFETY: No child was enrolled. The handle still refers to this
        // failed keeper launch, which may have already exited.
        unsafe { TerminateProcess(keeper.as_raw_handle(), 1) };
        if error.kind() == io::ErrorKind::Interrupted {
            return Err(io::Error::other(
                "job fence keeper exited before it was ready",
            ));
        }
        return Err(error);
    }
    fence.record_keeper(
        ProcessIdentity::read(keeper.as_handle())?,
        job_value,
        finished_value,
    )?;
    Ok((writer, (enrolled, keeper)))
}

struct AncestorClient {
    request: File,
    reply: BufReader<File>,
}

fn read_ancestors(client: &Mutex<AncestorClient>, command: u8) -> io::Result<String> {
    let mut client = client
        .lock()
        .map_err(|_| io::Error::other("job ancestor channel lock"))?;
    client.request.write_all(&[command])?;
    let mut reply = String::new();
    client.reply.read_line(&mut reply)?;
    Ok(reply)
}

/// Install the live ancestor channel supplied by a trusted launcher with
/// [Launch::measure_ancestors] enabled. Call once at startup, before launching
/// descendants or measuring resources.
///
/// # Safety
/// The environment entry must be supplied by that launch and name two distinct
/// inherited pipe handles owned by this process and still unclaimed by Rust.
#[allow(unsafe_code)]
pub unsafe fn install_inherited_job_ancestors() -> io::Result<()> {
    static CLAIMED: OnceLock<()> = OnceLock::new();
    let channel = std::env::var(ANCESTOR_ENV).map_err(|_| io::ErrorKind::Unsupported)?;
    let (writer, reader) = channel.split_once(' ').ok_or(io::ErrorKind::InvalidData)?;
    let handle = |value: &str| {
        value
            .parse::<usize>()
            .ok()
            .filter(|value| !matches!(*value, 0 | usize::MAX))
            .map(|value| value as HANDLE)
            .ok_or(io::ErrorKind::InvalidData)
    };
    let (writer, reader) = (handle(writer)?, handle(reader)?);
    if writer == reader || CLAIMED.set(()).is_err() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let (writer, reader) = (owned(writer)?, owned(reader)?);
    for pipe in [&writer, &reader] {
        // SAFETY: this newly claimed pipe handle stays open through the call.
        check(unsafe { SetHandleInformation(pipe.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) })?;
    }
    let client = Arc::new(Mutex::new(AncestorClient {
        request: File::from(writer),
        reply: BufReader::new(File::from(reader)),
    }));
    let cpu = Arc::clone(&client);
    install_job_samples(
        move || read_job_memory(&read_ancestors(&client, b'M')?),
        move || read_job_cpu(&read_ancestors(&cpu, b'C')?),
    )
}

/// An enrolled process whose primary thread has yet to execute.
pub struct SuspendedProcess {
    child: JobProcess,
    primary: OwnedHandle,
}

impl SuspendedProcess {
    pub fn identity(&self) -> ProcessIdentity {
        self.child.identity
    }

    #[allow(unsafe_code)]
    pub fn resume(mut self) -> io::Result<JobProcess> {
        // SAFETY: this is the still-owned primary thread of the suspended child.
        let prior = unsafe { ResumeThread(self.primary.as_raw_handle()) };
        match prior {
            1 => Ok(self.child),
            _ => {
                let error = if prior == u32::MAX {
                    io::Error::last_os_error()
                } else {
                    io::Error::other("unexpected primary thread suspend count")
                };
                Err(self.child.owner.rollback(error, None))
            }
        }
    }
}

/// Identity suitable for verifying status records against an open process
/// handle. A PID by itself is never authority to terminate a process.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Windows FILETIME in 100 ns units.
    pub created: u64,
}

impl ProcessIdentity {
    #[allow(unsafe_code)]
    pub fn read(process: BorrowedHandle<'_>) -> io::Result<Self> {
        let mut times = [FILETIME::default(); 4];
        let [created, exit, kernel, user] = &mut times;
        // SAFETY: the owner keeps the borrowed process handle open.
        let pid = unsafe { GetProcessId(process.as_raw_handle()) };
        if pid == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the borrowed process stays open and the four output slots are writable.
        unsafe {
            check(GetProcessTimes(
                process.as_raw_handle(),
                created,
                exit,
                kernel,
                user,
            ))?
        };
        Ok(Self {
            pid,
            created: u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime),
        })
    }

    pub fn matches(self, process: BorrowedHandle<'_>) -> io::Result<bool> {
        Ok(self == Self::read(process)?)
    }
}

/// Check the exact process generation without terminating the PID's current owner.
#[allow(unsafe_code)]
pub fn process_has_exited(expected: ProcessIdentity) -> io::Result<bool> {
    if expected.pid == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: this opens a noninheritable handle with query and wait access.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            expected.pid,
        )
    };
    let process = match owned(handle) {
        Ok(process) => process,
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    if !expected.matches(process.as_handle())? {
        return Ok(true);
    }
    // SAFETY: the live process handle has SYNCHRONIZE access.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// How a shutdown that reached job emptiness completed.
#[derive(Debug)]
pub enum Shutdown {
    Graceful,
    Forced(io::Error),
}

pub(super) fn job_poll_delay(remaining: Duration) -> Duration {
    remaining.min(Duration::from_millis(10))
}

/// Owns the job's lifetime. Waiting for the primary process and
/// waiting for all job members are separate operations. Protocol shutdown and
/// reply draining belong to the supervisor before its grace deadline.
pub struct JobProcess {
    owner: JobOwner,
    process: OwnedHandle,
    identity: ProcessIdentity,
}

impl JobProcess {
    pub fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    pub fn process_handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    /// Wait for the primary process and return its native exit DWORD.
    #[allow(unsafe_code)]
    pub fn wait(&self, deadline: Instant, cancel: Option<&Cancellation>) -> io::Result<u32> {
        // Observe descendants while a caller is waiting on the primary.
        // Only a tree wait reports failures of the job membership checks.
        loop {
            let now = Instant::now();
            let slice = now + job_poll_delay(deadline.saturating_duration_since(now));
            let _ = self.owner.allocation().observe(slice);
            match wait_ready(self.process.as_handle(), slice, cancel) {
                Err(error) if error.kind() == io::ErrorKind::TimedOut && slice < deadline => {}
                result => {
                    result?;
                    break;
                }
            }
        }
        let mut code = 0;
        // SAFETY: self owns the signaled process handle and code is writable.
        unsafe { check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code))? };
        Ok(code)
    }

    /// Return the positive accounting count, or zero when cleanup is verified.
    /// A zero accounting sample with incomplete cleanup yields WouldBlock.
    pub fn active_processes(&self) -> io::Result<u32> {
        self.owner.allocation().active_processes()
    }

    /// Wait for zero active processes and confirmed exit of every member.
    pub fn wait_empty(&self, deadline: Instant) -> io::Result<()> {
        self.wait_empty_or_cancel(deadline, None, None)
    }

    fn wait_empty_or_cancel(
        &self,
        deadline: Instant,
        cancel: Option<&Cancellation>,
        terminate: Option<u32>,
    ) -> io::Result<()> {
        let allocation = self.owner.allocation();
        wait_for_job(
            deadline,
            "job",
            io::ErrorKind::TimedOut,
            || allocation.sample(deadline, terminate),
            Instant::now,
            |delay| {
                if let Some(cancel) = cancel {
                    match wait_ready(cancel.as_handle(), Instant::now() + delay, None) {
                        Ok(()) => Err(io::ErrorKind::Interrupted.into()),
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(()),
                        Err(error) => Err(error),
                    }
                } else {
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    Ok(())
                }
            },
        )
        .map_err(|error| allocation.members().describe_wait_error(error))?;
        allocation.release();
        Ok(())
    }

    /// Wait for the whole job, shutting it down if cancellation wins. The
    /// grace and kill deadlines are absolute; the callback sends the shutdown
    /// request and drains replies until the supplied grace deadline.
    pub fn wait_supervised(
        &self,
        deadline: Instant,
        cancel: &Cancellation,
        grace_deadline: Instant,
        kill_deadline: Instant,
        code: u32,
        request_and_drain: impl FnOnce(Instant) -> io::Result<()>,
    ) -> io::Result<SupervisedExit> {
        let result = self.wait(deadline, Some(cancel)).and_then(|code| {
            self.wait_empty_or_cancel(deadline, Some(cancel), None)?;
            Ok(code)
        });
        match result {
            Ok(code) => Ok(SupervisedExit::Exited(code)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => self
                .shutdown(grace_deadline, kill_deadline, code, request_and_drain)
                .map(SupervisedExit::Cancelled),
            Err(error) => Err(error),
        }
    }

    /// Ask the supervisor to send its shutdown request and drain its replies.
    /// The callback must obey the supplied grace deadline. Fall back to job
    /// termination on request failure or if members outlive the grace period.
    pub fn shutdown(
        &self,
        grace_deadline: Instant,
        kill_deadline: Instant,
        code: u32,
        request_and_drain: impl FnOnce(Instant) -> io::Result<()>,
    ) -> io::Result<Shutdown> {
        // Capture the members before the shutdown request can make them exit.
        let _ = self.owner.allocation().observe(grace_deadline);
        let result =
            request_and_drain(grace_deadline).and_then(|()| self.wait_empty(grace_deadline));
        match result {
            Ok(()) => Ok(Shutdown::Graceful),
            Err(error) => {
                self.terminate_and_wait(code, kill_deadline)?;
                Ok(Shutdown::Forced(error))
            }
        }
    }

    /// Terminate by job handle, including all descendants, then verify emptiness.
    pub fn terminate_and_wait(&self, code: u32, deadline: Instant) -> io::Result<()> {
        self.terminate(code, deadline)
            .map_err(JobCleanupError::into_io)
    }

    /// Abort a failed startup and retain its original error if cleanup also fails.
    pub fn abort_start(&self, code: u32, deadline: Instant, startup: io::Error) -> io::Error {
        match self.terminate(code, deadline) {
            Ok(()) => startup,
            Err(mut cleanup) => {
                cleanup.launch_error = Some(startup);
                cleanup.into_io()
            }
        }
    }

    fn terminate(&self, code: u32, deadline: Instant) -> Result<(), JobCleanupError> {
        let result = self
            .wait_empty_or_cancel(deadline, None, Some(code))
            .map_err(job_wait_error);
        if result.is_err() {
            self.owner
                .allocation()
                .defer_cleanup
                .store(true, AtomicOrdering::Relaxed);
        }
        result
    }
}

/// The result of supervising a job through completion or cancellation.
#[derive(Debug)]
pub enum SupervisedExit {
    Exited(u32),
    Cancelled(Shutdown),
}

fn job_wait_delay(empty: bool, now: Instant, deadline: Instant) -> Option<Duration> {
    (!empty).then(|| job_poll_delay(deadline.saturating_duration_since(now)))
}

/// The stage where job cleanup stopped. The returned I/O error keeps the
/// native error kind (including TimedOut at the deadline).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupStage {
    TerminateProcess,
    WaitForProcess,
    TerminateJob,
    WaitForJob,
}

impl CleanupStage {
    fn error(self, source: io::Error) -> JobCleanupError {
        JobCleanupError {
            stage: self,
            source,
            launch_error: None,
        }
    }
}

/// A failed cleanup attempt. Rollback errors retain the original launch error.
#[derive(Debug)]
pub struct JobCleanupError {
    pub stage: CleanupStage,
    pub source: io::Error,
    pub launch_error: Option<io::Error>,
}

impl JobCleanupError {
    fn into_io(self) -> io::Error {
        io::Error::new(self.source.kind(), self)
    }
}

impl fmt::Display for JobCleanupError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = &self.launch_error {
            write!(out, "launch failed ({error}). ")?;
        }
        write!(
            out,
            "job cleanup failed at {:?} ({})",
            self.stage, self.source
        )
    }
}

impl std::error::Error for JobCleanupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn job_wait_error(error: io::Error) -> JobCleanupError {
    match error.downcast() {
        Ok(cleanup) => cleanup,
        Err(error) => CleanupStage::WaitForJob.error(error),
    }
}

struct FenceHold {
    gate: Mutex<Option<File>>,
    _lease: Arc<Lease>,
    finished: Cancellation,
}

struct JobAllocation {
    handle: OwnedHandle,
    fence: Option<FenceHold>,
    members: Mutex<JobMembers>,
    reservation: Mutex<Option<JobReservation>>,
    defer_cleanup: AtomicBool,
    inherited_limits: bool,
}

impl JobAllocation {
    fn memory_usage(&self) -> MemoryBytes {
        let reservation = self
            .reservation
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(bytes) = reservation.as_ref().map(|charge| charge.resources.bytes()) else {
            return MemoryBytes::default();
        };
        drop(reservation);
        let sample = job_memory_usage(self.handle.as_handle());
        MemoryBytes {
            physical: sample.physical.min(bytes),
            commit: sample.commit.min(bytes),
            address_space: 0,
        }
    }

    fn members(&self) -> std::sync::MutexGuard<'_, JobMembers> {
        self.members
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn release(&self) {
        self.reservation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }

    fn active_processes(&self) -> io::Result<u32> {
        let status = self.sample(Instant::now(), None)?;
        if status.active != 0 {
            return Ok(status.active);
        }
        if !status.is_empty() {
            let error = status.refusal(io::ErrorKind::WouldBlock, "job");
            return Err(self.members().describe_wait_error(error));
        }
        self.release();
        Ok(0)
    }

    fn sample(&self, deadline: Instant, terminate: Option<u32>) -> io::Result<JobStatus> {
        let mut members = self.members();
        let finished = self.fence.as_ref().map(|fence| &fence.finished);
        sample_job(
            &mut members,
            self.handle.as_handle(),
            finished,
            deadline,
            terminate,
        )
    }

    fn observe(&self, deadline: Instant) -> io::Result<JobStatus> {
        self.members().observe(self.handle.as_handle(), deadline)
    }
}

const DROP_CLEANUP_GRACE: Duration = Duration::from_millis(100);
const CLEANUP_RETRY: Duration = Duration::from_millis(50);
const BACKGROUND_CLEANUP_GRACE: Duration = Duration::from_secs(1);

struct JobOwner(Option<Arc<JobAllocation>>);

impl JobOwner {
    fn allocation(&self) -> &JobAllocation {
        self.0.as_deref().expect("live job owner")
    }

    fn rollback(&mut self, launch: io::Error, unverified: Option<OwnedHandle>) -> io::Error {
        if let Some(fence) = &self.allocation().fence {
            fence
                .gate
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
        }
        let job = self.0.take().expect("live job owner");
        let mut task = CleanupTask::new(job, unverified);
        match task.finish(Instant::now() + DROP_CLEANUP_GRACE) {
            Ok(()) => launch,
            Err(mut error) => {
                error.launch_error = Some(launch);
                CLEANUP.enqueue(task);
                error.into_io()
            }
        }
    }
}

impl Drop for JobOwner {
    fn drop(&mut self) {
        if let Some(job) = self.0.take() {
            if job
                .reservation
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_none()
            {
                return;
            }
            let deferred = job.defer_cleanup.load(AtomicOrdering::Relaxed);
            let mut task = CleanupTask::new(job, None);
            if deferred || task.finish(Instant::now() + DROP_CLEANUP_GRACE).is_err() {
                CLEANUP.enqueue(task);
            }
        }
    }
}

struct CleanupTask {
    job: Arc<JobAllocation>,
    // Enrollment could not be established. Keep the specific process
    // handle until it signals, even if accounting reports an empty job.
    unverified: Option<OwnedHandle>,
    process_termination_requested: bool,
}

impl CleanupTask {
    fn new(job: Arc<JobAllocation>, unverified: Option<OwnedHandle>) -> Self {
        Self {
            job,
            unverified,
            process_termination_requested: false,
        }
    }

    #[allow(unsafe_code)]
    fn check_unverified_process(&mut self) -> Result<(), JobCleanupError> {
        let Some(process) = &self.unverified else {
            return Ok(());
        };
        let status = wait_ready(process.as_handle(), Instant::now(), None);
        match status {
            Ok(()) => {
                self.unverified.take();
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                if !self.process_termination_requested {
                    // SAFETY: this is the owned handle returned for the failed
                    // suspended launch. No PID lookup is used for termination.
                    match check(unsafe { TerminateProcess(process.as_raw_handle(), 1) }) {
                        Ok(()) => self.process_termination_requested = true,
                        Err(error) => {
                            // TerminateProcess can fail if exit won the race.
                            if wait_ready(process.as_handle(), Instant::now(), None).is_ok() {
                                self.unverified.take();
                            } else {
                                return Err(CleanupStage::TerminateProcess.error(error));
                            }
                        }
                    }
                }
            }
            Err(error) => return Err(CleanupStage::WaitForProcess.error(error)),
        }
        Ok(())
    }

    fn finish(&mut self, deadline: Instant) -> Result<(), JobCleanupError> {
        if self.unverified.is_some() {
            let process = self.check_unverified_process();
            // Both the unverified process and the job can close concurrently.
            self.job.sample(deadline, Some(1)).map_err(job_wait_error)?;
            process?;
            if let Some(process) = &self.unverified {
                wait_ready(process.as_handle(), deadline, None)
                    .map_err(|error| CleanupStage::WaitForProcess.error(error))?;
                self.unverified.take();
            }
        }
        wait_for_job(
            deadline,
            "job",
            io::ErrorKind::TimedOut,
            || self.job.sample(deadline, Some(1)),
            Instant::now,
            |delay| {
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                Ok(())
            },
        )
        .map_err(|error| self.job.members().describe_wait_error(error))
        .map_err(job_wait_error)?;
        self.job.release();
        Ok(())
    }
}

struct CleanupSupervisor {
    pending: Mutex<VecDeque<CleanupTask>>,
    sweep: Mutex<()>,
    running: AtomicBool,
}

static CLEANUP: CleanupSupervisor = CleanupSupervisor {
    pending: Mutex::new(VecDeque::new()),
    sweep: Mutex::new(()),
    running: AtomicBool::new(false),
};

impl CleanupSupervisor {
    fn enqueue(&'static self, task: CleanupTask) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        pending.push_back(task);
        if !self.running.swap(true, AtomicOrdering::Relaxed)
            && thread::Builder::new()
                .name("nacre-job-cleanup".into())
                .spawn(|| self.run())
                .is_err()
        {
            // The queue remains available to explicit reconciliation.
            self.running.store(false, AtomicOrdering::Relaxed);
        }
    }

    fn run(&self) {
        let deadline = Instant::now() + BACKGROUND_CLEANUP_GRACE;
        loop {
            let complete = self.reconcile(deadline, false).is_ok();
            let pending = self
                .pending
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let delay = deadline
                .saturating_duration_since(Instant::now())
                .min(CLEANUP_RETRY);
            if delay.is_zero() || (complete && pending.is_empty()) {
                self.running.store(false, AtomicOrdering::Relaxed);
                return;
            }
            drop(pending);
            thread::sleep(delay);
        }
    }

    fn reconcile(&self, deadline: Instant, wait: bool) -> io::Result<()> {
        let _sweep = match self.sweep.try_lock() {
            Ok(sweep) => sweep,
            Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        let count = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len();
        let mut failure = None;
        for index in 0..count {
            let now = Instant::now();
            if index != 0 && now >= deadline {
                failure.get_or_insert_with(|| io::ErrorKind::TimedOut.into());
                break;
            }
            let mut task = self
                .pending
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .pop_front()
                .expect("only this sweep removes tasks");
            let job_deadline = if wait {
                deadline
            } else {
                deadline.min(now + CLEANUP_RETRY)
            };
            if let Err(error) = task.finish(job_deadline) {
                failure.get_or_insert_with(|| error.into_io());
                self.pending
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push_back(task);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// Retry unfinished cleanup across dropped owners, including when a background
/// thread could not be started. Contention with another sweep yields WouldBlock.
pub fn reconcile_job_cleanup(deadline: Instant) -> io::Result<()> {
    CLEANUP.reconcile(deadline, true)
}

#[allow(unsafe_code)]
pub(super) fn terminate_job(job: BorrowedHandle<'_>, code: u32) -> io::Result<()> {
    // SAFETY: the owner keeps its private job handle open throughout this call.
    check(unsafe { TerminateJobObject(job.as_raw_handle(), code) })
}

fn job_accounting(job: BorrowedHandle<'_>) -> io::Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION> {
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    query_job(job, JobObjectBasicAccountingInformation, &mut info)?;
    Ok(info)
}

pub(super) fn member_count(job: BorrowedHandle<'_>) -> io::Result<u32> {
    Ok(job_accounting(job)?.ActiveProcesses)
}

const PID_LIST_HEADER: usize =
    mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList) / mem::size_of::<usize>();

#[derive(Default)]
struct JobPidList(Vec<usize>);

impl JobPidList {
    fn read(
        &mut self,
        active: u32,
        deadline: Instant,
        mut query: impl FnMut(&mut [usize]) -> io::Result<(usize, usize)>,
        now: impl Fn() -> Instant,
    ) -> io::Result<&[usize]> {
        let mut capacity = (active as usize).max(1);
        let mut grew = false;
        loop {
            let slots = PID_LIST_HEADER
                .checked_add(capacity)
                .ok_or(io::ErrorKind::InvalidData)?;
            if self.0.len() < slots {
                self.0
                    .try_reserve_exact(slots - self.0.len())
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                self.0.resize(slots, 0);
            }
            let (assigned, listed) = query(&mut self.0)?;
            if listed > self.0.len() - PID_LIST_HEADER || listed > assigned {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if assigned == listed {
                return Ok(&self.0[PID_LIST_HEADER..][..listed]);
            }
            if assigned <= self.0.len() - PID_LIST_HEADER {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if grew && now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "job process list is still growing",
                ));
            }
            grew = true;
            capacity = assigned;
        }
    }
}

#[allow(unsafe_code)]
fn query_job_pids(job: BorrowedHandle<'_>, buffer: &mut [usize]) -> io::Result<(usize, usize)> {
    let len = u32::try_from(mem::size_of_val(buffer)).map_err(|_| io::ErrorKind::InvalidData)?;
    buffer[..PID_LIST_HEADER].fill(0);
    // SAFETY: The aligned buffer holds the header and at least one PID. Win32
    // fills the header even when its size is insufficient for all of the PIDs.
    let result = check(unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicProcessIdList,
            buffer.as_mut_ptr().cast(),
            len,
            null_mut(),
        )
    });
    // SAFETY: Only read the two header fields from the aligned, initialized buffer.
    let header = unsafe { &*buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
    let assigned = header.NumberOfAssignedProcesses as usize;
    let listed = header.NumberOfProcessIdsInList as usize;
    if let Err(error) = result
        && (error.raw_os_error() != Some(ERROR_MORE_DATA as i32) || assigned <= listed)
    {
        return Err(error);
    }
    Ok((assigned, listed))
}

#[allow(unsafe_code)]
fn open_job_member(
    pid: u32,
    job: BorrowedHandle<'_>,
) -> io::Result<(ProcessIdentity, OwnedHandle)> {
    // SAFETY: The borrowed job stays open and we own the returned process handle.
    let process =
        owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) })?;
    verify_membership(process.as_handle(), job)?;
    Ok((ProcessIdentity::read(process.as_handle())?, process))
}

// SystemProcessInformation has the same documented prefix on both MSVC
// targets. Its variable-length thread records need not be decoded.
#[repr(C)]
struct SystemProcessEntry {
    next: u32,
    _reserved: [u8; 52],
    _image: UNICODE_STRING,
    _priority: i32,
    pid: usize,
}

#[allow(unsafe_code)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: i32, data: *mut c_void, len: u32, used: *mut u32) -> i32;
}

#[derive(Default)]
struct SystemPidList(Vec<usize>);

enum SystemListSize {
    Needed(usize),
    Written(usize),
}

impl SystemPidList {
    fn read(
        &mut self,
        deadline: Instant,
        mut query: impl FnMut(&mut [usize]) -> io::Result<SystemListSize>,
        now: impl Fn() -> Instant,
    ) -> io::Result<Vec<u32>> {
        loop {
            if now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match query(&mut self.0)? {
                SystemListSize::Needed(bytes) if bytes > mem::size_of_val(self.0.as_slice()) => {
                    let words = bytes.div_ceil(mem::size_of::<usize>());
                    self.0
                        .try_reserve_exact(words - self.0.len())
                        .map_err(|_| io::ErrorKind::OutOfMemory)?;
                    self.0.resize(words, 0);
                }
                SystemListSize::Written(bytes) => {
                    if now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    return parse_system_pids(&self.0, bytes);
                }
                SystemListSize::Needed(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

#[allow(unsafe_code)]
fn query_system_processes(buffer: &mut [usize]) -> io::Result<SystemListSize> {
    const SYSTEM_PROCESS_INFORMATION: i32 = 5;
    let len = u32::try_from(mem::size_of_val(buffer)).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut used = 0;
    let data = if buffer.is_empty() {
        null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    // SAFETY: data is either null for the size probe or points into an aligned
    // writable buffer of len bytes. The returned size is checked before use.
    let status =
        unsafe { NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, data, len, &mut used) };
    if status == STATUS_INFO_LENGTH_MISMATCH {
        Ok(SystemListSize::Needed(used as usize))
    } else if status >= 0 {
        Ok(SystemListSize::Written(used as usize))
    } else {
        // SAFETY: the conversion accepts any NTSTATUS value.
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ))
    }
}

#[allow(unsafe_code)]
fn parse_system_pids(buffer: &[usize], bytes: usize) -> io::Result<Vec<u32>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if bytes > mem::size_of_val(buffer) {
        return Err(invalid());
    }
    let mut pids = Vec::new();
    let mut offset = 0;
    loop {
        if bytes - offset < mem::size_of::<SystemProcessEntry>() {
            return Err(invalid());
        }
        // SAFETY: bounds were checked for the fixed prefix. It contains only
        // integers and raw pointers, and no embedded pointer is dereferenced.
        let entry = unsafe {
            buffer
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<SystemProcessEntry>()
                .read_unaligned()
        };
        let pid = u32::try_from(entry.pid).map_err(|_| invalid())?;
        if pid != 0 {
            pids.try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            pids.push(pid);
        }
        let next = entry.next as usize;
        if next == 0 {
            return Ok(pids);
        }
        if next < mem::size_of::<SystemProcessEntry>() || next > bytes - offset {
            return Err(invalid());
        }
        offset += next;
    }
}

enum SystemProcess<H> {
    Member(ProcessIdentity, H),
    Unrelated,
    Gone,
    AccessDenied(io::Error),
}

#[allow(unsafe_code)]
fn probe_system_process(
    pid: u32,
    job: BorrowedHandle<'_>,
) -> io::Result<SystemProcess<OwnedHandle>> {
    // SAFETY: the PID is from the process list. A successful call transfers a handle.
    let process = match owned(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid)
    }) {
        Ok(process) => process,
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {
            return Ok(SystemProcess::Gone);
        }
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            return Ok(SystemProcess::AccessDenied(error));
        }
        Err(error) => return Err(error),
    };
    if is_job_member(process.as_handle(), job)? {
        Ok(SystemProcess::Member(
            ProcessIdentity::read(process.as_handle())?,
            process,
        ))
    } else {
        Ok(SystemProcess::Unrelated)
    }
}

#[repr(C)]
struct WtsProcessInfo {
    _session: u32,
    pid: u32,
    _name: *const u16,
    user: PSID,
}

// The job scan is the only consumer of these declarations.
#[allow(unsafe_code)]
#[link(name = "wtsapi32")]
unsafe extern "system" {
    fn WTSEnumerateProcessesW(
        server: HANDLE,
        reserved: u32,
        version: u32,
        records: *mut *mut WtsProcessInfo,
        count: *mut u32,
    ) -> i32;
    fn WTSFreeMemory(buffer: *mut c_void);
}

struct WtsProcesses(*mut WtsProcessInfo);

impl Drop for WtsProcesses {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the allocation returned by WTS.
        unsafe { WTSFreeMemory(self.0.cast()) };
    }
}

enum WtsOwner {
    Foreign,
    Redacted,
}

#[allow(unsafe_code)]
fn wts_process_owners() -> io::Result<HashMap<u32, WtsOwner>> {
    let mut records = null_mut();
    let mut count = 0;
    // SAFETY: null selects the local server. The two output slots are writable.
    check(unsafe { WTSEnumerateProcessesW(null_mut(), 0, 1, &mut records, &mut count) })?;
    let records = WtsProcesses(records);
    if records.0.is_null() || count == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: WTS returned count initialized records for this allocation.
    let entries = unsafe { std::slice::from_raw_parts(records.0, count as usize) };
    with_owner_security(READ_CONTROL, |attrs| {
        let (mut owner, mut defaulted) = (null_mut(), 0);
        // SAFETY: attrs provides a live descriptor with one validated owner SID.
        check(unsafe {
            GetSecurityDescriptorOwner(attrs.lpSecurityDescriptor, &mut owner, &mut defaulted)
        })?;
        let is_ours = |sid: PSID| {
            // SAFETY: a non-null SID points into a live WTS allocation.
            !sid.is_null() && unsafe { IsValidSid(sid) != 0 && EqualSid(sid, owner) != 0 }
        };
        // The local WTS list can redact the SID for another user under a
        // standard account. Require that it identifies our own process.
        if !entries
            .iter()
            .any(|entry| entry.pid == std::process::id() && is_ours(entry.user))
        {
            return Err(io::Error::other(
                "local process owner list does not identify this user",
            ));
        }
        let mut owners = HashMap::new();
        for entry in entries {
            let owner = if entry.user.is_null() {
                WtsOwner::Redacted
            // SAFETY: the SID belongs to the live WTS allocation.
            } else if unsafe { IsValidSid(entry.user) } != 0 && !is_ours(entry.user) {
                WtsOwner::Foreign
            } else {
                continue;
            };
            owners
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            owners.insert(entry.pid, owner);
        }
        Ok(owners)
    })
}

#[allow(unsafe_code)]
fn denied_process_is_unrelated(
    pid: u32,
    job: BorrowedHandle<'_>,
    wts_owners: &mut Option<HashMap<u32, WtsOwner>>,
    deadline: Instant,
) -> io::Result<bool> {
    // The full open may fail on SYNCHRONIZE alone. A query-only handle is
    // enough to rule out membership, and pins the PID through the check.
    // SAFETY: these are fresh process handles for the listed PID.
    match owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }) {
        Ok(process) => return is_job_member(process.as_handle(), job).map(|member| !member),
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {
            return Ok(true);
        }
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {}
        Err(error) => return Err(error),
    }
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if wts_owners.is_none() {
        *wts_owners = Some(wts_process_owners()?);
    }
    match wts_owners.as_ref().and_then(|ids| ids.get(&pid)) {
        Some(WtsOwner::Foreign) => Ok(true),
        Some(WtsOwner::Redacted) => {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Local WTS leaves other users' SIDs out of a restricted view.
            // A readable process-object owner that matches us keeps a
            // redacted entry ambiguous. A process that also hides its owner
            // looks like any foreign one. Job members never do that, and
            // waiting for it would let such a process block every restart.
            match owned(unsafe { OpenProcess(READ_CONTROL, 0, pid) }) {
                Ok(process) => has_current_process_owner(process.as_handle()).map(|ours| !ours),
                Err(error) if matches!(error.raw_os_error(), Some(code) if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_INVALID_PARAMETER as i32) => {
                    Ok(true)
                }
                Err(error) => Err(error),
            }
        }
        None => Ok(false),
    }
}

#[allow(unsafe_code)]
fn has_current_process_owner(process: BorrowedHandle<'_>) -> io::Result<bool> {
    with_owner_security(READ_CONTROL, |attrs| {
        let (mut expected, mut defaulted) = (null_mut(), 0);
        let (mut owner, mut descriptor) = (null_mut(), null_mut());
        // SAFETY: the handles and descriptor stay live and the output slots are writable.
        unsafe {
            check(GetSecurityDescriptorOwner(
                attrs.lpSecurityDescriptor,
                &mut expected,
                &mut defaulted,
            ))?;
            let status = GetSecurityInfo(
                process.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let matches = !owner.is_null() && EqualSid(expected, owner) != 0;
            LocalFree(descriptor);
            Ok(matches)
        }
    })
}

#[allow(unsafe_code)]
pub(super) fn is_signaled(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    // SAFETY: The caller keeps the handle live throughout this zero-time wait.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

#[derive(Clone, Copy, Debug)]
enum MemberSource {
    Launch,
    JobPidList,
    SystemProcessList,
}

struct Member<H> {
    identity: ProcessIdentity,
    handle: H,
    source: MemberSource,
    image: Option<OsString>,
    termination_requested: bool,
}

impl<H> Member<H> {
    fn new(identity: ProcessIdentity, handle: H, source: MemberSource) -> Self {
        Self {
            identity,
            handle,
            source,
            image: None,
            termination_requested: false,
        }
    }
}

impl Member<OwnedHandle> {
    #[allow(unsafe_code)]
    fn terminate(&mut self, code: u32) -> io::Result<()> {
        if self.termination_requested {
            return Ok(());
        }
        if self.image.is_none() {
            self.image = process_image_name(self.handle.as_handle()).ok();
        }
        let opened;
        let process = match self.source {
            MemberSource::Launch => self.handle.as_handle(),
            _ => {
                // SAFETY: the witness remains open and this call returns a
                // private handle. Check the identity before using its rights.
                opened = owned(unsafe {
                    OpenProcess(
                        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                        0,
                        self.identity.pid,
                    )
                })?;
                if !self.identity.matches(opened.as_handle())? {
                    return Err(io::Error::other("job member identity changed"));
                }
                opened.as_handle()
            }
        };
        // SAFETY: the termination handle refers to the same process as the
        // witness, which was verified against this job before retention.
        check(unsafe { TerminateProcess(process.as_raw_handle(), code) })?;
        self.termination_requested = true;
        Ok(())
    }
}

struct MemberHandles<H> {
    // Drop each signaled handle and retain its stable identity for accounting.
    pending: HashMap<u32, Member<H>>,
    finished: HashSet<ProcessIdentity>,
    idle_scan: bool,
}

impl<H> Default for MemberHandles<H> {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            finished: HashSet::new(),
            idle_scan: false,
        }
    }
}

impl<H> MemberHandles<H> {
    fn collect(
        &mut self,
        ids: &[usize],
        mut open: impl FnMut(u32) -> io::Result<(ProcessIdentity, H)>,
    ) -> io::Result<()> {
        let mut failure = None;
        for &id in ids {
            let pid = u32::try_from(id).map_err(|_| io::ErrorKind::InvalidData)?;
            if !self.pending.contains_key(&pid) {
                self.pending
                    .try_reserve(1)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                match open(pid) {
                    Ok((identity, handle)) => {
                        self.pending
                            .insert(pid, Member::new(identity, handle, MemberSource::JobPidList));
                    }
                    Err(error) => {
                        failure.get_or_insert_with(|| {
                            io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!("cannot verify job member PID {pid}: {error}"),
                            )
                        });
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn reap(&mut self, signaled: impl FnMut(&H) -> io::Result<bool>) -> io::Result<()> {
        self.reap_with(signaled, history_fits)
    }

    fn reap_with(
        &mut self,
        mut signaled: impl FnMut(&H) -> io::Result<bool>,
        mut can_grow: impl FnMut(usize) -> bool,
    ) -> io::Result<()> {
        let mut failure = None;
        let Self {
            pending,
            finished,
            idle_scan,
        } = self;
        pending.retain(|_, member| match signaled(&member.handle) {
            Ok(true) => {
                if !*idle_scan {
                    if finished.len() == finished.capacity()
                        && (!can_grow(finished.capacity()) || finished.try_reserve(1).is_err())
                    {
                        *idle_scan = true;
                        *finished = HashSet::new();
                    } else {
                        finished.insert(member.identity);
                    }
                }
                false
            }
            Ok(false) => true,
            Err(error) => {
                failure.get_or_insert(error);
                true
            }
        });
        failure.map_or(Ok(()), Err)
    }

    fn scan_system(
        &mut self,
        ids: &[u32],
        deadline: Instant,
        now: impl Fn() -> Instant,
        mut probe: impl FnMut(u32) -> io::Result<SystemProcess<H>>,
        mut unrelated: impl FnMut(u32) -> io::Result<bool>,
        mut signaled: impl FnMut(&H) -> io::Result<bool>,
    ) -> io::Result<()> {
        let mut failure = None;
        for &pid in ids {
            if now() >= deadline {
                return Err(failure.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
            }
            if self.pending.contains_key(&pid) {
                continue;
            }
            self.pending
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            match probe(pid)? {
                SystemProcess::Member(identity, handle) => {
                    if now() >= deadline {
                        self.pending.insert(
                            pid,
                            Member::new(identity, handle, MemberSource::SystemProcessList),
                        );
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let waited = signaled(&handle);
                    if !matches!(waited, Ok(true)) {
                        self.pending.insert(
                            pid,
                            Member::new(identity, handle, MemberSource::SystemProcessList),
                        );
                    }
                    waited?;
                }
                SystemProcess::Unrelated | SystemProcess::Gone => {}
                SystemProcess::AccessDenied(error) => {
                    if now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    if !unrelated(pid)? {
                        failure.get_or_insert_with(|| {
                            io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!(
                                    "cannot verify system process PID {pid} for the job: {error}"
                                ),
                            )
                        });
                    }
                }
            }
        }
        if now() > deadline {
            return Err(failure.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
        }
        failure.map_or(Ok(()), Err)
    }
}

// Keep optional history within the live memory supply and within the
// observer's current private charge. Reserve space for both tables during
// growth. A refusal retires just the history and selects the idle scan.
fn history_fits(capacity: usize) -> bool {
    use super::capacity::{current_process_usage, memory_headroom};
    let next = capacity
        .max(1)
        .saturating_mul(4)
        .saturating_mul(mem::size_of::<ProcessIdentity>() + mem::size_of::<usize>())
        as u64;
    matches!((current_process_usage(), memory_headroom()), (Ok(process), Ok(memory))
        if next <= process.private_commit_bytes
            .min(memory.physical).min(memory.commit).min(memory.address_space))
}

#[derive(Default)]
pub(super) struct JobMembers {
    handles: MemberHandles<OwnedHandle>,
    launched: Option<ProcessIdentity>,
    pids: JobPidList,
    system_pids: SystemPidList,
    recovered_total: Option<u32>,
}

impl JobMembers {
    pub(super) fn wait_for_pending_exit(&self) -> io::Result<()> {
        for member in self.handles.pending.values() {
            // This waits on each retained object rather than retrying sampling
            // after the keeper's cleanup window has expired.
            let handle = member.handle.as_handle();
            #[allow(unsafe_code)]
            // SAFETY: the retained process object is owned by this observer.
            let result = unsafe { WaitForSingleObject(handle.as_raw_handle(), u32::MAX) };
            if result != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub(super) fn describe_wait_error(&self, error: io::Error) -> io::Error {
        use fmt::Write as _;
        if !matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) || self.handles.pending.is_empty()
        {
            return error;
        }
        let mut message = error.to_string();
        let mut pending = Vec::new();
        if pending
            .try_reserve_exact(self.handles.pending.len())
            .is_err()
        {
            return error;
        }
        pending.extend(self.handles.pending.values());
        pending.sort_unstable_by_key(|member| member.identity.pid);
        for member in pending {
            let identity = member.identity;
            let launched = match self.launched {
                Some(launched) if launched == identity => "yes",
                Some(_) => "no",
                None => "unknown",
            };
            let image = member.image.clone().unwrap_or_else(|| {
                process_image_name(member.handle.as_handle())
                    .unwrap_or_else(|error| format!("<unavailable: {error}>").into())
            });
            let source = member.source;
            write!(
                message,
                "; PID {} image={image:?} creation_time_filetime={} launched_child={launched} observed_by={source:?}",
                identity.pid, identity.created
            )
            .expect("write to string");
        }
        io::Error::new(error.kind(), message)
    }

    pub(super) fn sample(
        &mut self,
        job: BorrowedHandle<'_>,
        deadline: Instant,
    ) -> io::Result<JobStatus> {
        let mut status = self.observe(job, deadline)?;
        if status.active != 0
            || (status.observed == status.total as usize && status.observation_error.is_none())
            || status.is_empty()
        {
            return Ok(status);
        }
        let result = self.scan_system(job, deadline);
        match result {
            Ok(()) => {
                // Enrollment is restricted to this generation's owning user.
                // Recheck accounting before accepting the completed scan.
                if Instant::now() > deadline {
                    return Ok(status);
                }
                let info = job_accounting(job)?;
                if Instant::now() > deadline {
                    return Ok(status);
                }
                self.update_status_handles(&mut status);
                if info.ActiveProcesses == 0 && info.TotalProcesses == status.total {
                    status.observation_error = None;
                    if self.handles.pending.is_empty() {
                        self.recovered_total = Some(status.total);
                        status.recovered = true;
                    }
                } else {
                    status.active = info.ActiveProcesses;
                    status.total = info.TotalProcesses;
                    status.observation_error = Some(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "job membership changed during the system process scan",
                    ));
                    self.update_status_handles(&mut status);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                self.update_status_handles(&mut status);
            }
            Err(error) => {
                self.update_status_handles(&mut status);
                status.observation_error = Some(io::Error::new(io::ErrorKind::WouldBlock, error));
            }
        }
        Ok(status)
    }

    fn observe(&mut self, job: BorrowedHandle<'_>, deadline: Instant) -> io::Result<JobStatus> {
        let active = member_count(job)?;
        let observed = self
            .pids
            .read(
                active,
                deadline,
                |buf| query_job_pids(job, buf),
                Instant::now,
            )
            .and_then(|ids| self.handles.collect(ids, |pid| open_job_member(pid, job)));
        self.handles
            .reap(|handle| is_signaled(handle.as_handle()))?;
        let info = job_accounting(job)?;
        let mut status = JobStatus {
            active: info.ActiveProcesses,
            total: info.TotalProcesses,
            recovered: self.recovered_total == Some(info.TotalProcesses),
            observation_error: observed.err(),
            ..JobStatus::default()
        };
        self.update_status_handles(&mut status);
        Ok(status)
    }

    fn scan_system(&mut self, job: BorrowedHandle<'_>, deadline: Instant) -> io::Result<()> {
        let ids = self
            .system_pids
            .read(deadline, query_system_processes, Instant::now)?;
        let mut wts_owners = None;
        self.handles.scan_system(
            &ids,
            deadline,
            Instant::now,
            |pid| probe_system_process(pid, job),
            |pid| denied_process_is_unrelated(pid, job, &mut wts_owners, deadline),
            |handle| is_signaled(handle.as_handle()),
        )
    }

    fn update_status_handles(&self, status: &mut JobStatus) {
        status.closing = self
            .handles
            .pending
            .len()
            .saturating_sub(status.active as usize);
        status.observed = self.handles.pending.len() + self.handles.finished.len();
    }
}

#[allow(unsafe_code)]
fn process_image_name(process: BorrowedHandle<'_>) -> io::Result<OsString> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(MAX_COMMAND)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    buffer.resize(MAX_COMMAND, 0);
    let mut len = buffer.len() as u32;
    // SAFETY: the process is pinned by the caller and the buffer is writable.
    check(unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut len)
    })?;
    let path = OsString::from_wide(&buffer[..len as usize]);
    Ok(Path::new(&path).file_name().unwrap_or(&path).to_owned())
}

#[derive(Default)]
pub(super) struct JobStatus {
    pub(super) active: u32,
    total: u32,
    closing: usize,
    observed: usize,
    recovered: bool,
    observation_error: Option<io::Error>,
}

impl JobStatus {
    pub(super) fn has_observed_member(&self) -> bool {
        self.observed != 0
    }

    pub(super) fn is_empty(&self) -> bool {
        self.active == 0
            && self.closing == 0
            && (self.recovered || self.observed == self.total as usize)
            && self.observation_error.is_none()
    }

    fn refusal(&self, kind: io::ErrorKind, subject: &str) -> io::Error {
        use fmt::Write as _;
        let mut message = format!("{subject} has {} remaining processes", self.active);
        if self.closing != 0 {
            write!(message, ", at least {} still closing", self.closing).expect("write to string");
        }
        if self.active == 0 && self.observed != self.total as usize {
            write!(
                message,
                ", observed {} of {} accounted processes",
                self.observed, self.total
            )
            .expect("write to string");
        }
        let kind = if let Some(error) = &self.observation_error {
            write!(message, " ({error})").expect("write to string");
            error.kind()
        } else {
            kind
        };
        io::Error::new(kind, message)
    }
}

/// A named completion event is tied to a single job generation. Only a
/// complete membership check may signal it, after the initial enrollment.
pub(super) fn sample_job(
    members: &mut JobMembers,
    job: BorrowedHandle<'_>,
    finished: Option<&Cancellation>,
    deadline: Instant,
    terminate: Option<u32>,
) -> io::Result<JobStatus> {
    let receipt = finished
        .map(|event| is_signaled(event.as_handle()))
        .transpose()?
        .unwrap_or(false);
    if receipt {
        // A peer can establish coverage of members we missed, but it
        // cannot discard process objects this observer is still waiting on.
        members
            .handles
            .reap(|handle| is_signaled(handle.as_handle()))?;
    }
    if receipt && members.handles.pending.is_empty() && member_count(job)? == 0 {
        return Ok(JobStatus::default());
    }
    let mut status = members.sample(job, deadline)?;
    if let Some(code) = terminate {
        let pending = &mut members.handles.pending;
        let mut need_job =
            status.observation_error.is_some() || pending.len() < status.active as usize;
        // Stop the launched process first to cut off its creation of new
        // members. Keep collecting and stopping descendants on every poll.
        // Whole-job termination can remove PIDs before their handles signal.
        let launched = members.launched.map(|identity| identity.pid);
        if let Some(member) = launched.and_then(|pid| pending.get_mut(&pid)) {
            need_job |= member.terminate(code).is_err()
                && !matches!(is_signaled(member.handle.as_handle()), Ok(true));
        }
        for member in pending
            .values_mut()
            .filter(|member| Some(member.identity.pid) != launched)
        {
            need_job |= member.terminate(code).is_err()
                && !matches!(is_signaled(member.handle.as_handle()), Ok(true));
        }
        if status.active != 0 && need_job {
            terminate_job(job, code)
                .map_err(|error| CleanupStage::TerminateJob.error(error).into_io())?;
        }
    }
    if status.is_empty() && finished.is_some() && !receipt {
        status.observation_error = Some(io::Error::new(
            io::ErrorKind::WouldBlock,
            "job fence is waiting for the keeper's cleanup receipt",
        ));
    }
    Ok(status)
}

pub(super) fn wait_for_job(
    deadline: Instant,
    subject: &str,
    kind: io::ErrorKind,
    mut sample: impl FnMut() -> io::Result<JobStatus>,
    now: impl Fn() -> Instant,
    mut pause: impl FnMut(Duration) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        let status = sample()?;
        let Some(delay) = job_wait_delay(status.is_empty(), now(), deadline) else {
            return Ok(());
        };
        pause(delay)?;
        if delay.is_zero() || now() > deadline {
            return Err(status.refusal(kind, subject));
        }
    }
}

const JOB_MEMORY_FLAGS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;

#[allow(unsafe_code)]
fn new_job(bytes: usize) -> io::Result<OwnedHandle> {
    // SAFETY: null name and attributes request a private, noninheritable handle.
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    configure_job_memory(job.as_handle(), bytes)?;
    Ok(job)
}

/// Windows keeps a job's memory limit in whole pages and drops the rest.
/// Round down here so the limit read back is the one that was set, and it
/// never exceeds the reservation.
fn enforceable_job_bytes(bytes: usize, page: usize) -> Option<usize> {
    bytes
        .checked_div(page)
        .filter(|pages| *pages != 0)
        .map(|pages| pages * page)
}

#[allow(unsafe_code)]
fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: the output has the required layout and the call cannot fail.
    unsafe { GetSystemInfo(&mut info) };
    info.dwPageSize as usize
}

fn configure_job_memory(job: BorrowedHandle<'_>, bytes: usize) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        JobMemoryLimit: bytes,
        ..Default::default()
    };
    limits.BasicLimitInformation.LimitFlags = JOB_MEMORY_FLAGS;
    set_job(job, JobObjectExtendedLimitInformation, &[limits])
}

fn configure_job_cpu(job: BorrowedHandle<'_>, cpu: &JobCpu) -> io::Result<()> {
    let mut affinity = Vec::new();
    affinity
        .try_reserve_exact(cpu.groups.len())
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    for group in &cpu.groups {
        affinity.push(GROUP_AFFINITY {
            Mask: usize::try_from(group.mask).map_err(|_| io::ErrorKind::InvalidData)?,
            Group: group.number,
            Reserved: [0; 3],
        });
    }
    set_job(job, JobObjectGroupInformationEx, &affinity)
}

fn verify_job_limits(job: BorrowedHandle<'_>, bytes: usize, cpu: &JobCpu) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    query_job(job, JobObjectExtendedLimitInformation, &mut limits)?;
    let flags = limits.BasicLimitInformation.LimitFlags;
    // Windows can report the processor group placement in these flags too.
    // Check the actual group masks and the absence of a CPU rate through
    // job_cpu below.
    if flags & !JOB_OBJECT_LIMIT_AFFINITY != JOB_MEMORY_FLAGS || limits.JobMemoryLimit != bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "job memory read-back: expected {bytes} bytes and flags {JOB_MEMORY_FLAGS:#x} with optional affinity, got {} bytes and flags {flags:#x}",
                limits.JobMemoryLimit
            ),
        ));
    }
    let mut observed = job_cpu(job)?;
    observed.groups.retain(|group| group.mask != 0);
    observed.groups.sort_unstable_by_key(|group| group.number);
    if &observed != cpu {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("job CPU read-back: expected {cpu:?}, got {observed:?}"),
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn set_job<T>(job: BorrowedHandle<'_>, class: JOBOBJECTINFOCLASS, input: &[T]) -> io::Result<()> {
    let size = u32::try_from(mem::size_of_val(input)).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the borrowed handle stays live, and each call supplies the ABI
    // structure or array matching the class. The input stays live for the call.
    check(unsafe {
        SetInformationJobObject(job.as_raw_handle(), class, input.as_ptr().cast(), size)
    })
}

#[allow(unsafe_code)]
fn query_job<T>(
    job: BorrowedHandle<'_>,
    class: JOBOBJECTINFOCLASS,
    output: &mut T,
) -> io::Result<()> {
    let len = mem::size_of_val(output) as u32;
    let mut written = 0;
    // SAFETY: the borrowed job stays live; callers pair the class with the
    // correctly sized and aligned writable output. Both outputs outlive the call.
    check(unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            class,
            (output as *mut T).cast(),
            len,
            &mut written,
        )
    })?;
    if written != len {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

// The allocation stays aligned and the referenced values have longer lifetimes
// than the list. Delete the initialized list before releasing its backing store.
struct Attributes<'a> {
    _buffer: Vec<u128>,
    pointer: LPPROC_THREAD_ATTRIBUTE_LIST,
    _values: std::marker::PhantomData<&'a ()>,
}

impl<'a> Attributes<'a> {
    #[allow(unsafe_code)]
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: a null list requests sizing and bytes is a writable output.
        let result = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes) };
        let error = io::Error::last_os_error();
        if result != 0
            || bytes == 0
            || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        {
            return Err(error);
        }
        let mut buffer = vec![0u128; bytes.div_ceil(mem::size_of::<u128>())];
        let pointer = buffer.as_mut_ptr().cast();
        // SAFETY: buffer is aligned and at least bytes long, and bytes stays writable.
        unsafe {
            check(InitializeProcThreadAttributeList(
                pointer, count, 0, &mut bytes,
            ))?
        };
        Ok(Self {
            _buffer: buffer,
            pointer,
            _values: std::marker::PhantomData,
        })
    }

    #[allow(unsafe_code)]
    fn set(&mut self, kind: u32, value: &'a [HANDLE]) -> io::Result<()> {
        // SAFETY: the launch owns the handles and their array through list deletion.
        unsafe {
            check(UpdateProcThreadAttribute(
                self.pointer,
                0,
                kind as usize,
                value.as_ptr().cast::<c_void>(),
                mem::size_of_val(value),
                null_mut(),
                null_mut(),
            ))
        }
    }

    #[allow(unsafe_code)]
    fn set_pseudoconsole(&mut self, console: &'a Pseudoconsole) -> io::Result<()> {
        // SAFETY: the console owner keeps the directly passed HPCON live through list deletion.
        unsafe {
            check(UpdateProcThreadAttribute(
                self.pointer,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console.raw() as *const c_void,
                mem::size_of_val(&console.raw()),
                null_mut(),
                null_mut(),
            ))
        }
    }
}

#[allow(unsafe_code)]
impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: the list is initialized and its backing buffer is still live.
        unsafe { DeleteProcThreadAttributeList(self.pointer) };
    }
}

/// A noninheritable, manual-reset, one-shot cancellation event.
pub struct Cancellation(OwnedHandle);

impl Cancellation {
    pub(super) fn from_handle(handle: OwnedHandle) -> Self {
        Self(handle)
    }

    #[allow(unsafe_code)]
    pub fn new() -> io::Result<Self> {
        // SAFETY: unnamed manual-reset event, initially unsignaled.
        owned(unsafe { CreateEventW(null(), 1, 0, null()) }).map(Self)
    }

    #[allow(unsafe_code)]
    pub fn cancel(&self) -> io::Result<()> {
        // SAFETY: self owns the event and keeps it open through the call.
        unsafe { check(SetEvent(self.0.as_raw_handle())) }
    }
}

impl AsHandle for Cancellation {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

static CONSOLE_CANCEL: OnceLock<Cancellation> = OnceLock::new();
static CONSOLE_INSTALL: Mutex<bool> = Mutex::new(false);

/// Install the process-lifetime Ctrl+C/Ctrl+Break bridge after console attachment.
/// The callback only signals the event. The supervisor owns all shutdown work.
#[allow(unsafe_code)]
pub fn install_console_cancel() -> io::Result<&'static Cancellation> {
    let mut installed = CONSOLE_INSTALL
        .lock()
        .map_err(|_| io::Error::other("console handler lock poisoned"))?;
    if CONSOLE_CANCEL.get().is_none() {
        let _ = CONSOLE_CANCEL.set(Cancellation::new()?);
    }
    if !*installed {
        // SAFETY: the callback and its event remain available through process exit.
        unsafe { check(SetConsoleCtrlHandler(Some(console_control), 1))? };
        *installed = true;
    }
    Ok(CONSOLE_CANCEL.get().expect("installed cancellation event"))
}

#[allow(unsafe_code)]
unsafe extern "system" fn console_control(kind: u32) -> i32 {
    if matches!(kind, CTRL_C_EVENT | CTRL_BREAK_EVENT)
        && let Some(cancel) = CONSOLE_CANCEL.get()
    {
        // SAFETY: process-lifetime event; no allocation or blocking in the handler.
        return unsafe { SetEvent(cancel.0.as_raw_handle()) };
    }
    0
}

fn wait_millis(duration: Duration) -> u32 {
    // Round up sub-millisecond waits and never pass the INFINITE sentinel.
    duration
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(INFINITE - 1)) as u32
}

pub(super) fn wait_ready(
    handle: BorrowedHandle<'_>,
    deadline: Instant,
    cancel: Option<&Cancellation>,
) -> io::Result<()> {
    wait_ready_or(handle, deadline, cancel.map(AsHandle::as_handle))
}

#[allow(unsafe_code)]
fn wait_ready_or(
    handle: BorrowedHandle<'_>,
    deadline: Instant,
    cancel: Option<BorrowedHandle<'_>>,
) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let millis = wait_millis(remaining);
        let object = handle.as_raw_handle();
        // SAFETY: both handles remain open throughout the wait; cancellation is
        // first so it wins if both objects are signaled.
        let (result, object_index) = unsafe {
            match cancel {
                Some(cancel) => (
                    WaitForMultipleObjects(2, [cancel.as_raw_handle(), object].as_ptr(), 0, millis),
                    WAIT_OBJECT_0 + 1,
                ),
                None => (WaitForSingleObject(object, millis), WAIT_OBJECT_0),
            }
        };
        match result {
            n if n == object_index => return Ok(()),
            WAIT_OBJECT_0 => return Err(io::ErrorKind::Interrupted.into()),
            WAIT_TIMEOUT if Instant::now() >= deadline => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            WAIT_TIMEOUT => {}
            _ => return Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_ACTIVE_PROCESS;

    #[test]
    fn win_job_fence_wait_across_last_member_exit() {
        let start = Instant::now();
        let tick = Duration::from_nanos(1);
        let deadline = start + 10 * tick;
        for (exit, succeeds) in [
            (deadline - tick, true),
            (deadline, true),
            (deadline + tick, false),
        ] {
            let now = Cell::new(start);
            let result = wait_for_job(
                deadline,
                "job fence",
                io::ErrorKind::WouldBlock,
                || {
                    let active = u32::from(now.get() < exit);
                    Ok(JobStatus {
                        active,
                        total: 1,
                        observed: 1,
                        ..JobStatus::default()
                    })
                },
                || now.get(),
                |delay| {
                    now.set(now.get() + delay);
                    Ok(())
                },
            );
            if succeeds {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                assert!(error.to_string().contains("1 remaining"));
            }
            assert_eq!(now.get(), deadline);
        }
    }

    #[test]
    fn win_job_fence_zero_count_waits_for_process_signaling() {
        let start = Instant::now();
        let tick = Duration::from_nanos(1);
        let deadline = start + 10 * tick;
        for (exit, succeeds) in [
            (deadline - tick, true),
            (deadline, true),
            (deadline + tick, false),
        ] {
            let now = Cell::new(start);
            let mut members = MemberHandles::default();
            let identity = ProcessIdentity {
                pid: 24,
                created: 1,
            };
            members.collect(&[24], |_| Ok((identity, ()))).unwrap();
            let result = wait_for_job(
                deadline,
                "job fence",
                io::ErrorKind::WouldBlock,
                || {
                    members.reap_with(|()| Ok(now.get() >= exit), |_| true)?;
                    Ok(JobStatus {
                        total: 1,
                        closing: members.pending.len(),
                        observed: members.pending.len() + members.finished.len(),
                        ..JobStatus::default()
                    })
                },
                || now.get(),
                |delay| {
                    now.set(now.get() + delay);
                    Ok(())
                },
            );
            assert_eq!(now.get(), deadline);
            if succeeds {
                result.unwrap();
                assert!(members.pending.is_empty());
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                assert!(
                    error
                        .to_string()
                        .contains("0 remaining processes, at least 1 still closing")
                );
                assert_eq!(members.pending.len(), 1);
                members.reap_with(|()| Ok(true), |_| true).unwrap();
                assert!(members.pending.is_empty());
                assert_eq!(members.finished.len(), 1);
            }
        }
    }

    #[test]
    fn win_job_fence_history_fallback_keeps_live_handles() {
        let mut handles = MemberHandles::default();
        for pid in 1..=4 {
            let identity = ProcessIdentity {
                pid,
                created: u64::from(pid),
            };
            handles
                .collect(&[pid as usize], |_| Ok((identity, pid)))
                .unwrap();
        }
        handles.reap_with(|&pid| Ok(pid <= 3), |_| true).unwrap();
        while handles.finished.len() < handles.finished.capacity() {
            let identity = ProcessIdentity {
                pid: 3,
                created: handles.finished.len() as u64 + 20,
            };
            handles.finished.insert(identity);
        }
        let newer = ProcessIdentity {
            pid: 3,
            created: u64::MAX,
        };
        handles.collect(&[3], |_| Ok((newer, 3))).unwrap();
        handles.reap_with(|&pid| Ok(pid == 3), |_| false).unwrap();
        assert!(handles.idle_scan);
        assert_eq!(handles.finished.capacity(), 0);
        assert_eq!(handles.pending[&4].identity.pid, 4);
        handles
            .reap_with(|_| Ok(true), |_| panic!("the idle scan uses no history"))
            .unwrap();
        assert!(handles.pending.is_empty());
    }

    #[test]
    fn win_job_memory_limit_is_rounded_down_to_pages() {
        assert_eq!(enforceable_job_bytes(4095, 4096), None);
        assert_eq!(enforceable_job_bytes(4096, 4096), Some(4096));
        assert_eq!(enforceable_job_bytes(4097, 4096), Some(4096));
        assert_eq!(enforceable_job_bytes(1, 0), None);
        let page = page_size();
        for bytes in [64 * page - 1, 64 * page, 64 * page + 1, 65 * page - 1] {
            let enforced = enforceable_job_bytes(bytes, page).unwrap();
            let job = new_job(enforced).unwrap();
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            query_job(
                job.as_handle(),
                JobObjectExtendedLimitInformation,
                &mut limits,
            )
            .unwrap();
            assert_eq!(limits.JobMemoryLimit, enforced);
            assert!(enforced <= bytes && bytes - enforced < page);
        }
    }

    #[test]
    fn win_job_fence_grows_the_pid_list() {
        let now = Instant::now();
        let clock = Cell::new(now);
        let mut list = JobPidList::default();
        let mut capacities = Vec::new();
        let ids = list
            .read(
                1,
                now + Duration::from_nanos(3),
                |buffer| {
                    let pids = &mut buffer[PID_LIST_HEADER..];
                    capacities.push(pids.len());
                    let assigned = match pids.len() {
                        1 => 3,
                        3 | 129 => 129,
                        len => panic!("unexpected capacity {len}"),
                    };
                    let listed = assigned.min(pids.len());
                    for (index, pid) in pids[..listed].iter_mut().enumerate() {
                        *pid = 100 + index;
                    }
                    clock.set(clock.get() + Duration::from_nanos(1));
                    Ok((assigned, listed))
                },
                || clock.get(),
            )
            .unwrap();
        assert_eq!(capacities, [1, 3, 129]);
        assert_eq!(ids, &(100..229).collect::<Vec<_>>());
    }

    #[test]
    fn win_job_fence_refuses_a_pid_outside_the_job() {
        let job = new_job(64 * 1024 * 1024).unwrap();
        let pid = std::process::id();
        let mut members = MemberHandles::default();
        let error = members
            .collect(&[pid as usize], |pid| open_job_member(pid, job.as_handle()))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(
            error.to_string().contains("missing from its startup job"),
            "{error}"
        );
        assert!(members.pending.is_empty());
        assert!(members.finished.is_empty());
    }

    #[test]
    fn win_job_fence_refuses_an_unopenable_member() {
        let start = Instant::now();
        let mut members = MemberHandles::<()>::default();
        let result = wait_for_job(
            start,
            "job fence",
            io::ErrorKind::WouldBlock,
            || {
                let observation_error = members
                    .collect(&[24], |_| Err(io::ErrorKind::PermissionDenied.into()))
                    .err();
                Ok(JobStatus {
                    total: 1,
                    observation_error,
                    ..JobStatus::default()
                })
            },
            || start,
            |_| Ok(()),
        );
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(
            error
                .to_string()
                .contains("cannot verify job member PID 24")
        );
        assert!(members.pending.is_empty());
    }

    #[test]
    fn win_job_fence_refuses_when_a_member_was_missed_between_samples() {
        let start = Instant::now();
        let error = wait_for_job(
            start,
            "job fence",
            io::ErrorKind::WouldBlock,
            || {
                Ok(JobStatus {
                    total: 2,
                    observed: 1,
                    ..JobStatus::default()
                })
            },
            || start,
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(
            error
                .to_string()
                .contains("observed 1 of 2 accounted processes")
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn win_job_fence_grows_the_system_process_list() {
        let start = Instant::now();
        let tick = Duration::from_nanos(1);
        let entry_bytes = mem::size_of::<SystemProcessEntry>();
        let mut capacities = Vec::new();
        let pids = SystemPidList::default()
            .read(
                start + 5 * tick,
                |buffer| {
                    let bytes = mem::size_of_val(buffer);
                    capacities.push(bytes);
                    if bytes < entry_bytes * 3 {
                        return Ok(SystemListSize::Needed(bytes + entry_bytes));
                    }
                    for (index, pid) in [0, 24, 80].into_iter().enumerate() {
                        let entry = SystemProcessEntry {
                            next: if index == 2 { 0 } else { entry_bytes as u32 },
                            _reserved: [0; 52],
                            _image: UNICODE_STRING::default(),
                            _priority: 0,
                            pid,
                        };
                        // SAFETY: the aligned buffer holds all three entries.
                        unsafe {
                            buffer
                                .as_mut_ptr()
                                .cast::<SystemProcessEntry>()
                                .add(index)
                                .write(entry)
                        };
                    }
                    Ok(SystemListSize::Written(bytes))
                },
                || start,
            )
            .unwrap();
        assert_eq!(
            capacities,
            [0, entry_bytes, entry_bytes * 2, entry_bytes * 3]
        );
        assert_eq!(pids, [24, 80]);
    }

    #[test]
    fn win_job_fence_tracks_a_process_still_closing_in_the_system_list() {
        let now = Instant::now();
        let mut handles = MemberHandles::default();
        let member = ProcessIdentity {
            pid: 24,
            created: 1,
        };
        handles
            .scan_system(
                &[24, 80, 84],
                now + Duration::from_millis(1),
                || now,
                |pid| {
                    Ok(match pid {
                        24 => SystemProcess::Member(member, ()),
                        80 => SystemProcess::Gone,
                        _ => SystemProcess::Unrelated,
                    })
                },
                |_| panic!("no access denial"),
                |()| Ok(false),
            )
            .unwrap();
        assert_eq!(handles.pending.len(), 1);
        assert_eq!(handles.pending[&24].identity, member);
        handles.reap_with(|()| Ok(true), |_| true).unwrap();
        assert!(handles.pending.is_empty());
        assert_eq!(handles.finished, HashSet::from([member]));
    }

    #[test]
    fn win_job_fence_refuses_an_inaccessible_process_of_the_same_user() {
        let now = Instant::now();
        for foreign in [true, false] {
            let result = MemberHandles::<()>::default().scan_system(
                &[24],
                now + Duration::from_millis(1),
                || now,
                |_| {
                    Ok(SystemProcess::AccessDenied(
                        io::ErrorKind::PermissionDenied.into(),
                    ))
                },
                |_| Ok(foreign),
                |()| panic!("no process was opened"),
            );
            if foreign {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                assert!(
                    error
                        .to_string()
                        .contains("cannot verify system process PID 24")
                );
            }
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn win_job_fence_checks_owner_of_a_process_with_a_restrictive_dacl() {
        use windows_sys::Win32::Security::{
            ACL, ACL_REVISION, AddAccessAllowedAce, AddAccessDeniedAce,
            Authorization::SetSecurityInfo, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
            InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
            WinCreatorOwnerRightsSid,
        };
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_INFORMATION;

        let job = new_job(64 * 1024 * 1024).unwrap();
        let (process, primary) = start_short_job_member(job.as_handle()).unwrap();
        let pid = ProcessIdentity::read(process.as_handle()).unwrap().pid;
        let mut sid = [0_u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
        let mut sid_len = SECURITY_MAX_SID_SIZE;
        let mut acl = [0_u32; 24];
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: the SID and ACL storage are aligned and stay live for the calls.
        // The acquired process handle still permits cleanup after the DACL change.
        unsafe {
            check(CreateWellKnownSid(
                WinCreatorOwnerRightsSid,
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
            ))
            .unwrap();
            check(InitializeAcl(
                acl_ptr,
                mem::size_of_val(&acl) as u32,
                ACL_REVISION,
            ))
            .unwrap();
            check(AddAccessDeniedAce(
                acl_ptr,
                ACL_REVISION,
                PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                sid.as_mut_ptr().cast(),
            ))
            .unwrap();
            check(AddAccessAllowedAce(
                acl_ptr,
                ACL_REVISION,
                READ_CONTROL,
                sid.as_mut_ptr().cast(),
            ))
            .unwrap();
            assert_eq!(
                SetSecurityInfo(
                    process.as_raw_handle(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    acl_ptr,
                    null_mut(),
                ),
                0
            );
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        match probe_system_process(pid, job.as_handle()).unwrap() {
            SystemProcess::AccessDenied(_) => {
                let mut wts_owners = None;
                assert!(
                    !denied_process_is_unrelated(pid, job.as_handle(), &mut wts_owners, deadline)
                        .unwrap()
                );
            }
            // An administrator's debug privilege opens the process anyway.
            SystemProcess::Member(..) => println!("restrictive DACL bypassed by privilege"),
            SystemProcess::Unrelated | SystemProcess::Gone => panic!("lost a suspended member"),
        }
        resume_short_job_member(primary);
        wait_ready(process.as_handle(), deadline, None).unwrap();
    }

    #[test]
    fn win_job_fence_system_scan_respects_the_deadline() {
        let start = Instant::now();
        let tick = Duration::from_nanos(1);
        let deadline = start + 5 * tick;
        for finished_at in [deadline - tick, deadline, deadline + tick] {
            let now = Cell::new(start);
            let result = MemberHandles::<()>::default().scan_system(
                &[24],
                deadline,
                || now.get(),
                |_| {
                    now.set(finished_at);
                    Ok(SystemProcess::Gone)
                },
                |_| panic!("no access denial"),
                |()| panic!("no process was opened"),
            );
            if finished_at <= deadline {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
        }
        let result = SystemPidList::default().read(
            deadline,
            |_| panic!("no query can start at the deadline"),
            || deadline,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[allow(unsafe_code)]
    fn start_short_job_member(job: BorrowedHandle<'_>) -> io::Result<(OwnedHandle, OwnedHandle)> {
        let exe = std::env::current_exe()?;
        let application = wide_string(exe.as_os_str(), MAX_COMMAND)?;
        let mut command = command_line(
            &application,
            &[
                "--exact",
                "windows::process::tests::short_job_member_fixture",
            ]
            .map(OsStr::new),
        )?;
        let environment = launch_environment(&[])?;
        let handles = [job.as_raw_handle()];
        let mut attributes = Attributes::new(1)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &handles)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.pointer;
        create_suspended(
            &application,
            &mut command,
            &environment,
            None,
            false,
            CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT
                | DETACHED_PROCESS,
            &startup,
        )
    }

    #[test]
    fn short_job_member_fixture() {}

    #[allow(unsafe_code)]
    fn resume_short_job_member(primary: OwnedHandle) {
        // SAFETY: primary is the thread of the suspended fixture.
        assert_eq!(unsafe { ResumeThread(primary.as_raw_handle()) }, 1);
    }

    #[test]
    #[allow(unsafe_code)]
    fn win_job_fence_unresumed_creation_cuts() {
        use crate::windows::{
            files::{Directory, Name},
            lease::Mode,
        };
        use std::{
            env, fs,
            path::PathBuf,
            process::{Command, Stdio},
        };
        const CUT: &str = "NACRE_TEST_FENCE_CUT";
        const ROOT: &str = "NACRE_TEST_FENCE_CUT_ROOT";
        const CASE: &str = "windows::process::tests::win_job_fence_unresumed_creation_cuts";
        if env::var_os(KEEPER_HANDLES).is_some() {
            FenceKeeper::run().unwrap();
            return;
        }
        let executable = env::current_exe().unwrap();
        let owner_name = Name::text("supervisor.lock").unwrap();
        let args = ["--exact", CASE].map(OsStr::new);
        if let Some(cut) = env::var_os(CUT) {
            let path = PathBuf::from(env::var_os(ROOT).unwrap());
            let root = Directory::open_private(&path).unwrap();
            let fence = JobFence::try_acquire(&root, &owner_name).unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            let named = (cut != "lease").then(|| fence.create_job(end).unwrap());
            let keeper = named
                .as_ref()
                .filter(|_| cut != "job")
                .map(|(job, finished)| {
                    configure_job_memory(job.as_handle(), 64 * 1024 * 1024).unwrap();
                    start_fence_keeper(
                        &fence,
                        &FenceKeeper {
                            executable: &executable,
                            arguments: &args,
                        },
                        job.as_handle(),
                        finished,
                        end,
                    )
                    .unwrap()
                });
            let payload = named
                .as_ref()
                .filter(|_| cut == "created")
                .map(|(job, _)| start_short_job_member(job.as_handle()).unwrap());
            let pid =
                |process: &OwnedHandle| ProcessIdentity::read(process.as_handle()).unwrap().pid;
            let ready = format!(
                "{} {}",
                keeper.as_ref().map_or(0, |(_, (_, process))| pid(process)),
                payload.as_ref().map_or(0, |(process, _)| pid(process))
            );
            fs::write(path.join("ready.tmp"), ready).unwrap();
            fs::rename(path.join("ready.tmp"), path.join("ready")).unwrap();
            let _ = io::stdin().read(&mut [0]);
            drop((payload, keeper, named, fence));
            return;
        }
        let parent = env::var_os("NACRE_TEST_FILE_ROOT").map_or_else(env::temp_dir, PathBuf::from);
        let directory = Directory::open(&parent).unwrap();
        for cut in ["lease", "job", "keeper", "created"] {
            let name = format!("nacre-fence-cut-{:016x}", getrandom::u64().unwrap());
            let path = parent.join(&name);
            let root = directory
                .create_private_child(&Name::text(&name).unwrap())
                .unwrap();
            let mut core = Command::new(&executable)
                .args(args)
                .env(CUT, cut)
                .env(ROOT, &path)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            let witnesses = loop {
                if let Ok(ready) = fs::read_to_string(path.join("ready")) {
                    let ids = ready
                        .split_ascii_whitespace()
                        .map(str::parse::<u32>)
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap();
                    if ids.len() == 2 {
                        break ids
                            .into_iter()
                            .filter(|&pid| pid != 0)
                            .map(|pid| {
                                // SAFETY: the cut process holds the exact fixtures
                                // live until it is stopped below.
                                owned(unsafe { OpenProcess(SYNCHRONIZE, 0, pid) }).unwrap()
                            })
                            .collect::<Vec<_>>();
                    }
                }
                if Instant::now() >= end || core.try_wait().unwrap().is_some() {
                    let _ = core.kill();
                    let _ = core.wait();
                    panic!("cut {cut} did not reach its barrier");
                }
                thread::sleep(Duration::from_millis(5));
            };
            core.kill().unwrap();
            core.wait().unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            for process in witnesses {
                wait_ready(process.as_handle(), end, None).unwrap();
            }
            // No replacement starts before every observed process is gone.
            let lease = Lease::try_acquire(&root, &owner_name, Mode::Exclusive)
                .unwrap()
                .unwrap();
            drop((lease, root));
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn win_job_fence_receipt_keeps_an_unsignaled_process() {
        let job = new_job(64 * 1024 * 1024).unwrap();
        let (process, primary) = start_short_job_member(job.as_handle()).unwrap();
        let mut members = JobMembers::default();
        assert_eq!(
            members
                .observe(job.as_handle(), Instant::now())
                .unwrap()
                .active,
            1
        );
        let finished = Cancellation::new().unwrap();
        finished.cancel().unwrap();
        let status = sample_job(
            &mut members,
            job.as_handle(),
            Some(&finished),
            Instant::now(),
            None,
        )
        .unwrap();
        assert!(!status.is_empty());
        assert_eq!(members.handles.pending.len(), 1);

        resume_short_job_member(primary);
        let deadline = Instant::now() + Duration::from_secs(3);
        wait_ready(process.as_handle(), deadline, None).unwrap();
        wait_for_job(
            deadline,
            "job fence",
            io::ErrorKind::WouldBlock,
            || {
                sample_job(
                    &mut members,
                    job.as_handle(),
                    Some(&finished),
                    deadline,
                    None,
                )
            },
            Instant::now,
            |delay| {
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                Ok(())
            },
        )
        .unwrap();
    }

    fn wait_for_members(job: BorrowedHandle<'_>, members: &mut JobMembers, total: u32) -> bool {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut recovered = false;
        wait_for_job(
            deadline,
            "fixture job",
            io::ErrorKind::WouldBlock,
            || {
                let status = members.sample(job, deadline)?;
                assert_eq!(status.total, total);
                recovered |= status.recovered;
                Ok(status)
            },
            Instant::now,
            |delay| {
                thread::sleep(delay);
                Ok(())
            },
        )
        .unwrap();
        assert!(members.handles.pending.is_empty());
        recovered
    }

    fn run_short_job_members(count: u32) {
        let job = new_job(512 * 1024 * 1024).unwrap();
        let job = job.as_handle();
        let (sampled, sampler_held) = std::sync::mpsc::sync_channel(0);
        let (resume, sampler_resume) = std::sync::mpsc::sync_channel(0);
        thread::scope(move |scope| {
            let sampler = scope.spawn(move || {
                let mut members = JobMembers::default();
                let first = members.sample(job, Instant::now()).unwrap();
                assert!(first.is_empty());
                assert_eq!(first.total, 0);
                // Park the sampler between the first and second job samples.
                sampled.send(()).unwrap();
                sampler_resume.recv().unwrap();
                assert!(
                    wait_for_members(job, &mut members, count),
                    "the job finished without exercising the system scan"
                );
            });
            sampler_held.recv().unwrap();
            let mut first = None;
            for _ in 0..count {
                let (process, primary) = start_short_job_member(job).unwrap();
                resume_short_job_member(primary);
                if first.is_none() {
                    first = Some(process);
                }
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            let first = first.unwrap();
            let identity = ProcessIdentity::read(first.as_handle()).unwrap();
            wait_ready(first.as_handle(), deadline, None).unwrap();
            drop(first);
            loop {
                // Some OS bookkeeping can outlive a signaled process. Make
                // sure one original member is gone before releasing the sampler.
                let gone = match probe_system_process(identity.pid, job).unwrap() {
                    SystemProcess::Member(seen, _) => seen != identity,
                    _ => true,
                };
                if gone && member_count(job).unwrap() == 0 {
                    break;
                }
                assert!(Instant::now() < deadline, "short-lived job did not drain");
                thread::sleep(Duration::from_millis(10));
            }
            resume.send(()).unwrap();
            sampler.join().unwrap();
        });
    }

    #[test]
    fn win_job_fence_finishes_after_missing_a_short_lived_member() {
        run_short_job_members(1);
    }

    #[test]
    fn win_job_fence_finishes_after_a_burst_of_200_short_lived_members() {
        run_short_job_members(200);
    }

    #[test]
    fn win_job_fence_finishes_after_rejecting_an_enrollment() {
        let job = new_job(64 * 1024 * 1024).unwrap();
        let job = job.as_handle();
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_MEMORY_FLAGS | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.JobMemoryLimit = 64 * 1024 * 1024;
        set_job(job, JobObjectExtendedLimitInformation, &[limits]).unwrap();
        let (process, primary) = start_short_job_member(job).unwrap();
        let mut members = JobMembers::default();
        let status = members.sample(job, Instant::now()).unwrap();
        assert_eq!(status.active, 1);
        assert_eq!(status.observed, 1);
        let error = start_short_job_member(job).unwrap_err();
        let deadline = Instant::now() + Duration::from_secs(30);
        let info = loop {
            let info = job_accounting(job).unwrap();
            if info.ActiveProcesses == 1 {
                break info;
            }
            assert!(
                Instant::now() < deadline,
                "rejected process did not drain: {error}"
            );
            thread::sleep(Duration::from_millis(10));
        };
        // Windows may leave a refused enrollment out of the lifetime total.
        println!(
            "refused enrollment: {error}, lifetime total {}",
            info.TotalProcesses
        );
        assert!(matches!(info.TotalProcesses, 1 | 2));
        resume_short_job_member(primary);
        wait_ready(process.as_handle(), deadline, None).unwrap();
        drop(process);
        let recovered = wait_for_members(job, &mut members, info.TotalProcesses);
        assert_eq!(recovered, info.TotalProcesses == 2);
    }

    #[test]
    fn win_process_deferred_rollback_releases_owner() {
        let exe = std::env::current_exe().unwrap();
        let budget = job_budget(u64::MAX);
        let demand = Request {
            fixed_bytes: 64 * 1024 * 1024,
            setup_bytes: 0,
            workers: std::num::NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        for round in 1..=8 {
            let suspended = Launch::new(&exe).create(&budget, &demand).unwrap();
            let process = suspended.child.process.try_clone().unwrap();
            let job = Arc::downgrade(suspended.child.owner.0.as_ref().unwrap());
            // Exercise the same handoff as an expired termination deadline
            // without relying on process termination taking a minimum time.
            suspended
                .child
                .owner
                .allocation()
                .defer_cleanup
                .store(true, AtomicOrdering::Relaxed);
            drop(suspended);
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                match reconcile_job_cleanup(deadline) {
                    Ok(()) => break,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(CLEANUP_RETRY);
                    }
                    Err(error) => panic!("deferred rollback: {error}"),
                }
            }
            wait_ready(process.as_handle(), deadline, None).unwrap();
            let owners = job.strong_count();
            println!("deferred rollback round {round}: expected 0 job owners, observed {owners}");
            assert_eq!(owners, 0);
        }
    }

    #[test]
    fn win_process_job_read_back_rejects_unexpected_limit_flag() {
        let bytes = 64 * 1024 * 1024;
        let job = new_job(bytes).unwrap();
        let job = job.as_handle();
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            JobMemoryLimit: bytes,
            ..Default::default()
        };
        limits.BasicLimitInformation.LimitFlags =
            JOB_MEMORY_FLAGS | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        set_job(job, JobObjectExtendedLimitInformation, &[limits]).unwrap();

        let error = verify_job_limits(job, bytes, &JobCpu::default()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().starts_with("job memory read-back:"));
    }

    #[test]
    fn win_process_environment_name_width() {
        for units in [MAX_ENV_STRING - 1, MAX_ENV_STRING, MAX_ENV_STRING + 1] {
            let name = "n".repeat(units - 1);
            let block = environment_block(&[(OsStr::new(&name), OsStr::new(""))]);
            println!(
                "environment name {units} UTF-16 units including NUL: expected valid={}, observed valid={}",
                units <= MAX_ENV_STRING,
                block.is_ok()
            );
            assert_eq!(block.is_ok(), units <= MAX_ENV_STRING);
        }
    }

    #[test]
    fn win_process_wait_width_and_environment_addressability() {
        for (nanos, expected) in [(0, 0), (1, 1), (999_999, 1), (1_000_000, 1), (1_000_001, 2)] {
            let observed = wait_millis(Duration::from_nanos(nanos));
            println!("wait {nanos} ns: expected {expected} ms, observed {observed} ms");
            assert_eq!(observed, expected);
        }
        for remaining in [0, 1, 9, 10, 11] {
            let expected = u128::from(remaining.min(10));
            let observed = job_poll_delay(Duration::from_millis(remaining)).as_millis();
            println!(
                "job wait with {remaining} ms remaining: expected {expected} ms poll interval, observed {observed} ms"
            );
            assert_eq!(observed, expected);
        }
        let start = Instant::now();
        let grace = start + Duration::from_nanos(1);
        for elapsed in [0, 1, 2] {
            let now = start + Duration::from_nanos(elapsed);
            let delay = job_wait_delay(false, now, grace);
            println!("grace 1 ns, elapsed {elapsed} ns, two members: {delay:?}");
            assert_eq!(delay, Some(grace.saturating_duration_since(now)));
            assert_eq!(job_wait_delay(true, now, grace), None);
        }
        for bound in [DROP_CLEANUP_GRACE, BACKGROUND_CLEANUP_GRACE] {
            let deadline = start + bound;
            let tick = Duration::from_nanos(1);
            for (elapsed, expected) in [
                (bound - tick, Some(tick)),
                (bound, Some(Duration::ZERO)),
                (bound + tick, Some(Duration::ZERO)),
            ] {
                let result = job_wait_delay(false, start + elapsed, deadline);
                println!("cleanup deadline {bound:?}, elapsed {elapsed:?}, one member: {result:?}");
                assert_eq!(result, expected);
                assert_eq!(job_wait_delay(true, start + elapsed, deadline), None);
            }
        }
        let limit = u64::from(INFINITE - 1);
        for ms in [limit - 1, limit, limit + 1, limit + 2] {
            let expected = ms.min(limit);
            let observed = wait_millis(Duration::from_millis(ms));
            println!("wait {ms} ms: expected {expected} ms, observed {observed} ms");
            assert_eq!(u64::from(observed), expected);
        }
        let limit = isize::MAX as usize / mem::size_of::<u16>();
        for units in [limit - 1, limit, limit + 1] {
            let observed = environment_size(units - 3, 1, 1);
            println!(
                "environment {units} UTF-16 units: expected {}, observed {observed:?}",
                units <= limit
            );
            assert_eq!(observed.ok(), (units <= limit).then_some(units));
        }
        let overflow = environment_size(usize::MAX, 1, 1);
        println!(
            "environment usize::MAX + 2 UTF-16 units: expected refusal, observed {overflow:?}"
        );
        assert!(overflow.is_err());
    }
}
