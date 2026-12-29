//! A root-scoped job with a keeper that also observes process and lease release.

use std::{
    collections::HashSet,
    ffi::{OsStr, c_void},
    fmt,
    fs::{File, TryLockError},
    io::{self, Read},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::null_mut,
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{NtOpenDirectoryObject, NtQueryDirectoryObject},
    },
    Win32::{
        Foundation::{
            CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS,
            ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
            LocalFree, RtlNtStatusToDosError, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
            STATUS_NO_MORE_ENTRIES, SetHandleInformation, SetLastError, UNICODE_STRING,
        },
        Security::{
            ACL,
            Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorDacl,
            GetSecurityDescriptorOwner, IsValidAcl, OWNER_SECURITY_INFORMATION,
        },
        Storage::FileSystem::SYNCHRONIZE,
        System::{
            JobObjects::{CreateJobObjectW, OpenJobObjectW},
            Pipes::PeekNamedPipe,
            Threading::{
                GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    },
};

use super::{
    capacity::DiskBudget,
    check,
    files::{Directory, FileIdentity, Name, PinnedFile, ReaderShare},
    lease::{Lease, Mode},
    process::{
        Cancellation, JobMembers, ProcessIdentity, job_poll_delay, member_count, owned, sample_job,
        terminate_job, wait_for_job,
    },
    security::{denied, with_owner_security},
};

// winnt.h job-specific rights plus STANDARD_RIGHTS_REQUIRED and SYNCHRONIZE.
const JOB_ALL_ACCESS: u32 = 0x001f_003f;
pub(super) const JOB_QUERY: u32 = 0x0004;
pub(super) const JOB_TERMINATE: u32 = 0x0008;
const READ_CONTROL: u32 = 0x0002_0000;
const RECORD_NAME: &str = ".job-fence-v2";
const RECORD_MAGIC: &[u8; 8] = b"NACJOB02";
const RECORD_BYTES: usize = 60;
const CLEANUP_WINDOW: Duration = Duration::from_secs(30);

/// The kernel job could not be tied to a previous supervisor of this root.
#[derive(Debug)]
pub struct JobOwnershipConflict(io::Error);

impl fmt::Display for JobOwnershipConflict {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "job fence ownership conflict: {}; stop the previous supervisor and its job through their original owner, then retry",
            self.0
        )
    }
}

impl std::error::Error for JobOwnershipConflict {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn conflict(source: impl Into<io::Error>) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        JobOwnershipConflict(source.into()),
    )
}

/// A verified private root and its exclusive, generation-independent owner
/// lease. Use the same lease name for every supervisor of the root.
pub struct JobFence {
    root: Directory,
    lease_name: Name,
    pub(super) lease: Arc<Lease>,
    name: Vec<u16>,
    operation: Mutex<()>,
    recovery: Mutex<Option<Recovery>>,
    handoff_leases: Vec<PinnedFile>,
}

struct Recovery {
    job: OwnedHandle,
    finished: Cancellation,
    members: JobMembers,
}

/// The trusted executable and arguments that enter [Self::run] and exit with
/// its result. The launch uses a detached process with a private handle list.
pub struct FenceKeeper<'a> {
    pub executable: &'a Path,
    pub arguments: &'a [&'a OsStr],
}

impl JobFence {
    /// Acquire the exclusive owner lease without waiting for another owner.
    /// The lease also stays held by each launch until its cleanup completes.
    pub fn try_acquire(root: &Directory, lease_name: &Name) -> io::Result<Self> {
        root.require_private()?;
        let name: Vec<u16> = object_name(root.identity())
            .encode_utf16()
            .chain([0])
            .collect();
        // If the lease has disappeared, identify a live generation before
        // creating another lease file. Ownership is checked again under it.
        refuse_legacy_job(root.identity(), Instant::now() + CLEANUP_WINDOW)?;
        if root.probe(lease_name)?.is_none()
            && let Some(job) = open_job(&name)?
        {
            open_recovery(root, job)?;
        }
        let lease = Lease::try_acquire(root, lease_name, Mode::Exclusive)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "job fence owner lease is held")
        })?;
        Ok(Self {
            root: root.clone(),
            lease_name: lease_name.clone(),
            lease: Arc::new(lease),
            name,
            operation: Mutex::new(()),
            recovery: Mutex::default(),
            handoff_leases: Vec::new(),
        })
    }

    /// Register an existing file whose exclusive lease the keeper must be
    /// able to acquire before issuing this launch's completion receipt.
    pub fn add_handoff_lease(&mut self, directory: &Directory, name: &Name) -> io::Result<()> {
        directory.require_private()?;
        let file = directory.open_lease(name, false)?;
        if file.identity() == self.lease.identity() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the owner already holds the fence lease",
            ));
        }
        if self
            .handoff_leases
            .iter()
            .all(|other| other.identity() != file.identity())
        {
            self.handoff_leases
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            self.handoff_leases.push(file);
        }
        Ok(())
    }

    pub(super) fn handoff_leases(&self) -> impl ExactSizeIterator<Item = BorrowedHandle<'_>> {
        self.handoff_leases.iter().map(PinnedFile::handle)
    }

    /// Wait for the prior job to reach zero active processes with cleanup
    /// confirmed. Incomplete cleanup is retryable.
    pub fn wait_empty(&self, deadline: Instant) -> io::Result<()> {
        let _operation = self.begin()?;
        self.drain_prior(None, deadline)
    }

    /// Collect the prior job's members before terminating it by handle.
    pub fn terminate_and_wait(&self, code: u32, deadline: Instant) -> io::Result<()> {
        let _operation = self.begin()?;
        self.drain_prior(Some(code), deadline)
    }

    fn drain_prior(&self, code: Option<u32>, deadline: Instant) -> io::Result<()> {
        let mut recovery = self
            .recovery
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if recovery.is_none() {
            let Some(job) = open_job(&self.name)? else {
                return self.wait_for_leases(deadline);
            };
            match open_recovery(&self.root, job) {
                Ok(prior) => *recovery = Some(prior),
                // The query handle was released on the failing path. A keeper
                // can exit between the open and duplication after draining.
                Err(_) if open_job(&self.name)?.is_none() => return self.wait_for_leases(deadline),
                Err(error) => return Err(error),
            }
        }
        let prior = recovery.as_mut().expect("prior job");
        let result = wait_for_job(
            deadline,
            "job fence",
            io::ErrorKind::WouldBlock,
            || {
                sample_job(
                    &mut prior.members,
                    prior.job.as_handle(),
                    Some(&prior.finished),
                    deadline,
                    code,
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
        .map_err(|error| prior.members.describe_wait_error(error));
        result?;
        recovery.take();
        self.wait_for_leases(deadline)
    }

    fn wait_for_leases(&self, deadline: Instant) -> io::Result<()> {
        loop {
            if leases_available(self.handoff_leases.iter().map(PinnedFile::file))? {
                return Ok(());
            }
            let delay = job_poll_delay(deadline.saturating_duration_since(Instant::now()));
            if delay.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "job fence handoff lease is held",
                ));
            }
            thread::sleep(delay);
        }
    }

    pub(super) fn begin(&self) -> io::Result<MutexGuard<'_, ()>> {
        let guard = self.operation.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => io::ErrorKind::WouldBlock.into(),
            std::sync::TryLockError::Poisoned(_) => io::Error::other("job fence lock poisoned"),
        })?;
        self.root.require_private()?;
        self.root
            .verify_name(&self.lease_name, self.lease.identity())?
            .require_single_link()?;
        Ok(guard)
    }

    /// Create a fresh job and its anonymous completion event. Opening a
    /// pre-existing job through CreateJobObjectW never confers ownership.
    #[allow(unsafe_code)]
    pub(super) fn create_job(&self, deadline: Instant) -> io::Result<(OwnedHandle, Cancellation)> {
        // Only a prior generation needs a handoff before creating the job.
        // Explicit handoff waits also probe when the prior job is gone.
        if open_job(&self.name)?.is_some() {
            self.drain_prior(None, deadline)?;
        }
        with_owner_security(JOB_ALL_ACCESS, |security| {
            loop {
                // SAFETY: The descriptor and terminated name stay live for the call.
                let (raw, existing) = unsafe {
                    SetLastError(0);
                    let raw = CreateJobObjectW(security, self.name.as_ptr());
                    (raw, GetLastError() == ERROR_ALREADY_EXISTS)
                };
                let job = owned(raw).map_err(conflict)?;
                if !existing {
                    return Ok((job, Cancellation::new()?));
                }
                drop(job);
                // A proven, drained keeper can still be releasing its handle.
                // Recheck identity if a job still occupies the name.
                self.drain_prior(None, deadline)?;
                let delay = job_poll_delay(deadline.saturating_duration_since(Instant::now()));
                if delay.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "job fence is still closing its name",
                    ));
                }
                thread::sleep(delay);
            }
        })
    }

    pub(super) fn record_keeper(
        &self,
        keeper: ProcessIdentity,
        job: usize,
        finished: usize,
    ) -> io::Result<()> {
        let name = Name::text(RECORD_NAME)?;
        let budget = DiskBudget::new(self.root.handle().try_clone_to_owned()?)?;
        let existing = self.root.open_mutable(&name);
        let length = existing
            .as_ref()
            .map_or_else(|_| Ok(0), |file| file.stamp().map(|stamp| stamp.length))?;
        let _disk = if length < RECORD_BYTES as u64 {
            Some(
                budget
                    .try_reserve(&[RECORD_BYTES as u64])?
                    .ok_or(io::ErrorKind::StorageFull)?,
            )
        } else {
            None
        };
        let file = match existing {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                budget.create_entry(|| self.root.create_file(&name))?
            }
            result => result?,
        };
        let record = KeeperRecord {
            keeper,
            job: job as u64,
            finished: finished as u64,
        };
        file.io()
            .write_all_at(0, &record.encode(self.root.identity()))?;
        file.io().set_len(RECORD_BYTES as u64)?;
        file.io().flush()?;
        Ok(())
    }
}

fn identity_name(identity: FileIdentity) -> String {
    format!(
        "{:016x}-{:032x}",
        identity.volume_serial,
        u128::from_be_bytes(identity.id)
    )
}

fn object_name(root: FileIdentity) -> String {
    format!(r"Global\Nacre-JobFence-v2-{}", identity_name(root))
}

#[allow(unsafe_code)]
fn open_job(name: &[u16]) -> io::Result<Option<OwnedHandle>> {
    with_owner_security(JOB_ALL_ACCESS, |security| {
        // SAFETY: The stable root job name is NUL terminated.
        match owned(unsafe { OpenJobObjectW(JOB_QUERY | READ_CONTROL, 0, name.as_ptr()) }) {
            Ok(job) => {
                verify_security(job.as_handle(), security.lpSecurityDescriptor)
                    .map_err(conflict)?;
                Ok(Some(job))
            }
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => Ok(None),
            Err(error) => Err(conflict(error)),
        }
    })
}

#[derive(Debug, Eq, PartialEq)]
struct KeeperRecord {
    keeper: ProcessIdentity,
    job: u64,
    finished: u64,
}

impl KeeperRecord {
    fn encode(&self, root: FileIdentity) -> [u8; RECORD_BYTES] {
        let mut bytes = [0; RECORD_BYTES];
        bytes[..8].copy_from_slice(RECORD_MAGIC);
        bytes[8..16].copy_from_slice(&root.volume_serial.to_le_bytes());
        bytes[16..32].copy_from_slice(&root.id);
        bytes[32..36].copy_from_slice(&self.keeper.pid.to_le_bytes());
        bytes[36..44].copy_from_slice(&self.keeper.created.to_le_bytes());
        bytes[44..52].copy_from_slice(&self.job.to_le_bytes());
        bytes[52..60].copy_from_slice(&self.finished.to_le_bytes());
        bytes
    }

    fn decode(bytes: [u8; RECORD_BYTES], root: FileIdentity) -> io::Result<Self> {
        let record = Self {
            keeper: ProcessIdentity {
                pid: u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
                created: u64::from_le_bytes(bytes[36..44].try_into().unwrap()),
            },
            job: u64::from_le_bytes(bytes[44..52].try_into().unwrap()),
            finished: u64::from_le_bytes(bytes[52..60].try_into().unwrap()),
        };
        if record.encode(root) != bytes
            || record.keeper.pid == 0
            || record.keeper.created == 0
            || record.job == record.finished
            || [record.job, record.finished].into_iter().any(|value| {
                usize::try_from(value).map_or(true, |value| matches!(value, 0 | usize::MAX))
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(record)
    }
}

fn open_recovery(root: &Directory, named_job: OwnedHandle) -> io::Result<Recovery> {
    let load = || {
        let file = root.open_read(&Name::text(RECORD_NAME)?, ReaderShare::Pinned)?;
        if file.stamp()?.length != RECORD_BYTES as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = [0; RECORD_BYTES];
        file.io().read_exact_at(0, &mut bytes)?;
        let record = KeeperRecord::decode(bytes, root.identity())?;
        duplicate_generation(&record, named_job.as_handle())
    };
    load().map_err(conflict)
}

#[allow(unsafe_code)]
fn duplicate_generation(
    record: &KeeperRecord,
    named_job: BorrowedHandle<'_>,
) -> io::Result<Recovery> {
    // SAFETY: success opens a new handle and ProcessIdentity verifies the
    // exact keeper incarnation before its handle table is consulted.
    let keeper = owned(unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            record.keeper.pid,
        )
    })?;
    if !record.keeper.matches(keeper.as_handle())? {
        return Err(io::Error::other("the recorded keeper process has changed"));
    }
    let duplicate = |value: u64| {
        let mut result = null_mut();
        // SAFETY: Win32 resolves value in the verified keeper's table, and
        // the duplicate is private to this process.
        check(unsafe {
            DuplicateHandle(
                keeper.as_raw_handle(),
                value as usize as HANDLE,
                GetCurrentProcess(),
                &mut result,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        })?;
        owned(result)
    };
    let job = duplicate(record.job)?;
    // SAFETY: Both borrowed handles stay live. The name alone is only a
    // presence check, and can never authorize use of the terminate right.
    if unsafe { CompareObjectHandles(job.as_raw_handle(), named_job.as_raw_handle()) } == 0 {
        return Err(io::Error::other(
            "the recorded keeper does not hold this job",
        ));
    }
    let finished = Cancellation::from_handle(duplicate(record.finished)?);
    Ok(Recovery {
        job,
        finished,
        members: JobMembers::default(),
    })
}

// The v1 name contains the root ID followed by a lease ID which may have
// disappeared. Scan Global's directory by root prefix to detect old jobs
// even after lease replacement. There is no v1 generation evidence.
#[allow(unsafe_code)]
fn refuse_legacy_job(root: FileIdentity, deadline: Instant) -> io::Result<()> {
    #[repr(C)]
    struct ObjectEntry {
        name: UNICODE_STRING,
        kind: UNICODE_STRING,
    }
    let mut name: Vec<u16> = r"\BaseNamedObjects".encode_utf16().collect();
    let name_bytes = (name.len() * size_of::<u16>()) as u16;
    let mut namespace = UNICODE_STRING {
        Length: name_bytes,
        MaximumLength: name_bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &mut namespace,
        ..Default::default()
    };
    let mut directory = null_mut();
    // SAFETY: The counted name and attributes are valid for the call.
    let status = unsafe { NtOpenDirectoryObject(&mut directory, 1, &attrs) };
    if status < 0 {
        return Err(conflict(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        )));
    }
    let directory = owned(directory)?;
    let prefix: Vec<_> = format!("Nacre-JobFence-v1-{}-", identity_name(root))
        .encode_utf16()
        .collect();
    let mut buffer = Vec::<usize>::new();
    let mut capacity = size_of::<ObjectEntry>() * 2;
    let mut cursor = 0;
    loop {
        // Make at least one query even at an immediate caller deadline. The
        // rest of a changing namespace scan is bounded by the deadline.
        let words = capacity.div_ceil(size_of::<usize>());
        buffer
            .try_reserve_exact(words.saturating_sub(buffer.len()))
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        buffer.resize(words, 0);
        let mut used = 0;
        let mut next = cursor;
        // SAFETY: the aligned output buffer and both out parameters stay live.
        let status = unsafe {
            NtQueryDirectoryObject(
                directory.as_raw_handle(),
                buffer.as_mut_ptr().cast(),
                u32::try_from(capacity).map_err(|_| io::ErrorKind::OutOfMemory)?,
                true,
                false,
                &mut next,
                &mut used,
            )
        };
        match status {
            STATUS_NO_MORE_ENTRIES => return Ok(()),
            STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW => {
                capacity =
                    (used as usize).max(capacity.checked_mul(2).ok_or(io::ErrorKind::OutOfMemory)?);
            }
            0 => {
                // SAFETY: success initialized the first aligned entry. Validate
                // the returned counted string lies within the output buffer.
                let entry = unsafe { &*buffer.as_ptr().cast::<ObjectEntry>() };
                let start = buffer.as_ptr().addr();
                let counted = |name: UNICODE_STRING| {
                    let address = name.Buffer.addr();
                    let len = usize::from(name.Length);
                    if !address.is_multiple_of(size_of::<u16>())
                        || !len.is_multiple_of(size_of::<u16>())
                        || address
                            .checked_sub(start)
                            .and_then(|offset| offset.checked_add(len))
                            .is_none_or(|end| end > capacity)
                    {
                        return Err(conflict(io::ErrorKind::InvalidData));
                    }
                    // SAFETY: the preceding check bounds and aligns the string.
                    Ok(unsafe { std::slice::from_raw_parts(name.Buffer, len / size_of::<u16>()) })
                };
                if counted(entry.kind)? == [u16::from(b'J'), u16::from(b'o'), u16::from(b'b')]
                    && counted(entry.name)?.starts_with(&prefix)
                {
                    return Err(conflict(io::Error::other(
                        "a legacy job fence still occupies this root",
                    )));
                }
                if next == cursor {
                    return Err(conflict(io::ErrorKind::InvalidData));
                }
                cursor = next;
            }
            _ => {
                return Err(conflict(io::Error::from_raw_os_error(unsafe {
                    RtlNtStatusToDosError(status)
                }
                    as i32)));
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "legacy job fence scan deadline expired",
            ));
        }
    }
}

struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: This descriptor was allocated by GetSecurityInfo.
        unsafe { LocalFree(self.0) };
    }
}

#[allow(unsafe_code)]
fn verify_security(job: BorrowedHandle<'_>, expected: *mut c_void) -> io::Result<()> {
    let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
    // SAFETY: Out pointers are writable and the handle remains borrowed.
    let status = unsafe {
        GetSecurityInfo(
            job.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = Descriptor(sd);
    let refuse = || denied("job fence owner or DACL differs");
    let (mut expected_owner, mut expected_acl, mut present, mut defaulted) =
        (null_mut(), null_mut(), 0, 0);
    // SAFETY: Both descriptors stay live. The expected descriptor was
    // built by with_owner_security and contains one explicit allow ACE.
    unsafe {
        check(GetSecurityDescriptorOwner(
            expected,
            &mut expected_owner,
            &mut defaulted,
        ))?;
        check(GetSecurityDescriptorDacl(
            expected,
            &mut present,
            &mut expected_acl,
            &mut defaulted,
        ))?;
        if owner.is_null()
            || EqualSid(owner, expected_owner) == 0
            || acl.is_null()
            || IsValidAcl(acl) == 0
            || (*acl).AceCount != 1
        {
            return Err(refuse());
        }
        if !same_ace(acl, expected_acl)? {
            return Err(refuse());
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
unsafe fn same_ace(actual: *const ACL, expected: *const ACL) -> io::Result<bool> {
    use windows_sys::Win32::Security::ACE_HEADER;
    let (mut actual_ace, mut expected_ace) = (null_mut(), null_mut());
    // SAFETY: The caller supplies valid ACLs containing one ACE each.
    unsafe {
        check(GetAce(actual, 0, &mut actual_ace))?;
        check(GetAce(expected, 0, &mut expected_ace))?;
        let actual_size = (*actual_ace.cast::<ACE_HEADER>()).AceSize;
        let expected_size = (*expected_ace.cast::<ACE_HEADER>()).AceSize;
        Ok(actual_size == expected_size
            && std::slice::from_raw_parts(actual_ace.cast::<u8>(), usize::from(actual_size))
                == std::slice::from_raw_parts(
                    expected_ace.cast::<u8>(),
                    usize::from(expected_size),
                ))
    }
}

pub(super) const KEEPER_HANDLES: &str = "NACRE_JOB_FENCE_HANDLES";

impl FenceKeeper<'_> {
    /// The internal argument that selects the keeper in the Core executable.
    pub const ARGUMENT: &'static str = "--nacre-job-fence-keeper";

    /// Run in the keeper process, then exit with this result. The inherited
    /// handles identify the job, lifetime pipe, startup and enrollment
    /// acknowledgments, the completion event, and optional lease files.
    pub fn run() -> io::Result<()> {
        let handles = std::env::var(KEEPER_HANDLES).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut distinct = HashSet::new();
        let mut handles = handles.split_ascii_whitespace().map(|value| {
            let value = value
                .parse::<usize>()
                .ok()
                .filter(|value| !matches!(*value, 0 | usize::MAX))
                .ok_or(io::ErrorKind::InvalidInput)?;
            distinct
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            if !distinct.insert(value) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            take_inherited(value)
        });
        let mut next = || handles.next().ok_or(io::ErrorKind::InvalidInput)?;
        let job = next()?;
        let mut gate = File::from(next()?);
        let ready = Cancellation::from_handle(next()?);
        let enrolled = Cancellation::from_handle(next()?);
        let finished = Cancellation::from_handle(next()?);
        let mut leases = Vec::new();
        for file in handles {
            leases
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            leases.push(File::from(file?));
        }
        member_count(job.as_handle())?;
        owner_closed(gate.as_handle())?;
        ready.cancel()?;
        drop(ready);

        let mut members = JobMembers::default();
        let mut enrolled = Some(enrolled);
        let mut exit_deadline = None;
        let mut termination_sent = false;
        loop {
            let now = Instant::now();
            let scan_deadline = now + Duration::from_millis(250);
            // Observe EOF before sampling zero. Only Core can enroll a
            // process, and closing its gate ends that authority.
            let closing = exit_deadline.is_some() || owner_closed(gate.as_handle())?;
            let status = members.sample(job.as_handle(), scan_deadline);
            if closing && !termination_sent {
                let deadline = *exit_deadline.get_or_insert(now + CLEANUP_WINDOW);
                // Use the inherited job directly, including members whose
                // individual process handles could not be opened.
                match terminate_job(job.as_handle(), 1) {
                    Ok(()) => {
                        termination_sent = true;
                        continue;
                    }
                    Err(error) if Instant::now() >= deadline => {
                        members.wait_for_pending_exit()?;
                        return Err(error);
                    }
                    Err(_) => {
                        thread::sleep(job_poll_delay(
                            deadline.saturating_duration_since(Instant::now()),
                        ));
                        continue;
                    }
                }
            }
            if let Ok(status) = status {
                if status.has_observed_member()
                    && let Some(event) = &enrolled
                {
                    event.cancel()?;
                    enrolled.take();
                }
                if (enrolled.is_none() || closing)
                    && status.is_empty()
                    && leases_available(leases.iter())?
                {
                    finished.cancel()?;
                    break;
                }
            }
            if exit_deadline.is_some_and(|end| Instant::now() >= end) {
                // No receipt on an incomplete cleanup. Preserve outstanding
                // process witnesses until Windows signals them.
                members.wait_for_pending_exit()?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "job fence keeper cleanup deadline expired",
                ));
            }
            thread::sleep(job_poll_delay(Duration::MAX));
        }
        drop((members, enrolled, leases));
        // Keep job and receipt available to the owner until it has let go.
        if gate.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        drop((job, finished));
        Ok(())
    }
}

fn leases_available<'a>(leases: impl Iterator<Item = &'a File> + Clone) -> io::Result<bool> {
    let mut locked = 0;
    let result = leases.clone().try_for_each(|file| {
        file.try_lock()?;
        locked += 1;
        Ok(())
    });
    let mut unlock_error = None;
    for file in leases.take(locked) {
        if let Err(error) = file.unlock() {
            unlock_error.get_or_insert(error);
        }
    }
    if let Some(error) = unlock_error {
        return Err(error);
    }
    match result {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

#[allow(unsafe_code)]
fn owner_closed(gate: BorrowedHandle<'_>) -> io::Result<bool> {
    // SAFETY: The gate remains open and no outputs are needed from the peek.
    let result = check(unsafe {
        PeekNamedPipe(
            gate.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    });
    match result {
        Ok(()) => Ok(false),
        Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(true),
        Err(error) => Err(error),
    }
}

#[allow(unsafe_code)]
fn take_inherited(value: usize) -> io::Result<OwnedHandle> {
    let value = value as HANDLE;
    // SAFETY: These handles arrive in the trusted launcher's private list.
    // Keep their numeric values stable for recovery and clear inheritance.
    check(unsafe { SetHandleInformation(value, HANDLE_FLAG_INHERIT, 0) })?;
    Ok(unsafe { OwnedHandle::from_raw_handle(value) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn win_job_fence_refuses_legacy_generation_after_lease_removal() {
        use std::{env, fs, path::PathBuf};
        let parent = env::var_os("NACRE_TEST_FILE_ROOT").map_or_else(env::temp_dir, PathBuf::from);
        let name = format!("nacre-fence-legacy-{:016x}", getrandom::u64().unwrap());
        let path = parent.join(&name);
        let directory = Directory::open(&parent).unwrap();
        let root = directory
            .create_private_child(&Name::text(&name).unwrap())
            .unwrap();
        let lease_name = Name::text("supervisor.lock").unwrap();
        let fence = JobFence::try_acquire(&root, &lease_name).unwrap();
        let legacy = format!(
            r"Global\Nacre-JobFence-v1-{}-{}",
            identity_name(root.identity()),
            identity_name(fence.lease.identity())
        );
        let legacy: Vec<_> = legacy.encode_utf16().chain([0]).collect();
        let job = with_owner_security(JOB_ALL_ACCESS, |security| {
            // SAFETY: this test owns a fresh root and the legacy name and
            // private job descriptor stay readable until creation returns.
            owned(unsafe { CreateJobObjectW(security, legacy.as_ptr()) })
        })
        .unwrap();
        drop(fence);
        fs::remove_file(path.join("supervisor.lock")).unwrap();
        let error = JobFence::try_acquire(&root, &lease_name).err().unwrap();
        assert!(error.get_ref().unwrap().is::<JobOwnershipConflict>());
        assert!(root.probe(&lease_name).unwrap().is_none());
        assert_eq!(member_count(job.as_handle()).unwrap(), 0);
        drop(job);
        JobFence::try_acquire(&root, &lease_name).unwrap();
        drop(root);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn win_job_fence_generation_record_is_bound_to_full_root_identity() {
        let root = FileIdentity {
            volume_serial: 1,
            id: [0; 16],
        };
        let record = KeeperRecord {
            keeper: ProcessIdentity {
                pid: 7,
                created: 13,
            },
            job: 16,
            finished: 20,
        };
        let encoded = record.encode(root);
        assert_eq!(KeeperRecord::decode(encoded, root).unwrap(), record);
        for different in [
            FileIdentity {
                volume_serial: 1 << 32 | 1,
                ..root
            },
            FileIdentity {
                id: [1; 16],
                ..root
            },
        ] {
            assert_ne!(object_name(root), object_name(different));
            assert!(KeeperRecord::decode(encoded, different).is_err());
        }
        for (start, end) in [(0, 8), (32, 36), (36, 44), (44, 52), (52, 60)] {
            let mut torn = encoded;
            torn[start..end].fill(0);
            assert!(KeeperRecord::decode(torn, root).is_err());
        }
    }
}
