use super::*;
use nacre_host::{
    Request,
    publish::{allocation_unit, sync_directory},
    windows::{
        capacity::available_cpu,
        commit::{Barrier, Stage},
        files::{FileIdentity, Name, PinnedFile, ReaderShare, sharing_as_would_block},
        lease::{Lease, Mode},
        pipe::sidecar_storage_pair,
        process::{
            InheritedHandle, JobBudget, JobProcess, Launch, ProcessIdentity,
            install_inherited_job_ancestors, job_budget, process_has_exited,
        },
    },
};
use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io::Write,
    ops::Deref,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle},
    sync::LazyLock,
};

const LEDGER: &str = ".launch-admission";
const HANDOFF: Duration = Duration::from_secs(30);
const STARTUP: Duration = Duration::from_secs(600);
const CLEANUP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(10);
#[path = "observer_windows.rs"]
mod observer_process;

static JOBS: LazyLock<JobBudget> = LazyLock::new(|| job_budget(u64::MAX));

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct Generation {
    pid: u32,
    created: u64,
}

impl From<ProcessIdentity> for Generation {
    fn from(identity: ProcessIdentity) -> Self {
        Self {
            pid: identity.pid,
            created: identity.created,
        }
    }
}

impl Generation {
    fn exited(self) -> io::Result<bool> {
        process_has_exited(ProcessIdentity {
            pid: self.pid,
            created: self.created,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct ReadyStatus {
    file: Directory,
    digest: Hash,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct NativeRecord {
    observer: Option<Generation>,
    worker: Option<Generation>,
    released: bool,
    /// The published `<id>.status`: the worker's READY status, or the
    /// failure its exit reported before READY.
    ready: Option<ReadyStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<u8>,
}

impl NativeRecord {
    pub(super) fn consistent(&self, record: &Record) -> bool {
        let valid = |generation: Generation| generation.pid != 0 && generation.created != 0;
        self.observer.is_none_or(valid)
            && self.worker.is_none_or(valid)
            && (self.worker.is_none() || self.observer.is_some())
            && (self.ready.is_none() || self.released)
            && (self.failure.is_none() || (self.released && record.exit.is_some()))
            && if self.released {
                self.worker
                    .is_some_and(|worker| record.pid == Some(worker.pid))
            } else {
                record.pid.is_none()
            }
    }
}

impl Directory {
    fn native(id: FileIdentity) -> Self {
        Self {
            device: id.volume_serial,
            inode: 0,
            native_id: Some(id.id),
        }
    }
}

pub(in crate::local) struct Ledger {
    root: Root,
    _lease: Lease,
}

impl Deref for Ledger {
    type Target = Root;

    fn deref(&self) -> &Root {
        &self.root
    }
}

pub(super) fn try_lock(jobs: &Root) -> io::Result<Lease> {
    Lease::try_acquire(jobs.directory(), &Name::text(LEDGER)?, Mode::Exclusive)?
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

pub(in crate::local) fn lock_ledger(data: &Root) -> Result<Ledger, Failure> {
    let root = data.launch_jobs().map_err(unavailable_io)?;
    private::check_private_dir(&root).map_err(permission_io)?;
    let lease = try_lock(&root).map_err(ledger_failure)?;
    Ok(Ledger {
        root,
        _lease: lease,
    })
}

fn ledger_failure(error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::WouldBlock {
        Code::Busy.into()
    } else {
        unavailable_io(error)
    }
}

fn lock_until(jobs: &Root, deadline: Instant) -> io::Result<Lease> {
    loop {
        remaining(deadline, Instant::now())?;
        match try_lock(jobs) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => wait_slice(deadline)?,
            result => return result,
        }
    }
}

pub(super) fn sync_jobs(jobs: &Root) -> io::Result<()> {
    sync_directory(jobs.directory()).map(drop)
}

fn wait_slice(deadline: Instant) -> io::Result<()> {
    std::thread::sleep(remaining(deadline, Instant::now())?.min(POLL));
    Ok(())
}

#[allow(unsafe_code)]
mod native {
    use super::*;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn PeekNamedPipe(
            pipe: *mut c_void,
            buffer: *mut c_void,
            size: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    }

    pub(super) fn generation() -> io::Result<Generation> {
        // SAFETY: the current-process pseudo handle is valid for this query
        // and is never closed by BorrowedHandle.
        let process = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
        ProcessIdentity::read(process).map(Generation::from)
    }

    pub(super) fn pending(pipe: &File) -> io::Result<u32> {
        let mut available = 0;
        // SAFETY: this borrows an open synchronous pipe and supplies one
        // writable output. No other thread reads this endpoint.
        let ok = unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(available)
        }
    }

    pub(super) fn wait_for_exit(process: BorrowedHandle<'_>) -> io::Result<()> {
        // SAFETY: the observer retains the original process handle throughout
        // the foreground service. An accepted stop or termination signals it.
        match unsafe { WaitForSingleObject(process.as_raw_handle(), u32::MAX) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) fn install_worker_measurement() -> io::Result<()> {
        // SAFETY: a gated worker launched through Launch inherits the two
        // dedicated ancestor handles. It claims them once, after checking
        // its PID, creation time, launch intent and private pipe.
        unsafe { install_inherited_job_ancestors() }
    }
}

fn receive_ready(pipe: &mut File, deadline: Instant) -> io::Result<()> {
    loop {
        remaining(deadline, Instant::now())?;
        match native::pending(pipe)? {
            0 => wait_slice(deadline)?,
            1 => {
                let mut frame = [0];
                pipe.read_exact(&mut frame)?;
                return parse_ready(&frame);
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn send_ready(pipe: &mut File) -> io::Result<()> {
    pipe.write_all(&[READY])
}

fn pipe_closed(error: &io::Error) -> bool {
    // ERROR_BROKEN_PIPE, ERROR_NO_DATA, and ERROR_PIPE_NOT_CONNECTED.
    matches!(error.raw_os_error(), Some(109 | 232 | 233))
}

fn await_handoff_close(pipe: &File, deadline: Instant) -> io::Result<()> {
    loop {
        remaining(deadline, Instant::now())?;
        match native::pending(pipe) {
            Ok(0) => wait_slice(deadline)?,
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if pipe_closed(&error) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn outcome(code: u32) -> Outcome {
    Outcome {
        code: Some(i32::from_ne_bytes(code.to_ne_bytes())),
        signal: None,
    }
}

fn aborted() -> Outcome {
    Outcome {
        code: None,
        signal: None,
    }
}

fn lease_name(id: &str) -> io::Result<Name> {
    Name::text(&format!("{id}.lease"))
}

fn progress_name(id: &str) -> String {
    format!("{id}.json")
}

fn status_name(id: &str) -> String {
    format!("{id}.status")
}

fn install_intent(
    jobs: &Root,
    name: &Name,
    record: &Record,
    step: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<()> {
    let bytes = record.encode()?;
    let directory = jobs.directory();
    let mut stage = Stage::create(directory)?;
    stage.write_at(0, &bytes)?;
    stage.publish_new(directory, name, step)?;
    sync_jobs(jobs)
}

fn acquire_launch_lease(jobs: &Root, id: &str) -> io::Result<Lease> {
    Lease::try_acquire(jobs.directory(), &lease_name(id)?, Mode::Exclusive)?
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
}

fn reserve_exit(jobs: &Root, id: &str) -> io::Result<()> {
    let unit = allocation_unit(jobs.directory())?.get();
    let reserved = RECORD_BYTES
        .div_ceil(unit)
        .checked_mul(unit)
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or(io::ErrorKind::OutOfMemory)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(reserved)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    bytes.resize(reserved, 0);
    getrandom::fill(&mut bytes).map_err(private::random_io)?;
    private::stage(jobs, &format!("{id}.reserve"), &bytes)
}

fn remove(jobs: &Root, name: &Name) -> io::Result<()> {
    if let Some(evidence) = jobs.directory().probe(name)? {
        jobs.directory()
            .remove_matching_entry(name, evidence.require_single_link()?)?;
    }
    Ok(())
}

fn cleanup(jobs: &Root, id: &str) -> io::Result<()> {
    remove(jobs, &Name::text(&format!("{id}.reserve"))?)?;
    remove(jobs, &lease_name(id)?)?;
    sync_jobs(jobs)
}

/// This process's temporary directory, for a launched process's TEMP and
/// TMP. The observer and the worker start with an explicit environment;
/// without either variable `temp_dir()` there is the Windows directory,
/// which a standard account cannot write, so the archive inspection and the
/// producer scratch under it are refused. `GetTempPath2W` ends the path in
/// one separator, which a variable spells without (a volume root keeps it).
pub(super) fn temporary_directory() -> OsString {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let path = std::env::temp_dir().into_os_string();
    let units: Vec<u16> = path.encode_wide().collect();
    match units.split_last() {
        Some((&unit, directory)) if unit == u16::from(b'\\') && directory.len() > 2 => {
            OsString::from_wide(directory)
        }
        _ => path,
    }
}

fn settle(jobs: &Root, id: &str, record: &mut Record, raw: Outcome) -> io::Result<()> {
    publish_exit_status(jobs, id, record, raw);
    record.exit = Some(raw);
    let name = progress_name(id);
    if let Err(error) = record.publish(jobs, &name) {
        if !matches!(
            error.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            return Err(error);
        }
        // Release the reserved extent once, then retry the publication.
        remove(jobs, &Name::text(&format!("{id}.reserve"))?)?;
        record.publish(jobs, &name)?;
    }
    Ok(())
}

/// A worker that exits before READY leaves its reason only in its exit. The
/// observer, or the recovery that settles a lost observation, publishes that
/// failure as the job's status, as Unix settlement does, so a client polling
/// for the status reads the failure instead of waiting for its own timeout.
/// The record stays the authority: if the status cannot be written, the
/// record still settles and the job's progress reports the same failure.
fn publish_exit_status(jobs: &Root, id: &str, record: &mut Record, raw: Outcome) {
    let Some(native) = record.native.as_mut() else {
        return;
    };
    if !native.released || native.ready.is_some() {
        return;
    }
    let failure = native
        .failure
        .map(i32::from)
        .or(raw.code)
        .and_then(worker_failure)
        .map_or_else(|| Failure::from(Code::Unavailable), |(_, failure)| failure);
    let mut envelope = Vec::new();
    if failure.write_json_failure(&mut envelope).is_err() {
        return;
    }
    // Windows publishes the complete envelope without the line ending.
    if envelope.last() == Some(&b'\n') {
        envelope.pop();
    }
    if let Ok(published) = publish_status(jobs, id, &envelope) {
        native.ready = Some(published);
    }
}

/// Replace `<id>.status` and return the file identity and digest that the
/// record pins for readers.
fn publish_status(jobs: &Root, id: &str, envelope: &[u8]) -> io::Result<ReadyStatus> {
    let status = status_name(id);
    private::replace(jobs, &status, envelope)?;
    let file = jobs
        .directory()
        .open_read(&Name::text(&status)?, ReaderShare::Pinned)?;
    Ok(ReadyStatus {
        file: Directory::native(file.identity()),
        digest: *blake3::hash(envelope).as_bytes(),
    })
}

pub(super) fn scan_records(jobs: &Root, principal: Hash) -> io::Result<Slots> {
    enum Recovery {
        Stage([u8; 32]),
        Launch([u8; 64]),
    }

    let mut slots = Slots::default();
    let mut candidates = Vec::new();
    let mut work = nacre_host::available_memory()?;
    let memory = work / 8;
    let record_cost = RECORD_BYTES * 8;
    let exhausted = || io::Error::from(io::ErrorKind::OutOfMemory);
    let mut collect = |candidate| {
        let demand = (candidates.len() as u64 + 1)
            .checked_mul(size_of::<Recovery>() as u64)
            .and_then(|size| size.checked_add(record_cost))
            .ok_or_else(exhausted)?;
        if demand > memory {
            return Err(exhausted());
        }
        candidates.try_reserve_exact(1).map_err(|_| exhausted())?;
        candidates.push(candidate);
        Ok(())
    };
    jobs.visit_regular_files(usize::MAX, |name| {
        work = work.checked_sub(1).ok_or_else(exhausted)?;
        // The redo Stage::create uses this reserved name in the launch directory.
        // Every launch publication holds the admission lease, so a stage
        // still named here has no active publisher.
        if let Some(suffix) = name.strip_prefix("stage-")
            && suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return collect(Recovery::Stage(
                suffix.as_bytes().try_into().expect("checked stage width"),
            ));
        }
        let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) else {
            return Ok(());
        };
        // Account for the bounded sample and its decoded fields.
        work = work.checked_sub(record_cost).ok_or_else(exhausted)?;
        if record_cost > memory {
            return Err(exhausted());
        }
        let record = Record::read(jobs, name)?;
        if super::super::jobs::principal_key(&record.principal) != principal {
            return Ok(());
        }
        slots.retained = slots.retained.checked_add(1).ok_or_else(exhausted)?;
        let recover = if record.settled() {
            jobs.directory().probe(&lease_name(id)?)?.is_some()
                || jobs
                    .directory()
                    .probe(&Name::text(&format!("{id}.reserve"))?)?
                    .is_some()
        } else if let Some(native) = &record.native {
            !generation_alive(native.observer)? && !generation_alive(native.worker)?
        } else {
            // Records without a Windows generation cannot establish process
            // exit. Preserve their active slots.
            slots.legacy_active = slots.legacy_active.checked_add(1).ok_or_else(exhausted)?;
            false
        };
        if recover {
            collect(Recovery::Launch(
                id.as_bytes().try_into().expect("checked job ID width"),
            ))?;
        } else if !record.settled() {
            slots.active = slots.active.checked_add(1).ok_or_else(exhausted)?;
        }
        Ok(())
    })?;
    // Enumerate before changing names. The admission lease serializes the
    // resample and cleanup with every writer and launch lease acquisition.
    let mut cleaned_stage = false;
    for candidate in candidates {
        let id = match &candidate {
            Recovery::Stage(suffix) => {
                let suffix = std::str::from_utf8(suffix).expect("checked hexadecimal stage name");
                let name = Name::text(&format!("stage-{suffix}"))?;
                let stage = jobs.directory().open_read(&name, ReaderShare::Pinned)?;
                let evidence = stage.stamp()?.require_single_link()?;
                drop(stage);
                jobs.directory().remove_matching_entry(&name, evidence)?;
                cleaned_stage = true;
                continue;
            }
            Recovery::Launch(id) => std::str::from_utf8(id).expect("checked hexadecimal job ID"),
        };
        let name = progress_name(id);
        let mut record = Record::read(jobs, &name)?;
        let held = match acquire_launch_lease(jobs, id) {
            Ok(held) => held,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !record.settled() {
                    slots.active = slots.active.checked_add(1).ok_or_else(exhausted)?;
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut discard = false;
        if !record.settled() {
            if record.native.as_ref().is_some_and(|native| native.released) {
                record.observation_lost = true;
                settle(jobs, id, &mut record, aborted())?;
            } else {
                discard = true;
            }
        }
        drop(held);
        cleanup(jobs, id)?;
        if discard {
            remove(jobs, &Name::text(&name)?)?;
            sync_jobs(jobs)?;
            slots.retained -= 1;
        }
    }
    if cleaned_stage {
        sync_jobs(jobs)?;
    }
    Ok(slots)
}

fn generation_alive(generation: Option<Generation>) -> io::Result<bool> {
    generation.map_or(Ok(false), |generation| {
        generation.exited().map(|exited| !exited)
    })
}

pub(in crate::local) fn start(
    launcher: &Launcher,
    fields: &Value,
    decision: Option<&str>,
) -> Result<Vec<u8>, Failure> {
    let ApprovedStart {
        principal,
        options,
        data,
        writer,
        expires_ms,
    } = approved_start(launcher, fields, decision)?;
    let exe = std::env::current_exe().map_err(unavailable_io)?;
    let _bundle = daemon::windows::PackagedBare::discover(&exe)?;
    let ledger = lock_ledger(data)?;
    let jobs = ledger.root.clone();
    match admit_launch(data, &ledger, super::super::jobs::principal_key(&principal))? {
        Admission::Allowed => {}
        Admission::Full => return Err(Code::Busy.into()),
        Admission::Legacy(count) => {
            return Ok(encode_error_with_text(
                Code::Busy,
                None,
                (
                    &format!(
                        "{count} unfinished legacy launch records occupy all active job slots."
                    ),
                    "Verify an old launch has ended and clear its record as described in the Nacre manual, then retry.",
                ),
            )?);
        }
    }
    let (mut client, server) = sidecar_storage_pair().map_err(unavailable_io)?;
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|error| unavailable_io(private::random_io(error)))?;
    let id = blake3::Hash::from_bytes(random).to_hex().to_string();
    let name = progress_name(&id);
    let response = encode_document(
        &daemon::object([
            ("ok", Value::Bool(true)),
            (
                "data",
                daemon::object([("job_id", Value::String(id.clone()))]),
            ),
        ]),
        "{ok:true,data:Job}",
    )?;
    let mut record = Record {
        version: RECORD_VERSION,
        principal,
        pid: None,
        exit: None,
        directory: Some(Directory::native(data.directory().identity())),
        cancelled: false,
        observation_lost: false,
        retention_time: None,
        native: Some(NativeRecord::default()),
    };
    // Publish a complete intent without replacing an earlier launch.
    let target = Name::text(&name).map_err(unavailable_io)?;
    check_launch_deadline(expires_ms)?;
    install_intent(&jobs, &target, &record, &mut |_| Ok(())).map_err(unavailable_io)?;
    drop(writer);
    let deadline = Instant::now() + HANDOFF;
    let observer = reserve_exit(&jobs, &id).and_then(|()| {
        remaining(deadline, Instant::now())?;
        observer_process::start(&exe, launcher.data_path(), &id, options, &server)
    });
    let observer = match observer {
        Ok(observer) => observer,
        Err(error) => {
            drop(ledger);
            discard_intent(&jobs, &id)?;
            return Err(unavailable_io(error));
        }
    };
    drop(server);
    let setup = ProcessIdentity::read(observer.as_handle()).and_then(|identity| {
        let identity = Generation::from(identity);
        record.native.as_mut().expect("native intent").observer = Some(identity);
        record.publish(&jobs, &name)?;
        Ok(identity)
    });
    drop(ledger);
    let prepared = setup.and_then(|identity| {
        remaining(deadline, Instant::now())?;
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(data, "mcp-before-gate")?;
        send_ready(&mut client)?;
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(data, "mcp-after-gate")?;
        receive_ready(&mut client, deadline)?;
        Ok(identity)
    });
    let observer_id = match prepared {
        Ok(identity) => identity,
        Err(error) => {
            drop(client);
            let failure = observer_process::abort(&observer, error, CLEANUP)?;
            discard_intent(&jobs, &id)?;
            return Err(failure);
        }
    };
    #[cfg(nacre_nt1_cli_test)]
    fixture_cut(data, "mcp-before-release").map_err(unavailable_io)?;
    let committed = commit_handoff(launcher, &jobs, &id, observer_id, deadline);
    #[cfg(nacre_nt1_cli_test)]
    if committed.is_ok() {
        fixture_cut(data, "mcp-after-release").map_err(unavailable_io)?;
    }
    if let Err(failure) = committed {
        let record = Record::read(&jobs, &name).map_err(unavailable_io)?;
        if !record.native.is_some_and(|native| native.released) {
            drop(client);
            observer_process::terminate(&observer, CLEANUP).map_err(unavailable_io)?;
            discard_intent(&jobs, &id)?;
            return Err(failure);
        }
        sync_jobs(&jobs).map_err(unavailable_io)?;
    }
    // Closing the endpoint wakes the observer. It opens the worker gate
    // only after it verifies and syncs the committed record itself.
    drop(client);
    Ok(response)
}

fn commit_handoff(
    launcher: &Launcher,
    jobs: &Root,
    id: &str,
    observer: Generation,
    deadline: Instant,
) -> Result<(), Failure> {
    let _held = lock_until(jobs, deadline).map_err(ledger_failure)?;
    let name = progress_name(id);
    let mut record = Record::read(jobs, &name).map_err(unavailable_io)?;
    let data = launch_root(launcher)?;
    if record.principal != permitted(launcher)? {
        return Err(Code::PermissionDenied.into());
    }
    let native = record.native.as_ref().ok_or(Code::Unverified)?;
    let worker = native.worker.ok_or(Code::Unverified)?;
    if record.settled()
        || record.directory != Some(Directory::native(data.directory().identity()))
        || native.observer != Some(observer)
        || native.released
        || observer.exited().map_err(unavailable_io)?
        || worker.exited().map_err(unavailable_io)?
    {
        return Err(Code::Unverified.into());
    }
    remaining(deadline, Instant::now()).map_err(unavailable_io)?;
    record.native.as_mut().ok_or(Code::Unverified)?.released = true;
    record.pid = Some(worker.pid);
    record.publish(jobs, &name).map_err(unavailable_io)
}

fn discard_intent(jobs: &Root, id: &str) -> Result<(), Failure> {
    let _held = lock_until(jobs, Instant::now() + CLEANUP).map_err(ledger_failure)?;
    let name = progress_name(id);
    let record = match Record::read(jobs, &name) {
        Ok(record) => record,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(unavailable_io(error)),
    };
    if record.native.as_ref().is_some_and(|native| native.released) {
        return Err(Code::Unverified.into());
    }
    // A worker might still be exiting after the observer's job closed.
    // Recovery will remove this intent once it verifies the worker's exit.
    if generation_alive(record.native.and_then(|native| native.worker)).map_err(unavailable_io)? {
        return Ok(());
    }
    cleanup(jobs, id).map_err(unavailable_io)?;
    remove(jobs, &Name::text(&name).map_err(unavailable_io)?).map_err(unavailable_io)?;
    sync_jobs(jobs).map_err(unavailable_io)
}

fn home_router_arg(options: Options) -> &'static str {
    if options.home_router { "1" } else { "0" }
}

/// Blind relay mode 2 for this run (`--relay`).
fn relay_arg(options: Options) -> &'static str {
    if options.relay { "1" } else { "0" }
}

fn options(kind: &OsStr, check: &OsStr, home: &OsStr, relay: &OsStr) -> Result<Value, Failure> {
    let kind = kind.to_str().ok_or(Code::InvalidArgument)?;
    let check = check
        .to_str()
        .filter(|check| matches!(*check, "sample" | "all"))
        .ok_or(Code::InvalidArgument)?;
    let flag = |arg: &OsStr| match arg.to_str() {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => Err(Failure::from(Code::InvalidArgument)),
    };
    Ok(daemon::object([
        ("kind", Value::String(kind.into())),
        ("check", Value::String(check.into())),
        ("home_router", Value::Bool(flag(home)?)),
        ("relay", Value::Bool(flag(relay)?)),
    ]))
}

pub(crate) fn internal(args: &[OsString]) -> Option<ExitCode> {
    let [cmd, id, path, kind, check, home, relay] = args else {
        return None;
    };
    if cmd != OBSERVE && cmd != WORKER {
        return None;
    }
    let result = (|| {
        let id = id
            .to_str()
            .filter(|id| valid_id(id))
            .ok_or(Code::InvalidArgument)?;
        let fields = options(kind, check, home, relay)?;
        let pipe = std::io::stdin()
            .as_handle()
            .try_clone_to_owned()
            .map_err(unavailable_io)?;
        let mut pipe = File::from(pipe);
        receive_ready(&mut pipe, Instant::now() + HANDOFF).map_err(unavailable_io)?;
        if cmd == OBSERVE {
            observe(id, Path::new(path), fields, &mut pipe)
        } else {
            run_worker(id, Path::new(path), fields, &mut pipe)
        }
    })();
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if cmd == OBSERVE => ExitCode::from(observer_exit(&error)),
        Err(error) => ExitCode::from(worker_exit(&error)),
    })
}

fn checked_record(data: &Root, jobs: &Root, id: &str) -> Result<(Record, Generation), Failure> {
    let record = Record::read(jobs, &progress_name(id)).map_err(unavailable_io)?;
    if record.settled() || record.directory != Some(Directory::native(data.directory().identity()))
    {
        return Err(Code::PermissionDenied.into());
    }
    Ok((record, native::generation().map_err(unavailable_io)?))
}

fn observe(id: &str, path: &Path, fields: Value, client: &mut File) -> Result<(), Failure> {
    let deadline = Instant::now() + HANDOFF;
    let launcher = approved_for_start(Some(path))?;
    let data = launch_root(&launcher)?;
    let jobs = data.open_launch_jobs().map_err(unavailable_io)?;
    let held = lock_until(&jobs, deadline).map_err(ledger_failure)?;
    let (record, me) = checked_record(data, &jobs, id)?;
    let native = record.native.as_ref().ok_or(Code::PermissionDenied)?;
    if native.observer != Some(me)
        || native.worker.is_some()
        || native.released
        || record.principal != permitted(&launcher)?
    {
        return Err(Code::PermissionDenied.into());
    }
    let lease = acquire_launch_lease(&jobs, id).map_err(ledger_failure)?;
    drop(held);

    let exe = std::env::current_exe().map_err(unavailable_io)?;
    let (mut gate, worker_pipe) = sidecar_storage_pair().map_err(unavailable_io)?;
    let input = InheritedHandle::duplicate(worker_pipe.as_handle()).map_err(unavailable_io)?;
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\NUL")
        .map_err(unavailable_io)?;
    let null = InheritedHandle::duplicate(null.as_handle()).map_err(unavailable_io)?;
    let options = Options::from_fields(&fields)?;
    let mut launch = Launch::new(&exe);
    let arguments = [
        OsStr::new(WORKER),
        OsStr::new(id),
        path.as_os_str(),
        OsStr::new(options.kind),
        OsStr::new(options.check_label()),
        OsStr::new(home_router_arg(options)),
        OsStr::new(relay_arg(options)),
    ];
    launch.arguments = &arguments;
    launch.directory = exe.parent();
    launch.standard = Some([&input, &null, &null]);
    launch.measure_ancestors = true;
    let temporary = temporary_directory();
    #[cfg(nacre_nt1_cli_test)]
    let account = std::env::var_os("NACRE_NT1_TEST_ACCOUNT_HOME").ok_or(Code::Unavailable)?;
    let environment = [
        (OsStr::new("TEMP"), temporary.as_os_str()),
        (OsStr::new("TMP"), temporary.as_os_str()),
        #[cfg(nacre_nt1_cli_test)]
        (
            OsStr::new("NACRE_NT1_TEST_ACCOUNT_HOME"),
            account.as_os_str(),
        ),
    ];
    launch.environment = &environment;
    let available = nacre_host::available_memory().map_err(unavailable_io)?;
    let request = Request {
        // Leave headroom for the observer and a fresh host measurement.
        fixed_bytes: available - available / 8,
        setup_bytes: 0,
        workers: available_cpu()
            .and_then(|cpu| cpu.workers())
            .map_err(unavailable_io)?,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let suspended = launch.create(&JOBS, &request).map_err(unavailable_io)?;
    drop((worker_pipe, input, null));
    let worker = Generation::from(suspended.identity());
    let held = lock_until(&jobs, deadline).map_err(ledger_failure)?;
    let (mut record, _) = checked_record(data, &jobs, id)?;
    let native = record.native.as_mut().ok_or(Code::Unverified)?;
    if native.observer != Some(me) || native.worker.is_some() || native.released {
        return Err(Code::Unverified.into());
    }
    native.worker = Some(worker);
    record
        .publish(&jobs, &progress_name(id))
        .map_err(unavailable_io)?;
    drop(held);

    remaining(deadline, Instant::now()).map_err(unavailable_io)?;
    #[cfg(nacre_nt1_cli_test)]
    fixture_cut(data, "observer-before-ready").map_err(unavailable_io)?;
    send_ready(client).map_err(unavailable_io)?;
    #[cfg(nacre_nt1_cli_test)]
    fixture_cut(data, "observer-after-ready").map_err(unavailable_io)?;
    let completion = (|| {
        await_handoff_close(client, deadline).map_err(unavailable_io)?;
        let held = lock_until(&jobs, deadline).map_err(ledger_failure)?;
        let (record, _) = checked_record(data, &jobs, id)?;
        let native = record.native.as_ref().ok_or(Code::Unverified)?;
        if !native.released
            || native.worker != Some(worker)
            || native.observer != Some(me)
            || record.principal != permitted(&launcher)?
        {
            return Err(Code::PermissionDenied.into());
        }
        sync_jobs(&jobs).map_err(unavailable_io)?;
        drop(held);

        let child = suspended.resume().map_err(unavailable_io)?;
        supervise_worker(&child, &mut gate, data)
    })();

    let held = lock_until(&jobs, Instant::now() + CLEANUP).map_err(ledger_failure)?;
    let (mut record, _) = match checked_record(data, &jobs, id) {
        Ok(record) => record,
        Err(error) => return Err(completion.err().unwrap_or(error)),
    };
    let native = record.native.as_ref().ok_or(Code::Unverified)?;
    if native.observer != Some(me) || native.worker != Some(worker) {
        return Err(Code::Unverified.into());
    }
    if !native.released {
        return completion.map(drop);
    }
    let raw = match completion {
        Ok(raw) => raw,
        Err(failure) => {
            record.native.as_mut().ok_or(Code::Unverified)?.failure = Some(worker_exit(&failure));
            aborted()
        }
    };
    settle(&jobs, id, &mut record, raw).map_err(unavailable_io)?;
    drop(lease);
    let result = cleanup(&jobs, id).map_err(unavailable_io);
    drop(held);
    result
}

fn supervise_worker(child: &JobProcess, gate: &mut File, _data: &Root) -> Result<Outcome, Failure> {
    let ready = (|| {
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(_data, "observer-before-worker-gate")?;
        send_ready(gate)?;
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(_data, "observer-after-worker-gate")?;
        #[cfg(nacre_nt1_cli_test)]
        let timeout = fixture_worker_timeout(_data)?;
        #[cfg(not(nacre_nt1_cli_test))]
        let timeout = STARTUP;
        receive_ready(gate, Instant::now() + timeout)
    })();
    if let Err(error) = ready {
        // A graceful pre-Ready refusal carries its typed exit. A stopped
        // worker or invalid exchange is terminated via the owned job.
        let deadline = Instant::now() + CLEANUP;
        let grace = if pipe_closed(&error) {
            CLEANUP - POLL
        } else {
            POLL
        };
        let exit = child.wait(Instant::now() + grace, None);
        if let Ok(code) = exit {
            child.wait_empty(deadline).map_err(unavailable_io)?;
            return Ok(outcome(code));
        }
        let failure = unavailable_io(error);
        let code = u32::from(worker_exit(&failure));
        child
            .terminate_and_wait(code, deadline)
            .map_err(unavailable_io)?;
        return child
            .wait(deadline, None)
            .map(outcome)
            .map_err(unavailable_io);
    }
    native::wait_for_exit(child.process_handle()).map_err(unavailable_io)?;
    let deadline = Instant::now() + CLEANUP;
    let code = child.wait(deadline, None).map_err(unavailable_io)?;
    child.wait_empty(deadline).map_err(unavailable_io)?;
    Ok(outcome(code))
}

fn run_worker(id: &str, path: &Path, fields: Value, gate: &mut File) -> Result<(), Failure> {
    let launcher = approved_for_start(Some(path))?;
    let data = launch_root(&launcher)?;
    #[cfg(nacre_nt1_cli_test)]
    fixture_cut(data, "worker-after-gate").map_err(unavailable_io)?;
    let jobs = data.open_launch_jobs().map_err(unavailable_io)?;
    let (record, me) = checked_record(data, &jobs, id)?;
    let native = record.native.ok_or(Code::PermissionDenied)?;
    if !native.released
        || native.worker != Some(me)
        || native
            .observer
            .ok_or(Code::PermissionDenied)?
            .exited()
            .map_err(unavailable_io)?
        || record.principal != permitted(&launcher)?
    {
        return Err(Code::PermissionDenied.into());
    }
    native::install_worker_measurement().map_err(unavailable_io)?;
    daemon::run_inherited(&launcher, fields, id, || {
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(data, "worker-before-ready")?;
        send_ready(gate)?;
        #[cfg(nacre_nt1_cli_test)]
        fixture_cut(data, "worker-after-ready")?;
        Ok(())
    })
}

pub(in crate::local) fn write_status(data: &Root, id: &str, envelope: &[u8]) -> io::Result<()> {
    if !valid_id(id) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if envelope.len() > JSON_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let jobs = data.open_launch_jobs()?;
    let _held = lock_until(&jobs, Instant::now() + HANDOFF)?;
    let name = progress_name(id);
    let mut record = Record::read(&jobs, &name)?;
    if record.settled() || record.directory != Some(Directory::native(data.directory().identity()))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let me = native::generation()?;
    let native = record
        .native
        .as_mut()
        .ok_or(io::ErrorKind::PermissionDenied)?;
    if !native.released || native.worker != Some(me) || native.ready.is_some() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    native.ready = Some(publish_status(&jobs, id, envelope)?);
    record.publish(&jobs, &name)
}

fn open_record_sample(jobs: &Root, name: &Name) -> io::Result<PinnedFile> {
    // A caller can finish reading its atomic snapshot while the observer
    // replaces the name to publish READY or exit.
    jobs.directory()
        .open_read(name, ReaderShare::Replaceable)
        .map_err(sharing_as_would_block)
}

fn read_sample(file: &PinnedFile, max: u64, allowance: &mut Allowance) -> Result<Vec<u8>, Code> {
    let bytes = file
        .stamp()
        .map_err(|error| failure_code(unavailable_io(error)))?
        .length;
    let mut raw = read_buffer(bytes, max, allowance)?;
    file.io()
        .read_exact_at(0, &mut raw)
        .map_err(|error| failure_code(unavailable_io(error.error)))?;
    Ok(raw)
}

pub(super) fn read_record_sample(
    jobs: &Root,
    name: &str,
    max: u64,
    allowance: &mut Allowance,
) -> Result<Option<Vec<u8>>, Code> {
    let name = Name::text(name).map_err(|_| Code::Unverified)?;
    match open_record_sample(jobs, &name) {
        Ok(file) => read_sample(&file, max, allowance).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failure_code(unavailable_io(error))),
    }
}

pub(super) fn read_progress(
    jobs: &LaunchJobs,
    id: &str,
    record: &Record,
    allowance: &mut Allowance,
) -> Result<(Option<Vec<u8>>, Option<Code>), Code> {
    let saved_failure = record.native.as_ref().and_then(|native| native.failure);
    let exit_error = saved_failure
        .map(i32::from)
        .or_else(|| record.exit.and_then(|outcome| outcome.code))
        .and_then(worker_failure)
        .map(|(_, failure)| failure_code(failure));
    let Some(ready) = record.native.as_ref().and_then(|native| native.ready) else {
        return Ok((None, exit_error));
    };
    let name = status_name(id);
    let dir = jobs.0.directory();
    let file = dir
        .open_read(
            &Name::text(&name).map_err(|_| Code::Unverified)?,
            ReaderShare::Pinned,
        )
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Code::Unverified
            } else {
                failure_code(unavailable_io(error))
            }
        })?;
    if ready.file != Directory::native(file.identity()) {
        return Err(Code::Unverified);
    }
    let raw = read_sample(&file, JSON_BYTES as u64 + 1, allowance)?;
    if ready.digest != *blake3::hash(&raw).as_bytes() {
        return Err(Code::Unverified);
    }
    Ok((Some(raw), exit_error))
}

#[cfg(nacre_nt1_cli_test)]
fn fixture_worker_timeout(data: &Root) -> io::Result<Duration> {
    match private::read(data, "test-launch-worker-timeout", 4) {
        Ok(raw) => {
            let seconds = std::str::from_utf8(&raw)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .filter(|&value| value != 0 && value <= STARTUP.as_secs())
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(Duration::from_secs(seconds))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(STARTUP),
        Err(error) => Err(error),
    }
}

#[cfg(nacre_nt1_cli_test)]
fn fixture_cut(data: &Root, cut: &str) -> io::Result<()> {
    let selected = match private::read(data, "test-launch-cut", 64) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !selected
        .split(|&byte| byte == b',')
        .any(|name| name == cut.as_bytes())
    {
        return Ok(());
    }
    // A test acts on the barrier as soon as its name exists.
    private::publish_new_durable(
        data,
        &format!("test-launch-paused-{cut}"),
        &serde_json::to_vec(&native::generation()?)?,
    )?;
    let deadline = Instant::now() + STARTUP;
    loop {
        match private::read(data, &format!("test-launch-release-{cut}"), 64) {
            Ok(release) if release == cut.as_bytes() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => wait_slice(deadline)?,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "tests/launch_windows.rs"]
mod tests;
