//! Host-authorized starts of the foreground node from MCP.

use std::{
    ffi::OsString,
    io::{self, Read},
    path::Path,
};

use std::process::ExitCode;
#[cfg(any(test, windows, nacre_nt1_cli_test))]
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::{
    collections::BTreeMap,
    fs::{File, TryLockError},
    io::Write,
    os::fd::AsFd,
    os::unix::{
        fs::MetadataExt,
        process::{CommandExt, ExitStatusExt},
    },
    process::{Command, Stdio},
};

#[cfg(unix)]
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use serde::{Deserialize, Serialize};

use crate::failure::Failure;
#[cfg(unix)]
use crate::failure::ListenerCapacity;
use nacre_codec::Hash;
use nacre_order::node::At;

use super::{
    auth::{Auth, DataLock, decision, unix_ms},
    branch,
    codec::{OperationCodec, Value, decode_document, encode_document, encode_error_with_text},
    daemon::{self, Options},
    grants::{self, Client, Subject},
    jobs::Allowance,
    launcher::{Launcher, RootKind, approved_for_start},
    manifest::schema::{ACTIVE_JOBS, Code, JSON_BYTES, RETAINED_JOBS},
    private,
    roots::Root,
};

#[cfg(windows)]
#[path = "daemon/launch_windows.rs"]
mod windows;
#[cfg(windows)]
pub(crate) use windows::internal;
#[cfg(windows)]
pub(super) use windows::{Ledger, lock_ledger, start, write_status};

const OBSERVE: &str = "__observe-launch";
const WORKER: &str = "__run-launch";
const READY: u8 = 1;
const RECORD_BYTES: u64 = 8192;
const RECORD_VERSION: u8 = 4;

fn parse_ready(bytes: &[u8]) -> io::Result<()> {
    if bytes == [READY] {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

#[cfg(any(test, windows))]
fn remaining(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}
const OBSERVER_SHORT_DESCRIPTORS: u8 = 3;
const OBSERVER_PERMISSION_DENIED: u8 = 4;
const OBSERVER_SHORT_CAPACITY: u8 = 5;
const OBSERVER_SHORT_STORAGE: u8 = 6;
const OBSERVER_TOO_LARGE: u8 = 7;
const OBSERVER_MISSING_DATA: u8 = 8;
const OBSERVER_UNVERIFIED: u8 = 9;
const OBSERVER_INTERNAL: u8 = 10;

const OBSERVER_MEASUREMENT_UNAVAILABLE: u8 = 11;
const OBSERVER_HOST_ACCESS_DENIED: u8 = 12;
const OBSERVER_NODE_NOT_RUNNING: u8 = 13;

pub(super) fn observer_exit(error: &Failure) -> u8 {
    #[cfg(unix)]
    use crate::failure::RefusalReason;

    #[cfg(unix)]
    match error.reason() {
        Some(RefusalReason::Verification(_)) => OBSERVER_UNVERIFIED,
        Some(RefusalReason::DescriptorShortage) => OBSERVER_SHORT_DESCRIPTORS,
        Some(RefusalReason::StorageShort) => OBSERVER_SHORT_STORAGE,
        Some(RefusalReason::CapacityShort) => OBSERVER_SHORT_CAPACITY,
        Some(RefusalReason::MeasurementUnavailable) => OBSERVER_MEASUREMENT_UNAVAILABLE,
        Some(RefusalReason::HostAccessDenied) => OBSERVER_HOST_ACCESS_DENIED,
        Some(RefusalReason::HandleNotApproved) => OBSERVER_PERMISSION_DENIED,
        Some(RefusalReason::NodeNotRunning) => OBSERVER_NODE_NOT_RUNNING,
        Some(
            RefusalReason::WindowPassed
            | RefusalReason::ActiveTrialBackend
            | RefusalReason::WorkLimitExceeded
            | RefusalReason::StampExhausted
            | RefusalReason::NoTrainingSession
            | RefusalReason::DrawProofPending
            | RefusalReason::AssistedBuildRecipe,
        ) => 1,
        None => match error.details().1 {
            Code::PermissionDenied => OBSERVER_PERMISSION_DENIED,
            Code::TooLarge => OBSERVER_TOO_LARGE,
            Code::MissingData => OBSERVER_MISSING_DATA,
            Code::Unverified => OBSERVER_UNVERIFIED,
            Code::Internal => OBSERVER_INTERNAL,
            _ => 1,
        },
    }
    #[cfg(windows)]
    match error.details().1 {
        Code::PermissionDenied => OBSERVER_PERMISSION_DENIED,
        Code::LimitExceeded => OBSERVER_SHORT_CAPACITY,
        Code::Busy => OBSERVER_BUSY,
        Code::TooLarge => OBSERVER_TOO_LARGE,
        Code::MissingData => OBSERVER_MISSING_DATA,
        Code::Unverified => OBSERVER_UNVERIFIED,
        Code::Internal => OBSERVER_INTERNAL,
        _ => 1,
    }
}

#[cfg(windows)]
const OBSERVER_BUSY: u8 = 14;

pub(super) fn observer_refusal(status: Option<i32>) -> Failure {
    #[cfg(unix)]
    use crate::failure::RefusalReason;

    match status.and_then(|code| u8::try_from(code).ok()) {
        #[cfg(unix)]
        Some(OBSERVER_SHORT_DESCRIPTORS) => {
            Failure::ListenerCapacity(ListenerCapacity::ShortDescriptors)
        }
        #[cfg(unix)]
        Some(OBSERVER_SHORT_CAPACITY) => Failure::CapacityShort,
        #[cfg(unix)]
        Some(OBSERVER_SHORT_STORAGE) => Failure::StorageShort,
        #[cfg(unix)]
        Some(OBSERVER_MEASUREMENT_UNAVAILABLE) => {
            Failure::Refused(RefusalReason::MeasurementUnavailable)
        }
        #[cfg(unix)]
        Some(OBSERVER_HOST_ACCESS_DENIED) => Failure::Refused(RefusalReason::HostAccessDenied),
        #[cfg(windows)]
        Some(OBSERVER_SHORT_DESCRIPTORS | OBSERVER_SHORT_CAPACITY | OBSERVER_SHORT_STORAGE) => {
            Failure::Interface(Code::LimitExceeded)
        }
        #[cfg(windows)]
        Some(OBSERVER_HOST_ACCESS_DENIED) => Failure::Interface(Code::PermissionDenied),
        #[cfg(windows)]
        Some(OBSERVER_BUSY) => Failure::Interface(Code::Busy),
        Some(OBSERVER_NODE_NOT_RUNNING) => Failure::DaemonUnavailable,
        Some(OBSERVER_PERMISSION_DENIED) => Code::PermissionDenied.into(),
        Some(OBSERVER_TOO_LARGE) => Code::TooLarge.into(),
        Some(OBSERVER_MISSING_DATA) => Code::MissingData.into(),
        Some(OBSERVER_UNVERIFIED) => Code::Unverified.into(),
        Some(OBSERVER_INTERNAL) => Code::Internal.into(),
        _ => Code::Unavailable.into(),
    }
}

// A worker's private status carries both the documented exit and the mapped
// failure. Its JSON report can fail independently of this process exit.
const WORKER_KIND_BITS: u8 = 6;
const WORKER_INTERFACE: u8 = 16;
#[cfg(unix)]
const WORKER_BIND_DENIED: u8 = 14;
const WORKER_DATA_ROOT_DENIED: u8 = 15;
// This order is part of the wait marker format. Add new codes at the end.
const WORKER_CODES: &[Code] = &[
    Code::InvalidArgument,
    Code::TooLarge,
    Code::Unauthenticated,
    Code::PermissionDenied,
    Code::HumanActionRequired,
    Code::InsufficientFunds,
    Code::LimitExceeded,
    Code::WrongBranch,
    Code::StaleCursor,
    Code::StaleReference,
    Code::MissingData,
    Code::Unverified,
    Code::Unsupported,
    Code::Busy,
    Code::NotFound,
    Code::Expired,
    Code::Cancelled,
    Code::Unavailable,
    Code::Internal,
];
const _: () = assert!(WORKER_INTERFACE as usize + WORKER_CODES.len() <= 1 << WORKER_KIND_BITS);

fn worker_exit(failure: &Failure) -> u8 {
    let (exit, code, _, _) = failure.details();
    #[cfg(unix)]
    let kind = if failure.reason().is_some() {
        observer_exit(failure)
    } else if matches!(failure, Failure::ListenerBindDenied) {
        WORKER_BIND_DENIED
    } else if matches!(failure, Failure::DataRootDenied) {
        WORKER_DATA_ROOT_DENIED
    } else {
        WORKER_CODES
            .iter()
            .position(|&candidate| candidate == code)
            .map_or(OBSERVER_INTERNAL, |index| {
                WORKER_INTERFACE + u8::try_from(index).expect("interface error codes fit")
            })
    };
    #[cfg(windows)]
    let kind = if matches!(failure, Failure::DataRootDenied) {
        WORKER_DATA_ROOT_DENIED
    } else {
        WORKER_INTERFACE
            + WORKER_CODES
                .iter()
                .position(|&candidate| candidate == code)
                .map_or_else(
                    || u8::try_from(WORKER_CODES.len() - 1).expect("interface error codes fit"),
                    |index| u8::try_from(index).expect("interface error codes fit"),
                )
    };
    (exit << WORKER_KIND_BITS) | kind
}

fn worker_failure(status: i32) -> Option<(i32, Failure)> {
    let status = u8::try_from(status).ok()?;
    let exit = i32::from(status >> WORKER_KIND_BITS);
    if exit == 0 {
        return None;
    }
    let kind = status & ((1 << WORKER_KIND_BITS) - 1);
    let failure = match kind {
        OBSERVER_SHORT_DESCRIPTORS
        | OBSERVER_PERMISSION_DENIED
        | OBSERVER_SHORT_CAPACITY
        | OBSERVER_SHORT_STORAGE
        | OBSERVER_MEASUREMENT_UNAVAILABLE
        | OBSERVER_HOST_ACCESS_DENIED
        | OBSERVER_NODE_NOT_RUNNING => observer_refusal(Some(i32::from(kind))),
        OBSERVER_INTERNAL => Code::Internal.into(),
        #[cfg(unix)]
        WORKER_BIND_DENIED => Failure::ListenerBindDenied,
        WORKER_DATA_ROOT_DENIED => Failure::DataRootDenied,
        WORKER_INTERFACE.. => {
            let code = *WORKER_CODES.get(usize::from(kind - WORKER_INTERFACE))?;
            #[cfg(windows)]
            return Some((exit, Failure::Interface(code)));
            #[cfg(unix)]
            let (message, hint) = crate::failure::generic_error_text(code);
            #[cfg(unix)]
            Failure::StatusRead {
                code,
                message,
                hint: hint.into(),
            }
        }
        _ => return None,
    };
    Some((exit, failure))
}

/// Publish the foreground result before serving. Stdout holds the lease and
/// carries worker failures separately from the result.
#[cfg(unix)]
pub(super) fn write_status(data: &Root, id: &str, envelope: &[u8]) -> io::Result<()> {
    let jobs = data.open_launch_jobs()?;
    private::check_private_dir(&jobs)?;
    let lease = fs::statat(
        jobs.launcher_dir(),
        format!("{id}.lease"),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    let inherited = fs::fstat(std::io::stdout())?;
    if (lease.st_dev, lease.st_ino) != (inherited.st_dev, inherited.st_ino) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    publish_status(&jobs, id, |file| {
        crate::failure::write_json_envelope(file, envelope)?;
        file.sync_all()
    })?;
    jobs.launcher_dir().sync_all()
}

#[cfg(unix)]
fn publish_status(
    jobs: &Root,
    id: &str,
    write: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let staging = format!(".{id}.status.tmp");
    let name = format!("{id}.status");
    let dir = jobs.launcher_dir();
    // The worker is the sole publisher until it exits. Settlement may then
    // discard staging left behind by a process that ended before the rename.
    remove(jobs, &staging)?;
    let file = jobs.create_private(&staging)?;
    let result =
        write(&file).and_then(
            |()| match fs::renameat(dir, staging.as_str(), dir, name.as_str()) {
                Ok(()) => Ok(()),
                Err(error) => {
                    let installed = fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW);
                    if installed.ok().zip(fs::fstat(&file).ok()).is_some_and(
                        |(installed, staged)| {
                            (installed.st_dev, installed.st_ino) == (staged.st_dev, staged.st_ino)
                        },
                    ) {
                        Ok(())
                    } else {
                        Err(error.into())
                    }
                }
            },
        );
    if result.is_err() {
        let _ = remove(jobs, &staging);
    }
    result
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct Directory {
    device: u64,
    inode: u64,
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_id: Option<[u8; 16]>,
}

#[cfg(unix)]
impl Directory {
    fn of(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct Outcome {
    code: Option<i32>,
    signal: Option<i32>,
}

#[derive(Deserialize, Serialize)]
struct Record {
    version: u8,
    principal: String,
    pid: Option<u32>,
    exit: Option<Outcome>,
    // Version 1 records predate the observer and have no directory or lease.
    #[serde(default)]
    directory: Option<Directory>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cancelled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    observation_lost: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention_time: Option<(i64, i64)>,
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<windows::NativeRecord>,
}

impl Record {
    fn read(jobs: &Root, name: &str) -> io::Result<Self> {
        #[cfg(unix)]
        return Self::decode(&private::read(jobs, name, RECORD_BYTES)?);
        #[cfg(windows)]
        return match private::sample(jobs, name, RECORD_BYTES, |_| Ok(()))? {
            private::Sample::Checked(raw, ()) => Self::decode(&raw),
            private::Sample::Absent => Err(io::ErrorKind::NotFound.into()),
            private::Sample::Replaced => Err(io::ErrorKind::WouldBlock.into()),
        };
    }

    fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() as u64 > RECORD_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let record: Self = serde_json::from_slice(raw)?;
        let valid = match record.version {
            1 => true,
            2 => record.directory.is_some(),
            // Version 1 records can be upgraded once their exit is known.
            3 | RECORD_VERSION => record.directory.is_some() || record.settled(),
            _ => false,
        };
        if !valid {
            return Err(io::ErrorKind::InvalidData.into());
        }
        #[cfg(windows)]
        if let Some(native) = &record.native
            && (record.version != RECORD_VERSION
                || !record
                    .directory
                    .is_some_and(|directory| directory.native_id.is_some())
                || !native.consistent(&record))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(record)
    }

    fn publish(&self, jobs: &Root, name: &str) -> io::Result<()> {
        self.replace(jobs, name)?;
        sync_jobs(jobs)
    }

    fn replace(&self, jobs: &Root, name: &str) -> io::Result<()> {
        private::replace(jobs, name, &self.encode()?)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let raw = serde_json::to_vec(self)?;
        if raw.len() as u64 > RECORD_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(raw)
    }

    fn settled(&self) -> bool {
        self.exit.is_some() || self.cancelled
    }
}

pub(super) struct LaunchJobs(Root);

pub(super) struct Progress {
    pub(super) at: Option<At>,
    pub(super) state: &'static str,
    pub(super) done: u64,
    pub(super) error: Option<Code>,
}

impl LaunchJobs {
    pub(super) fn open(data: &Root) -> Result<Option<Self>, Code> {
        match data.open_launch_jobs() {
            Ok(jobs) => {
                private::check_private_dir(&jobs)
                    .map_err(|error| failure_code(permission_io(error)))?;
                Ok(Some(Self(jobs)))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failure_code(unavailable_io(error))),
        }
    }

    fn record(
        &self,
        id: &str,
        principal: &str,
        allowance: &mut Allowance,
    ) -> Result<Option<Record>, Code> {
        let name = format!("{id}.json");
        let Some(raw) = self.read(&name, RECORD_BYTES, allowance)? else {
            return Ok(None);
        };
        let record = Record::decode(&raw).map_err(|_| Code::Unverified)?;
        // An unpublished intent has no PID and could not return a Job.
        Ok((record.principal == principal && record.pid.is_some()).then_some(record))
    }

    pub(super) fn ids(
        &self,
        principal: &str,
        allowance: &mut Allowance,
    ) -> Result<Vec<Hash>, Code> {
        let mut ids = Vec::new();
        let mut failure = None;
        let result = self.0.visit_regular_files(usize::MAX, |name| {
            let visit = (|| {
                allowance.charge(1, 0)?;
                if let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id))
                    && self.record(id, principal, allowance)?.is_some()
                {
                    let bytes = size_of::<Hash>() as u64;
                    allowance.charge(bytes, bytes)?;
                    ids.try_reserve_exact(1).map_err(|_| Code::LimitExceeded)?;
                    allowance.memory -= bytes;
                    ids.push(
                        *blake3::Hash::from_hex(id)
                            .map_err(|_| Code::Unverified)?
                            .as_bytes(),
                    );
                }
                Ok(())
            })();
            visit.map_err(|code| {
                failure = Some(code);
                io::ErrorKind::Other.into()
            })
        });
        result.map_err(|error| failure.unwrap_or_else(|| failure_code(unavailable_io(error))))?;
        ids.sort_unstable();
        Ok(ids)
    }

    pub(super) fn progress(
        &self,
        id: Hash,
        principal: &str,
        allowance: &mut Allowance,
    ) -> Result<Progress, Code> {
        let id = blake3::Hash::from_bytes(id).to_hex();
        let record = self
            .record(id.as_str(), principal, allowance)?
            .ok_or(Code::NotFound)?;
        #[cfg(windows)]
        let (raw, exit_error) = windows::read_progress(self, id.as_str(), &record, allowance)?;
        #[cfg(unix)]
        let (raw, exit_error) = (
            self.read(&format!("{id}.status"), JSON_BYTES as u64 + 1, allowance)?,
            None,
        );
        let mut at = None;
        let mut error = exit_error;
        let mut ready = false;
        if let Some(raw) = raw
            && !raw.is_empty()
        {
            let envelope = OperationCodec::new("node/status")?
                .decode_response(raw.strip_suffix(b"\n").unwrap_or(&raw))
                .map_err(|_| Code::Unverified)?;
            if let Some(status) = envelope.get("data") {
                at = Some(branch::at(status.get("head").ok_or(Code::Unverified)?)?);
                ready = true;
            } else {
                error = envelope
                    .get("error")
                    .and_then(|error| error.get("code"))
                    .and_then(Value::as_str)
                    .and_then(Code::parse);
            }
        }
        let (state, done, error) = if record.cancelled {
            ("cancelled", 0, Some(Code::Cancelled))
        } else if let Some(code) = error {
            ("failed", 0, Some(code))
        } else if let Some(exit) = record.exit {
            #[cfg(unix)]
            let complete = exit.code == Some(0) && exit.signal.is_none();
            #[cfg(windows)]
            let complete =
                exit.code == Some(0) && exit.signal.is_none() && (record.native.is_none() || ready);
            if complete {
                ("complete", 1, None)
            } else {
                ("failed", u64::from(ready), Some(Code::Unavailable))
            }
        } else {
            ("running", u64::from(ready), None)
        };
        Ok(Progress {
            at,
            state,
            done,
            error,
        })
    }

    fn read(
        &self,
        name: &str,
        max: u64,
        allowance: &mut Allowance,
    ) -> Result<Option<Vec<u8>>, Code> {
        #[cfg(windows)]
        return windows::read_record_sample(&self.0, name, max, allowance);
        #[cfg(unix)]
        {
            let mut file = match self.0.open_read(name) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(failure_code(unavailable_io(error))),
            };
            let bytes = file
                .metadata()
                .map_err(|error| failure_code(unavailable_io(error)))?
                .len();
            let mut raw = read_buffer(bytes, max, allowance)?;
            file.read_exact(&mut raw)
                .map_err(|error| failure_code(unavailable_io(error)))?;
            if file
                .read(&mut [0])
                .map_err(|error| failure_code(unavailable_io(error)))?
                != 0
            {
                return Err(Code::Unverified);
            }
            Ok(Some(raw))
        }
    }
}

fn read_buffer(bytes: u64, max: u64, allowance: &mut Allowance) -> Result<Vec<u8>, Code> {
    if bytes > max {
        return Err(Code::Unverified);
    }
    let charge = bytes.checked_mul(8).ok_or(Code::LimitExceeded)?;
    allowance.charge(charge, charge)?;
    let len = usize::try_from(bytes).map_err(|_| Code::LimitExceeded)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(len)
        .map_err(|_| Code::LimitExceeded)?;
    raw.resize(len, 0);
    Ok(raw)
}

const PERMISSION: &str = "mcp-launch.json";

fn failure_code(error: Failure) -> Code {
    #[cfg(unix)]
    return error.request_code();
    #[cfg(windows)]
    return error.details().1;
}

fn permission_io(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::startup_io(error, Code::PermissionDenied.into());
    #[cfg(windows)]
    return super::grants::host_io(error, Code::PermissionDenied);
}

fn unavailable_io(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::required_io(error, Code::Unavailable);
    #[cfg(windows)]
    return super::grants::host_io(error, Code::Unavailable);
}

fn permitted(launcher: &Launcher) -> Result<String, Failure> {
    Ok(launch_subject(launcher)?.principal)
}

fn launch_subject(launcher: &Launcher) -> Result<Subject, Failure> {
    private::check_config_dir(launcher.config()).map_err(permission_io)?;
    let raw =
        private::read_config(launcher.config(), PERMISSION, RECORD_BYTES).map_err(|error| {
            #[cfg(windows)]
            if error.kind() == io::ErrorKind::FileTooLarge {
                return Failure::Interface(Code::TooLarge);
            }
            permission_io(error)
        })?;
    let policy = launch_permission(&raw)?;
    let subject = Launcher::subject_for_start(launcher.config(), Client::Mcp)?;
    if policy.get("version") != Some(&Value::Integer(1))
        || policy.get("data").and_then(Value::as_str) != launcher.data_path().to_str()
        || policy.get("principal").and_then(Value::as_str) != Some(&subject.principal)
    {
        return Err(Code::PermissionDenied.into());
    }
    Ok(subject)
}

pub(super) const START_OPERATION: &str = "node/start";

pub(super) fn review(launcher: &Launcher, fields: &Value) -> Result<decision::Review, Failure> {
    let subject = launch_subject(launcher)?;
    let options = Options::from_fields(fields)?;
    let data = launch_root(launcher)?;
    let _writer = Auth::lock_data_for_start(data, launcher.config())?;
    review_terms(launcher, data, &subject, fields, options)
}

fn review_terms(
    launcher: &Launcher,
    data: &Root,
    subject: &Subject,
    fields: &Value,
    options: Options,
) -> Result<decision::Review, Failure> {
    use serde_json::json;

    let scope = grants::approved_scope(launcher.config(), subject)?;
    let point = launch_point(launcher, data, options)?;
    if point.is_some_and(|at| {
        (at.network, at.fork) != (subject.net.network_id(), subject.net.fork_id())
    }) {
        return Err(Code::WrongBranch.into());
    }
    let consent = super::hub::consent(launcher.config(), subject)?;
    if let Some(consent) = &consent {
        consent.caps(super::units::WorkHeight::new(
            point.map_or(0, |at| at.height),
        ))?;
    }
    let mut canonical = Vec::new();
    super::codec::write_value(&mut canonical, fields, 0).map_err(Failure::input_io)?;
    Ok(decision::Review::new(
        data,
        subject,
        START_OPERATION,
        &canonical,
        json!({
            "point": point.map(decision::point),
            "data": launcher.data_path(),
            "effect": "start a local node process",
            "kind": options.kind,
            "check": options.check_label(),
            "home_router": options.home_router,
            "host_scope": scope.names().collect::<Vec<_>>(),
            "host_consent": consent.map(|row| row.review()),
        }),
    )?)
}

fn launch_point(launcher: &Launcher, data: &Root, options: Options) -> Result<Option<At>, Failure> {
    if options.check.is_some() && daemon::recorded_check(data)?.is_some() {
        return super::snapshots::inspect(data, launcher.data_path(), |node| {
            if node.inspection_incomplete()
                || node.inspection_needs_head_repair()
                || node.conflict().is_some()
            {
                return Err(nacre_order::node::Failure::Pending);
            }
            node.read(nacre_order::node::Select::Head)
                .map(|pin| Some(pin.at()))
        });
    }
    let (definition, _) = crate::status::definition_root(data)?;
    match definition.open_read("genesis.nbe") {
        Ok(_) => {
            let (genesis, _) = crate::status::local_genesis(data)?;
            Ok(Some(At {
                network: genesis.network.id(),
                fork: 0,
                height: 0,
                block_id: genesis.hash(),
            }))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Failure::input_io(error)),
    }
}

struct ApprovedStart<'a> {
    principal: String,
    options: Options,
    data: &'a Root,
    writer: DataLock,
    expires_ms: u64,
}

fn approved_start<'a>(
    launcher: &'a Launcher,
    fields: &Value,
    reference: Option<&str>,
) -> Result<ApprovedStart<'a>, Failure> {
    let subject = launch_subject(launcher)?;
    let options = Options::from_fields(fields)?;
    let reference = reference.ok_or(Code::HumanActionRequired)?;
    let data = launch_root(launcher)?;
    let writer = Auth::lock_data_for_start(data, launcher.config())?;
    let review = review_terms(launcher, data, &subject, fields, options)?;
    let expires_ms = decision::take(launcher.config(), reference, review.binding()?, unix_ms)?;
    Ok(ApprovedStart {
        principal: subject.principal,
        options,
        data,
        writer,
        expires_ms,
    })
}

fn check_launch_deadline(expires_ms: u64) -> Result<(), Failure> {
    if unix_ms()? >= expires_ms {
        return Err(Code::StaleReference.into());
    }
    Ok(())
}

fn launch_permission(raw: &[u8]) -> Result<Value, Code> {
    if raw.len() as u64 > RECORD_BYTES {
        return Err(Code::TooLarge);
    }
    decode_document(raw, "{version:U,principal:Label,data:Text}")
        .map_err(|_| Code::PermissionDenied)
}

#[cfg(unix)]
pub(super) type Ledger = Root;

/// Lock both ledgers' slot admission using a separately opened descriptor.
#[cfg(unix)]
pub(super) fn lock_ledger(data: &Root) -> Result<Ledger, Failure> {
    let jobs = data.launch_jobs().map_err(unavailable_io)?;
    private::check_private_dir(&jobs).map_err(permission_io)?;
    jobs.launcher_dir().lock().map_err(unavailable_io)?;
    Ok(jobs)
}

pub(super) fn reserve_job(
    ledger: &Root,
    principal: nacre_codec::Hash,
    active: usize,
    retained: usize,
) -> Result<(), Failure> {
    let usage = scan_records(ledger, principal).map_err(unavailable_io)?;
    match usage.admit(active, retained) {
        Admission::Allowed => sync_jobs(ledger).map_err(unavailable_io),
        Admission::Full | Admission::Legacy(_) => Err(Code::Busy.into()),
    }
}

#[cfg(unix)]
fn sync_jobs(jobs: &Root) -> io::Result<()> {
    jobs.launcher_dir().sync_all()
}

#[cfg(windows)]
use windows::{scan_records, sync_jobs};

fn admit_launch(
    data: &Root,
    ledger: &Root,
    principal: nacre_codec::Hash,
) -> Result<Admission, Failure> {
    let usage = scan_records(ledger, principal).map_err(unavailable_io)?;
    let admission = usage.admit(0, 0);
    if admission != Admission::Allowed {
        return Ok(admission);
    }
    let (active, retained) = super::jobs::Jobs::stored_slots(data, principal)?;
    Ok(usage.admit(active, retained))
}

#[cfg(unix)]
pub(super) fn start(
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
    let jobs = lock_ledger(data)?;
    let lock = jobs.launcher_dir();
    let principal_key = super::jobs::principal_key(&principal);
    match admit_launch(data, &jobs, principal_key)? {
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
    data.check_writer_path(launcher.data_path())
        .map_err(permission_io)?;
    let mut random = [0; 32];
    getrandom::fill(&mut random)
        .map_err(|error| Failure::startup_io(private::random_io(error), Code::Internal.into()))?;
    let id = blake3::Hash::from_bytes(random).to_hex().to_string();
    let progress = format!("{id}.json");
    let status_name = format!("{id}.status");
    let response = encode_document(
        &Value::Object(
            [
                ("ok".into(), Value::Bool(true)),
                (
                    "data".into(),
                    Value::Object([("job_id".into(), Value::String(id.clone()))].into()),
                ),
            ]
            .into(),
        ),
        "{ok:true,data:Job}",
    )?;
    let record = Record {
        version: RECORD_VERSION,
        principal,
        pid: None,
        exit: None,
        directory: Some(Directory::of(data.launcher_dir()).map_err(unavailable_io)?),
        cancelled: false,
        observation_lost: false,
        retention_time: None,
    };
    check_launch_deadline(expires_ms)?;
    record.publish(&jobs, &progress).map_err(unavailable_io)?;
    // Readers can open the placeholder as soon as the Job is acknowledged.
    let placeholder = jobs.create_private(&status_name).map_err(unavailable_io)?;
    placeholder.sync_all().map_err(unavailable_io)?;
    drop(placeholder);
    let lease = jobs
        .create_private(&format!("{id}.lease"))
        .map_err(unavailable_io)?;
    lease.lock().map_err(unavailable_io)?;
    reserve_outcome_space(&jobs, &id).map_err(unavailable_io)?;
    lease
        .sync_all()
        .and_then(|()| lock.sync_all())
        .map_err(unavailable_io)?;

    // The observer hands the approved root to a worker that takes its own writer.
    drop(writer);
    let mut observer = command()
        .and_then(|mut command| {
            command
                .arg(OBSERVE)
                .arg(&id)
                .arg(launcher.data_path())
                .args(launch_args(options))
                .process_group(0)
                .stdin(data.launcher_dir().try_clone()?)
                .stdout(lease)
                .stderr(Stdio::piped())
                .spawn()
        })
        .map_err(unavailable_io)?;
    lock.unlock().map_err(unavailable_io)?;
    let mut reply = [0];
    let acknowledgment = observer
        .stderr
        .take()
        .expect("piped observer acknowledgment")
        .read_exact(&mut reply);
    let refusal = match acknowledgment {
        Ok(()) if parse_ready(&reply).is_ok() => None,
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Some(
            observer
                .wait()
                .map(|exit| observer_refusal(exit.code()))
                .unwrap_or_else(unavailable_io),
        ),
        Err(error) => Some(unavailable_io(error)),
        Ok(()) => Some(Code::Unavailable.into()),
    };
    let refusal = refusal.and_then(|refusal| {
        let published = lock.lock().and_then(|()| {
            reconcile_acknowledgment(&jobs, &id, || {
                if observer.try_wait()?.is_none() {
                    observer.kill()?;
                }
                Ok(())
            })
        });
        match published {
            Ok(true) => None,
            Ok(false) => Some(refusal),
            Err(error) => Some(unavailable_io(error)),
        }
    });
    // This thread only reaps the observer while MCP lives.
    let _ = std::thread::Builder::new()
        .name("nacre-launch-reaper".into())
        .spawn(move || {
            let _ = observer.wait();
        });
    if let Some(refusal) = refusal {
        return Err(refusal);
    }
    #[cfg(nacre_nt1_cli_test)]
    let _pressure = super::daemon::descriptor_fixture::hold_step("after-acknowledgment");
    Ok(response)
}

// The observer checks the same intent while holding this lock through PID
// publication. Removing an unpublished intent revokes the worker's gate.
#[cfg(unix)]
fn reconcile_acknowledgment(
    jobs: &Root,
    id: &str,
    stop_observer: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    let name = format!("{id}.json");
    match Record::read(jobs, &name) {
        Ok(record) if record.pid.is_some() => Ok(true),
        Ok(_) => {
            if let Err(error) = remove(jobs, &name) {
                // This intent has no PID under the lock. With storage unable
                // to revoke it, stop its observer before releasing that lock.
                stop_observer()?;
                return Err(error);
            }
            jobs.launcher_dir().sync_all()?;
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn launch_root(launcher: &Launcher) -> Result<&Root, Failure> {
    let data = launcher
        .root(RootKind::Data)
        .map_err(|_| Code::PermissionDenied)?;
    private::check_private_dir(data).map_err(permission_io)?;
    data.check_writer_path(launcher.data_path())
        .map_err(permission_io)?;
    Ok(data)
}

pub(super) fn recover(launcher: &Launcher) -> io::Result<()> {
    let Ok(principal) = permitted(launcher) else {
        return Ok(());
    };
    let Ok(data) = launch_root(launcher) else {
        return Ok(());
    };
    let jobs = match data.open_launch_jobs() {
        Ok(jobs) => jobs,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    private::check_private_dir(&jobs)?;
    #[cfg(unix)]
    jobs.launcher_dir().lock()?;
    #[cfg(windows)]
    let _ledger = windows::try_lock(&jobs)?;
    scan_records(&jobs, super::jobs::principal_key(&principal))?;
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(unix)]
fn lease_unlocked(jobs: &Root, id: &str) -> io::Result<bool> {
    let lease = match jobs.open_read(&format!("{id}.lease")).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            // Version 2 observers held their lease on the result itself.
            jobs.open_read(&format!("{id}.status"))
        } else {
            Err(error)
        }
    }) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    match lease.try_lock_shared() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(unix)]
fn remove(jobs: &Root, name: &str) -> io::Result<()> {
    match fs::unlinkat(jobs.launcher_dir(), name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn file_size(jobs: &Root, name: &str) -> io::Result<Option<u64>> {
    match fs::statat(jobs.launcher_dir(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => u64::try_from(stat.st_size)
            .map(Some)
            .map_err(|_| io::ErrorKind::InvalidData.into()),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn read_result(jobs: &Root, name: &str) -> io::Result<Vec<u8>> {
    let size = file_size(jobs, name)?.unwrap_or(0);
    if size == 0 {
        return Ok(Vec::new());
    }
    private::read(jobs, name, size)
}

#[cfg(unix)]
fn reserve_outcome_space(jobs: &Root, id: &str) -> io::Result<()> {
    let space = fs::fstatvfs(jobs.launcher_dir())?;
    let unit = space.f_frsize.max(space.f_bsize);
    let unit = usize::try_from(unit)
        .ok()
        .filter(|&unit| unit != 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut block = Vec::new();
    block
        .try_reserve_exact(unit)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    // Reserve a data extent on this volume even with compression enabled.
    // Recovery can release it before attempting another metadata update.
    block.resize(unit, 0);
    getrandom::fill(&mut block).map_err(private::random_io)?;
    let mut reserve = jobs.create_private(&format!("{id}.reserve"))?;
    reserve.write_all(&block)?;
    reserve.sync_all()
}

#[cfg(unix)]
fn release_outcome_space(jobs: &Root, id: &str) -> io::Result<()> {
    let reserve = fs::openat(
        jobs.launcher_dir(),
        format!("{id}.reserve"),
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(fs::fstat(&reserve)?.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let reserve = File::from(reserve);
    reserve.set_len(0)?;
    reserve.sync_all()
}

#[cfg(unix)]
struct WaitMarker {
    name: String,
    raw: Outcome,
    typed: bool,
}

#[cfg(unix)]
impl WaitMarker {
    fn parse(name: &str) -> Option<(&str, Self)> {
        let (id, rest) = name.split_once('.')?;
        let (kind, rest) = rest.split_once('.')?;
        let typed = match kind {
            "wait" => true,
            "exit" => false,
            _ => return None,
        };
        let (code, signal) = rest.split_once('.')?;
        let code = code.parse::<u8>().ok()?;
        let signal = signal.parse::<u8>().ok()?;
        if !valid_id(id) || (code != 0 && signal != 0) {
            return None;
        }
        Some((
            id,
            Self {
                name: name.to_owned(),
                raw: Outcome {
                    code: (signal == 0).then_some(i32::from(code)),
                    signal: (signal != 0).then_some(i32::from(signal)),
                },
                typed,
            },
        ))
    }

    fn outcome(&self) -> Outcome {
        let mut outcome = self.raw;
        if self.typed
            && let Some((exit, _)) = self.raw.code.and_then(worker_failure)
        {
            outcome.code = Some(exit);
        }
        outcome
    }
}

#[cfg(unix)]
fn save_wait(jobs: &Root, id: &str, raw: Outcome) -> io::Result<WaitMarker> {
    let lease = format!("{id}.lease");
    let dir = jobs.launcher_dir();
    save_wait_using(
        id,
        raw,
        |marker| match fs::renameat(dir, lease.as_str(), dir, marker.name.as_str()) {
            Ok(()) => Ok(()),
            // A rename can complete before its error is reported.
            Err(_) if file_size(jobs, &marker.name)?.is_some() => Ok(()),
            Err(error) => Err(error.into()),
        },
        || release_outcome_space(jobs, id),
    )
}

#[cfg(unix)]
fn save_wait_using(
    id: &str,
    raw: Outcome,
    mut rename: impl FnMut(&WaitMarker) -> io::Result<()>,
    release: impl FnOnce() -> io::Result<()>,
) -> io::Result<WaitMarker> {
    let make = |typed, code: Option<i32>| WaitMarker {
        name: format!(
            "{id}.{}.{:03}.{:03}",
            if typed { "wait" } else { "exit" },
            code.unwrap_or(0),
            raw.signal.unwrap_or(0)
        ),
        raw: Outcome {
            code,
            signal: raw.signal,
        },
        typed,
    };
    let mut marker = make(true, raw.code);
    if let Err(error) = rename(&marker) {
        if Failure::storage_exhausted(&error) {
            // Even a reported error can have freed the space.
            let _ = release();
        }
        if rename(&marker).is_err() {
            marker = make(false, marker.outcome().code);
            rename(&marker)?;
        }
    }
    Ok(marker)
}

#[cfg(unix)]
fn ensure_result(
    jobs: &Root,
    id: &str,
    record: &Record,
    marker: Option<&WaitMarker>,
) -> io::Result<()> {
    let status = format!("{id}.status");
    let valid = |bytes: &[u8], allow_success| {
        serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|value| {
            match value.get("ok").and_then(serde_json::Value::as_bool) {
                Some(true) => allow_success && value.get("data").is_some(),
                Some(false) => value.get("error").is_some_and(serde_json::Value::is_object),
                None => false,
            }
        })
    };
    let bytes = if record.version >= 3 {
        if file_size(jobs, &status)?.is_some_and(|size| size != 0) {
            return Ok(());
        }
        let bytes = match marker {
            Some(marker) if marker.typed => read_result(jobs, &marker.name)?,
            Some(_) => Vec::new(),
            None if record.version < RECORD_VERSION || record.observation_lost => {
                read_result(jobs, &format!("{id}.lease"))?
            }
            // With a current record and no durable wait marker, neither a
            // complete-looking report nor a trailing prefix establishes why
            // the process exited. Keep the recovered exit and use internal.
            None => Vec::new(),
        };
        valid(&bytes, false).then_some(bytes)
    } else {
        // A released legacy status may have been written without a sync.
        // Republish a complete document through the current durable path.
        let bytes = read_result(jobs, &status)?;
        valid(&bytes, true).then_some(bytes)
    };
    publish_status(jobs, id, |file| {
        if let Some(bytes) = bytes {
            crate::failure::write_json_envelope(file, &bytes)?;
        } else {
            let failure = marker
                .filter(|marker| marker.typed)
                .and_then(|marker| marker.raw.code)
                .and_then(worker_failure)
                .map_or_else(|| Failure::from(Code::Internal), |(_, failure)| failure);
            failure.write_json_failure(file)?;
        }
        file.sync_all()
    })
}

#[cfg(unix)]
fn settle_record(
    jobs: &Root,
    id: &str,
    name: &str,
    record: &mut Record,
    marker: Option<&WaitMarker>,
) -> io::Result<()> {
    ensure_result(jobs, id, record, marker)?;
    jobs.launcher_dir().sync_all()?;
    record.version = RECORD_VERSION;
    record.publish(jobs, name)?;
    clean_settled(jobs, id, marker)
}

#[cfg(unix)]
fn clean_settled(jobs: &Root, id: &str, marker: Option<&WaitMarker>) -> io::Result<()> {
    // Keep recovery evidence until both publications are durable.
    remove(jobs, &format!("{id}.lease"))?;
    remove(jobs, &format!(".{id}.status.tmp"))?;
    remove(jobs, &format!("{id}.reserve"))?;
    if let Some(marker) = marker {
        remove(jobs, &marker.name)?;
    }
    jobs.launcher_dir().sync_all()
}

#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Allowed,
    Full,
    Legacy(usize),
}

#[derive(Default)]
struct Slots {
    active: usize,
    retained: usize,
    legacy_active: usize,
}

impl Slots {
    fn admit(&self, active: usize, retained: usize) -> Admission {
        // A settled launch still occupies a slot until reclamation can verify
        // completion and the absence of pending obligations.
        if self.active.saturating_add(active) < ACTIVE_JOBS
            && self.retained.saturating_add(retained) < RETAINED_JOBS
        {
            Admission::Allowed
        } else if self.legacy_active >= ACTIVE_JOBS {
            Admission::Legacy(self.legacy_active)
        } else {
            Admission::Full
        }
    }
}

#[cfg(all(test, unix))]
fn scan(jobs: &Root, principal: &str) -> io::Result<Admission> {
    Ok(scan_records(jobs, super::jobs::principal_key(principal))?.admit(0, 0))
}

#[cfg(unix)]
fn scan_records(jobs: &Root, principal: nacre_codec::Hash) -> io::Result<Slots> {
    let mut usage = Slots::default();
    let mut markers = BTreeMap::new();
    let mut recovered = Vec::new();
    let mut cleanup = Vec::new();
    let mut abandoned = Vec::new();
    jobs.visit_regular_files(usize::MAX, |name| {
        if let Some((id, marker)) = WaitMarker::parse(name) {
            if file_size(jobs, &format!("{id}.json"))?.is_none() {
                abandoned.push(marker.name);
            } else if markers.insert(id.to_owned(), marker).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(());
        }
        if let Some((id, _)) = name.strip_prefix('.').and_then(|n| n.split_once(".json."))
            && valid_id(id)
            && name.ends_with(".tmp")
            && lease_unlocked(jobs, id)?
        {
            // A live observer holds the lease while staging a record.
            // An intent staged by a launcher is protected by the directory lock.
            abandoned.push(name.to_owned());
        }
        if let Some(id) = name
            .strip_suffix(".lease")
            .or_else(|| name.strip_suffix(".status"))
            .or_else(|| name.strip_suffix(".reserve"))
            .or_else(|| {
                name.strip_prefix('.')
                    .and_then(|name| name.strip_suffix(".status.tmp"))
            })
            .filter(|id| valid_id(id))
            && file_size(jobs, &format!("{id}.json"))?.is_none()
        {
            abandoned.push(name.to_owned());
        }
        let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) else {
            return Ok(());
        };
        let mut record = Record::read(jobs, name)?;
        if super::jobs::principal_key(&record.principal) != principal {
            return Ok(());
        }
        usage.retained += 1;
        let unlocked = lease_unlocked(jobs, id)?;
        let recover = !record.settled() && record.version >= 2 && unlocked;
        if unlocked && (record.settled() || recover) {
            if recover || record.version < 3 {
                if record.settled() && record.retention_time.is_none() {
                    let metadata = jobs.open_read(name)?.metadata()?;
                    record.retention_time = Some((metadata.mtime(), metadata.mtime_nsec()));
                }
                recovered.push((id.to_owned(), name.to_owned(), record));
            } else {
                cleanup.push(id.to_owned());
            }
        } else if !record.settled() {
            usage.active += 1;
            usage.legacy_active += usize::from(record.version == 1);
        }
        Ok(())
    })?;
    // Complete the directory sweep before replacing entries, then persist
    // all recovered outcomes before cleaning up their recovery evidence.
    for (id, name, record) in &mut recovered {
        if !record.settled() {
            if record.pid.is_some() {
                let outcome = markers.get(id).map(WaitMarker::outcome);
                record.observation_lost = outcome.is_none();
                record.exit = Some(outcome.unwrap_or(Outcome {
                    code: None,
                    signal: None,
                }));
            } else {
                // A lease-free intent never released the child.
                record.cancelled = true;
            }
        }
        settle_record(jobs, id, name, record, markers.get(id))?;
    }
    for id in cleanup {
        let marker = markers.get(&id);
        if marker.is_some()
            || file_size(jobs, &format!("{id}.lease"))?.is_some()
            || file_size(jobs, &format!("{id}.reserve"))?.is_some()
        {
            // The previous record publication may have failed at directory sync.
            jobs.launcher_dir().sync_all()?;
            clean_settled(jobs, &id, marker)?;
        }
    }
    if !abandoned.is_empty() {
        // Sync any prior record removal before removing the orphaned result.
        jobs.launcher_dir().sync_all()?;
        for name in abandoned {
            remove(jobs, &name)?;
        }
        jobs.launcher_dir().sync_all()?;
    }
    Ok(usage)
}

#[cfg(unix)]
fn command() -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env_clear();
    // Carry only the trusted launcher's account selection through exec.
    #[cfg(not(nacre_nt1_cli_test))]
    const ACCOUNT: &str = "HOME";
    #[cfg(nacre_nt1_cli_test)]
    const ACCOUNT: &str = "NACRE_NT1_TEST_ACCOUNT_HOME";
    if let Some(account) = std::env::var_os(ACCOUNT) {
        command.env(ACCOUNT, account);
    }
    #[cfg(nacre_nt1_cli_test)]
    {
        let name = super::daemon::descriptor_fixture::STARTUP_STEP;
        if let Some(step) = std::env::var_os(name) {
            command.env(name, step);
        }
    }
    Ok(command)
}

#[cfg(unix)]
pub(crate) fn internal(args: &[OsString]) -> Option<ExitCode> {
    match args {
        [cmd, id, path, options @ ..] if cmd == OBSERVE && options.len() == LAUNCH_ARGS => {
            let id = id.to_str().filter(|id| valid_id(id))?;
            Some(match observe(id, Path::new(path), options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => ExitCode::from(observer_exit(&error)),
            })
        }
        [cmd, id, path, options @ ..] if cmd == WORKER && options.len() == LAUNCH_ARGS => {
            let id = id.to_str().filter(|id| valid_id(id))?;
            let Some(fields) = launch_fields(options) else {
                return Some(ExitCode::FAILURE);
            };
            let mut gate = [0];
            if std::io::stdin().read_exact(&mut gate).is_err() || parse_ready(&gate).is_err() {
                return Some(ExitCode::FAILURE);
            }
            #[cfg(nacre_nt1_cli_test)]
            if fixture_cut(Path::new(path), "worker-after-gate").is_err() {
                return Some(ExitCode::FAILURE);
            }
            Some(match daemon::run_inherited(Path::new(path), fields, id) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    let _ = error.write_json_failure(io::stdout().lock());
                    ExitCode::from(worker_exit(&error))
                }
            })
        }
        _ => None,
    }
}

/// The start options the observer and its worker receive as arguments.
#[cfg(unix)]
const LAUNCH_ARGS: usize = 4;

/// The approved start options as observer and worker arguments: kind,
/// check, home router mode and blind relay mode 2 for the run.
#[cfg(unix)]
fn launch_args(options: Options) -> [&'static str; LAUNCH_ARGS] {
    let flag = |on: bool| if on { "1" } else { "0" };
    [
        options.kind,
        options.check_label(),
        flag(options.home_router),
        flag(options.relay),
    ]
}

/// The start fields from [`launch_args`], or `None` for other arguments.
#[cfg(unix)]
fn launch_fields(args: &[OsString]) -> Option<Value> {
    let flag = |arg: &OsString| match arg.to_str()? {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    let [kind, check, home_router, relay] = args else {
        return None;
    };
    let (kind, check) = (kind.to_str()?, check.to_str()?);
    let mut fields = BTreeMap::from([
        ("kind".into(), Value::String(kind.into())),
        ("home_router".into(), Value::Bool(flag(home_router)?)),
        ("relay".into(), Value::Bool(flag(relay)?)),
    ]);
    if !(matches!(kind, "light" | "sampler") && check == "none") {
        fields.insert("check".into(), Value::String(check.into()));
    }
    Some(Value::Object(fields))
}

/// The debug CLI fixture's launch barrier, with the Windows file names. A cut
/// selected in `test-launch-cut` announces the worker PID and waits for its release.
#[cfg(all(unix, nacre_nt1_cli_test))]
fn fixture_cut(path: &Path, cut: &str) -> io::Result<()> {
    let denied = |_| io::Error::from(io::ErrorKind::PermissionDenied);
    let launcher = approved_for_start(Some(path)).map_err(denied)?;
    let data = launcher.root(RootKind::Data).map_err(denied)?;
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
    let pid = std::process::id().to_string();
    // A test acts on the barrier as soon as its name exists.
    private::publish_new_durable(data, &format!("test-launch-paused-{cut}"), pid.as_bytes())?;
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        match private::read(data, &format!("test-launch-release-{cut}"), 64) {
            Ok(release) if release == cut.as_bytes() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn observe(id: &str, path: &Path, options: &[OsString]) -> Result<(), Failure> {
    let launcher = approved_for_start(Some(path))?;
    let data = launch_root(&launcher)?;
    let inherited = File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(unavailable_io)?,
    );
    let identity = Directory::of(&inherited).map_err(unavailable_io)?;
    if Directory::of(data.launcher_dir()).map_err(unavailable_io)? != identity {
        return Err(Code::PermissionDenied.into());
    }
    let jobs = data.open_launch_jobs().map_err(unavailable_io)?;
    private::check_private_dir(&jobs).map_err(permission_io)?;
    let lease = File::from(
        std::io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(unavailable_io)?,
    );
    let lease_file = jobs
        .open_read(&format!("{id}.lease"))
        .map_err(unavailable_io)?;
    if Directory::of(&lease_file).map_err(unavailable_io)?
        != Directory::of(&lease).map_err(unavailable_io)?
    {
        return Err(Code::PermissionDenied.into());
    }
    drop(lease_file);
    let progress = format!("{id}.json");
    let mut record = Record::read(&jobs, &progress).map_err(unavailable_io)?;
    #[cfg(nacre_nt1_cli_test)]
    if super::daemon::descriptor_fixture::selected()
        .is_some_and(|(stage, _)| stage == "observer-permission")
    {
        fs::unlinkat(
            launcher.config().launcher_dir(),
            PERMISSION,
            AtFlags::empty(),
        )
        .expect("withdraw test launch permission");
    }
    if record.directory != Some(identity)
        || record.principal != startup_step!("observer-permission", permitted(&launcher))?
        || record.pid.is_some()
        || record.settled()
    {
        return Err(Code::PermissionDenied.into());
    }
    // The child's initial cwd is the very directory passed to the observer,
    // including across renames. The child checks the approved name against it.
    rustix::process::fchdir(&inherited).map_err(|error| permission_io(error.into()))?;
    let mut child = command()
        .map_err(unavailable_io)?
        .arg(WORKER)
        .arg(id)
        .arg(path)
        .args(options)
        // If a stopped node shared the observer's group, closing MCP could
        // orphan that group and send SIGHUP to the observer.
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(lease.try_clone().map_err(unavailable_io)?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(unavailable_io)?;
    let mut gate = child.stdin.take().expect("piped startup gate");
    let lock = jobs.launcher_dir();
    let publication = lock.lock().map_err(unavailable_io).and_then(|()| {
        let result = (|| {
            // The requester may have revoked an intent after losing the
            // acknowledgment channel while the observer was preparing.
            record = Record::read(&jobs, &progress).map_err(unavailable_io)?;
            if record.settled() || record.pid.is_some() {
                return Err(Code::Unavailable.into());
            }
            startup_step!("observer-path", data.check_writer_path(path)).map_err(permission_io)?;
            record.pid = Some(child.id());
            record.publish(&jobs, &progress).map_err(unavailable_io)
        })();
        let unlock = lock.unlock().map_err(unavailable_io);
        result.and(unlock)
    });
    if publication.is_ok() {
        // Even if the worker has already exited, the Job is published and
        // must be returned and settled using the real exit status below.
        let _ = gate.write_all(&[READY]);
        let _ = std::io::stderr().write_all(&[READY]);
    }
    drop(gate);
    let result = child.wait().map_err(unavailable_io)?;
    lock.lock().map_err(unavailable_io)?;
    let raw = Outcome {
        code: result.code(),
        signal: result.signal(),
    };
    record.pid = Some(child.id());
    let result = settle_launch(&jobs, id, record, publication, raw);
    result.and(lock.unlock().map_err(unavailable_io))
}

/// Settle the ended worker while holding the directory lock. Publishing the
/// PID can report an error after it became visible. The requester returns the
/// Job in that case, so its result carries the refusal.
#[cfg(unix)]
fn settle_launch(
    jobs: &Root,
    id: &str,
    mut record: Record,
    publication: Result<(), Failure>,
    raw: Outcome,
) -> Result<(), Failure> {
    let progress = format!("{id}.json");
    if publication.is_err() {
        // Only this outcome is uncertain. A published record needs no file to
        // be opened before its exit is saved.
        record = match Record::read(jobs, &progress) {
            Ok(visible) if visible.pid == record.pid && !visible.settled() => visible,
            _ => return publication,
        };
    }
    let raw = match &publication {
        Ok(()) => raw,
        Err(refusal) => Outcome {
            code: Some(worker_exit(refusal).into()),
            signal: None,
        },
    };
    let marker = save_wait(jobs, id, raw).map_err(unavailable_io)?;
    jobs.launcher_dir().sync_all().map_err(unavailable_io)?;
    record.exit = Some(marker.outcome());
    settle_record(jobs, id, &progress, &mut record, Some(&marker)).map_err(unavailable_io)?;
    publication
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn record_size_and_id_boundaries() {
        let record = br#"{"version":1,"principal":"operator","pid":null,"exit":null}"#;
        let permission = br#"{"version":1,"principal":"operator","data":"approved"}"#;
        for len in [8191, 8192, 8193] {
            let mut raw = record.to_vec();
            raw.resize(len, b' ');
            assert_eq!(Record::decode(&raw).is_ok(), len <= 8192);
            let mut writing = Record::decode(record).unwrap();
            let overhead = writing.encode().unwrap().len() - writing.principal.len();
            writing.principal = "a".repeat(len - overhead);
            assert_eq!(
                writing.encode().map(|bytes| bytes.len()).ok(),
                (len <= 8192).then_some(len)
            );
            let mut raw = permission.to_vec();
            raw.resize(len, b' ');
            assert_eq!(
                launch_permission(&raw).map(drop),
                if len <= 8192 {
                    Ok(())
                } else {
                    Err(Code::TooLarge)
                }
            );
        }
        for len in [63, 64, 65] {
            assert_eq!(valid_id(&"a".repeat(len)), len == 64);
        }
        assert!(!valid_id(&"A".repeat(64)));
        assert!(!valid_id(&"é".repeat(32)));
    }

    #[test]
    fn ready_requires_exactly_one_byte_and_deadline_excludes_its_endpoint() {
        for bytes in [&[][..], &[0], &[READY, READY], &[READY, 0]] {
            assert_eq!(
                parse_ready(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(parse_ready(&[READY]).is_ok());
        let before = Instant::now();
        let tick = Duration::from_millis(1);
        let end = before + tick;
        assert_eq!(remaining(end, before).unwrap(), tick);
        for now in [end, end + tick] {
            assert_eq!(
                remaining(end, now).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
    }

    #[test]
    fn active_and_retained_slots_count_both_ledgers() {
        for active in [15, 16, 17] {
            let slots = Slots {
                active: 3,
                retained: 4,
                legacy_active: 0,
            };
            assert_eq!(
                slots.admit(active - 3, 0),
                if active < 16 {
                    Admission::Allowed
                } else {
                    Admission::Full
                }
            );
        }
        for retained in [1023, 1024, 1025] {
            let slots = Slots {
                active: 3,
                retained: 4,
                legacy_active: 0,
            };
            assert_eq!(
                slots.admit(0, retained - 4),
                if retained < 1024 {
                    Admission::Allowed
                } else {
                    Admission::Full
                }
            );
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local::roots::tests::{TestTree, with_child_before_exec};

    /// End a held lease as an exiting observer does. A child that another test
    /// forked can still share this open file description before its exec, so
    /// release the lock explicitly before closing, as `WriterLock` does.
    fn release(lease: File) {
        lease.unlock().unwrap();
    }

    #[test]
    fn wait_rename_retries_after_reserve_sync_fails() {
        let id = format!("{:064x}", 1);
        let raw = Outcome {
            code: Some(worker_exit(&Failure::StorageShort).into()),
            signal: None,
        };
        let mut attempts = Vec::new();
        let mut releases = 0;
        let marker = save_wait_using(
            &id,
            raw,
            |marker| {
                attempts.push(marker.name.clone());
                if marker.typed {
                    return Err(rustix::io::Errno::NOSPC.into());
                }
                Ok(())
            },
            || {
                releases += 1;
                Err(rustix::io::Errno::IO.into())
            },
        )
        .unwrap();
        let typed_name = format!("{id}.wait.{:03}.000", raw.code.unwrap());
        assert_eq!(
            attempts,
            [typed_name.clone(), typed_name, format!("{id}.exit.003.000")]
        );
        assert_eq!(releases, 1);
        assert_eq!(marker.name, attempts[2]);
        assert_eq!(marker.outcome().code, Some(3));
    }

    #[tokio::test]
    async fn job_queue_and_launch_share_the_last_active_slot() {
        use nacre_crypto::Net;
        use nacre_order::node::Select;

        use crate::local::{
            admit::{Hosting, JobBinding},
            daemon::tests::descriptor_budget_fixture,
            jobs::{Caps, principal_key},
        };

        let (_tree, daemon, _) = descriptor_budget_fixture().await;
        daemon
            .update(|_, node| {
                let at = node.0.read(Select::Head).unwrap();
                let net = Net::new(at.at().network, at.at().fork).unwrap();
                let caps = Caps {
                    requests: 1,
                    fee_cap: 0,
                    spend_cap: 0,
                    expiry: None,
                };
                let binding = JobBinding {
                    id: [1; 32],
                    net,
                    grant: None,
                    hosting: Hosting::Standalone,
                };
                let data = &node.2;
                let principal = "steady";
                let key = principal_key(principal);
                let final_launch = format!("{ACTIVE_JOBS:064x}.json");
                {
                    let ledger = lock_ledger(data).unwrap();
                    let record = Record {
                        version: 1,
                        principal: principal.into(),
                        pid: Some(42),
                        exit: None,
                        directory: None,
                        cancelled: false,
                        observation_lost: false,
                        retention_time: None,
                    };
                    for slot in 1..=ACTIVE_JOBS {
                        record
                            .publish(&ledger, &format!("{slot:064x}.json"))
                            .unwrap();
                    }
                }

                assert_eq!(
                    node.7.queue(binding, principal, &at, caps, 0, None),
                    Err(Code::Busy)
                );
                {
                    let ledger = lock_ledger(data).unwrap();
                    remove(&ledger, &final_launch).unwrap();
                    assert_eq!(
                        admit_launch(data, &ledger, key).unwrap(),
                        Admission::Allowed
                    );
                }
                node.7
                    .queue(binding, principal, &at, caps, 0, None)
                    .unwrap();
                {
                    let ledger = lock_ledger(data).unwrap();
                    assert_eq!(admit_launch(data, &ledger, key).unwrap(), Admission::Full);
                    assert_eq!(
                        admit_launch(data, &ledger, principal_key("other")).unwrap(),
                        Admission::Allowed,
                    );
                }
                assert!(node.7.cancel(principal, binding.id).unwrap());
                let ledger = lock_ledger(data).unwrap();
                assert_eq!(
                    admit_launch(data, &ledger, key).unwrap(),
                    Admission::Allowed
                );
            })
            .unwrap();
    }

    #[test]
    fn launch_admission_serializes_the_last_slot_and_keeps_retained_results() {
        for (limit, settled) in [(ACTIVE_JOBS, false), (RETAINED_JOBS, true)] {
            let tree = TestTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            let jobs = data.launch_jobs().unwrap();
            let record = Record {
                version: RECORD_VERSION,
                principal: "operator".into(),
                pid: Some(42),
                exit: settled.then_some(Outcome {
                    code: Some(0),
                    signal: None,
                }),
                directory: Some(Directory::of(data.launcher_dir()).unwrap()),
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            let bytes = serde_json::to_vec(&record).unwrap();
            let result = b"{\"ok\":true,\"data\":{}}\n";
            let insert = |jobs: &Root, number| {
                let id = format!("{number:064x}");
                jobs.create_private(&format!("{id}.json"))
                    .unwrap()
                    .write_all(&bytes)
                    .unwrap();
                if settled {
                    jobs.create_private(&format!("{id}.status"))
                        .unwrap()
                        .write_all(result)
                        .unwrap();
                    None
                } else {
                    let lease = jobs.create_private(&format!("{id}.lease")).unwrap();
                    lease.lock().unwrap();
                    Some(lease)
                }
            };
            let mut leases = (1..limit)
                .filter_map(|number| insert(&jobs, number))
                .collect::<Vec<_>>();
            {
                let ledger = lock_ledger(&data).unwrap();
                let principal = super::super::jobs::principal_key("operator");
                assert!(matches!(
                    reserve_job(&ledger, principal, usize::from(!settled), 1),
                    Err(Failure::Interface(Code::Busy))
                ));
            }
            let ready = std::sync::Barrier::new(2);
            let race = |number| {
                ready.wait();
                let jobs = data.open_launch_jobs().unwrap();
                jobs.launcher_dir().lock().unwrap();
                let admission = scan(&jobs, "operator").unwrap();
                let lease = (admission == Admission::Allowed)
                    .then(|| insert(&jobs, number))
                    .flatten();
                (admission, lease)
            };
            std::thread::scope(|scope| {
                let first = scope.spawn(|| race(limit));
                let second = race(limit + 1);
                let first = first.join().unwrap();
                assert!(matches!(
                    (&first.0, &second.0),
                    (Admission::Allowed, Admission::Full) | (Admission::Full, Admission::Allowed)
                ));
                leases.extend([first.1, second.1].into_iter().flatten());
            });
            jobs.launcher_dir().lock().unwrap();
            assert_eq!(scan(&jobs, "operator").unwrap(), Admission::Full);
            assert_eq!(scan(&jobs, "other").unwrap(), Admission::Allowed);

            // A preexisting over-limit ledger keeps its records and results.
            leases.extend(insert(&jobs, limit + 2));
            assert_eq!(scan(&jobs, "operator").unwrap(), Admission::Full);
            let mut records = 0;
            let mut statuses = 0;
            jobs.visit_regular_files(usize::MAX, |name| {
                records += usize::from(name.ends_with(".json"));
                statuses += usize::from(name.ends_with(".status"));
                Ok(())
            })
            .unwrap();
            assert_eq!(records, limit + 1);
            assert_eq!(statuses, if settled { records } else { 0 });
            let id = format!("{:064x}", 1);
            assert_eq!(
                private::read(&jobs, &format!("{id}.json"), 8192).unwrap(),
                bytes
            );
            if settled {
                assert_eq!(read_result(&jobs, &format!("{id}.status")).unwrap(), result);
            }
        }
    }

    #[test]
    fn sweep_recovers_wait_marker_with_empty_or_partial_worker_output() {
        for typed in [true, false] {
            let tree = TestTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            let jobs = data.launch_jobs().unwrap();
            let id = format!("{:064x}", 1);
            let name = format!("{id}.json");
            let record = Record {
                version: RECORD_VERSION,
                principal: "operator".into(),
                pid: Some(42),
                exit: None,
                directory: Some(Directory::of(data.launcher_dir()).unwrap()),
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            record.publish(&jobs, &name).unwrap();
            let status = format!("{id}.status");
            jobs.create_private(&status).unwrap();
            let marker = if typed {
                let raw = worker_exit(&Failure::StorageShort);
                format!("{id}.wait.{raw:03}.000")
            } else {
                format!("{id}.exit.003.000")
            };
            jobs.create_private(&marker)
                .unwrap()
                .write_all(b"{\"ok\":fa")
                .unwrap();

            scan(&jobs, "operator").unwrap();
            let record = Record::read(&jobs, &name).unwrap();
            assert!(!record.observation_lost);
            assert_eq!(record.exit.unwrap().code, Some(3));
            let bytes = read_result(&jobs, &status).unwrap();
            let mut expected = Vec::new();
            let failure = if typed {
                Failure::StorageShort
            } else {
                Code::Internal.into()
            };
            failure.write_json_failure(&mut expected).unwrap();
            assert_eq!(bytes, expected);
            assert!(file_size(&jobs, &marker).unwrap().is_none());
        }
    }

    #[test]
    fn visible_pid_keeps_the_refusal_of_its_failed_publication() {
        for visible in [true, false] {
            let tree = TestTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            let jobs = data.launch_jobs().unwrap();
            let id = format!("{:064x}", 1);
            let name = format!("{id}.json");
            let record = Record {
                version: RECORD_VERSION,
                principal: "operator".into(),
                pid: visible.then_some(42),
                exit: None,
                directory: Some(Directory::of(data.launcher_dir()).unwrap()),
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            record.publish(&jobs, &name).unwrap();
            let status = format!("{id}.status");
            jobs.create_private(&status).unwrap();
            let lease = jobs.create_private(&format!("{id}.lease")).unwrap();
            lease.lock().unwrap();
            reserve_outcome_space(&jobs, &id).unwrap();
            // The worker leaves with 1 when its gate closes without a byte.
            let closed = Outcome {
                code: Some(1),
                signal: None,
            };
            let published = Record {
                pid: Some(42),
                ..Record::read(&jobs, &name).unwrap()
            };
            let refused = settle_launch(&jobs, &id, published, Err(Failure::StorageShort), closed);
            assert!(matches!(refused, Err(Failure::StorageShort)));
            let record = Record::read(&jobs, &name).unwrap();
            if visible {
                assert_eq!(record.exit.unwrap().code, Some(3));
                assert!(!record.observation_lost);
                let mut expected = Vec::new();
                Failure::StorageShort
                    .write_json_failure(&mut expected)
                    .unwrap();
                assert_eq!(read_result(&jobs, &status).unwrap(), expected);
                assert!(
                    file_size(&jobs, &format!("{id}.reserve"))
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(!record.settled());
                assert!(read_result(&jobs, &status).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn published_launch_saves_its_exit_without_reading_the_record() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let jobs = data.launch_jobs().unwrap();
        let id = format!("{:064x}", 1);
        let name = format!("{id}.json");
        let record = || Record {
            version: RECORD_VERSION,
            principal: "operator".into(),
            pid: Some(42),
            exit: None,
            directory: Some(Directory::of(data.launcher_dir()).unwrap()),
            cancelled: false,
            observation_lost: false,
            retention_time: None,
        };
        record().publish(&jobs, &name).unwrap();
        jobs.create_private(&format!("{id}.status")).unwrap();
        jobs.create_private(&format!("{id}.lease")).unwrap();
        reserve_outcome_space(&jobs, &id).unwrap();
        // A second link makes every private read of the record fail.
        let path = tree.0.join("launch-jobs").join(&name);
        std::fs::hard_link(&path, tree.0.join("held")).unwrap();
        assert!(Record::read(&jobs, &name).is_err());
        let raw = Outcome {
            code: Some(worker_exit(&Failure::StorageShort).into()),
            signal: None,
        };
        settle_launch(&jobs, &id, record(), Ok(()), raw).unwrap();
        std::fs::remove_file(tree.0.join("held")).unwrap();
        let settled = Record::read(&jobs, &name).unwrap();
        assert_eq!(settled.exit.unwrap().code, Some(3));
        assert!(!settled.observation_lost);
    }

    #[test]
    fn missing_acknowledgment_keeps_published_pid_and_revokes_intent() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let jobs = data.launch_jobs().unwrap();
        let id = format!("{:064x}", 1);
        let name = format!("{id}.json");
        let mut record = Record {
            version: RECORD_VERSION,
            principal: "operator".into(),
            pid: None,
            exit: None,
            directory: Some(Directory::of(data.launcher_dir()).unwrap()),
            cancelled: false,
            observation_lost: false,
            retention_time: None,
        };
        jobs.launcher_dir().lock().unwrap();
        record.publish(&jobs, &name).unwrap();
        assert!(!reconcile_acknowledgment(&jobs, &id, || unreachable!()).unwrap());
        assert!(file_size(&jobs, &name).unwrap().is_none());
        record.pid = Some(42);
        record.publish(&jobs, &name).unwrap();
        assert!(reconcile_acknowledgment(&jobs, &id, || unreachable!()).unwrap());
        assert_eq!(Record::read(&jobs, &name).unwrap().pid, Some(42));
    }

    #[test]
    fn launch_status_is_one_document_across_write_and_sync_failures() {
        let success = b"{\"ok\":true,\"data\":{}}\n";
        for stage in ["before", "partial", "sync", "uncertain", "ok"] {
            let tree = TestTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            let jobs = data.launch_jobs().unwrap();
            let id = format!("{:064x}", 1);
            let name = format!("{id}.json");
            let status = format!("{id}.status");
            let lease_name = format!("{id}.lease");
            let mut record = Record {
                version: 3,
                principal: "operator".into(),
                pid: Some(42),
                exit: None,
                directory: Some(Directory::of(data.launcher_dir()).unwrap()),
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            record.publish(&jobs, &name).unwrap();
            let placeholder = jobs.create_private(&status).unwrap();
            let lease = jobs.create_private(&lease_name).unwrap();
            lease.lock().unwrap();
            let quota = io::Error::from(rustix::io::Errno::DQUOT);
            let full = io::Error::from(rustix::io::Errno::NOSPC);
            let output = publish_status(&jobs, &id, |mut file| {
                assert!(read_result(&jobs, &status)?.is_empty());
                match stage {
                    "before" => return Err(quota),
                    "partial" => {
                        file.write_all(&success[..19])?;
                        assert!(read_result(&jobs, &status)?.is_empty());
                        return Err(full);
                    }
                    _ => file.write_all(success)?,
                }
                assert!(read_result(&jobs, &status)?.is_empty());
                if stage == "sync" {
                    return Err(full);
                }
                file.sync_all()?;
                assert!(read_result(&jobs, &status)?.is_empty());
                if stage == "uncertain" {
                    return Err(quota);
                }
                Ok(())
            });
            let mut expected = Vec::new();
            let code = match output {
                Ok(()) => {
                    assert_eq!(stage, "ok");
                    assert_eq!(read_result(&jobs, &status).unwrap(), success);
                    // A later worker failure cannot change the startup result.
                    Failure::from(Code::Internal)
                        .write_json_failure(&lease)
                        .unwrap();
                    expected.extend_from_slice(success);
                    0
                }
                Err(error) => {
                    assert_ne!(stage, "ok");
                    let failure = Failure::startup_io(error, Failure::OutputUnavailable);
                    assert_eq!(failure.details().1, Code::LimitExceeded);
                    failure.write_json_failure(&lease).unwrap();
                    failure.write_json_failure(&mut expected).unwrap();
                    assert!(read_result(&jobs, &status).unwrap().is_empty());
                    3
                }
            };
            assert_eq!(placeholder.metadata().unwrap().len(), 0);
            assert!(!Record::read(&jobs, &name).unwrap().settled());
            record.exit = Some(Outcome {
                code: Some(code),
                signal: None,
            });
            settle_record(&jobs, &id, &name, &mut record, None).unwrap();
            assert_eq!(
                Record::read(&jobs, &name).unwrap().exit.unwrap().code,
                Some(code)
            );
            let result = read_result(&jobs, &status).unwrap();
            assert_eq!(result, expected, "{stage}");
            assert_eq!(result.iter().filter(|&&byte| byte == b'\n').count(), 1);
            let document: serde_json::Value = serde_json::from_slice(&result).unwrap();
            assert_eq!(document["ok"], code == 0);
            if code != 0 {
                assert_eq!(document["error"]["code"], "limit-exceeded");
                assert!(document["error"]["deadline"].is_null());
            }
            assert_eq!(file_size(&jobs, &lease_name).unwrap(), None);
        }
    }

    #[test]
    fn interrupted_launch_settles_with_one_result() {
        for stage in [
            "before",
            "partial-status",
            "synced-status",
            "published-status",
            "partial-error",
        ] {
            let tree = TestTree::new();
            let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
            let jobs = data.launch_jobs().unwrap();
            let id = format!("{:064x}", 1);
            let name = format!("{id}.json");
            let status = format!("{id}.status");
            let staging = format!(".{id}.status.tmp");
            let lease_name = format!("{id}.lease");
            let record = Record {
                version: 3,
                principal: "operator".into(),
                pid: Some(42),
                exit: None,
                directory: Some(Directory::of(data.launcher_dir()).unwrap()),
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            record.publish(&jobs, &name).unwrap();
            jobs.create_private(&status).unwrap();
            let mut lease = jobs.create_private(&lease_name).unwrap();
            lease.lock().unwrap();
            let success = b"{\"ok\":true,\"data\":{}}\n";
            match stage {
                "partial-status" => jobs
                    .create_private(&staging)
                    .unwrap()
                    .write_all(&success[..19])
                    .unwrap(),
                "synced-status" => {
                    let mut file = jobs.create_private(&staging).unwrap();
                    file.write_all(success).unwrap();
                    file.sync_all().unwrap();
                }
                "published-status" => publish_status(&jobs, &id, |mut file| {
                    file.write_all(success)?;
                    file.sync_all()
                })
                .unwrap(),
                "partial-error" => lease.write_all(b"{\"ok\":false,").unwrap(),
                _ => {}
            }
            scan(&jobs, "operator").unwrap();
            assert!(!Record::read(&jobs, &name).unwrap().settled());
            // A child forked meanwhile must not keep the observer's lease.
            with_child_before_exec(|| {
                release(lease);
                scan(&jobs, "operator").unwrap();
            });
            let settled = Record::read(&jobs, &name).unwrap();
            assert!(settled.settled() && settled.observation_lost);
            let bytes = read_result(&jobs, &status).unwrap();
            assert_eq!(bytes.iter().filter(|&&byte| byte == b'\n').count(), 1);
            let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(result["ok"], stage == "published-status", "{stage}");
            assert_eq!(file_size(&jobs, &staging).unwrap(), None);
            assert_eq!(file_size(&jobs, &lease_name).unwrap(), None);
            scan(&jobs, "operator").unwrap();
            assert_eq!(read_result(&jobs, &status).unwrap(), bytes);
        }
    }

    #[test]
    fn launch_arguments_keep_every_start_option() {
        let text = |text: &str| Value::String(text.into());
        for (fields, check) in [
            (
                daemon::object([("kind", text("full")), ("relay", Value::Bool(true))]),
                "sample",
            ),
            (
                daemon::object([
                    ("kind", text("archive")),
                    ("check", text("all")),
                    ("home_router", Value::Bool(true)),
                ]),
                "all",
            ),
            (
                daemon::object([
                    ("kind", text("serving")),
                    ("relay", Value::Bool(true)),
                    ("home_router", Value::Bool(true)),
                ]),
                "sample",
            ),
            (daemon::object([("kind", text("light"))]), "none"),
        ] {
            let options = Options::from_fields(&fields).unwrap();
            let fields = options.kind;
            let args = launch_args(options).map(OsString::from);
            assert_eq!(args[1], check, "{fields}");
            let worker = Options::from_fields(&launch_fields(&args).unwrap()).unwrap();
            assert_eq!(
                (
                    worker.kind,
                    worker.check_label(),
                    worker.home_router,
                    worker.relay
                ),
                (
                    options.kind,
                    options.check_label(),
                    options.home_router,
                    options.relay
                ),
                "{fields}"
            );
        }
        let bad = ["full", "sample", "0", "2"].map(OsString::from);
        assert!(launch_fields(&bad).is_none());
        assert!(launch_fields(&bad[..3]).is_none());
    }

    #[test]
    fn observer_exit_preserves_the_launch_failure() {
        for failure in [
            Failure::CapacityShort,
            Failure::StorageShort,
            Failure::ListenerCapacity(ListenerCapacity::ShortDescriptors),
            Code::PermissionDenied.into(),
            Code::TooLarge.into(),
            Code::MissingData.into(),
            Code::Unverified.into(),
            Code::Internal.into(),
            Code::Unavailable.into(),
        ] {
            assert_eq!(
                observer_refusal(Some(i32::from(observer_exit(&failure)))).details(),
                failure.details()
            );
        }
        assert_eq!(observer_refusal(None).details().1, Code::Unavailable);
    }

    #[test]
    fn recovery_upgrades_settled_jobs_that_predate_the_observer() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let jobs = data.launch_jobs().unwrap();
        for (number, bytes) in [
            (1, b"{\"ok\":true,\"data\":{}}".as_slice()),
            (
                2,
                b"{\"ok\":true,\"data\":{}}\n{\"ok\":false,\"error\":{}}\n",
            ),
        ] {
            let id = format!("{number:064x}");
            let mut record = Record {
                version: 1,
                principal: "operator".into(),
                pid: Some(42),
                exit: Some(Outcome {
                    code: Some(0),
                    signal: None,
                }),
                directory: None,
                cancelled: false,
                observation_lost: false,
                retention_time: None,
            };
            let name = format!("{id}.json");
            record.publish(&jobs, &name).unwrap();
            let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(number);
            jobs.open_read(&name)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
            jobs.create_private(&format!("{id}.status"))
                .unwrap()
                .write_all(bytes)
                .unwrap();
            record.exit = None;
            let pending = format!("{:064x}.json", number + 2);
            record.publish(&jobs, &pending).unwrap();
        }
        scan(&jobs, "operator").unwrap();
        for number in [1, 2] {
            let id = format!("{number:064x}");
            let record = Record::read(&jobs, &format!("{id}.json")).unwrap();
            assert_eq!(record.version, RECORD_VERSION);
            assert_eq!(record.retention_time, Some((number as i64, 0)));
            assert_eq!(record.exit.unwrap().code, Some(0));
            let bytes = read_result(&jobs, &format!("{id}.status")).unwrap();
            let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(document["ok"], number == 1);
            assert_eq!(bytes.iter().filter(|&&byte| byte == b'\n').count(), 1);
            let pending = format!("{:064x}.json", number + 2);
            let running = Record::read(&jobs, &pending).unwrap();
            assert!(!running.settled());
        }
    }

    #[test]
    fn recovery_distinguishes_live_abandoned_and_unobserved_launches() {
        let tree = TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let jobs = data.launch_jobs().unwrap();
        let live_id = format!("{:064x}", 1);
        let abandoned = format!("{:064x}.json", 2);
        let unobserved = format!("{:064x}.json", 3);
        let mut record = Record {
            version: 2,
            principal: "operator".into(),
            directory: Some(Directory::of(data.launcher_dir()).unwrap()),
            pid: None,
            exit: None,
            cancelled: false,
            observation_lost: false,
            retention_time: None,
        };
        let live_name = format!("{live_id}.json");
        let lease = jobs.create_private(&format!("{live_id}.status")).unwrap();
        lease.lock().unwrap();
        record.publish(&jobs, &abandoned).unwrap();
        record.pid = Some(42);
        record.publish(&jobs, &live_name).unwrap();
        record.observation_lost = true;
        record.publish(&jobs, &unobserved).unwrap();
        let legacy_status = unobserved.replace(".json", ".status");
        jobs.create_private(&legacy_status)
            .unwrap()
            .write_all(b"{\"ok\":true,\"data\":{}}\n{\"ok\":false,\"error\":{}}\n")
            .unwrap();

        assert_eq!(scan(&jobs, "operator").unwrap(), Admission::Allowed);
        assert!(!Record::read(&jobs, &live_name).unwrap().settled());
        assert!(Record::read(&jobs, &abandoned).unwrap().cancelled);
        let lost = Record::read(&jobs, &unobserved).unwrap();
        assert!(lost.observation_lost);
        assert!(lost.settled());
        assert_eq!(lost.version, RECORD_VERSION);
        let result: serde_json::Value =
            serde_json::from_slice(&read_result(&jobs, &legacy_status).unwrap()).unwrap();
        assert_eq!(result["error"]["code"], "internal");
        let exit = lost.exit.unwrap();
        assert_eq!((exit.code, exit.signal), (None, None));
        release(lease);
        scan(&jobs, "operator").unwrap();
        let finished = Record::read(&jobs, &live_name).unwrap();
        assert!(finished.observation_lost);
        let exit = finished.exit.unwrap();
        assert_eq!((exit.code, exit.signal), (None, None));
    }
}
