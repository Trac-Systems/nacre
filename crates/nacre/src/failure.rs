use std::{
    fmt,
    io::{self, Write},
    process::ExitCode,
};

use crate::local::{codec::JsonSize, manifest::schema::Code};

#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum ListenerCapacity {
    ShortMemory,
    ShortDescriptors,
    UnknownMemory,
    UnknownDescriptors,
    MemoryIo(io::Error),
    DescriptorIo(io::Error),
    DescriptorSourceIo(io::Error),
}

#[cfg(unix)]
impl ListenerCapacity {
    pub(crate) fn descriptors_exhausted(error: &io::Error) -> bool {
        let errno = error
            .raw_os_error()
            .map(rustix::io::Errno::from_raw_os_error);
        matches!(
            errno,
            Some(rustix::io::Errno::MFILE | rustix::io::Errno::NFILE)
        )
    }

    fn reason(&self) -> Option<RefusalReason> {
        match self {
            Self::ShortMemory => Some(RefusalReason::CapacityShort),
            Self::ShortDescriptors => Some(RefusalReason::DescriptorShortage),
            Self::UnknownMemory | Self::UnknownDescriptors => {
                Some(RefusalReason::MeasurementUnavailable)
            }
            Self::DescriptorSourceIo(error) if error.kind() == io::ErrorKind::NotFound => {
                Some(RefusalReason::MeasurementUnavailable)
            }
            Self::MemoryIo(error) | Self::DescriptorIo(error) | Self::DescriptorSourceIo(error) => {
                RefusalReason::from_io(error)
            }
        }
    }

    fn details(&self) -> (u8, Code, &'static str, &'static str) {
        if let Some(reason) = self.reason() {
            return reason.details(3);
        }
        let (Self::MemoryIo(error) | Self::DescriptorIo(error) | Self::DescriptorSourceIo(error)) =
            self
        else {
            unreachable!("listener failure without a refusal reason must be I/O");
        };
        with_interface_text(3, input_io_code(error))
    }
}

/// Fixed interface text for a refusal whose cause is known. The hint is also
/// its wire representation, bound to the code so peers cannot supply prose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RefusalReason {
    DescriptorShortage,
    StorageShort,
    CapacityShort,
    MeasurementUnavailable,
    HostAccessDenied,
    HandleNotApproved,
    NodeNotRunning,
    /// A commitment's registration window has passed (spec 13 §2).
    WindowPassed,
    /// An active trial is checked on the CPU only (spec 03 Backends and node
    /// scoring).
    ActiveTrialBackend,
    WorkLimitExceeded,
    StampExhausted,
    /// No installed automation session holds the training permissions a
    /// node-signed filing needs.
    NoTrainingSession,
    /// The node is still generating the draw's delay proof for an opening
    /// it signs itself.
    DrawProofPending,
    /// The approved build payload's recipe records a model, and work/build
    /// takes only an unassisted script recipe (spec 13 §4).
    AssistedBuildRecipe,
    Verification(crate::local::Verification),
}

impl RefusalReason {
    const ALL: [Self; 14] = [
        Self::DescriptorShortage,
        Self::StorageShort,
        Self::CapacityShort,
        Self::MeasurementUnavailable,
        Self::HostAccessDenied,
        Self::HandleNotApproved,
        Self::NodeNotRunning,
        Self::WindowPassed,
        Self::ActiveTrialBackend,
        Self::WorkLimitExceeded,
        Self::StampExhausted,
        Self::NoTrainingSession,
        Self::DrawProofPending,
        Self::AssistedBuildRecipe,
    ];

    pub(crate) fn code(self) -> Code {
        match self {
            Self::DescriptorShortage
            | Self::StorageShort
            | Self::CapacityShort
            | Self::WorkLimitExceeded
            | Self::StampExhausted => Code::LimitExceeded,
            Self::MeasurementUnavailable | Self::NodeNotRunning => Code::Unavailable,
            Self::HostAccessDenied | Self::HandleNotApproved | Self::AssistedBuildRecipe => {
                Code::PermissionDenied
            }
            Self::WindowPassed => Code::Expired,
            Self::ActiveTrialBackend => Code::Unsupported,
            Self::NoTrainingSession => Code::HumanActionRequired,
            Self::DrawProofPending => Code::Busy,
            Self::Verification(_) => Code::Unverified,
        }
    }

    pub(crate) fn text(self) -> (&'static str, &'static str) {
        match self {
            Self::Verification(check) => check.text(),
            Self::DescriptorShortage => {
                if cfg!(windows) {
                    (
                        "The local node has too few free file handles.",
                        "Close unused files, then retry.",
                    )
                } else {
                    (
                        "The local node has too few free file descriptors.",
                        "Close unused files or raise the open file limit, then retry.",
                    )
                }
            }
            Self::StorageShort => (
                "The local node requires more storage.",
                "Check available storage and disk quotas.",
            ),
            Self::CapacityShort => (
                "The local node requires more capacity.",
                "Check available storage and memory, then retry.",
            ),
            Self::MeasurementUnavailable => (
                "The local node could not measure available capacity.",
                if cfg!(windows) {
                    "Check that the host can report available storage, memory and handles."
                } else {
                    "Check that the host can report available storage, memory and file descriptors."
                },
            ),
            Self::HostAccessDenied => (
                "Permission denied.",
                "Check host file access and permissions.",
            ),
            Self::HandleNotApproved => (
                "Permission denied.",
                "Use a handle approved for this operation.",
            ),
            Self::NodeNotRunning => (
                "The local daemon is unavailable.",
                "Start a local Nacre daemon and retry.",
            ),
            Self::WindowPassed => (
                "The commitment's registration window has passed.",
                "Prepare a new commitment on the current head with work commit-prepare.",
            ),
            Self::ActiveTrialBackend => (
                "An active trial is checked on the CPU only.",
                "Retry work check-trial with backend cpu or auto.",
            ),
            Self::WorkLimitExceeded => (
                "The transaction work limit is too low.",
                "Increase the work limit and review the transaction again.",
            ),
            Self::StampExhausted => (
                "The commitment's stamp attempts are exhausted.",
                "Prepare a fresh stamp for the same checked intent.",
            ),
            Self::NoTrainingSession => (
                "No installed session key holds the training permissions this filing needs.",
                "Grant a session key with training permissions 48 and 49 (and 47 on the founding network) once with the main key, and install its seed in the node's sessions directory.",
            ),
            Self::DrawProofPending => (
                "The node is still generating the draw's delay proof.",
                "Retry work reveal later.",
            ),
            Self::AssistedBuildRecipe => (
                "The build payload's recipe records a model contributor, and work build takes only an unassisted script recipe.",
                "Use work build only for an edit whose plan and data no model chose or wrote.",
            ),
        }
    }

    fn details(self, exit: u8) -> (u8, Code, &'static str, &'static str) {
        let (message, hint) = self.text();
        (exit, self.code(), message, hint)
    }

    pub(crate) fn from_hint(code: Code, hint: &str) -> Option<Self> {
        if code == Code::Unverified {
            return crate::local::Verification::from_hint(hint).map(Self::Verification);
        }
        Self::ALL
            .into_iter()
            .find(|reason| reason.code() == code && reason.text().1 == hint)
    }

    fn from_io(error: &io::Error) -> Option<Self> {
        #[cfg(unix)]
        if ListenerCapacity::descriptors_exhausted(error) {
            return Some(Self::DescriptorShortage);
        }
        #[cfg(windows)]
        if error.raw_os_error() == Some(4) {
            // ERROR_TOO_MANY_OPEN_FILES
            return Some(Self::DescriptorShortage);
        }
        if Failure::storage_exhausted(error) {
            Some(Self::StorageShort)
        } else {
            match error.kind() {
                io::ErrorKind::PermissionDenied => Some(Self::HostAccessDenied),
                io::ErrorKind::OutOfMemory => Some(Self::CapacityShort),
                _ => None,
            }
        }
    }
}

pub(crate) const NO_DATA_ROOT: &str = "No local data directory is configured.";

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConfigAccess {
    Home,
    DirectoryOwner,
    DirectoryMode,
    FileOwner,
    FileMode,
}

#[cfg(unix)]
impl ConfigAccess {
    pub(crate) fn io_error(self, source: Option<io::Error>) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            ConfigAccessError {
                access: self,
                source,
            },
        )
    }

    pub(crate) fn from_io(error: &io::Error) -> Option<Self> {
        error
            .get_ref()?
            .downcast_ref::<ConfigAccessError>()
            .map(|error| error.access)
    }

    fn code(self) -> Code {
        match self {
            Self::Home => Code::MissingData,
            _ => Code::PermissionDenied,
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Home => "Set HOME to the absolute path of your home directory, then retry.",
            _ => RefusalReason::HostAccessDenied.text().1,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Home => "The home directory is missing or its path is not absolute.",
            Self::DirectoryOwner => {
                "The launcher configuration directory must be owned by the current user and have mode 0700."
            }
            Self::DirectoryMode => "The launcher configuration directory must have mode 0700.",
            Self::FileOwner => {
                "The private file must be owned by the current user and have mode 0600."
            }
            Self::FileMode => "The private file must have mode 0600.",
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct ConfigAccessError {
    access: ConfigAccess,
    source: Option<io::Error>,
}

#[cfg(unix)]
impl fmt::Display for ConfigAccessError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.access.message())
    }
}

#[cfg(unix)]
impl std::error::Error for ConfigAccessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|error| error as _)
    }
}

tokio::task_local! {
    static REQUEST_REFUSAL: std::cell::Cell<Option<RefusalReason>>;
    static MAPPING_PEER_CREDENTIALS: ();
}

/// Keep the reason beside the Code returned by synchronous registry callbacks.
pub(crate) fn with_request_refusal<T>(dispatch: impl FnOnce() -> T) -> (T, Option<RefusalReason>) {
    REQUEST_REFUSAL.sync_scope(std::cell::Cell::new(None), || {
        (dispatch(), REQUEST_REFUSAL.with(std::cell::Cell::take))
    })
}

pub(crate) fn verification() -> Option<crate::local::Verification> {
    match REQUEST_REFUSAL.try_with(std::cell::Cell::get) {
        Ok(Some(RefusalReason::Verification(check))) => Some(check),
        _ => None,
    }
}

/// Peer construction returns a Code directly from its single credential read.
#[cfg(unix)]
pub(crate) fn with_peer_refusal<T>(read: impl FnOnce() -> T) -> (T, Option<RefusalReason>) {
    with_request_refusal(|| MAPPING_PEER_CREDENTIALS.sync_scope((), read))
}

pub(crate) fn input_io_code(error: &io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        #[cfg(windows)]
        io::ErrorKind::Unsupported | io::ErrorKind::TimedOut => Code::Unavailable,
        #[cfg(windows)]
        io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy => Code::Busy,
        _ => Code::Unverified,
    }
}

#[cfg_attr(test, derive(Debug))]
pub enum Failure {
    Usage(&'static str),
    DaemonUnavailable,
    NoDataRoot,
    Unsupported,
    Interface(Code),
    Refused(RefusalReason),
    #[cfg(unix)]
    ConfigAccess(ConfigAccess),
    #[cfg(unix)]
    CapacityPending(Box<nacre_order::node::capacity::Report>),
    CapacityShort,
    StorageShort,
    #[cfg(unix)]
    ListenerCapacity(ListenerCapacity),
    #[cfg(unix)]
    ListenerBindDenied,
    #[cfg(unix)]
    DaemonReply {
        code: Code,
        envelope: Vec<u8>,
        reason: Option<RefusalReason>,
    },
    DataRootDenied,
    #[cfg(unix)]
    Agent(&'static str),
    ApprovalDenied,
    #[cfg(unix)]
    ApprovalConfirmation,
    StatusRead {
        code: Code,
        message: &'static str,
        hint: String,
    },
    #[cfg(feature = "fixture-verifier")]
    FixtureUnverified,
    OutputUnavailable,
    OutputTooLarge,
}

impl Failure {
    pub(crate) fn input_io(error: io::Error) -> Self {
        // A Windows symlink or junction is refused as Unix refuses a symlink
        // (ELOOP), not as an access decision.
        #[cfg(windows)]
        if nacre_host::windows::files::is_reparse_refusal(&error) {
            return Code::Unverified.into();
        }
        let code = input_io_code(&error);
        Self::startup_io(error, code.into())
    }

    pub(crate) fn required_io(error: io::Error, otherwise: Code) -> Self {
        let fallback = if error.kind() == io::ErrorKind::NotFound {
            Code::MissingData
        } else {
            otherwise
        };
        Self::startup_io(error, fallback.into())
    }

    pub(crate) fn startup_io(error: io::Error, otherwise: Self) -> Self {
        let failure = match Self::classify_io(&error) {
            // The launcher can reject an unapproved root with a synthetic
            // permission error. Keep its approval remedy for that decision.
            Some(Self::Refused(RefusalReason::HostAccessDenied))
                if error.raw_os_error().is_none() && matches!(otherwise, Self::DataRootDenied) =>
            {
                otherwise
            }
            Some(failure) => failure,
            None => otherwise,
        };
        if MAPPING_PEER_CREDENTIALS.try_with(|()| ()).is_ok() {
            failure.remember_refusal();
        }
        failure
    }

    pub(crate) fn storage_exhausted(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        )
    }

    pub(crate) fn classify_io(error: &io::Error) -> Option<Self> {
        #[cfg(unix)]
        if let Some(access) = ConfigAccess::from_io(error) {
            return Some(Self::ConfigAccess(access));
        }
        RefusalReason::from_io(error).map(|reason| match reason {
            #[cfg(unix)]
            RefusalReason::DescriptorShortage => {
                Self::ListenerCapacity(ListenerCapacity::ShortDescriptors)
            }
            RefusalReason::StorageShort => Self::StorageShort,
            RefusalReason::CapacityShort => Self::CapacityShort,
            _ => Self::Refused(reason),
        })
    }

    pub(crate) fn reason(&self) -> Option<RefusalReason> {
        match self {
            Self::Refused(reason) => Some(*reason),
            #[cfg(unix)]
            Self::ConfigAccess(access) if access.code() == Code::PermissionDenied => {
                Some(RefusalReason::HostAccessDenied)
            }
            #[cfg(unix)]
            Self::DaemonReply { reason, .. } => *reason,
            Self::DaemonUnavailable => Some(RefusalReason::NodeNotRunning),
            Self::Interface(Code::PermissionDenied) => Some(RefusalReason::HandleNotApproved),
            Self::CapacityShort => Some(RefusalReason::CapacityShort),
            Self::StorageShort => Some(RefusalReason::StorageShort),
            #[cfg(unix)]
            Self::CapacityPending(report) => {
                let reason = if report.has_headroom_measurements()
                    && report.fit() == nacre_order::node::capacity::Fit::Short
                {
                    RefusalReason::CapacityShort
                } else {
                    RefusalReason::MeasurementUnavailable
                };
                Some(reason)
            }
            #[cfg(unix)]
            Self::ListenerCapacity(reason) => reason.reason(),
            _ => None,
        }
    }

    pub(crate) fn remember_refusal(&self) {
        let _ = REQUEST_REFUSAL.try_with(|slot| slot.set(self.reason()));
    }

    pub(crate) fn request_code(self) -> Code {
        self.remember_refusal();
        self.details().1
    }

    pub fn report(self, json: bool) -> ExitCode {
        let (exit, _, message, hint) = self.details();
        if json {
            let _ = self.write_json_failure(io::stdout().lock());
        } else {
            let _ = writeln!(io::stderr().lock(), "{message}\n{hint}");
        }
        ExitCode::from(exit)
    }

    pub(crate) fn write_json_failure(&self, mut out: impl Write) -> io::Result<()> {
        #[cfg(unix)]
        if let Self::DaemonReply { envelope, .. } = self {
            return write_json_envelope(out, envelope);
        }
        let (_, code, message, hint) = self.details();
        writeln!(
            out,
            r#"{{"ok":false,"error":{{"code":{},"message":{},"hint":{},"deadline":null}}}}"#,
            JsonString(code.as_str()),
            JsonString(message),
            JsonString(hint),
        )
    }

    pub(crate) fn details(&self) -> (u8, Code, &'static str, &str) {
        #[cfg(unix)]
        if let Self::ConfigAccess(access) = self {
            return (3, access.code(), access.message(), access.hint());
        }
        if let Some(reason) = self.reason() {
            let exit = if matches!(self, Self::DaemonUnavailable) {
                2
            } else {
                3
            };
            return reason.details(exit);
        }
        match self {
            Self::Usage(message) => (1, Code::InvalidArgument, *message, crate::USAGE),
            Self::DaemonUnavailable => RefusalReason::NodeNotRunning.details(2),
            Self::NoDataRoot => (
                2,
                Code::Unavailable,
                NO_DATA_ROOT,
                "To approve a data root, run nacre approve-dir --data PATH.",
            ),
            Self::Unsupported => with_interface_text(3, Code::Unsupported),
            Self::Interface(code) => with_interface_text(3, *code),
            Self::Refused(_) | Self::StorageShort | Self::CapacityShort => {
                unreachable!("refusal variant has a reason")
            }
            #[cfg(unix)]
            Self::ListenerCapacity(reason) => reason.details(),
            #[cfg(unix)]
            Self::ConfigAccess(_) | Self::CapacityPending(_) => {
                unreachable!("refusal variant has a reason")
            }
            #[cfg(unix)]
            Self::ListenerBindDenied => (
                3,
                Code::Unavailable,
                "The operating system denied a local listener bind.",
                "Check loopback and Unix socket permissions.",
            ),
            #[cfg(unix)]
            Self::DaemonReply { code, .. } => {
                let (message, hint) = generic_error_text(*code);
                (3, *code, message, hint)
            }
            #[cfg(unix)]
            Self::Agent(message) => (3, Code::Unverified, *message, ""),
            Self::DataRootDenied => (
                3,
                Code::PermissionDenied,
                "The inspection data directory is not approved.",
                "Check the launcher approvals. To approve a data root, run nacre approve-dir --data PATH.",
            ),
            Self::ApprovalDenied => (
                3,
                Code::PermissionDenied,
                "The directory could not be approved.",
                "Check the directory and the permissions on the private launcher configuration.",
            ),
            #[cfg(unix)]
            Self::ApprovalConfirmation => with_interface_text(3, Code::HumanActionRequired),
            Self::StatusRead {
                code,
                message,
                hint,
            } => (3, *code, *message, hint.as_str()),
            #[cfg(feature = "fixture-verifier")]
            Self::FixtureUnverified => (
                3,
                Code::Unverified,
                "Fixture verification failed.",
                "Check the trace files and SHA-256 pins. Run reference/py/make_traces.py to regenerate them.",
            ),
            Self::OutputTooLarge => with_interface_text(3, Code::TooLarge),
            Self::OutputUnavailable => (
                3,
                Code::Unavailable,
                "Could not write command output.",
                "Check the output destination.",
            ),
        }
    }
}

impl From<Code> for Failure {
    fn from(code: Code) -> Self {
        Self::Interface(code)
    }
}

pub(crate) fn write_json_envelope(mut out: impl Write, envelope: &[u8]) -> io::Result<()> {
    out.write_all(envelope)?;
    if !envelope.ends_with(b"\n") {
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Generic text results carry at most 4,096 UTF-8 bytes. Typed wire fields
/// are not generic text. The whole envelope is bounded by `JsonSize`.
const MAX_TEXT_BYTES: usize = 4096;

/// What a successful command's text is. Both kinds print as `{"text": ...}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    /// Generic text, bounded by `MAX_TEXT_BYTES`.
    Text,
    /// One document that a program reads back whole, such as a model's
    /// reply or the model selection: bounded by the whole envelope's
    /// `JsonSize`, escaping and newline included, not by `MAX_TEXT_BYTES`.
    Document,
}

pub fn success(text: &str, json: bool) -> ExitCode {
    success_as(text, json, Output::Text)
}

pub fn success_as(text: &str, json: bool, output: Output) -> ExitCode {
    if !json {
        return report_output(io::stdout().lock().write_all(text.as_bytes()), false);
    }
    match write_success_text(io::stdout().lock(), text, output) {
        Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            Failure::OutputTooLarge.report(true)
        }
        result => report_output(result, true),
    }
}

/// The `--json` envelope of a text result. A result over its bound is
/// `FileTooLarge`, and nothing is written.
pub(crate) fn write_success_text(
    destination: impl Write,
    text: &str,
    output: Output,
) -> io::Result<()> {
    if output == Output::Text && text.len() > MAX_TEXT_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    write_success_json(
        destination,
        format_args!(r#"{{"text":{}}}"#, JsonString(text)),
    )
}

pub fn success_json(data: impl fmt::Display) -> ExitCode {
    match write_success_json(io::stdout().lock(), data) {
        Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            Failure::OutputTooLarge.report(true)
        }
        result => report_output(result, true),
    }
}

fn write_success_json(mut destination: impl Write, data: impl fmt::Display) -> io::Result<()> {
    let envelope = format_args!(r#"{{"ok":true,"data":{data}}}"#);
    writeln!(JsonSize::default(), "{envelope}")?;
    writeln!(destination, "{envelope}")
}

fn report_output(result: io::Result<()>, json: bool) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => Failure::startup_io(error, Failure::OutputUnavailable).report(json),
    }
}

pub(crate) struct JsonString<'a>(pub(crate) &'a str);

impl fmt::Display for JsonString<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        out.write_char('"')?;
        let mut start = 0;
        for (index, ch) in self.0.char_indices() {
            if ch > '\u{001f}' && !matches!(ch, '"' | '\\') {
                continue;
            }
            out.write_str(&self.0[start..index])?;
            match ch {
                '"' => out.write_str(r#"\""#)?,
                '\\' => out.write_str(r"\\")?,
                '\n' => out.write_str(r"\n")?,
                '\r' => out.write_str(r"\r")?,
                '\t' => out.write_str(r"\t")?,
                _ => write!(out, r"\u{:04x}", u32::from(ch))?,
            }
            start = index + 1;
        }
        out.write_str(&self.0[start..])?;
        out.write_char('"')
    }
}

fn with_interface_text(exit: u8, code: Code) -> (u8, Code, &'static str, &'static str) {
    let (message, hint) = interface_error_text(code);
    (exit, code, message, hint)
}

/// Local permission codes from the registry represent policy refusals.
pub(crate) fn interface_error_text(code: Code) -> (&'static str, &'static str) {
    if code == Code::PermissionDenied {
        return RefusalReason::HandleNotApproved.text();
    }
    generic_error_text(code)
}

/// Safe fallback when the cause is unknown. Details from a failed parse or
/// owner decoder are never part of a response.
pub(crate) fn generic_error_text(code: Code) -> (&'static str, &'static str) {
    match code {
        Code::InvalidArgument => (
            "Invalid operation arguments.",
            "Check the declared request fields and value formats.",
        ),
        Code::TooLarge => (
            "The JSON value exceeds an interface limit.",
            "Reduce the request or result size.",
        ),
        Code::Unsupported => (
            "Command unavailable in this build.",
            "Use an available local command.",
        ),
        Code::Unavailable => ("The operation is unavailable.", ""),
        Code::Unauthenticated => (
            "Authentication is required.",
            "Attach with an approved local handle.",
        ),
        Code::PermissionDenied => ("Permission denied.", ""),
        Code::HumanActionRequired => ("Human action is required.", "Use the trusted local CLI."),
        Code::InsufficientFunds => ("Insufficient funds.", ""),
        Code::LimitExceeded => ("An operation limit was exceeded.", ""),
        Code::WrongBranch => ("The branch does not match.", ""),
        Code::StaleCursor => ("The cursor has expired or changed.", ""),
        Code::StaleReference => ("The reference is stale.", ""),
        Code::MissingData => ("Required data is missing.", ""),
        Code::Unverified => ("The operation could not verify the required data.", ""),
        Code::Busy => ("The operation is busy.", ""),
        Code::FilingInProgress => (
            "This filing is already in progress.",
            "Check work release-status with the signed commitment ID.",
        ),
        Code::FilingUnconfirmed => (
            "The daemon did not confirm the filing before the reply deadline.",
            "Check work release-status with the signed commitment ID before retrying.",
        ),
        Code::NotFound => ("The requested item was not found.", ""),
        Code::Expired => ("The authorization has expired.", ""),
        Code::Cancelled => ("The operation was cancelled.", ""),
        Code::Internal => ("An internal interface error occurred.", ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::manifest::schema::JSON_BYTES;

    #[test]
    fn host_io_refusals_are_typed_and_omit_the_os_diagnostic() {
        for (kind, code) in [
            (io::ErrorKind::StorageFull, Code::LimitExceeded),
            (io::ErrorKind::QuotaExceeded, Code::LimitExceeded),
            (io::ErrorKind::OutOfMemory, Code::LimitExceeded),
            (io::ErrorKind::PermissionDenied, Code::PermissionDenied),
            (io::ErrorKind::Unsupported, Code::Unavailable),
        ] {
            let failure = Failure::required_io(
                io::Error::new(kind, "private host diagnostic"),
                Code::Unavailable,
            );
            assert_eq!(failure.details().1, code);
            let mut raw = Vec::new();
            failure.write_json_failure(&mut raw).unwrap();
            assert!(
                !std::str::from_utf8(&raw)
                    .unwrap()
                    .contains("private host diagnostic")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn classifying_an_io_error_does_not_set_a_request_refusal() {
        let (_, reason) = with_request_refusal(|| {
            let error = io::Error::from(rustix::io::Errno::ACCESS);
            assert_eq!(
                Failure::input_io(error).reason(),
                Some(RefusalReason::HostAccessDenied)
            );
            Code::PermissionDenied
        });
        assert_eq!(reason, None);
    }

    #[test]
    fn json_result_limit_includes_escaping_envelope_and_newline() {
        let reply = serde_json::json!({
            "model": "example-model-a",
            "choices": [{"index": 0, "message": {"content": "\\".repeat(4_194_304)}, "finish_reason": "stop"}],
            "id": "r1",
        }).to_string();
        let mut output = Vec::new();
        let result = write_success_json(
            &mut output,
            format_args!(r#"{{"text":{}}}"#, JsonString(&reply)),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert!(output.is_empty());

        let wrapper = b"{\"ok\":true,\"data\":{\"text\":\"\"}}\n";
        let text = "a".repeat(JSON_BYTES - wrapper.len());
        write_success_json(
            &mut output,
            format_args!(r#"{{"text":{}}}"#, JsonString(&text)),
        )
        .unwrap();
        assert_eq!(output.len(), JSON_BYTES);
        assert_eq!(output.last(), Some(&b'\n'));
        output.clear();
        let too_large = format!("{text}a");
        assert_eq!(
            write_success_json(
                &mut output,
                format_args!(r#"{{"text":{}}}"#, JsonString(&too_large))
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::FileTooLarge,
        );
        assert!(output.is_empty());
    }
}
