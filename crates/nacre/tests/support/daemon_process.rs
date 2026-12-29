use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

pub(super) const CHILD_MODE: &str = "NACRE_NT1_FIXTURE_CHILD";
pub(super) const CHILD_ROOT: &str = "NACRE_NT1_FIXTURE_ROOT";
/// The CLI and the Bare package the Windows install child copies.
#[cfg(windows)]
pub(super) const INSTALL_CLI: &str = "NACRE_NT1_INSTALL_CLI";
#[cfg(windows)]
pub(super) const INSTALL_PACKAGE: &str = "NACRE_NT1_INSTALL_PACKAGE";
const CHILD_TEST: &str = "local::fixture_daemon::fixture_child";
pub(super) const EVENT_PREFIX: &str = "NT1 fixture event ";
// An unoptimized child can need minutes on a loaded machine. One that ends
// early closes its pipe and is reported at once.
pub(super) const STARTUP_WAIT: Duration = Duration::from_secs(600);
pub(super) const IO_WAIT: Duration = Duration::from_secs(10);
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "The unit tests and interface runner launch different child modes."
)]
pub(super) enum ChildMode {
    Listen,
    #[cfg(unix)]
    MeasuredBackend,
    #[cfg(unix)]
    EditOutcomes,
    #[cfg(unix)]
    CancelledEdit,
    #[cfg(unix)]
    TabSettlement,
    #[cfg(unix)]
    Activation,
    #[cfg(unix)]
    ServiceOffline,
    #[cfg(unix)]
    CheckerChoice,
    #[cfg(unix)]
    SignalWindow,
    ClaimEdges,
    DashboardReads,
    #[cfg(unix)]
    PreparedPlan,
    #[cfg(unix)]
    HubLimits,
    Prepare,
    #[cfg(unix)]
    ExamOpening,
    PublishMiningStatus,
    Usage,
    Build,
    BeforeEffect,
    AfterEffect,
    /// Install the CLI beside its Bare package with the fixture installer.
    #[cfg(windows)]
    Install,
}

impl ChildMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Listen => "listen",
            #[cfg(unix)]
            Self::MeasuredBackend => "measured-backend",
            #[cfg(unix)]
            Self::EditOutcomes => "edit-outcomes",
            #[cfg(unix)]
            Self::CancelledEdit => "cancelled-edit",
            #[cfg(unix)]
            Self::TabSettlement => "tab-settlement",
            #[cfg(unix)]
            Self::Activation => "activation",
            #[cfg(unix)]
            Self::ServiceOffline => "service-offline",
            #[cfg(unix)]
            Self::CheckerChoice => "checker-choice",
            #[cfg(unix)]
            Self::SignalWindow => "signal-window",
            Self::ClaimEdges => "claim-edges",
            Self::DashboardReads => "dashboard-reads",
            #[cfg(unix)]
            Self::PreparedPlan => "prepared-plan",
            #[cfg(unix)]
            Self::HubLimits => "hub-limits",
            Self::Prepare => "prepare",
            #[cfg(unix)]
            Self::ExamOpening => "exam-opening",
            Self::PublishMiningStatus => "publish-mining-status",
            Self::Usage => "usage",
            Self::Build => "build",
            Self::BeforeEffect => "reserved",
            Self::AfterEffect => "effect",
            #[cfg(windows)]
            Self::Install => "install",
        }
    }
}

pub(super) struct DaemonProcess {
    child: Child,
    pub(super) input: Option<ChildStdin>,
    pub(super) events: mpsc::Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl DaemonProcess {
    pub(super) fn launch(executable: &Path, root: &Path, mode: ChildMode) -> Self {
        Self::spawn(Self::command(executable, root, mode))
    }

    /// Copy `cli` and the package into `root` as an installer does: the
    /// executables get the protected image DACL that Bare discovery pins.
    #[cfg(windows)]
    #[allow(
        dead_code,
        reason = "The interface runner installs. The daemon child only performs it."
    )]
    pub(super) fn install(executable: &Path, root: &Path, cli: &Path, package: &Path) -> Self {
        let mut command = Self::command(executable, root, ChildMode::Install);
        command.env(INSTALL_CLI, cli).env(INSTALL_PACKAGE, package);
        Self::spawn(command)
    }

    fn command(executable: &Path, root: &Path, mode: ChildMode) -> Command {
        let mut command = Command::new(executable);
        command.env_clear();
        if let Some(value) = std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP") {
            command.env("NACRE_TEST_ALLOW_BIND_SKIP", value);
        }
        // Winsock and the system DLLs resolve their paths through SystemRoot.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command
            .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
            .env(CHILD_MODE, mode.as_str())
            .env(CHILD_ROOT, root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        command
    }

    fn spawn(mut command: Command) -> Self {
        let mut child = command.spawn().expect("launch NT1 fixture child");
        let input = child.stdin.take();
        let output = child.stdout.take().unwrap();
        let (sender, events) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let Ok(line) = line else { break };
                if let Some(event) = line.strip_prefix(EVENT_PREFIX)
                    && sender.send(event.to_owned()).is_err()
                {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            events,
            reader: Some(reader),
        }
    }

    #[allow(dead_code)]
    pub(super) fn control(&mut self, command: &str) -> String {
        writeln!(
            self.input.as_mut().expect("daemon command pipe"),
            "{command}"
        )
        .unwrap();
        self.event()
    }

    pub(super) fn event(&self) -> String {
        self.events
            .recv_timeout(STARTUP_WAIT)
            .expect("NT1 fixture child readiness")
    }

    #[allow(dead_code)]
    pub(super) fn kill(mut self) {
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        #[cfg(unix)]
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        #[cfg(windows)]
        assert!(!status.success(), "terminated fixture reported success");
    }

    pub(super) fn stop(mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + IO_WAIT;
        while self.child.try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < deadline,
                "NT1 fixture child shutdown timed out"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
