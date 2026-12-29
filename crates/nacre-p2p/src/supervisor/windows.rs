//! Native sidecar launch and overlapped byte transport.

use super::*;
use nacre_host::Request;
use nacre_host::windows::commit::Stage;
use nacre_host::windows::fence::{FenceKeeper, JobFence};
use nacre_host::windows::files::{Directory, Name, PinnedFile, ReaderShare};
use nacre_host::windows::pipe::{SidecarListener, SyncPipe, sidecar_storage_pair};
use nacre_host::windows::process::{
    Cancellation, InheritedHandle, JobBudget, JobProcess, Launch, job_budget, reconcile_job_cleanup,
};
use nacre_host::windows::security::current_owner_sid;
use std::fs::OpenOptions;
use std::io::Write;
use std::num::NonZeroUsize;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsHandle;
use std::path::{Component, Path, Prefix};
use std::sync::LazyLock;

mod seen;

const SEED_BYTES: usize = 32;
const JOB_FAILURE: u32 = 1;
static JOBS: LazyLock<JobBudget> = LazyLock::new(|| job_budget(u64::MAX));

/// Attach the production seen storage worker to a suspended integration test child.
#[doc(hidden)]
pub fn serve_test_seen_storage(
    directory: Directory,
    process: nacre_host::windows::process::ProcessIdentity,
    memory: u64,
    pipe: std::fs::File,
) -> io::Result<JoinHandle<io::Result<()>>> {
    let writer = seen::WriterState::open(directory)?;
    let previous = writer.recover(Instant::now() + AUTH_TIMEOUT)?;
    let generation = seen::Generation::new(process)?;
    writer.publish(generation, previous)?;
    let output = pipe.try_clone()?;
    thread::Builder::new()
        .name("nacre-sidecar-seen".into())
        .spawn(move || seen::serve(&writer, generation, memory, pipe, output))
}

fn wait_for_previous_job() -> io::Result<()> {
    reconcile_job_cleanup(Instant::now() + SHUTDOWN_TIMEOUT).map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            io::Error::new(io::ErrorKind::WouldBlock, error)
        } else {
            error
        }
    })
}

pub(super) struct LaunchState {
    root: Directory,
    keys: Directory,
    writer: seen::WriterState,
    seeds: [PinnedFile; 2],
    /// The public key of the pinned swarm seed.
    swarm_key: [u8; 32],
    fence: JobFence,
    keeper_executable: PathBuf,
}

impl LaunchState {
    pub(super) fn prepare(config: &mut SidecarConfig) -> io::Result<Self> {
        let bare = config.bare_binary.canonicalize()?;
        let script = config.script.canonicalize()?;
        if !is_local_path(&bare)
            || !is_local_path(&script)
            || !bare
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            || !bare.is_file()
            || !script.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Bare launch files",
            ));
        }
        // Directory::open checks the raw path before walking its components.
        let root = private_directory(&config.data_dir)?;
        // A deferred cleanup holds the lease itself, and the background
        // sweep may already have expired. Reconcile before trying the lease.
        wait_for_previous_job()?;
        let fence = JobFence::try_acquire(&root, &Name::text("supervisor.lock")?)?;
        // The keeper keeps a handle to an abandoned job, so Core's death
        // alone doesn't trigger kill-on-close. The lease authorizes takeover.
        fence.terminate_and_wait(JOB_FAILURE, Instant::now() + SHUTDOWN_TIMEOUT)?;
        let keeper_executable = std::env::current_exe()?.canonicalize()?;
        if !is_local_path(&keeper_executable) || !keeper_executable.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid job fence keeper executable",
            ));
        }
        let keys = private_child(&root, &Name::text("keys")?)?;
        let seen = private_child(&root, &Name::text("seen")?)?;
        let seeds = [seed(&keys, "peer.key")?, seed(&keys, "swarm.key")?];
        let mut peer = Zeroizing::new([0; SEED_BYTES]);
        let mut swarm = Zeroizing::new([0; SEED_BYTES]);
        seeds[0]
            .io()
            .read_exact_at(0, peer.as_mut())
            .map_err(|error| error.error)?;
        seeds[1]
            .io()
            .read_exact_at(0, swarm.as_mut())
            .map_err(|error| error.error)?;
        if *peer == *swarm {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transport seeds must be distinct",
            ));
        }
        let swarm_key = swarm_public_key(&swarm)?;
        config.bare_binary = bare;
        // Bare resolves its entry point as a file URL. Give it the drive
        // spelling so the Win32 verbatim prefix isn't parsed as a UNC host.
        let script: Vec<_> = script.as_os_str().encode_wide().skip(4).collect();
        config.script = PathBuf::from(OsString::from_wide(&script));
        Ok(Self {
            root,
            keys,
            writer: seen::WriterState::open(seen)?,
            seeds,
            swarm_key,
            fence,
            keeper_executable,
        })
    }

    pub(super) fn swarm_key(&self) -> [u8; 32] {
        self.swarm_key
    }

    fn revalidate(&self) -> io::Result<()> {
        self.root.revalidate()?;
        self.keys.revalidate()?;
        self.writer.directory.revalidate()?;
        for (name, seed) in ["peer.key", "swarm.key"].into_iter().zip(&self.seeds) {
            self.keys
                .verify_name(&Name::text(name)?, seed.identity())?
                .require_single_link()?;
        }
        Ok(())
    }
}

fn is_local_path(path: &Path) -> bool {
    matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)))
}

fn private_directory(path: &Path) -> io::Result<Directory> {
    match Directory::open_private(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let name = path
                .file_name()
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let parent = match Directory::open(parent) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => private_directory(parent)?,
                result => result?,
            };
            private_child(&parent, &Name::native(name)?)
        }
        result => result,
    }
}

fn private_child(parent: &Directory, name: &Name) -> io::Result<Directory> {
    match parent.open_private_child(name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match parent.create_private_child(name) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    parent.open_private_child(name)
                }
                result => result,
            }
        }
        result => result,
    }
}

fn seed(keys: &Directory, name: &str) -> io::Result<PinnedFile> {
    let name = Name::text(name)?;
    let file = match keys.open_read(&name, ReaderShare::Pinned) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut bytes = Zeroizing::new([0; SEED_BYTES]);
            getrandom::fill(bytes.as_mut()).map_err(io::Error::other)?;
            let mut stage = Stage::create(keys)?;
            stage.write_at(0, bytes.as_ref())?;
            stage.seal()?;
            match stage.publish_new(keys, &name, &mut |_| Ok(())) {
                Err(error) if error.error.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(error.error);
                }
                _ => {}
            }
            keys.open_read(&name, ReaderShare::Pinned)?
        }
        result => result?,
    };
    if file.stamp()?.length != SEED_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid transport seed length",
        ));
    }
    Ok(file)
}

pub(super) struct Session {
    stream: Option<SyncPipe>,
    child: JobProcess,
    cancel: Cancellation,
    buckets: Option<JoinHandle<io::Result<()>>>,
    _launch: Arc<LaunchState>,
}

impl Session {
    pub(super) fn start(
        config: &SidecarConfig,
        state: &Arc<LaunchState>,
        stop: &AtomicBool,
    ) -> Result<Self, SidecarStartError> {
        wait_for_previous_job()?;
        let deadline = Instant::now() + AUTH_TIMEOUT;
        state
            .fence
            .wait_empty((Instant::now() + SHUTDOWN_TIMEOUT).min(deadline))?;
        state.revalidate()?;
        let previous = state.writer.recover(deadline)?;
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
        }
        deadline_remaining(Instant::now(), deadline)?;
        let listener = SidecarListener::bind()?;
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(secret.as_mut()).map_err(io::Error::other)?;
        // The application reader will borrow this same pipe and cancellation
        // event. Acquire the event before Ready and keep its native error.
        let cancel = Cancellation::new().map_err(SidecarStartError::first_reader)?;
        let (parent, child_input) = sidecar_storage_pair()?;
        let (suspended, request_bytes) = {
            let secret_hex = Zeroizing::new(hex::encode(secret.as_ref()));
            let address = listener.address().to_string();
            let environment = config.launch_environment()?;
            let mut environment: Vec<_> = environment
                .iter()
                .map(|(key, value)| (key.as_os_str(), value.as_os_str()))
                .collect();
            let owner = current_owner_sid()?;
            environment.extend([
                (OsStr::new("NACRE_SIDECAR_OWNER_SID"), OsStr::new(&owner)),
                (OsStr::new("NACRE_SIDECAR_NATIVE_SEEN"), OsStr::new("1")),
                (OsStr::new("NACRE_SIDECAR_SOCKET"), OsStr::new(&address)),
                (
                    OsStr::new("NACRE_SIDECAR_SECRET"),
                    OsStr::new(secret_hex.as_str()),
                ),
            ]);
            // The host launch supplies the verified SystemRoot.
            let input = InheritedHandle::duplicate(child_input.as_handle())?;
            let null = OpenOptions::new().read(true).write(true).open("NUL")?;
            let null = InheritedHandle::duplicate(null.as_handle())?;
            let stderr = config
                .windows_stderr
                .as_ref()
                .map(|file| InheritedHandle::duplicate(file.as_handle()))
                .transpose()?;
            let mut launch = Launch::new(&config.bare_binary);
            let arguments = [config.script.as_os_str()];
            launch.arguments = &arguments;
            launch.directory = config.bare_binary.parent();
            launch.standard = Some([&input, &null, stderr.as_ref().unwrap_or(&null)]);
            // Give Bare a share of the measured headroom. The host account
            // also checks cumulative requests and enclosing job limits.
            let request = Request {
                fixed_bytes: nacre_host::available_memory()? / 4,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            };
            let seen_memory = (request.fixed_bytes / 4).to_string();
            environment.push((
                OsStr::new("NACRE_SIDECAR_SEEN_MEMORY"),
                OsStr::new(&seen_memory),
            ));
            launch.environment = &environment;
            let keeper_arguments: Vec<_> = config
                .windows_keeper_arguments
                .iter()
                .map(OsString::as_os_str)
                .collect();
            let keeper = FenceKeeper {
                executable: &state.keeper_executable,
                arguments: &keeper_arguments,
            };
            let launch_deadline = (Instant::now() + SHUTDOWN_TIMEOUT).min(deadline);
            (
                launch.create_fenced(&JOBS, &request, &state.fence, &keeper, launch_deadline)?,
                request.fixed_bytes / 4,
            )
        };
        drop(child_input);
        let generation = seen::Generation::new(suspended.identity())?;
        state.writer.publish(generation, previous)?;
        deadline_remaining(Instant::now(), deadline)?;
        let storage = Arc::clone(state);
        let buckets = thread::Builder::new()
            .name("nacre-sidecar-seen".into())
            .spawn(move || {
                let output = parent.try_clone()?;
                seen::serve(&storage.writer, generation, request_bytes, parent, output)
            })?;
        let child = suspended.resume()?;
        let stream = during_start(&child, stop, &cancel, || {
            let stream = start_phase("accepting the sidecar pipe", || {
                listener.accept(child.identity(), deadline, Some(&cancel))
            })?;
            let authenticated = {
                let mut reader = DeadlineIo {
                    inner: stream.reader(deadline, Some(&cancel)),
                    deadline,
                };
                start_phase("authenticating Start", || {
                    authenticate(&mut reader, &secret)
                })
            };
            drop(secret);
            let authenticated = authenticated.and_then(|()| {
                start_phase("authorizing Ready", || {
                    authorize_ready(deadline, stop, Instant::now, || {
                        stream.peer().check_live()?;
                        state.revalidate()?;
                        if stream.pending_bytes()? != 0 {
                            return Err(authentication_failed());
                        }
                        Ok(())
                    })
                })
            });
            send_ready(
                authenticated,
                deadline,
                Instant::now(),
                |deadline, ready| {
                    let mut writer = DeadlineIo {
                        inner: stream.writer(deadline, Some(&cancel)),
                        deadline,
                    };
                    start_phase("sending Ready", || write_frame(&mut writer, ready))
                },
            )?;
            Ok(stream)
        });
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                // The listener or accepted stream has already been dropped
                // and overlapped I/O drained before asking the job to stop.
                return Err(child
                    .abort_start(JOB_FAILURE, Instant::now() + SHUTDOWN_TIMEOUT, error)
                    .into());
            }
        };
        Ok(Self {
            stream: Some(stream),
            child,
            cancel,
            buckets: Some(buckets),
            _launch: Arc::clone(state),
        })
    }

    pub(super) fn send(&self, request: u64, message: &CoreMessage) -> io::Result<()> {
        let body = encode_core(request, message).map_err(|_| invalid_reply())?;
        let deadline = Instant::now() + WRITE_TIMEOUT;
        let mut writer = DeadlineIo {
            inner: self.stream().writer(deadline, None),
            deadline,
        };
        write_frame(&mut writer, &body)
    }

    pub(super) fn reader(&self) -> impl Read + Send + '_ {
        PipeReader {
            stream: self.stream(),
            cancel: &self.cancel,
        }
    }

    pub(super) fn cancel_reader(&self) {
        let _ = self.cancel.cancel();
    }

    pub(super) fn wait_for_exit(&self, deadline: Instant) -> io::Result<()> {
        self.child.wait_empty(deadline)
    }

    pub(super) fn finish(&mut self) -> io::Result<Option<u32>> {
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        // The framing reader has joined. Break the peer's I/O path before
        // waiting for its process object, including during forced shutdown.
        drop(self.stream.take());
        self.child.terminate_and_wait(JOB_FAILURE, deadline)?;
        let exit = self.child.wait(deadline, None)?;
        if let Some(buckets) = self.buckets.take() {
            while !buckets.is_finished() {
                thread::sleep(POLL.min(deadline_remaining(Instant::now(), deadline)?));
            }
            buckets
                .join()
                .map_err(|_| io::Error::other("seen storage worker panicked"))??;
        }
        Ok(Some(exit))
    }

    fn stream(&self) -> &SyncPipe {
        self.stream.as_ref().expect("active sidecar session")
    }
}

fn start_phase<T>(phase: &'static str, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    operation().map_err(|error| io::Error::new(error.kind(), StartPhaseError { phase, error }))
}

#[derive(Debug)]
struct StartPhaseError {
    phase: &'static str,
    error: io::Error,
}

impl std::fmt::Display for StartPhaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.phase, self.error)
    }
}

impl std::error::Error for StartPhaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[cfg(test)]
#[test]
fn start_phase_preserves_native_cause() {
    use std::error::Error as _;

    let injected = io::Error::from_raw_os_error(5); // ERROR_ACCESS_DENIED
    let result = start_phase("accepting the sidecar pipe", || Err::<(), _>(injected));
    let error = result.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        error
            .to_string()
            .starts_with("accepting the sidecar pipe: ")
    );
    assert_eq!(
        error
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(5)
    );
}

struct DeadlineIo<T> {
    inner: T,
    deadline: Instant,
}

impl<T: Read> Read for DeadlineIo<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        deadline_remaining(Instant::now(), self.deadline)?;
        self.inner.read(bytes)
    }
}

impl<T: Write> Write for DeadlineIo<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        deadline_remaining(Instant::now(), self.deadline)?;
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Keep one overlapped read active per direction. A quiet pipe is valid, so
// only cancellation, EOF or a real read failure ends the framing loop.
struct PipeReader<'a> {
    stream: &'a SyncPipe,
    cancel: &'a Cancellation,
}

impl Read for PipeReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            match self
                .stream
                .reader(Instant::now() + MAX_BACKOFF, Some(self.cancel))
                .read(bytes)
            {
                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                result => return result,
            }
        }
    }
}

fn during_start<T>(
    child: &JobProcess,
    stop: &AtomicBool,
    cancel: &Cancellation,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    thread::scope(|scope| {
        let (done, running) = mpsc::channel::<()>();
        thread::Builder::new().name("nacre-sidecar-start".into()).spawn_scoped(scope, move || {
            loop {
                if stop.load(Ordering::Acquire)
                    || !matches!(child.wait(Instant::now(), None), Err(error) if error.kind() == io::ErrorKind::TimedOut)
                {
                    let _ = cancel.cancel();
                    break;
                }
                if !matches!(running.recv_timeout(POLL), Err(RecvTimeoutError::Timeout)) {
                    break;
                }
            }
        })?;
        let result = operation();
        drop(done);
        result.map_err(|error| {
            if error.kind() == io::ErrorKind::Interrupted {
                io::Error::new(io::ErrorKind::NotConnected, error)
            } else {
                error
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let temp = std::env::temp_dir();
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let path = temp.join(format!("nacre supervisor {}", hex::encode(nonce)));
            private_directory(&path).unwrap();
            Self(path)
        }

        fn config(&self, name: &str) -> SidecarConfig {
            let exe = std::env::current_exe().unwrap();
            let mut config = SidecarConfig::new(exe.clone(), exe, self.0.join(name));
            config.windows_keeper_arguments = [
                "--exact",
                "supervisor::windows::tests::win_supervisor_cleanup_deadline_holds_owner",
            ]
            .map(OsString::from)
            .to_vec();
            config
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn win_supervisor_final_request_restarts() {
        let fixture = Fixture::new();
        let mut config = fixture.config("request exhaustion");
        config.bare_binary =
            PathBuf::from(std::env::var_os("NACRE_TEST_BARE").expect("native Bare runtime"));
        config.script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/test/supervisor-fixture.js");
        let sidecar = Sidecar::spawn_with_counter(config, u64::MAX - 2).unwrap();
        let last = sidecar
            .send(CoreMessage::Stats)
            .unwrap()
            .receive_timeout(AUTH_TIMEOUT)
            .unwrap()
            .unwrap();
        assert_eq!(last.request, u64::MAX);
        assert!(matches!(last.message, SidecarMessage::StatsReply(_)));
        let deadline = Instant::now() + AUTH_TIMEOUT;
        while sidecar.generation() < 2 {
            assert!(Instant::now() < deadline, "request space did not rotate");
            thread::sleep(POLL);
        }
        let next = sidecar
            .send(CoreMessage::Stats)
            .unwrap()
            .receive_timeout(AUTH_TIMEOUT)
            .unwrap()
            .unwrap();
        assert!((1..u64::MAX - 1).contains(&next.request));
        assert!(matches!(next.message, SidecarMessage::StatsReply(_)));
        sidecar.shutdown().unwrap();

        use nacre_host::windows::capacity::current_process_usage;

        let mut config = fixture.config("router mode restart");
        config.bare_binary =
            PathBuf::from(std::env::var_os("NACRE_TEST_BARE").expect("native Bare runtime"));
        config.script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/main.js");
        let (_testnet, bootstrap) = super::super::tests::router_mode_testnet(&config.bare_binary);
        config.bootstrap = Some(bootstrap);
        let baseline = current_process_usage().unwrap().handles;
        thread::scope(|scope| {
            let (done, sampling) = mpsc::channel::<()>();
            let peak = scope.spawn(move || {
                let mut peak = baseline;
                loop {
                    peak = peak.max(current_process_usage().unwrap().handles);
                    if !matches!(
                        sampling.recv_timeout(Duration::from_millis(1)),
                        Err(RecvTimeoutError::Timeout)
                    ) {
                        return peak;
                    }
                }
            });
            super::super::tests::check_router_mode_across_generations(config);
            drop(done);
            println!(
                "supervisor handles before launch {baseline}, sampled peak across two generations {}, after cleanup {}",
                peak.join().unwrap(),
                current_process_usage().unwrap().handles
            );
        });
    }

    fn check_seen_writer_recovery_after_child_crash() {
        let fixture = Fixture::new();
        let mut config = fixture.config("seen writer crash");
        config.bare_binary =
            PathBuf::from(std::env::var_os("NACRE_TEST_BARE").expect("native Bare runtime"));
        let sidecar = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar");
        config.script = sidecar.join("main.js");
        config.local_only = true;
        config.bootstrap = Some(vec!["127.0.0.1:1".into()]);
        let state = Arc::new(LaunchState::prepare(&mut config).unwrap());
        let seen = config.data_dir.join("seen");
        let record = seen.join(".writer.lock").join("owner");
        let stop = AtomicBool::new(false);
        let wait_for_owner = |pid| {
            let deadline = Instant::now() + AUTH_TIMEOUT;
            loop {
                if let Ok(bytes) = fs::read(&record)
                    && let Ok(owner) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    && owner["pid"].as_u64() == Some(u64::from(pid))
                {
                    return owner;
                }
                assert!(
                    Instant::now() < deadline,
                    "seen writer record never appeared for PID {pid}"
                );
                thread::sleep(POLL);
            }
        };
        let session = Session::start(&config, &state, &stop).unwrap();
        let owner = wait_for_owner(session.child.identity().pid);
        let contender = std::process::Command::new(&config.bare_binary)
            .arg(sidecar.join("test/windows.test.js"))
            .arg("--probe-seen-lock")
            .arg(&seen)
            .output()
            .unwrap();
        assert!(
            contender.status.success(),
            "competing writer probe failed: {}{}",
            String::from_utf8_lossy(&contender.stdout),
            String::from_utf8_lossy(&contender.stderr)
        );
        session
            .child
            .terminate_and_wait(JOB_FAILURE, Instant::now() + SHUTDOWN_TIMEOUT)
            .unwrap();
        assert_eq!(session.child.active_processes().unwrap(), 0);
        let left: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        assert_eq!(
            left, owner,
            "abrupt exit must leave the old owner for recovery"
        );
        drop(session);

        let deadline = Instant::now() + AUTH_TIMEOUT;
        let mut replacement = loop {
            let result =
                Session::start(&config, &state, &stop).map_err(SidecarStartError::into_io_error);
            match result {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(POLL)
                }
                result => break result.unwrap(),
            }
        };
        let recovered = wait_for_owner(replacement.child.identity().pid);
        assert_ne!(recovered["token"], owner["token"]);
        println!("replacement Bare child acquired the stale seen lock");
        replacement.send(1, &CoreMessage::Shutdown).unwrap();
        replacement
            .wait_for_exit(Instant::now() + SHUTDOWN_TIMEOUT)
            .unwrap();
        replacement.finish().unwrap();
        assert!(
            !record.exists(),
            "clean exit must release the recovered writer lock"
        );
    }

    #[test]
    fn win_supervisor_cleanup_deadline_holds_owner() {
        if std::env::var_os("NACRE_JOB_FENCE_HANDLES").is_some() {
            FenceKeeper::run().unwrap();
            return;
        }
        check_seen_writer_recovery_after_child_crash();
        let fixture = Fixture::new();
        let mut config = fixture.config("cleanup deadline");
        config.bare_binary =
            PathBuf::from(std::env::var_os("NACRE_TEST_BARE").expect("native Bare runtime"));
        config.script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/test/supervisor-fixture.js");
        let mut contender = config.clone();
        let launch = Arc::new(LaunchState::prepare(&mut config).unwrap());
        let mut session = Session::start(&config, &launch, &AtomicBool::new(false)).unwrap();
        let error = session.wait_for_exit(Instant::now()).unwrap_err();
        let active = session.child.active_processes().unwrap();
        println!(
            "job cleanup at the expiry deadline: expected TimedOut with a live member, observed {:?} with {active} active processes",
            error.kind()
        );
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(active > 0);
        assert!(
            matches!(LaunchState::prepare(&mut contender), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        session.finish().unwrap();
        assert_eq!(session.child.active_processes().unwrap(), 0);
        drop(session);
        drop(launch);
        LaunchState::prepare(&mut contender).unwrap();
    }

    fn check_seen_owner_under_the_private_root() {
        let fixture = Fixture::new();
        let mut config = fixture.config("seen owner");
        let state = LaunchState::prepare(&mut config).unwrap();
        let lock = state
            .writer
            .directory
            .create_private_child(&Name::text(".writer.lock").unwrap())
            .unwrap();
        let owner = Name::text("owner").unwrap();
        drop(lock.create_private_child(&owner).unwrap());
        assert_eq!(
            state
                .writer
                .recover(Instant::now() + AUTH_TIMEOUT)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir(config.data_dir.join("seen/.writer.lock/owner")).unwrap();
        drop(lock.create_file(&owner).unwrap());
        assert_eq!(
            state
                .writer
                .recover(Instant::now() + AUTH_TIMEOUT)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
    }

    #[test]
    fn win_supervisor_seed_boundaries_and_path_pins() {
        check_seen_owner_under_the_private_root();
        let fixture = Fixture::new();
        for length in [SEED_BYTES - 1, SEED_BYTES, SEED_BYTES + 1] {
            let mut config = fixture.config(&format!("seed-{length}"));
            let root = private_directory(&config.data_dir).unwrap();
            let keys = root
                .create_private_child(&Name::text("keys").unwrap())
                .unwrap();
            let name = Name::text("swarm.key").unwrap();
            let file = keys.create_file(&name).unwrap();
            file.io().write_all_at(0, &vec![7; length]).unwrap();
            file.io().flush().unwrap();
            let identity = file.identity();
            drop(file);
            let state = LaunchState::prepare(&mut config);
            println!(
                "{length} seed bytes: expected accepted={}, observed accepted={}",
                length == SEED_BYTES,
                state.is_ok()
            );
            assert_eq!(state.is_ok(), length == SEED_BYTES);
            keys.verify_name(&name, identity).unwrap();
            if let Ok(state) = state {
                let mut contender = config.clone();
                assert!(
                    matches!(LaunchState::prepare(&mut contender), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
                assert!(
                    fs::rename(
                        config.data_dir.join("keys"),
                        config.data_dir.join("swapped")
                    )
                    .is_err()
                );
                assert!(
                    fs::rename(
                        config.data_dir.join("keys/swarm.key"),
                        config.data_dir.join("keys/displaced")
                    )
                    .is_err()
                );
                assert!(
                    OpenOptions::new()
                        .write(true)
                        .open(config.data_dir.join("keys/swarm.key"))
                        .is_err()
                );
                state.revalidate().unwrap();
                drop(state);
                LaunchState::prepare(&mut contender)
                    .unwrap()
                    .revalidate()
                    .unwrap();
                keys.verify_name(&name, identity).unwrap();
            }
        }
        let mut config = fixture.config("unprotected");
        fs::create_dir(&config.data_dir).unwrap();
        assert!(
            matches!(LaunchState::prepare(&mut config), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(!config.data_dir.join("supervisor.lock").exists());
        for invalid in ["CON.txt", "data.", "file:stream"] {
            let mut config = fixture.config(invalid);
            assert!(
                matches!(LaunchState::prepare(&mut config), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
    }
}
