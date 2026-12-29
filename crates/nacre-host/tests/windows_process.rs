#![cfg(windows)]

use std::{
    cell::UnsafeCell,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    num::NonZeroUsize,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    sync::{
        OnceLock,
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use nacre_host::{
    Request,
    windows::{
        capacity::{available_cpu, current_job_cpu, memory_headroom},
        fence::{FenceKeeper, JobFence, JobOwnershipConflict},
        files::{Directory, FileIdentity, Name},
        process::{
            Cancellation, InheritedHandle, JobBudget, JobProcess, Launch, ProcessIdentity,
            Shutdown, SupervisedExit, SuspendedProcess, install_inherited_job_ancestors,
            job_budget, reconcile_job_cleanup,
        },
    },
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
        FreeLibrary, GENERIC_WRITE, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_INBOUND, ReadFile, SYNCHRONIZE,
    },
    System::{
        Console::{GetConsoleCP, GetConsoleWindow},
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation, OpenJobObjectW,
            QueryInformationJobObject,
        },
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        Pipes::{ConnectNamedPipe, CreateNamedPipeW, CreatePipe, PIPE_REJECT_REMOTE_CLIENTS},
        Threading::{
            CREATE_SUSPENDED, CreateEventW, DETACHED_PROCESS, GetCurrentProcess,
            GetExitCodeProcess, GetProcessHandleCount, OpenProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, SetEvent, TerminateProcess, WaitForSingleObject,
        },
    },
};

#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCommandLineW() -> *const u16;
}

const GUARD_MS: u32 = 20_000;
const FIXTURE_TEST: &str = "win_process_unicode_command_and_environment_limits";
const HANDLE_TYPES: &str = "NACRE_TEST_HANDLE_TYPES";

const FIXTURE_BYTES: u64 = 64 * 1024 * 1024;

fn request(bytes: u64) -> Request {
    Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    }
}

fn create_fixture(launch: &Launch<'_>) -> io::Result<SuspendedProcess> {
    create_fixture_with_memory(launch, FIXTURE_BYTES)
}

fn create_fixture_with_memory(launch: &Launch<'_>, bytes: u64) -> io::Result<SuspendedProcess> {
    static ACCOUNT: OnceLock<JobBudget> = OnceLock::new();
    let account = ACCOUNT.get_or_init(|| job_budget(u64::MAX));
    // Every test launches through this one account. While another test's
    // launch, measurement or release holds it, the account refuses as busy
    // (WouldBlock) by design; wait for it until the test deadline.
    let busy_deadline = deadline();
    loop {
        match launch.create(account, &request(bytes)) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < busy_deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

#[allow(unsafe_code)]
fn accept_measurements() {
    // SAFETY: this fixture is entered only through the trusted launch modes
    // below with a fresh channel, or through the direct fixture with no entry.
    match unsafe { install_inherited_job_ancestors() } {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {}
        Err(error) => panic!("fixture ancestor channel: {error}"),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_millis(u64::from(GUARD_MS))
}

#[allow(unsafe_code)]
fn handle(raw: HANDLE) -> OwnedHandle {
    assert!(
        !raw.is_null() && raw != INVALID_HANDLE_VALUE,
        "{}",
        io::Error::last_os_error()
    );
    // SAFETY: each caller transfers one fresh, owned Win32 handle.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

#[allow(unsafe_code)]
fn pipe() -> (File, File) {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: both output slots are writable and success transfers both handles.
    assert_ne!(unsafe { CreatePipe(&mut read, &mut write, null(), 0) }, 0);
    (handle(read).into(), handle(write).into())
}

fn inherit(file: &impl AsHandle) -> InheritedHandle {
    InheritedHandle::duplicate(file.as_handle()).unwrap()
}

fn fixture_args(case: &str) -> Vec<&OsStr> {
    ["--exact", "--nocapture", "--", FIXTURE_TEST, case]
        .map(OsStr::new)
        .to_vec()
}

fn fixture_command(case: &str) -> Command {
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args(fixture_args(case))
        .env_clear()
        .creation_flags(DETACHED_PROCESS);
    command
}

fn read_lines(file: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(file).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    rx
}

fn marker(lines: &Receiver<String>, prefix: &str) -> String {
    let deadline = deadline();
    let mut other = Vec::new();
    loop {
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| panic!("waiting for {prefix:?}: {error}, after {other:#?}"));
        if let Some(value) = line.strip_prefix(prefix) {
            return value.to_owned();
        }
        other.push(line);
    }
}

#[allow(unsafe_code)]
fn wait_handle(process: BorrowedHandle<'_>, millis: u32) -> u32 {
    // SAFETY: the owner keeps the borrowed handle open throughout the wait.
    unsafe { WaitForSingleObject(process.as_raw_handle(), millis) }
}

#[allow(unsafe_code)]
fn watch(pid: u32) -> OwnedHandle {
    // SAFETY: success transfers a new witness handle owned by this fixture.
    handle(unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
}

#[allow(unsafe_code)]
fn event() -> OwnedHandle {
    // SAFETY: this unnamed event is returned as a new, noninheritable handle.
    handle(unsafe { CreateEventW(null(), 1, 0, null()) })
}

#[allow(unsafe_code)]
fn signal_raw(value: &OsStr) {
    let value = value.to_str().unwrap().parse::<usize>().unwrap();
    // SAFETY: Win32 validates the value in this process' handle table. The
    // inherited event is owned by this child until exit. The omitted value
    // is only a negative probe and never adopted or closed.
    unsafe { SetEvent(value as HANDLE) };
}

fn lease(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn announce(label: &str, value: impl std::fmt::Display) {
    let mut out = io::stdout().lock();
    writeln!(out, "\n{label}{value}").unwrap();
    out.flush().unwrap();
}

#[allow(unsafe_code)]
fn command_units() -> usize {
    // SAFETY: Windows owns the NUL-terminated command line for this process.
    let raw = unsafe { GetCommandLineW() };
    let mut size = 1;
    // SAFETY: the process-lifetime buffer has a NUL we stop at before advancing.
    while unsafe { *raw.add(size - 1) } != 0 {
        size += 1;
    }
    size
}

fn run_fixture(mode: &OsStr, values: &[OsString]) {
    match mode.to_str().unwrap() {
        "argv" => {
            let expected = [
                "",
                " a b ",
                "日本語 🦀",
                "x\\",
                " x\\\\",
                "q\\\"u",
                "\t",
                "q\"u",
                "\\\\",
            ];
            assert_eq!(values, expected.map(OsString::from));
            assert_eq!(env::var("env_a").unwrap(), "é🦀=value");
            assert_eq!(env::var("ENV_EMPTY").unwrap(), "");
            assert!(env::var_os("PATH").is_none());
        }
        "command-limit" => {
            assert_eq!(values.len(), 2);
            let expected: usize = values[0].to_str().unwrap().parse().unwrap();
            let text = values[1].to_str().unwrap();
            assert!(text.ends_with('🦀'));
            let size = command_units();
            assert_eq!(size, expected, "raw command UTF-16 units including NUL");
        }
        "environment-limit" => {
            let expected: usize = values[0].to_str().unwrap().parse().unwrap();
            let observed = env::var_os("ENV_BIG").unwrap().encode_wide().count() + 1;
            assert_eq!(observed, expected);
            assert_eq!(
                env::var_os("ENV_OTHER").unwrap().encode_wide().count(),
                32_766
            );
        }
        "environment-block" => {
            let expected: usize = values[0].to_str().unwrap().parse().unwrap();
            let observed = ["ENV_A", "ENV_B"]
                .iter()
                .map(|name| name.len() + 2 + env::var_os(name).unwrap().encode_wide().count())
                .sum::<usize>()
                + 1;
            assert_eq!(observed, expected);
        }
        "omitted" => {
            assert!(env::var_os("ENV_A").is_none());
            assert!(env::var_os("PATH").is_none());
            signal_raw(&values[0]);
        }
        "handle-lists" => {
            accept_measurements();
            check_handle_lists_and_exit_dword(values[0].to_str().unwrap().parse().unwrap());
        }
        "console-parent" => run_console_parent(&values[0]),
        "console-descendant" => run_console_descendant(),
        "allocation" => allocation_child(values),
        "full" => {
            signal_raw(&values[0]);
            signal_raw(&values[1]); // intentionally omitted from the list
            let mut bytes = [0; 5];
            let mut input = io::stdin().lock();
            for byte in &mut bytes {
                input.read_exact(std::slice::from_mut(byte)).unwrap();
            }
            assert_eq!(&bytes, b"input");
            announce("stdout:", "fixture");
            eprintln!("stderr:fixture");
        }
        "exit" => std::process::exit(259),
        "owner" => run_owner(&values[0], Path::new(&values[1])),
        "fence-keeper" => FenceKeeper::run().unwrap(),
        "fence-owner" => run_fence_owner(Path::new(&values[0])),
        "fence-suspended-owner" => run_fence_suspended_owner(Path::new(&values[0])),
        "system-root" => check_system_root(),
        "fence-burst-owner" => {
            run_fence_owner_with_payload(Path::new(&values[0]), "fence-burst-root")
        }
        "fence-burst-root" => run_fence_burst_root(Path::new(&values[0])),
        "fence-root" => run_fence_root(Path::new(&values[0])),
        "fence-grandchild" => run_fence_grandchild(Path::new(&values[0])),
        "fence-block" => block_stdin(),
        "fence-file-tree" => run_fence_file_tree(Path::new(&values[0])),
        "fence-file-member" => run_fence_file_member(Path::new(&values[0]), &values[1]),
        "create-during-termination" => run_grandchild_creation_race(&values[0], &values[1]),
        "root" => run_root(&values[0]),
        "grandchild" => {
            announce("grandchild:", std::process::id());
            block_stdin();
        }
        "peer" => {
            announce("peer:", std::process::id());
            // The unrelated control process can exit on supervisor unwind.
            let mut gate = [0];
            if io::stdin().read(&mut gate).unwrap() == 1 {
                assert_eq!(gate, [b'q']);
            }
        }
        _ => panic!("unexpected fixture mode {mode:?}"),
    }
}

fn spawn_suspended_grandchild() -> Child {
    fixture_command("exit")
        .creation_flags(DETACHED_PROCESS | CREATE_SUSPENDED)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[allow(unsafe_code)]
fn run_grandchild_creation_race(start: &OsStr, creating: &OsStr) {
    let mut suspended = spawn_suspended_grandchild();
    announce("suspended grandchild:", suspended.id());
    let start = start.to_str().unwrap().parse::<usize>().unwrap();
    // SAFETY: this is the inherited event in this fixture's handle list.
    let start = unsafe { BorrowedHandle::borrow_raw(start as HANDLE) };
    assert_eq!(wait_handle(start, GUARD_MS), WAIT_OBJECT_0);
    signal_raw(creating);
    let mut racing = spawn_suspended_grandchild();
    racing.wait().unwrap();
    suspended.wait().unwrap();
}

#[test]
#[allow(unsafe_code)]
fn win_job_terminates_during_grandchild_creation() {
    let exe = env::current_exe().unwrap();
    let null = File::open("NUL").unwrap();
    for round in 1..=50 {
        let start = event();
        let creating = event();
        let start_inherited = inherit(&start);
        let creating_inherited = inherit(&creating);
        let start_arg = start_inherited.child_value().to_string();
        let creating_arg = creating_inherited.child_value().to_string();
        let (output, writer) = pipe();
        let input = inherit(&null);
        let out = inherit(&writer);
        let mut args = fixture_args("create-during-termination");
        args.extend([OsStr::new(&start_arg), OsStr::new(&creating_arg)]);
        let mut launch = Launch::new(&exe);
        launch.arguments = &args;
        launch.standard = Some([&input, &out, &out]);
        let extra = [&start_inherited, &creating_inherited];
        launch.extra_handles = &extra;
        let child = create_fixture(&launch).unwrap().resume().unwrap();
        drop((input, out, writer, start_inherited, creating_inherited));
        let lines = read_lines(output);
        let pid = marker(&lines, "suspended grandchild:").parse().unwrap();
        let suspended = watch(pid);
        assert_eq!(child.active_processes().unwrap(), 2);
        assert_eq!(wait_handle(suspended.as_handle(), 0), WAIT_TIMEOUT);

        // SAFETY: start is the owned manual-reset event given to the fixture.
        assert_ne!(unsafe { SetEvent(start.as_raw_handle()) }, 0);
        assert_eq!(wait_handle(creating.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        // Vary which side wins the race after the fixture enters the spawn path.
        if round % 2 == 0 {
            thread::yield_now();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        child
            .terminate_and_wait(1, deadline)
            .unwrap_or_else(|error| panic!("job termination round {round} of 50: {error}"));
        assert!(
            Instant::now() <= deadline,
            "job termination round {round} exceeded its deadline"
        );
        assert_eq!(wait_handle(child.process_handle(), 0), WAIT_OBJECT_0);
        assert_eq!(wait_handle(suspended.as_handle(), 0), WAIT_OBJECT_0);
        assert_eq!(child.active_processes().unwrap(), 0);
    }
}

fn run_owner(stage: &OsStr, lease_path: &Path) {
    accept_measurements();
    let lease = lease(lease_path);
    lease.try_lock().unwrap();
    let executable = env::current_exe().unwrap();
    let (root_read, root_write) = pipe();
    let (root_input, owner_input) = pipe();
    let inherited_in = inherit(&root_input);
    let inherited_out = inherit(&root_write);
    let mut args = fixture_args("root");
    args.push(stage);
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    launch.measure_ancestors = true;
    launch.standard = Some([&inherited_in, &inherited_out, &inherited_out]);
    let suspended = create_fixture(&launch).unwrap();
    announce("root:", suspended.identity().pid);
    if stage == "suspended" {
        block_stdin();
        return;
    }
    let root = suspended.resume().unwrap();
    drop((inherited_in, inherited_out, root_input, root_write));
    let lines = read_lines(root_read);
    if stage == "ack" {
        assert_eq!(marker(&lines, "ready:"), "pending");
    } else if stage == "descendants" {
        let pid = marker(&lines, "descendant:");
        announce("grandchild:", pid);
    } else {
        assert_eq!(marker(&lines, "blocked:"), "read");
    }
    if stage == "blocked" {
        with_pending_read(|| announce("barrier:", "blocked"));
    } else {
        announce("barrier:", stage.to_str().unwrap());
        block_stdin();
    }
    drop((root, owner_input));
}

struct ReadState {
    operation: OVERLAPPED,
    byte: u8,
}

struct PendingRead<'a> {
    server: &'a OwnedHandle,
    operation: *mut OVERLAPPED,
}

#[allow(unsafe_code)]
impl Drop for PendingRead<'_> {
    fn drop(&mut self) {
        let mut bytes = 0;
        // SAFETY: the fixture owns the server, event and pending storage.
        // Drain the operation before unwinding so both buffers stay live.
        unsafe {
            CancelIoEx(self.server.as_raw_handle(), self.operation);
            GetOverlappedResult(self.server.as_raw_handle(), self.operation, &mut bytes, 1);
        }
    }
}

#[allow(unsafe_code)]
fn with_pending_read(at_barrier: impl FnOnce()) {
    let nonce = getrandom::u64().unwrap();
    let path: Vec<u16> = format!(r"\\.\pipe\nacre-process-test-{nonce:016x}")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: the name stays readable for the call, which transfers the server handle.
    let server = handle(unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            0,
            0,
            null(),
        )
    });
    // SAFETY: the name stays readable for the call, which transfers the writer handle.
    let _writer = handle(unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    });
    let event = event();
    let state = UnsafeCell::new(ReadState {
        operation: OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        },
        byte: 0,
    });
    // SAFETY: state stays at this stack address until the pending guard drains;
    // these disjoint UnsafeCell fields remain exclusively available to Win32.
    let (operation, byte) = unsafe {
        (
            &raw mut (*state.get()).operation,
            &raw mut (*state.get()).byte,
        )
    };
    // SAFETY: the local writer already connected, so ConnectNamedPipe reports
    // ERROR_PIPE_CONNECTED. The owned server and fixed OVERLAPPED stay live.
    let connected = unsafe { ConnectNamedPipe(server.as_raw_handle(), operation) };
    if connected == 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING as i32)
    {
        let _pending = PendingRead {
            server: &server,
            operation,
        };
        panic!("pipe writer did not connect before the read barrier");
    }
    assert_eq!(connected, 0);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(ERROR_PIPE_CONNECTED as i32)
    );
    // SAFETY: the server and event owners outlive the pending guard. The byte
    // and OVERLAPPED are disjoint, fixed in UnsafeCell storage, and untouched
    // until the guard cancels and drains the submission, including on unwind.
    let read = unsafe { ReadFile(server.as_raw_handle(), byte, 1, null_mut(), operation) };
    let error = io::Error::last_os_error();
    let pending = read == 0 && error.raw_os_error() == Some(ERROR_IO_PENDING as i32);
    let _pending = pending.then(|| PendingRead {
        server: &server,
        operation,
    });
    assert!(
        pending,
        "expected pending overlapped read, got {read}: {error}"
    );
    at_barrier();
    block_stdin();
}

fn block_stdin() {
    let mut byte = [0];
    assert_eq!(
        io::stdin().read(&mut byte).unwrap(),
        1,
        "fixture gate closed before termination"
    );
}

fn run_root(stage: &OsStr) {
    accept_measurements();
    assert_eq!(available_cpu().unwrap().workers().unwrap().get(), 1);
    assert!(memory_headroom().unwrap().commit < FIXTURE_BYTES);
    if matches!(stage.to_str(), Some("descendants" | "graceful")) {
        let mut grandchild = fixture_command("grandchild")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let lines = read_lines(grandchild.stdout.take().unwrap());
        announce("descendant:", marker(&lines, "grandchild:"));
        block_stdin();
        grandchild.stdin.take().unwrap().write_all(b"q").unwrap();
        assert!(grandchild.wait().unwrap().success());
        announce("drained:", "ok");
    } else {
        if stage == "ack" {
            announce("ready:", "pending");
        } else {
            announce("blocked:", "read");
        }
        block_stdin();
    }
}

#[test]
fn win_process_unicode_command_and_environment_limits() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let prefix = ["--exact", "--nocapture", "--", FIXTURE_TEST].map(OsString::from);
    if let Some((mode, values)) = arguments
        .strip_prefix(prefix.as_slice())
        .and_then(|args| args.split_first())
    {
        run_fixture(mode, values);
        return;
    }

    let scratch = Scratch::new("quoting");
    let executable = scratch.0.join("long path 日本語.exe");
    fs::copy(env::current_exe().unwrap(), &executable).unwrap();
    let mut args = fixture_args("argv");
    args.extend(
        [
            "",
            " a b ",
            "日本語 🦀",
            "x\\",
            " x\\\\",
            "q\\\"u",
            "\t",
            "q\"u",
            "\\\\",
        ]
        .map(OsStr::new),
    );
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    let entries = [("ENV_empty", ""), ("ENV_A", "é🦀=value")]
        .map(|(key, value)| (OsStr::new(key), OsStr::new(value)));
    launch.environment = &entries;
    let child = create_fixture(&launch).unwrap().resume().unwrap();
    assert_eq!(child.wait(deadline(), None).unwrap(), 0);
    child.wait_empty(deadline()).unwrap();

    let base = fixture_args("command-limit");
    // All these arguments need one separator and two quotes. Include argv[0]
    // quotes and the terminating NUL in the total.
    let prefix = executable.as_os_str().encode_wide().count()
        + 3
        + base
            .iter()
            .map(|arg| arg.encode_wide().count() + 3)
            .sum::<usize>()
        + 3;
    for units in [32_766, 32_767, 32_768] {
        let expected = units.to_string();
        let tail = "a".repeat(units - prefix - (expected.len() + 3) - 2) + "🦀";
        let mut args = base.clone();
        args.extend([OsStr::new(&expected), OsStr::new(&tail)]);
        let mut launch = Launch::new(&executable);
        launch.arguments = &args;
        require_launch(
            launch,
            units,
            "command UTF-16 units including NUL",
            units <= 32_767,
        );
    }

    for units in [32_766, 32_767, 32_768] {
        let size = units.to_string();
        let first = "a".repeat(16_000);
        let second = "b".repeat(units - 16_000 - 2 * ("ENV_A".len() + 2) - 1);
        let mut args = fixture_args("environment-block");
        args.push(OsStr::new(&size));
        let entries = [("ENV_A", first.as_str()), ("ENV_B", second.as_str())]
            .map(|(key, value)| (OsStr::new(key), OsStr::new(value)));
        let mut launch = Launch::new(&executable);
        launch.arguments = &args;
        launch.environment = &entries;
        require_launch(
            launch,
            units,
            "Unicode environment block UTF-16 units including terminators",
            true,
        );
    }

    let second = "x".repeat(32_766);
    for units in [32_766, 32_767, 32_768] {
        let size = units.to_string();
        let value = "x".repeat(units - 3) + "🦀";
        let mut args = fixture_args("environment-limit");
        args.push(OsStr::new(&size));
        let entries = [("ENV_BIG", value.as_str()), ("ENV_OTHER", second.as_str())]
            .map(|(key, value)| (OsStr::new(key), OsStr::new(value)));
        let mut launch = Launch::new(&executable);
        launch.arguments = &args;
        launch.environment = &entries;
        require_launch(
            launch,
            units,
            "environment value UTF-16 units including NUL (block > 65500 units)",
            units <= 32_767,
        );
    }

    for entries in [
        [("é", "one"), ("É", "two")],
        [("x", "bad\0value"), ("y", "")],
        [("", ""), ("x", "")],
        [("a=b", ""), ("y", "")],
    ] {
        let entries = entries.map(|(key, value)| (OsStr::new(key), OsStr::new(value)));
        let mut launch = Launch::new(&executable);
        launch.environment = &entries;
        assert!(
            matches!(create_fixture(&launch), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }
}

fn require_launch(launch: Launch<'_>, value: usize, unit: &str, expected: bool) {
    let result = create_fixture(&launch).and_then(|child| child.resume());
    let observed = result.and_then(|child| child.wait(deadline(), None));
    println!(
        "{value} {unit}: expected {}, observed {observed:?}",
        if expected { "exit 0" } else { "refusal" }
    );
    if expected {
        assert_eq!(observed.unwrap(), 0);
    } else {
        assert_eq!(observed.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}

#[allow(unsafe_code)]
fn handles_in_process() -> u32 {
    let mut count = 0;
    // SAFETY: the pseudo-handle names this process and count is writable.
    assert_ne!(
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
        0
    );
    count
}

#[cfg(target_pointer_width = "64")]
#[allow(unsafe_code)]
mod handle_types {
    use std::{collections::BTreeMap, ffi::c_void, io, ptr::null_mut, slice};
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_ITEMS, FILETIME, HANDLE},
        System::Threading::GetCurrentProcess,
    };

    // The pinned windows-sys build omits ProcessSnapshotting. Use the
    // processsnapshot.h layout for PSS_HANDLE_ENTRY on x64 and ARM64.
    #[repr(C)]
    #[derive(Default)]
    struct Entry {
        handle: HANDLE,
        flags: i32,
        object_type: i32,
        capture_time: FILETIME,
        basic: [u32; 6],
        creation_time: FILETIME,
        type_name_bytes: u16,
        type_name: *const u16,
        object_name_bytes: u16,
        object_name: *const u16,
        type_specific_information: [u64; 6],
    }

    const PSS_CAPTURE_HANDLES: u32 = 4;
    const PSS_CAPTURE_HANDLE_NAME_INFORMATION: u32 = 8;
    const PSS_HANDLE_HAVE_TYPE: i32 = 1;
    const PSS_WALK_HANDLES: i32 = 2;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn PssCaptureSnapshot(process: HANDLE, flags: u32, context: u32, out: *mut HANDLE) -> u32;
        fn PssFreeSnapshot(process: HANDLE, snapshot: HANDLE) -> u32;
        fn PssWalkMarkerCreate(allocator: *const c_void, out: *mut HANDLE) -> u32;
        fn PssWalkMarkerFree(marker: HANDLE) -> u32;
        fn PssWalkSnapshot(
            snapshot: HANDLE,
            class: i32,
            marker: HANDLE,
            out: *mut Entry,
            len: u32,
        ) -> u32;
    }

    fn check(code: u32) -> io::Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    pub(super) fn sample() -> io::Result<BTreeMap<String, u32>> {
        let mut snapshot = null_mut();
        let mut marker = null_mut();
        // SAFETY: this captures only the calling process's handle table. The
        // local output slots and entries have the SDK layout and stay live.
        // Type names are copied while the marker owns their storage.
        unsafe {
            let process = GetCurrentProcess();
            check(PssCaptureSnapshot(
                process,
                PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_NAME_INFORMATION,
                0,
                &mut snapshot,
            ))?;
            let result = (|| {
                check(PssWalkMarkerCreate(std::ptr::null(), &mut marker))?;
                let mut counts = BTreeMap::new();
                loop {
                    let mut entry = Entry::default();
                    let status = PssWalkSnapshot(
                        snapshot,
                        PSS_WALK_HANDLES,
                        marker,
                        &mut entry,
                        size_of::<Entry>() as u32,
                    );
                    if status == ERROR_NO_MORE_ITEMS {
                        return Ok(counts);
                    }
                    check(status)?;
                    let name = if entry.flags & PSS_HANDLE_HAVE_TYPE != 0
                        && !entry.type_name.is_null()
                        && entry.type_name_bytes.is_multiple_of(2)
                    {
                        String::from_utf16_lossy(slice::from_raw_parts(
                            entry.type_name,
                            usize::from(entry.type_name_bytes / 2),
                        ))
                    } else {
                        "<unknown>".into()
                    };
                    *counts.entry(name).or_default() += 1;
                }
            })();
            let marker_result = if marker.is_null() {
                Ok(())
            } else {
                check(PssWalkMarkerFree(marker))
            };
            let snapshot_result = check(PssFreeSnapshot(process, snapshot));
            marker_result?;
            snapshot_result?;
            result
        }
    }
}

fn print_handle_types(stage: &str) {
    #[cfg(target_pointer_width = "64")]
    if env::var_os(HANDLE_TYPES).is_some() {
        match handle_types::sample() {
            Ok(types) => println!("{stage}, process handles by type: {types:?}"),
            Err(error) => println!("{stage}, handle type snapshot failed: {error}"),
        }
    }
    #[cfg(not(target_pointer_width = "64"))]
    let _ = stage;
}

#[test]
fn win_process_handle_lists_and_exit_dword() {
    let mut exits = Vec::new();
    for rounds in [1, 4, 8] {
        exits.push((rounds, run_handle_fixture(rounds)));
    }
    assert_eq!(exits, [(1, 0), (4, 0), (8, 0)]);
}

fn run_handle_fixture(rounds: usize) -> u32 {
    let executable = env::current_exe().unwrap();
    let (read, write) = pipe();
    let (input, mut gate) = pipe();
    let input = inherit(&input);
    let output = inherit(&write);
    let mut args = fixture_args("handle-lists");
    let rounds_arg = rounds.to_string();
    args.push(OsStr::new(&rounds_arg));
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    launch.standard = Some([&input, &output, &output]);
    // Launches start with an empty environment. Without TMP the fixture would
    // use the Windows directory, which a standard user cannot write.
    let temporary = env::temp_dir();
    let mut settings = vec![(OsStr::new("TMP"), temporary.as_os_str())];
    if env::var_os(HANDLE_TYPES).is_some() {
        settings.push((OsStr::new(HANDLE_TYPES), OsStr::new("1")));
    }
    launch.environment = &settings;
    let messages = read_lines(read);
    launch.measure_ancestors = true;
    let child = create_fixture_with_memory(&launch, 4 * FIXTURE_BYTES)
        .unwrap()
        .resume()
        .unwrap();
    drop((input, output, write));
    // Keep handle accounting in a separate process. Observe each nested
    // member while its primary thread is still suspended.
    let end = deadline();
    loop {
        match messages.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(message) if message == "observe suspended member" => {
                assert_eq!(child.active_processes().unwrap(), 2);
                gate.write_all(b"q").unwrap();
            }
            Ok(message) => println!("handle fixture ({rounds} measured rounds): {message}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(error) => panic!("waiting for the handle fixture: {error}"),
        }
    }
    let code = child.wait(end, None).unwrap();
    child.wait_empty(end).unwrap();
    code
}

fn create_measured_fixture(launch: &Launch<'_>) -> SuspendedProcess {
    let child = create_fixture(launch).unwrap();
    announce("", "observe suspended member");
    block_stdin();
    child
}

fn check_handle_lists_and_exit_dword(rounds: usize) {
    let executable = env::current_exe().unwrap();
    let omitted_event = event();
    let omitted = inherit(&omitted_event);
    let omitted_id = omitted.child_value().to_string();
    let mut args = fixture_args("omitted");
    args.push(OsStr::new(&omitted_id));
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    let empty = create_measured_fixture(&launch).resume().unwrap();
    assert_eq!(empty.wait(deadline(), None).unwrap(), 0);
    // The driver has one worker. Confirm the job is empty before reusing it.
    empty.wait_empty(deadline()).unwrap();
    drop(empty);
    assert_eq!(wait_handle(omitted_event.as_handle(), 0), WAIT_TIMEOUT);
    println!("0 listed handles: expected unrelated event unsignaled, observed unsignaled");

    let scratch = Scratch::new("rollback");
    let missing = scratch.0.join("missing.exe");
    print_handle_types("before rollback");
    let mut refused_warm = None;
    let mut refused_stable = true;
    let rollback = measure_handle_rounds("rollback", rounds, |round| {
        let refused = create_fixture(&Launch::new(&missing));
        assert!(matches!(refused, Err(error) if error.kind() == io::ErrorKind::NotFound));
        let after_refusal = handles_in_process();
        let expected = *refused_warm.get_or_insert(after_refusal);
        println!(
            "rollback round {round}, after refused launch: expected {expected} process handles, observed {after_refusal}"
        );
        refused_stable &= after_refusal == expected;
        print_handle_types("after refused launch");

        let suspended = create_measured_fixture(&Launch::new(&executable));
        let process = watch(suspended.identity().pid);
        assert_eq!(wait_handle(process.as_handle(), 0), WAIT_TIMEOUT);
        drop(suspended);
        assert_eq!(wait_handle(process.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        drop(process);
        drain_job_cleanup();
        print_handle_types("after dropped suspended launch");
    });
    let forwarding = measure_handle_rounds("forwarding", rounds, |_| {
        check_handle_forwarding(&executable, &omitted_id, &omitted_event);
    });
    let exit = measure_handle_rounds("exit DWORD", rounds, |_| {
        check_exit_dword(&executable);
    });
    assert!(
        refused_stable && rollback && forwarding && exit,
        "launch and rollback must release their process handles"
    );
}

fn measure_handle_rounds(path: &str, rounds: usize, mut run: impl FnMut(usize)) -> bool {
    let cold = handles_in_process();
    run(1);
    let warm = handles_in_process();
    println!("{path} warm-up: {cold} process handles before, {warm} observed after round 1");
    let mut stable = true;
    for round in 2..=rounds + 1 {
        run(round);
        let observed = handles_in_process();
        println!(
            "{path} round {round} ({} measured): expected {warm} process handles, observed {observed}",
            round - 1
        );
        stable &= observed == warm;
    }
    stable
}

fn drain_job_cleanup() {
    // Drop can defer rollback to the cleanup supervisor. Drain it before
    // checking handles and retry if its background sweep holds the lock.
    let cleanup_deadline = deadline();
    loop {
        match reconcile_job_cleanup(cleanup_deadline) {
            Ok(()) => break,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && Instant::now() < cleanup_deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("rollback cleanup before handle count: {error}"),
        }
    }
}

fn check_handle_forwarding(executable: &Path, omitted_id: &str, omitted_event: &OwnedHandle) {
    for extras in [0, 1, 2] {
        let wanted = event();
        let extra = inherit(&wanted);
        let another = inherit(&event());
        let approved_id = extra.child_value().to_string();
        let mut args = fixture_args("full");
        args.extend([OsStr::new(&approved_id), OsStr::new(omitted_id)]);
        let (reader, mut writer) = pipe();
        let (mut stdout, output) = pipe();
        let (mut stderr, error) = pipe();
        let (reader_handle, out_handle, err_handle) =
            (inherit(&reader), inherit(&output), inherit(&error));
        let mut launch = Launch::new(executable);
        launch.arguments = &args;
        launch.standard = Some([&reader_handle, &out_handle, &err_handle]);
        let listed = [&extra, &another];
        launch.extra_handles = &listed[..extras];
        let full = create_measured_fixture(&launch).resume().unwrap();
        drop((
            reader,
            output,
            error,
            reader_handle,
            out_handle,
            err_handle,
            extra,
            another,
        ));
        for part in [b"in".as_slice(), b"p", b"ut"] {
            writer.write_all(part).unwrap();
        }
        drop(writer);
        assert_eq!(full.wait(deadline(), None).unwrap(), 0);
        let mut out = String::new();
        let mut err = String::new();
        stdout.read_to_string(&mut out).unwrap();
        stderr.read_to_string(&mut err).unwrap();
        assert!(
            out.contains("stdout:fixture") && !out.contains("stderr:fixture"),
            "{out:?}"
        );
        assert!(
            err.contains("stderr:fixture") && !err.contains("stdout:fixture"),
            "{err:?}"
        );
        let observed = wait_handle(wanted.as_handle(), 0);
        let expected = if extras == 0 {
            WAIT_TIMEOUT
        } else {
            WAIT_OBJECT_0
        };
        println!(
            "{} listed handles ({} extras): expected event wait {expected}, observed {observed}",
            3 + extras,
            extras
        );
        assert_eq!(observed, expected);
        assert_eq!(wait_handle(omitted_event.as_handle(), 0), WAIT_TIMEOUT);
        full.wait_empty(deadline()).unwrap();
        // As in the rollback rounds: the drop can defer its release to the
        // cleanup supervisor, which must not still hold a handle at the count.
        drop(full);
        drain_job_cleanup();
    }
}

fn check_exit_dword(executable: &Path) {
    let args = fixture_args("exit");
    let mut launch = Launch::new(executable);
    launch.arguments = &args;
    let child = create_measured_fixture(&launch).resume().unwrap();
    assert_eq!(child.wait(deadline(), None).unwrap(), 259);
    assert!(matches!(
        child
            .shutdown(deadline(), deadline(), 1, |_| Ok(()))
            .unwrap(),
        Shutdown::Graceful
    ));
    drop(child);
    drain_job_cleanup();
}

fn run_console_parent(mode: &OsStr) {
    assert_eq!(console_state(), (false, false));
    let flags = match mode.to_str().unwrap() {
        "detached" => DETACHED_PROCESS,
        "default" => 0,
        _ => panic!("unexpected console launch mode {mode:?}"),
    };
    let mut helper = fixture_command("console-descendant")
        .creation_flags(flags)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    assert!(helper.wait().unwrap().success());
}

fn run_console_descendant() {
    let (attached, visible) = console_state();
    announce("console-descendant:", std::process::id());
    announce("console-state:", format_args!("{attached} {visible}"));
    let mut byte = [0];
    io::stdin().read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'q']);
    announce("console-stdout:", "q");
    eprintln!("\nconsole-stderr:q");
    block_stdin();
}

#[allow(unsafe_code)]
fn console_state() -> (bool, bool) {
    // SAFETY: the console APIs address the calling process.
    let (attached, window) = unsafe { (GetConsoleCP() != 0, GetConsoleWindow()) };
    if window.is_null() {
        return (attached, false);
    }
    // Load User32 only for the visibility probe, keeping it out of the
    // rollback fixture's startup and process handle measurements.
    let dll: Vec<_> = "user32.dll\0".encode_utf16().collect();
    // SAFETY: the filename is NUL-terminated and the search is confined to System32.
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    assert!(!module.is_null(), "{}", io::Error::last_os_error());
    // SAFETY: the named export has the Win32 signature below. The module
    // remains loaded through the call and the HWND comes from our console.
    let visible = unsafe {
        GetProcAddress(module, c"IsWindowVisible".as_ptr().cast()).map(|address| {
            let query = std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(HWND) -> i32,
            >(address);
            query(window) != 0
        })
    };
    // SAFETY: LoadLibraryExW returned one module reference owned by this probe.
    assert_ne!(unsafe { FreeLibrary(module) }, 0);
    (attached, visible.expect("User32 IsWindowVisible"))
}

#[test]
#[allow(unsafe_code)]
fn win_process_detached_console_descendant() {
    let interactive = env::var_os("NACRE_TEST_INTERACTIVE_CONSOLE").is_some();
    let executable = env::current_exe().unwrap();
    for mode in ["detached", "default"] {
        if mode == "default" && !interactive {
            println!(
                "default console flags case requires NACRE_TEST_INTERACTIVE_CONSOLE on an interactive desktop"
            );
            continue;
        }
        let (input, mut gate) = pipe();
        let (stdout, output) = pipe();
        let (stderr, error) = pipe();
        let (input, output, error) = (inherit(&input), inherit(&output), inherit(&error));
        let mut args = fixture_args("console-parent");
        args.push(OsStr::new(mode));
        let mut launch = Launch::new(&executable);
        launch.arguments = &args;
        launch.standard = Some([&input, &output, &error]);
        let root = create_fixture_with_memory(&launch, 4 * FIXTURE_BYTES)
            .unwrap()
            .resume()
            .unwrap();
        drop((input, output, error));

        let stdout = read_lines(stdout);
        let stderr = read_lines(stderr);
        let helper = watch(marker(&stdout, "console-descendant:").parse().unwrap());
        let state = marker(&stdout, "console-state:");
        let (attached, visible) = state.split_once(' ').unwrap();
        let expected = mode == "default";
        println!(
            "{mode} console flags: expected console attachment {expected}, observed {attached}; console HWND visible {visible}"
        );
        assert_eq!(attached.parse::<bool>().unwrap(), expected);
        let active = root.active_processes().unwrap();
        assert!(active >= 2, "{mode}: {active} active processes");
        if mode == "detached" {
            assert_eq!(visible, "false");
            assert_eq!(active, 2);
        }

        gate.write_all(b"q").unwrap();
        assert_eq!(marker(&stdout, "console-stdout:"), "q");
        assert_eq!(marker(&stderr, "console-stderr:"), "q");
        let expected = 0x8123_abcd;
        root.terminate_and_wait(expected, deadline()).unwrap();
        assert_eq!(wait_handle(helper.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        let mut code = 0;
        // SAFETY: the helper witness is live and the exit DWORD is writable.
        assert_ne!(
            unsafe { GetExitCodeProcess(helper.as_raw_handle(), &mut code) },
            0
        );
        assert_eq!(code, expected, "helper must terminate with the private job");
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(case: &str) -> Self {
        let nonce = getrandom::u64().unwrap();
        let path = env::temp_dir().join(format!("nacre-process-case-{case}-{nonce:016x}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            if thread::panicking() {
                let _ = writeln!(
                    io::stderr(),
                    "removing {} during test cleanup: {error}",
                    self.0.display()
                );
            } else {
                panic!("removing {}: {error}", self.0.display());
            }
        }
    }
}

enum Owner {
    Direct(Child),
    Runner(JobProcess),
}

impl Owner {
    fn process(&self) -> BorrowedHandle<'_> {
        match self {
            Self::Direct(child) => child.as_handle(),
            Self::Runner(job) => job.process_handle(),
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Self::Direct(child) = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn start_owner(
    stage: &str,
    lease_path: &Path,
    nested: bool,
) -> (Owner, Receiver<String>, Box<dyn Write>) {
    if nested {
        let executable = env::current_exe().unwrap();
        let (input, keep_open) = pipe();
        let (read, output) = pipe();
        let inherited_in = inherit(&input);
        let inherited_out = inherit(&output);
        let mut launch = Launch::new(&executable);
        let mut args = fixture_args("owner");
        args.extend([OsStr::new(stage), lease_path.as_os_str()]);
        launch.arguments = &args;
        launch.measure_ancestors = true;
        launch.standard = Some([&inherited_in, &inherited_out, &inherited_out]);
        (
            Owner::Runner(
                create_fixture_with_memory(&launch, 4 * FIXTURE_BYTES)
                    .unwrap()
                    .resume()
                    .unwrap(),
            ),
            read_lines(read),
            Box::new(keep_open),
        )
    } else {
        let mut child = fixture_command("owner")
            .arg(stage)
            .arg(lease_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let lines = read_lines(child.stdout.take().unwrap());
        let input = child.stdin.take().unwrap();
        (Owner::Direct(child), lines, Box::new(input))
    }
}

#[allow(unsafe_code)]
fn terminate_owner(owner: BorrowedHandle<'_>) {
    // SAFETY: the fixture keeps the exact owner process handle open.
    assert_ne!(unsafe { TerminateProcess(owner.as_raw_handle(), 51) }, 0);
}

#[test]
fn win_process_owner_death_and_nested_jobs() {
    let scratch = Scratch::new("owner-death");
    let lease_path = scratch.0.join("lease");
    File::create(&lease_path).unwrap();
    for nested in [false, true] {
        for stage in ["suspended", "ack", "blocked", "descendants"] {
            let (owner, lines, keep_open) = start_owner(stage, &lease_path, nested);
            let root = watch(marker(&lines, "root:").parse().unwrap());
            let identity = ProcessIdentity::read(root.as_handle()).unwrap();
            let mut grandchild = None;
            if stage != "suspended" {
                if stage == "descendants" {
                    grandchild = Some(watch(marker(&lines, "grandchild:").parse().unwrap()));
                }
                assert_eq!(marker(&lines, "barrier:"), stage);
            }
            let probe = lease(&lease_path);
            assert!(
                matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)),
                "lease must be busy before owner death"
            );
            assert!(identity.matches(root.as_handle()).unwrap());
            let stale = ProcessIdentity {
                created: identity.created ^ 1,
                ..identity
            };
            assert!(!stale.matches(root.as_handle()).unwrap());
            let unrelated = owner.process();
            assert!(!identity.matches(unrelated).unwrap());
            assert_eq!(wait_handle(root.as_handle(), 0), WAIT_TIMEOUT);
            if let Owner::Runner(job) = &owner {
                let expected = 2 + u32::from(grandchild.is_some());
                let observed = job.active_processes().unwrap();
                println!(
                    "{stage}, nested: expected {expected} active processes, observed {observed}"
                );
                assert_eq!(observed, expected);
            }
            // Kill only the owner. Its own job handle must close in the kernel.
            terminate_owner(unrelated);
            assert_eq!(wait_handle(unrelated, GUARD_MS), WAIT_OBJECT_0);
            assert_eq!(wait_handle(root.as_handle(), GUARD_MS), WAIT_OBJECT_0);
            if let Some(grandchild) = &grandchild {
                assert_eq!(wait_handle(grandchild.as_handle(), GUARD_MS), WAIT_OBJECT_0);
            }
            if let Owner::Runner(job) = &owner {
                job.wait_empty(deadline()).unwrap();
                assert_eq!(job.active_processes().unwrap(), 0);
            }
            probe.try_lock().unwrap();
            println!(
                "{stage}, nested={nested}: expected tree stopped and lease released, observed tree stopped and lease reacquired"
            );
            drop((keep_open, owner));
        }
    }
}

#[test]
fn win_process_cancel_and_job_termination() {
    let mut other = fixture_command("peer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let other_handle = watch(other.id());
    let other_lines = read_lines(other.stdout.take().unwrap());
    assert_eq!(
        marker(&other_lines, "peer:").parse::<u32>().unwrap(),
        other.id()
    );
    let other_identity = ProcessIdentity::read(other_handle.as_handle()).unwrap();

    for stage in ["graceful", "descendants"] {
        let executable = env::current_exe().unwrap();
        let (input, mut keep_open) = pipe();
        let (report, output) = pipe();
        let input = inherit(&input);
        let output_handle = inherit(&output);
        let mut launch = Launch::new(&executable);
        let mut args = fixture_args("root");
        args.push(OsStr::new(stage));
        launch.arguments = &args;
        launch.measure_ancestors = true;
        launch.standard = Some([&input, &output_handle, &output_handle]);
        let child = create_fixture(&launch).unwrap().resume().unwrap();
        drop((output, output_handle));
        let lines = read_lines(report);
        let descendant = watch(marker(&lines, "descendant:").parse().unwrap());
        let active = child.active_processes().unwrap();
        println!("{stage}: expected 2 active processes, observed {active}");
        assert_eq!(active, 2);

        let cancel = Cancellation::new().unwrap();
        cancel.cancel().unwrap();
        assert_eq!(
            child.wait(deadline(), Some(&cancel)).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            child.wait(Instant::now(), None).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            child.wait_empty(Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let grace = if stage == "graceful" {
            deadline()
        } else {
            Instant::now()
        };
        let forced_code = 0x8123_abcd;
        let mut requested = false;
        let result = child
            .wait_supervised(
                deadline(),
                &cancel,
                grace,
                deadline() + Duration::from_secs(1),
                forced_code,
                |given_deadline| {
                    assert_eq!(given_deadline, grace);
                    requested = true;
                    if stage == "graceful" {
                        keep_open.write_all(b"q")?;
                        loop {
                            let line = lines
                                .recv_timeout(
                                    given_deadline.saturating_duration_since(Instant::now()),
                                )
                                .map_err(|error| match error {
                                    mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                                    mpsc::RecvTimeoutError::Disconnected => {
                                        io::ErrorKind::UnexpectedEof
                                    }
                                })?;
                            if line == "drained:ok" {
                                return Ok(());
                            }
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert!(requested);
        assert!(
            match (&result, stage) {
                (SupervisedExit::Cancelled(Shutdown::Graceful), "graceful") => true,
                (SupervisedExit::Cancelled(Shutdown::Forced(error)), "descendants") => {
                    error.kind() == io::ErrorKind::TimedOut
                }
                _ => false,
            },
            "{result:?}"
        );
        let expected = if stage == "graceful" { 0 } else { forced_code };
        assert_eq!(child.wait(deadline(), None).unwrap(), expected);
        assert_eq!(wait_handle(descendant.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        let active = child.active_processes().unwrap();
        assert_eq!(active, 0);
        println!("{result:?} active {active}");
    }
    let stale = ProcessIdentity {
        created: other_identity.created ^ 1,
        ..other_identity
    };
    assert!(!stale.matches(other_handle.as_handle()).unwrap());
    assert!(other_identity.matches(other_handle.as_handle()).unwrap());
    assert_eq!(wait_handle(other_handle.as_handle(), 0), WAIT_TIMEOUT);
    other.stdin.take().unwrap().write_all(b"q").unwrap();
    assert!(other.wait().unwrap().success());
}

#[allow(unsafe_code)]
fn immediate_job_memory_limit() -> u64 {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut written = 0;
    let size = std::mem::size_of_val(&info) as u32;
    // SAFETY: null selects this process's immediate job. Both output slots
    // are writable and the structure is the ABI for the selected class.
    assert_ne!(
        unsafe {
            QueryInformationJobObject(
                null_mut(),
                JobObjectExtendedLimitInformation,
                (&raw mut info).cast(),
                size,
                &mut written,
            )
        },
        0
    );
    assert_eq!(written, size);
    info.JobMemoryLimit as u64
}

fn allocation_child(values: &[OsString]) {
    let bytes = values[0].to_str().unwrap().parse::<u64>().unwrap();
    assert_eq!(immediate_job_memory_limit(), bytes);
    assert!(memory_headroom().unwrap().commit < bytes);
    assert_eq!(available_cpu().unwrap().workers().unwrap().get(), 1);
    accept_measurements();
    let mut cpu = current_job_cpu().unwrap();
    cpu.groups.retain(|group| group.mask != 0);
    // Placement alone bounds this job. See CpuCapacity::job_allocation.
    assert_eq!(cpu.hard_rate, None);
    assert!(!cpu.relative_rate_unknown);
    let workers = available_cpu().unwrap().workers().unwrap().get();
    assert_eq!(workers, 1);
    assert!(memory_headroom().unwrap().commit < bytes);
    assert_eq!(cpu.groups.len(), 1);
    let group = cpu.groups[0];
    assert_eq!(group.mask.count_ones(), 1);
    announce(
        "cpu placement:",
        format!("{}:{:#x}", group.number, group.mask),
    );
    announce("allocation:", format!("{bytes} bytes {workers} worker"));
    block_stdin();
}

fn start_allocation_fixture(
    account: &JobBudget,
) -> io::Result<(JobProcess, File, Receiver<String>)> {
    let executable = env::current_exe()?;
    let bytes_arg = FIXTURE_BYTES.to_string();
    let mut args = fixture_args("allocation");
    args.push(OsStr::new(&bytes_arg));
    let (input, gate) = pipe();
    let (output, writer) = pipe();
    let input = inherit(&input);
    let writer = inherit(&writer);
    let mut launch = Launch::new(&executable);
    launch.measure_ancestors = true;
    launch.arguments = &args;
    launch.standard = Some([&input, &writer, &writer]);
    let child = launch.create(account, &request(FIXTURE_BYTES))?.resume()?;
    Ok((child, gate, read_lines(output)))
}

fn finish_allocation_fixture(child: &JobProcess, mut gate: File) {
    gate.write_all(b"q").unwrap();
    assert_eq!(child.wait(deadline(), None).unwrap(), 0);
    child.wait_empty(deadline()).unwrap();
}

#[test]
fn win_process_job_read_back_accepts_placement_and_memory_limit() {
    let account = job_budget(FIXTURE_BYTES);
    let (child, gate, lines) = start_allocation_fixture(&account).unwrap();
    let placement = marker(&lines, "cpu placement:");
    let allocation = marker(&lines, "allocation:");
    println!("job read-back accepted {allocation} at {placement}");
    finish_allocation_fixture(&child, gate);
}

#[test]
fn win_process_measured_allocation_and_release() {
    for supply in [FIXTURE_BYTES - 1, FIXTURE_BYTES, FIXTURE_BYTES + 1] {
        let account = job_budget(supply);
        let outcome = start_allocation_fixture(&account);
        if supply < FIXTURE_BYTES {
            assert!(matches!(outcome, Err(error) if error.kind() == io::ErrorKind::OutOfMemory));
            println!("memory supply {supply}: refused");
            continue;
        }
        let (child, gate, lines) = outcome.unwrap();
        println!(
            "memory supply {supply}: launched, {}",
            marker(&lines, "allocation:")
        );
        assert!(matches!(
            start_allocation_fixture(&account),
            Err(error) if matches!(error.kind(), io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy)
        ));
        finish_allocation_fixture(&child, gate);
        assert!(
            account
                .account()
                .try_reserve(&request(FIXTURE_BYTES))
                .unwrap()
                .is_some()
        );
    }

    if available_cpu().unwrap().workers().unwrap().get() >= 2 {
        let account = job_budget(2 * FIXTURE_BYTES);
        let (first, first_gate, lines) = start_allocation_fixture(&account).unwrap();
        let first_placement = marker(&lines, "cpu placement:");
        let (second, second_gate, lines) = start_allocation_fixture(&account).unwrap();
        let second_placement = marker(&lines, "cpu placement:");
        assert_ne!(first_placement, second_placement);
        finish_allocation_fixture(&first, first_gate);
        let (reused, reused_gate, lines) = start_allocation_fixture(&account).unwrap();
        assert_eq!(marker(&lines, "cpu placement:"), first_placement);
        finish_allocation_fixture(&second, second_gate);
        finish_allocation_fixture(&reused, reused_gate);
        println!(
            "concurrent placements {first_placement}, {second_placement}; first placement reused after exit"
        );
    }
}

fn fence_root_fixture() -> (Scratch, Directory) {
    let parent = env::var_os("NACRE_TEST_FILE_ROOT").map_or_else(env::temp_dir, PathBuf::from);
    let label = format!("nacre-fence-{:016x}", getrandom::u64().unwrap());
    let root = Directory::open(&parent)
        .unwrap()
        .create_private_child(&Name::text(&label).unwrap())
        .unwrap();
    (Scratch(parent.join(label)), root)
}

fn fence_lease_name() -> Name {
    Name::text("supervisor.lock").unwrap()
}

fn acquire_fence(root: &Directory) -> io::Result<JobFence> {
    JobFence::try_acquire(root, &fence_lease_name())
}

fn create_fenced_fixture(fence: &JobFence, launch: &Launch<'_>) -> io::Result<JobProcess> {
    let keeper_arguments = fixture_args("fence-keeper");
    launch
        .create_fenced(
            &job_budget(u64::MAX),
            &request(FIXTURE_BYTES),
            fence,
            &FenceKeeper {
                executable: launch.executable,
                arguments: &keeper_arguments,
            },
            deadline(),
        )?
        .resume()
}

fn run_fence_suspended_owner(path: &Path) {
    let root = Directory::open_private(path).unwrap();
    let mut fence = acquire_fence(&root).unwrap();
    if path.join("handoff.lock").exists() {
        fence
            .add_handoff_lease(&root, &Name::text("handoff.lock").unwrap())
            .unwrap();
    }
    let executable = env::current_exe().unwrap();
    let mut launch = Launch::new(&executable);
    let args = fixture_args("exit");
    launch.arguments = &args;
    let keeper_arguments = fixture_args("fence-keeper");
    let child = launch
        .create_fenced(
            &job_budget(u64::MAX),
            &request(FIXTURE_BYTES),
            &fence,
            &FenceKeeper {
                executable: &executable,
                arguments: &keeper_arguments,
            },
            deadline(),
        )
        .unwrap();
    announce("root:", child.identity().pid);
    block_stdin();
    drop(child);
}

#[test]
fn win_job_fence_owner_death_before_resume() {
    let (scratch, root) = fence_root_fixture();
    let mut core = fixture_command("fence-suspended-owner")
        .arg(&scratch.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = read_lines(core.stdout.take().unwrap());
    let core = Owner::Direct(core);
    let payload = watch(marker(&lines, "root:").parse().unwrap());
    let keeper = watch(recorded_keeper_pid(&scratch.0));
    assert_eq!(wait_handle(payload.as_handle(), 0), WAIT_TIMEOUT);
    terminate_owner(core.process());
    assert_eq!(wait_handle(core.process(), GUARD_MS), WAIT_OBJECT_0);
    assert_eq!(wait_handle(payload.as_handle(), GUARD_MS), WAIT_OBJECT_0);
    assert_eq!(wait_handle(keeper.as_handle(), GUARD_MS), WAIT_OBJECT_0);
    wait_for_fence_retirement(&fixture_fence_name(&root));
    acquire_fence(&root).unwrap();
}

#[test]
fn win_job_fence_recovers_generation_after_lease_replacement() {
    let (mut scratch, root) = fence_root_fixture();
    drop(
        root.create_file(&Name::text("handoff.lock").unwrap())
            .unwrap(),
    );
    let handoff = lease(&scratch.0.join("handoff.lock"));
    handoff.try_lock().unwrap();
    let mut core = fixture_command("fence-suspended-owner")
        .arg(&scratch.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = read_lines(core.stdout.take().unwrap());
    let core = Owner::Direct(core);
    let payload = watch(marker(&lines, "root:").parse().unwrap());
    let keeper = watch(recorded_keeper_pid(&scratch.0));
    let original_lease = root.probe(&fence_lease_name()).unwrap().unwrap().identity;
    terminate_owner(core.process());
    assert_eq!(wait_handle(core.process(), GUARD_MS), WAIT_OBJECT_0);
    assert_eq!(wait_handle(payload.as_handle(), GUARD_MS), WAIT_OBJECT_0);
    // Retain the old inode under another name so its ID cannot be reused.
    fs::rename(
        scratch.0.join("supervisor.lock"),
        scratch.0.join("retired.lock"),
    )
    .unwrap();
    let fence = acquire_fence(&root).unwrap();
    assert_ne!(
        root.probe(&fence_lease_name()).unwrap().unwrap().identity,
        original_lease
    );
    assert_eq!(wait_handle(keeper.as_handle(), 0), WAIT_TIMEOUT);
    assert_eq!(
        fence
            .terminate_and_wait(51, Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    handoff.unlock().unwrap();
    fence.terminate_and_wait(51, deadline()).unwrap();
    assert_eq!(wait_handle(keeper.as_handle(), GUARD_MS), WAIT_OBJECT_0);
    let name = fixture_fence_name(&root);
    wait_for_fence_retirement(&name);
    drop((fence, root, handoff));
    let renamed = scratch.0.with_extension("renamed");
    fs::rename(&scratch.0, &renamed).unwrap();
    scratch.0 = renamed;
    let root = Directory::open_private(&scratch.0).unwrap();
    assert_eq!(fixture_fence_name(&root), name);
    acquire_fence(&root)
        .unwrap()
        .wait_empty(deadline())
        .unwrap();
}

#[allow(unsafe_code)]
fn check_system_root() {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut expected = [0; 32768];
    // SAFETY: the UTF-16 output buffer is writable for its declared length.
    let length =
        unsafe { GetSystemWindowsDirectoryW(expected.as_mut_ptr(), expected.len() as u32) };
    assert!(length > 0 && (length as usize) < expected.len());
    let expected = &expected[..length as usize];
    assert_eq!(
        env::var_os("SystemRoot")
            .unwrap()
            .encode_wide()
            .collect::<Vec<_>>(),
        expected
    );
    if let Some(windir) = env::var_os("WINDIR") {
        assert_eq!(windir.encode_wide().collect::<Vec<_>>(), expected);
    }
}

#[test]
fn win_process_system_root_is_resolved_for_every_launch() {
    let executable = env::current_exe().unwrap();
    let args = fixture_args("system-root");
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    for entries in [
        &[][..],
        &[(OsStr::new("SystemRoot"), OsStr::new(""))],
        &[
            (OsStr::new("SYstemROOT"), OsStr::new(r"Z:\wrong")),
            (OsStr::new("windir"), OsStr::new(r"Z:\wrong")),
        ],
    ] {
        launch.environment = entries;
        let child = create_fixture(&launch).unwrap().resume().unwrap();
        assert_eq!(child.wait(deadline(), None).unwrap(), 0);
        child.wait_empty(deadline()).unwrap();
    }
}

fn wait_for_fence_retirement(name: &str) {
    let end = deadline();
    loop {
        match raw_open_fence(name, FENCE_QUERY) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => return,
            Err(error) => panic!("checking job name retirement: {error}"),
        }
        assert!(
            Instant::now() < end,
            "keeper retained the job after its members exited"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_file(path: &Path, end: Instant) {
    while !path.try_exists().unwrap() {
        assert!(Instant::now() < end, "waiting for {}", path.display());
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_fence_owner(path: &Path) {
    run_fence_owner_with_payload(path, "fence-root");
}

fn run_fence_owner_with_payload(path: &Path, payload: &str) {
    let root = Directory::open_private(path).unwrap();
    let fence = acquire_fence(&root).unwrap();
    let executable = env::current_exe().unwrap();
    let mut args = fixture_args(payload);
    args.push(path.as_os_str());
    let out = inherit(&io::stdout());
    // The owner blocks reading its own stdin pipe, so the child gets another.
    let input = inherit(&File::open("NUL").unwrap());
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    launch.standard = Some([&input, &out, &out]);
    let child = create_fenced_fixture(&fence, &launch).unwrap();
    drop(fence);
    announce("root:", child.identity().pid);
    assert_eq!(
        child.wait_empty(Instant::now()).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    announce("cleanup:", "timed out");
    block_stdin();
}

// Each member lives shorter than the keeper needs between two samples.
const FENCE_BURST: u32 = 40;

fn run_fence_burst_root(path: &Path) {
    wait_for_file(&path.join("tree.start"), deadline());
    for _ in 0..FENCE_BURST {
        fixture_command("exit")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
    }
    announce("members finished:", FENCE_BURST);
    wait_for_file(&path.join("root.exit"), deadline());
}

fn run_fence_root(path: &Path) {
    wait_for_file(&path.join("tree.start"), deadline());
    let child = fixture_command("fence-grandchild")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    wait_for_file(&path.join("root.exit"), deadline());
    drop(child);
}

fn run_fence_grandchild(path: &Path) {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path.join("grandchild.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    announce("grandchild:", std::process::id());
    wait_for_file(&path.join("grandchild.exit"), deadline());
    // Release the lock at process teardown, with no user-mode unlock step.
    std::process::exit(0);
}

fn expect_fence_count(fence: &JobFence, active: u32) {
    // A process object can be signaled just before the job count drops.
    let end = deadline();
    // The count comes first, then one entry for each process still observed.
    let expected = format!("job fence has {active} remaining processes; PID ");
    let earlier = format!("job fence has {} remaining processes", active + 1);
    loop {
        let error = fence.wait_empty(Instant::now()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        let message = error.to_string();
        if message.starts_with(&expected) {
            return;
        }
        assert!(
            message.starts_with(&earlier) && Instant::now() < end,
            "{message}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn win_job_fence_reopens_after_abrupt_owner_death() {
    for natural in [true, false] {
        let (scratch, root) = fence_root_fixture();
        let path = &scratch.0;
        let mut old = fixture_command("fence-owner")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let old_lines = read_lines(old.stdout.take().unwrap());
        let old = Owner::Direct(old);
        let tree = watch(marker(&old_lines, "root:").parse().unwrap());
        assert_eq!(marker(&old_lines, "cleanup:"), "timed out");
        fs::write(path.join("tree.start"), []).unwrap();
        let grandchild = watch(marker(&old_lines, "grandchild:").parse().unwrap());
        let keeper = watch(recorded_keeper_pid(path));
        let probe = lease(&path.join("grandchild.lock"));
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        assert!(matches!(acquire_fence(&root), Err(e) if e.kind() == io::ErrorKind::WouldBlock));

        // The generation outlives its original payload leader in both trials.
        fs::write(path.join("root.exit"), []).unwrap();
        assert_eq!(wait_handle(tree.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        if natural {
            fs::write(path.join("grandchild.exit"), []).unwrap();
            assert_eq!(wait_handle(grandchild.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        }
        terminate_owner(old.process());
        assert_eq!(wait_handle(old.process(), GUARD_MS), WAIT_OBJECT_0);
        assert_eq!(wait_handle(grandchild.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        assert_eq!(wait_handle(keeper.as_handle(), GUARD_MS), WAIT_OBJECT_0);
        probe.try_lock().unwrap();
        wait_for_fence_retirement(&fixture_fence_name(&root));

        // Both competitors use real independent lease handles. Keep the
        // winner alive until the other attempt has returned.
        let contenders = std::thread::scope(|scope| {
            let first = scope.spawn(|| acquire_fence(&root));
            let second = scope.spawn(|| acquire_fence(&root));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(contenders.iter().filter(|result| result.is_ok()).count(), 1);
        let fence = contenders
            .into_iter()
            .find_map(|result| match result {
                Ok(fence) => Some(fence),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    None
                }
            })
            .unwrap();
        let executable = env::current_exe().unwrap();
        let mut launch = Launch::new(&executable);
        let args = fixture_args("exit");
        launch.arguments = &args;
        let next = create_fenced_fixture(&fence, &launch).unwrap();
        assert_eq!(next.wait(deadline(), None).unwrap(), 259);
        next.wait_empty(deadline()).unwrap();
        drop(next);
        wait_for_fence_retirement(&fixture_fence_name(&root));
    }
}

fn recorded_keeper_pid(path: &Path) -> u32 {
    let evidence = fs::read(path.join(".job-fence-v2")).unwrap();
    u32::from_le_bytes(evidence[32..36].try_into().unwrap())
}

#[test]
#[ignore = "runs 100 crash and recovery cases"]
fn win_job_fence_repeats_recovery_with_fresh_roots() {
    for round in 1..=50 {
        println!("recovery round {round} of 50");
        win_job_fence_reopens_after_abrupt_owner_death();
    }
}

#[test]
#[allow(unsafe_code)]
fn win_job_fence_keeper_retires_after_short_lived_members() {
    let (scratch, root) = fence_root_fixture();
    let path = &scratch.0;
    let mut old = fixture_command("fence-burst-owner")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let lines = read_lines(old.stdout.take().unwrap());
    let old = Owner::Direct(old);
    let tree = watch(marker(&lines, "root:").parse().unwrap());
    assert_eq!(marker(&lines, "cleanup:"), "timed out");
    let name = fixture_fence_name(&root);
    let job = raw_open_fence(&name, FENCE_QUERY).unwrap();
    fs::write(path.join("tree.start"), []).unwrap();
    assert_eq!(marker(&lines, "members finished:"), FENCE_BURST.to_string());
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: the job is open and info is writable.
    assert_ne!(
        unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                std::mem::size_of_val(&info) as u32,
                null_mut(),
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    assert_eq!(info.TotalProcesses, FENCE_BURST + 1);
    drop(job);

    terminate_owner(old.process());
    assert_eq!(wait_handle(old.process(), GUARD_MS), WAIT_OBJECT_0);
    assert_eq!(wait_handle(tree.as_handle(), GUARD_MS), WAIT_OBJECT_0);
    drop(tree);

    // The test never opens the completion event or waits through JobFence
    // before checking retirement. Only the keeper can finish the job here.
    wait_for_fence_retirement(&name);
    let fence = acquire_fence(&root).unwrap();
    let exe = env::current_exe().unwrap();
    let mut launch = Launch::new(&exe);
    let args = fixture_args("exit");
    launch.arguments = &args;
    let next = create_fenced_fixture(&fence, &launch).unwrap();
    assert_eq!(next.wait(deadline(), None).unwrap(), 259);
    next.wait_empty(deadline()).unwrap();
}

const FENCE_FILE_MEMBERS: u32 = 6;
const FILES_PER_MEMBER: u32 = 128;

fn fence_file(path: &Path, worker: impl std::fmt::Display, index: u32) -> PathBuf {
    path.join(format!("worker-{worker}-{index}.lock"))
}

fn run_fence_file_tree(path: &Path) {
    let children: Vec<_> = (0..FENCE_FILE_MEMBERS)
        .map(|worker| {
            fixture_command("fence-file-member")
                .arg(path)
                .arg(worker.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap()
        })
        .collect();
    block_stdin();
    drop(children);
}

fn run_fence_file_member(path: &Path, worker: &OsStr) {
    let worker = worker.to_str().unwrap();
    let _locks: Vec<_> = (0..FILES_PER_MEMBER)
        .map(|index| {
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(fence_file(path, worker, index))
                .unwrap();
            lock.try_lock().unwrap();
            lock
        })
        .collect();
    announce("file member:", worker);
    wait_for_file(&path.join("files.exit"), deadline());
    std::process::exit(0);
}

#[test]
fn win_job_fence_waits_for_multiple_members_with_open_files() {
    let (scratch, root) = fence_root_fixture();
    let fence = acquire_fence(&root).unwrap();
    let executable = env::current_exe().unwrap();
    let mut args = fixture_args("fence-file-tree");
    args.push(scratch.0.as_os_str());
    let (input, _gate) = pipe();
    let (read, output) = pipe();
    let input = inherit(&input);
    let output = inherit(&output);
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    launch.standard = Some([&input, &output, &output]);
    let child = create_fenced_fixture(&fence, &launch).unwrap();
    drop((input, output));
    let lines = read_lines(read);
    let mut workers: Vec<u32> = (0..FENCE_FILE_MEMBERS)
        .map(|_| marker(&lines, "file member:").parse().unwrap())
        .collect();
    workers.sort_unstable();
    assert_eq!(workers, (0..FENCE_FILE_MEMBERS).collect::<Vec<_>>());
    for worker in workers.iter().copied() {
        assert!(matches!(
            lease(&fence_file(&scratch.0, worker, 0)).try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
    }
    assert_eq!(child.active_processes().unwrap(), FENCE_FILE_MEMBERS + 1);
    fence.terminate_and_wait(51, deadline()).unwrap();
    for worker in workers {
        for index in 0..FILES_PER_MEMBER {
            lease(&fence_file(&scratch.0, worker, index))
                .try_lock()
                .unwrap();
        }
    }
    assert_eq!(child.wait(Instant::now(), None).unwrap(), 51);
    child.wait_empty(Instant::now()).unwrap();
}

fn fixture_fence_name(root: &Directory) -> String {
    let FileIdentity { volume_serial, id } = root.identity();
    format!(
        r"Global\Nacre-JobFence-v2-{volume_serial:016x}-{:032x}",
        u128::from_be_bytes(id)
    )
}

#[allow(unsafe_code)]
fn raw_open_fence(name: &str, access: u32) -> io::Result<OwnedHandle> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: The name is terminated and a successful open transfers ownership.
    let raw = unsafe { OpenJobObjectW(access, 0, wide.as_ptr()) };
    if raw.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: raw is the new handle from OpenJobObjectW.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

fn blocked_fence(fence: &JobFence) -> (JobProcess, File) {
    let executable = env::current_exe().unwrap();
    let args = fixture_args("fence-block");
    let (reader, writer) = pipe();
    let input = inherit(&reader);
    let null = OpenOptions::new().write(true).open("NUL").unwrap();
    let output = inherit(&null);
    let mut launch = Launch::new(&executable);
    launch.arguments = &args;
    launch.standard = Some([&input, &output, &output]);
    (create_fenced_fixture(fence, &launch).unwrap(), writer)
}

const FENCE_QUERY: u32 = 0x0004;
const FENCE_TERMINATE: u32 = 0x0008;

#[test]
fn win_job_fence_is_scoped_to_root_identity() {
    let (_first_path, first) = fence_root_fixture();
    let (_second_path, second) = fence_root_fixture();
    let fence = acquire_fence(&first).unwrap();
    let other = acquire_fence(&second).unwrap();
    let (child, mut gate) = blocked_fence(&fence);
    assert!(raw_open_fence(&fixture_fence_name(&first), FENCE_QUERY).is_ok());
    assert_eq!(
        raw_open_fence(&fixture_fence_name(&second), FENCE_QUERY)
            .unwrap_err()
            .raw_os_error(),
        Some(ERROR_FILE_NOT_FOUND as i32)
    );
    other.wait_empty(Instant::now()).unwrap();
    expect_fence_count(&fence, 1);
    gate.write_all(b"q").unwrap();
    child.wait_empty(deadline()).unwrap();
}

#[test]
fn win_job_fence_refuses_a_live_job_with_missing_generation_evidence() {
    let (scratch, root) = fence_root_fixture();
    let fence = acquire_fence(&root).unwrap();
    let (child, mut gate) = blocked_fence(&fence);
    let evidence = scratch.0.join(".job-fence-v2");
    let moved = scratch.0.join("saved-record");
    fs::rename(&evidence, &moved).unwrap();
    let error = fence.terminate_and_wait(51, deadline()).unwrap_err();
    assert!(error.get_ref().unwrap().is::<JobOwnershipConflict>());
    assert_eq!(wait_handle(child.process_handle(), 0), WAIT_TIMEOUT);
    fs::rename(moved, &evidence).unwrap();
    let original = fs::read(&evidence).unwrap();
    let (other_scratch, other_root) = fence_root_fixture();
    let other_fence = acquire_fence(&other_root).unwrap();
    let (other, mut other_gate) = blocked_fence(&other_fence);
    let other_evidence = fs::read(other_scratch.0.join(".job-fence-v2")).unwrap();
    let mut substituted = original.clone();
    substituted[32..].copy_from_slice(&other_evidence[32..]);
    fs::write(&evidence, substituted).unwrap();
    let error = fence.terminate_and_wait(51, deadline()).unwrap_err();
    assert!(error.get_ref().unwrap().is::<JobOwnershipConflict>());
    assert_eq!(wait_handle(child.process_handle(), 0), WAIT_TIMEOUT);
    assert_eq!(wait_handle(other.process_handle(), 0), WAIT_TIMEOUT);
    fs::write(&evidence, original).unwrap();
    other_gate.write_all(b"q").unwrap();
    other.wait_empty(deadline()).unwrap();
    drop(other);
    wait_for_fence_retirement(&fixture_fence_name(&other_root));
    gate.write_all(b"q").unwrap();
    child.wait_empty(deadline()).unwrap();
    drop(child);
    wait_for_fence_retirement(&fixture_fence_name(&root));
}

#[test]
fn win_job_fence_checks_registered_leases_before_handoff() {
    let (scratch, root) = fence_root_fixture();
    let lock_name = Name::text("handoff.lock").unwrap();
    drop(root.create_file(&lock_name).unwrap());
    let lock = lease(&scratch.0.join("handoff.lock"));
    lock.try_lock().unwrap();
    let mut fence = acquire_fence(&root).unwrap();
    fence.add_handoff_lease(&root, &lock_name).unwrap();
    let error = fence.wait_empty(Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
    assert_eq!(error.to_string(), "job fence handoff lease is held");

    let (child, mut gate) = blocked_fence(&fence);
    gate.write_all(b"q").unwrap();
    assert_eq!(child.wait(deadline(), None).unwrap(), 0);
    // The primary can signal before job accounting settles. Require the
    // specific receipt refusal while the test still owns the handoff lease.
    let end = deadline();
    let error = loop {
        let error = child.wait_empty(Instant::now()).unwrap_err();
        if error.kind() != io::ErrorKind::TimedOut || Instant::now() >= end {
            break error;
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
    assert!(
        error
            .to_string()
            .contains("waiting for the keeper's cleanup receipt"),
        "{error}"
    );
    let error = fence.wait_empty(Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
    lock.unlock().unwrap();
    fence.wait_empty(deadline()).unwrap();
    lease(&scratch.0.join("handoff.lock")).try_lock().unwrap();
    child.wait_empty(Instant::now()).unwrap();
    drop(child);
    wait_for_fence_retirement(&fixture_fence_name(&root));
}

fn fixture_user_sid() -> String {
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .split('"')
        .find(|field| field.starts_with("S-1-5-21-"))
        .unwrap()
        .to_owned()
}

fn fence_exchange_write(path: &Path, stem: &str, text: &str) {
    let stage = path.join(format!("{stem}.tmp"));
    fs::write(&stage, text).unwrap();
    fs::rename(stage, path.join(stem)).unwrap();
}

#[test]
#[ignore = "requires a second standard user and a shared local exchange"]
fn win_job_fence_second_user() {
    let exchange = PathBuf::from(env::var_os("NACRE_TEST_FENCE_EXCHANGE").unwrap());
    let end = Instant::now() + Duration::from_secs(120);
    let request = exchange.join("fence.request");
    let response = exchange.join("fence.response");
    let sid = fixture_user_sid();
    if env::var_os("NACRE_TEST_FENCE_OBSERVER").is_some() {
        wait_for_file(&request, end);
        let message = fs::read_to_string(&request).unwrap();
        let (owner, name) = message.split_once('\n').unwrap();
        assert_ne!(sid, owner);
        let query = raw_open_fence(name, FENCE_QUERY)
            .unwrap_err()
            .raw_os_error()
            .unwrap();
        let terminate = raw_open_fence(name, FENCE_TERMINATE)
            .unwrap_err()
            .raw_os_error()
            .unwrap();
        fence_exchange_write(
            &exchange,
            "fence.response",
            &format!("{sid} {query} {terminate}"),
        );
        assert_eq!(query, ERROR_ACCESS_DENIED as i32);
        assert_eq!(terminate, ERROR_ACCESS_DENIED as i32);
    } else {
        assert!(!request.exists() && !response.exists());
        let (_scratch, root) = fence_root_fixture();
        let fence = acquire_fence(&root).unwrap();
        let (child, mut gate) = blocked_fence(&fence);
        let name = fixture_fence_name(&root);
        assert!(raw_open_fence(&name, FENCE_QUERY | FENCE_TERMINATE).is_ok());
        fence_exchange_write(&exchange, "fence.request", &format!("{sid}\n{name}"));
        wait_for_file(&response, end);
        let answer = fs::read_to_string(&response).unwrap();
        let (observer, codes) = answer.split_once(' ').unwrap();
        assert!(observer.starts_with("S-1-5-21-"));
        assert_ne!(observer, sid);
        assert_eq!(
            codes,
            format!("{ERROR_ACCESS_DENIED} {ERROR_ACCESS_DENIED}")
        );
        println!("second SID {observer} query and terminate open returned {codes}");
        expect_fence_count(&fence, 1);
        gate.write_all(b"q").unwrap();
        child.wait_empty(deadline()).unwrap();
        fs::remove_file(request).unwrap();
        fs::remove_file(response).unwrap();
    }
}
