#![cfg(windows)]

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    num::NonZeroUsize,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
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
        console::{PrivateConsole, Pseudoconsole},
        process::{
            Cancellation, ConsoleAttachment, InheritedHandle, JobBudget, Launch, SuspendedProcess,
            install_console_cancel, install_inherited_job_ancestors, job_budget,
        },
    },
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::{
        Console::{
            CTRL_BREAK_EVENT, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, GenerateConsoleCtrlEvent,
            GetConsoleMode, GetConsoleProcessList, GetNumberOfConsoleInputEvents, GetStdHandle,
            INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0, STD_ERROR_HANDLE,
            STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode, SetStdHandle, WriteConsoleInputW,
        },
        Pipes::CreatePipe,
    },
};

const GUARD: Duration = Duration::from_secs(30);
const FIXTURE_TEST: &str = "win_console_conpty_from_headless_runner";
const PRIVATE_TEXT: &str = "  密码🦀  ";

const SESSION_BYTES: u64 = 64 * 1024 * 1024;

fn create_fixture(launch: &Launch<'_>, bytes: u64) -> SuspendedProcess {
    static ACCOUNT: OnceLock<JobBudget> = OnceLock::new();
    launch
        .create(
            ACCOUNT.get_or_init(|| job_budget(u64::MAX)),
            &Request {
                fixed_bytes: bytes,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            },
        )
        .unwrap()
}

fn deadline() -> Instant {
    Instant::now() + GUARD
}

#[allow(unsafe_code)]
fn owned(raw: HANDLE) -> OwnedHandle {
    assert!(
        !raw.is_null() && raw != INVALID_HANDLE_VALUE,
        "{}",
        io::Error::last_os_error()
    );
    // SAFETY: this wrapper takes a fresh, owned Win32 handle exactly once.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

#[allow(unsafe_code)]
fn pipe() -> (File, File) {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: both output slots are writable and success transfers both handles.
    assert_ne!(unsafe { CreatePipe(&mut read, &mut write, null(), 0) }, 0);
    (owned(read).into(), owned(write).into())
}

fn inherit(file: &File) -> InheritedHandle {
    InheritedHandle::duplicate(file.as_handle()).unwrap()
}

fn fixture_args(case: &str) -> Vec<&OsStr> {
    ["--exact", "--nocapture", "--", FIXTURE_TEST, case]
        .map(OsStr::new)
        .to_vec()
}

#[allow(unsafe_code)]
fn input_device() -> File {
    let name: Vec<_> = "CONIN$\0".encode_utf16().collect();
    // SAFETY: the live device name is NUL-terminated; success returns an owned handle.
    owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })
    .into()
}

#[allow(unsafe_code)]
fn mode(input: &File) -> u32 {
    let mut mode = 0;
    // SAFETY: input owns the live handle and mode is writable.
    assert_ne!(
        unsafe { GetConsoleMode(input.as_raw_handle(), &mut mode) },
        0
    );
    mode
}

fn send_events(input: &File, text: &str) {
    let records: Vec<_> = text
        .encode_utf16()
        .map(|unit| key_record(unit, 1))
        .collect();
    send_records(input, &records);
}

fn key_record(unit: u16, repeats: u16) -> INPUT_RECORD {
    let mut record = INPUT_RECORD {
        EventType: KEY_EVENT as u16,
        ..Default::default()
    };
    record.Event.KeyEvent = KEY_EVENT_RECORD {
        bKeyDown: 1,
        wRepeatCount: repeats,
        wVirtualKeyCode: 0xe7, // VK_PACKET, a Unicode text event
        uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
        ..Default::default()
    };
    record
}

#[allow(unsafe_code)]
fn send_records(input: &File, records: &[INPUT_RECORD]) {
    let mut next = records;
    while !next.is_empty() {
        let mut count = 0;
        // SAFETY: input owns the handle, next stays readable and count stays writable.
        assert_ne!(
            unsafe {
                WriteConsoleInputW(
                    input.as_raw_handle(),
                    next.as_ptr(),
                    next.len() as u32,
                    &mut count,
                )
            },
            0
        );
        assert!(count > 0);
        next = &next[count as usize..];
    }
}

#[allow(unsafe_code)]
fn redirected_file(value: &OsStr) -> File {
    let handle = value.to_str().unwrap().parse::<usize>().unwrap() as HANDLE;
    // SAFETY: this fixture takes ownership of distinct handles named in its launch list.
    unsafe { File::from_raw_handle(handle) }
}

fn run_fixture(kind: &OsStr, rest: &[OsString]) {
    match kind.to_str().unwrap() {
        "headless" => run_headless(),
        "session" => run_session(rest),
        _ => panic!("unexpected fixture {kind:?}"),
    }
}

struct SavedStreams([(u32, HANDLE); 3]);

impl SavedStreams {
    #[allow(unsafe_code)]
    fn new() -> Self {
        Self(
            [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|stream| {
                // SAFETY: the process owns its original standard handles
                // through redirection and restoration; this only borrows them.
                (stream, unsafe { GetStdHandle(stream) })
            }),
        )
    }
}

#[allow(unsafe_code)]
impl Drop for SavedStreams {
    fn drop(&mut self) {
        for (stream, handle) in self.0 {
            // SAFETY: the original process-owned handles stay open for the
            // entire guard lifetime. The replacement files also outlive this guard.
            unsafe { SetStdHandle(stream, handle) };
        }
    }
}

#[allow(unsafe_code)]
fn redirect(stream: u32, file: &File) {
    // SAFETY: the owning file stays open until the saved stream guard restores the slot.
    assert_ne!(unsafe { SetStdHandle(stream, file.as_raw_handle()) }, 0);
}

#[allow(unsafe_code)]
fn set_mode(input: &File, mode: u32) {
    // SAFETY: the fixture owns the live input handle during the call.
    assert_ne!(unsafe { SetConsoleMode(input.as_raw_handle(), mode) }, 0);
}

#[allow(unsafe_code)]
fn pending_events(input: &File) -> u32 {
    let mut pending = 0;
    // SAFETY: the fixture owns input through the query and pending is writable.
    assert_ne!(
        unsafe { GetNumberOfConsoleInputEvents(input.as_raw_handle(), &mut pending) },
        0
    );
    pending
}

#[allow(unsafe_code)]
fn send_break() {
    // SAFETY: this fixture is attached only to its own private pseudoconsole.
    assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) }, 0);
}

fn run_session(handles: &[OsString]) {
    let input = input_device();
    let original = mode(&input) | ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT;
    set_mode(&input, original);
    let mut report = redirected_file(&handles[0]);
    let out = redirected_file(&handles[1]);
    let err = redirected_file(&handles[2]);
    let redirected_stdin = redirected_file(&handles[3]);
    let _streams = SavedStreams::new();

    redirect(STD_OUTPUT_HANDLE, &out);
    redirect(STD_ERROR_HANDLE, &err);
    redirect(STD_INPUT_HANDLE, &input);
    assert!(PrivateConsole::open_for_approval().is_ok());
    redirect(STD_INPUT_HANDLE, &redirected_stdin);
    assert!(PrivateConsole::open_for_approval().is_err());

    let mut console = PrivateConsole::open().unwrap();
    let secret = console.begin_input().unwrap();
    assert_eq!(mode(&input) & ENABLE_ECHO_INPUT, 0);
    secret.write_prompt("TTY private prompt 界> ").unwrap();
    // Independently drain both redirected pipes and the ConPTY display.
    io::stdout().write_all(&[b'o'; 16_384]).unwrap();
    io::stdout().flush().unwrap();
    io::stderr().write_all(&[b'e'; 16_384]).unwrap();
    io::stderr().flush().unwrap();
    writeln!(report, "ready").unwrap();
    let response = secret
        .read_line(PRIVATE_TEXT.len(), deadline(), None)
        .unwrap();
    assert!(
        response.as_str() == PRIVATE_TEXT,
        "terminal response differs from the synthetic input"
    );
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "VT input: decoded text and spaces preserved, echo disabled, mode restored"
    )
    .unwrap();

    let answer = console.begin_input().unwrap();
    send_events(&input, "\n\r\nx\r\n");
    assert_eq!(answer.read_line(0, deadline(), None).unwrap().as_str(), "");
    assert_eq!(
        console
            .begin_input()
            .unwrap()
            .read_line(1, deadline(), None)
            .unwrap()
            .as_str(),
        "x"
    );
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "CRLF: expected empty line (0 bytes), next line x (1 byte), observed both"
    )
    .unwrap();

    for ending in *b"\r\n" {
        for repeats in [1, 2, 3] {
            let first = console.begin_input().unwrap();
            send_records(&input, &[key_record(u16::from(ending), repeats)]);
            assert_eq!(first.read_line(0, deadline(), None).unwrap().as_str(), "");
            for _ in 1..repeats {
                assert_eq!(
                    console
                        .begin_input()
                        .unwrap()
                        .read_line(0, deadline(), None)
                        .unwrap()
                        .as_str(),
                    ""
                );
            }
            // The LF is queued after all the CR lines have been read.
            let next = console.begin_input().unwrap();
            send_events(&input, if ending == b'\r' { "\nx\n" } else { "x\n" });
            assert_eq!(next.read_line(1, deadline(), None).unwrap().as_str(), "x");
            assert_eq!(mode(&input), original);
            writeln!(
                report,
                "ending {ending}, repeat {repeats}: {repeats} empty lines then x"
            )
            .unwrap();
        }
    }

    for bytes in [3, 4, 5] {
        let answer = console.begin_input().unwrap();
        send_events(&input, "🦀\r");
        let result = answer.read_line(bytes, deadline(), None);
        if bytes == 3 {
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        } else {
            assert_eq!(result.unwrap().as_str(), "🦀");
        }
        assert_eq!(mode(&input), original);
        writeln!(
            report,
            "4 UTF-8 bytes with {bytes} bytes of capacity: expected {}, observed {}",
            if bytes == 3 { "refusal" } else { "success" },
            if bytes == 3 { "refusal" } else { "success" }
        )
        .unwrap();
    }

    let answer = console.begin_input().unwrap();
    send_events(&input, "\0\t \r");
    assert_eq!(
        answer.read_line(3, deadline(), None).unwrap().as_str(),
        "\0\t "
    );
    assert_eq!(mode(&input), original);

    let response = console.begin_input().unwrap();
    assert_eq!(mode(&input) & ENABLE_ECHO_INPUT, 0);
    let cancel = Cancellation::new().unwrap();
    let read_deadline = deadline();
    send_events(&input, "partial-cancel");
    let result = thread::scope(|scope| {
        scope.spawn(|| {
            loop {
                if pending_events(&input) == 0 {
                    cancel.cancel().unwrap();
                    return;
                }
                assert!(
                    Instant::now() < read_deadline,
                    "partial input was not consumed"
                );
                thread::yield_now();
            }
        });
        response.read_line(64, read_deadline, Some(&cancel))
    });
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "partial input cancellation: expected Interrupted and saved mode, observed both"
    )
    .unwrap();

    let response = console.begin_input().unwrap();
    send_events(&input, "partial-timeout");
    let result = response.read_line(64, Instant::now() + Duration::from_secs(1), None);
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "partial line timeout: expected TimedOut and saved mode, observed both"
    )
    .unwrap();

    let response = console.begin_input().unwrap();
    send_events(&input, "discard\r");
    let result = response.read_line(64, Instant::now(), None);
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(mode(&input), original);
    let response = console.begin_input().unwrap();
    send_events(&input, "retry\r");
    assert_eq!(
        response.read_line(5, deadline(), None).unwrap().as_str(),
        "retry"
    );
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "expired with queued bytes: expected refusal and clean retry, observed both"
    )
    .unwrap();

    drop(console);
    let ctrl = install_console_cancel().unwrap();
    send_break();
    let mut console = PrivateConsole::open().unwrap();
    let result = console
        .begin_input()
        .unwrap()
        .read_line(0, deadline(), Some(ctrl));
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    assert_eq!(mode(&input), original);
    writeln!(
        report,
        "Ctrl+Break: expected cancellation and restored mode, observed both"
    )
    .unwrap();
}

fn drain(mut file: File) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let _ = sender.send(bytes);
    });
    receiver
}

fn lines(file: File) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(file).lines() {
            if sender.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    receiver
}

#[allow(unsafe_code)]
fn accept_measurements() {
    // SAFETY: only the trusted driver launch enters this mode and it supplies
    // both unclaimed pipe handles before any descendant launch.
    unsafe { install_inherited_job_ancestors() }.unwrap();
}

#[allow(unsafe_code)]
fn run_headless() {
    accept_measurements();
    let mut pid = 0;
    // SAFETY: the single PID slot is writable for the console membership query.
    assert_eq!(unsafe { GetConsoleProcessList(&mut pid, 1) }, 0);
    assert!(PrivateConsole::open().is_err());
    assert!(PrivateConsole::open_for_approval().is_err());
    println!("headless runner: expected private console and approval denial, observed both");

    let (pty_input, mut input_writer) = pipe();
    let (display, pty_output) = pipe();
    let transcript = drain(display);
    let pty = Pseudoconsole::new(80, 24, pty_input, pty_output).unwrap();

    let (report, report_writer) = pipe();
    let (out, output) = pipe();
    let (err, error) = pipe();
    let (redirected, _keep_redirected_open) = pipe();
    let markers = lines(report);
    let out = drain(out);
    let err = drain(err);
    let handles = [&report_writer, &output, &error, &redirected].map(inherit);
    let ids = handles
        .each_ref()
        .map(|value| value.child_value().to_string());
    let mut args = fixture_args("session");
    args.extend(ids.iter().map(OsStr::new));
    let executable = env::current_exe().unwrap();
    let mut launch = Launch::new(&executable);
    launch.console = ConsoleAttachment::Pseudo(&pty);
    let listed = handles.each_ref();
    launch.extra_handles = &listed;
    launch.arguments = &args;
    let child = create_fixture(&launch, SESSION_BYTES).resume().unwrap();
    drop((handles, report_writer, output, error, redirected));

    assert_eq!(markers.recv_timeout(GUARD).unwrap(), "ready");
    for piece in [PRIVATE_TEXT.as_bytes(), b"\r"] {
        input_writer.write_all(piece).unwrap();
    }
    let status = child.wait(deadline(), None).unwrap();
    child.wait_empty(deadline()).unwrap();
    drop((input_writer, child, pty));
    let display = String::from_utf8(transcript.recv_timeout(GUARD).unwrap()).unwrap();
    assert_eq!(status, 0, "ConPTY child output: {display:?}");
    assert!(display.contains("TTY private prompt"), "{display:?}");
    assert!(!display.contains('密') && !display.contains('码') && !display.contains('🦀'));
    assert!(!display.contains("partial-timeout") && !display.contains("partial-cancel"));
    assert_eq!(out.recv_timeout(GUARD).unwrap(), vec![b'o'; 16_384]);
    assert_eq!(err.recv_timeout(GUARD).unwrap(), vec![b'e'; 16_384]);
    for record in markers {
        println!("{record}");
    }
    println!(
        "ConPTY display: expected prompt and no response echo, observed both; stdout and stderr independently drained"
    );
}

#[test]
fn win_console_conpty_from_headless_runner() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let prefix = ["--exact", "--nocapture", "--", FIXTURE_TEST].map(OsString::from);
    if let Some((kind, rest)) = arguments
        .strip_prefix(prefix.as_slice())
        .and_then(|args| args.split_first())
    {
        run_fixture(kind, rest);
        return;
    }

    let (input, _keep_open) = pipe();
    let (output, writer) = pipe();
    let input = inherit(&input);
    let writer_handle = inherit(&writer);
    let capacity = nacre_host::windows::capacity::memory_headroom().unwrap();
    assert!(capacity.commit > 0);
    assert!(
        nacre_host::windows::capacity::available_cpu()
            .unwrap()
            .workers()
            .is_ok()
    );
    let executable = env::current_exe().unwrap();
    let args = fixture_args("headless");
    let mut launch = Launch::new(&executable);
    launch.console = ConsoleAttachment::None;
    launch.arguments = &args;
    launch.standard = Some([&input, &writer_handle, &writer_handle]);
    let output = drain(output);
    launch.measure_ancestors = true;
    let driver = create_fixture(&launch, 4 * SESSION_BYTES).resume().unwrap();
    drop((input, writer, writer_handle));
    let code = driver.wait(deadline() + GUARD, None).unwrap();
    driver.wait_empty(deadline()).unwrap();
    let evidence = String::from_utf8(output.recv_timeout(GUARD).unwrap()).unwrap();
    for line in evidence.lines() {
        println!("headless fixture: {line}");
    }
    assert_eq!(code, 0);
    assert!(
        evidence.contains("ConPTY display: expected prompt and no response echo, observed both")
    );
}
