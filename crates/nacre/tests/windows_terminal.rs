//! Terminal fixture contracts for Windows and Unix.
#![cfg(any(unix, windows))]

#[path = "support/cargo.rs"]
mod cargo;
#[path = "support/isolated.rs"]
mod isolated;
#[path = "support/native_helper.rs"]
mod native_helper;
#[path = "support/pause.rs"]
mod pause;
#[path = "support/terminal.rs"]
mod terminal;

use std::{
    env, fs,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use isolated::TempTree;
use terminal::{Error, Refusal};

const CHILD_MODE: &str = "NACRE_TERMINAL_FIXTURE_CHILD";
const TEST_PROMPT: &str = "TTY private prompt: ";

fn child_args(command: &mut Command) {
    command.args(["--exact", "--ignored", "--nocapture", "--", "fixture_child"]);
}

#[test]
#[ignore = "subprocess fixture entry"]
fn fixture_child() {
    match env::var(CHILD_MODE).as_deref() {
        Ok("pause") => {
            let at = || {
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "\nTTY paused").unwrap();
                stdout.flush().unwrap();
            };
            pause::at(at, io::stdin().lock()).unwrap();
            fs::write("after-pause", b"resumed").unwrap();
        }
        Ok("shim") => {
            let args: Vec<_> = env::args_os().skip(6).collect();
            assert_eq!(args, ["combining e\u{301}", r#"quote"and\tail\"#, "", "🦀"]);
            assert_eq!(env::var("NACRE_SIDECAR_LOCAL_ONLY").as_deref(), Ok("1"));
            assert_eq!(
                env::var("NACRE_SIDECAR_BOOTSTRAP").as_deref(),
                Ok("127.0.0.1:12345,[::1]:23456")
            );
            std::process::exit(19);
        }
        #[cfg(windows)]
        Ok("console" | "length" | "timeout" | "redirected" | "detached") => windows_probe(),
        mode => panic!("missing fixture mode: {mode:?}"),
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "fixture did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn pause_checkpoint_requires_release_and_confirms_termination() {
    for release in [false, true] {
        let tree = TempTree::new();
        let mut command = tree.command(env::current_exe().unwrap());
        child_args(&mut command);
        let mut child = ChildGuard(
            command
                .env(CHILD_MODE, "pause")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let (ready, receive) = mpsc::sync_channel(1);
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line == "TTY paused" {
                    let _ = ready.send(());
                }
            }
        });
        receive.recv_timeout(Duration::from_secs(10)).unwrap();
        let after = tree.0.join("after-pause");
        assert!(!after.exists());
        assert!(child.0.try_wait().unwrap().is_none());
        if release {
            child.0.stdin.take().unwrap().write_all(&[1]).unwrap();
        } else {
            child.0.kill().unwrap();
        }
        assert_eq!(wait(&mut child.0).success(), release);
        if release {
            assert_eq!(fs::read(after).unwrap(), b"resumed");
        } else {
            assert!(!after.exists());
        }
    }
    assert_eq!(
        pause::at(|| {}, &b""[..]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        pause::at(|| {}, &b"0"[..]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn private_fixture_tree_and_test_home_are_scoped() {
    let tree = TempTree::new();
    let path = tree.0.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[cfg(windows)]
    nacre_host::windows::files::Directory::open_private(&path).unwrap();
    let command = tree.command(env::current_exe().unwrap());
    assert_eq!(command.get_current_dir(), Some(path.as_path()));
    let settings: Vec<_> = command.get_envs().collect();
    let value = |key| {
        settings
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| *v)
    };
    assert_eq!(
        value("NACRE_NT1_TEST_ACCOUNT_HOME"),
        Some(path.join("account").as_os_str())
    );
    assert_eq!(value("HOME"), None);
    assert_eq!(value("USERPROFILE"), None);
    #[cfg(unix)]
    assert_eq!(value("TMPDIR"), Some(path.as_os_str()));
    #[cfg(windows)]
    for key in ["TMP", "TEMP"] {
        assert_eq!(value(key), Some(path.as_os_str()));
    }
    fs::create_dir(path.join("nested")).unwrap();
    fs::write(path.join("nested").join("input"), b"fixture").unwrap();
    fs::write(path.join("input"), b"fixture").unwrap();
    // A file that a test or library writes into the fixture inherits only the
    // owner's entry, which the private reader checks. A directory made the same
    // way has an inherited, unprotected DACL, so it is not a private directory
    // and the private reader does not read through it.
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name, ReaderShare};
        let root = Directory::open_private(&path).unwrap();
        let input = Name::text("input").unwrap();
        root.open_read(&input, ReaderShare::Pinned).unwrap();
        let nested = Name::text("nested").unwrap();
        for refused in [
            root.open_private_child(&nested).map(drop),
            root.open_child(&nested)
                .unwrap()
                .open_read(&input, ReaderShare::Pinned)
                .map(drop),
        ] {
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
    drop(tree);
    assert!(!path.exists());
}

#[test]
fn cargo_resolves_the_reported_executable() {
    let tree = TempTree::new();
    let path = tree
        .0
        .join(format!("reported name 🦀{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&path, b"fixture").unwrap();
    let artifact = |path: &Path, test| {
        serde_json::json!({
            "reason": "compiler-artifact",
            "target": {"name": "nacre", "kind": ["bin"]},
            "profile": {"test": test},
            "executable": path,
        })
    };
    let candidate = artifact(&path, false);
    let unrelated = artifact(&tree.0.join("other"), true);
    let messages = format!("{unrelated}\n{candidate}\n");
    assert_eq!(
        cargo::resolve(messages.as_bytes(), false).unwrap(),
        path.canonicalize().unwrap()
    );
    assert_eq!(
        cargo::resolve(format!("{candidate}\n{candidate}\n").as_bytes(), false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    #[cfg(windows)]
    {
        let missing_suffix = tree.0.join("no executable suffix");
        std::fs::write(&missing_suffix, b"fixture").unwrap();
        let message = artifact(&missing_suffix, false).to_string();
        assert_eq!(
            cargo::resolve(message.as_bytes(), false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[test]
fn native_bootstrap_shim_keeps_arguments_and_writes_only_the_domain() {
    let tree = TempTree::new();
    #[cfg(unix)]
    let bundle = &tree.0;
    #[cfg(windows)]
    let build = TempTree::build_tree().unwrap();
    #[cfg(windows)]
    let bundle = &build.0;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/windows/test-shim.rs");
    fs::copy(
        env::current_exe().unwrap(),
        bundle.join(format!("real-bare{}", env::consts::EXE_SUFFIX)),
    )
    .unwrap();
    fs::write(
        bundle.join("test-bootstrap"),
        "127.0.0.1:12345,[::1]:23456\n",
    )
    .unwrap();
    let shim = native_helper::build(&source, bundle, "bare").unwrap();
    let marker = tree.0.join("test-domain");
    let mut command = tree.command(shim);
    child_args(&mut command);
    let command = command
        .args(["combining e\u{301}", r#"quote"and\tail\"#, "", "🦀"])
        .env(CHILD_MODE, "shim")
        .env("NACRE_SIDECAR_DATA_DIR", &tree.0)
        .env("NACRE_SIDECAR_SECRET", "synthetic-secret")
        .env("NACRE_SIDECAR_DOMAINS_COUNT", "1")
        .env("NACRE_SIDECAR_DOMAINS_0", "01000300aabbcc");
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(19), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-secret"));
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(&marker).unwrap(), b"aabbcc\n");
    fs::remove_file(&marker).unwrap();
    for invalid in [
        "02000300aabbcc",
        "01000400aabbcc",
        "01000300secret",
        "01000000",
    ] {
        let output = command
            .env("NACRE_SIDECAR_DOMAINS_0", invalid)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!marker.exists());
    }
}

#[cfg(unix)]
fn python() -> std::ffi::OsString {
    env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into())
}

#[cfg(unix)]
#[test]
fn unix_terminal_size_and_timeout_boundaries() {
    let tree = TempTree::new();
    let python = python();
    let executable = python.as_os_str();
    let run = |program: &str, extra: &str, answer: &[u8]| {
        terminal::unix(
            tree.command(Path::new(executable)),
            executable,
            &["-B", "-S", "-c", program, extra],
            TEST_PROMPT,
            answer,
            false,
        )
    };
    let input = r#"
import os, sys, tty
tty.setraw(0)
os.write(0, b"TTY private prompt: ")
received = sys.stdin.buffer.read(int(sys.argv[1]))
assert received == b'x' * int(sys.argv[1])
print(len(received))
print('diagnostic', file=sys.stderr)
"#;
    for width in [4095, 4096] {
        let observed = run(input, &width.to_string(), &vec![b'x'; width]).unwrap();
        assert_eq!(observed.exit, 0, "{observed:?}");
        assert_eq!(observed.stdout, format!("{width}\n"));
        assert_eq!(observed.stderr, "diagnostic\n");
        assert_eq!(observed.terminal, TEST_PROMPT);
    }
    let line = terminal::unix(
        tree.command(Path::new(executable)),
        executable,
        &[
            "-B", "-S", "-c",
            "import os, sys, tty; tty.setraw(0); os.write(0, b'TTY private prompt: '); assert sys.stdin.buffer.read(4097) == b'x' * 4096 + b'\\n'",
        ],
        TEST_PROMPT,
        &[b'x'; 4096],
        true,
    )
    .unwrap();
    assert_eq!(line.exit, 0, "{line:?}");
    assert!(matches!(
        run(input, "4097", &[b'x'; 4097]),
        Err(Error::Refused(Refusal::InputTooLong))
    ));
    // Bypass the Rust guard to exercise the Python limit itself.
    let mut helper = tree
        .command(Path::new(executable))
        .args([
            "-B",
            "-S",
            "-c",
            include_str!("support/private_terminal.py"),
            "--exact-input",
            TEST_PROMPT,
        ])
        .arg(executable)
        .args(["-c", "raise AssertionError('must not launch')"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    helper
        .stdin
        .take()
        .unwrap()
        .write_all(&[b'x'; 4097])
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&helper.wait_with_output().unwrap().stdout)
            .unwrap(),
        serde_json::json!({"error":"input-too-long"})
    );

    let transcript = r#"
import os, sys
prompt = b"TTY private prompt: "
out = prompt + b'x' * (int(sys.argv[1]) - len(prompt))
while out:
    out = out[os.write(0, out):]
"#;
    for width in [16_383, 16_384] {
        let observed = run(transcript, &width.to_string(), b"").unwrap();
        assert_eq!(observed.terminal.len(), width);
    }
    assert!(matches!(
        run(transcript, "16385", b""),
        Err(Error::Refused(Refusal::TranscriptTooLong))
    ));
    assert!(matches!(
        run("pass", "", b""),
        Err(Error::Refused(Refusal::PromptMissing))
    ));
    let started = Instant::now();
    assert!(matches!(
        run(
            "import os; os.write(0, b'TTY private prompt: '); os.read(0, 4)",
            "",
            b"yes"
        ),
        Err(Error::Refused(Refusal::Timeout))
    ));
    assert!(started.elapsed() >= Duration::from_secs(10));
}

#[cfg(windows)]
fn windows_probe() {
    use nacre_host::windows::console::PrivateConsole;
    use std::io::IsTerminal;

    let mode = env::var(CHILD_MODE).unwrap();
    assert!(!io::stdout().is_terminal() && !io::stderr().is_terminal());
    if matches!(mode.as_str(), "detached" | "redirected") {
        assert!(!io::stdin().is_terminal());
        assert!(PrivateConsole::open_for_approval().is_err());
        assert_eq!(PrivateConsole::open().is_ok(), mode == "redirected");
        return;
    }
    assert!(io::stdin().is_terminal());
    let mut console = PrivateConsole::open_for_approval().unwrap();
    let input = console.begin_input().unwrap();
    if mode == "console" {
        io::stdout().write_all(&[b'o'; 16_384]).unwrap();
        io::stderr().write_all(&[b'e'; 16_384]).unwrap();
    }
    input.write_prompt(TEST_PROMPT).unwrap();
    let answer = input
        .read_line(4096, Instant::now() + Duration::from_secs(30), None)
        .unwrap();
    if mode == "length" {
        assert!(answer.as_str().as_bytes().iter().all(|byte| *byte == b'x'));
        println!("received {} bytes", answer.as_str().len());
    } else {
        assert_eq!(answer.as_str(), "private-fixture-🦀");
    }
}

#[cfg(windows)]
#[test]
fn windows_conpty_has_independent_streams_and_refuses_redirected_input() {
    use terminal::windows::{Attachment, run};
    let tree = TempTree::new();
    let build = TempTree::build_tree().unwrap();
    let adapter = native_helper::terminal_adapter(&build.0);
    let mut command = tree.command(env::current_exe().unwrap());
    child_args(&mut command);
    let console = Attachment::Console {
        adapter: &adapter,
        prompt: TEST_PROMPT,
    };
    let observed = run(
        command.env(CHILD_MODE, "console"),
        console,
        "private-fixture-🦀\r".as_bytes(),
    )
    .unwrap();
    assert_eq!(observed.exit, 0, "{observed:?}");
    assert!(observed.terminal.contains(TEST_PROMPT.trim_end()));
    assert!(!observed.terminal.contains("private-fixture") && !observed.terminal.contains('🦀'));
    assert!(observed.stdout.contains(&"o".repeat(16_384)));
    assert_eq!(observed.stderr, "e".repeat(16_384));
    assert!(!observed.stdout.contains(TEST_PROMPT) && !observed.stderr.contains(TEST_PROMPT));
    for (mode, attached) in [
        ("redirected", Attachment::Redirected { adapter: &adapter }),
        ("detached", Attachment::Detached),
    ] {
        let observed = run(command.env(CHILD_MODE, mode), attached, b"yes\r\n").unwrap();
        assert_eq!(observed.exit, 0, "{observed:?}");
        assert!(
            !observed.terminal.contains(TEST_PROMPT.trim_end())
                && !observed.terminal.contains("yes")
        );
    }
    for width in [4095, 4096] {
        let mut answer = vec![b'x'; width - 1];
        answer.push(b'\r');
        let observed = run(command.env(CHILD_MODE, "length"), console, &answer).unwrap();
        assert_eq!(observed.exit, 0, "{observed:?}");
        assert!(
            observed
                .stdout
                .contains(&format!("received {} bytes", width - 1))
        );
        assert!(!observed.terminal.contains("xxxxxxxx"));
    }
    assert!(matches!(
        run(command.env(CHILD_MODE, "console"), console, &[b'x'; 4097]),
        Err(Error::Refused(Refusal::InputTooLong))
    ));
    // The child's own read deadline (30 s) is longer than the exchange.
    let started = Instant::now();
    assert!(matches!(
        run(command.env(CHILD_MODE, "timeout"), console, b"yes"),
        Err(Error::Refused(Refusal::Timeout))
    ));
    assert!(started.elapsed() >= terminal::WAIT);
}

#[test]
#[ignore = "requires a writable controlling terminal and transport registration on Windows"]
fn approval_cli_accepts_only_yes_with_a_logical_newline() {
    #[cfg(unix)]
    let build = TempTree::new();
    #[cfg(windows)]
    let build = TempTree::build_tree().unwrap();
    let cli = cargo::build_cli(&build.0);
    let tree = TempTree::new();
    let account = tree.0.join("account");
    let import = tree.0.join("import");
    fs::create_dir(&account).unwrap();
    fs::create_dir(&import).unwrap();
    let approvals = account.join(".nacre/approvals.json");
    let path = import.to_str().unwrap();
    let args = ["--json", "approve-dir", "--import", path];
    let mut command = tree.command(&cli);
    command.args(args);
    const PROMPT: &str = "Type yes to confirm. ";

    #[cfg(unix)]
    let terminal = |answer: &[u8]| {
        let python = python();
        terminal::unix(
            tree.command(Path::new(&python)),
            cli.as_os_str(),
            &args,
            PROMPT,
            answer,
            false,
        )
    };
    #[cfg(windows)]
    let adapter = native_helper::terminal_adapter(&build.0);
    #[cfg(windows)]
    let terminal = |answer: &[u8]| {
        terminal::windows::run(
            &command,
            terminal::windows::Attachment::Console {
                adapter: &adapter,
                prompt: PROMPT,
            },
            answer,
        )
    };
    #[cfg(unix)]
    let detached = {
        let child = command.output().unwrap();
        terminal::Outcome {
            exit: i64::from(child.status.code().unwrap()),
            stdout: String::from_utf8(child.stdout).unwrap(),
            stderr: String::from_utf8(child.stderr).unwrap(),
            terminal: String::new(),
        }
    };
    #[cfg(windows)]
    let detached = terminal::windows::run(
        &command,
        terminal::windows::Attachment::Detached,
        b"yes\r\n",
    )
    .unwrap();
    let human_required = |outcome: &terminal::Outcome| {
        assert_eq!(outcome.exit, 3, "{outcome:?}");
        let envelope: serde_json::Value = serde_json::from_str(&outcome.stdout).unwrap();
        assert_eq!(envelope["error"]["code"], "human-action-required");
        assert!(outcome.stderr.is_empty());
    };
    human_required(&detached);
    assert!(!detached.stderr.contains(PROMPT) && !detached.terminal.contains(PROMPT));
    assert!(!approvals.exists());

    #[cfg(windows)]
    {
        let redirected = terminal::windows::run(
            &command,
            terminal::windows::Attachment::Redirected { adapter: &adapter },
            b"yes\r\n",
        )
        .unwrap();
        human_required(&redirected);
        assert!(!redirected.terminal.contains(PROMPT));
    }

    #[cfg(unix)]
    let refusals = [b"no\n".as_slice(), b"yes!\n", b"yes\x04\x04", b" ye\n"];
    #[cfg(windows)]
    let refusals = [b"no\r".as_slice(), b"yes!\r", b" ye\r"];
    #[cfg(unix)]
    let marker = PROMPT;
    #[cfg(windows)]
    let marker = PROMPT.trim_end();
    for answer in refusals {
        let observed = terminal(answer).unwrap();
        human_required(&observed);
        assert!(!observed.stderr.contains(PROMPT));
        let (_, prompt) = observed.terminal.rsplit_once(marker).unwrap();
        assert!(
            !prompt.contains("yes") && !prompt.contains("no"),
            "{observed:?}"
        );
        assert!(!approvals.exists());
    }
    // A line without a newline ends at the CLI's own 10 s confirmation
    // deadline, inside the fixture's longer exchange window.
    #[cfg(windows)]
    {
        human_required(&terminal(b"yes").unwrap());
        assert!(!approvals.exists());
    }
    #[cfg(unix)]
    let accept = [b"yes\n".as_slice()];
    #[cfg(windows)]
    let accept = [b"yes\r".as_slice(), b"yes\r\n"];
    for answer in accept {
        let observed = terminal(answer).unwrap();
        assert_eq!(observed.exit, 0, "{observed:?}");
        assert!(observed.stderr.is_empty());
        let (_, tail) = observed.terminal.rsplit_once(marker).unwrap();
        assert!(!tail.contains("yes"), "{observed:?}");
        let bytes = fs::read(&approvals).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"version":1, "import":path})
        );
    }
}
