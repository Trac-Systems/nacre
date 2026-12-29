//! Shared helpers for exchanging public block streams with the independent
//! Python reference: lower-case hex for public bytes, block inputs from JSON
//! rows and one reference process per call.

use super::*;
use serde_json::Value;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::process::Command;

pub(super) fn hex(raw: &[u8]) -> String {
    let mut result = String::with_capacity(raw.len() * 2);
    for byte in raw {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

pub(super) fn bytes(value: &Value) -> Vec<u8> {
    let (pairs, extra) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
    assert!(extra.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The header, body and detached payloads of one exchanged row.
pub(super) fn input(row: &Value) -> BlockInput {
    BlockInput {
        header: bytes(&row["header"]),
        body: bytes(&row["body"]),
        payloads: row["payloads"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|pair| (bytes(&pair[0]).try_into().unwrap(), bytes(&pair[1])))
            .collect(),
    }
}

/// The reference command with these arguments from the repository root,
/// with the work engine beside the test binary unless one is configured.
fn reference(args: &[&OsStr]) -> Command {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let mut command = Command::new(python);
    if std::env::var_os("NACRE_RANDOMX_LIB").is_none() {
        let library = format!(
            "{}nacre_randomx{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        command.env(
            "NACRE_RANDOMX_LIB",
            std::env::current_exe().unwrap().with_file_name(library),
        );
    }
    command
        .current_dir(&root)
        .env("PYTHONPATH", &root)
        .arg("-B")
        .args(args);
    command
}

fn finished(args: &[&OsStr], output: std::process::Output) -> String {
    assert!(
        output.status.success(),
        "Python {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Run the reference with these arguments and return its standard output.
pub(super) fn run_reference(args: &[&OsStr]) -> String {
    finished(args, reference(args).output().unwrap())
}

/// A reference run in the background; `wait` returns its standard output.
pub(super) struct Running {
    child: std::process::Child,
    args: Vec<std::ffi::OsString>,
}

impl Running {
    pub(super) fn wait(self) -> String {
        let args: Vec<_> = self.args.iter().map(|arg| arg.as_os_str()).collect();
        finished(&args, self.child.wait_with_output().unwrap())
    }
}

pub(super) fn spawn_reference(args: &[&OsStr]) -> Running {
    let child = reference(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    Running {
        child,
        args: args.iter().map(|&arg| arg.to_owned()).collect(),
    }
}

/// Run one script under `reference/py` with these arguments.
pub(super) fn run_script(script: &str, args: &[&OsStr]) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../reference/py")
        .join(script);
    let mut all = vec![script.as_os_str()];
    all.extend_from_slice(args);
    run_reference(&all)
}
