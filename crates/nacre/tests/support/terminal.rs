use std::io;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
#[path = "terminal_windows.rs"]
pub(super) mod windows;

pub(super) const INPUT_BYTES: usize = 4096;
#[cfg(windows)]
pub(super) const TRANSCRIPT_BYTES: usize = 16_384;
// The ConPTY host, the adapter and the subject all start before the prompt
// appears, and host load stretches that start-up. It ends at the prompt, the
// readiness signal, and has its own bound.
#[cfg(windows)]
pub(super) const READY: std::time::Duration = std::time::Duration::from_secs(60);
// The exchange after the prompt: answer, subject exit and drained output. It
// is longer than the approval CLI's 10 s CONFIRMATION_WAIT, which also starts
// at the prompt, so that product refusal is observed and does not race this one.
#[cfg(windows)]
pub(super) const WAIT: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Outcome {
    pub(super) exit: i64,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) terminal: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Refusal {
    InputTooLong,
    TranscriptTooLong,
    Timeout,
    PromptMissing,
    InvalidUtf8,
    Unavailable,
}

#[derive(Debug)]
pub(super) enum Error {
    Refused(Refusal),
    Io(io::Error),
    #[cfg(unix)]
    Protocol(serde_json::Error),
    #[cfg(windows)]
    Unavailable(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => write!(out, "terminal fixture refused: {reason:?}"),
            Self::Io(error) => write!(out, "terminal fixture I/O: {error}"),
            #[cfg(windows)]
            Self::Unavailable(error) => write!(out, "native terminal unavailable: {error}"),
            #[cfg(unix)]
            Self::Protocol(error) => write!(out, "terminal fixture JSON: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Refusal> for Error {
    fn from(error: Refusal) -> Self {
        Self::Refused(error)
    }
}

pub(super) fn check_input(answer: &[u8]) -> Result<(), Error> {
    if answer.len() > INPUT_BYTES {
        return Err(Refusal::InputTooLong.into());
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn unix(
    python: std::process::Command,
    executable: &std::ffi::OsStr,
    args: &[&str],
    prompt: &str,
    answer: &[u8],
    append_newline: bool,
) -> Result<Outcome, Error> {
    unix_exchange(
        python,
        executable,
        args,
        prompt,
        answer,
        append_newline,
        false,
    )
}

#[cfg(unix)]
#[allow(dead_code, reason = "Used by the tests that review scoped requests.")]
pub(super) fn unix_approval(
    python: std::process::Command,
    executable: &std::ffi::OsStr,
    args: &[&str],
) -> Result<Outcome, Error> {
    unix_exchange(
        python,
        executable,
        args,
        "Type yes to confirm. ",
        b"yes",
        true,
        true,
    )
}

#[cfg(unix)]
fn unix_exchange(
    mut python: std::process::Command,
    executable: &std::ffi::OsStr,
    args: &[&str],
    prompt: &str,
    answer: &[u8],
    append_newline: bool,
    allow_refusal: bool,
) -> Result<Outcome, Error> {
    use std::{io::Write, process::Stdio};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Exchange {
        Outcome(Outcome),
        Refused { error: Refusal },
    }

    check_input(answer)?;
    if !python.get_envs().any(|(key, _)| key == "PATH") {
        python.env("PATH", std::env::var_os("PATH").unwrap_or_default());
    }
    python.args(["-B", "-S", "-c", include_str!("private_terminal.py")]);
    if !append_newline {
        python.arg("--exact-input");
    }
    if allow_refusal {
        python.arg("--allow-refusal");
    }
    let mut child = python
        .arg(prompt)
        .arg(executable)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().unwrap().write_all(answer);
    let output = child.wait_with_output()?;
    write?;
    if !output.status.success() {
        return Err(Refusal::Unavailable.into());
    }
    match serde_json::from_slice(&output.stdout).map_err(Error::Protocol)? {
        Exchange::Outcome(outcome) => Ok(outcome),
        Exchange::Refused { error } => Err(error.into()),
    }
}
