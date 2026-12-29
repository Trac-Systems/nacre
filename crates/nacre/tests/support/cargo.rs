use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

pub(super) fn command(target: &Path) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_NET_OFFLINE", "true");
    // All callers select the target directory explicitly.
    cargo.env("CARGO_TARGET_DIR", target);
    // Use the toolchain that built this test. Cargo runs rustc for a
    // registry crate from that crate's directory. If the environment names
    // no toolchain (this binary run directly, as in the sandbox), rustup
    // would use a toolchain file shipped by the dependency: ff and group pin
    // 1.85.0, macro_rules_attribute pins 1.78.0.
    for (name, value) in [
        ("RUSTUP_HOME", option_env!("RUSTUP_HOME")),
        ("RUSTUP_TOOLCHAIN", option_env!("RUSTUP_TOOLCHAIN")),
        ("RUSTC", option_env!("RUSTC")),
    ] {
        if let Some(value) = value {
            cargo.env(name, value);
        }
    }
    cargo
}

pub(super) fn executable(target: &Path, args: &[&str], test: bool) -> PathBuf {
    let output = command(target).args(args).output().expect("run Cargo");
    assert!(
        output.status.success(),
        "Cargo {args:?} failed with {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    resolve(&output.stdout, test)
        .unwrap_or_else(|error| panic!("resolve nacre executable from Cargo {args:?}: {error}"))
}

pub(super) fn resolve(stdout: &[u8], test: bool) -> io::Result<PathBuf> {
    let stdout = std::str::from_utf8(stdout)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut executable = None;
    for line in stdout.lines() {
        let message: Value = serde_json::from_str(line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if message["reason"] == "compiler-artifact"
            && message["target"]["name"] == "nacre"
            && message["target"]["kind"] == serde_json::json!(["bin"])
            && message["profile"]["test"] == test
            && let Some(path) = message["executable"].as_str()
        {
            if executable.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multiple nacre artifacts",
                ));
            }
            executable = Some(PathBuf::from(path));
        }
    }
    let path = executable.ok_or(io::ErrorKind::NotFound)?.canonicalize()?;
    if !path.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Cargo did not report a Windows .exe artifact",
        ));
    }
    Ok(path)
}

pub(super) fn build_cli(target: &Path) -> PathBuf {
    executable(
        target,
        &[
            "rustc",
            "--locked",
            "--bin",
            "nacre",
            "--message-format=json",
            "--",
            "--cfg",
            "nacre_nt1_cli_test",
        ],
        false,
    )
}
