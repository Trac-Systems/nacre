//! The executable accepts only its own commands on a protected state
//! directory and prints no private material.

mod common;

use std::process::Command;

use common::*;

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_nacre-reporter"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn signing_transfer_relay_and_export_requests_are_refused() {
    let setup = Setup::new("cli");
    let state = setup.state.to_str().unwrap();
    for name in [
        "sign",
        "sign-tx",
        "export-key",
        "export",
        "transfer",
        "relay",
        "submit",
        "delegate",
        "sponsor",
        "recover",
        "session-key-add",
    ] {
        let (code, stdout, stderr) = run(&[name, "--state", state]);
        assert_eq!(code, Some(2), "{name}");
        assert!(stdout.is_empty(), "{name}");
        assert!(stderr.contains("refused"), "{name}: {stderr}");
    }
    // Extra input such as a trigger or a transaction is never accepted.
    let (code, _, stderr) = run(&["status", "--state", state, "--proof", "00"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("usage"));
    let (code, _, _) = run(&["status"]);
    assert_eq!(code, Some(2));
}

#[test]
fn status_shows_only_redacted_rows() {
    let setup = Setup::new("cli-status");
    let mut journal = setup.journal();
    let pair = stage(&mut journal, [0x03; 32]);
    drop(journal);
    let (code, stdout, stderr) = run(&["status", "--state", setup.state.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], nacre_reporter::hex(&pair));
    assert_eq!(rows[0]["state"], "candidate");
    assert_eq!(rows[0]["route"], "independent");
    let proof = nacre_reporter::hex(&nacre_codec::Encode::encode_to_vec(&proof([0x03; 32])));
    assert!(!stdout.contains(&proof));

    // The stop control is the shared service stop file.
    let (code, _, stderr) = run(&["stop", "--state", setup.state.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(setup.accounts().stopped());

    // The checked chain belongs to the node program: this executable
    // names the host instead of running a cycle.
    let (code, _, stderr) = run(&["run", "--state", setup.state.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("nacre reporter run --state DIR"),
        "{stderr}"
    );
}
