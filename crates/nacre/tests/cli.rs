#[cfg(feature = "fixture-verifier")]
use nacre_replay::fixture_dir;
use std::fs;
#[cfg(feature = "fixture-verifier")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
#[path = "support/mcp.rs"]
mod mcp;
#[cfg(unix)]
#[path = "support/terminal.rs"]
mod terminal;

fn nacre() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nacre"))
}

#[cfg(feature = "fixture-verifier")]
fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "nacre-cli-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }

    #[cfg(feature = "fixture-verifier")]
    fn pinned() -> Self {
        let scratch = Self::new();
        let traces = fixture_dir(&scratch.0);
        fs::create_dir_all(&traces).unwrap();
        fs::copy(
            fixture_dir(repository()).join("SHA256SUMS"),
            traces.join("SHA256SUMS"),
        )
        .unwrap();
        scratch
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn failure(output: Output, code: i32, expected: &str) -> String {
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(expected), "{stderr}");
    stderr
}

fn json_failure(output: Output, exit: i32, code: &str, message: &str) -> String {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let prefix =
        format!(r#"{{"ok":false,"error":{{"code":"{code}","message":"{message}","hint":""#);
    let hint = stdout
        .strip_prefix(&prefix)
        .and_then(|rest| rest.strip_suffix("\",\"deadline\":null}}\n"))
        .unwrap_or_else(|| panic!("Invalid failure envelope {stdout}"));
    assert!(!hint.is_empty() && !hint.contains('"'), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    stdout
}

#[test]
fn version_is_explicit_success() {
    for arg in ["version", "--version"] {
        let output = nacre().arg(arg).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("nacre {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn global_json_wraps_success_in_either_position() {
    for args in [["--json", "--version"], ["--version", "--json"]] {
        let output = nacre().args(args).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!(
                "{{\"ok\":true,\"data\":{{\"text\":\"nacre {}\\n\"}}}}\n",
                env!("CARGO_PKG_VERSION")
            )
        );
    }
}

#[test]
fn unknown_and_unavailable_commands_fail() {
    failure(nacre().output().unwrap(), 1, "Usage:");
    failure(
        nacre().arg("unknown-command").output().unwrap(),
        1,
        "Unknown command",
    );
    failure(
        nacre().args(["--version", "extra"]).output().unwrap(),
        1,
        "invalid arguments",
    );
    // A light node has no transport to relay with.
    failure(
        nacre()
            .args(["node", "start", "--kind", "light", "--relay", "true"])
            .output()
            .unwrap(),
        3,
        "Command unavailable",
    );
    // The relay-only service takes serve, status or key with a data folder.
    for args in [
        &["relay", "start"][..],
        &["relay", "serve"][..],
        &["relay", "status", "--port", "1", "--data", "unused"][..],
    ] {
        failure(
            nacre().args(args).output().unwrap(),
            1,
            "Expected relay serve",
        );
    }
    failure(
        nacre()
            .args(["verify", "fixtures", "--repo-root"])
            .output()
            .unwrap(),
        1,
        "Usage:",
    );
}

#[cfg(not(feature = "fixture-verifier"))]
#[test]
fn shipping_cli_refuses_the_fixture_verifier() {
    for args in [
        &["verify", "fixtures"][..],
        &["verify", "fixtures", "--repo-root", "."][..],
    ] {
        let output = nacre().arg("--json").args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["error"]["code"], "invalid-argument");
    }
}

#[test]
fn mining_reads_reject_noncanonical_or_missing_payouts() {
    let uppercase = "A".repeat(64);
    for args in [
        vec!["work", "mining-status", &uppercase],
        vec!["work", "mining-status", &uppercase, "--data", "unused"],
        vec!["work", "mining-exposure", &uppercase, "--source", "head"],
        vec!["work", "mining-exposure", "--source", "head"],
        vec![
            "work",
            "mining-exposure",
            "--data",
            "unused",
            "--source",
            "head",
        ],
    ] {
        let reply = json_failure(
            nacre().arg("--json").args(args).output().unwrap(),
            1,
            "invalid-argument",
            "Invalid operation arguments.",
        );
        assert!(!reply.contains(&uppercase), "{reply}");
    }
}

#[test]
fn mining_status_rejects_caller_selected_authority() {
    let payout = "0".repeat(64);
    let grant = "a".repeat(64);
    for (flag, value) in [
        ("--configured", grant.as_str()),
        ("--source", "head"),
        ("--at", "0"),
    ] {
        let error = json_failure(
            nacre()
                .args([
                    "--json",
                    "work",
                    "mining-status",
                    &payout,
                    "--data",
                    "unused",
                    flag,
                    value,
                ])
                .output()
                .unwrap(),
            1,
            "invalid-argument",
            "Invalid operation arguments.",
        );
        assert!(!error.contains(&grant), "{error}");
    }
}

#[test]
fn budget_rejects_repeated_and_extra_options() {
    for extra in [
        ["--source", "head"],
        ["--at", "18"],
        ["--data-dir", "unused"],
        ["--repo-root", "second-marker"],
        ["--unknown-flag-marker", "second-marker"],
    ] {
        let reply = json_failure(
            nacre()
                .args(["compute", "budget", "--source", "head", "--json"])
                .args(extra)
                .output()
                .unwrap(),
            1,
            "invalid-argument",
            "Invalid operation arguments.",
        );
        assert!(!reply.contains("marker"), "{reply}");
    }
}

#[test]
fn budget_rejects_missing_option_value() {
    json_failure(
        nacre()
            .args(["compute", "budget", "--source", "head", "--limit", "--json"])
            .output()
            .unwrap(),
        1,
        "invalid-argument",
        "Invalid operation arguments.",
    );
}

#[test]
fn parent_status_requires_a_commitment_id() {
    json_failure(
        nacre()
            .args(["work", "parent-status", "--source", "head", "--json"])
            .output()
            .unwrap(),
        1,
        "invalid-argument",
        "Invalid operation arguments.",
    );
}

#[test]
fn local_commands_deny_unapproved_data_selections() {
    let root = Scratch::new();
    let id = "0".repeat(64);
    for args in [
        &["node", "start"][..],
        &["node", "status"],
        &["node", "stop-check"],
        &["compute", "budget", "--source", "head"],
        &["work", "parent-status", &id, "--source", "head"],
        &["work", "mining-status", &id],
        &["work", "mining-exposure", &id, "--source", "head"],
    ] {
        let error = json_failure(
            nacre()
                .arg("--json")
                .args(args)
                .arg("--data")
                .arg(&root.0)
                .env("NACRE_APPROVED_DATA_ROOT", &root.0)
                .output()
                .unwrap(),
            3,
            "permission-denied",
            "The inspection data directory is not approved.",
        );
        assert!(!error.contains(root.0.to_str().unwrap()), "{error}");
    }
}

#[test]
fn local_launcher_rejects_executables_commands_and_private_paths() {
    for option in [
        "--executable",
        "--command",
        "--sidecar",
        "--key-path",
        "--config",
    ] {
        let output = nacre()
            .args(["--json", "node", "start", option, "private-marker"])
            .output()
            .unwrap();
        let error = json_failure(output, 1, "invalid-argument", "Invalid node start options.");
        assert!(!error.contains("private-marker"), "{error}");
    }
}

#[test]
fn human_errors_do_not_echo_unknown_tokens() {
    let marker = "--private-marker";
    let error = failure(
        nacre()
            .args(["compute", "budget", "--source", "head", marker, "value"])
            .output()
            .unwrap(),
        1,
        "Invalid operation arguments.",
    );
    assert!(!error.contains(marker), "{error}");
}

#[test]
fn rejects_repeated_global_json() {
    json_failure(
        nacre()
            .args(["--json", "node", "status", "--json"])
            .output()
            .unwrap(),
        1,
        "invalid-argument",
        "Repeated global option.",
    );
}

#[cfg(unix)]
#[test]
fn unavailable_daemon_uses_the_temporary_home() {
    let home = Scratch::new();
    let home = home.0.canonicalize().unwrap();
    let status = || {
        let mut command = nacre();
        command
            .env("HOME", &home)
            .args(["node", "--json", "status"]);
        command
    };
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        let unconfigured = status().output().unwrap();
        assert_eq!(unconfigured.status.code(), Some(2));
        let error = serde_json::from_slice::<serde_json::Value>(&unconfigured.stdout).unwrap();
        assert_eq!(error["error"]["code"], "unavailable");
        assert_eq!(
            error["error"]["hint"],
            "To approve a data root, run nacre approve-dir --data PATH."
        );

        let data = home.join("data");
        let config = home.join(".nacre");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        for dir in [&data, &config] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(config.join("approvals.json"))
            .unwrap();
        write!(file, r#"{{"version":1,"data":""#).unwrap();
        for unit in data.to_str().unwrap().encode_utf16() {
            write!(file, r"\u{unit:04x}").unwrap();
        }
        file.write_all(b"\"}").unwrap();
        json_failure(
            status().arg("--data").arg(&data).output().unwrap(),
            2,
            "unavailable",
            "The local daemon is unavailable.",
        );
    }
    json_failure(
        status().output().unwrap(),
        2,
        "unavailable",
        "The local daemon is unavailable.",
    );
}

#[cfg(unix)]
#[test]
fn client_runtime_preserves_descriptor_shortage() {
    let home = Scratch::new();
    let output = Command::new("/bin/sh")
        .env("HOME", &home.0)
        .args(["-c", "ulimit -n 4 && exec \"$@\"", "nacre"])
        .arg(env!("CARGO_BIN_EXE_nacre"))
        .args(["--json", "node", "status"])
        .output()
        .unwrap();
    let envelope = json_failure(
        output,
        3,
        "limit-exceeded",
        "The local node has too few free file descriptors.",
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&envelope).unwrap()["error"]["hint"],
        "Close unused files or raise the open file limit, then retry."
    );
}

#[cfg(unix)]
#[test]
fn mcp_names_the_missing_approval_and_unreadable_launch_settings() {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;

    let home = Scratch::new();
    let path = home.0.canonicalize().unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let command = || {
        let mut command = nacre();
        command.env("HOME", &path);
        command
    };
    let ask = "Ask the host user to approve the data directory, then retry.";
    let refused = |session: &mut mcp::Session, tool, code, message: &str, hint: &str| {
        let result = session.call(tool, "{}");
        assert_eq!(
            result["structuredContent"],
            json!({"ok":false,"error":{
                "code":code,"message":message,"hint":hint,"deadline":null,
            }})
        );
        assert_eq!(result["content"][0]["text"], format!("{message}\n{hint}"));
    };
    let mut session = mcp::Session::open(command(), "no-approval");
    for (tool, code) in [
        ("nacre_node_status", "unavailable"),
        ("nacre_node_start", "permission-denied"),
    ] {
        let message = "No local data directory is configured.";
        refused(&mut session, tool, code, message, ask);
    }
    session.close();

    // Without a usable home, approving a directory cannot help.
    for wrong in [PathBuf::from("relative"), path.join("missing")] {
        let message = "The home directory is missing or its path is not absolute.";
        let hint = "Set HOME to the absolute path of your home directory, then retry.";
        let output = nacre()
            .env("HOME", &wrong)
            .args(["node", "status"])
            .output()
            .unwrap();
        assert_eq!(failure(output, 3, message), format!("{message}\n{hint}\n"));
        let mut homeless = nacre();
        homeless.env("HOME", &wrong);
        let mut session = mcp::Session::open(homeless, "no-home");
        for tool in ["nacre_node_status", "nacre_node_start"] {
            refused(&mut session, tool, "missing-data", message, hint);
        }
        session.close();
    }

    let (config, data, other) = (path.join(".nacre"), path.join("data"), path.join("other"));
    for dir in [&config, &data, &other] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let launch = config.join("mcp-launch.json");
    for (file, value) in [
        (
            config.join("approvals.json"),
            json!({"version":1,"data":data}),
        ),
        (
            launch.clone(),
            json!({"version":1,"principal":"operator","data":data}),
        ),
    ] {
        fs::write(&file, value.to_string()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut unapproved = command();
    unapproved.arg("--data").arg(&other);
    let mut session = mcp::Session::open(unapproved, "other-root");
    for tool in ["nacre_node_status", "nacre_node_start"] {
        let message = "The local data directory is not approved.";
        refused(&mut session, tool, "permission-denied", message, ask);
    }
    session.close();

    let mut session = mcp::Session::open(command(), "launch-settings");
    let host = "Check host file access and permissions.";
    for (entry, bad, good, message) in [
        (
            &launch,
            0o000,
            0o600,
            "The private file must have mode 0600.",
        ),
        (
            &launch,
            0o644,
            0o600,
            "The private file must have mode 0600.",
        ),
        (
            &config,
            0o755,
            0o700,
            "The launcher configuration directory must have mode 0700.",
        ),
    ] {
        // Bind the approved root before changing the settings.
        session.call("nacre_node_status", "{}");
        fs::set_permissions(entry, fs::Permissions::from_mode(bad)).unwrap();
        refused(
            &mut session,
            "nacre_node_start",
            "permission-denied",
            message,
            host,
        );
        fs::set_permissions(entry, fs::Permissions::from_mode(good)).unwrap();
    }
    session.close();
}

#[cfg(unix)]
#[test]
fn mcp_rechecks_failed_setup_and_keeps_a_successful_binding() {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;

    let home = Scratch::new();
    let path = home.0.canonicalize().unwrap();
    let config = path.join(".nacre");
    let data = path.join("data");
    let approvals = config.join("approvals.json");
    for dir in [&config, &data] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&approvals, json!({"version":1,"data":data}).to_string()).unwrap();

    let command = || {
        let mut command = nacre();
        command.env("HOME", &path).arg("--data").arg(&data);
        command
    };
    for (entry, bad, repaired, message) in [
        (
            &config,
            0o755,
            0o700,
            "The launcher configuration directory must have mode 0700.",
        ),
        (
            &approvals,
            0o644,
            0o600,
            "The private file must have mode 0600.",
        ),
    ] {
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&approvals, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(entry, fs::Permissions::from_mode(bad)).unwrap();
        let hint = "Check host file access and permissions.";
        let expected = json!({"ok":false,"error":{
            "code":"permission-denied","message":message,"hint":hint,"deadline":null,
        }});
        let human = command().args(["node", "status"]).output().unwrap();
        assert_eq!(failure(human, 3, message), format!("{message}\n{hint}\n"));
        let cli = command()
            .args(["--json", "node", "status"])
            .output()
            .unwrap();
        assert_eq!(cli.status.code(), Some(3));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&cli.stdout).unwrap(),
            expected
        );

        let mut session = mcp::Session::open(command(), "configuration-repair");
        for tool in ["nacre_node_status", "nacre_node_start"] {
            let result = session.call(tool, "{}");
            assert_eq!(result["structuredContent"], expected);
            assert_eq!(result["content"][0]["text"], format!("{message}\n{hint}"));
        }
        fs::set_permissions(entry, fs::Permissions::from_mode(repaired)).unwrap();
        let detached = session.call("nacre_node_status", "{}");
        assert_eq!(
            detached["structuredContent"]["error"]["code"],
            "unavailable"
        );
        assert_eq!(
            detached["structuredContent"]["error"]["hint"],
            "Start a local Nacre daemon and retry."
        );
        fs::set_permissions(entry, fs::Permissions::from_mode(bad)).unwrap();
        assert_eq!(session.call("nacre_node_status", "{}"), detached);
        session.close();
    }
}

#[test]
#[cfg(feature = "fixture-verifier")]
fn fixture_verification_reports_completed_checks() {
    let output = nacre()
        .args(["verify", "fixtures", "--repo-root"])
        .arg(repository())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for text in [
        "fixture authentication completed",
        "matched all 4 trace files",
        "list proof index/count/sibling lengths",
        "RandomX header work from parent-branch keys",
        "shared ancestor record bytes",
        "reconstructed reverse patches",
        "source revision",
        "derived genesis",
        "RewardTable 2 issuance, BlockPay, producer and author awards",
        "item dispute verdicts",
        "separate order, exam and ledger tests",
    ] {
        assert!(stdout.contains(text), "{stdout}");
    }
    let revision = fs::read_to_string(fixture_dir(repository()).join("SOURCE_REVISION")).unwrap();
    let expected = match revision.trim() {
        "c7075513bac81226c5540477a9eedf60065c18ef60652a50eff4568b4bdcff72" => [
            "8721 record occurrences (65 types)",
            "01.json at height 9 has chainwork 72 and closing supply 1285802",
            "02.json at height 26 has chainwork 208 and closing supply 3757406",
            "01-retry.json at height 26 has chainwork 208 and closing supply 2985802",
        ],
        "8a3fd8df999432949c122f8cfecd65c3e2affd7099f0900560f588757ee02704" => {
            assert!(
                stdout.contains("capacity and delivery summaries"),
                "{stdout}"
            );
            [
                "9016 record occurrences (64 types)",
                "01.json at height 18 has chainwork 144 and closing supply 450385802",
                "02.json at height 36 has chainwork 288 and closing supply 901157406",
                "01-retry.json at height 36 has chainwork 288 and closing supply 900385802",
            ]
        }
        revision => panic!("unexpected fixture source revision {revision}"),
    };
    for text in expected {
        assert!(stdout.contains(text), "{stdout}");
    }
}

#[test]
#[cfg(feature = "fixture-verifier")]
fn missing_trace_fails_locally() {
    let scratch = Scratch::pinned();
    let error = failure(
        nacre()
            .args(["verify", "fixtures"])
            .current_dir(&scratch.0)
            .output()
            .unwrap(),
        3,
        "Fixture verification failed",
    );
    assert!(!error.contains("00-genesis.json"), "{error}");
    assert!(!error.contains("No such file"), "{error}");
    assert!(error.contains("reference/py/make_traces.py"), "{error}");
}

#[test]
#[cfg(feature = "fixture-verifier")]
fn mismatched_pin_fails_before_success_or_json_parsing() {
    let scratch = Scratch::pinned();
    fs::write(fixture_dir(&scratch.0).join("00-genesis.json"), b"changed").unwrap();
    let error = json_failure(
        nacre()
            .args(["verify", "fixtures", "--repo-root"])
            .arg(&scratch.0)
            .arg("--json")
            .output()
            .unwrap(),
        3,
        "unverified",
        "Fixture verification failed.",
    );
    assert!(!error.contains(scratch.0.to_str().unwrap()), "{error}");
    assert!(!error.contains("00-genesis.json"), "{error}");
    assert!(!error.contains("SHA-256 mismatch"), "{error}");
}

#[test]
fn approving_a_directory_requires_a_controlling_terminal() {
    let root = Scratch::new();
    #[cfg(unix)]
    let path = root.0.canonicalize().unwrap();
    #[cfg(windows)]
    let path = &root.0;
    let output = nacre()
        .args(["approve-dir", "--json", "--data"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    json_failure(
        output,
        3,
        "human-action-required",
        "Human action is required.",
    );
}

#[test]
fn released_commands_and_peer_alias_require_the_same_approved_data() {
    let scratch = Scratch::new();
    let data = scratch.0.join("private-data-marker");
    let key = "a".repeat(64);
    for args in [
        &["node", "status"][..],
        &["node", "start"][..],
        &["node", "start", "--home-router"][..],
        &["node", "peer-add", "--key", &key][..],
        &["node", "peer", "add", "--key", &key][..],
    ] {
        let output = nacre()
            .env("HOME", &scratch.0)
            .env_remove("NACRE_HOME_ROUTER")
            .env_remove("TRAC_HOME_ROUTER")
            .args(args)
            .args(["--json", "--data"])
            .arg(&data)
            .output()
            .unwrap();
        let error = json_failure(
            output,
            3,
            "permission-denied",
            "The inspection data directory is not approved.",
        );
        assert!(!error.contains("private-data-marker"), "{args:?} {error}");
    }
}

#[test]
fn approving_a_relative_directory_is_a_usage_error() {
    let scratch = Scratch::new();
    for role in ["--data", "--import", "--export", "--backup"] {
        let error = json_failure(
            nacre()
                .args(["approve-dir", "--json", role, "private-relative-directory"])
                .current_dir(&scratch.0)
                .output()
                .unwrap(),
            1,
            "invalid-argument",
            "Expected an absolute UTF-8 directory path.",
        );
        assert!(!error.contains("private-relative-directory"), "{error}");
    }
}

#[test]
fn approval_denial_uses_a_role_neutral_hint_and_redacts_the_path() {
    let scratch = Scratch::new();
    #[cfg(unix)]
    let missing = scratch.0.canonicalize().unwrap().join("private-directory");
    #[cfg(windows)]
    let missing = scratch.0.join("private-directory");
    for role in ["--import", "--backup"] {
        let error = json_failure(
            nacre()
                .args(["approve-dir", "--json", role])
                .arg(&missing)
                .output()
                .unwrap(),
            3,
            "permission-denied",
            "The directory could not be approved.",
        );
        assert!(error.contains("Check the directory"), "{error}");
        assert!(!error.contains("--data"), "{error}");
        assert!(!error.contains("private-directory"), "{error}");
    }
}

#[test]
fn manifest_usage_errors_precede_launcher_access() {
    let id = "a".repeat(64);
    let upper = id.to_uppercase();
    for args in [
        vec!["work", "results", "--commit", &upper],
        vec!["work", "results", "--commit", &id, "--commit", &id],
        vec!["chain", "block", "--at", "10", "--source", "head"],
        vec!["model", "diff", "10", "head", "--to", "head"],
        vec!["model", "diff", "10", "head", "private-operand"],
        vec!["node", "status", "--bootstrap", "private-credential"],
    ] {
        let error = json_failure(
            nacre().arg("--json").args(args).output().unwrap(),
            1,
            "invalid-argument",
            "Invalid operation arguments.",
        );
        assert!(!error.contains("private-"));
        assert!(!error.contains(&upper));
    }
    failure(
        nacre().args(["private-group", "status"]).output().unwrap(),
        1,
        "Unknown command",
    );
}

#[test]
fn upgrade_reject_validates_its_operand_and_requires_human_action() {
    let id = "a".repeat(64);
    let at = format!(r#"{{"network":7,"fork":42,"height":"20","block_id":"{id}"}}"#);
    let output = nacre()
        .args(["upgrade", "reject", &id, "--at", &at, "--json"])
        .output()
        .unwrap();
    let error = json_failure(
        output,
        3,
        "human-action-required",
        "Human action is required.",
    );
    assert!(!error.contains(&id));
}

#[cfg(unix)]
#[test]
fn node_start_accepts_home_router_as_a_local_boolean() {
    let root = Scratch::new();
    let linked = root.0.join("home");
    std::os::unix::fs::symlink(root.0.canonicalize().unwrap(), &linked).unwrap();
    for (home, mode) in [
        (&root.0, &[][..]),
        (&root.0, &["--home-router"]),
        (&linked, &["--home-router", "false"]),
    ] {
        let output = nacre()
            .env("HOME", home)
            .env_remove("NACRE_HOME_ROUTER")
            .env_remove("TRAC_HOME_ROUTER")
            .args(["node", "start", "--json", "--data"])
            .arg(root.0.canonicalize().unwrap())
            .args(mode)
            .output()
            .unwrap();
        json_failure(
            output,
            3,
            "permission-denied",
            "The inspection data directory is not approved.",
        );
    }

    let output = nacre()
        .args(["node", "start", "--home-router", "--home-router", "--json"])
        .output()
        .unwrap();
    json_failure(output, 1, "invalid-argument", "Invalid node start options.");
}

#[cfg(unix)]
#[path = "cli/light_boundary.rs"]
mod light_boundary;

#[cfg(unix)]
fn terminal_approval(
    home: &std::path::Path,
    data: &std::path::Path,
    operation: &str,
    arguments: &str,
) -> String {
    use std::{ffi::OsStr, io::Write as _, os::unix::fs::OpenOptionsExt};

    let request = home.join("approval-input.json");
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&request)
        .unwrap()
        .write_all(arguments.as_bytes())
        .unwrap();
    let mut python =
        Command::new(std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into()));
    python.env_clear().env("HOME", home);
    let status = terminal::unix(
        python,
        OsStr::new(env!("CARGO_BIN_EXE_nacre")),
        &[
            "--json",
            "--data",
            data.to_str().unwrap(),
            "approval",
            "approve",
            "--operation",
            operation,
            "--request",
            request.to_str().unwrap(),
        ],
        "Type yes to confirm. ",
        b"yes",
        true,
    )
    .unwrap();
    assert_eq!(status.exit, 0, "private approval failed: {}", status.stderr);
    let reply: serde_json::Value = serde_json::from_str(&status.stdout).unwrap();
    let reference = reply["data"]["id"]
        .as_str()
        .expect("private approval reference");
    assert_eq!(reference.len(), 64);
    reference.to_owned()
}

#[cfg(unix)]
#[test]
fn private_terminal_approval_launches_the_worker_once() {
    use std::{
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        thread,
        time::{Duration, Instant},
    };

    use serde_json::{Value, json};

    let tree = Scratch::new();
    let home = tree.0.canonicalize().unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let config = home.join(".nacre");
    let data = home.join("data");
    for dir in [&config, &data] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    for (name, body) in [
        ("approvals.json", json!({"version":1,"data":data})),
        (
            "mcp-launch.json",
            json!({"version":1,"principal":"operator","data":data}),
        ),
        (
            "grants.json",
            json!({"version":1,"grants":[
                {"client":"mcp","principal":"operator","network":1,"fork":0,"operations":["node/status"]}
            ]}),
        ),
    ] {
        let path = config.join(name);
        fs::write(&path, body.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let reference = terminal_approval(&home, &data, "node/start", "{}");

    let mut command = nacre();
    command
        .env_clear()
        .env("HOME", &home)
        .arg("--data")
        .arg(&data);
    let mut session = mcp::Session::open(command, "approved-launch");
    let launch = session.call_decided("nacre_node_start", "{}", &reference);
    let job = launch["structuredContent"]["data"]["job_id"]
        .as_str()
        .expect("approval starts a real launch job");
    let path = data.join("launch-jobs").join(job);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let record: Value =
            serde_json::from_slice(&fs::read(path.with_extension("json")).unwrap()).unwrap();
        if !record["exit"].is_null() {
            assert_eq!(record["exit"], json!({"code":3,"signal":null}));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the disposable worker did not settle"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let reply: Value =
        serde_json::from_slice(&fs::read(path.with_extension("status")).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], "missing-data");
    let replay = session.call_decided("nacre_node_start", "{}", &reference);
    assert_eq!(
        replay["structuredContent"]["error"]["code"],
        "stale-reference"
    );
    session.close();
}
