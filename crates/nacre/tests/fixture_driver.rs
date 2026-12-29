//! Test-network fixture history checks (Unix) and the shipping-binary control checks
//! (Unix and Windows).
#![cfg(any(unix, windows))]

#[cfg(unix)]
#[path = "support/fixture.rs"]
mod fixture;
#[cfg(windows)]
#[allow(
    dead_code,
    reason = "Only the private fixture tree is needed from the shared helper."
)]
#[path = "support/isolated.rs"]
mod isolated;

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(unix)]
use nacre_codec::Decode;
#[cfg(unix)]
use nacre_order::BlockHeader;
#[cfg(unix)]
use nacre_order::node::{Failure, Select};
#[cfg(unix)]
use nacre_replay::Stage;

#[cfg(unix)]
use fixture::{History, TempTree};
#[cfg(windows)]
use isolated::TempTree;

#[cfg(unix)]
#[test]
fn checked_nt1_history_reopens_at_the_same_point() {
    let tree = TempTree::new();
    let dir = tree.0.join("history");
    let history = History::create(&dir).unwrap();
    let genesis = history.read(Select::Head).unwrap();
    assert_eq!(genesis.network, u32::from_le_bytes(*b"NT1\0"));
    assert_eq!(genesis.height, 0);

    history.install(Stage::MainTwo, 36).unwrap();
    let head = history.publish(Stage::MainTwo, 36).unwrap();
    let ancestor = history.read(Select::Height(17)).unwrap();
    drop(history);

    let reopened = History::reopen(&dir).unwrap();
    assert_eq!(reopened.read(Select::Head).unwrap(), head);
    assert_eq!(reopened.read(Select::Height(36)).unwrap(), head);
    assert_eq!(reopened.read(Select::At(head)).unwrap(), head);
    assert_eq!(reopened.read(Select::At(ancestor)).unwrap(), ancestor);
    assert_eq!(reopened.read(Select::At(genesis)).unwrap(), genesis);
}

#[cfg(unix)]
#[test]
fn replaces_the_selected_block_and_reports_missing_or_changed_bytes() {
    let tree = TempTree::new();
    let dir = tree.0.join("history");
    let history = History::create(&dir).unwrap();
    history.install(Stage::MainOne, 18).unwrap();
    let main = history.publish(Stage::MainOne, 18).unwrap();
    let common = history.read(Select::Height(17)).unwrap();

    let payload = fs::read_dir(dir.join("objects"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("EditPayload-")
        })
        .expect("main branch improvement payload");
    fs::remove_file(payload.path()).unwrap();
    assert!(matches!(
        history.read(Select::At(main)),
        Err(Failure::MissingData)
    ));
    assert_eq!(history.read(Select::At(common)).unwrap(), common);
    history.install(Stage::MainOne, 18).unwrap();

    assert!(matches!(
        history.publish(Stage::Retry, 18),
        Err(Failure::MissingData)
    ));
    assert_eq!(
        History::reopen(&dir).unwrap().read(Select::Head).unwrap(),
        main
    );

    history.install(Stage::Retry, 18).unwrap();
    let retry = history.publish(Stage::Retry, 18).unwrap();
    assert_eq!(main.height, retry.height);
    assert_ne!(main.block_id, retry.block_id);
    assert!(matches!(
        history.read(Select::At(main)),
        Err(Failure::WrongBranch)
    ));
    assert_eq!(history.read(Select::At(common)).unwrap(), common);

    let header = history.object_path("BlockHeader", retry.block_id);
    fs::remove_file(&header).unwrap();
    let reopened = History::reopen(&dir).unwrap();
    assert!(matches!(
        reopened.read(Select::Head),
        Err(Failure::MissingData)
    ));
    assert_eq!(reopened.read(Select::At(common)).unwrap(), common);

    fs::write(&header, b"changed").unwrap();
    assert!(matches!(
        reopened.read(Select::Head),
        Err(Failure::Unverified)
    ));
    reopened.install(Stage::Retry, 18).unwrap();
    assert_eq!(reopened.read(Select::Head).unwrap(), retry);
}

#[cfg(unix)]
#[test]
fn checked_prefix_requires_the_selected_block_body() {
    let tree = TempTree::new();
    let dir = tree.0.join("history");
    let history = History::create(&dir).unwrap();
    history.install(Stage::MainOne, 18).unwrap();
    let head = history.publish(Stage::MainOne, 18).unwrap();
    let ancestor = history.read(Select::Height(17)).unwrap();
    let header = fs::read(history.object_path("BlockHeader", head.block_id)).unwrap();
    let header = BlockHeader::decode_exact(&header).unwrap();
    let body = history.object_path("BlockBody", header.body_id);
    fs::remove_file(&body).unwrap();

    let reopened = History::reopen(&dir).unwrap();
    assert!(matches!(
        reopened.read(Select::Head),
        Err(Failure::MissingData)
    ));
    assert_eq!(reopened.read(Select::At(ancestor)).unwrap(), ancestor);
    assert!(matches!(
        reopened.publish(Stage::MainOne, 18),
        Err(Failure::MissingData)
    ));

    fs::write(body, b"damaged body").unwrap();
    assert!(matches!(
        reopened.read(Select::Head),
        Err(Failure::Unverified)
    ));
    reopened.install(Stage::MainOne, 18).unwrap();
    assert_eq!(reopened.read(Select::Head).unwrap(), head);
}

#[cfg(unix)]
#[test]
fn missing_ancestor_prevents_selecting_a_checked_head() {
    let tree = TempTree::new();
    let dir = tree.0.join("history");
    let history = History::create(&dir).unwrap();
    history.install(Stage::MainOne, 18).unwrap();
    let head = history.publish(Stage::MainOne, 18).unwrap();
    let predecessor = history.read(Select::Height(4)).unwrap();
    let ancestor = history.read(Select::Height(5)).unwrap();
    fs::remove_file(history.object_path("BlockHeader", ancestor.block_id)).unwrap();

    let reopened = History::reopen(&dir).unwrap();
    assert_eq!(reopened.read(Select::At(predecessor)).unwrap(), predecessor);
    assert!(matches!(
        reopened.read(Select::At(head)),
        Err(Failure::MissingData)
    ));
    assert!(matches!(
        reopened.publish(Stage::MainOne, 18),
        Err(Failure::MissingData)
    ));
    reopened.install(Stage::MainOne, 18).unwrap();
    assert_eq!(reopened.read(Select::Head).unwrap(), head);
}

#[test]
fn shipping_binary_contains_no_fixture_controls() {
    // Cargo supplies the normal binary, with the selected profile and cfg(test) off.
    let binary = env!("CARGO_BIN_EXE_nacre");
    let tree = TempTree::new();
    let probe = || {
        let mut command = Command::new(binary);
        command
            .env("NACRE_NT1_FIXTURE_CHILD", "listen")
            .env("NACRE_NT1_FIXTURE_ROOT", &tree.0)
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0);
        command
    };
    // Probe before scanning strings. An early flag handler could emit the
    // deterministic clock without going through the JSON option parser.
    let plain = probe().arg("--nt1-fixture-child").output().unwrap();
    assert_eq!(plain.status.code(), Some(1), "{plain:?}");
    assert!(plain.stdout.is_empty(), "{plain:?}");
    assert!(
        String::from_utf8_lossy(&plain.stderr).contains("Unknown command or invalid arguments."),
        "{plain:?}"
    );
    let json = probe()
        .args(["--json", "--nt1-fixture-child"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    assert!(json.stderr.is_empty(), "{json:?}");
    let reply: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(reply["error"]["code"], "invalid-argument");
    assert_eq!(fs::read_dir(&tree.0).unwrap().count(), 0);

    let bytes = fs::read(binary).unwrap();
    let contains = |text: &str| {
        bytes
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    };
    assert_eq!(
        contains("Local nacre-tiny fixture authentication completed."),
        cfg!(feature = "fixture-verifier")
    );
    let mut controls: BTreeSet<String> = [
        "NACRE_NT1_FIXTURE_CHILD",
        "NACRE_NT1_FIXTURE_ROOT",
        "NACRE_NT1_TEST_ACCOUNT_HOME",
        "--nt1-fixture-child",
        "NT1 fixture event ",
        "local::fixture_daemon::fixture_child",
        "fixture clock overflow",
        "nacre-nt1-fake-device",
        "NACRE_TEST_ALLOW_BIND_SKIP",
        // The Windows launch barrier and fixture inputs of the debug CLI build.
        "test-launch-cut",
        "test-launch-paused-",
        "test-launch-release-",
        "test-launch-pending",
        "test-launch-bootstrap",
        "test-launch-worker-timeout",
        // Test-only environment prefixes. Production reads none of them.
        "NACRE_TEST_",
        "NACRE_NT1_",
        "NACRE_C13_",
        "NACRE_C28_",
        "NACRE_STATE_",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let discovered = source_controls(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    assert!(
        discovered.contains("NACRE_NT1_TEST_ACCOUNT_HOME"),
        "the source scan found no known control: {discovered:?}"
    );
    println!(
        "Checking {} discovered source controls and {} fixed controls in {binary}",
        discovered.len(),
        controls.len()
    );
    controls.extend(discovered);
    let present: Vec<_> = controls
        .iter()
        .filter(|control| contains(control))
        .collect();
    assert!(
        present.is_empty(),
        "shipping binary contains test controls {present:?}"
    );
}

/// Environment names that only production code reads.
const PRODUCTION_ENVIRONMENT: &[&str] = &[
    "NACRE_HOME_ROUTER",
    "NACRE_OPENAI_PORT",
    "NACRE_STABLE_WAIT",
];

/// Every quoted `NACRE_*` name in the package source. A name read only by
/// tests or by test-cfg code must not be in the shipping executable.
fn source_controls(directory: &Path) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut pending: Vec<PathBuf> = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let source = fs::read_to_string(&path).unwrap();
            for (start, _) in source.match_indices("\"NACRE_") {
                let name: String = source[start + 1..]
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                    .collect();
                if !PRODUCTION_ENVIRONMENT.contains(&name.as_str()) {
                    found.insert(name);
                }
            }
        }
    }
    found
}

#[test]
fn fixture_guards_reject_non_test_and_release_builds() {
    let tree = TempTree::new();
    let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let probes = [
        (
            "tests/support/clock.rs",
            "NT1 fixture clock is test-only",
            false,
        ),
        (
            "tests/support/fixture.rs",
            "NT1 fixture history is test-only",
            false,
        ),
        (
            "tests/support/daemon.rs",
            "NT1 fixture daemon is test-only",
            false,
        ),
        (
            "src/local/private.rs",
            "the NT1 CLI account override requires the Cargo debug profile",
            true,
        ),
    ];
    for (path, reason, account_override) in probes {
        let path = package.join(path);
        let source = tree.0.join("probe.rs");
        fs::write(&source, format!("#[path = {path:?}] mod protected;\n")).unwrap();
        let mut command = Command::new(&rustc);
        command
            .current_dir(package)
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--emit=metadata",
                "-C",
                "opt-level=3",
            ])
            .arg("--out-dir")
            .arg(&tree.0);
        if account_override {
            // Cargo sets the debug-profile cfg only for the dev profile.
            // Custom release profiles can still enable debug assertions.
            command.args(["--cfg", "nacre_nt1_cli_test", "-C", "debug-assertions=yes"]);
        }
        let output = command.arg(&source).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr
                    .lines()
                    .any(|line| line == format!("error: {reason}")),
            "{} did not report its guard: {stderr}",
            path.display()
        );
    }
}
