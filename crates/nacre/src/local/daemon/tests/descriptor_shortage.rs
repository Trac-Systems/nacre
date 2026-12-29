use std::{
    path::{Path, PathBuf},
    process::Command,
    thread,
};

use nacre_codec::Decode;

use super::*;

fn descriptor_envelope() -> serde_json::Value {
    json!({"ok":false,"error":{"code":"limit-exceeded","message":DESCRIPTOR_MESSAGE,
          "hint":DESCRIPTOR_HINT,"deadline":null}})
}

fn missing_envelope() -> serde_json::Value {
    json!({"ok":false,"error":{"code":"missing-data","message":"Required data is missing.",
          "hint":"","deadline":null}})
}

fn settled_job(data: &Path, reply: &serde_json::Value) -> (i64, serde_json::Value) {
    assert_eq!(reply["isError"], false, "{reply}");
    let id = reply["structuredContent"]["data"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected published Job: {reply}"));
    let record = data.join("launch-jobs").join(id).with_extension("json");
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        if let Some(code) = saved["exit"]["code"].as_i64() {
            assert_eq!(saved["exit"]["signal"], serde_json::Value::Null);
            let status = fs::read(record.with_extension("status")).unwrap();
            return (code, serde_json::from_slice(&status).unwrap());
        }
        assert!(
            Instant::now() < deadline,
            "Job {id} did not settle: {saved}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn launch_fixture(stage: &str, populated: bool) -> (TempTree, Launcher) {
    let (tree, launcher) = fixture();
    let data = launcher.data_path();
    if populated {
        copy_tokenizer(data);
        if stage != "missing-publisher" {
            copy_node_catalog(data);
        }
    }
    let config = launcher.config();
    private::replace(
        config,
        "mcp-launch.json",
        json!({"version":1,"principal":"assistant","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    if stage != "legacy-grants" && stage != "legacy-memory" {
        let genesis =
            nacre_rules::Genesis::decode_exact(&fs::read(data.join("genesis.nbe")).unwrap())
                .unwrap();
        private::replace(
            config,
            "mcp.json",
            json!({"version":1,"principal":"assistant","network":genesis.network.id(),"fork":0})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    }
    if stage == "obligations-record" {
        Obligations::write_startup_fixture_record(launcher.root(RootKind::Data).unwrap());
    }
    if !populated || stage == "missing-genesis" {
        fs::remove_file(data.join("genesis.nbe")).unwrap();
    }
    fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();
    (tree, launcher)
}

fn launch_command(cli: &Path, tree: &TempTree, data: &Path, step: &str, free: usize) -> Command {
    let mut command = Command::new(cli);
    command
        .env_clear()
        .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
        .env("NACRE_NT1_TEST_STARTUP_STEP", format!("{step}:{free}"))
        .arg("--data")
        .arg(data);
    command
}

#[cfg(target_os = "macos")]
pub(super) fn descriptor_child(test: &str, marker: &str) -> bool {
    if std::env::var_os(marker).is_some() {
        return true;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(marker, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{stdout}");
    false
}

fn reset_startup_stage(data: &Path, stage: &str) {
    let directories: &[&str] = match stage {
        "publisher" => &["chain", "exam", "model", "upgrades"],
        "obligations-publish-key" => &["obligations"],
        _ => &[],
    };
    for directory in directories {
        match fs::remove_dir_all(data.join(directory)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => panic!("restore stage {stage}: {error}"),
        }
    }
}

#[test]
#[ignore = "requires NACRE_TEST_SIDECAR_CLI with the paired first-reader fixture"]
fn first_sidecar_reader_errors_reach_human_json_and_mcp() {
    let cli = PathBuf::from(
        std::env::var_os("NACRE_TEST_SIDECAR_CLI").expect("paired sidecar fixture CLI"),
    );
    let (tree, launcher) = launch_fixture("sidecar-reader", true);
    let data = launcher.data_path();
    let descriptor = descriptor_envelope();
    let missing = missing_envelope();
    let permission = json!({"ok":false,"error":{"code":"permission-denied",
          "message":"Permission denied.","hint":"Check host file access and permissions.",
          "deadline":null}});
    for (stage, free, errno, expected) in [
        ("sidecar-reader", 0, Some(24), Some(&descriptor)),
        ("sidecar-reader", 1, None, None),
        ("sidecar-reader", 2, None, None),
        ("sidecar-reader-enfile", 0, Some(23), Some(&descriptor)),
        ("sidecar-reader-denied", 0, Some(13), Some(&permission)),
        ("sidecar-reader-missing", 0, Some(2), Some(&missing)),
    ] {
        fs::write(
            data.join(".test-startup-descriptors"),
            format!("{stage} {free}\n"),
        )
        .unwrap();
        let command = || {
            let mut command = Command::new(&cli);
            command
                .env_clear()
                .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
                .arg("--data")
                .arg(data);
            command
        };
        let log = data.join("sidecar/startup.log");
        let port = data.join("api.port");
        let reader = data.join(".test-reader-errno");
        let check_publication = || {
            assert_eq!(fs::read_to_string(&reader).unwrap(), format!("{errno:?}"));
            fs::remove_file(&reader).unwrap();
            if expected.is_some() {
                assert!(!log.exists(), "{stage} free={free}");
                assert!(!port.exists(), "{stage} free={free}");
            } else {
                assert_eq!(fs::read_to_string(&log).unwrap(), "Home router mode: off\n");
                fs::remove_file(&log).unwrap();
                fs::remove_file(&port).unwrap();
            }
        };
        for json_output in [false, true] {
            let mut command = command();
            if json_output {
                command.arg("--json");
            }
            let output = command.args(["node", "start"]).output().unwrap();
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            let stderr = std::str::from_utf8(&output.stderr).unwrap();
            assert_eq!(
                output.status.code(),
                Some(if expected.is_some() { 3 } else { 0 }),
                "{stage} free={free} json={json_output}: {output:?}"
            );
            if let Some(expected) = expected {
                assert!(!stdout.contains("Listening on"));
                assert!(!stderr.contains("Listening on"));
                assert!(!stderr.contains("Transport unavailable"));
                if json_output {
                    assert_eq!(
                        &serde_json::from_str::<serde_json::Value>(stdout).unwrap(),
                        expected
                    );
                } else {
                    let error = &expected["error"];
                    let message = error["message"].as_str().unwrap();
                    let hint = error["hint"].as_str().unwrap();
                    let human = format!("{message}\n{hint}\n");
                    assert_eq!(stderr, human);
                    assert!(stdout.is_empty());
                }
            } else if json_output {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(stdout).unwrap()["ok"],
                    true
                );
                assert!(stderr.contains("Home router mode: off"));
            } else {
                assert!(stdout.contains("Home router mode: off"), "{stdout}");
                assert!(stdout.contains("Listening on"), "{stdout}");
            }
            check_publication();
        }
        let mut session = startup_mcp::Session::open(command(), "sidecar-reader-descriptors");
        let reply = session.call("nacre_node_start", "{}");
        session.close();
        let (code, status) = settled_job(data, &reply);
        if let Some(expected) = expected {
            assert_eq!((code, &status), (3, expected), "{stage} free={free}");
            assert!(!status.to_string().contains("Listening on"));
        } else {
            assert_eq!((code, &status["ok"]), (0, &json!(true)), "{status}");
        }
        check_publication();
        println!("{stage} free={free} errno={errno:?} human/JSON/MCP worker exit={code}");
    }
}

#[test]
#[ignore = "builds a dedicated CLI with descriptor pressure at individual acquisitions"]
fn startup_errors_reach_human_json_and_mcp() {
    let install = TempTree::new();
    let cli = std::env::var_os("NACRE_TEST_STARTUP_CLI").map_or_else(
        || startup_cargo::build_cli(&install.0.join("target")),
        PathBuf::from,
    );
    let descriptor = descriptor_envelope();
    for stage in [
        "definition-genesis",
        "definition-parameters",
        "definition-objects",
        "definition-pool",
        "definition-guards",
        "publisher",
        "pager-random",
        "obligations-dir",
        "obligations-scan",
        "obligations-key",
        "obligations-publish-key",
        "obligations-record",
        "jobs-random",
        "score-coverage",
        "missing-genesis",
        "missing-publisher",
    ] {
        let (tree, launcher) = launch_fixture(stage, true);
        let data = launcher.data_path();
        for free in [0, 1, 2] {
            let expected = if stage.starts_with("missing-") {
                Some(missing_envelope())
            } else {
                (free == 0).then(|| descriptor.clone())
            };
            for json_output in [false, true] {
                reset_startup_stage(data, stage);
                let mut command = launch_command(&cli, &tree, data, stage, free);
                if json_output {
                    command.arg("--json");
                }
                let output = command.args(["node", "start"]).output().unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(if expected.is_some() { 3 } else { 0 }),
                    "{stage} free={free} json={json_output}: {output:?}"
                );
                if let Some(expected) = &expected {
                    if json_output {
                        assert_eq!(
                            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
                            *expected,
                            "{stage} free={free}"
                        );
                    } else {
                        let error = &expected["error"];
                        let human = format!(
                            "{}\n{}\n",
                            error["message"].as_str().unwrap(),
                            error["hint"].as_str().unwrap()
                        );
                        assert_eq!(output.stderr, human.as_bytes(), "{stage} free={free}");
                        assert!(output.stdout.is_empty());
                    }
                } else {
                    let document = serde_json::from_slice::<serde_json::Value>(&output.stdout)
                        .unwrap_or_else(|error| panic!("{stage} free={free}: {error}: {output:?}"));
                    assert_eq!(document["ok"], true, "{stage} free={free}: {document}");
                }
                assert!(!data.join("api.port").exists(), "{stage} free={free}");
                assert!(
                    !data.join("sidecar/startup.log").exists(),
                    "{stage} free={free}"
                );
            }
            reset_startup_stage(data, stage);
            let mut session = startup_mcp::Session::open(
                launch_command(&cli, &tree, data, stage, free),
                "startup-descriptors",
            );
            let reply = session.call("nacre_node_start", "{}");
            session.close();
            let (code, status) = settled_job(data, &reply);
            if let Some(expected) = &expected {
                assert_eq!((code, &status), (3, expected), "{stage} free={free}");
            } else {
                assert_eq!(
                    (code, &status["ok"]),
                    (0, &json!(true)),
                    "{stage} free={free}: {status}"
                );
            }
            if stage == "jobs-random" {
                assert!(data.join("local-objects/job-records").is_dir());
            }
            assert!(!data.join("api.port").exists(), "{stage} free={free}");
            assert!(
                !data.join("sidecar/startup.log").exists(),
                "{stage} free={free}"
            );
            println!("{stage} free={free} human/JSON/MCP worker exit={code}");
        }
    }
}

#[test]
#[ignore = "builds a dedicated CLI with descriptor pressure in the MCP launch path"]
fn mcp_admission_and_observer_keep_the_error_or_published_job() {
    let install = TempTree::new();
    let cli = std::env::var_os("NACRE_TEST_STARTUP_CLI").map_or_else(
        || startup_cargo::build_cli(&install.0.join("target")),
        PathBuf::from,
    );
    let permission = json!({"ok":false,"error":{"code":"permission-denied","message":"Permission denied.",
          "hint":"Use a handle approved for this operation.","deadline":null}});
    let descriptor = descriptor_envelope();
    for (stage, required) in [
        ("legacy-grants", 1),
        ("legacy-memory", 1),
        ("observer-random", 1),
        ("observer-permission", 1),
        ("observer-path", 2),
        ("after-acknowledgment", 2),
    ] {
        for free in [required - 1, required, required + 1] {
            let (tree, launcher) = launch_fixture(stage, false);
            let data = launcher.data_path();
            let mut session = startup_mcp::Session::open(
                launch_command(&cli, &tree, data, stage, free),
                "mcp-launch-descriptors",
            );
            let reply = session.call("nacre_node_start", "{}");
            session.close();
            let expected = if free < required && stage != "after-acknowledgment" {
                Some(&descriptor)
            } else if stage == "observer-permission" {
                Some(&permission)
            } else {
                None
            };
            if let Some(expected) = expected {
                assert_eq!(reply["isError"], true, "{stage} free={free}: {reply}");
                assert_eq!(reply["structuredContent"], *expected, "{stage} free={free}");
                if stage.starts_with("legacy-") {
                    assert!(!data.join("launch-jobs").exists());
                } else {
                    assert!(
                        fs::read_dir(data.join("launch-jobs"))
                            .unwrap()
                            .all(|entry| entry
                                .unwrap()
                                .path()
                                .extension()
                                .is_none_or(|ext| ext != "json")),
                        "{stage} free={free}: an unacknowledged Job record was retained"
                    );
                }
                println!(
                    "{stage} free={free} MCP request {}",
                    expected["error"]["code"]
                );
            } else {
                let (code, status) = settled_job(data, &reply);
                assert_eq!(
                    (code, status),
                    (3, missing_envelope()),
                    "{stage} free={free}"
                );
                println!("{stage} free={free} MCP published Job exit={code}");
            }
        }
    }
}

#[test]
#[cfg(target_os = "macos")]
fn publisher_stream_and_limited_fetch_keep_the_os_error() {
    use nacre_exam::{CatalogReadBudget, CatalogSource, ObjectKey, ObjectKind};
    use std::io::Read;

    if !descriptor_child(
        "local::daemon::tests::descriptor_shortage::publisher_stream_and_limited_fetch_keep_the_os_error",
        "NACRE_TEST_PUBLISHER_DESCRIPTOR_CHILD",
    ) {
        return;
    }

    struct Meter {
        remaining: usize,
        reserved: Option<usize>,
    }

    impl Meter {
        fn new(remaining: usize) -> Self {
            Self {
                remaining,
                reserved: None,
            }
        }

        fn check(&self, remaining: usize) {
            assert_eq!(self.reserved, None);
            assert_eq!(self.remaining, remaining);
        }
    }

    impl CatalogReadBudget for Meter {
        fn settle(&mut self, reserved: usize, consumed: usize) {
            assert_eq!(self.reserved.take(), Some(reserved));
            self.remaining += reserved
                .checked_sub(consumed)
                .expect("consumed beyond reservation");
        }

        fn limit(&mut self, max: usize) -> nacre_exam::Result<usize> {
            assert_eq!(self.reserved, None);
            Ok(max.min(self.remaining))
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            assert_eq!(self.reserved, None);
            self.remaining = self
                .remaining
                .checked_sub(bytes)
                .ok_or_else(|| self.exhausted())?;
            self.reserved = Some(bytes);
            Ok(())
        }

        fn exhausted(&mut self) -> nacre_exam::Error {
            nacre_exam::Error::Limit("test read allowance")
        }
    }

    let (_tree, launcher) = fixture();
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, _, mut source, _) = local_definition(data).unwrap();
    let key = ObjectKey::new(ObjectKind::Pool, bundle.genesis.pool);
    let path = launcher
        .data_path()
        .join("objects")
        .join(blake3::Hash::from_bytes(key.id).to_hex().as_str());
    let bytes = fs::read(&path).unwrap();
    let len = bytes.len();
    for stream in [false, true] {
        for free in [0, 1, 2] {
            let mut meter = Meter::new(len);
            let result = {
                let _pressure = descriptor_fixture::hold_descriptors(data.launcher_dir(), free);
                if stream {
                    source.open_metered(key, len, &mut meter).map(|copy| {
                        copy.map(|mut copy| {
                            let mut raw = Vec::new();
                            copy.reader.read_to_end(&mut raw).unwrap();
                            assert_eq!(raw.len(), copy.length);
                            raw
                        })
                    })
                } else {
                    source.fetch_metered(key, len + 1, &mut meter)
                }
            };
            if free == 0 {
                let error = result.unwrap_err();
                assert!(matches!(
                    error,
                    nacre_exam::Error::Text(nacre_text::Error::Io(ref io))
                        if io.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error())
                ));
                assert_eq!(
                    startup_failure(error.into()).details(),
                    (3, Code::LimitExceeded, DESCRIPTOR_MESSAGE, DESCRIPTOR_HINT),
                );
                meter.check(len);
            } else {
                assert_eq!(result.unwrap().as_deref(), Some(bytes.as_slice()));
                meter.check(0);
            }
            println!("publisher stream={stream} free={free} fits={}", free > 0);
        }
    }
    let missing = ObjectKey::new(ObjectKind::Pool, [0; 32]);
    let capacity = key.kind.max_bytes();
    let mut meter = Meter::new(capacity);
    assert!(
        source
            .fetch_metered(missing, capacity, &mut meter)
            .unwrap()
            .is_none()
    );
    assert!(
        source
            .open_metered(missing, capacity, &mut meter)
            .unwrap()
            .is_none()
    );
    meter.check(capacity);

    let mut meter = Meter::new(len);
    drop(source.open_metered(key, len, &mut meter).unwrap().unwrap());
    meter.check(len);
    let mut prefix = [0];
    {
        let mut copy = source.open_metered(key, len, &mut meter).unwrap().unwrap();
        copy.reader.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, bytes[..1]);
    }
    meter.check(len - 1);

    // Shorten the actual file after the reservation. The failed read still
    // consumes the prefix it obtained and returns the rest of the allowance.
    let mut meter = Meter::new(len);
    {
        let mut copy = source.open_metered(key, len, &mut meter).unwrap().unwrap();
        copy.reader.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, bytes[..1]);
        fs::write(&path, &bytes[..1]).unwrap();
        assert_eq!(
            copy.reader.read_exact(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    meter.check(len - 1);
    fs::write(&path, &bytes).unwrap();
    let mut retry = Meter::new(len);
    assert_eq!(
        source.fetch_metered(key, len, &mut retry).unwrap(),
        Some(bytes)
    );
    retry.check(0);
}
