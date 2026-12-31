use std::fs;

use nacre_order::node::{Select, capacity::Fit};
use serde_json::json;
use tokio::net::UnixStream;

use super::*;
use crate::local::{
    admit::{Attempt, Caller},
    auth::{Client, Invoker},
    branch::at_value,
    codec::OperationCodec,
    connection,
    fixture_daemon::fixture::{TempTree, copy_node_catalog, copy_tokenizer, write_node_definition},
    roots::Root,
};

const DESCRIPTOR_MESSAGE: &str = "The local node has too few free file descriptors.";
const DESCRIPTOR_HINT: &str = "Close unused files or raise the open file limit, then retry.";

#[path = "../../../tests/support/cargo.rs"]
mod startup_cargo;
#[path = "../../../tests/support/mcp.rs"]
mod startup_mcp;

mod harness;
use harness::request;
pub(in crate::local) use harness::{daemon as reopen_daemon, descriptor_budget_fixture, fixture};

pub(in crate::local) mod activation;
#[cfg(unix)]
mod agent_reads;
mod audits;
mod chain_history;
pub(in crate::local) mod checker_choice;
pub(in crate::local) mod claim_edges;
pub(in crate::local) mod compute;
mod descriptor_shortage;
pub(in crate::local) mod hub_limits;
mod measurement;
pub(in crate::local) mod prepared_plan;
#[path = "tests/retention.rs"]
mod retention;
pub(in crate::local) mod service_offline;
pub(in crate::local) mod signal_window;
pub(in crate::local) mod tab_settlement;
#[path = "tests/upgrades.rs"]
mod upgrades;

#[test]
fn cancelled_follow_job_survives_domain_changes() {
    let tree = TempTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let net = Net::new(4, 0).unwrap();
    let fork = Net::new(4, 1).unwrap();
    let genesis = [1; 32];
    let id = [2; 32];
    let reopen = |net, genesis| {
        let mut follow = Follow::open(&data, &tree.0, genesis).unwrap();
        follow.load(net).unwrap();
        follow
    };

    let mut follow = reopen(net, genesis);
    assert!(!follow.has_job(net));
    follow.start("operator", net, id).unwrap();
    assert_eq!(follow.cancel("operator", net, id), Some(Ok(true)));
    let path = tree.0.join("follow/job.json");
    let cancelled = fs::read(&path).unwrap();

    for (other_net, other_genesis) in [(fork, genesis), (net, [3; 32])] {
        let mut other = reopen(other_net, other_genesis);
        assert!(!other.has_job(other_net));
        other.start("operator", other_net, [4; 32]).unwrap();

        let mut returned = reopen(net, genesis);
        assert!(returned.has_job(net));
        assert_eq!(returned.cancel("operator", net, id), Some(Ok(false)));
        assert_eq!(fs::read(&path).unwrap(), cancelled);
    }

    let mut legacy: serde_json::Value = serde_json::from_slice(&cancelled).unwrap();
    legacy.as_object_mut().unwrap().remove("genesis");
    let legacy = serde_json::to_vec(&legacy).unwrap();
    private::replace_durable(&data.follow().unwrap(), "job.json", &legacy).unwrap();
    let mut returned = reopen(net, genesis);
    assert!(returned.has_job(net));
    assert_eq!(returned.cancel("operator", net, id), Some(Ok(false)));
    assert_eq!(fs::read(&path).unwrap(), legacy);
}

#[test]
fn home_router_sets_the_embeddable_transport_option() {
    let runtime = Path::new("runtime");
    let data = Path::new("data");
    for (fields, enabled) in [
        (object([]), false),
        (object([("home_router", Value::Bool(false))]), false),
        (object([("home_router", Value::Bool(true))]), true),
    ] {
        let config = Options::from_fields(&fields)
            .unwrap()
            .sidecar_config(runtime, data);
        assert_eq!(config.home_router, enabled);
    }
    assert!(matches!(
        Options::from_fields(&object([
            ("home_router", Value::Bool(true)),
            ("relay", Value::Bool(true)),
        ])),
        Err(Code::Unsupported)
    ));
}

#[test]
fn sidecar_mode_and_domain_routes() {
    let (_tree, launcher) = fixture();
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, ..) = local_definition(data).unwrap();
    let genesis = bundle.genesis.hash();
    let at = At {
        network: bundle.genesis.network.id(),
        fork: 0,
        height: 0,
        block_id: genesis,
    };
    for enabled in [false, true] {
        let options =
            Options::from_fields(&object([("home_router", Value::Bool(enabled))])).unwrap();
        let mut config = options.sidecar_config(Path::new("missing-bundle"), launcher.data_path());
        config
            .domains
            .push(checked_domain(at, genesis, nacre_p2p::DataProtocol::Origin, &[]).unwrap());
        assert_eq!(config.home_router, enabled);
        assert_eq!(config.domains.len(), 1);
        let domain = &config.domains[0];
        assert_eq!(domain.route.genesis, genesis);
        assert_eq!(domain.route.net.network, at.network);
        assert_eq!(domain.route.net.fork, 0);
        assert_eq!(domain.split, None);

        let (child, missing) = start_sidecar(data, None).unwrap();
        assert!(child.is_none());
        assert_eq!(
            missing.text(),
            "Transport unavailable (sidecar bundle missing)."
        );
        let log = launcher.data_path().join("sidecar/startup.log");
        assert_eq!(fs::read_to_string(&log).unwrap().trim(), missing.text());

        let (child, failed) = start_sidecar(data, Some(config)).unwrap();
        assert!(child.is_none());
        assert_eq!(
            failed.text(),
            "Transport unavailable (sidecar startup failed)."
        );
        assert_eq!(fs::read_to_string(log).unwrap().trim(), failed.text());
        println!(
            "requested={enabled} domains=1 missing={} failed={}",
            missing.text(),
            failed.text()
        );
    }

    let mut digest = [9; 32];
    digest[..4].copy_from_slice(&12u32.to_le_bytes());
    let splits = [Rejection {
        activation: 3,
        parent: [1; 32],
        proposal: [2; 32],
        artifact: None,
        digest,
    }];
    assert_eq!(
        checked_domain(at, genesis, nacre_p2p::DataProtocol::Origin, &splits)
            .unwrap()
            .split,
        None
    );
    let replay = replay_domain(at, genesis, nacre_p2p::DataProtocol::Origin, &splits).unwrap();
    assert_eq!(replay.route.net.fork, 12);
    assert_eq!(replay.split, Some(digest));
    let at = At {
        height: 3,
        fork: 12,
        ..at
    };
    assert_eq!(
        checked_domain(at, genesis, nacre_p2p::DataProtocol::Origin, &splits)
            .unwrap()
            .split,
        Some(digest)
    );
    assert!(matches!(
        checked_domain(
            At { fork: 13, ..at },
            genesis,
            nacre_p2p::DataProtocol::Origin,
            &splits
        ),
        Err(Failure::Interface(Code::Unverified))
    ));
}

#[test]
fn sidecar_socket_path_limit() {
    let options = Options::from_fields(&object([])).unwrap();
    let tree = TempTree::new();
    let root = tree.0.canonicalize().unwrap();
    let first = root.as_os_str().len() + 2;
    let data = |len| root.join("x".repeat(len - first + 1));
    let config = |path: &Path| options.sidecar_config(Path::new("runtime"), path);
    let end = size_of::<nix::libc::sockaddr_un>() + 1;
    let limit = (first..=end)
        .find(|&n| config(&data(n)).check_socket_path().is_err())
        .expect("sidecar socket path exceeded the native address width")
        - 1;
    for n in [limit - 1, limit, limit + 1] {
        let path = data(n);
        fs::create_dir(&path).unwrap();
        assert_eq!(path.canonicalize().unwrap(), path);
        let config = config(&path);
        assert!(!config.home_router);
        assert!(check_socket_paths(&path, None).is_ok());
        let installed = check_socket_paths(&path, Some(&config));
        if n <= limit {
            assert!(installed.is_ok());
        } else {
            assert!(matches!(
                installed,
                Err(Failure::StatusRead {
                    code: Code::InvalidArgument,
                    message: "The sidecar socket path is too long.",
                    ..
                })
            ));
        }
        println!(
            "data bytes={n} api=true sidecar={} preflight={}",
            n <= limit,
            installed.is_ok()
        );
    }
    let api_limit = (limit..=end)
        .find(|&n| check_socket_paths(&data(n), None).is_err())
        .expect("API socket path exceeded the native address width")
        - 1;
    for n in [api_limit - 1, api_limit, api_limit + 1] {
        let result = check_socket_paths(&data(n), None);
        assert_eq!(result.is_ok(), n <= api_limit);
        if n > api_limit {
            assert!(matches!(
                result,
                Err(Failure::StatusRead {
                    code: Code::InvalidArgument,
                    message: "The local API socket path is too long.",
                    ..
                })
            ));
        }
        println!("data bytes={n} api preflight={}", result.is_ok());
    }
}

#[test]
#[ignore = "requires local TCP, UDP and Unix socket binds and the prepared Bare runtime"]
fn cli_and_authorized_mcp_report_transport_startup() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{
        net::{TcpListener, UdpSocket},
        os::unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
        process::{Child, Command, Stdio},
    };

    struct Kill(Pid);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = kill_process(self.0, Signal::KILL);
        }
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_for_file(path: &Path, complete: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let text = fs::read_to_string(path).unwrap_or_default();
            if complete(&text) {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "startup output at {path:?}: {text}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let install = TempTree::new();
    for (name, result) in [
        (
            "Unix",
            UnixListener::bind(install.0.join("probe.sock")).map(drop),
        ),
        ("TCP", TcpListener::bind(("127.0.0.1", 0)).map(drop)),
        ("UDP", UdpSocket::bind(("127.0.0.1", 0)).map(drop)),
    ] {
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::PermissionDenied
                && std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").is_some_and(|value| value == "1")
            {
                eprintln!(
                    "bind skipped: cli_and_authorized_mcp_report_transport_startup: {name}: {error}"
                );
                return;
            }
            panic!("local {name} bind: {error}");
        }
    }

    let cli = install.0.join("nacre");
    fs::copy(startup_cargo::build_cli(&install.0.join("target")), &cli).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar");
    let bare = std::env::var_os("NACRE_TEST_BARE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| source.join("node_modules/bare-runtime-darwin-arm64/bin/bare"));
    let testnet_output = install.0.join("bootstrap");
    let _testnet = ChildGuard(
        Command::new(&bare)
            .arg(source.join("test/testnet.js"))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(fs::File::create(&testnet_output).unwrap())
            .spawn()
            .unwrap(),
    );
    let bootstrap = wait_for_file(&testnet_output, |text| text.ends_with('\n'));
    let bootstrap = bootstrap.trim();
    assert!(!bootstrap.is_empty());
    for address in bootstrap.split(',') {
        let address: std::net::SocketAddrV4 = address.parse().unwrap();
        assert_eq!(*address.ip(), std::net::Ipv4Addr::LOCALHOST);
    }
    let runtime = install.0.join("sidecar");
    fs::create_dir(&runtime).unwrap();
    symlink(source.join("main.js"), runtime.join("main.js")).unwrap();
    symlink(bare.canonicalize().unwrap(), runtime.join("real-bare")).unwrap();
    let shim = runtime.join("bare");
    fs::write(
        &shim,
        format!(
            r#"#!/bin/sh
export NACRE_SIDECAR_BOOTSTRAP='{bootstrap}' NACRE_SIDECAR_LOCAL_ONLY=1
printf '%s\n' "$NACRE_SIDECAR_DOMAINS_0" > "$NACRE_SIDECAR_DATA_DIR/test-domain"
exec "${{0%/*}}/real-bare" "$@"
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();

    for (mcp, mode, installed) in [
        (false, "on", true),
        (true, "on", true),
        (false, "off", true),
        (true, "off", true),
        (false, "off", false),
        (true, "off", false),
    ] {
        if !installed && runtime.exists() {
            fs::rename(&runtime, install.0.join("sidecar-disabled")).unwrap();
        }
        let (tree, launcher) = fixture();
        let data = launcher.data_path();
        copy_tokenizer(data);
        copy_node_catalog(data);
        private::replace(
            launcher.config(),
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":data})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();
        let mut command = Command::new(&cli);
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
            .arg("--data")
            .arg(data);
        let expected = if installed {
            format!("Home router mode: {mode}")
        } else {
            "Transport unavailable (sidecar bundle missing).".to_owned()
        };
        let _worker;
        let _cli;
        if mcp {
            let mut session = startup_mcp::Session::open(command, "transport-startup");
            let job = session.call(
                "nacre_node_start",
                &json!({"home_router": mode == "on"}).to_string(),
            );
            let job = &job["structuredContent"];
            assert_eq!(job["ok"], true, "{job}");
            let id = job["data"]["job_id"].as_str().unwrap();
            let job = data.join("launch-jobs").join(id);
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(job.with_extension("json")).unwrap()).unwrap();
            _worker = Kill(
                Pid::from_raw(i32::try_from(record["pid"].as_u64().unwrap()).unwrap()).unwrap(),
            );
            session.close();
            let text = wait_for_file(&job.with_extension("status"), |text| text.ends_with('\n'));
            let status = OperationCodec::new("node/status")
                .unwrap()
                .decode_response(text.trim().as_bytes())
                .unwrap();
            assert_eq!(status.get("ok"), Some(&Value::Bool(true)), "{text}");
        } else {
            let output = tree.0.join("startup");
            _cli = ChildGuard(
                command
                    .args([
                        "node",
                        "start",
                        if mode == "on" {
                            "--home-router"
                        } else {
                            "--home-router=false"
                        },
                    ])
                    .stdout(fs::File::create(&output).unwrap())
                    .spawn()
                    .unwrap(),
            );
            let text = wait_for_file(&output, |text| text.contains("Listening on 127.0.0.1:"));
            assert!(text.lines().any(|line| line == expected), "{text}");
        }
        assert_eq!(
            fs::read_to_string(data.join("sidecar/startup.log"))
                .unwrap()
                .trim(),
            expected
        );
        if installed {
            let (bundle, ..) = local_definition(launcher.root(RootKind::Data).unwrap()).unwrap();
            let route = Route {
                net: nacre_p2p::Net {
                    network: bundle.genesis.network.id(),
                    fork: 0,
                },
                genesis: bundle.genesis.hash(),
            };
            let packet = fs::read_to_string(data.join("sidecar/test-domain")).unwrap();
            // The serving owner's capabilities.
            let hello = Hello {
                protocol: nacre_p2p::DataProtocol::Origin,
                route,
                split: None,
                kinds: nacre_codec::List::new(crate::local::serve::KINDS.to_vec()).unwrap(),
            };
            let packet_bytes = nacre_p2p::Control::Hello(hello)
                .encode_packet(route)
                .unwrap();
            // The supervisor's first domain variable: the domain count and
            // each packet behind its length, both u16 LE.
            let mut payload = 1u16.to_le_bytes().to_vec();
            payload.extend((packet_bytes.len() as u16).to_le_bytes());
            payload.extend(packet_bytes);
            let expected: String = payload.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(packet.trim(), expected, "one checked branch domain");
        }
        println!("mcp={mcp} installed={installed} {expected}");
    }
}

#[test]
#[ignore = "requires local TCP and Unix socket binds for the foreground CLI"]
fn mcp_tracks_node_start_job_across_daemon_reopen() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{
        net::TcpListener,
        os::unix::net::UnixListener,
        process::{Child, Command},
    };

    struct Worker(Pid);
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = kill_process(self.0, Signal::KILL);
        }
    }

    struct Foreground(Child);
    impl Drop for Foreground {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait(id: &str, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for launch {id}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let install = TempTree::new();
    for (listener, result) in [
        ("TCP", TcpListener::bind(("127.0.0.1", 0)).map(drop)),
        (
            "Unix",
            UnixListener::bind(install.0.join("probe.sock")).map(drop),
        ),
    ] {
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::PermissionDenied
                && std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").is_some_and(|value| value == "1")
            {
                eprintln!(
                    "bind skipped: mcp_tracks_node_start_job_across_daemon_reopen: {listener}: {error}"
                );
                return;
            }
            panic!("local {listener} bind: {error}");
        }
    }
    let cli = startup_cargo::build_cli(&install.0.join("target"));
    let (tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_tokenizer(data);
    copy_node_catalog(data);
    let definition = local_definition(launcher.root(RootKind::Data).unwrap())
        .unwrap()
        .0;
    for (name, policy) in [
        (
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":data}),
        ),
        (
            "grants.json",
            json!({"version":1,"grants":[{
                "client":"mcp","principal":"assistant","network":definition.genesis.network.id(),
                "fork":0,"operations":["jobs/list","jobs/status"]
            }]}),
        ),
    ] {
        private::replace(launcher.config(), name, policy.to_string().as_bytes()).unwrap();
    }
    fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();
    let command = || {
        let mut command = Command::new(&cli);
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
            .arg("--data")
            .arg(data);
        command
    };
    let mut mcp = startup_mcp::Session::open(command(), "launch-job");
    let started = &mcp.call("nacre_node_start", "{}")["structuredContent"];
    assert_eq!(started["ok"], true, "{started}");
    let id = started["data"]["job_id"].as_str().unwrap();
    let record_path = data.join("launch-jobs").join(format!("{id}.json"));
    let record =
        || serde_json::from_slice::<serde_json::Value>(&fs::read(&record_path).unwrap()).unwrap();
    let worker =
        Worker(Pid::from_raw(i32::try_from(record()["pid"].as_u64().unwrap()).unwrap()).unwrap());
    let status_path = data.join("launch-jobs").join(format!("{id}.status"));
    wait(id, || fs::metadata(&status_path).unwrap().len() > 0);
    let input = json!({"job_id":id}).to_string();
    let check = |mcp: &mut startup_mcp::Session, state| {
        let envelope = &mcp.call("nacre_jobs_status", &input)["structuredContent"];
        assert_eq!(envelope["ok"], true, "{envelope}");
        assert_eq!(envelope["data"]["job_id"], id);
        assert_eq!(envelope["data"]["state"], state);
        let page = &mcp.call("nacre_jobs_list", "{}")["structuredContent"];
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["data"]["items"], json!([envelope["data"]]));
    };
    check(&mut mcp, "running");
    drop(worker);
    wait(id, || !record()["exit"].is_null());

    let output = tree.0.join("reopened.stdout");
    let _daemon = Foreground(
        command()
            .args(["node", "start"])
            .stdout(fs::File::create(&output).unwrap())
            .spawn()
            .unwrap(),
    );
    wait(id, || {
        fs::read_to_string(&output)
            .unwrap_or_default()
            .contains("Listening on 127.0.0.1:")
    });
    check(&mut mcp, "failed");
    mcp.close();
}

#[test]
#[ignore = "requires local TCP and Unix socket binds for the foreground CLI"]
fn descriptor_exhaustion_is_reported_by_cli_and_settled_worker() {
    use std::{process::Command, thread};

    if std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").as_deref() == Some("1".as_ref())
        && let Err(error) = std::net::TcpListener::bind(("127.0.0.1", 0))
        && error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
    {
        eprintln!(
            "bind skipped: descriptor_exhaustion_is_reported_by_cli_and_settled_worker: TCP: {error}"
        );
        return;
    }

    let install = TempTree::new();
    let cli = install.0.join("nacre");
    fs::copy(startup_cargo::build_cli(&install.0.join("target")), &cli).unwrap();
    let (tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_tokenizer(data);
    copy_node_catalog(data);
    private::replace(
        launcher.config(),
        "mcp-launch.json",
        json!({"version":1,"principal":"assistant","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();

    for (stage, free, fits) in [
        ("listener", 0, false),
        ("listener", 1, false),
        ("listener", 2, false),
        ("listener", 3, false),
        ("listener", 4, true),
        ("journal", 0, false),
        ("journal", 1, false),
        ("journal", 2, false),
        ("journal", 3, false),
        ("sidecar", 0, false),
        ("sidecar", 1, false),
        ("sidecar", 2, false),
        ("sidecar", 3, false),
        ("sidecar", 4, false),
        ("sidecar", 5, true),
        ("sidecar", 6, true),
        ("sidecar", 7, true),
        ("startup-log", 0, false),
        ("startup-log", 1, true),
        ("startup-log", 2, true),
        ("startup-log", 3, true),
        ("control", 0, true),
        ("sidecar-budget", 0, false),
        ("sidecar-budget", 1, false),
        ("sidecar-budget", 2, false),
        ("sidecar-budget", 3, false),
        ("sidecar-budget", 4, false),
        ("sidecar-budget", 5, false),
        ("sidecar-budget", 6, false),
        ("sidecar-budget", 7, false),
        ("sidecar-budget", 8, false),
        ("sidecar-budget", Sidecar::RELAUNCH_DESCRIPTORS + 4, false),
        ("sidecar-budget", Sidecar::RELAUNCH_DESCRIPTORS + 5, true),
        ("sidecar-budget", Sidecar::RELAUNCH_DESCRIPTORS + 6, true),
    ] {
        let configured = stage == "sidecar-budget";
        if configured {
            fs::create_dir_all(install.0.join("sidecar")).unwrap();
        }
        let pressure = if configured { "sidecar" } else { stage };
        fs::write(
            data.join(".test-startup-descriptors"),
            format!("{pressure} {free}"),
        )
        .unwrap();
        let exit = if fits { 0 } else { 3 };
        let check = |bytes: &[u8]| {
            let status = OperationCodec::new("node/status")
                .unwrap()
                .decode_response(bytes)
                .unwrap();
            assert_eq!(status.get("ok"), Some(&Value::Bool(fits)), "{stage} {free}");
            if !fits {
                let result: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                assert_eq!(result["error"]["code"], "limit-exceeded", "{stage} {free}");
                assert_eq!(
                    result["error"]["message"], DESCRIPTOR_MESSAGE,
                    "{stage} {free}"
                );
                assert_eq!(result["error"]["hint"], DESCRIPTOR_HINT, "{stage} {free}");
                assert!(result["error"]["deadline"].is_null());
            }
        };
        for mode in ["human", "json", "job"] {
            if configured && data.join("sidecar").exists() {
                fs::remove_dir_all(data.join("sidecar")).unwrap();
            }
            let mut command = Command::new(&cli);
            command
                .env_clear()
                .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
                .arg("--data")
                .arg(data);
            if mode == "job" {
                let mut session = startup_mcp::Session::open(command, "descriptor-startup");
                let job = session.call("nacre_node_start", "{}");
                let job = &job["structuredContent"];
                assert_eq!(job["ok"], true, "{job}");
                let id = job["data"]["job_id"].as_str().unwrap();
                let path = data.join("launch-jobs").join(id);
                session.close();
                let deadline = Instant::now() + Duration::from_secs(600);
                loop {
                    let record: serde_json::Value =
                        serde_json::from_slice(&fs::read(path.with_extension("json")).unwrap())
                            .unwrap();
                    if !record["exit"].is_null() {
                        assert_eq!(record["exit"]["code"], exit, "{stage} {free} {record}");
                        assert!(record["exit"]["signal"].is_null());
                        break;
                    }
                    assert!(Instant::now() < deadline, "{stage} {free} {record}");
                    thread::sleep(Duration::from_millis(20));
                }
                check(&fs::read(path.with_extension("status")).unwrap());
            } else {
                if mode == "json" {
                    command.arg("--json");
                }
                let output = command.args(["node", "start"]).output().unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(exit),
                    "{stage} {free} {mode} {output:?}"
                );
                if mode == "json" {
                    check(&output.stdout);
                } else if fits {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    assert!(
                        stdout.contains("Genesis:") && stdout.contains("Listening on 127.0.0.1:")
                    );
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert_eq!(
                        stderr,
                        format!("{DESCRIPTOR_MESSAGE}\n{DESCRIPTOR_HINT}\n"),
                        "{stage} {free}"
                    );
                }
            }
            if configured {
                assert_eq!(
                    data.join("sidecar/startup.log").exists(),
                    fits,
                    "{stage} {free} {mode}"
                );
                assert_eq!(data.join("sidecar").exists(), fits, "{stage} {free} {mode}");
            }
            println!("{stage} free={free} mode={mode} exit={exit}");
        }
    }
}

#[test]
fn startup_preserves_descriptor_exhaustion_and_other_errors() {
    let assert_short = |failure| {
        assert!(matches!(
            failure,
            Failure::ListenerCapacity(ListenerCapacity::ShortDescriptors)
        ));
    };
    for errno in [rustix::io::Errno::MFILE, rustix::io::Errno::NFILE] {
        assert_short(journal_startup_failure(errno.into()));
        assert_short(bind_failure(ListenError::Setup(errno.into())));
        assert_short(bind_failure(ListenError::Bind(errno.into())));
        assert_short(Failure::startup_io(errno.into(), Failure::DataRootDenied));
        assert_short(startup_failure(nacre_order::node::Failure::Io(
            errno.into(),
        )));
    }
    assert!(matches!(
        journal_startup_failure(super::super::journal::Error::Busy),
        Failure::Interface(Code::Busy)
    ));
    assert!(matches!(
        bind_failure(ListenError::Setup(io::ErrorKind::AddrInUse.into())),
        Failure::Interface(Code::Busy)
    ));
    assert!(matches!(
        Failure::startup_io(
            io::ErrorKind::PermissionDenied.into(),
            Failure::DataRootDenied
        ),
        Failure::DataRootDenied
    ));
}

#[test]
fn node_preflight_preserves_each_sampler_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Probe {
        sample: AtomicUsize,
        fail_at: usize,
        error: Option<rustix::io::Errno>,
    }

    impl Source for Probe {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            panic!("preflight must use the fallible sampler");
        }

        fn try_memory(&self) -> io::Result<Option<u128>> {
            if self.sample.fetch_add(1, Ordering::Relaxed) == self.fail_at {
                return self.error.map_or(Ok(None), |error| Err(error.into()));
            }
            Ok(Some(u128::MAX))
        }

        fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
            if self.fail_at == 2
                && let Some(error) = self.error
            {
                return Err(error.into());
            }
            Ok(self.disk(path))
        }
    }

    // The startup preflight uses the bootstrap plan with the genesis
    // catalog measured from the node's local inputs (`node_preflight`). It
    // samples memory once for the whole plan, then the disk of each volume;
    // common's separate first and final memory samples no longer exist.
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    let (bundle, table, objects, _) =
        local_definition(launcher.root(RootKind::Data).unwrap()).unwrap();
    let preflight = |probe: &Probe| {
        node_preflight(
            launcher.data_path(),
            &bundle.genesis,
            &table,
            probe,
            &mut objects.clone(),
        )
    };
    for stage in [0, 2] {
        for error in [rustix::io::Errno::MFILE, rustix::io::Errno::NFILE] {
            let probe = Probe {
                sample: AtomicUsize::new(0),
                fail_at: stage,
                error: Some(error),
            };
            let failure = preflight(&probe).unwrap_err();
            assert_eq!(
                failure.details(),
                (3, Code::LimitExceeded, DESCRIPTOR_MESSAGE, DESCRIPTOR_HINT),
                "stage {stage}"
            );
            assert_eq!(probe.sample.load(Ordering::Relaxed), 1, "stage {stage}");
        }
    }
    {
        let stage = 0;
        let probe = Probe {
            sample: AtomicUsize::new(0),
            fail_at: stage,
            error: None,
        };
        let failure = preflight(&probe).unwrap_err();
        assert_eq!(
            failure.details(),
            (
                3,
                Code::Unavailable,
                "The local node could not measure available capacity.",
                "Check that the host can report available storage, memory and file descriptors."
            ),
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn node_startup_descriptor_boundaries() {
    use std::{
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::descriptor_fixture::hold_descriptors;

    const CHILD: &str = "NACRE_TEST_NODE_STARTUP_DESCRIPTOR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local::daemon::tests::node_startup_descriptor_boundaries",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        print!("{stdout}");
        return;
    }

    struct Probe<'a> {
        data: &'a Root,
        sample: AtomicUsize,
        stage: usize,
        free: usize,
    }

    impl Source for Probe<'_> {
        fn disk(&self, path: &Path) -> Option<u128> {
            Host.disk(path)
        }

        fn memory(&self) -> Option<u128> {
            Host.memory()
        }

        fn try_memory(&self) -> io::Result<Option<u128>> {
            let _pressure = (self.sample.fetch_add(1, Ordering::Relaxed) == self.stage)
                .then(|| hold_descriptors(self.data.launcher_dir(), self.free));
            Host::sample_memory()
        }

        fn try_disk(&self, path: &Path) -> io::Result<Option<u128>> {
            let _pressure =
                (self.stage == 2).then(|| hold_descriptors(self.data.launcher_dir(), self.free));
            Host.try_disk(path)
        }
    }

    fn check<T>(result: Result<T, Failure>, stage: &str, free: usize, fits: bool) {
        match result {
            Ok(_) => assert!(fits, "{stage} free={free} unexpectedly fit"),
            Err(failure) => {
                assert!(!fits, "{stage} free={free} {failure:?}");
                assert_eq!(
                    failure.details(),
                    (3, Code::LimitExceeded, DESCRIPTOR_MESSAGE, DESCRIPTOR_HINT),
                    "{stage} free={free}"
                );
            }
        }
        println!("{stage} free={free} fits={fits}");
    }

    let (_tree, launcher) = fixture();
    let data = launcher.root(RootKind::Data).unwrap();
    let path = launcher.data_path();
    // The startup preflight measures the genesis catalog from the
    // node's local inputs, so the fresh root carries them.
    copy_node_catalog(path);
    let (bundle, table, objects, _) = local_definition(data).unwrap();
    fs::create_dir_all(path.join("model/nested")).unwrap();
    for free in [1, 2, 3] {
        let _pressure = hold_descriptors(data.launcher_dir(), free);
        check(
            Auth::lock_data_for_start(data, launcher.config()),
            "second approval",
            free,
            free >= 2,
        );
        check(
            verify_store(&path.join("model")).map_err(data_root_io),
            "store verification",
            free,
            free >= 2,
        );
    }
    // The bootstrap plan samples memory once for the whole plan
    // (common sampled a first and a final figure), then each volume's disk.
    for (stage, name) in [(0, "memory"), (2, "preflight disk")] {
        // Darwin's memory counters and the disk-space query need no file handles.
        for free in [0, 1, 2, 4] {
            let source = Probe {
                data,
                sample: AtomicUsize::new(0),
                stage,
                free,
            };
            check(
                node_preflight(path, &bundle.genesis, &table, &source, &mut objects.clone()),
                name,
                free,
                true,
            );
            assert_eq!(source.sample.load(Ordering::Relaxed), 1);
        }
    }
    // Bootstrap builds a fresh root in a temporary directory
    // and installs it in one step, so the identity, both catalog files and
    // `local-objects` appear together, and the running archive keeps its
    // commit gate open besides the writer lease. Common's boundaries were 6
    // (identity, objects), 7 (length, local objects) and 10 (open).
    let options = Options::from_fields(&object([])).unwrap();
    for free in [5, 6, 7, 8, 9, 10, 11, 12] {
        let (_tree, launcher) = fixture();
        let data = launcher.root(RootKind::Data).unwrap();
        let path = launcher.data_path();
        copy_tokenizer(path);
        copy_node_catalog(path);
        let result = {
            let _pressure = hold_descriptors(data.launcher_dir(), free);
            open(&launcher, &options, &Headroom(u128::MAX))
        };
        check(result, "node open", free, free >= 11);
        assert!(path.join("chain/writer").exists(), "free={free}");
        for file in [
            "chain/00000000000000000000.nbe",
            "exam/objects.v1",
            "exam/length.v1",
            "local-objects",
        ] {
            assert_eq!(path.join(file).exists(), free >= 9, "{file} free={free}");
        }
        assert!(open(&launcher, &options, &Headroom(u128::MAX)).is_ok());
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "builds a dedicated CLI for inherited descriptor-limit checks"]
fn warm_start_preserves_upgrade_staging_descriptor_errors() {
    use std::{os::unix::process::CommandExt, process::Command};

    use nix::sys::resource::{Resource::RLIMIT_NOFILE, getrlimit, setrlimit};

    let install = TempTree::new();
    let cli = startup_cargo::build_cli(&install.0.join("target"));
    let (tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_tokenizer(data);
    copy_node_catalog(data);
    fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();
    fs::write(data.join(".test-startup-descriptors"), "node-open 0").unwrap();

    let (_, hard) = getrlimit(RLIMIT_NOFILE).unwrap();
    let start = |soft| {
        let mut command = Command::new(&cli);
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
            .args(["--json", "--data"])
            .arg(data)
            .args(["node", "start"]);
        // SAFETY: setrlimit is the only operation between fork and exec.
        #[allow(unsafe_code)]
        unsafe {
            command.pre_exec(move || setrlimit(RLIMIT_NOFILE, soft, hard).map_err(Into::into));
        }
        let output = command.output().unwrap();
        let status: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("soft={soft}: {error}: {output:?}"));
        (output.status.code(), status)
    };

    let (normal_exit, normal_status) = start(64);
    assert_eq!(normal_exit, Some(0), "{normal_status}");
    assert_eq!(normal_status["ok"], true, "{normal_status}");
    assert!(data.join("exam/length.v1").is_file());
    assert!(fs::read_dir(data.join("upgrades")).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("41-")
    }));

    let shortage = json!({
        "ok": false,
        "error": {"code":"limit-exceeded", "message":DESCRIPTOR_MESSAGE,
                  "hint":DESCRIPTOR_HINT, "deadline":null}
    });
    for soft in 8..=15 {
        let (exit, status) = start(soft);
        if soft < 12 {
            assert_eq!(exit, Some(3), "soft={soft}");
            assert_eq!(status, shortage, "soft={soft}");
        } else {
            assert_eq!(exit, Some(0), "soft={soft} {status}");
            assert_eq!(status, normal_status, "soft={soft}");
        }
        println!("warm start soft={soft} exit={exit:?} {status}");
    }

    fs::remove_file(data.join("genesis.nbe")).unwrap();
    assert_eq!(
        start(64),
        (
            Some(3),
            json!({"ok":false,"error":{"code":"missing-data","message":"Required data is missing.",
                  "hint":"","deadline":null}}),
        )
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "builds a dedicated CLI for inherited descriptor-limit checks"]
fn mcp_launch_reports_descriptor_exhaustion_before_a_job() {
    use std::{os::unix::fs::DirBuilderExt, process::Command, thread};

    let install = TempTree::new();
    let cli = startup_cargo::build_cli(&install.0.join("target"));
    let (tree, launcher) = fixture();
    let data = launcher.data_path();
    for (name, value) in [
        (
            "mcp.json",
            json!({"version":1,"principal":"assistant","network":1,"fork":0}),
        ),
        (
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":data}),
        ),
    ] {
        private::replace(launcher.config(), name, value.to_string().as_bytes()).unwrap();
    }
    // Keep approval and launch policy valid while making the eventual
    // worker encounter a real missing genesis file.
    fs::remove_file(data.join("genesis.nbe")).unwrap();
    fs::rename(tree.0.join("config"), tree.0.join(".nacre")).unwrap();
    let command = |soft: u32, selected: &Path| {
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("NACRE_NT1_TEST_ACCOUNT_HOME", &tree.0)
            .args([
                "-c",
                r#"ulimit -n "$1" || exit 99; shift; exec "$@""#,
                "nacre-test",
            ])
            .arg(soft.to_string())
            .arg(&cli)
            .arg("--data")
            .arg(selected);
        command
    };
    let expected = json!({
        "ok": false,
        "error": {"code":"limit-exceeded", "message":DESCRIPTOR_MESSAGE,
                  "hint":DESCRIPTOR_HINT, "deadline":null}
    });
    for soft in [5, 6, 7, 8] {
        let output = command(soft, data)
            .args(["--json", "node", "start"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "early approval soft={soft}");
        let reply = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
        if soft < 7 {
            assert_eq!(reply, expected, "early approval soft={soft}");
        } else {
            assert_eq!(reply["error"]["code"], "missing-data");
        }
    }
    for soft in [6, 8, 9, 10, 11, 12] {
        let mut session = startup_mcp::Session::open(command(soft, data), "launch-descriptors");
        let reply = session.call("nacre_node_start", "{}");
        assert_eq!(reply["structuredContent"], expected, "MCP soft={soft}");
        assert_eq!(reply["isError"], true, "MCP soft={soft}");
        session.close();
    }
    let other = tree.0.join("unapproved");
    fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
    let mut session = startup_mcp::Session::open(command(64, &other), "launch-denied");
    let reply = session.call("nacre_node_start", "{}");
    assert_eq!(
        reply["structuredContent"],
        json!({"ok":false,"error":{"code":"permission-denied",
              "message":"The local data directory is not approved.",
              "hint":"Ask the host user to approve the data directory, then retry.",
              "deadline":null}})
    );
    session.close();
    for soft in [13, 14, 64] {
        let mut session = startup_mcp::Session::open(command(soft, data), "launch-control");
        let reply = session.call("nacre_node_start", "{}");
        let id = reply["structuredContent"]["data"]["job_id"]
            .as_str()
            .unwrap_or_else(|| panic!("MCP soft={soft} {reply}"));
        let record = data.join("launch-jobs").join(id).with_extension("json");
        session.close();
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
            if !saved["exit"].is_null() {
                assert_eq!(saved["exit"], json!({"code":3,"signal":null}));
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(record.with_extension("status")).unwrap()).unwrap();
        assert_eq!(
            status,
            json!({"ok":false,"error":{"code":"missing-data","message":"Required data is missing.",
                  "hint":"","deadline":null}}),
            "MCP soft={soft}"
        );
    }
}

#[test]
fn startup_refuses_node_wide_capacity_before_any_writer() {
    let (_tree, launcher) = fixture();
    // The startup preflight measures the genesis catalog from the
    // node's local inputs; without them startup stops there as missing data.
    copy_node_catalog(launcher.data_path());
    let options = Options::from_fields(&object([])).unwrap();
    assert!(matches!(
        open(&launcher, &options, &Headroom(0)),
        Err(Failure::CapacityPending(report)) if report.fit() == Fit::Short
    ));
    for file in [
        "chain",
        "model",
        "exam",
        "upgrades",
        "api.token",
        "api.sock",
    ] {
        assert!(
            !launcher.data_path().join(file).exists(),
            "unexpected {file}"
        );
    }
    // With sufficient capacity, startup reaches the tokenizer check.
    assert!(matches!(
        open(&launcher, &options, &Headroom(u128::MAX)),
        Err(Failure::Interface(Code::MissingData))
    ));
}

#[test]
fn startup_refuses_previous_tokenizer_estimate_before_opening_writer() {
    struct MemoryOnly(u128);

    impl Source for MemoryOnly {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            Some(self.0)
        }
    }

    let (_tree, launcher) = fixture();
    let options = Options::from_fields(&object([])).unwrap();
    let available = 20_253_355;
    assert!(matches!(
        open(&launcher, &options, &MemoryOnly(available)),
        Err(Failure::CapacityPending(report))
            if report.fit() == Fit::Short
                && report.retained_memory >= nacre_text::LOAD_RETAINED_HEAP_BYTES
                && report.additional_memory >= nacre_text::LOAD_PEAK_HEAP_BYTES
    ));
    assert!(!launcher.data_path().join("chain").exists());
}

#[test]
fn startup_rechecks_the_approved_root_before_opening_writers() {
    use std::{
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicBool, Ordering},
    };

    struct SwapOnDiskSample<'a> {
        approved: &'a Path,
        moved: &'a Path,
        replacement: &'a Path,
        swapped: AtomicBool,
    }

    impl Source for SwapOnDiskSample<'_> {
        fn disk(&self, _: &Path) -> Option<u128> {
            if !self.swapped.swap(true, Ordering::Relaxed) {
                fs::rename(self.approved, self.moved).unwrap();
                fs::rename(self.replacement, self.approved).unwrap();
            }
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let (tree, launcher) = fixture();
    let moved = tree.0.join("original");
    let replacement = tree.0.join("replacement");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&replacement)
        .unwrap();
    write_node_definition(&replacement);
    copy_tokenizer(launcher.data_path());
    copy_tokenizer(&replacement);
    let source = SwapOnDiskSample {
        approved: launcher.data_path(),
        moved: &moved,
        replacement: &replacement,
        swapped: AtomicBool::new(false),
    };
    let options = Options::from_fields(&object([])).unwrap();
    let refused = open(&launcher, &options, &source).err().unwrap();
    assert!(
        source.swapped.load(Ordering::Relaxed),
        "startup must reach disk preflight"
    );
    assert!(matches!(refused, Failure::DataRootDenied));
    for path in [launcher.data_path(), &moved] {
        for name in [
            "chain",
            "exam",
            "model",
            "registrations-v1",
            "upgrades",
            "obligations",
            "journal",
            "local-objects",
            "api.token",
            "api.port",
            "api.sock",
        ] {
            assert!(!path.join(name).exists(), "unexpected {path:?}/{name}");
        }
    }
}

#[tokio::test]
async fn cli_grants_allow_listed_operations_in_any_order() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let config = launcher.config();
    private::replace(
        config,
        "approvals.json",
        json!({"version":1,"data":path,"import":path})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let launcher = Launcher::from_config(config, path).unwrap();
    let config = launcher.config();
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let at = trial_archive::publish(path, &bundle, nacre_replay::Stage::MainOne, 1..=1);
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let net = Net::new(at.network, at.fork).unwrap();
    let auth = Auth::start_locked(data, config.clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );

    let call = async |operation, body: &str| {
        let mut client = Launcher::from_config(config, path).unwrap();
        let (attach, attach_peer) = UnixStream::pair().unwrap();
        let (invoke, invoke_peer) = UnixStream::pair().unwrap();
        let peer = crate::local::auth::Peer::from_host_unix(&attach_peer).unwrap();
        let invoking = crate::local::auth::Peer::from_host_unix(&invoke_peer).unwrap();
        client.use_test_streams([attach, invoke]);
        let (response, (), ()) = tokio::join!(
            async move {
                let codec = OperationCodec::new(operation).unwrap();
                client
                    .request(&codec, body.as_bytes(), Client::Cli)
                    .await?
                    .into_data()
            },
            connection::serve_one(&admission, attach_peer, "localhost", Some(peer)),
            connection::serve_one(&admission, invoke_peer, "localhost", Some(invoking)),
        );
        response.map(|_| ()).map_err(Failure::request_code)
    };

    let import = json!({
        "path":"genesis.nbe","type":"Genesis",
        "bytes":fs::metadata(path.join("genesis.nbe")).unwrap().len().to_string(),
        "digest":blake3::Hash::from_bytes(definition.genesis.hash()).to_hex().as_str(),
    })
    .to_string();
    for (other, body) in [
        ("chain/trials", r#"{"source":{"head":true},"limit":1}"#),
        ("jobs/import", import.as_str()),
    ] {
        let operations = ["node/status", other];
        let policy = json!({"version":1,"grants":[{
            "principal":"operator","client":"cli","network":at.network,"fork":at.fork,
            "operations":operations,
        }]});
        private::replace(config, "grants.json", policy.to_string().as_bytes()).unwrap();

        for (operation, body, expected) in [
            (other, body, Ok(())),
            ("node/status", "{}", Ok(())),
            ("chain/head", "{}", Err(Code::PermissionDenied)),
        ] {
            let actual = call(operation, body).await;
            let outcome = actual.map_or_else(Code::as_str, |()| "ok");
            println!("{operations:?} {operation}: {outcome}");
            assert_eq!(actual, expected, "{operations:?} {operation}");
        }
    }
}

#[tokio::test]
async fn checked_head_uses_host_scopes_and_a_live_coordinator() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let options =
        Options::from_fields(&object([("kind", Value::String("serving".into()))])).unwrap();
    assert_eq!(options.kind, "serving");
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let at = node.checked_head().unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(at.network, at.fork).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let attach = |principal, client, operation| {
        json!({"principal":principal,"client":client,
        "network":at.network,"fork":at.fork,"operations":[operation],"seconds":60})
        .to_string()
    };
    let denied = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("operator", "mcp", "chain/head").as_bytes(),
    )
    .await;
    assert_eq!(denied["error"]["code"], "permission-denied");
    let cli = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("operator", "cli", "chain/head").as_bytes(),
    )
    .await;
    let mcp = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("assistant", "mcp", "node/status").as_bytes(),
    )
    .await;
    // The local definition is only a startup input. Existing reads use the
    // validated state even after this test removes the input from disk.
    fs::remove_file(launcher.data_path().join("genesis.nbe")).unwrap();
    let reply = request(
        &admission,
        "/v1/chain/head",
        cli["data"]["handle"].as_str().unwrap(),
        b"{}",
    )
    .await;
    let expected = OperationCodec::new("chain/head")
        .unwrap()
        .encode_result(&at_value(at))
        .unwrap();
    assert_eq!(
        reply,
        serde_json::from_slice::<serde_json::Value>(&expected).unwrap()
    );
    let denied = request(
        &admission,
        "/v1/chain/head",
        mcp["data"]["handle"].as_str().unwrap(),
        b"{}",
    )
    .await;
    assert_eq!(denied["error"]["code"], "permission-denied");
    for body in [b"{}" as &[u8], br#"{"home_router":true}"#] {
        let denied = request(
            &admission,
            "/v1/node/start",
            cli["data"]["handle"].as_str().unwrap(),
            body,
        )
        .await;
        assert_eq!(denied["error"]["code"], "not-found");
    }
}

use crate::local::fixture_archive as trial_archive;

#[test]
fn inspection_uses_the_committed_catalog_and_startup_refuses_gaps() {
    use std::{io::Write, os::unix::fs::symlink};

    use nacre_order::node::Failure::Pending;

    let (tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, table, objects, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    let at = trial_archive::publish(path, &bundle, nacre_replay::Stage::MainOne, 1..=1);
    let tokenizer = Arc::new(nacre_text::Tokenizer::load(path.join("tokenizer")).unwrap());
    let scratch = tree.0.join("inspect");
    let inspect = |check: fn(&Coordinator<Objects>) -> nacre_order::node::Result<At>| {
        let mut reads = nacre_order::node::InspectionReadBudget::from_volume(path).unwrap();
        Coordinator::inspect(
            (path, &scratch),
            &bundle,
            &table,
            Arc::clone(&tokenizer),
            objects.clone(),
            &mut reads,
            check,
        )
    };
    let marker = path.join("exam/length.v1");
    let catalog = path.join("exam/objects.v1");
    let committed = u64::from_le_bytes(fs::read(&marker).unwrap().try_into().unwrap());
    assert!(committed > 0);
    assert_eq!(fs::metadata(&catalog).unwrap().len(), committed);
    fs::OpenOptions::new()
        .append(true)
        .open(&catalog)
        .unwrap()
        .write_all(b"interrupted append")
        .unwrap();
    let with_tail = fs::read(&catalog).unwrap();
    let check = |node: &Coordinator<Objects>| Ok(node.read(Select::Head)?.at());
    assert_eq!(inspect(check).unwrap(), at);
    assert_eq!(fs::read(&catalog).unwrap(), with_tail);
    assert_eq!(fs::read(&marker).unwrap(), committed.to_le_bytes());

    fs::remove_file(&marker).unwrap();
    let unreachable =
        |_: &Coordinator<Objects>| panic!("incomplete catalog reached the read callback");
    assert!(matches!(inspect(unreachable), Err(Pending)));
    assert!(!marker.exists());

    let options = Options::from_fields(&object([])).unwrap();
    let open_node = || open(&launcher, &options, &Headroom(u128::MAX));
    let short = &committed.to_le_bytes()[..7];
    let beyond_tail = (with_tail.len() as u64 + 1).to_le_bytes();
    for bad_marker in [short, &beyond_tail] {
        fs::write(&marker, bad_marker).unwrap();
        assert!(matches!(
            capacity::preflight_local(path, &bundle.genesis, &table, &Headroom(u128::MAX)),
            Err(Pending)
        ));
        assert!(matches!(inspect(unreachable), Err(Pending)));
        assert!(matches!(
            open_node(),
            Err(Failure::Interface(Code::MissingData))
        ));
        assert_eq!(fs::read(&marker).unwrap(), bad_marker);
        assert_eq!(fs::read(&catalog).unwrap(), with_tail);
        assert!(!path.join("local-objects").exists());
    }

    fs::write(&marker, committed.to_le_bytes()).unwrap();
    let record = path.join("chain/00000000000000000001.nbe");
    let outside = tree.0.join("journal-record");
    let record_bytes = fs::read(&record).unwrap();
    fs::rename(&record, &outside).unwrap();
    symlink(&outside, &record).unwrap();
    assert!(matches!(open_node(), Err(Failure::DataRootDenied)));
    assert_eq!(fs::read_link(&record).unwrap(), outside);
    assert_eq!(fs::read(&outside).unwrap(), record_bytes);
    assert_eq!(fs::read(&catalog).unwrap(), with_tail);
    assert!(!path.join("local-objects").exists());

    fs::remove_file(&record).unwrap();
    fs::rename(&outside, &record).unwrap();
    let (node, _lock) = open_node().unwrap();
    assert_eq!(node.checked_head().unwrap(), at);
    assert_eq!(fs::read(&catalog).unwrap(), with_tail[..committed as usize]);
    assert_eq!(fs::read(&marker).unwrap(), committed.to_le_bytes());
}

#[test]
fn cold_preflight_budgets_exact_registration_repairs() {
    use capacity::{Category, Fit};
    use nacre_codec::{Decode, Reader, VarU64};
    use nacre_replay::Stage;

    struct Disk(u128);

    impl Source for Disk {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(self.0)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let (_tree, launcher) = fixture();
    let data = launcher.data_path();
    copy_tokenizer(data);
    let (definition, table, _, _) =
        local_definition(launcher.root(RootKind::Data).unwrap()).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    let options = Options::from_fields(&object([])).unwrap();
    let at = trial_archive::publish(data, &bundle, Stage::MainOne, 1..=1);
    let dir = data.join("registrations-v1");
    let file = dir.join(blake3::Hash::from_bytes(at.block_id).to_hex().as_str());
    let original = fs::read(&file).unwrap();
    let expected_bytes = original.len() as u128;
    assert_eq!(expected_bytes, 104);
    let plan = |disk| capacity::preflight_local(data, &bundle.genesis, &table, &Disk(disk));
    let preflight = |disk| plan(disk).unwrap();
    let allocation_block = nacre_store::filesystem_space(fs::File::open(&dir).unwrap())
        .unwrap()
        .allocation_block;
    assert_eq!(preflight(0).fit(), Fit::Fits);
    let (node, lock) = open(&launcher, &options, &Disk(0)).unwrap();
    assert_eq!(node.checked_head().unwrap(), at);
    drop((node, lock));

    let mut repeated = original.clone();
    repeated[72..].copy_from_slice(&original[40..72]);
    let mut overlong = original.clone();
    overlong.push(0);
    let writer = data.join("chain/writer");
    for (name, bytes) in [
        ("missing file", None),
        ("one byte short", Some(&original[..103])),
        ("missing last ID", Some(&original[..72])),
        ("repeated ID", Some(repeated.as_slice())),
        ("one byte long", Some(overlong.as_slice())),
    ] {
        if let Some(bytes) = bytes {
            fs::write(&file, bytes).unwrap();
        } else {
            fs::remove_file(&file).unwrap();
        }
        fs::remove_file(&writer).unwrap();

        let report = preflight(0);
        assert_eq!(report.fit(), Fit::Short, "{name}");
        assert_eq!(
            report.categories[&Category::HistoricalViews].additional_disk,
            expected_bytes,
            "{name}"
        );
        assert_eq!(
            report.categories[&Category::Staging].additional_disk,
            expected_bytes,
            "{name}"
        );
        let required = report
            .filesystems
            .iter()
            .map(|fs| fs.required)
            .max()
            .unwrap();
        assert_eq!(
            required,
            2 * expected_bytes.div_ceil(allocation_block) * allocation_block,
            "{name}"
        );
        for (disk, fit) in [
            (required - 1, Fit::Short),
            (required, Fit::Fits),
            (required + 1, Fit::Fits),
        ] {
            assert_eq!(preflight(disk).fit(), fit, "{name}, disk={disk}");
        }
        println!("{name}: {required} bytes required, {expected_bytes} bytes staged");
        assert!(matches!(
            open(&launcher, &options, &Disk(0)),
            Err(Failure::CapacityPending(report)) if report.fit() == Fit::Short
        ));
        assert!(!writer.exists(), "{name}");
        assert_eq!(fs::read(&file).ok().as_deref(), bytes, "{name}");

        let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
        assert_eq!(node.checked_head().unwrap(), at);
        assert_eq!(fs::read(&file).unwrap(), original, "{name}");
        drop((node, lock));
    }

    let at = trial_archive::publish(data, &bundle, Stage::MainOne, 2..=2);
    let index = || {
        fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let before = index();
    assert_eq!(before.len(), 1);
    assert_eq!(preflight(0).fit(), Fit::Fits);
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(at.height, 2);
    assert_eq!(node.checked_head().unwrap(), at);
    assert_eq!(index(), before);
    drop((node, lock));

    // The checked summary is planning data. Recovery still validates it
    // against the enrolled IDs before applying the first recorded Head.
    let journal = data.join("chain/00000000000000000001.nbe");
    let mut record = fs::read(&journal).unwrap();
    assert_eq!(record[0], 6);
    let mut reader = Reader::new(&record[1..]);
    let header_len = VarU64::decode(&mut reader).unwrap().0;
    reader.take(header_len as usize).unwrap();
    let summary = record.len() - reader.remaining();
    let intact = record.clone();
    // The record is sealed for its slot and listed in the commit
    // inventory. Each injected change is resealed with a matching inventory
    // row, so it reaches the summary and body rules instead of the seal.
    let seal = nacre_order::node::SEAL_FIXTURE_BYTES;
    let write_record = |content: &[u8]| {
        nacre_order::node::fixture_replace_journal_record(data, 1, content).unwrap();
    };
    // A summary that does not match its own header (count 0 with a
    // non-empty digest, or more entries than the body holds) is local damage.
    // Planning keeps the unchecked bound, a rebuild of the whole registration
    // file (common refused the plan as invalid). Replay leaves any slot whose
    // summary fails its recheck missing, so startup reports missing-data
    // (common: unverified).
    for (count, staging) in [
        (0_u64, expected_bytes),
        (1, 72),
        (2, 0),
        (3, expected_bytes),
    ] {
        record[summary..summary + 8].copy_from_slice(&count.to_le_bytes());
        write_record(&record[..record.len() - seal]);
        let report = plan(0).unwrap_or_else(|error| panic!("count={count}: {error:?}"));
        assert_eq!(
            report.categories[&Category::Staging].additional_disk,
            staging,
            "count={count}"
        );
        assert_eq!(
            report.fit(),
            if count == 2 { Fit::Fits } else { Fit::Short },
            "count={count}"
        );
        if count != 2 {
            let opened = open(&launcher, &options, &Headroom(u128::MAX)).map(drop);
            assert!(
                matches!(opened, Err(Failure::Interface(Code::MissingData))),
                "count={count}: {opened:?}"
            );
        }
        assert_eq!(index(), before);
    }

    // Keep the checked summary at two entries and remove the index. Only
    // a consistent body count can be used to plan and carry out the repair.
    let mut reader = Reader::new(&intact[summary + 40..]);
    VarU64::decode(&mut reader).unwrap();
    assert_eq!(u16::decode(&mut reader).unwrap(), 6);
    let candidates = intact.len() - reader.remaining();
    assert_eq!(intact[candidates], 2);
    record.clone_from(&intact);
    fs::remove_file(&file).unwrap();
    for count in [0, 1, 2] {
        record[candidates] = count;
        write_record(&record[..record.len() - seal]);
        let planned = plan(0);
        if count == 2 {
            let report = planned.unwrap();
            assert_eq!(report.fit(), Fit::Short);
            assert_eq!(
                report.categories[&Category::Staging].additional_disk,
                expected_bytes
            );
        } else {
            // A body count below the checked summary contradicts the
            // record's own header. Planning keeps the unchecked bound from
            // the body (common refused the plan as invalid).
            assert!(planned.is_ok(), "body count={count}: {planned:?}");
        }
        let reopened = open(&launcher, &options, &Headroom(u128::MAX));
        if count == 2 {
            let (node, lock) = reopened.unwrap();
            assert_eq!(node.checked_head().unwrap(), at);
            assert_eq!(index(), before);
            drop((node, lock));
        } else {
            // Replay leaves the damaged slot missing (common: unverified).
            let reopened = reopened.map(drop);
            assert!(
                matches!(reopened, Err(Failure::Interface(Code::MissingData))),
                "body count={count}: {reopened:?}"
            );
            assert!(!file.exists());
        }
    }

    // A 39-byte summary is incomplete. An extra byte
    // shifts the body framing even though the summary itself is complete.
    // Both are local damage to a sealed, committed record, and replay
    // leaves the slot missing (common: missing-data and unverified). Planning
    // reads only the header and summary (common refused both plans): an
    // incomplete summary keeps the unchecked registration bound, a complete
    // one is used as checked although the body framing behind it is shifted.
    let mut shifted = intact.clone();
    shifted.insert(summary + 40, 0);
    let mut outcomes = Vec::new();
    for (name, broken, fit) in [
        ("incomplete", &intact[..summary + 39], Fit::Short),
        ("shifted", &shifted[..shifted.len() - seal], Fit::Fits),
    ] {
        write_record(broken);
        let planned = plan(0).map(|report| report.fit());
        let opened = open(&launcher, &options, &Headroom(u128::MAX))
            .map(drop)
            .map_err(|failure| failure.details().1);
        println!("{name} summary: plan {planned:?}, open {opened:?}");
        outcomes.push((name, planned, fit, opened));
        assert_eq!(index(), before);
    }
    for (name, planned, fit, opened) in outcomes {
        assert!(
            matches!(planned, Ok(planned) if planned == fit),
            "{name}: {planned:?}"
        );
        assert_eq!(opened, Err(Code::MissingData), "{name}");
    }
    write_record(&intact[..intact.len() - seal]);
    assert_eq!(fs::read(&journal).unwrap(), intact);
    assert_eq!(preflight(0).fit(), Fit::Fits);
    let (node, lock) = open(&launcher, &options, &Disk(0)).unwrap();
    assert_eq!(node.checked_head().unwrap(), at);
    drop((node, lock));

    // A legacy fallback is bounded by the body length. Also use a body
    // large enough for two candidates to check that a valid count wins.
    for remaining in [243, 244, 245, 488] {
        use nacre_codec::Encode;

        let mut candidate = intact[..summary].to_vec();
        candidate[0] = 1;
        VarU64(3 + remaining).encode(&mut candidate);
        6_u16.encode(&mut candidate);
        VarU64(1).encode(&mut candidate);
        candidate.resize(candidate.len() + remaining as usize, 0);
        VarU64(0).encode(&mut candidate); // Payload count.
        VarU64(0).encode(&mut candidate); // Proof length.
        // Kind 1 stays valid without a summary in a sealed journal.
        write_record(&candidate);
        assert_eq!(
            preflight(0).categories[&Category::Staging].additional_disk,
            72,
            "{remaining} bytes after the candidate count"
        );
    }

    record = intact;
    record[summary + 8] ^= 1;
    write_record(&record[..record.len() - seal]);
    assert_eq!(preflight(0).fit(), Fit::Short);
    // Replay leaves a slot whose summary fails its recheck missing
    // (common: unverified).
    let opened = open(&launcher, &options, &Headroom(u128::MAX)).map(drop);
    assert!(
        matches!(opened, Err(Failure::Interface(Code::MissingData))),
        "{opened:?}"
    );
    assert_eq!(index(), before);

    // Exercise the legacy layout with the same checked block and index.
    record[0] = 1;
    record.drain(summary..summary + 40);
    write_record(&record[..record.len() - seal]);
    assert_eq!(preflight(0).fit(), Fit::Short);
    let (node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(node.checked_head().unwrap(), at);
    assert_eq!(index(), before);
}

#[tokio::test]
async fn trial_reads_use_the_checked_archive_and_reject_history_gaps() {
    use trial_archive::traces;
    let hash_text = |bytes| blake3::Hash::from_bytes(bytes).to_hex().to_string();
    use nacre_replay::Stage;

    let (tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_tokenizer(path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (bundle, table, _, _) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&bundle.genesis);
    let at = trial_archive::publish(path, &bundle, Stage::MainOne, 1..=17);
    let genesis = bundle.genesis.hash();
    let (commit, _) = trial_archive::first_trial_commitments();
    let author = trial_archive::first_trial_author(commit);
    let policy = json!({"version":1,"grants":[
        {"client":"cli","principal":"operator","network":at.network,"fork":0,
        "operations":["chain/trials","work/parent-status","work/predicted-risk","work/release-status"]},
        {"client":"mcp","principal":"assistant","network":at.network,"fork":0,
        "operations":["chain/head"]}
    ]});
    private::replace(
        launcher.config(),
        "grants.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let net = Net::new(at.network, at.fork).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let attach = |principal, client, operations: &[&str]| {
        json!({"principal":principal,"client":client,"network":at.network,"fork":0,
               "operations":operations,"seconds":60})
        .to_string()
    };
    let allowed = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach(
            "operator",
            "cli",
            &[
                "chain/trials",
                "work/parent-status",
                "work/predicted-risk",
                "work/release-status",
            ],
        )
        .as_bytes(),
    )
    .await;
    let denied = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("assistant", "mcp", &["chain/head"]).as_bytes(),
    )
    .await;
    let allowed = allowed["data"]["handle"].as_str().unwrap();
    let denied = denied["data"]["handle"].as_str().unwrap();

    let parent = "/v1/work/parent-status";
    let trials = "/v1/chain/trials";
    let risk = "/v1/work/predicted-risk";
    let release = "/v1/work/release-status";
    let body = json!({"commit":commit, "source":{"head":true}}).to_string();
    let page = br#"{"source":{"head":true},"limit":1}"#;
    // Definition inputs are read during startup only.
    let definition = path.join("genesis.nbe");
    let definition_bytes = fs::read(&definition).unwrap();
    fs::remove_file(&definition).unwrap();
    let parent_value = request(&admission, parent, allowed, body.as_bytes()).await;
    assert_eq!(
        parent_value,
        json!({"ok":true,"data":{
            "at":{"network":at.network,"fork":0,"height":"17","block_id":hash_text(at.block_id)},
            "commit":commit,"deadline":{"anchor":hash_text(genesis),"start":"1","trial":"0",
            "seal":"2","draw_height":"5","first":"8","last":"18"},
            "author":author,"payer":author,"burn":"0","registered":"1",
            "expected":null,"due":null,"observed":null,"actual":null,
            "link":"independent","attempt":"live","occupied":true,
        }})
    );
    let first = request(&admission, trials, allowed, page).await;
    assert_eq!(
        first["data"]["items"],
        json!([parent_value["data"]["deadline"]])
    );
    let next = json!({"source":{"head":true},"limit":1,"cursor":first["data"]["next_cursor"]});
    let next = request(&admission, trials, allowed, next.to_string().as_bytes()).await;
    assert_eq!(next["data"]["items"][0]["start"], "2");
    assert_eq!(
        next["data"]["items"][0]["anchor"],
        hash_text(traces().block(Stage::MainOne, 1).unwrap().id)
    );
    let link = json!({"commit":commit,"depends_on":null});
    let group = json!({"source":{"head":true},"attempts":[link, link],"complete":true}).to_string();
    let grouped = request(&admission, risk, allowed, group.as_bytes()).await;
    assert_eq!(grouped["data"]["coverage_complete"], true);
    assert_eq!(grouped["data"]["known_live"], "1");
    assert_eq!(
        grouped["data"]["attempts"][0]["status"],
        parent_value["data"]
    );
    assert_eq!(grouped["data"]["attempts"].as_array().unwrap().len(), 1);
    let released = request(&admission, release, allowed, body.as_bytes()).await;
    assert_eq!(released["data"]["phase"], "landing-parent");
    assert_eq!(released["data"]["fee"], "0");
    assert_eq!(released["data"]["registration"], parent_value["data"]);
    for (route, input) in [
        (parent, body.as_bytes()),
        (trials, page.as_slice()),
        (risk, group.as_bytes()),
        (release, body.as_bytes()),
    ] {
        assert_eq!(
            request(&admission, route, denied, input).await["error"]["code"],
            "permission-denied"
        );
    }
    drop(admission);
    fs::write(&definition, definition_bytes).unwrap();

    // A missing middle record leaves later records behind. A corrupt record
    // goes through a read-only coordinator as well.
    let record = path.join("chain/00000000000000000001.nbe");
    let later = path.join("chain/00000000000000000002.nbe");
    let later_bytes = fs::read(&later).unwrap();
    fs::remove_file(&record).unwrap();
    assert!(matches!(
        open(&launcher, &options, &Headroom(u128::MAX)),
        Err(Failure::Interface(Code::MissingData))
    ));
    assert!(!record.exists());
    assert_eq!(fs::read(&later).unwrap(), later_bytes);
    let scratch = tree.0.join("inspect");
    let inspect = |check: fn(&Coordinator<Objects>) -> nacre_order::node::Result<()>| {
        let (_, _, objects, _) = local_definition(data).unwrap();
        let tokenizer = Arc::new(nacre_text::Tokenizer::load(path.join("tokenizer")).unwrap());
        let mut reads = nacre_order::node::InspectionReadBudget::from_volume(path).unwrap();
        Coordinator::inspect(
            (path, &scratch),
            &bundle,
            &table,
            tokenizer,
            objects,
            &mut reads,
            check,
        )
    };
    // A reader that meets a gap in the commit inventory captures the
    // prefix before it and reports the slot; the writer and its startup
    // preflight refuse the root (above). Common's inspection refused the gap
    // through its contiguity check, which now runs only without an inventory.
    inspect(|node| {
        assert!(node.inspection_incomplete());
        assert_eq!(node.inspection_journal_slot(), Some(1));
        assert_eq!(
            read_code(&node.read(Select::Head).err().unwrap()).as_str(),
            "missing-data"
        );
        Ok(())
    })
    .unwrap();
    // A committed record that does not match its inventory row or
    // seal is damage, repairable from a trusted copy, so the recorded Head is
    // missing-data as for a missing record (common reported unverified).
    fs::write(&record, [99]).unwrap();
    inspect(|node| {
        assert!(node.inspection_incomplete());
        assert_eq!(
            read_code(&node.read(Select::Head).err().unwrap()).as_str(),
            "missing-data"
        );
        let genesis = node.read(Select::Height(0)).unwrap();
        assert!(matches!(
            genesis.parent_status([0; 32]),
            Err(nacre_order::node::Failure::NotFound)
        ));
        Ok(())
    })
    .unwrap();
}

#[tokio::test]
async fn startup_and_scoped_reads_share_status_from_a_checked_pin() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let traces = nacre_replay::Traces::load_from(&repo, nacre_replay::fixture_dir(&repo)).unwrap();
    let stage = nacre_replay::Stage::MainOne;
    let block = traces.block(stage, 1).unwrap();
    let wire = |kind, id| traces.get(stage, kind, id).unwrap().wire().to_vec();
    let id = node
        .0
        .stage(nacre_order::node::BlockInput {
            header: wire("BlockHeader", &block.id),
            body: wire("BlockBody", &block.body),
            payloads: Default::default(),
        })
        .unwrap();
    node.0.follow([]).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, id);
    let finalized = pin.ancestor(node.0.checkpoint().0).unwrap();
    assert_eq!(finalized.height, 0);
    assert_eq!(pin.at().height, 1);
    assert_eq!(
        pin.score_check_coverage().unwrap(),
        nacre_order::node::ScoreCheckCoverage::NoRows
    );
    // Work VM readiness is live telemetry from the process-wide light VM
    // pool, which concurrent tests in this binary also rotate. Wait, within a
    // bound, until this key is resident and ready again.
    let key = finalized.block_id;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let status = loop {
        let expected = OperationCodec::new("node/status")
            .unwrap()
            .encode_result(&status::local(&node, &pin).unwrap())
            .unwrap();
        let status: serde_json::Value = serde_json::from_slice(&expected).unwrap();
        if status["data"]["work"]["prepared"] == true || std::time::Instant::now() >= deadline {
            break status;
        }
        nacre_rules::prepare_work(&key);
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    assert_eq!(status["data"]["verified"], status["data"]["head"]);
    assert_eq!(status["data"]["verified"]["height"], "1");
    assert_eq!(status["data"]["finalized"]["height"], "0");
    assert_eq!(status["data"]["lag"], "0");
    assert_eq!(status["data"]["work"]["key_height"], "0");
    assert_eq!(
        status["data"]["work"]["key"],
        blake3::Hash::from_bytes(finalized.block_id)
            .to_hex()
            .as_str()
    );
    assert_eq!(status["data"]["work"]["prepared"], true);
    assert_eq!(status["data"]["work"]["difficulty"], "8");
    assert_eq!(status["data"]["work"]["threshold"], "2305843009213693952");
    assert!(status["data"]["pending"].is_null());

    let at = pin.at();
    let data = launcher.root(RootKind::Data).unwrap();
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":[
            {"client":"cli","principal":"operator","network":at.network,"fork":at.fork,
             "operations":["node/start-info","node/status"]},
            {"client":"mcp","principal":"assistant","network":at.network,"fork":at.fork,
             "operations":["chain/head"]}
        ]})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(at.network, at.fork).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    for (client, principal, operations) in [
        ("cli", "operator", &["node/start-info", "node/status"][..]),
        ("mcp", "assistant", &["chain/head"][..]),
    ] {
        let attach = json!({
            "network":at.network,"fork":at.fork,"client":client,
            "principal":principal,"operations":operations,"seconds":60
        });
        let handle = request(
            &admission,
            "/v1/auth/attach",
            &bootstrap,
            attach.to_string().as_bytes(),
        )
        .await;
        let handle = handle["data"]["handle"]
            .as_str()
            .unwrap_or_else(|| panic!("attach {client}: {handle}"));
        for path in ["/v1/node/status", "/v1/node/start-info"] {
            let mut actual = request(&admission, path, handle, b"{}").await;
            if client == "cli" {
                // Same live readiness field as above: retry within a bound;
                // every other field must match on the same answer.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
                let stable = crate::status::without_live_resources;
                while stable(&actual) != stable(&status) && std::time::Instant::now() < deadline {
                    nacre_rules::prepare_work(&key);
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    actual = request(&admission, path, handle, b"{}").await;
                }
                assert_eq!(stable(&actual), stable(&status));
            } else {
                assert_eq!(actual["error"]["code"], "permission-denied");
            }
        }
        if client == "cli" {
            let permit = admission
                .admit(
                    Caller::Bearer {
                        invoking: Invoker {
                            principal,
                            client: Client::Cli,
                        },
                        secret: handle,
                    },
                    "node/status",
                    b"{}",
                    Attempt::Read,
                )
                .unwrap();
            let second = traces.block(stage, 2).unwrap();
            admission
                .update(|_, node| {
                    node.0
                        .stage(nacre_order::node::BlockInput {
                            header: wire("BlockHeader", &second.id),
                            body: wire("BlockBody", &second.body),
                            payloads: Default::default(),
                        })
                        .unwrap();
                    node.0.follow([]).unwrap();
                    assert_eq!(node.0.read_status().unwrap().at().height, 2);
                })
                .unwrap();
            permit
                .execute(|node, intent, _| {
                    let pinned = status::read_at(node, intent.read()?)?;
                    assert_eq!(pinned.at(), at);
                    assert_eq!(pinned.snapshot().head, at);
                    assert_eq!(pinned.head_counters().unwrap(), (8, 0));
                    Ok(())
                })
                .unwrap();
        }
    }
}

#[test]
fn archive_all_status_reports_no_skipped_audit() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let options = Options::from_fields(&object([
        ("kind", Value::String("archive".into())),
        ("check", Value::String("all".into())),
    ]))
    .unwrap();
    let (node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let pin = node.0.read_status().unwrap();
    let status = status::local(&node, &pin).unwrap();
    assert_eq!(status.get("kind").unwrap().as_str(), Some("archive"));
    assert_eq!(status.get("check").unwrap().as_str(), Some("all"));
    assert!(
        status
            .get("skipped")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(status.get("pending"), Some(&Value::Null));
}

#[path = "../../../tests/support/c24.rs"]
mod grant_fixture;

#[tokio::test]
async fn mining_reads_bind_candidate_pages_and_replacement() {
    use nacre_codec::Decode;
    use nacre_order::{BlockHeader, node::MiningMode};

    use crate::mining::lifecycle::TemplateRecord;

    use crate::local::{
        host_state::publish::Publisher,
        mining_reads::{EXPOSURE, STATUS},
    };

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let data = launcher.root(RootKind::Data).unwrap();
    let mining_operations = [EXPOSURE, STATUS];
    let policy = json!({"version":1,"grants":[
        {"client":"cli","principal":"operator","network":u32::from_le_bytes(*b"NT1\0"),
            "fork":0,"operations":mining_operations},
        {"client":"mcp","principal":"assistant","network":u32::from_le_bytes(*b"NT1\0"),
            "fork":0,"operations":[STATUS]},
    ]});
    private::replace(
        launcher.config(),
        "grants.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    grant_fixture::short_definition(launcher.data_path());
    let (mut node, lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let grants = grant_fixture::seed(&mut node.0);
    let payout = grants.payout;
    let configured = grants.ids[20];
    let mut publisher = Publisher::open(data).unwrap();
    publisher.configure(payout, Some(configured)).unwrap();
    assert!(Publisher::open(data).is_err());
    let tip = node.0.read(Select::Head).unwrap();
    let raw = node
        .0
        .fixture_payment(grants.tip.block_id, payout, &[])
        .unwrap();
    let mut header = BlockHeader::decode_exact(&raw.header).unwrap();
    header.nonce = 0;
    let template = header.id();
    publisher
        .candidate(&TemplateRecord {
            parent: tip.snapshot(),
            payout,
            template,
            mode: MiningMode::Rowless,
            block_pay: 100_000,
            gross: 0,
            cut: 0,
            authors: 0,
            tips: 0,
            producer_award: 100_000,
            award_unlock: grants.tip.height + 26,
            exposure: 100_000,
            required: 0,
            bond: 0,
            free: (None, None),
            bond_return: None,
            warning: None,
        })
        .unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(grants.tip.network, 0).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let attach = |principal, client, operations: &[&str]| {
        json!({"principal":principal,"client":client,"network":grants.tip.network,"fork":0,
            "operations":operations,"seconds":60})
        .to_string()
    };
    let allowed = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("operator", "cli", &mining_operations).as_bytes(),
    )
    .await;
    let monitor = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("assistant", "mcp", &[STATUS]).as_bytes(),
    )
    .await;
    let handle = allowed["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("{allowed}"));
    let monitor_handle = monitor["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("{monitor}"));
    let hex = |bytes| blake3::Hash::from_bytes(bytes).to_hex().to_string();
    // A rate that stays fresh for the whole test.
    let fresh = std::time::Instant::now() + std::time::Duration::from_secs(3_600);
    admission
        .update(|_, node| node.22.measured(fresh, Some(500)))
        .unwrap();
    let status_path = "/v1/work/mining-status";
    let exposure_path = "/v1/work/mining-exposure";
    let query = json!({"payout":hex(payout)}).to_string();
    let status = request(&admission, status_path, handle, query.as_bytes()).await;
    let at = &status["data"]["at"];
    assert_eq!(at["block_id"], hex(grants.tip.block_id));
    assert_eq!(status["data"]["active"], true);
    assert_eq!(status["data"]["configured"], hex(configured));
    assert_eq!(status["data"]["grant"], hex(configured));
    assert_eq!(status["data"]["last_closed"]["grant"], hex(grants.ids[19]));
    assert_eq!(status["data"]["mode"], "rowless");
    assert_eq!(status["data"]["template"], hex(template));
    assert_eq!(status["data"]["hash_rate"], "500");
    let exposure = json!({"payout":hex(payout),"source":{"at":at}});
    let first = request(
        &admission,
        exposure_path,
        handle,
        exposure.to_string().as_bytes(),
    )
    .await;
    let items = first["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 20);
    for (item, id) in items.iter().zip(&grants.ids) {
        assert_eq!(item["at"], *at);
        assert_eq!(item["grant"], hex(*id));
    }
    let mut continuation = exposure.clone();
    continuation["cursor"] = first["data"]["next_cursor"].clone();
    continuation["limit"] = json!(1);
    let next = request(
        &admission,
        exposure_path,
        handle,
        continuation.to_string().as_bytes(),
    )
    .await;
    assert_eq!(next["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(next["data"]["items"][0]["grant"], hex(configured));
    assert_eq!(next["data"]["items"][0]["at"], *at);
    assert!(next["data"]["next_cursor"].is_null());
    let mut extra_field = exposure.clone();
    extra_field["current"] = json!(hex(configured));
    let rejected = request(
        &admission,
        exposure_path,
        handle,
        extra_field.to_string().as_bytes(),
    )
    .await;
    assert_eq!(rejected["error"]["code"], "invalid-argument");
    extra_field["cursor"] = continuation["cursor"].clone();
    let rejected = request(
        &admission,
        exposure_path,
        handle,
        extra_field.to_string().as_bytes(),
    )
    .await;
    assert_eq!(rejected["error"]["code"], "invalid-argument");
    let denied = request(
        &admission,
        exposure_path,
        monitor_handle,
        exposure.to_string().as_bytes(),
    )
    .await;
    assert_eq!(denied["error"]["code"], "permission-denied");

    // A replacement in the same process invalidates the old At and cursor.
    let replacement = admission
        .update(|_, node| grant_fixture::replace(&mut node.0, &grants))
        .unwrap();
    let stale = request(
        &admission,
        exposure_path,
        handle,
        continuation.to_string().as_bytes(),
    )
    .await;
    assert_eq!(stale["error"]["code"], "stale-cursor");
    let wrong = request(
        &admission,
        exposure_path,
        handle,
        exposure.to_string().as_bytes(),
    )
    .await;
    assert_eq!(wrong["error"]["code"], "wrong-branch");
    let current = request(&admission, status_path, handle, query.as_bytes()).await;
    assert!(
        current["data"]["hash_rate"].is_null(),
        "the speed of the replaced search on the new block"
    );
    assert_eq!(current["data"]["at"]["block_id"], hex(replacement.block_id));
    assert_eq!(current["data"]["grant"], hex(grants.ids[18]));
    assert_eq!(current["data"]["configured"], hex(configured));
    assert_eq!(current["data"]["active"], true);
    assert!(current["data"]["template"].is_null());
    assert_eq!(current["data"]["warning"], "stale-template");

    drop(publisher);
    let restarted = Publisher::open(data).unwrap();
    assert_eq!(restarted.configuration(), Some((payout, Some(configured))));
    // The monitor's MCP read needs the person's one-use decision (spec 16,
    // Admission and launch).
    let stopped =
        harness::request_as_mcp(&admission, status_path, monitor_handle, query.as_bytes()).await;
    assert_eq!(stopped["data"]["configured"], hex(configured));
    assert_eq!(stopped["data"]["active"], false);
    assert_eq!(stopped["data"]["mode"], "idle");
    for amount in ["bond", "required", "usable_bond"] {
        assert_eq!(stopped["data"][amount], "0");
    }
    assert!(stopped["data"]["return_height"].is_null());
    assert!(stopped["data"]["template"].is_null());
    let absent = json!({"payout":hex([0xf0; 32])}).to_string();
    let absent = request(&admission, status_path, handle, absent.as_bytes()).await;
    assert!(absent["data"]["grant"].is_null());
    for amount in ["limit", "free", "locked", "lost", "remaining_risk"] {
        assert_eq!(absent["data"][amount], "0");
    }
}

#[test]
fn mining_host_state_stays_private_and_preserves_explicit_configuration() {
    use std::os::unix::fs::PermissionsExt;

    use crate::local::host_state::{self, publish::Publisher};

    let (_tree, launcher) = fixture();
    let data = launcher.root(RootKind::Data).unwrap();
    assert!(host_state::read(data).unwrap().is_none());
    let mut publisher = Publisher::open(data).unwrap();
    publisher.configure([1; 32], Some([2; 32])).unwrap();
    let path = launcher.data_path().join("mining-host/status-v1.json");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(data.open_read("mining-host/status-v1.json").is_err());
    drop(publisher);
    let mut publisher = Publisher::open(data).unwrap();
    assert_eq!(publisher.configuration(), Some(([1; 32], Some([2; 32]))));
    publisher.configure([1; 32], None).unwrap();
    assert!(
        host_state::read(data)
            .unwrap()
            .unwrap()
            .configured
            .is_none()
    );
    drop(publisher);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(host_state::read(data).is_err());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("status-v1.json", &path).unwrap();
    assert!(host_state::read(data).is_err());
}

#[cfg(unix)]
mod blind_relay;
pub(in crate::local) mod check;
mod diagnostics;
#[cfg(unix)]
mod fork_follow;
mod item_disputes;
mod mining_ready;
#[cfg(unix)]
pub(in crate::local) mod relay;
mod release;
mod restart_pending;
mod serve;
mod staging;
mod stop;

async fn diagnostic_unix(
    admission: &Admission<Node>,
    socket: Option<&Path>,
    handle: &str,
    body: &[u8],
) -> serde_json::Value {
    let path = "/v1/work/mining-status";
    if let Some(socket) = socket {
        let stream = UnixStream::connect(socket).await.unwrap();
        let reply = connection::exchange(stream, path, handle, body)
            .await
            .unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    } else {
        request(admission, path, handle, body).await
    }
}

async fn diagnostic_tcp(
    admission: &Admission<Node>,
    address: Option<std::net::SocketAddrV4>,
    handle: &str,
    body: &[u8],
) -> serde_json::Value {
    let path = "/v1/work/mining-status";
    let reply = if let Some(address) = address {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        connection::exchange_at(stream, &address.to_string(), path, handle, body).await
    } else {
        let (client, server) = tokio::io::duplex(8192);
        let host = "127.0.0.1:49157";
        tokio::join!(
            connection::exchange_at(client, host, path, handle, body),
            connection::serve_one(admission, server, host, None),
        )
        .0
    };
    serde_json::from_slice(&reply.unwrap().body).unwrap()
}

#[tokio::test]
async fn status_diagnostics_keep_checked_context_on_the_same_grant() {
    use crate::local::{
        diagnostic::{FINALITY_STOP, OBLIGATIONS_PENDING, safe_hint},
        host_state::publish::Publisher,
        mining_reads::STATUS,
        obligations::{Enrollment, Kind},
    };

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    grant_fixture::short_definition(launcher.data_path());
    let (mut node, lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let genesis = node.checked_head().unwrap();
    let payout = [0xf0; 32];
    let mut parent = genesis.block_id;
    for _ in 0..25 {
        parent = node.0.stage_fixture_payment(parent, payout).unwrap();
    }
    node.0.follow([]).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    node.5
        .prepare(
            "operator",
            &pin,
            Enrollment {
                id: [1; 32],
                submission: [2; 32],
                kind: Kind::Exam,
                at: pin.at(),
            },
            None,
            b"private exam opening",
        )
        .unwrap();
    let operations = ["jobs/list", "node/start-info", "node/status", STATUS];
    let policy = json!({"version":1,"grants":[
        {"client":"cli","principal":"operator","network":genesis.network,"fork":0,"operations":operations},
        {"client":"mcp","principal":"assistant","network":genesis.network,"fork":0,"operations":operations}
    ]});
    private::replace(
        launcher.config(),
        "grants.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let mut auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(genesis.network, 0).unwrap(),
        lock,
    )
    .unwrap();
    auth.set_test_clock(|| 0);
    let shutdown = node.6.subscribe();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    ));
    let listeners = match Listeners::bind(0, data, launcher.data_path(), launcher.data_path()).await
    {
        Ok(listeners) => Some(listeners),
        Err(error) if connection::bind_denied(&error) => None,
        Err(error) => panic!("diagnostic listener bind: {error}"),
    };
    let tcp = listeners.as_ref().map(Listeners::tcp_addr);
    let unix = listeners
        .as_ref()
        .map(|listeners| listeners.unix_path().to_owned());
    let serving = listeners.map(|listeners| {
        let admission = Arc::clone(&admission);
        let connection_limit = listeners.connection_limit(None).unwrap();
        tokio::spawn(async move {
            listeners
                .serve_host(connection_limit, admission, shutdown)
                .await
        })
    });
    let bootstrap = launcher.bootstrap_token().unwrap();
    let attach = |principal, client| {
        let body = json!({"principal":principal,"client":client,"network":genesis.network,
            "fork":0,"operations":operations,"seconds":60})
        .to_string();
        let admission = &admission;
        let bootstrap = &bootstrap;
        async move {
            let reply = request(admission, "/v1/auth/attach", bootstrap, body.as_bytes()).await;
            reply["data"]["handle"]
                .as_str()
                .unwrap_or_else(|| panic!("attach: {reply}"))
                .to_owned()
        }
    };
    let allowed = attach("operator", "cli").await;
    let fresh = attach("operator", "cli").await;
    let other = attach("assistant", "mcp").await;
    let body = json!({"payout": "f0".repeat(32)}).to_string();
    let read = |handle| diagnostic_unix(&admission, unix.as_deref(), handle, body.as_bytes());
    let absent = read(&allowed).await;
    assert_eq!(absent["data"]["active"], false);
    assert_eq!(absent["data"]["mode"], "idle");
    assert_eq!(absent["data"]["warning"], "unavailable");

    let mut publisher = Publisher::open(data).unwrap();
    publisher.configure(payout, None).unwrap();
    publisher
        .activity(super::super::host_state::Activity::Stopped)
        .unwrap();
    let mut stopped = read(&allowed).await;
    assert_eq!(stopped["data"]["warning"], "");
    stopped["data"]["warning"] = json!("unavailable");
    assert_eq!(absent, stopped);

    publisher.configure(payout, Some([0x31; 32])).unwrap();
    let checked = read(&allowed).await;
    assert_eq!(checked["data"]["warning"], "missing-grant");
    let checked_id = checked["data"]["at"]["block_id"].as_str().unwrap();
    let checked_status = request(&admission, "/v1/node/status", &allowed, b"{}").await;
    assert_eq!(checked_status["data"]["verified"]["block_id"], checked_id);
    let checked_warning = checked_status["data"]["warning"].as_str().unwrap();
    assert!(checked_warning.contains(OBLIGATIONS_PENDING));

    // Replacing the host file after open exercises the real admission and HTTP
    // mapper. A malformed stable publication takes the unverified path.
    private::schedule_publication(1, 1);
    let missing = read(&allowed).await;
    private::schedule_publication(0, 0);
    assert_eq!(missing["error"]["code"], "missing-data");
    assert!(
        missing["error"]["hint"]
            .as_str()
            .unwrap()
            .starts_with("Retry the read.")
    );
    publisher.configure(payout, Some([0x31; 32])).unwrap();
    private::schedule_publication(1, 1);
    let missing_tcp = diagnostic_tcp(&admission, tcp, &allowed, body.as_bytes()).await;
    private::schedule_publication(0, 0);
    assert_eq!(missing_tcp, missing);
    let unverified = read(&allowed).await;
    assert_eq!(unverified["error"]["code"], "unverified");
    assert_eq!(
        diagnostic_tcp(&admission, tcp, &allowed, body.as_bytes()).await,
        unverified
    );
    for failed in [missing, unverified] {
        let hint = failed["error"]["hint"].as_str().unwrap();
        assert!(hint.contains("Historical checked At"));
        assert!(hint.contains(checked_id));
        assert!(hint.ends_with("Historical warning missing-grant"));
        assert!(failed["error"]["deadline"].is_null());
        assert!(failed.get("data").is_none());
    }
    // The assistant's MCP reads need the person's one-use decision (spec 16,
    // Admission and launch). Approving one still exposes no other grant's
    // checked context.
    let approved = harness::request_as_mcp(
        &admission,
        "/v1/work/mining-status",
        &other,
        body.as_bytes(),
    )
    .await;
    for failed in [read(&fresh).await, approved] {
        assert_eq!(failed["error"]["code"], "unverified");
        assert_eq!(failed["error"]["hint"], "");
    }

    let different_payout = json!({"payout":"f1".repeat(32)}).to_string();
    let failed = diagnostic_unix(
        &admission,
        unix.as_deref(),
        &allowed,
        different_payout.as_bytes(),
    )
    .await;
    assert_eq!(failed["error"]["hint"], "");

    let permit = admission
        .admit(
            Caller::Bearer {
                invoking: Invoker {
                    principal: "operator",
                    client: Client::Cli,
                },
                secret: &allowed,
            },
            "node/status",
            b"{}",
            Attempt::Read,
        )
        .unwrap();
    struct ShortMemory;
    impl Source for ShortMemory {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }
        // Capacity is checked before the Stop write, which charges
        // spill's two record buffers (16 KiB) besides the record. This covers
        // that write and nothing larger; common charged the record alone.
        fn memory(&self) -> Option<u128> {
            Some(64 << 10)
        }
    }

    let alternate = admission
        .update(|_, node| {
            let mut alternate = genesis.block_id;
            for _ in 0..26 {
                alternate = node.0.stage_fixture_payment(alternate, [0x73; 32]).unwrap();
            }
            assert!(matches!(
                node.0.fixture_select_with_capacity(&ShortMemory),
                Err(nacre_order::node::Failure::Conflict(_))
            ));
            alternate
        })
        .unwrap();
    let failed = read(&allowed).await;
    assert_eq!(failed["error"]["code"], "unverified");
    assert_eq!(
        diagnostic_tcp(&admission, tcp, &allowed, body.as_bytes()).await,
        failed
    );
    let hint = failed["error"]["hint"].as_str().unwrap();
    assert!(hint.starts_with(FINALITY_STOP));
    assert!(hint.contains(checked_id));
    assert!(hint.ends_with("Historical warning missing-grant"));
    let live_error = permit
        .execute_operation(|_, _, _, _, _| panic!("the read started after a finality conflict"))
        .unwrap_err();
    let stale: serde_json::Value = serde_json::from_slice(&live_error.encode().unwrap()).unwrap();
    assert_eq!(stale["error"]["code"], "unverified");
    let hint = stale["error"]["hint"].as_str().unwrap();
    assert!(hint.starts_with(FINALITY_STOP));
    assert!(hint.contains(checked_id));
    assert!(hint.ends_with(&format!("Historical warning {checked_warning}")));
    assert_eq!(safe_hint(Code::Unverified, hint), Some(hint));
    for (path, handle) in [
        ("/v1/node/status", &allowed),
        ("/v1/node/start-info", &fresh),
    ] {
        let reply = request(&admission, path, handle, b"{}").await;
        assert_eq!(reply["ok"], true, "{reply}");
        let status = &reply["data"];
        assert!(
            status["warning"]
                .as_str()
                .unwrap()
                .starts_with(FINALITY_STOP)
        );
        let conflict = &status["finality_conflict"];
        assert_eq!(conflict["kind"], "superior-history");
        assert_eq!(conflict["selected"], status["head"]);
        assert_eq!(
            conflict["alternative"]["block_id"],
            blake3::Hash::from_bytes(alternate).to_hex().as_str()
        );
    }
    let jobs = request(&admission, "/v1/jobs/list", &allowed, b"{}").await;
    assert_eq!(jobs["error"]["code"], "unverified");
    assert!(jobs.get("data").is_none());
    let path = "/v1/work/mining-status";
    let failed = request(&admission, path, &fresh, body.as_bytes()).await;
    assert_eq!(failed["error"]["code"], "unverified");
    assert_eq!(failed["error"]["hint"], FINALITY_STOP);
    // After the finality stop the assistant's MCP read stays refused: the
    // person's review of it fails the same check, so no decision exists.
    let refused = request(&admission, path, &other, body.as_bytes()).await;
    assert_eq!(refused["error"]["code"], "human-action-required");
    let review = harness::approve(&admission, path, &other, body.as_bytes())
        .await
        .unwrap_err();
    assert_eq!(review["error"]["code"], "unverified", "{review}");
    if let Some(serving) = serving {
        serving.abort();
    }
}

#[tokio::test]
async fn status_uses_the_checked_genesis_after_key_rotation() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::Encode;

    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let (definition, _) = grant_fixture::short_definition(launcher.data_path());
    let (mut node, lock) = open(
        &launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let origin = node.checked_head().unwrap();
    let parent = node
        .0
        .stage_fixture_payment(origin.block_id, [0xf0; 32])
        .unwrap();
    node.0.follow([]).unwrap();
    let pin = node.0.read_status().unwrap();
    let hex = |id| blake3::Hash::from_bytes(id).to_hex().to_string();
    let expected = hex(definition.genesis.hash());
    assert_eq!(pin.genesis().hash(), origin.block_id);
    let status = status::local(&node, &pin).unwrap();

    // The selected head, finalized point and work key can all differ
    // from the genesis ID in status.
    let Value::Object(mut mature) = status else {
        panic!("status object")
    };
    let head = nacre_order::node::At {
        height: 2049,
        block_id: [0x91; 32],
        ..origin
    };
    mature.insert("head".into(), at_value(head));
    mature.insert("verified".into(), at_value(head));
    mature.insert(
        "finalized".into(),
        at_value(nacre_order::node::At {
            height: 2025,
            block_id: [0x92; 32],
            ..origin
        }),
    );
    let Some(Value::Object(work)) = mature.get_mut("work") else {
        panic!("work object")
    };
    work.insert("key_height".into(), Value::String("1984".into()));
    work.insert("key".into(), Value::String(hex([0x93; 32])));
    let mature = Value::Object(mature);
    let codec = OperationCodec::new("node/status").unwrap();
    let reply = super::super::client::Response::decode(
        super::super::http::Reply {
            header: None,
            status: hyper::StatusCode::OK,
            body: codec.encode_result(&mature).unwrap(),
        },
        |raw| codec.decode_response(raw),
    )
    .unwrap();
    assert_eq!(
        reply.genesis_display(&codec),
        Some(format!("Genesis: {expected}\n"))
    );
    assert_eq!(
        mature.get("genesis").and_then(Value::as_str),
        Some(expected.as_str())
    );
    let mut startup = Vec::new();
    let transport = "Home router mode: on";
    write_startup(&mut startup, &mature, 1234, transport).unwrap();
    let startup = std::str::from_utf8(&startup).unwrap();
    assert!(
        startup
            .lines()
            .any(|line| line == format!("Genesis: {expected}"))
    );
    assert!(startup.lines().any(|line| line == transport));
    let data = launcher.root(RootKind::Data).unwrap();
    let policy = json!({"version":1,"grants":[
        {"client":"cli","principal":"operator","network":origin.network,"fork":0,
            "operations":["chain/block","jobs/read","node/status"]},
        {"client":"mcp","principal":"other","network":origin.network,"fork":0,
            "operations":["jobs/read"]}
    ]});
    private::replace(
        launcher.config(),
        "grants.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(origin.network, 0).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let bootstrap = launcher.bootstrap_token().unwrap();
    let attach = |principal, operations: &[&str]| {
        json!({"principal":principal,"client":"cli","network":origin.network,"fork":0,
            "operations":operations,"seconds":60})
        .to_string()
    };
    let status_handle = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("operator", &["node/status"]).as_bytes(),
    )
    .await;
    let block_handle = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        attach("operator", &["chain/block", "jobs/read"]).as_bytes(),
    )
    .await;
    let other_handle = request(
        &admission,
        "/v1/auth/attach",
        &bootstrap,
        json!({"principal":"other","client":"mcp","network":origin.network,"fork":0,
            "operations":["jobs/read"],"seconds":60})
        .to_string()
        .as_bytes(),
    )
    .await;
    let other_handle = other_handle["data"]["handle"].as_str().unwrap();
    let status_handle = status_handle["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("attach status: {status_handle}"));
    let block_handle = block_handle["data"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("attach block: {block_handle}"));
    let status = request(&admission, "/v1/node/status", status_handle, b"{}").await;
    assert_eq!(status["data"]["genesis"], expected);
    let height = br#"{"source":{"height":"0"}}"#;
    let companion = OperationCodec::new("chain/block").unwrap();
    let denied = request(&admission, "/v1/chain/block", status_handle, height).await;
    assert_eq!(denied["error"]["code"], "permission-denied");
    let block = request(&admission, "/v1/chain/block", block_handle, height).await;
    assert_eq!(block["data"]["type"], "Genesis");
    assert_eq!(block["data"]["id"], expected);
    let genesis_ref = block["data"].clone();
    let read = json!({"id":hex(parent),"offset":"0","length":4096}).to_string();
    let unpublished = request(&admission, "/v1/jobs/read", block_handle, read.as_bytes()).await;
    assert_eq!(unpublished["error"]["code"], "not-found", "{unpublished}");
    let nonzero = request(
        &admission,
        "/v1/chain/block",
        block_handle,
        br#"{"source":{"head":true}}"#,
    )
    .await;
    assert_eq!(nonzero["data"]["type"], "BlockHeader");
    assert_eq!(nonzero["data"]["id"], hex(parent));
    let raw = admission
        .update(|_, node| {
            node.0
                .read(Select::Head)
                .unwrap()
                .header()
                .unwrap()
                .encode_to_vec()
        })
        .unwrap();
    assert_eq!(
        request(&admission, "/v1/jobs/read", block_handle, read.as_bytes()).await,
        json!({"ok":true,"data":URL_SAFE_NO_PAD.encode(raw)})
    );
    // Another principal's MCP read needs the person's one-use decision
    // (spec 16, Admission and launch) and still finds no published object.
    let private =
        harness::request_as_mcp(&admission, "/v1/jobs/read", other_handle, read.as_bytes()).await;
    assert_eq!(private["error"]["code"], "not-found", "{private}");

    admission
        .update(|_, node| {
            use crate::local::objects::Reference;

            let objects = node.7.publisher_mut();
            let references = [
                ("Genesis", Select::Height(0), &genesis_ref),
                ("BlockHeader", Select::Head, &nonzero["data"]),
            ];
            let mut header_ref = None;
            for (kind, select, value) in references {
                let reply = companion
                    .decode_response(&serde_json::to_vec(&json!({"ok":true,"data":value})).unwrap())
                    .unwrap();
                let reference = Reference::from_value(reply.get("data").unwrap(), kind).unwrap();
                let pin = node.0.read(select).unwrap();
                let raw = match pin.header() {
                    Some(header) => {
                        header_ref = Some(reference);
                        header.encode_to_vec()
                    }
                    None => pin.genesis().encode_to_vec(),
                };
                assert_eq!(
                    objects
                        .scoped("operator", &pin, None)
                        .resolve(kind, reference)
                        .unwrap()
                        .read(0, 4096)
                        .unwrap(),
                    raw
                );
                assert!(matches!(
                    objects.scoped("other", &pin, None).resolve(kind, reference),
                    Err(Code::NotFound)
                ));
            }
            let sibling = node
                .0
                .stage_fixture_payment(origin.block_id, [0xf1; 32])
                .unwrap();
            let child = node.0.stage_fixture_payment(sibling, [0xf1; 32]).unwrap();
            node.0.follow([]).unwrap();
            let replacement = node.0.read(Select::Head).unwrap();
            assert_eq!(replacement.at().block_id, child);
            assert!(matches!(
                objects
                    .scoped("operator", &replacement, None)
                    .resolve("BlockHeader", header_ref.unwrap()),
                Err(Code::NotFound)
            ));
        })
        .unwrap();
    let detached = request(&admission, "/v1/jobs/read", block_handle, read.as_bytes()).await;
    assert_eq!(detached["error"]["code"], "not-found", "{detached}");
}

#[test]
fn listener_startup_reports_errors_with_the_shared_envelope() {
    use rustix::io::Errno;

    let denied = (
        3,
        Code::PermissionDenied,
        "Permission denied.",
        "Check host file access and permissions.",
    );
    for error in [
        ListenError::Bind(Errno::ACCESS.into()),
        ListenError::Setup(Errno::ACCESS.into()),
    ] {
        assert_eq!(bind_failure(error).details(), denied);
    }
    assert_eq!(
        bind_failure(ListenError::Bind(Errno::PERM.into())).details(),
        (
            3,
            Code::Unavailable,
            "The operating system denied a local listener bind.",
            "Check loopback and Unix socket permissions.",
        )
    );
    assert_eq!(
        bind_failure(ListenError::Unverified("wrong socket metadata")).details(),
        (
            3,
            Code::Unverified,
            "The operation could not verify the required data.",
            "",
        )
    );
    for (errno, code) in [
        (Errno::ACCESS, Code::PermissionDenied),
        (Errno::MFILE, Code::LimitExceeded),
        (Errno::NFILE, Code::LimitExceeded),
        (Errno::NOENT, Code::MissingData),
        (Errno::IO, Code::Unverified),
    ] {
        let failure = Failure::ListenerCapacity(ListenerCapacity::DescriptorIo(errno.into()));
        assert_eq!(failure.details(), Failure::input_io(errno.into()).details());
        assert_eq!(failure.details().1, code);
        let source = Failure::ListenerCapacity(ListenerCapacity::DescriptorSourceIo(errno.into()));
        if errno == Errno::NOENT {
            assert_eq!(
                source.details(),
                Failure::ListenerCapacity(ListenerCapacity::UnknownDescriptors).details()
            );
        } else {
            assert_eq!(source.details(), failure.details());
        }
    }
    assert_eq!(
        Failure::ListenerCapacity(ListenerCapacity::UnknownDescriptors).details(),
        (
            3,
            Code::Unavailable,
            "The local node could not measure available capacity.",
            "Check that the host can report available storage, memory and file descriptors.",
        )
    );
    assert_eq!(
        Failure::ListenerCapacity(ListenerCapacity::ShortMemory).details(),
        (
            3,
            Code::LimitExceeded,
            "The local node requires more capacity.",
            "Check available storage and memory, then retry.",
        )
    );
}

#[cfg(target_os = "macos")]
#[path = "tests/agent_fixtures.rs"]
mod agent_fixtures;
#[path = "tests/founding_session.rs"]
mod founding_session;
mod models;
mod openai;
#[path = "tests/training.rs"]
mod training;
#[path = "../../../tests/support/trainhost.rs"]
mod training_input;

mod bounty;
mod exam_post;
#[cfg(test)]
pub(in crate::local) mod payment;

#[cfg(test)]
mod service;
