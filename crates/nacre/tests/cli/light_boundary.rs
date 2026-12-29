use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder},
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::{Scratch, mcp, nacre, terminal_approval};

#[path = "../support/light.rs"]
mod fixture;

const WAIT: Duration = Duration::from_secs(10);

fn stable_status(mut reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"].as_object_mut().unwrap().remove("resources");
    reply
}

struct Foreground(Child);

impl Drop for Foreground {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A node started through MCP. Its detached observer outlives MCP. After the
/// worker exits, the observer writes the exit into the Job record and then
/// removes its lease, space reserve and wait marker. The socket is gone and
/// MCP may have exited before that, so the scratch tree is removed only after
/// the Job has settled.
struct Launch {
    jobs: PathBuf,
    id: String,
    /// The worker to end if the test unwinds before the Job settles.
    worker: Option<Pid>,
}

impl Launch {
    fn new(data: &Path, id: &str) -> Self {
        let mut launch = Self {
            jobs: data.join("launch-jobs"),
            id: id.to_owned(),
            worker: None,
        };
        // MCP returns the Job only after the observer has published the PID.
        let record = launch.record().expect("published launch record");
        let pid = record["pid"].as_u64().expect("launch worker PID");
        launch.worker = Pid::from_raw(i32::try_from(pid).unwrap());
        launch
    }

    fn record(&self) -> Option<Value> {
        let path = self.jobs.join(format!("{}.json", self.id));
        serde_json::from_slice(&fs::read(path).ok()?).ok()
    }

    /// The recorded exit once the observer has finished with the Job: only
    /// its record and status remain.
    fn poll_settled(&self) -> Option<Value> {
        let exit = self.record()?["exit"].clone();
        let settled = [format!("{}.json", self.id), format!("{}.status", self.id)];
        let entries = fs::read_dir(&self.jobs)
            .ok()?
            .map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect::<Option<BTreeSet<_>>>()?;
        let mine = entries.iter().filter(|name| name.contains(&self.id));
        (!exit.is_null() && mine.eq(&BTreeSet::from(settled))).then_some(exit)
    }

    fn settled(&mut self) -> Value {
        let exit = wait_for(|| self.poll_settled());
        self.worker = None;
        exit
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        if self.record().is_some_and(|record| record["exit"].is_null()) {
            let _ = kill_process(worker, Signal::KILL);
        }
        // Report rather than panic while a failed test unwinds.
        if poll(|| self.poll_settled()).is_none() {
            eprintln!("launch {} did not settle", self.id);
        }
    }
}

fn poll<T>(mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(value) = check() {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for<T>(check: impl FnMut() -> Option<T>) -> T {
    poll(check).expect("light daemon condition timed out")
}

fn post(mut stream: impl Read + Write, host: &str, path: &str, token: &str, input: &str) -> Value {
    write!(
        stream,
        "POST /v1/{path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\n\
         Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{input}",
        input.len(),
    )
    .unwrap();
    let mut reply = Vec::new();
    stream.take(32_768).read_to_end(&mut reply).unwrap();
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    serde_json::from_slice(&reply[end + 4..]).unwrap()
}

fn unix(data: &Path) -> UnixStream {
    let stream = UnixStream::connect(data.join("api.sock")).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

#[test]
fn light_boundary_via_foreground_daemon_cli_and_mcp() {
    let tree = Scratch::new();
    let home = tree.0.canonicalize().unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let config = home.join(".nacre");
    let data = home.join("data");
    let input = data.join("light");
    for dir in [&config, &data, &input] {
        DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let genesis = fixture::genesis(&data);
    let one = fixture::header(&genesis, genesis.hash(), 1);
    let two = fixture::header(&genesis, one.id(), 2);
    let policy = fixture::policy(&genesis, 1, one.id());
    fixture::write(&input.join("trust.json"), policy.to_string().as_bytes());
    let operations = [
        "chain/head",
        "jobs/status",
        "node/start-info",
        "node/status",
        "node/stop",
    ];
    for (name, policy) in [
        ("approvals.json", json!({"version":1,"data":data})),
        (
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":data}),
        ),
        (
            "grants.json",
            json!({"version":1,"grants":[
                {"principal":"operator","client":"cli","network":genesis.network.id(),
                 "fork":0,"operations":operations},
                {"principal":"assistant","client":"mcp","network":genesis.network.id(),
                 "fork":0,"operations":operations}
            ]}),
        ),
    ] {
        fixture::write(&config.join(name), policy.to_string().as_bytes());
    }

    let command = || {
        let mut command = nacre();
        command
            .env_clear()
            .env("HOME", &home)
            .arg("--data")
            .arg(&data);
        command
    };
    let cli = |args: &[&str]| {
        let output = command().arg("--json").args(args).output().unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let mut mcp = mcp::Session::open(command(), "light-boundary");
    assert_eq!(
        cli(&["node", "start", "--kind", "light", "--check", "sample"])["error"]["code"],
        "invalid-argument"
    );
    assert_eq!(
        mcp.call("nacre_node_start", r#"{"kind":"light","check":"all"}"#)["structuredContent"]["error"]
            ["code"],
        "invalid-argument"
    );

    let mut child = Foreground(
        command()
            .args(["--json", "node", "start", "--kind", "light"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = send.send(line);
    });
    let started: Value = serde_json::from_str(&receive.recv_timeout(WAIT).unwrap()).unwrap();
    let bind_denied = "The operating system denied a local listener bind.";
    if started["error"]["message"] == bind_denied {
        assert_eq!(
            std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
            Ok("1")
        );
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        eprintln!("light_boundary: the sandbox denied the local listener bind");
    } else {
        assert_eq!(started["ok"], true, "{started}");
        assert_eq!(started["data"]["check"], "none");
        assert_eq!(started["data"]["head"]["height"], "0");
        assert!(!data.join("follow/job.json").exists());
        let later = input.join("00000000000000000002.nbe");
        fixture::write(&later, &fixture::page(one.id(), std::slice::from_ref(&two)));
        fixture::write(
            &input.join("00000000000000000001.nbe"),
            &fixture::page(genesis.hash(), std::slice::from_ref(&one)),
        );

        let status = wait_for(|| {
            let status = cli(&["node", "status"]);
            status["data"]["warning"]
                .as_str()
                .is_some_and(|warning| warning.contains("height 2 is outside"))
                .then_some(status)
        });
        assert_eq!(status["data"]["head"], policy["at"]);
        assert_eq!(status["data"]["claimed_work"], u64::MAX.to_string());
        assert_eq!(status["data"]["verified"]["height"], "0");
        assert_eq!(status["data"]["finalized"]["height"], "0");
        assert!(status["data"]["verified_work"].is_null());
        assert_eq!(status["data"]["work"]["mode"], "skipped");
        assert_eq!(
            stable_status(cli(&["node", "start-info"])),
            stable_status(status.clone())
        );
        let approval = terminal_approval(&home, &data, "node/status", "{}");
        let reply = mcp.call_decided("nacre_node_status", "{}", &approval);
        assert_eq!(
            stable_status(reply["structuredContent"].clone()),
            stable_status(status.clone())
        );
        assert_eq!(cli(&["chain", "head"])["error"]["code"], "unsupported");

        let token = fs::read_to_string(data.join("api.token")).unwrap();
        let attach = json!({"principal":"operator","client":"cli","network":genesis.network.id(),
                            "fork":0,"operations":["node/status"],"seconds":60});
        let attached = post(
            unix(&data),
            "localhost",
            "auth/attach",
            &token,
            &attach.to_string(),
        );
        let handle = attached["data"]["handle"]
            .as_str()
            .expect("scoped status handle");
        let port = fs::read_to_string(data.join("api.port"))
            .unwrap()
            .parse()
            .unwrap();
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let tcp = TcpStream::connect_timeout(&endpoint.into(), WAIT).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        tcp.set_write_timeout(Some(WAIT)).unwrap();
        assert_eq!(
            stable_status(post(unix(&data), "localhost", "node/status", handle, "{}")),
            stable_status(status.clone())
        );
        assert_eq!(
            stable_status(post(
                tcp,
                &endpoint.to_string(),
                "node/status",
                handle,
                "{}"
            )),
            stable_status(status)
        );

        assert_eq!(cli(&["node", "stop"])["data"]["accepted"], true);
        assert!(wait_for(|| child.0.try_wait().unwrap()).success());
    }

    // Exercise the real observer and foreground worker even when binds are denied.
    let arguments = r#"{"kind":"light"}"#;
    let approval = terminal_approval(&home, &data, "node/start", arguments);
    let launch = mcp.call_decided("nacre_node_start", arguments, &approval);
    let id = launch["structuredContent"]["data"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("MCP launch result: {launch}"));
    let mut launched = Launch::new(&data, id);
    let file = data.join("launch-jobs").join(format!("{id}.status"));
    let result: Value = wait_for(|| serde_json::from_slice(&fs::read(&file).ok()?).ok());
    if started["error"]["message"] == bind_denied {
        assert_eq!(result["error"]["message"], bind_denied);
        assert_eq!(launched.settled(), json!({"code":3,"signal":null}));
    } else {
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["data"]["check"], "none");
        let job = json!({"job_id":id}).to_string();
        let approval = terminal_approval(&home, &data, "jobs/status", &job);
        let reply = mcp.call_decided("nacre_jobs_status", &job, &approval);
        assert_eq!(reply["structuredContent"]["data"]["done"], "1");
        assert_eq!(reply["structuredContent"]["data"]["at"], policy["at"]);
        assert_eq!(
            mcp.call_decided(
                "nacre_node_stop",
                "{}",
                &terminal_approval(&home, &data, "node/stop", "{}")
            )["structuredContent"]["data"]["accepted"],
            true
        );
        // Stop returns an Ack. The Job settles after the worker has exited.
        assert_eq!(launched.settled(), json!({"code":0,"signal":null}));
        assert!(!data.join("api.sock").exists());
    }
    mcp.close();
    for entry in ["chain", "tokenizer", "model", "objects", "sidecar"] {
        assert!(!data.join(entry).exists(), "unexpected {entry}");
    }
}

#[test]
fn three_archives_via_foreground_daemon_cli_and_mcp() {
    use std::os::unix::net::UnixListener;

    let tree = Scratch::new();
    let home = tree.0.canonicalize().unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let config = home.join(".nacre");
    let data = home.join("data");
    let sampler = data.join("sampler");
    let directories = [home.join("a"), home.join("b"), home.join("c")];
    for dir in [&config, &data, &sampler].into_iter().chain(&directories) {
        DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let genesis = fixture::genesis(&data);
    let at = fixture::policy(&genesis, 1, [12; 32])["at"].clone();
    let boundary = fixture::policy(&genesis, 0, genesis.hash())["at"].clone();
    let write_profile = |operators: [&str; 3]| {
        let sources: Vec<_> = operators
            .into_iter()
            .zip(&directories)
            .map(|(operator, directory)| {
                json!({"operator":operator,"minimum":"all","directory":directory})
            })
            .collect();
        fixture::write(
            &sampler.join("profile.json"),
            json!({"version":1,"genesis":boundary["block_id"],"split":null,"at":at,"sources":sources})
                .to_string().as_bytes(),
        );
    };
    for (name, policy) in [
        ("approvals.json", json!({"version":1,"data":data})),
        (
            "mcp-launch.json",
            json!({"version":1,"principal":"assistant","data":data}),
        ),
        (
            "grants.json",
            json!({"version":1,"grants":[
                {"principal":"operator","client":"cli","network":genesis.network.id(),
                 "fork":0,"operations":["node/status","node/start-info","node/stop"]},
                {"principal":"assistant","client":"mcp","network":genesis.network.id(),
                 "fork":0,"operations":["node/status","node/stop"]}
            ]}),
        ),
    ] {
        fixture::write(&config.join(name), policy.to_string().as_bytes());
    }
    let command = || {
        let mut command = nacre();
        command
            .env_clear()
            .env("HOME", &home)
            .arg("--data")
            .arg(&data);
        command
    };
    let mut mcp = mcp::Session::open(command(), "three-archives");
    let arguments = r#"{"kind":"sampler"}"#;
    let approval = terminal_approval(&home, &data, "node/start", arguments);
    let started = mcp.call_decided("nacre_node_start", arguments, &approval);
    let id = started["structuredContent"]["data"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("Sampler launch did not reach a worker: {started}"));
    let mut launched = Launch::new(&data, id);
    let status_file = data.join("launch-jobs").join(format!("{id}.status"));
    let startup: Value = wait_for(|| serde_json::from_slice(&fs::read(&status_file).ok()?).ok());
    assert_eq!(startup["ok"], true, "Sampler foreground startup: {startup}");
    assert_eq!(startup["data"]["kind"], "sampler");
    assert_eq!(startup["data"]["check"], "paths");
    assert_eq!(startup["data"]["sources"].as_array().unwrap().len(), 0);
    assert!(!data.join("follow/job.json").exists());

    let bind = |directory: &Path| {
        let path = directory.join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        listener
    };
    let mut listeners = directories.each_ref().map(|directory| bind(directory));
    let handles = [[22; 32], [23; 32], [24; 32]].map(|seed| {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        URL_SAFE_NO_PAD.encode(seed)
    });
    let listen = |slot: usize, listener: &UnixListener, fault: &str| {
        let listener = listener.try_clone().unwrap();
        let boundary = boundary.clone();
        let handle = handles[slot].clone();
        let fault = fault.to_owned();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("POST /v1/archive/check "));
            let mut length: usize = 0;
            let mut authorized = false;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
                if let Some(value) = line.strip_prefix("Authorization: Bearer ") {
                    authorized = value.trim_end() == handle;
                }
            }
            assert!(authorized);
            assert!((1..1024).contains(&length));
            let mut input = vec![0; length];
            reader.read_exact(&mut input).unwrap();
            let input: Value = serde_json::from_slice(&input).unwrap();
            let challenge = input["challenge"].clone();
            let mut result = input;
            result["boundary"] = boundary;
            result["mode"] = json!(if fault == "weak" { "sample" } else { "all" });
            result["checked"] = json!(fault != "fetching");
            result["custody"] = json!(fault != "fetching");
            result["available"] = json!(fault != "fetching");
            if fault == "stale" {
                result["challenge"] = json!("01".repeat(32));
            }
            let body = json!({"ok":true,"data":result}).to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            )
            .unwrap();
            challenge
        })
    };
    let first = std::array::from_fn::<_, 3, _>(|slot| {
        listen(slot, &listeners[slot], ["stale", "weak", "fetching"][slot])
    });
    for (slot, handle) in handles.iter().enumerate() {
        fixture::write(
            &sampler.join(format!("archive-{}.handle", slot + 1)),
            handle.as_bytes(),
        );
    }
    write_profile(["a", "b", "c"]);
    let status = |command_name| {
        let output = command()
            .args(["node", command_name, "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let complete = |row: &Value| {
        row["data"]["sources"]
            .as_array()
            .is_some_and(|sources| sources.iter().all(|source| source["response"].is_object()))
    };
    let initial = wait_for(|| {
        let row = status("status");
        complete(&row).then_some(row)
    });
    let requests = first.map(|peer| peer.join().unwrap());
    assert_ne!(requests[0], requests[1]);
    assert_ne!(requests[1], requests[2]);
    assert_ne!(requests[0], requests[2]);
    for (source, error) in initial["data"]["sources"].as_array().unwrap().iter().zip([
        "stale-reference",
        "unverified",
        "missing-data",
    ]) {
        assert_eq!(source["error"], error);
        assert_eq!(source["response"]["at"], at);
    }

    // Replace one connection without changing the configured candidate or operators.
    let socket = directories[2].join("api.sock");
    let staging = directories[2].join("next.sock");
    let replacement = UnixListener::bind(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).unwrap();
    let second = [
        listen(0, &listeners[0], ""),
        listen(1, &listeners[1], ""),
        listen(2, &replacement, ""),
    ];
    fs::rename(staging, socket).unwrap();
    listeners[2] = replacement;
    let agreeing = wait_for(|| {
        let row = status("status");
        (complete(&row)
            && row["data"]["warning"]
                .as_str()
                .unwrap()
                .starts_with("All three"))
        .then_some(row)
    });
    for (old, new) in requests.iter().zip(second.map(|peer| peer.join().unwrap())) {
        assert_ne!(old, &new);
    }
    assert_eq!(agreeing["data"]["verified"], boundary);
    assert_eq!(agreeing["data"]["finalized"], boundary);
    assert!(agreeing["data"]["verified_work"].is_null());
    assert_eq!(
        stable_status(status("start-info")),
        stable_status(agreeing.clone())
    );
    let approval = terminal_approval(&home, &data, "node/status", "{}");
    let reply = mcp.call_decided("nacre_node_status", "{}", &approval);
    assert_eq!(
        stable_status(reply["structuredContent"].clone()),
        stable_status(agreeing)
    );

    let third = std::array::from_fn::<_, 3, _>(|slot| listen(slot, &listeners[slot], ""));
    write_profile(["a", "a", "c"]);
    let duplicate = wait_for(|| {
        let row = status("status");
        (complete(&row) && row["data"]["sources"][1]["identity"] == "a").then_some(row)
    });
    for peer in third {
        peer.join().unwrap();
    }
    assert!(
        duplicate["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("pending")
    );
    assert_eq!(
        duplicate["data"]["sources"][0]["error"],
        "permission-denied"
    );
    assert_eq!(
        duplicate["data"]["sources"][1]["error"],
        "permission-denied"
    );
    assert_eq!(
        mcp.call_decided(
            "nacre_node_stop",
            "{}",
            &terminal_approval(&home, &data, "node/stop", "{}")
        )["structuredContent"]["data"]["accepted"],
        true
    );
    assert_eq!(launched.settled(), json!({"code":0,"signal":null}));
    assert!(!data.join("api.sock").exists());
    mcp.close();
}
