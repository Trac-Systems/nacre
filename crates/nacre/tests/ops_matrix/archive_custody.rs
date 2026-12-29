//! Independent archive custody on a disposable NT1 network. A producer in
//! this process mines a short history and serves it from its own sidecar.
//! Three shipping archives (`node start --kind archive --check all`) and
//! one shipping `mining run` miner each have their own home, approved data
//! and import roots, keys and sidecar store; the miner shares host `h1`
//! with the first archive. The case then removes the producer and its
//! data, recovers the tip on a fresh full node and on a three-archive
//! sampler, and finally deletes one archive's data directory and rebuilds
//! it from the surviving archives and the miner. Run inside the loopback
//! sandbox: `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f
//! macos-loopback-only.sb`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_model::Profile;
use nacre_order::node::{Coordinator, InspectionReadBudget, Select};
use nacre_replay::Stage;
use nacre_rules::{GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};
use serde_json::{Value, json};

use super::{
    clients::{Endpoints, Transport},
    fixture::{self, TempTree, traces},
    support::{
        CLI, Chain, Daemon, Home, Install, Producer, Publisher, Seed, Traced, WAIT, adopt,
        directory, eventually, header, hex, mined, preflight, private,
    },
};

/// Blocks the producer mines before the miner joins.
const PRODUCED: u64 = 8;
/// The keyless payouts of the producer and of the miner.
const PRODUCER: Hash = [0x41; 32];
const PAYOUT: Hash = [0x73; 32];
/// The bundle member each host installs from its approved import root.
const BUNDLE: &str = "nt1";
/// The longest scoped handle an archive issues: one session, 8 hours.
const HANDLE_SECONDS: u64 = 28_800;
/// The sampler's agreement texts, at the start of node/status `warning`.
const AGREED: &str = "All three archives report the candidate checked and available. Local work and sample proofs are pending.";
const PENDING: &str = "Archive agreement pending.";
/// The handle request of `SKILL.md`, "Give a sampler its archive handle",
/// with the body and the output file from the environment.
const CURL_HANDLE: &str = r#"umask 077
{ printf 'Authorization: Bearer '; cat "$DATA/api.token"; } |
  curl --silent --show-error --fail --unix-socket "$DATA/api.sock" -H @- \
    -H 'Accept: application/json' -H 'Content-Type: application/json' \
    --data "$BODY" \
    http://localhost/v1/auth/attach |
  sed -n 's/.*"handle":"\([^"]*\)".*/\1/p' > "$OUT""#;
/// Each read waits this long for a reply head, then retries while the
/// writer finishes one long checked step.
const POLL: Duration = Duration::from_millis(250);

const ARCHIVE_OPERATIONS: &[&str] = &[
    "archive/check",
    "chain/block",
    "chain/head",
    "node/logs",
    "node/peers",
    "node/status",
    "node/stop",
    "node/sync",
    "node/transport",
];
const MINER_OPERATIONS: &[&str] = &[
    "chain/head",
    "node/logs",
    "node/peers",
    "node/status",
    "node/stop",
    "node/sync",
    "node/transport",
    "work/mining-status",
];
const SAMPLER_OPERATIONS: &[&str] = &["node/status", "node/stop"];

// ------------------------------------------------------------------- hosts

/// One shipping node: its own home and config, approved data and import
/// roots, keys and sidecar store, as `approve-dir` and `node provision`
/// leave them.
struct Node {
    name: &'static str,
    home: Home,
    import: PathBuf,
    daemon: Option<Daemon>,
    starts: u32,
}

/// A start in progress: the process and its first stdout line.
struct Starting {
    child: Child,
    line: mpsc::Receiver<String>,
}

impl Node {
    fn new(
        parent: &Path,
        (dir, name): (&str, &'static str),
        genesis: &nacre_rules::Genesis,
        operations: &[&str],
    ) -> Self {
        let dir = directory(parent, dir);
        let home = directory(&dir, "home");
        let config = directory(&home, ".nacre");
        let data = directory(&home, "data");
        let import = directory(&dir, "import");
        let bundle = directory(&import, BUNDLE);
        assert_eq!(&fixture::write_node_definition(&bundle), genesis);
        fixture::copy_node_catalog(&bundle);
        fixture::copy_tokenizer(&bundle);
        let node = Self {
            name,
            home: Home {
                home,
                config,
                data,
                genesis: genesis.clone(),
            },
            import,
            daemon: None,
            starts: 0,
        };
        node.approve();
        node.home.grants(operations, &["node/status"]);
        node
    }

    /// The approvals `approve-dir --data` and `--import` record after the
    /// confirmation: each root's path and its device and inode pin.
    fn approve(&self) {
        let pin = |path: &Path| {
            let metadata = fs::metadata(path).unwrap();
            format!("{}:{}", metadata.dev(), metadata.ino())
        };
        let path = self.home.config.join("approvals.json");
        let _ = fs::remove_file(&path);
        private(
            &path,
            &json!({"version":1,"data":self.home.data.canonicalize().unwrap(),
                "import":self.import.canonicalize().unwrap(),
                "data_identity":pin(&self.home.data),"import_identity":pin(&self.import)}),
        );
    }

    /// `node provision --bundle nt1 --genesis ID` into the empty data root.
    fn provision(&self, install: &Install) {
        let id = hex(self.home.genesis.hash());
        let reply = self.home.cli(
            install,
            &["node", "provision", "--bundle", BUNDLE, "--genesis", &id],
            0,
        );
        assert_eq!(
            reply,
            json!({"ok":true,"data":{"genesis":id}}),
            "{}",
            self.name
        );
        assert!(
            self.home.data.join("initial-inputs").is_dir(),
            "{}",
            self.name
        );
        directory(&self.home.data, "sidecar");
    }

    /// Spawn `nacre ARGS --data DATA` and log its output under the home.
    fn spawn(&mut self, install: &Install, args: &[&str]) -> Starting {
        self.starts += 1;
        let mut child = self
            .home
            .command(install)
            .args(args)
            .arg("--data")
            .arg(&self.home.data)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let log = |stream: &str| self.home.home.join(format!("{stream}-{}.log", self.starts));
        let (out_log, err_log) = (log("stdout"), log("stderr"));
        thread::spawn(move || {
            let mut file = fs::File::create(err_log).unwrap();
            let _ = std::io::copy(&mut stderr, &mut file);
        });
        let (send, line) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let _ = send.send(first);
            let mut file = fs::File::create(out_log).unwrap();
            let _ = std::io::copy(&mut reader, &mut file);
        });
        Starting { child, line }
    }

    /// Wait for the startup envelope of a spawned writer and keep it.
    fn started(&mut self, starting: Starting) -> Value {
        let Starting { mut child, line } = starting;
        let line = line.recv_timeout(WAIT).unwrap_or_default();
        let envelope: Value = serde_json::from_str(&line).unwrap_or(json!({"line":line}));
        if envelope["ok"] != true {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{} start {envelope}: {}",
                self.name,
                fs::read_to_string(self.home.home.join(format!("stderr-{}.log", self.starts)))
                    .unwrap_or_default()
            );
        }
        self.daemon = Some(adopt(child));
        envelope["data"].clone()
    }

    fn start(&mut self, install: &Install, args: &[&str]) -> Value {
        let starting = self.spawn(install, args);
        self.started(starting)
    }

    /// A read that retries `unavailable` while the writer starts or runs
    /// one long checked step, within the case deadline.
    fn read(&self, install: &Install, args: &[&str]) -> Value {
        let start = Instant::now();
        loop {
            let output = self
                .home
                .command(install)
                .args(["--json", "--data"])
                .arg(&self.home.data)
                .args(args)
                .output()
                .unwrap();
            let value: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("{} {args:?}: {output:?}", self.name));
            if output.status.code() == Some(0) {
                return value["data"].clone();
            }
            assert!(
                output.status.code() == Some(3) && value["error"]["code"] == "unavailable",
                "{} {args:?}: {value}",
                self.name
            );
            assert!(start.elapsed() < WAIT, "{} {args:?}: {value}", self.name);
            thread::sleep(POLL);
        }
    }

    fn status(&self, install: &Install) -> Value {
        self.read(install, &["node", "status"])
    }

    fn sync(&self, install: &Install) {
        let job = self.read(install, &["node", "sync"]);
        assert!(job["job_id"].is_string(), "{}: {job}", self.name);
    }

    fn key(&self, install: &Install) -> String {
        self.read(install, &["node", "transport"])["key"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn port(&self) -> u16 {
        fs::read_to_string(self.home.data.join("api.port"))
            .unwrap()
            .parse()
            .unwrap()
    }

    fn endpoints(&self) -> Endpoints {
        Endpoints {
            tcp: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, self.port()),
            unix: Endpoints::private_path(&self.home.data),
        }
    }

    /// Issue the scoped `archive/check` read handle a sampler operator
    /// provisions: the host's CLI subject, only that operation, the longest
    /// session the archive allows. It lasts until expiry or restart.
    fn archive_handle(&self) -> String {
        let (network, fork) = self.home.net();
        let bootstrap = fs::read_to_string(self.home.data.join("api.token")).unwrap();
        let input = json!({"principal":CLI,"client":"cli","network":network,"fork":fork,
                           "operations":["archive/check"],"seconds":HANDLE_SECONDS});
        let reply = self.endpoints().post(
            Transport::Unix,
            "/v1/auth/attach",
            &bootstrap,
            &input.to_string(),
            200,
        );
        reply["data"]["handle"].as_str().unwrap().to_owned()
    }

    /// The same handle through the shell commands the operator manual
    /// gives, when this host has `curl`.
    fn archive_handle_with_curl(&self) -> Option<String> {
        if !Path::new("/usr/bin/curl").exists() {
            return None;
        }
        let (network, fork) = self.home.net();
        let body = json!({"principal":CLI,"client":"cli","network":network,"fork":fork,
                          "operations":["archive/check"],"seconds":HANDLE_SECONDS});
        let out = self.home.home.join("archive.handle");
        let output = std::process::Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home.home)
            .env("DATA", &self.home.data)
            .env("BODY", body.to_string())
            .env("OUT", &out)
            .arg("-c")
            .arg(CURL_HANDLE)
            .output()
            .unwrap();
        let handle = fs::read_to_string(&out).unwrap();
        fs::remove_file(out).unwrap();
        let handle = handle.trim_end().to_owned();
        assert!(
            output.status.success() && !handle.is_empty(),
            "{}: curl handle {output:?}",
            self.name
        );
        Some(handle)
    }

    /// Guarded `node stop`, then wait for the writer to exit successfully.
    fn stop(&mut self, install: &Install) {
        if let Some(daemon) = self.daemon.take() {
            daemon.stop(&self.home, install);
        }
    }

    /// The usable peers this node lists, by public transport key.
    fn usable_peers(&self, install: &Install) -> BTreeSet<String> {
        let peers = self.read(install, &["node", "peers"]);
        let peers = peers["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{}: node peers {peers}", self.name))
            .clone();
        peers
            .iter()
            .filter(|peer| peer["usable"] == true)
            .map(|peer| peer["key"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// A private file replaced atomically, as an operator installs a profile or
/// a handle file.
fn replace_private(path: &Path, bytes: &[u8]) {
    let temporary = path.with_extension("tmp");
    let _ = fs::remove_file(&temporary);
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    fs::rename(temporary, path).unwrap();
}

fn height(at: &Value) -> u64 {
    at["height"].as_str().unwrap().parse().unwrap()
}

/// A validating archive that checked every block from genesis in full
/// through the selected head, with this work.
fn assert_verified_from_genesis(name: &str, status: &Value, kind: &str, check: &str) {
    assert_eq!(status["kind"], kind, "{name}: {status}");
    assert_eq!(status["check"], check, "{name}: {status}");
    assert_eq!(status["sync"], "genesis", "{name}: {status}");
    assert_eq!(status["verified"], status["head"], "{name}: {status}");
    assert_eq!(status["checkpoint"], Value::Null, "{name}: {status}");
    if check == "all" {
        assert_eq!(status["skipped"], json!([]), "{name}: {status}");
    }
}

/// Wait until every node reports the same verified head, and return it.
fn same_tip(install: &Install, nodes: &[&Node]) -> Value {
    eventually("one verified tip on every node", || {
        let statuses: Vec<Value> = nodes.iter().map(|node| node.status(install)).collect();
        let first = &statuses[0];
        statuses
            .iter()
            .all(|status| {
                status["head"] == first["head"]
                    && status["verified"] == first["head"]
                    && status["verified_work"] == first["verified_work"]
            })
            .then(|| first.clone())
    })
}

// ----------------------------------------------------------------- sampler

/// The sampler host's private `sampler/` directory: the candidate profile
/// and one scoped read handle per configured archive.
struct Profile3 {
    dir: PathBuf,
    genesis: String,
    directories: [PathBuf; 3],
}

impl Profile3 {
    fn new(sampler: &Node, archives: [&Node; 3]) -> Self {
        Self {
            dir: directory(&sampler.home.data, "sampler"),
            genesis: hex(sampler.home.genesis.hash()),
            directories: archives.map(|archive| archive.home.data.canonicalize().unwrap()),
        }
    }

    fn handle(&self, slot: usize, handle: &str) {
        replace_private(
            &self.dir.join(format!("archive-{}.handle", slot + 1)),
            handle.as_bytes(),
        );
    }

    fn candidate(&self, at: &Value) {
        let sources: Vec<Value> = self
            .directories
            .iter()
            .enumerate()
            .map(|(slot, directory)| {
                json!({"operator":format!("archive-{}", slot + 1),"minimum":"all",
                       "directory":directory})
            })
            .collect();
        let profile = json!({"version":1,"genesis":self.genesis,"split":null,"at":at,
                             "sources":sources});
        replace_private(
            &self.dir.join("profile.json"),
            profile.to_string().as_bytes(),
        );
    }
}

/// The sampler reports the candidate and every source's live result:
/// all three agree, or `pending` names the failing sources.
fn agreement(install: &Install, sampler: &Node, at: &Value) -> Value {
    eventually("archive agreement", || {
        let status = sampler.status(install);
        let sources = status["sources"].as_array()?;
        (status["head"] == *at
            && status["warning"]
                .as_str()
                .is_some_and(|warning| warning.starts_with(AGREED))
            && sources.iter().all(|source| {
                source["error"].is_null()
                    && source["response"]["at"] == *at
                    && source["response"]["custody"] == true
                    && source["response"]["available"] == true
                    && source["response"]["mode"] == "all"
            }))
        .then_some(status)
    })
}

fn pending(install: &Install, sampler: &Node, slot: usize, what: &str) -> Value {
    eventually(what, || {
        let status = sampler.status(install);
        let sources = status["sources"].as_array()?;
        (status["warning"]
            .as_str()
            .is_some_and(|warning| warning.starts_with(PENDING))
            && !sources[slot]["error"].is_null()
            && sources
                .iter()
                .enumerate()
                .all(|(other, source)| other == slot || source["error"].is_null()))
        .then_some(status)
    })
}

// --------------------------------------------------------------- retained

/// Every retained original of one stopped archive, replayed read-only
/// from its genesis journal: per selected height the block ID and exact
/// header, body and payload bytes, the retained siblings, and the installed
/// definition files of its data root.
#[derive(Debug, PartialEq)]
struct Retained {
    blocks: Vec<Original>,
    siblings: Vec<Vec<u8>>,
    objects: BTreeMap<String, Vec<u8>>,
}

/// One selected block's retained input.
#[derive(Debug, PartialEq)]
struct Original {
    id: Hash,
    header: Vec<u8>,
    body: Vec<u8>,
    payloads: BTreeMap<Hash, Vec<u8>>,
}

impl Retained {
    fn read(data: &Path, scratch: &Path, home: &Home) -> Self {
        let table = ParameterTable::private_tiny();
        let genesis = &home.genesis;
        let pool = PoolCommitments::from_raw(
            traces()
                .get(Stage::Genesis, "Pool", &genesis.pool)
                .unwrap()
                .wire(),
            traces()
                .get(Stage::Genesis, "Suites", &genesis.guards)
                .unwrap()
                .wire(),
        )
        .unwrap();
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &GenesisDocuments::pinned().unwrap(),
            &table,
            pool,
        )
        .unwrap();
        let tokenizer = nacre_text::Tokenizer::load(data.join("initial-inputs/tokenizer")).unwrap();
        let mut budget = InspectionReadBudget::from_volume(scratch).unwrap();
        let (blocks, siblings) = Coordinator::inspect(
            (data, scratch),
            &bundle,
            &table,
            Arc::new(tokenizer),
            Traced,
            &mut budget,
            |node| {
                let head = node.read(Select::Head)?.at();
                let mut blocks = Vec::new();
                for height in 1..=head.height {
                    let id = node.read(Select::Height(height))?.at().block_id;
                    let input = node.retained_input(id)?;
                    blocks.push(Original {
                        id,
                        header: input.header,
                        body: input.body,
                        payloads: input.payloads,
                    });
                }
                Ok((blocks, node.orphans().to_vec()))
            },
        )
        .unwrap();
        let mut objects = BTreeMap::new();
        files(&data.join("initial-inputs"), "", &mut objects);
        Self {
            blocks,
            siblings,
            objects,
        }
    }

    fn summary(&self) -> String {
        let payloads: usize = self.blocks.iter().map(|block| block.payloads.len()).sum();
        let bytes: usize = self
            .blocks
            .iter()
            .map(|block| block.header.len() + block.body.len())
            .sum();
        format!(
            "{} headers and {} bodies ({bytes} bytes), {payloads} payloads, {} retained siblings, \
             {} installed definition files",
            self.blocks.len(),
            self.blocks.len(),
            self.siblings.len(),
            self.objects.len()
        )
    }
}

/// Every file below `dir` by relative path, with its bytes.
fn files(dir: &Path, prefix: &str, into: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = format!("{prefix}{}", entry.file_name().into_string().unwrap());
        if entry.file_type().unwrap().is_dir() {
            files(&entry.path(), &format!("{name}/"), into);
        } else {
            into.insert(name, fs::read(entry.path()).unwrap());
        }
    }
}

// -------------------------------------------------------------------- case

#[test]
fn foreground_follow_starts_once_and_respects_cancellation() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let genesis = fixture::write_node_definition(&directory(&tree.0, "definition"));
    let operations = &[
        "jobs/cancel",
        "jobs/status",
        "node/status",
        "node/stop",
        "work/mining-status",
    ];
    let mut miner = Node::new(&tree.0, ("m", "miner"), &genesis, operations);
    let mut full = Node::new(&tree.0, ("f", "full node"), &genesis, ARCHIVE_OPERATIONS);
    for node in [&miner, &full] {
        assert!(fs::read_dir(&node.home.data).unwrap().next().is_none());
        node.provision(&install);
        assert!(!node.home.data.join("follow/job.json").exists());
    }
    let payout = hex(PAYOUT);
    private(
        &miner.home.config.join("mining.json"),
        &json!({"version":1,"payout":payout,"threads":1}),
    );
    let _seed = Seed::start(&install, &[&miner.home.sidecar(), &full.home.sidecar()]);
    let start = ["--json", "node", "start"];
    let mining = ["--json", "mining", "run", "--payout", &payout];
    let saved = miner.home.data.join("follow/job.json");
    let record = || serde_json::from_slice::<Value>(&fs::read(&saved).unwrap()).unwrap();

    full.start(&install, &start);
    assert!(full.home.data.join("follow/job.json").is_file());
    miner.start(&install, &mining);
    let first = record();
    let id = hex(serde_json::from_value(first["id"].clone()).unwrap());
    let job_status = ["jobs", "status", "--job-id", &id];
    let mining_status = ["work", "mining-status", &payout];
    eventually(
        "miner searches a template without an explicit sync request",
        || {
            let status = miner.read(&install, &mining_status);
            (status["active"] == true && status["template"].is_string()).then_some(())
        },
    );
    eventually("full node follows without an explicit sync request", || {
        (full.status(&install)["following"] == true).then_some(())
    });
    miner.stop(&install);

    miner.start(&install, &mining);
    assert_eq!(record()["id"], first["id"]);
    assert_eq!(miner.read(&install, &job_status)["job_id"], id);
    assert_eq!(
        miner.read(&install, &["jobs", "cancel", "--job-id", &id])["accepted"],
        true
    );
    assert_eq!(miner.read(&install, &job_status)["state"], "cancelled");
    miner.stop(&install);
    let cancelled = fs::read(&saved).unwrap();

    miner.start(&install, &mining);
    assert_eq!(fs::read(&saved).unwrap(), cancelled);
    assert_eq!(miner.read(&install, &job_status)["state"], "cancelled");
    assert_eq!(miner.status(&install)["follow_reason"], "cancelled");
    assert_eq!(miner.read(&install, &mining_status)["active"], false);

    // The owner can still start a replacement and retrieve the same job.
    let mut explicit = operations.to_vec();
    explicit.push("node/sync");
    miner.home.grants(&explicit, &["node/status"]);
    let replacement = miner.read(&install, &["node", "sync"]);
    assert_ne!(replacement["job_id"], id);
    assert_eq!(miner.read(&install, &["node", "sync"]), replacement);
    miner.stop(&install);
    full.stop(&install);
}

/// Step a: three validating archives and a miner start together on one
/// network, each archive verifies from genesis and the miner's blocks
/// reach every archive. Step b: without the producer, a fresh full node
/// and a three-archive sampler reach the same tip; agreement stays pending
/// with one archive stopped or answering without custody. Step c: a lost
/// archive data directory is provisioned again and rebuilt from the
/// surviving archives and the miner, verifies from genesis, serves
/// `archive/check` again and retains the same originals as the survivors.
#[test]
#[ignore = "long: run in the loopback sandbox with --ignored --exact"]
fn archives_beside_a_miner() {
    let started = Instant::now();
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let lap = |what: &str| println!("[{:>5.0} s] {what}", started.elapsed().as_secs_f64());

    // The producer: an in-process archive on the NT1 definition mining
    // empty keyless blocks with real light-VM work, served from its own
    // sidecar store.
    let producer_root = directory(&tree.0, "p");
    let producer_home = Home::new(&producer_root, "home");
    let genesis = producer_home.genesis.clone();
    let blocks = mined("archive-custody-v1", &producer_home, || {
        let mut producer = Producer::open(&producer_home, &directory(&producer_root, "archive"));
        for height in 1..=PRODUCED {
            producer.extend(PRODUCER, genesis.time_ms + height * 600_000);
        }
        vec![producer.blocks]
    })
    .remove(0);
    let chain = Chain::from_inputs(genesis.hash(), &blocks);
    assert_eq!(chain.height(), PRODUCED);
    lap(&format!("producer history of {PRODUCED} blocks"));

    // Three hosts. h1 runs archive a1 next to the miner m, each with its
    // own home, roots, keys and service.
    let hosts = ["h1", "h2", "h3"].map(|name| directory(&tree.0, name));
    let mut a1 = Node::new(&hosts[0], ("a", "a1"), &genesis, ARCHIVE_OPERATIONS);
    let mut miner = Node::new(&hosts[0], ("m", "miner"), &genesis, MINER_OPERATIONS);
    let mut a2 = Node::new(&hosts[1], ("a", "a2"), &genesis, ARCHIVE_OPERATIONS);
    let mut a3 = Node::new(&hosts[2], ("a", "a3"), &genesis, ARCHIVE_OPERATIONS);
    for node in [&a1, &miner, &a2, &a3] {
        node.provision(&install);
    }
    // The archive and the miner share h1: each service keeps to its own
    // caps (limits.json in its own config directory).
    private(
        &a1.home.config.join("limits.json"),
        &json!({"version":1,"threads":2,"memory_mib":4096}),
    );
    private(
        &miner.home.config.join("limits.json"),
        &json!({"version":1,"threads":4,"memory_mib":8192}),
    );
    private(
        &miner.home.config.join("mining.json"),
        &json!({"version":1,"payout":hex(PAYOUT)}),
    );

    let producer_store = directory(&producer_root, "sidecar");
    let seed = Seed::start(
        &install,
        &[
            &producer_store,
            &a1.home.sidecar(),
            &a2.home.sidecar(),
            &a3.home.sidecar(),
            &miner.home.sidecar(),
        ],
    );
    let publisher = Publisher::start(
        &install,
        &producer_store,
        &seed,
        producer_home.hello(vec![5, 6]),
        chain.clone(),
    );

    // ------------------------------------------------------------ step a
    let archive = [
        "node", "start", "--json", "--kind", "archive", "--check", "all",
    ];
    let mining = ["--json", "mining", "run", "--payout", &hex(PAYOUT)];
    let starting = [
        a1.spawn(&install, &archive),
        a2.spawn(&install, &archive),
        a3.spawn(&install, &archive),
        miner.spawn(&install, &mining),
    ];
    let mut reports = Vec::new();
    for (node, starting) in [&mut a1, &mut a2, &mut a3, &mut miner]
        .into_iter()
        .zip(starting)
    {
        reports.push(node.started(starting));
    }
    for report in &reports[..3] {
        assert_eq!(report["kind"], "archive", "{report}");
        assert_eq!(report["check"], "all", "{report}");
    }
    assert_eq!(reports[3]["payout"], hex(PAYOUT), "{}", reports[3]);
    for node in [&a1, &a2, &a3, &miner] {
        node.sync(&install);
    }
    lap("three archives and the miner started together");

    // No clash: four writers with their own ports, sockets, locks, roots
    // and transport identities.
    let nodes = [&a1, &a2, &a3, &miner];
    let ports: BTreeSet<u16> = nodes.iter().map(|node| node.port()).collect();
    assert_eq!(ports.len(), 4, "{ports:?}");
    let sockets: BTreeSet<PathBuf> = nodes
        .iter()
        .map(|node| Endpoints::private_path(&node.home.data))
        .collect();
    assert_eq!(sockets.len(), 4);
    assert!(sockets.iter().all(|socket| socket.exists()));
    let keys: Vec<String> = nodes.iter().map(|node| node.key(&install)).collect();
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 4, "{keys:?}");
    // One writer per data root, and each home approves only its own.
    let second = a1.home.cli(
        &install,
        &["node", "start", "--kind", "archive", "--check", "all"],
        3,
    );
    assert_eq!(second["error"]["code"], "busy", "{second}");
    let mut miner_again = miner.home.command(&install);
    let output = miner_again
        .args([
            "--json",
            "mining",
            "run",
            "--payout",
            &hex(PAYOUT),
            "--data",
        ])
        .arg(&miner.home.data)
        .output()
        .unwrap();
    let refused: Value =
        serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(refused["error"]["code"], "busy", "{refused}");
    let crossed = miner
        .home
        .command(&install)
        .args(["--json", "--data"])
        .arg(&a1.home.data)
        .args(["node", "status"])
        .output()
        .unwrap();
    let crossed: Value = serde_json::from_slice(&crossed.stdout).unwrap();
    assert_eq!(crossed["error"]["code"], "permission-denied", "{crossed}");
    println!(
        "  ok: ports {ports:?}, four sockets, four transport keys; a second writer on a1 and \
         on the miner is busy; the miner's home cannot open a1's root"
    );

    let produced = hex(chain.tip());
    for archive in [&a1, &a2, &a3] {
        let status = eventually(&format!("{} at the producer tip", archive.name), || {
            let status = archive.status(&install);
            (height(&status["verified"]) >= PRODUCED).then_some(status)
        });
        assert_verified_from_genesis(archive.name, &status, "archive", "all");
        let block = archive.read(
            &install,
            &[
                "chain",
                "block",
                "--source",
                &json!({"height":PRODUCED.to_string()}).to_string(),
            ],
        );
        assert_eq!(block["id"], produced, "{}: {block}", archive.name);
    }
    lap(&format!(
        "each archive verified from genesis through the producer tip {produced}"
    ));

    // The miner mines on the archives' tip and every archive checks its
    // blocks in full.
    let mined_tip = eventually("a block mined by the miner on every archive", || {
        let status = a1.status(&install);
        (height(&status["verified"]) > PRODUCED).then_some(status["verified"].clone())
    });
    let mining = miner.read(&install, &["work", "mining-status", &hex(PAYOUT)]);
    assert_eq!(mining["payout"], hex(PAYOUT), "{mining}");
    println!("  miner status: {mining}");
    let tip = same_tip(&install, &[&a1, &a2, &a3, &miner]);
    for archive in [&a1, &a2, &a3] {
        assert_verified_from_genesis(archive.name, &archive.status(&install), "archive", "all");
    }
    let logs = a1.read(&install, &["node", "logs"]);
    println!("  a1 logs: {logs}");
    println!("  a1 status: {}", a1.status(&install));
    lap(&format!(
        "miner block {} checked by all three archives (agreed tip {})",
        mined_tip, tip["head"]
    ));
    let usable = a1.usable_peers(&install);
    assert!(usable.contains(&keys[3]), "a1 lists the miner: {usable:?}");

    // ------------------------------------------------------------ step b
    // The producer and its data are gone.
    publisher.shutdown();
    fs::remove_dir_all(&producer_root).unwrap();
    assert!(!producer_root.exists());
    lap("producer and its data removed");

    let recovery = directory(&tree.0, "r");
    let mut full = Node::new(
        &recovery,
        ("f", "fresh full node"),
        &genesis,
        ARCHIVE_OPERATIONS,
    );
    full.provision(&install);
    let report = full.start(&install, &["node", "start", "--json", "--check", "all"]);
    assert_eq!(report["kind"], "full", "{report}");
    full.sync(&install);
    let recovered = same_tip(&install, &[&a1, &a2, &a3, &full]);
    assert_verified_from_genesis(full.name, &full.status(&install), "full", "all");
    assert!(height(&recovered["head"]) > PRODUCED, "{recovered}");
    lap(&format!(
        "fresh full node recovered tip {} without the producer",
        recovered["head"]
    ));

    let mut sampler = Node::new(&recovery, ("s", "sampler"), &genesis, SAMPLER_OPERATIONS);
    sampler.provision(&install);
    let profile = Profile3::new(&sampler, [&a1, &a2, &a3]);
    // a1's handle comes from the documented shell commands where `curl`
    // exists, the others from the same control through the test client.
    match a1.archive_handle_with_curl() {
        Some(handle) => {
            profile.handle(0, &handle);
            println!("  ok: a1's handle issued with the documented curl commands");
        }
        None => profile.handle(0, &a1.archive_handle()),
    }
    profile.handle(1, &a2.archive_handle());
    profile.handle(2, &a3.archive_handle());
    let candidate = recovered["head"].clone();
    profile.candidate(&candidate);
    let report = sampler.start(&install, &["node", "start", "--json", "--kind", "sampler"]);
    assert_eq!(report["kind"], "sampler", "{report}");
    let agreed = agreement(&install, &sampler, &candidate);
    println!("  sampler: {}", agreed["sources"]);
    lap(&format!(
        "sampler agreement with all three archives at {candidate}"
    ));

    // One archive stopped: pending. Its restart ends the old handle; the
    // operator issues a new one.
    a2.stop(&install);
    let stopped = pending(&install, &sampler, 1, "pending with a2 stopped");
    println!("  a2 stopped: {}", stopped["sources"][1]);
    a2.start(&install, &archive);
    let stale = pending(&install, &sampler, 1, "pending on a2's old handle");
    println!("  a2 restarted, old handle: {}", stale["sources"][1]);
    profile.handle(1, &a2.archive_handle());
    agreement(&install, &sampler, &candidate);
    lap("pending while a2 stopped or on its old handle, agreement after a new handle");

    // One archive answering without custody: a retained record is missing.
    let record = a3.home.data.join("chain/00000000000000000001.nbe");
    let withheld = a3.home.home.join("withheld.nbe");
    fs::rename(&record, &withheld).unwrap();
    let disagreeing = pending(&install, &sampler, 2, "pending while a3 lacks a record");
    println!("  a3 without a record: {}", disagreeing["sources"][2]);
    assert_eq!(disagreeing["sources"][2]["error"], "missing-data");
    assert_eq!(disagreeing["sources"][2]["response"]["custody"], false);
    fs::rename(&withheld, &record).unwrap();
    agreement(&install, &sampler, &candidate);
    lap("pending while a3 answered without custody, agreement after the record returned");
    full.stop(&install);

    // ------------------------------------------------------------ step c
    // a3 loses its data directory. Its operator approves and provisions an
    // empty one and starts the archive again. Only a1, a2 and the miner
    // hold the history now.
    a3.daemon.take().unwrap().kill();
    fs::remove_dir_all(&a3.home.data).unwrap();
    pending(&install, &sampler, 2, "pending while a3 is lost");
    directory(&a3.home.home, "data");
    a3.approve();
    a3.provision(&install);
    let report = a3.start(&install, &archive);
    assert_eq!(report["kind"], "archive", "{report}");
    assert_eq!(report["head"]["height"], "0", "{report}");
    a3.sync(&install);
    let rebuilt = same_tip(&install, &[&a1, &a2, &a3]);
    assert_verified_from_genesis(a3.name, &a3.status(&install), "archive", "all");
    let peers = a3.usable_peers(&install);
    let survivors: BTreeSet<String> = [&keys[0], &keys[1], &keys[3]]
        .into_iter()
        .cloned()
        .collect();
    assert!(peers.is_subset(&survivors), "{peers:?}");
    assert!(!peers.is_empty());
    lap(&format!(
        "a3 rebuilt from {} peers to {} and verified from genesis",
        peers.len(),
        rebuilt["head"]
    ));
    let before = pending(&install, &sampler, 2, "pending until a3's new handle");
    println!("  a3 rebuilt, no handle yet: {}", before["sources"][2]);
    profile.handle(2, &a3.archive_handle());
    agreement(&install, &sampler, &candidate);

    // Freeze the tip, then require agreement at the final tip and compare
    // the retained originals of all three archives.
    miner.stop(&install);
    let last = same_tip(&install, &[&a1, &a2, &a3]);
    profile.candidate(&last["head"]);
    agreement(&install, &sampler, &last["head"]);
    lap(&format!(
        "sampler agreement at the final tip {}",
        last["head"]
    ));
    sampler.stop(&install);
    for archive in [&mut a1, &mut a2, &mut a3] {
        archive.stop(&install);
    }
    let scratch = directory(&tree.0, "x");
    let retained: Vec<Retained> = [&a1, &a2, &a3]
        .iter()
        .enumerate()
        .map(|(index, archive)| {
            Retained::read(
                &archive.home.data,
                &directory(&scratch, &index.to_string()),
                &archive.home,
            )
        })
        .collect();
    assert_eq!(retained[2], retained[0], "a3 against a1");
    assert_eq!(retained[2], retained[1], "a3 against a2");
    assert_eq!(retained[0].blocks.len() as u64, height(&last["head"]));
    for (height, block) in retained[0].blocks.iter().enumerate() {
        let (id, fields) = header(&block.header);
        assert_eq!(id, block.id, "header ID at height {}", height + 1);
        let producer = fields.producer;
        let expected = if height < PRODUCED as usize {
            PRODUCER
        } else {
            PAYOUT
        };
        assert_eq!(producer, expected, "producer at height {}", height + 1);
    }
    lap(&format!(
        "retained originals match on all three archives: {}",
        retained[0].summary()
    ));
    drop(seed);
}
