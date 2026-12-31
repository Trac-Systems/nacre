//! The shipping `mining run` and the in-process host
//! runner on checked templates.

#[path = "../pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../../src/mining.rs"]
#[allow(dead_code, reason = "This case drives the keyless host runner only")]
pub(super) mod mining;

use super::fixture;

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, OpenOptions},
    io::{BufRead, BufReader, Write},
    num::NonZeroUsize,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use mining::host::{Activity, Host, Mined, Runner};
use mining::lifecycle::{SigningState, WorkFailure};
use mining::pool::PoolRefusal;
use nacre_codec::{Decode, Encode, Hash, HashContext, Network, h};
use nacre_exam::{CatalogSource, ObjectKey};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, CheckedWorkRequest, CheckedWorkTemplate, WorkSearchBudget,
    node::{Check, Coordinator, Failure, MiningMode, Select},
    work_hash,
};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments, check_work_digest};
use serde_json::{Value, json};

pub(super) const PAYOUT: Hash = [0x73; 32];
const OTHER: Hash = [0x74; 32];
// Grant policy rows list operations in strictly ascending order.
const OPERATIONS: &[&str] = &[
    "chain/head",
    "node/status",
    "node/stop",
    "work/mining-status",
];
/// Shipping startup, dataset setup and one rowless hit on a loaded host.
const MINING_WAIT: Duration = Duration::from_secs(1_200);

/// The shipping rowless lifecycle, then the in-process scored pool template.
pub(super) fn keyless_host() {
    shipping_rowless_lifecycle();
    scored_pool_template();
}

pub(super) fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

/// A private file as the host writes its configuration.
pub(super) fn private_file(path: &Path, value: &Value) {
    let _ = fs::remove_file(path);
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(value.to_string().as_bytes())
        .unwrap();
}

pub(super) struct Shipping {
    _tree: fixture::TempTree,
    home: PathBuf,
    pub(super) config: PathBuf,
    pub(super) data: PathBuf,
}

impl Shipping {
    pub(super) fn new() -> Self {
        let tree = fixture::TempTree::new();
        let home = tree.0.join("home");
        let config = home.join(".nacre");
        let data = tree.0.join("data");
        for dir in [&home, &config, &data] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        private_file(
            &config.join("approvals.json"),
            &json!({"version": 1, "data": data}),
        );
        Self {
            _tree: tree,
            home,
            config,
            data,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nacre"));
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .current_dir(&self.home)
            .stdin(Stdio::null());
        command
    }

    fn mining_args(&self, extra: &[&str]) -> Vec<String> {
        let mut args = ["--json", "mining", "run", "--data"]
            .map(String::from)
            .to_vec();
        args.push(self.data.to_str().unwrap().into());
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        args
    }

    /// A `mining run` that ends at startup with a JSON failure.
    pub(super) fn refused(&self, extra: &[&str]) -> (Option<i32>, Value) {
        let output = self
            .command()
            .args(self.mining_args(extra))
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        (output.status.code(), envelope(&output))
    }

    pub(super) fn cli(&self, args: &[&str]) -> Value {
        let output = self
            .command()
            .args(["--json", "--data"])
            .arg(&self.data)
            .args(args)
            .output()
            .unwrap();
        envelope(&output)
    }

    pub(super) fn configure(&self, payout: Hash, grant: Option<Hash>) {
        // The private fixture network has no peers: it mines isolated.
        let mut fields = json!({"version": 1, "payout": hex(payout), "isolated": true});
        if let Some(grant) = grant {
            fields["grant"] = hex(grant).into();
        }
        private_file(&self.config.join("mining.json"), &fields);
    }

    fn grant(&self, network: u32) {
        self.grant_operations(network, OPERATIONS);
    }

    /// Select the CLI principal and grant it these operations, which
    /// must be listed in ascending order.
    pub(super) fn grant_operations(&self, network: u32, operations: &[&str]) {
        private_file(
            &self.config.join("cli.json"),
            &json!({"version": 1, "principal": "operator", "network": network, "fork": 0}),
        );
        private_file(
            &self.config.join("grants.json"),
            &json!({"version": 1, "grants": [{
                "client": "cli", "principal": "operator", "network": network,
                "fork": 0, "operations": operations,
            }]}),
        );
    }

    /// The dashboard page's saved start of the host miner for this data
    /// directory, mining for `payout` with `threads` search threads. The
    /// private fixture network has no peers: it mines isolated. The start
    /// is bound to the directory's approved path and its device and inode.
    pub(super) fn save_page_start(&self, payout: Hash, threads: u32) {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(&self.data).unwrap();
        let mut data = blake3::Hasher::new();
        data.update(self.data.as_os_str().as_encoded_bytes());
        data.update(&[0]);
        data.update(format!("{}:{}", metadata.dev(), metadata.ino()).as_bytes());
        let data = data.finalize();
        private_file(
            &self.config.join("mining.json"),
            &json!({"version": 1, "payout": hex(payout), "isolated": true,
                    "threads": threads, "start": true, "data": data.to_hex().as_str()}),
        );
    }

    /// Start the foreground runner and return it with its startup report.
    pub(super) fn start(&self) -> (Miner, Value) {
        self.spawn(self.mining_args(&["--payout", &hex(PAYOUT)]))
    }

    /// Start a plain `node start`, which resumes a saved page start, and
    /// return it with its startup report.
    pub(super) fn start_node(&self) -> (Miner, Value) {
        let mut args = ["--json", "node", "start", "--data"]
            .map(String::from)
            .to_vec();
        args.push(self.data.to_str().unwrap().into());
        self.spawn(args)
    }

    fn spawn(&self, args: Vec<String>) -> (Miner, Value) {
        let mut child = self
            .command()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).unwrap();
            let _ = send.send(line);
        });
        let line = receive.recv_timeout(Duration::from_secs(300)).unwrap();
        let started: Value = serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("startup line {line:?}: {:?}", child.try_wait()));
        (Miner(Some(child)), started)
    }

    /// Wait until the served head reaches `height`.
    pub(super) fn wait_for(&self, height: u64, miner: &mut Miner) -> (u64, String) {
        self.wait_within(height, miner, MINING_WAIT)
    }

    /// Wait up to `wait` until the served head reaches `height`.
    pub(super) fn wait_within(
        &self,
        height: u64,
        miner: &mut Miner,
        wait: Duration,
    ) -> (u64, String) {
        let end = Instant::now() + wait;
        loop {
            let exited = miner.child().try_wait().unwrap();
            let head = self.cli(&["chain", "head"]);
            // The foreground startup report can arrive before the local API
            // starts serving requests.
            let starting = head["error"]["code"] == "unavailable";
            if exited.is_some() || (head["ok"] != true && !starting) {
                let child = miner.0.take().unwrap();
                let _ = std::process::Command::new("kill")
                    .arg(child.id().to_string())
                    .status();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "head {head} after runner exit {exited:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            if !starting {
                let head = (
                    head["data"]["height"].as_str().unwrap().parse().unwrap(),
                    head["data"]["block_id"].as_str().unwrap().to_owned(),
                );
                if head.0 >= height {
                    return head;
                }
            }
            assert!(Instant::now() < end, "no block at height {height}");
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    pub(super) fn mining_status(&self) -> Value {
        let status = self.cli(&["work", "mining-status", &hex(PAYOUT)]);
        assert_eq!(status["ok"], true, "{status}");
        status["data"].clone()
    }

    /// Accept a clear `node/stop` and wait for the runner to drain and exit.
    pub(super) fn stop(&self, mut miner: Miner) -> Output {
        let stop = self.cli(&["node", "stop"]);
        assert_eq!(stop, json!({"ok": true, "data": {"accepted": true}}));
        let end = Instant::now() + Duration::from_secs(300);
        while miner.child().try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "the runner did not drain");
            std::thread::sleep(Duration::from_millis(200));
        }
        miner.0.take().unwrap().wait_with_output().unwrap()
    }
}

/// The foreground runner process, killed if a check fails first.
pub(super) struct Miner(Option<Child>);

impl Miner {
    fn child(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }
}

impl Drop for Miner {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn envelope(output: &Output) -> Value {
    let line = output.stdout.split(|byte| *byte == b'\n').next().unwrap();
    serde_json::from_slice(line).unwrap_or_else(|_| panic!("JSON envelope: {output:?}"))
}

pub(super) fn error_code(value: &Value) -> &str {
    value["error"]["code"].as_str().unwrap_or_default()
}

fn shipping_rowless_lifecycle() {
    let host = Shipping::new();
    let genesis = fixture::write_node_definition(&host.data);
    fixture::copy_node_catalog(&host.data);
    fixture::copy_tokenizer(&host.data);
    host.grant(genesis.network.id());

    // A grant can only be selected by the protected host configuration.
    let (_, unconfigured) = host.refused(&["--payout", &hex(PAYOUT)]);
    assert_eq!(
        error_code(&unconfigured),
        "permission-denied",
        "{unconfigured}"
    );
    let (_, backed) = host.refused(&["--payout", &hex(PAYOUT), "--grant", &hex(OTHER)]);
    assert_eq!(error_code(&backed), "permission-denied", "{backed}");
    host.configure(PAYOUT, Some(OTHER));
    let (_, wrong_grant) = host.refused(&["--payout", &hex(PAYOUT), "--grant", &hex(PAYOUT)]);
    assert_eq!(
        error_code(&wrong_grant),
        "permission-denied",
        "{wrong_grant}"
    );
    host.configure(OTHER, None);
    let (_, changed) = host.refused(&["--payout", &hex(PAYOUT)]);
    assert_eq!(error_code(&changed), "permission-denied", "{changed}");
    host.configure(PAYOUT, None);

    // Start rowless on the genesis head. The startup report is the host's
    // MiningStatus: configured payout, no grant, nothing at risk, locked.
    let started = Instant::now();
    let (mut miner, report) = host.start();
    println!("shipping mining run reported {report}");
    assert_eq!(report["ok"], true, "{report}");
    let status = &report["data"];
    assert_eq!(status["payout"], hex(PAYOUT));
    assert_eq!(status["at"]["height"], "0");
    assert_eq!(status["at"]["block_id"], hex(genesis.hash()));
    assert_eq!(status["active"], true);
    assert_eq!(status["mode"], "idle");
    assert_eq!(status["template"], Value::Null);
    assert_eq!(status["configured"], Value::Null);
    assert_eq!(status["grant"], Value::Null);
    assert_eq!(status["usable_bond"], "0");
    assert_eq!(status["remaining_risk"], "0");
    // One writer: a second runner or node finds the root busy.
    let (_, second) = host.refused(&["--payout", &hex(PAYOUT)]);
    assert_eq!(error_code(&second), "busy", "{second}");

    let first = host.wait_for(1, &mut miner);
    println!(
        "first rowless block after {:?}: {first:?}",
        started.elapsed()
    );
    let remote = host.mining_status();
    assert_eq!(remote["payout"], hex(PAYOUT));
    assert_eq!(remote["active"], true, "{remote}");
    assert_eq!(remote["bond"], "0");
    assert_eq!(remote["required"], "0");
    let output = host.stop(miner);
    assert!(output.status.success(), "{output:?}");

    // Restart on the new head: no stale template, then the next block.
    let (mut miner, report) = host.start();
    assert_eq!(report["ok"], true, "{report}");
    let restarted: u64 = report["data"]["at"]["height"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(restarted >= first.0, "{report}");
    assert_eq!(report["data"]["template"], Value::Null);
    assert_eq!(report["data"]["mode"], "idle");
    assert_eq!(report["data"]["active"], true);
    let next = host.wait_for(restarted + 1, &mut miner);
    let output = host.stop(miner);
    assert!(output.status.success(), "{output:?}");
    println!("restarted runner at {restarted} mined {next:?}");

    // The archive holds keyless rowless blocks for the configured payout.
    let node = open_archive(&host.data, &genesis);
    let head = node.read(Select::Head).unwrap().at();
    assert!(head.height > restarted);
    for height in 1..=head.height {
        let pin = node.read(Select::Height(height)).unwrap();
        let header = pin.header().unwrap();
        assert_eq!(header.producer, PAYOUT, "height {height}");
        assert_eq!(header.bond, 0);
        assert!(header.score_auth.is_none());
        assert_eq!((header.item_count, header.gain), (0, 0));
    }
}

pub(super) fn open_archive(data: &Path, genesis: &nacre_rules::Genesis) -> Coordinator<Directory> {
    let table = ParameterTable::private_tiny();
    let objects = fixture_genesis_objects(repository()).unwrap();
    let object = |kind, id| objects.get(kind, &id).unwrap().wire();
    let pool = PoolCommitments::from_raw(
        object("Pool", genesis.pool),
        object("Suites", genesis.guards),
    )
    .unwrap();
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        Profile::NacreTiny,
        &live_documents(&repository()).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    assert_eq!(&bundle.genesis, genesis);
    Coordinator::open(
        data,
        &bundle,
        &table,
        std::sync::Arc::new(tokenizer()),
        Directory(data.join("objects")),
        vec![],
        Check::Sample,
    )
    .unwrap()
}

/// The catalog objects the shipping node reads by ID.
#[derive(Clone)]
pub(super) struct Directory(pub(super) PathBuf);

impl CatalogSource for Directory {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        match fs::read(self.0.join(hex(key.id))) {
            Ok(bytes) => {
                assert!(bytes.len() <= max);
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => panic!("catalog object: {error}"),
        }
    }
}

fn repository() -> PathBuf {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).to_path_buf()
}

fn tokenizer() -> nacre_text::Tokenizer {
    nacre_text::Tokenizer::load(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned profile 0 tokenizer directory"),
    )
    .expect("pinned profile 0 tokenizer bundle")
}

#[derive(Clone, Copy)]
struct Source<'a>(&'a TraceFile);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

/// A published rate and the number of activities published before it.
type Rate = (usize, Option<u64>);

/// The in-process host: the checked node under one lock and a stop flag.
struct Local<'a> {
    node: Arc<Mutex<Coordinator<Source<'a>>>>,
    stop: Arc<AtomicBool>,
    published: Arc<Mutex<Vec<&'static str>>>,
    rates: Arc<Mutex<Vec<Rate>>>,
    generation: AtomicU64,
    advance_on_stage: bool,
}

impl<'a> Local<'a> {
    fn new(node: Coordinator<Source<'a>>) -> Self {
        Self {
            node: Arc::new(Mutex::new(node)),
            stop: Arc::default(),
            published: Arc::default(),
            rates: Arc::default(),
            generation: AtomicU64::default(),
            advance_on_stage: false,
        }
    }
}

impl<'a> Host for Local<'a> {
    type Source = Source<'a>;
    type Data = nacre_exam::Public;
    type Error = WorkFailure;

    fn node<T>(
        &self,
        run: impl FnOnce(&mut Coordinator<Source<'a>>) -> Result<T, WorkFailure>,
    ) -> Result<T, WorkFailure> {
        if self.stopping() {
            return Err(WorkFailure::Stale);
        }
        run(&mut self.node.lock().unwrap())
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn stage(
        &self,
        _: &[Hash],
        stage: impl FnOnce(&mut Coordinator<Source<'a>>) -> Result<Mined, WorkFailure>,
    ) -> Result<Mined, WorkFailure> {
        self.node(|node| {
            if self.advance_on_stage {
                self.generation.fetch_add(1, Ordering::Release);
            }
            stage(node)
        })
    }

    fn publish(&mut self, activity: Activity<'_>) -> Result<(), WorkFailure> {
        self.published.lock().unwrap().push(match activity {
            Activity::Stopped => "stopped",
            Activity::Idle | Activity::Finished(_) => "idle",
            Activity::Candidate(record) if record.mode == MiningMode::Rowless => "rowless",
            Activity::Candidate(_) => "checked",
        });
        Ok(())
    }

    fn hash_rate(&self, rate: Option<u64>) {
        let before = self.published.lock().unwrap().len();
        self.rates.lock().unwrap().push((before, rate));
    }

    fn transient(error: &WorkFailure) -> bool {
        matches!(error, WorkFailure::Node(Failure::Pending))
    }
}

fn solve_fixture_work(input: &mut nacre_order::node::BlockInput, key: Hash) -> u128 {
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    loop {
        match header.verify_work(&key) {
            Ok(()) => break,
            Err(nacre_codec::Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("fixture light work: {error}"),
        }
    }
    input.header = header.encode_to_vec();
    header.nonce
}

fn workers() -> NonZeroUsize {
    std::thread::available_parallelism().map_or(NonZeroUsize::MIN, |available| {
        available.min(NonZeroUsize::new(6).unwrap())
    })
}

#[test]
fn empty_hit_yields_to_input_released_at_admission() {
    let table = ParameterTable::private_tiny();
    let objects = fixture_genesis_objects(repository()).unwrap();
    let object = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &live_documents(&repository()).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    let dir = Scratch::new();
    let node = Coordinator::open(
        &dir.0,
        &bundle,
        &table,
        Arc::new(tokenizer()),
        Source(&objects),
        vec![],
        Check::All,
    )
    .unwrap();
    let time = mining::host::child_time(&node, 0).unwrap();
    let parent = node.read(Select::Head).unwrap().snapshot();
    let (mut input, _, key) = node.prepare_empty_block(parent, PAYOUT, time).unwrap();
    let nonce = solve_fixture_work(&mut input, key);
    let mut local = Local::new(node);
    local.advance_on_stage = true;
    let (published, rates) = (Arc::clone(&local.published), Arc::clone(&local.rates));
    let mut runner = Runner::start(local, PAYOUT, workers()).unwrap();
    let mut seen = None;
    let mut first_round = Some(time);
    runner
        .run(
            || {
                first_round
                    .take()
                    .expect("one bounded search should reach admission")
            },
            u64::try_from(nonce + 1).unwrap(),
            |mined| {
                seen = Some(matches!(mined, Mined::Stale));
                true
            },
        )
        .unwrap();
    assert_eq!(runner.host().generation(), 1);
    assert_eq!(seen, Some(true));
    assert_eq!(
        nacre_order::node::At::from(runner.status().unwrap().node.at),
        parent.head
    );
    assert!(matches!(
        runner.search(time, nonce, 1, |_, _| {}).unwrap(),
        Mined::Staged(_)
    ));
    runner.drain().unwrap();

    // Neither search goes on with a range of the other, so each drops the
    // last rate right before its template shows. No rate is a zero.
    let (published, rates) = (published.lock().unwrap(), rates.lock().unwrap());
    let templates: Vec<_> = (0..published.len())
        .filter(|&at| published[at] == "rowless")
        .collect();
    let dropped: Vec<_> = rates
        .iter()
        .filter_map(|&(at, rate)| rate.is_none().then_some(at))
        .collect();
    assert_eq!(templates.len(), 2, "{published:?}");
    assert_eq!(dropped, templates, "{rates:?}");
    assert!(!rates.iter().any(|&(_, rate)| rate == Some(0)), "{rates:?}");
}

fn scored_pool_template() {
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_edit::{EditPayload, Op};
    use nacre_exam::{Catalog, CatalogPins, ExamHistory, ExamTrial};
    use nacre_ledger::{AuthRule, AuthorityContent, Proof, Signer, SigningContext};
    use nacre_order::{DelayProof, DrawInput, OrderParameters, TrialHeights, TrialProof};
    use nacre_rules::{
        admission::{CommitmentCore, stamp_passes},
        trials::{RevealCore, TrainingContext, hiding_preimage},
    };

    // The tiny scored fixture, keyless and without transactions.
    let table = ParameterTable::private_tiny()
        .with_values(&[
            (6, "InitialWork", 2),
            (6, "InitialTarget", 800_000_000),
            (6, "TrialBlocks", 36),
        ])
        .unwrap();
    let objects = fixture_genesis_objects(repository()).unwrap();
    let object = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &live_documents(&repository()).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    let genesis = &bundle.genesis;
    let tokenizer = std::sync::Arc::new(tokenizer());
    let dir = Scratch::new();
    let open = || {
        Coordinator::open(
            &dir.0,
            &bundle,
            &table,
            tokenizer.clone(),
            Source(&objects),
            vec![],
            Check::All,
        )
        .unwrap()
    };
    let mut builder = open();
    let time = |height: u64| {
        genesis.time_ms + height * u64::try_from(table.value(6, "BlockMillis").unwrap()).unwrap()
    };
    let advance = |builder: &mut Coordinator<Source<'_>>, height: u64, producer: Hash| {
        let parent = builder.read(Select::Head).unwrap().snapshot();
        let (mut input, _, key) = builder
            .prepare_empty_block(parent, producer, time(height))
            .unwrap();
        solve_fixture_work(&mut input, key);
        let id = builder.stage(input).unwrap();
        builder.follow([]).unwrap();
        id
    };
    let start = 19;
    let parameters = OrderParameters::from_table(&table).unwrap();
    let schedule = TrialHeights::new(&parameters, 0, start).unwrap();
    for height in 1..start {
        advance(&mut builder, height, OTHER);
    }

    // One registration at the trial start for a one-unit edit.
    let pin = builder.read(Select::Head).unwrap();
    let wire = pin.training_wire(start).unwrap();
    let attempt = wire.attempt;
    let net = attempt.net;
    let context = TrainingContext {
        net: (net.network_id(), net.fork_id()),
        anchor: attempt.anchor,
        start,
        trial: attempt.trial,
    };
    let traces = nacre_replay::Traces::load(repository()).unwrap();
    let stage = nacre_replay::Stage::MainOne;
    let landing = traces.block(stage, traces.height(stage)).unwrap();
    let payloads = landing.summary["inputs"]["payloads"].as_array().unwrap();
    let [edit] = payloads.as_slice() else {
        panic!("expected one tiny fixture edit");
    };
    let id = parse_hash(edit.as_str().unwrap()).unwrap();
    let raw = traces.get(stage, "EditPayload", &id).unwrap().wire();
    // The rank-limit form of the fixture's first cell change.
    let mut variant = EditPayload::decode(raw, &wire.edit).unwrap();
    let [Op::Replace { dst, values }, ..] = variant.operations.as_slice() else {
        panic!("expected one-cell replacement at the beginning of the tiny edit");
    };
    let (dst, value) = (dst.clone(), values[0]);
    let rank = usize::try_from(wire.edit.rank).unwrap();
    let mut left = vec![0; rank];
    let mut right = left.clone();
    left[0] = 1.0f32.to_bits();
    right[0] = value;
    variant.operations[0] = Op::LowRankAdd {
        dst,
        rank: u32::try_from(rank).unwrap(),
        left,
        right,
        scale: 1.0f32.to_bits(),
    };
    let (edit, _) = variant.encode_with_usage(&wire.edit).unwrap();
    let parsed = EditPayload::decode(&edit, &wire.edit).unwrap();
    let declaration = parsed
        .declaration(start - 1, &wire.edit)
        .unwrap()
        .encode(&wire.edit)
        .unwrap();
    let bits =
        u32::try_from(table.value(6, "StampBits").unwrap() + table.value(6, "FreeBits").unwrap())
            .unwrap();
    let trainer = HybridSecretKey::from_seeds(&[0x43; 32], &[0x44; 32]).unwrap();
    let auth_rule = AuthRule::Single(Box::new(trainer.public_key().unwrap()));
    let author = h(HashContext::Account, &auth_rule.encode_to_vec());
    let authority = |purpose: SigningPurpose, bytes: &[u8]| {
        let signing =
            SigningContext::from_core(net, purpose, purpose.signer_role(), bytes).unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: Some(auth_rule.clone()),
            proof: Proof::new(vec![trainer.sign(signing.message()).unwrap()]).unwrap(),
        }
        .to_nbe(wire.authority.caps)
        .unwrap()
    };
    let salt = [0x59; 32];
    let payload = h(HashContext::EditPayload, &edit);
    let mut commitment = CommitmentCore {
        context,
        rules: genesis.rules,
        pool: genesis.pool,
        author,
        payer: author,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(context, author, salt, payload),
        ),
        bounty: None,
        expected: Some(genesis.zero_model),
        declaration: &declaration,
        fee: 0,
        stamp: 0,
    };
    let mut registration = loop {
        let bytes = commitment.wire();
        if stamp_passes(&bytes, bits) {
            break bytes;
        }
        commitment.stamp = commitment.stamp.checked_add(1).unwrap();
    };
    registration.extend(authority(SigningPurpose::CommitSign, &registration));
    registration.push(0);
    let parent = builder.read(Select::Head).unwrap().snapshot();
    let (mut input, _, key, registered) = builder
        .prepare_registration_block(parent, OTHER, time(start), [registration.as_slice()])
        .unwrap();
    assert_eq!(registered, [h(HashContext::Commit, &registration)]);
    solve_fixture_work(&mut input, key);
    builder.stage(input).unwrap();
    builder.follow([]).unwrap();
    let mut draw_block = None;
    for height in start + 1..schedule.b {
        let id = advance(&mut builder, height, OTHER);
        if height == schedule.s {
            draw_block = Some(id);
        }
    }

    // The draw, its delay proof and the signed opening for the landing.
    let draw_block = draw_block.unwrap();
    let (delay, seed) = DelayProof::generate(
        &DrawInput {
            network: net.network_id(),
            fork: net.fork_id(),
            s: schedule.s,
            block_id: draw_block,
        },
        &parameters,
    )
    .unwrap();
    let seed = seed.hash();
    let catalog = Catalog::stage(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        &tokenizer,
        &mut Source(&objects),
    )
    .unwrap();
    let draw = ExamHistory::new(catalog)
        .record_view(
            ExamTrial {
                anchor: context.anchor,
                start,
                trial: context.trial,
                draw_height: schedule.s,
            },
            &[],
            |_| Ok(None),
        )
        .unwrap()
        .draw(seed)
        .unwrap()
        .hash();
    let proof = TrialProof {
        anchor: context.anchor,
        start,
        trial: context.trial,
        draw_height: schedule.s,
        draw_block,
        seed,
        delay,
    };
    let mut opening = RevealCore {
        context,
        commit: h(HashContext::Commit, &registration),
        author,
        draw,
        salt,
        payload,
        length: edit.len() as u64,
        signals: 0,
    }
    .wire();
    opening.extend(authority(SigningPurpose::RevealSign, &opening));
    let signed = [opening.as_slice()];
    let payloads = BTreeMap::from([(payload, edit.clone())]);
    let request = CheckedWorkRequest::Scored {
        trial: &proof,
        signed: &signed,
        payloads: &payloads,
        transactions: &[],
        budget: None,
    };
    let landing = time(schedule.b);

    // The header window the runner clamps its clock into.
    {
        let pin = builder.read(Select::Head).unwrap();
        let window = pin.child_times().unwrap();
        let parent = pin.snapshot();
        for (time, accepted) in [
            (*window.start() - 1, false),
            (*window.start(), true),
            (*window.end(), true),
            (*window.end() + 1, false),
        ] {
            assert_eq!(
                builder.prepare_empty_block(parent, PAYOUT, time).is_ok(),
                accepted,
                "time {time} in {window:?}"
            );
        }
        assert_eq!(
            mining::host::child_time(&builder, 0).unwrap(),
            *window.start()
        );
        assert_eq!(
            mining::host::child_time(&builder, u64::MAX).unwrap(),
            *window.end()
        );
    }

    // A correct pool claims exactly the locally replayed header.
    let parent = builder.read(Select::Head).unwrap().snapshot();
    let claimed = CheckedWorkTemplate::prepare(&builder, parent, PAYOUT, landing, request)
        .unwrap()
        .expect("one bounded full comparison lands")
        .header()
        .clone();
    assert_eq!(claimed.item_count, 1544);
    assert!(claimed.gain > 0);
    let local = Local::new(builder);
    let published = Arc::clone(&local.published);
    let stop = Arc::clone(&local.stop);
    let mut runner = Runner::start(local, PAYOUT, workers()).unwrap();
    let status = runner.status().unwrap();
    assert_eq!(status.signing, SigningState::Locked);
    assert_eq!(status.node.payout, PAYOUT);
    assert_eq!(status.node.candidate.template, None);
    let mutate = |change: &dyn Fn(&mut BlockHeader)| {
        let mut header = claimed.clone();
        change(&mut header);
        header.encode_to_vec()
    };
    // A changed pool payout is refused before any replay.
    let refused = |runner: &Runner<Local<'_>>, wire: &[u8]| runner.pool(wire, request).unwrap();
    assert!(matches!(
        refused(&runner, &mutate(&|header| header.producer = OTHER)),
        Err(PoolRefusal::Payout)
    ));
    for change in [
        &(|header: &mut BlockHeader| header.nonce = 1) as &dyn Fn(&mut BlockHeader),
        &|header| header.bond = 1,
    ] {
        assert!(matches!(
            refused(&runner, &mutate(change)),
            Err(PoolRefusal::Template)
        ));
    }
    assert!(matches!(
        refused(&runner, &mutate(&|header| header.parent = [0x21; 32])),
        Err(PoolRefusal::Stale)
    ));
    // A changed package length or part root is refused after replay.
    for change in [
        &(|header: &mut BlockHeader| header.part_root[0] ^= 1) as &dyn Fn(&mut BlockHeader),
        &|header| header.package_bytes += 1,
    ] {
        assert!(matches!(
            refused(&runner, &mutate(change)),
            Err(PoolRefusal::Package)
        ));
    }
    assert!(matches!(
        refused(&runner, &mutate(&|header| header.model[0] ^= 1)),
        Err(PoolRefusal::Template)
    ));
    let template = refused(&runner, &claimed.encode_to_vec()).expect("replayed pool template");
    assert_eq!(template.header(), &claimed);
    assert_eq!(template.mode(), MiningMode::Full);
    assert_eq!(template.header().bond, 0);
    assert!(template.header().score_auth.is_none());
    assert!(template.required_bond() > 0, "sampling would need backing");

    // Stop while the scored range is in VM setup: the scope cancels and
    // drains, and the stopped state is published.
    let budget = WorkSearchBudget {
        dataset_bytes: u64::MAX,
        scratch_bytes: u64::MAX,
        attempts: 1 << 20,
        deadline: Instant::now() + Duration::from_secs(1_800),
    };
    let cancelled = Instant::now();
    let mined = std::thread::scope(|threads| {
        threads.spawn(|| {
            std::thread::sleep(Duration::from_secs(2));
            stop.store(true, Ordering::Release);
        });
        runner.search_checked(&template, budget, 0, 1 << 20, |_, _| {
            panic!("no nonce may be hashed after a stop during setup")
        })
    });
    assert_eq!(mined.unwrap(), Mined::Stale);
    println!(
        "stop during scored setup returned after {:?}",
        cancelled.elapsed()
    );
    assert_eq!(runner.scope(), Some((true, [0, 0])));
    assert_eq!(runner.drain().unwrap(), Some((true, [0, 0])));
    assert_eq!(
        *published.lock().unwrap(),
        ["idle", "checked", "idle", "stopped"]
    );

    // Restart locally: reopen the node and a fresh runner. It holds no
    // scope or template, and the pool template is replayed again.
    let local = Local::new(open());
    let node = Arc::clone(&local.node);
    let published = Arc::clone(&local.published);
    let mut runner = Runner::start(local, PAYOUT, workers()).unwrap();
    assert_eq!(runner.scope(), None);
    let status = runner.status().unwrap();
    assert_eq!(status.node.candidate.template, None);
    assert_eq!(status.signing, SigningState::Locked);
    let template = refused(&runner, &claimed.encode_to_vec()).expect("replayed after restart");
    assert_eq!(template.header(), &claimed);

    // Mine the one bounded full comparison on the exact template.
    let light = |nonce| {
        let mut header = claimed.clone();
        header.nonce = nonce;
        let digest = work_hash(&genesis.hash(), &header.encode_to_vec()).unwrap();
        check_work_digest(digest, header.work).ok().map(|()| nonce)
    };
    let nonce = (0..=u128::MAX).find_map(light).unwrap();
    let search = Instant::now();
    let mut seen = Vec::new();
    let mined = runner
        .search_checked(&template, budget, nonce, 1, |runner, nonce| {
            let status = runner.status().unwrap();
            seen.push((nonce, status.node.candidate.mode));
        })
        .unwrap();
    println!(
        "scored search took {:?}, checkpoints {seen:?}",
        search.elapsed()
    );
    let Mined::Staged(at) = mined else {
        panic!("the light-verified nonce did not land: {mined:?}");
    };
    assert_eq!(at.height, schedule.b);
    assert!(seen.iter().all(|(_, mode)| *mode == Some(MiningMode::Full)));
    {
        let node = node.lock().unwrap();
        let pin = node.read(Select::Head).unwrap();
        let header = pin.header().unwrap();
        assert_eq!(header.nonce, nonce);
        assert_eq!(header.producer, PAYOUT);
        assert_eq!((header.bond, header.score_auth.is_none()), (0, true));
        assert_eq!(header.item_count, 1544);
        assert_eq!(header.package_bytes, claimed.package_bytes);
        assert_eq!(header.part_root, claimed.part_root);
        assert_eq!(pin.inputs().unwrap().payloads, payloads);
    }
    // The landed template is now stale work and issues nothing.
    let late = runner.search_checked(&template, budget, nonce, 1, |_, _| panic!("late work"));
    assert_eq!(late.unwrap(), Mined::Stale);

    // A warm dataset can produce a hit immediately. Extend the head while
    // the worker waits at the nonce checkpoint, before the hit can land.
    runner.refresh().unwrap();
    let next = time(schedule.b + 1);
    let nonce = {
        let node = node.lock().unwrap();
        let parent = node.read(Select::Head).unwrap().snapshot();
        let (mut input, _, key) = node.prepare_empty_block(parent, PAYOUT, next).unwrap();
        solve_fixture_work(&mut input, key)
    };
    let mut extended = None;
    let mined = runner.search(next, nonce, 1, |_, _| {
        let mut node = node.lock().unwrap();
        extended = Some(advance(&mut node, schedule.b + 1, OTHER));
    });
    let extended = extended.expect("the head was extended");
    assert_eq!(mined.unwrap(), Mined::Stale);
    runner.refresh().unwrap();
    assert_eq!(runner.status().unwrap().node.at.block_id, extended);
    assert_eq!(
        runner.drain().unwrap().map(|(_, workers)| workers),
        Some([0, 0])
    );
    // Each search publishes its template and clears it on every exit,
    // here a landed hit and stale rowless work. Late work never issued.
    assert_eq!(
        *published.lock().unwrap(),
        ["idle", "checked", "idle", "rowless", "idle", "stopped"]
    );
}
