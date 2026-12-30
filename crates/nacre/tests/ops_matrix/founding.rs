//! A disposable founding network rehearsed from zero on a private loopback
//! DHT. One tiny founding definition (the 193-row table with the bound
//! money values, Pool 4 and every format at version 10)
//! is derived from the repository sources. Four ledger nodes take part: a
//! producing archive A in this process that builds every block through the
//! production paths and serves it from its own sidecar, and three shipping
//! daemons, an archive and spare producer B, a third archive C and a
//! checking follower D, each with its own home, keys, sidecar store and
//! ports. Accounts start empty and earn every unit from block payouts: no
//! premine, checkpoint credit or fixture funding.
//!
//! Each step records `passed`, `failed` with its output, `waits for` a
//! named missing path, or `blocked` on a missing input, and the test fails
//! unless every step passed. Public evidence goes to `$CHECK_DIR/network`:
//! the selected prefix, branch manifests and verified checkpoints, and the
//! block, inclusion, resource and wallet traces. Signing seeds stay in a
//! separate private directory. Run inside the loopback sandbox:
//! `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.

use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, Network as Chainnet, VarU64, h};
use nacre_crypto::{HybridSecretKey, Net as SigningNet, SigningMessage, SigningPurpose};
use nacre_exam::{CatalogSource, ObjectKey, ObjectKind, Pool, SafetyPool};
use nacre_ledger::{
    AccountSigningContext, AuthRule, AuthorityContent, AuthorityPolicy, Proof,
    SettlementParameters, Signer,
};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, BlockVersion, DelayProof, DrawInput, HeaderEnvelope, OrderParameters, TrialProof,
    WORK_UNAVAILABLE, founding as wire8,
    node::{BlockInput, Check, Coordinator, LandingDecision, Select, TransactionTemplate},
};
use nacre_p2p::{DataProtocol, Hello, Net, Route};
use nacre_rules::{
    DEFINITION_PATHS, FoundingBundle, FoundingProfile, GenesisBundle, ParameterTable, PledgedCore,
    SafetyMoney,
};
use serde_json::{Value, json};

use super::{
    fixture::{self, TempTree, hash_text},
    support::{
        Chain, Daemon, Home, Install, Publisher, Seed, Traced, WAIT, directory, eventually, hex,
        preflight, private,
    },
};

#[path = "founding/clear.rs"]
mod clear;
#[path = "founding/lose.rs"]
mod lose;
#[path = "founding/prove.rs"]
mod prove;
#[path = "founding/reorg.rs"]
mod reorg;
#[path = "founding/report.rs"]
mod report;
#[path = "founding/settle.rs"]
mod settle;
#[path = "../fixtures/text_catalog.rs"]
mod text_catalog;

/// A private network ID for the disposable founding definition.
const NETWORK: u32 = u32::from_le_bytes(*b"FN1\0");
/// Genesis time far enough in the past that every planned height, at
/// genesis time plus BlockMillis per height, stays behind the local clock.
const GENESIS_MS: u64 = 1_760_000_000_000;
/// A sustained production rate measured at founding, in hashes per elapsed
/// second, and the InitialWork it calibrates for one BlockMillis interval.
const MEASURED_RATE: (u64, u64) = (1_600, 1);
const MEASURED_WORK: u64 = 960_000;
const BLOCK_MS: u64 = 600_000;
/// The wait for every ledger node to verify a block that carries a scored
/// comparison: each node scores it again.
const LANDING_WAIT: Duration = Duration::from_secs(3600);
/// Served kinds of the founding domain: owner copies and edit payloads.
const KINDS: [u8; 3] = [5, 6, 20];
/// Spendable control at heights 100, 101, 139 and 140 of a prefix paying
/// every block to one author.
const CONTROL: [(u64, u128); 4] = [(100, 0), (101, 100_000), (139, 3_900_000), (140, 4_000_000)];

// ------------------------------------------------------------------ results

#[derive(Clone, Debug)]
enum Outcome {
    Passed(String),
    Failed(String),
    Waits(String),
    Blocked(String),
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Passed(_) => "passed",
            Self::Failed(_) => "failed",
            Self::Waits(_) => "waits for",
            Self::Blocked(_) => "blocked",
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Passed(text) | Self::Failed(text) | Self::Waits(text) | Self::Blocked(text) => {
                text
            }
        }
    }
}

/// Partial results of one step: observations that passed, and paths or
/// inputs the step could not exercise yet.
#[derive(Default)]
struct Notes {
    passed: Vec<String>,
    waits: Vec<String>,
    blocked: Vec<String>,
    failed: Vec<String>,
}

/// The message of a caught panic.
fn panic_text(panic: Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_else(|| "panic".to_owned())
}

impl Notes {
    fn fail(&mut self, text: impl Into<String>) {
        let text = text.into();
        println!("  failed: {text}");
        self.failed.push(text);
    }

    /// One separate observation of a step: a panic inside it is recorded
    /// as a failure of that observation and the step goes on.
    fn attempt(&mut self, what: &str, part: impl FnOnce(&mut Notes)) {
        let mut inner = Notes::default();
        let result = catch_unwind(AssertUnwindSafe(|| part(&mut inner)));
        self.passed.extend(inner.passed);
        self.waits.extend(inner.waits);
        self.blocked.extend(inner.blocked);
        self.failed.extend(inner.failed);
        if let Err(panic) = result {
            self.fail(format!("{what}: {}", panic_text(panic)));
        }
    }

    fn pass(&mut self, text: impl Into<String>) {
        let text = text.into();
        println!("  ok: {text}");
        self.passed.push(text);
    }

    fn wait(&mut self, text: impl Into<String>) {
        let text = text.into();
        println!("  waits for: {text}");
        self.waits.push(text);
    }

    fn block(&mut self, text: impl Into<String>) {
        let text = text.into();
        println!("  blocked: {text}");
        self.blocked.push(text);
    }

    fn outcome(self) -> Outcome {
        let passed = self.passed.join("; ");
        if !self.failed.is_empty() {
            Outcome::Failed(format!(
                "{}{}",
                self.failed.join("; "),
                if passed.is_empty() {
                    String::new()
                } else {
                    format!(" (passed: {passed})")
                }
            ))
        } else if !self.blocked.is_empty() {
            Outcome::Blocked(format!(
                "{}{}",
                self.blocked.join("; "),
                if passed.is_empty() {
                    String::new()
                } else {
                    format!(" (passed: {passed})")
                }
            ))
        } else if !self.waits.is_empty() {
            Outcome::Waits(format!(
                "{}{}",
                self.waits.join("; "),
                if passed.is_empty() {
                    String::new()
                } else {
                    format!(" (passed: {passed})")
                }
            ))
        } else {
            Outcome::Passed(passed)
        }
    }
}

struct Steps {
    history: &'static str,
    rows: Vec<(String, Outcome, f64)>,
}

impl Steps {
    fn new(history: &'static str) -> Self {
        Self {
            history,
            rows: Vec::new(),
        }
    }

    /// The step's history can be extended: it passed, or only waits for a
    /// path outside the producing archive.
    fn usable(&self, step: usize) -> bool {
        self.rows.get(step - 1).is_some_and(|(_, outcome, _)| {
            matches!(outcome, Outcome::Passed(_) | Outcome::Waits(_))
        })
    }

    /// Run one step. A panic inside it is a failure with its message; the
    /// later steps still run or report what they wait for.
    fn run(&mut self, evidence: &Evidence, name: &str, step: impl FnOnce() -> Outcome) {
        println!("{} step {}: {name}", self.history, self.rows.len() + 1);
        let start = Instant::now();
        let outcome = match catch_unwind(AssertUnwindSafe(step)) {
            Ok(outcome) => outcome,
            Err(panic) => Outcome::Failed(panic_text(panic)),
        };
        let seconds = start.elapsed().as_secs_f64();
        println!(
            "{} step {}: {} — {} ({seconds:.0} s)",
            self.history,
            self.rows.len() + 1,
            outcome.label(),
            outcome.text()
        );
        self.rows.push((name.to_owned(), outcome, seconds));
        evidence.write(&format!("{}-steps.json", self.history), &self.json());
    }

    /// A later step that extends the history of earlier ones. It runs
    /// unless one of them failed or was blocked, and reports itself what
    /// it still waits for.
    fn after(
        &mut self,
        evidence: &Evidence,
        name: &str,
        needs: &[usize],
        step: impl FnOnce() -> Outcome,
    ) {
        if let Some(&missing) = needs.iter().find(|&&needed| !self.usable(needed)) {
            let text = format!("step {missing}, which failed or was blocked");
            self.run(evidence, name, || Outcome::Waits(text));
        } else {
            self.run(evidence, name, step);
        }
    }

    fn json(&self) -> Value {
        Value::Array(
            self.rows
                .iter()
                .enumerate()
                .map(|(index, (name, outcome, seconds))| {
                    json!({"step":index + 1,"name":name,"result":outcome.label(),
                        "detail":outcome.text(),"seconds":seconds.round()})
                })
                .collect(),
        )
    }

    fn finish(self) {
        let open: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, (_, outcome, _))| !matches!(outcome, Outcome::Passed(_)))
            .map(|(index, (name, outcome, _))| {
                format!(
                    "step {} {name}: {} {}",
                    index + 1,
                    outcome.label(),
                    outcome.text()
                )
            })
            .collect();
        assert!(
            open.is_empty(),
            "{} history incomplete:\n{}",
            self.history,
            open.join("\n")
        );
    }
}

// ----------------------------------------------------------------- evidence

/// Public evidence under `$CHECK_DIR/network`, or under the run's private
/// tree when no check directory is set.
#[derive(Clone)]
struct Evidence {
    dir: PathBuf,
    private: PathBuf,
    persistent: bool,
}

impl Evidence {
    fn open(tree: &Path) -> Self {
        let (root, persistent) = match env::var_os("CHECK_DIR") {
            Some(dir) => (PathBuf::from(dir), true),
            None => (tree.to_owned(), false),
        };
        let dir = root.join("network");
        let private = root.join("private");
        for path in [&dir, &private] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .unwrap();
        }
        if !persistent {
            println!("CHECK_DIR is not set: evidence is removed with the run tree");
        }
        Self {
            dir,
            private,
            persistent,
        }
    }

    fn write(&self, name: &str, value: &Value) {
        let path = self.dir.join(name);
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, serde_json::to_vec_pretty(value).unwrap()).unwrap();
        fs::rename(temporary, path).unwrap();
    }

    fn append(&self, name: &str, value: &Value) {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.dir.join(name))
            .unwrap();
        // One write per line: two archives can trace concurrently.
        file.write_all(format!("{value}\n").as_bytes()).unwrap();
    }

    /// Start a new history: drop the traces of an earlier one.
    fn reset(&self) {
        for entry in fs::read_dir(&self.dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|extension| extension == "jsonl")
            {
                fs::remove_file(path).unwrap();
            }
        }
    }

    fn read_lines(&self, name: &str) -> Option<Vec<Value>> {
        let text = fs::read_to_string(self.dir.join(name)).ok()?;
        Some(
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
        )
    }

    /// Private signing seeds, kept out of the public evidence.
    fn seeds(&self) -> PathBuf {
        self.private.join("seeds.json")
    }
}

// --------------------------------------------------------------- definition

/// One founding definition derived from the repository sources and the
/// checked fixture catalog's loss buckets and Suites.
#[derive(Clone)]
struct Definition {
    bundle: FoundingBundle,
    table: ParameterTable,
    pool: Vec<u8>,
    suites: Vec<u8>,
    nt1: nacre_rules::Genesis,
    /// The founding document with its catalog report, and the 16 files.
    document: Vec<u8>,
    definitions: Vec<Vec<u8>>,
    /// SHA-256 over the 17 length-prefixed sources.
    revision: Hash,
    model: Profile,
}

impl Definition {
    fn new(scratch: &Path, model: Profile) -> Self {
        Self::with_work(scratch, model, None)
    }

    /// The same definition whose production table binds `initial_work`
    /// measured at founding instead of the reference value.
    fn with_work(scratch: &Path, model: Profile, initial_work: Option<u64>) -> Self {
        // The NT1 definition names the fixture Pool and Suites records.
        let nt1 = fixture::write_node_definition(&directory(scratch, "nt1"));
        let traces = fixture::traces();
        let stored = traces
            .get(nacre_replay::Stage::Genesis, "Pool", &nt1.pool)
            .unwrap()
            .wire()
            .to_vec();
        let suites = traces
            .get(nacre_replay::Stage::Genesis, "Suites", &nt1.guards)
            .unwrap()
            .wire()
            .to_vec();
        let stored = Pool::decode_exact(&stored).unwrap();
        // Tiny founds on the fixture catalog's buckets under policy 2, the
        // production profile on the synthetic test-only policy 3 catalog.
        let (pool, suites, guards, draw_rows) = match model {
            Profile::NacreTiny => (
                SafetyPool {
                    loss: stored.loss,
                    suites: stored.suites,
                }
                .encode_to_vec(),
                suites,
                nt1.guards,
                nacre_codec::exam::SAFETY_ROWS,
            ),
            Profile::Nacre => {
                let catalog = text_catalog::text_catalog();
                (
                    catalog.pool_wire,
                    catalog.suites_wire,
                    catalog.suites,
                    nacre_codec::exam::rows(nacre_codec::exam::TEXT_POLICY),
                )
            }
        };
        let table = match (model, initial_work) {
            (Profile::NacreTiny, None) => ParameterTable::founding_tiny(SafetyMoney::default()),
            (Profile::Nacre, None) => ParameterTable::founding(SafetyMoney::default()),
            (Profile::Nacre, Some(work)) => {
                ParameterTable::founding_measured(SafetyMoney::default(), work)
            }
            (Profile::NacreTiny, Some(_)) => panic!("the tiny profile takes no measured work"),
        }
        .unwrap();
        // The founding document is chapter 16 followed by the exam catalog
        // report naming Pool 4, the Suites and the safety rows, as the
        // offline generator reads it.
        let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
        let mut document = fs::read(spec.join("16-safety.md")).unwrap();
        let pool_id = h(HashContext::ExamPool, &pool);
        document.extend(
            format!(
                "\n\n## Exam catalog report\n\n```json\n{{\"version\":1,\"pool\":\"{}\",\
                 \"suites\":\"{}\",\"draw_rows\":{}}}\n```\n",
                hex(pool_id),
                hex(guards),
                draw_rows
            )
            .into_bytes(),
        );
        let definitions = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
        let revision = {
            use sha2::Digest;
            let mut sha = sha2::Sha256::new();
            for raw in std::iter::once(&document).chain(&definitions) {
                sha.update((raw.len() as u64).to_le_bytes());
                sha.update(raw);
            }
            sha.finalize().into()
        };
        let bundle = nacre_rules::founding(
            &document,
            definitions.each_ref().map(Vec::as_slice),
            &table,
            FoundingProfile {
                network: Chainnet::from_id(NETWORK).unwrap(),
                time_ms: GENESIS_MS,
                model,
                pool: &pool,
                suites: &suites,
            },
        )
        .unwrap();
        Self {
            bundle,
            table,
            pool,
            suites,
            nt1,
            document,
            definitions: definitions.to_vec(),
            revision,
            model,
        }
    }

    fn genesis(&self) -> &nacre_rules::Genesis {
        &self.bundle.genesis
    }

    fn genesis_bundle(&self) -> GenesisBundle {
        let bundle = &self.bundle;
        GenesisBundle {
            genesis: bundle.genesis.clone(),
            rules: bundle.rules.clone(),
            state: bundle.state.clone(),
            upgrade: bundle.upgrade.clone(),
            zero_model: bundle.zero_model.clone(),
            initial_target: bundle.initial_target,
        }
    }

    fn route(&self) -> Route {
        Route {
            net: Net {
                network: NETWORK,
                fork: 0,
            },
            genesis: self.genesis().hash(),
        }
    }

    fn hello(&self, protocol: DataProtocol, genesis: Hash) -> Hello {
        Hello {
            protocol,
            route: Route {
                genesis,
                ..self.route()
            },
            split: None,
            kinds: List::new(KINDS.to_vec()).unwrap(),
        }
    }

    fn money(&self) -> SafetyMoney {
        self.table.founding_terms().unwrap().money
    }

    fn policy(&self) -> AuthorityPolicy {
        SettlementParameters::from_checked_table(&self.table.encode_to_vec())
            .unwrap()
            .authority_policy()
    }

    /// A provisioning bundle: genesis, the founding table, Pool 4, Suites,
    /// the catalog records, the pinned tokenizer and the founding sources
    /// (the founding document and the 16 definition files by name).
    fn write_bundle(&self, dir: &Path) {
        let documents = directory(dir, "documents");
        fs::write(documents.join("founding.md"), &self.document).unwrap();
        for (name, raw) in nacre_rules::DEFINITION_FILES
            .into_iter()
            .zip(&self.definitions)
        {
            fs::write(documents.join(name), raw).unwrap();
        }
        fs::write(dir.join("genesis.nbe"), self.genesis().encode_to_vec()).unwrap();
        fs::write(dir.join("parameters.nbe"), self.table.encode_to_vec()).unwrap();
        let objects = directory(dir, "objects");
        fs::write(objects.join(hash_text(self.genesis().pool)), &self.pool).unwrap();
        fs::write(objects.join(hash_text(self.genesis().guards)), &self.suites).unwrap();
        fixture::copy_node_catalog(dir);
        fixture::copy_tokenizer(dir);
    }
}

/// The fixture catalog with its Pool replaced by the founding Pool 4.
#[derive(Clone)]
struct Catalog {
    pool: Hash,
    wire: Arc<Vec<u8>>,
}

impl CatalogSource for Catalog {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if key == ObjectKey::new(ObjectKind::Pool, self.pool) {
            return Ok((self.wire.len() <= max).then(|| self.wire.to_vec()));
        }
        Traced.fetch(key, max)
    }
}

// ----------------------------------------------------------------- accounts

/// A Master account of the disposable network with fresh private seeds.
struct Account {
    label: &'static str,
    key: HybridSecretKey,
    rule: AuthRule,
    id: Hash,
    nonce: u64,
}

impl Account {
    fn fresh(label: &'static str, seeds: &mut BTreeMap<String, String>) -> Self {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).unwrap();
        seeds.insert(label.to_owned(), hex_bytes(&seed));
        let key = HybridSecretKey::from_seeds(
            seed[..32].try_into().unwrap(),
            seed[32..].try_into().unwrap(),
        )
        .unwrap();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        Self {
            label,
            id: h(HashContext::Account, &rule.encode_to_vec()),
            key,
            rule,
            nonce: 0,
        }
    }

    fn net() -> SigningNet {
        SigningNet::new(NETWORK, 0).unwrap()
    }

    /// A SignedTx 3 on lane 0 with the next nonce, base and maximum fee 1
    /// and no tip. The first transaction reveals the account rule.
    fn sign(
        &mut self,
        policy: AuthorityPolicy,
        valid_until: u64,
        unit_limit: u64,
        actions: &[&[u8]],
    ) -> Vec<u8> {
        let nonce = self.nonce;
        self.nonce += 1;
        let mut core = 3u16.encode_to_vec();
        NETWORK.encode(&mut core);
        0u32.encode(&mut core);
        self.id.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0);
        if nonce == 0 {
            core.push(1);
            self.rule.encode(&mut core);
        } else {
            core.push(0);
        }
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        unit_limit.encode(&mut core);
        valid_until.encode(&mut core);
        core.push(0);
        VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend(*action);
        }
        core.push(0);
        let signing = AccountSigningContext::from_transaction_core(
            Self::net(),
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            self.id,
            &core,
            policy,
        )
        .unwrap();
        let proof = Proof::new(vec![self.key.sign(signing.message()).unwrap()]).unwrap();
        let mut out = 3u16.encode_to_vec();
        out.extend(&core);
        proof.encode(&mut out);
        out.push(0);
        out
    }

    /// A Master authority over a Commitment 8 or Reveal 8 core.
    fn authority(
        &self,
        purpose: SigningPurpose,
        core: &[u8],
        policy: AuthorityPolicy,
        reveal: bool,
    ) -> Vec<u8> {
        let message = SigningMessage::from_core_version(Self::net(), purpose, 8, core).unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: reveal.then(|| self.rule.clone()),
            proof: Proof::new(vec![self.key.sign(&message).unwrap()]).unwrap(),
        }
        .to_nbe(policy.caps)
        .unwrap()
    }
}

/// A native transfer that creates or credits `to`.
fn transfer(to: Hash, amount: u128) -> Vec<u8> {
    let mut action = vec![0];
    to.encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    action
}

fn hash_from_hex(text: &str) -> Hash {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// --------------------------------------------------------- producing archive

/// A founding archive in this process. It builds every block through the
/// production paths, mines it under the actual tiny puzzle and stages it
/// with every check.
struct Archive {
    node: Coordinator<Catalog>,
    chain: Chain,
    blocks: Vec<BlockInput>,
}

/// One produced block and what the producer reported for it.
struct Produced {
    input: BlockInput,
    registered: Vec<Hash>,
    template: TransactionTemplate,
    mined: Duration,
    staged: Duration,
}

impl Archive {
    fn open(definition: &Definition, path: &Path) -> Self {
        let tokenizer = nacre_text::Tokenizer::load(
            env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer directory"),
        )
        .unwrap();
        let node = Coordinator::open(
            path,
            &definition.genesis_bundle(),
            &definition.table,
            Arc::new(tokenizer),
            Catalog {
                pool: definition.genesis().pool,
                wire: Arc::new(definition.pool.clone()),
            },
            vec![],
            Check::All,
        )
        .expect("open the founding archive");
        Self {
            node,
            chain: Chain::new(definition.genesis().hash()),
            blocks: Vec::new(),
        }
    }

    fn height(&self) -> u64 {
        self.chain.height()
    }

    /// Block time of a work height: genesis time plus BlockMillis.
    fn time(height: u64) -> u64 {
        GENESIS_MS + BLOCK_MS * height
    }

    fn ledger_at(&self, height: u64) -> nacre_ledger::Ledger {
        self.node
            .read(Select::Height(height))
            .unwrap()
            .ledger()
            .ledger()
            .clone()
    }

    fn spendable(&self, height: u64, account: Hash) -> u128 {
        self.node
            .read(Select::Height(height))
            .unwrap()
            .ledger()
            .ledger()
            .spendable(account)
            .unwrap()
    }

    fn template(
        &self,
        payout: Hash,
        registrations: &[&[u8]],
        transactions: &[&[u8]],
    ) -> TransactionTemplate {
        let head = self.node.read(Select::Head).unwrap();
        let height = head.at().height + 1;
        self.node
            .prepare_transaction_block(
                head.snapshot(),
                payout,
                Self::time(height),
                registrations.iter().copied(),
                transactions.iter().copied(),
            )
            .unwrap()
    }

    /// Produce, mine and stage one child of the head.
    fn extend(
        &mut self,
        payout: Hash,
        registrations: &[&[u8]],
        transactions: &[&[u8]],
    ) -> Produced {
        let template = self.template(payout, registrations, transactions);
        let start = Instant::now();
        let input = mine(template.input.clone(), &template.work_key);
        let mined = start.elapsed();
        let start = Instant::now();
        let id = self.node.stage(input.clone()).unwrap();
        self.node.follow([]).unwrap();
        let staged = start.elapsed();
        assert_eq!(self.node.read(Select::Head).unwrap().at().block_id, id);
        self.chain.append(&input);
        self.blocks.push(input.clone());
        Produced {
            input,
            registered: template.registered.clone(),
            template,
            mined,
            staged,
        }
    }

    /// Stage an already mined block, as a replaying archive.
    fn replay(&mut self, input: &BlockInput) {
        self.node.stage(input.clone()).unwrap();
        self.node.follow([]).unwrap();
        self.chain.append(input);
        self.blocks.push(input.clone());
    }
}

/// Solve a founding template under its parent's work key.
fn mine(mut input: BlockInput, key: &Hash) -> BlockInput {
    let mut header =
        BlockHeader::decode_founding(&input.header, BlockHeader::MAX_ENCODED_LEN as u64, 65_536)
            .unwrap();
    header.nonce = 0;
    loop {
        let envelope = HeaderEnvelope::new(BlockVersion::Founding, header.clone());
        match envelope.verify_work(key) {
            Ok(()) => break,
            Err(nacre_codec::Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(WORK_UNAVAILABLE) => panic!("light work unavailable"),
            Err(error) => panic!("work check: {error}"),
        }
    }
    input.header = header.founding_bytes();
    input
}

/// Record one signed action of a role in the inclusion trace: what it
/// was, who filed it and the amounts it held or moved.
fn trace_action(evidence: &Evidence, branch: &str, height: u64, action: &str, detail: Value) {
    let mut row = json!({"branch":branch,"height":height,"action":action});
    row.as_object_mut()
        .unwrap()
        .extend(detail.as_object().unwrap().clone());
    evidence.append("inclusion.jsonl", &row);
}

/// Record one produced block in the public block trace and prefix.
fn trace_block(
    evidence: &Evidence,
    branch: &str,
    archive: &Archive,
    produced: &Produced,
    payout: &str,
) {
    let (id, header) = super::support::header(&produced.input.header);
    let pin = archive.node.read(Select::Head).unwrap();
    evidence.append(
        "prefix.jsonl",
        &json!({"branch":branch,"height":header.height,"id":hex(id),"parent":hex(header.parent),
            "header":hex_bytes(&produced.input.header),"body":hex_bytes(&produced.input.body)}),
    );
    evidence.append(
        "blocks.jsonl",
        &json!({"branch":branch,"height":header.height,"id":hex(id),"time_ms":header.time_ms.to_string(),
            "work":header.work.to_string(),"chainwork":pin.chainwork().to_string(),
            "payout":payout,"txs":header.tx_count,"items":header.item_count.to_string(),
            "package_bytes":header.package_bytes.to_string(),
            "body_bytes":produced.input.body.len(),"nonce":header.nonce.to_string(),
            "mine_ms":produced.mined.as_millis() as u64,"stage_ms":produced.staged.as_millis() as u64,
            "fund":pin.ledger().ledger().safety_fund().unwrap().to_string(),
            "supply":pin.ledger().state().supply.to_string()}),
    );
    for (index, receipt) in produced.template.transactions.receipts.iter().enumerate() {
        evidence.append(
            "inclusion.jsonl",
            &json!({"branch":branch,"height":header.height,"index":index,"tx":hex(receipt.tx_id),
                "outcome":format!("{:?}",receipt.outcome),"fee_burned":receipt.fee_burned.to_string(),
                "tip":receipt.tip.to_string(),"units":receipt.units}),
        );
    }
    for (position, reason) in &produced.template.transactions.omitted {
        evidence.append(
            "inclusion.jsonl",
            &json!({"branch":branch,"height":header.height,"omitted":position,"reason":format!("{reason:?}")}),
        );
    }
    for id in &produced.registered {
        evidence.append(
            "inclusion.jsonl",
            &json!({"branch":branch,"height":header.height,"registered":hex(*id)}),
        );
    }
}

// ------------------------------------------------------------- ledger nodes

/// A shipping daemon with its own home, approved data and import roots,
/// keys and sidecar store.
struct Ledger {
    name: &'static str,
    home: Home,
    daemon: Option<Daemon>,
}

/// The node kind and check mode each ledger node starts with: B and C are
/// archives, D a full node; every one checks every block in full.
fn start_command(name: &str) -> &'static [&'static str] {
    match name {
        "b" | "c" => &[
            "node", "start", "--json", "--kind", "archive", "--check", "all",
        ],
        _ => &["node", "start", "--json", "--check", "all"],
    }
}

impl Ledger {
    /// A home whose import root holds the bundle `write` creates.
    fn with_bundle(
        root: &Path,
        name: &'static str,
        genesis: nacre_rules::Genesis,
        write: impl FnOnce(&Path),
    ) -> Self {
        let dir = directory(root, name);
        let home = directory(&dir, "home");
        let config = directory(&home, ".nacre");
        let data = directory(&home, "data");
        let import = directory(&dir, "import");
        write(&directory(&import, "founding"));
        // The approvals `approve-dir` records after its confirmation: each
        // root's path and its device and inode pin.
        let pin = |path: &Path| {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::metadata(path).unwrap();
            format!("{}:{}", metadata.dev(), metadata.ino())
        };
        private(
            &config.join("approvals.json"),
            &json!({"version":1,"data":data.canonicalize().unwrap(),
                "import":import.canonicalize().unwrap(),
                "data_identity":pin(&data),"import_identity":pin(&import)}),
        );
        Self {
            name,
            home: Home {
                home,
                config,
                data,
                genesis,
            },
            daemon: None,
        }
    }

    /// `nacre --json --data DATA ARGS` without an exit expectation.
    fn call(&self, install: &Install, args: &[&str]) -> (Option<i32>, Value) {
        let output = self
            .home
            .command(install)
            .args(["--json", "--data"])
            .arg(&self.home.data)
            .args(args)
            .output()
            .unwrap();
        let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            json!({"stdout":String::from_utf8_lossy(&output.stdout),
                "stderr":String::from_utf8_lossy(&output.stderr)})
        });
        (output.status.code(), value)
    }

    /// Install the founding definition through `node provision`.
    fn provision(&self, install: &Install) -> Result<(), String> {
        let id = hex(self.home.genesis.hash());
        let (code, reply) = self.call(
            install,
            &[
                "node",
                "provision",
                "--bundle",
                "founding",
                "--genesis",
                &id,
            ],
        );
        // Only a refusal to verify the founding definition waits for the
        // node; any other refusal is a fault of this harness or the node.
        if code == Some(3) && reply["error"]["code"] == "unverified" {
            return Err(format!(
                "{}: node provision exit {code:?} {reply}",
                self.name
            ));
        }
        assert_eq!(code, Some(0), "{}: node provision {reply}", self.name);
        assert_eq!(
            reply,
            json!({"ok":true,"data":{"genesis":id}}),
            "{}",
            self.name
        );
        assert!(self.home.data.join("initial-inputs").is_dir());
        Ok(())
    }

    /// `node start` on the founding definition. A refusal of the founding
    /// definition at startup is returned, any other failure panics.
    fn start(&mut self, install: &Install) -> Result<(), String> {
        self.start_as(install, start_command(self.name))
    }

    /// Start the writer with `command` on this home's data root and keep
    /// it once its startup envelope reports success. Later stdout lines go
    /// to a log so the writer never blocks on a full pipe.
    fn start_as(&mut self, install: &Install, command: &[&str]) -> Result<(), String> {
        let mut child = self
            .home
            .command(install)
            .args(command)
            .arg("--data")
            .arg(&self.home.data)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let log = self.home.home.join("node.log");
        std::thread::spawn(move || {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .unwrap();
            let _ = std::io::copy(&mut stderr, &mut file);
        });
        let (send, receive) = std::sync::mpsc::channel();
        let out = self.home.home.join("stdout.log");
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = send.send(line);
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(out)
                .unwrap();
            let _ = std::io::copy(&mut reader, &mut file);
        });
        let line = receive.recv_timeout(WAIT).expect("startup envelope");
        let status: Value = serde_json::from_str(&line).unwrap_or(json!({"line":line}));
        if status["ok"] != true {
            let _ = child.kill();
            let _ = child.wait();
            let log = fs::read_to_string(self.home.home.join("node.log")).unwrap_or_default();
            let refusal = format!("{}: {command:?} {status} {}", self.name, log.trim());
            // As for provisioning, only a refusal to verify the definition
            // waits for the node.
            assert_eq!(status["error"]["code"], "unverified", "{refusal}");
            return Err(refusal);
        }
        self.daemon = Some(super::support::adopt(child));
        Ok(())
    }

    /// One checked read of `operation` with JSON flags, as the operator CLI
    /// sends it; returns the reply's data.
    fn op(&self, install: &Install, operation: &str, input: &Value) -> Value {
        let flags: Vec<_> = input
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| match value.as_str() {
                Some(text) => format!("--{}={text}", name.replace('_', "-")),
                None => format!("--{}={value}", name.replace('_', "-")),
            })
            .collect();
        let mut args: Vec<&str> = operation.split('/').collect();
        args.extend(flags.iter().map(String::as_str));
        let reply = self.home.read(install, &args);
        assert_eq!(reply["ok"], true, "{}: {operation}: {reply}", self.name);
        reply["data"].clone()
    }

    fn status(&self, install: &Install) -> Value {
        let reply = self.home.read(install, &["node", "status"]);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["data"].clone()
    }

    fn stop(&mut self, install: &Install) {
        if let Some(daemon) = self.daemon.take() {
            daemon.stop(&self.home, install);
        }
    }
}

/// Copy the files of `from` into the existing directory `to`.
fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(
                &entry.path(),
                &directory(to, entry.file_name().to_str().unwrap()),
            );
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// No process of this run may outlive teardown.
fn no_process_left(pids: &[u32]) {
    for pid in pids {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "process {pid} still running after teardown");
    }
}

// ------------------------------------------------------------------ network

/// The disposable network of one history.
struct Network {
    tree: TempTree,
    evidence: Evidence,
    install: Install,
    definition: Definition,
    seeds: BTreeMap<String, String>,
    /// Author, reporter, repair author, producer and fee accounts, paid
    /// round-robin from height 1.
    accounts: Vec<Account>,
    a: Archive,
    ledgers: Vec<Ledger>,
    seed: Option<Seed>,
    /// Transport keys of B, C and D, in order.
    keys: Vec<Hash>,
    publisher: Option<Publisher>,
    probes: Vec<(&'static str, Publisher)>,
    /// The step 2 registration and its landing on the main history.
    landing: Option<MainLanding>,
    /// Reservations filed on the main history, for the money traces.
    reservations: Vec<Hash>,
    /// The step 4 filing on the main history.
    filed: Option<prove::Filed>,
    /// B, C and D run on the founding definition.
    started: bool,
    /// The generated and exported tiny definition the ledger nodes install.
    exported: Option<Exported>,
}

/// The operator reads and controls each ledger node grants its CLI.
const LEDGER_OPERATIONS: [&str; 14] = [
    "chain/block",
    "chain/head",
    "chain/item-proof",
    "jobs/status",
    "model/info",
    "node/peers",
    "node/status",
    "node/stop",
    "node/sync",
    "safety/findings",
    "safety/payments",
    "safety/status",
    "wallet/balance",
    "wallet/safety",
];

const AUTHOR: usize = 0;
const REPORTER: usize = 1;
const REPAIR_AUTHOR: usize = 2;
const FEES: usize = 4;
/// The five paid roles; later accounts hold only transferred units.
const ROLES: usize = 5;
/// The account of the enrollment checks, funded by transfers only.
const ENROLLMENT: usize = 5;

impl Network {
    fn new() -> Self {
        let tree = TempTree::new();
        preflight(&tree.0);
        let evidence = Evidence::open(&tree.0);
        let install = Install::new(&tree.0);
        let definition = Definition::new(&directory(&tree.0, "scratch"), Profile::NacreTiny);
        let mut seeds = BTreeMap::new();
        let accounts = ["author", "reporter", "repair-author", "producer", "fees"]
            .into_iter()
            .map(|label| Account::fresh(label, &mut seeds))
            .collect();
        let a = Archive::open(&definition, &directory(&tree.0, "a"));
        Self {
            evidence,
            install,
            definition,
            seeds,
            accounts,
            a,
            ledgers: Vec::new(),
            seed: None,
            keys: Vec::new(),
            publisher: None,
            probes: Vec::new(),
            landing: None,
            reservations: Vec::new(),
            filed: None,
            started: false,
            exported: None,
            tree,
        }
    }

    fn save_seeds(&self) {
        let path = self.evidence.seeds();
        let _ = fs::remove_file(&path);
        private(&path, &json!(self.seeds));
    }

    /// The round-robin payout of a work height.
    fn payout(&self, height: u64) -> usize {
        ((height - 1) % ROLES as u64) as usize
    }

    /// Mine one block on A paying the round-robin account, then serve it.
    fn advance(&mut self, registrations: &[&[u8]], transactions: &[&[u8]]) -> Produced {
        let height = self.a.height() + 1;
        let payee = self.payout(height);
        let payout = self.accounts[payee].id;
        let produced = self.a.extend(payout, registrations, transactions);
        trace_block(
            &self.evidence,
            "main",
            &self.a,
            &produced,
            self.accounts[payee].label,
        );
        if let Some(publisher) = &self.publisher {
            publisher.set_chain(self.served());
        }
        produced
    }

    /// A's chain with the genesis Pool 4 (kind 30) and the founding table
    /// (kind 32) served beside the block copies.
    fn served(&self) -> Chain {
        let mut chain = self.a.chain.clone();
        let genesis = self.definition.genesis();
        chain.insert(30, genesis.pool, self.definition.pool.clone());
        chain.insert(
            32,
            genesis.parameters,
            self.definition.table.encode_to_vec(),
        );
        chain
    }

    fn spendable(&self, account: usize) -> u128 {
        self.a.spendable(self.a.height(), self.accounts[account].id)
    }

    fn wallet_trace(&self, what: &str) {
        let height = self.a.height();
        let balances: BTreeMap<_, _> = self
            .accounts
            .iter()
            .map(|account| {
                (
                    account.label,
                    self.a.spendable(height, account.id).to_string(),
                )
            })
            .collect();
        self.evidence.append(
            "wallet.jsonl",
            &json!({"height":height,"event":what,"spendable":balances}),
        );
    }

    /// Provision and start B, C and D on the founding definition, with A's
    /// publisher and the refused probes on the same loopback seed.
    fn start_ledgers(&mut self, notes: &mut Notes) -> bool {
        let root = directory(&self.tree.0, "ledgers");
        // Each ledger node installs its own copy of the exported public
        // bundle the offline generator produced and both verifiers checked.
        let exported = self.exported.as_ref().expect("an exported definition");
        for name in ["b", "c", "d"] {
            self.ledgers.push(Ledger::with_bundle(
                &root,
                name,
                self.definition.genesis().clone(),
                |dir| copy_tree(&exported.bundle, dir),
            ));
        }
        let mut refused = Vec::new();
        for ledger in &self.ledgers {
            if let Err(refusal) = ledger.provision(&self.install) {
                refused.push(refusal);
            }
        }
        if !refused.is_empty() {
            notes.wait(format!(
                "founding definition at node provision (refusals: {})",
                refused.join(" | ")
            ));
            // The same approvals and command install the plain NT1
            // definition from a bundle in the node's own layout.
            let control =
                Ledger::with_bundle(&root, "plain-control", self.definition.nt1.clone(), |dir| {
                    fixture::write_node_definition(dir);
                    fixture::copy_node_catalog(dir);
                    fixture::copy_tokenizer(dir);
                });
            control
                .provision(&self.install)
                .expect("plain definition provisions");
            notes.pass(
                "control: the same approvals and node provision install the plain NT1 definition \
                 from a bundle in the node's own layout",
            );
            // Write the definition directly into a copy of the data root
            // to learn whether start alone also refuses it.
            let ledger = &mut self.ledgers[0];
            let inputs = directory(&ledger.home.data, "initial-inputs");
            self.definition.write_bundle(&inputs);
            directory(&ledger.home.data, "sidecar");
            if let Err(refusal) = ledger.start(&self.install) {
                notes.wait(format!("founding definition at node start ({refusal})"));
            }
            return false;
        }
        for ledger in &self.ledgers {
            directory(&ledger.home.data, "sidecar");
        }
        // The last store serves the heavier branch of step 5.
        let stores: Vec<_> = [
            "a-sidecar",
            "probe-genesis",
            "probe-origin",
            "winner-sidecar",
        ]
        .into_iter()
        .map(|name| directory(&self.tree.0, name))
        .collect();
        let mut all: Vec<&Path> = stores.iter().map(PathBuf::as_path).collect();
        let sidecars: Vec<_> = self.ledgers.iter().map(|l| l.home.sidecar()).collect();
        all.extend(sidecars.iter().map(PathBuf::as_path));
        let seed = Seed::start(&self.install, &all);
        self.keys = seed.keys[stores.len()..].to_vec();
        let genesis = self.definition.genesis().hash();
        let founding = self.definition.hello(DataProtocol::Founding, genesis);
        self.publisher = Some(Publisher::start(
            &self.install,
            &stores[0],
            &seed,
            founding,
            self.served(),
        ));
        // A peer of another genesis and a data/7 peer of this route, each
        // offering A's chain.
        self.probes = vec![
            (
                "wrong genesis",
                Publisher::start(
                    &self.install,
                    &stores[1],
                    &seed,
                    self.definition
                        .hello(DataProtocol::Founding, self.definition.nt1.hash()),
                    self.a.chain.clone(),
                ),
            ),
            (
                "data/7",
                Publisher::start(
                    &self.install,
                    &stores[2],
                    &seed,
                    self.definition.hello(DataProtocol::Origin, genesis),
                    self.a.chain.clone(),
                ),
            ),
        ];
        self.seed = Some(seed);
        let operations = LEDGER_OPERATIONS;
        for ledger in &mut self.ledgers {
            ledger.home.grants(&operations, &["node/status"]);
            if let Err(refusal) = ledger.start(&self.install) {
                notes.wait(format!("founding definition at node start ({refusal})"));
                return false;
            }
            let reply = ledger.home.cli(&self.install, &["node", "sync"], 0);
            assert_eq!(reply["ok"], true, "{reply}");
        }
        notes.pass("B, C and D provisioned and started on the founding definition");
        true
    }

    /// Every daemon reaches A's head with A's tip and chainwork, A saw a
    /// founding Hello on its route from each, and neither probe served.
    fn converge(&self, notes: &mut Notes) {
        let tip = hex(self.a.chain.tip());
        let height = self.a.height().to_string();
        let work = self
            .a
            .node
            .read(Select::Head)
            .unwrap()
            .chainwork()
            .to_string();
        let start = Instant::now();
        for ledger in &self.ledgers {
            let status = eventually(&format!("{} at A's head", ledger.name), || {
                let status = ledger.status(&self.install);
                (status["head"]["block_id"] == tip.as_str()).then_some(status)
            });
            assert_eq!(status["head"]["height"], height.as_str(), "{status}");
            assert_eq!(status["verified"], status["head"], "{status}");
            assert_eq!(status["verified_work"], work.as_str(), "{status}");
            let kind = if ledger.name == "d" {
                "full"
            } else {
                "archive"
            };
            assert_eq!(
                (status["kind"].as_str(), status["check"].as_str()),
                (Some(kind), Some("all")),
                "{status}"
            );
        }
        notes.pass(format!(
            "B and C as archives and D as a full node, each checking every block, verified A's \
             tip at height {height} with chainwork {work} in {:.0} s",
            start.elapsed().as_secs_f64()
        ));
        let publisher = self.publisher.as_ref().unwrap();
        let hellos = publisher.hellos();
        assert!(
            hellos.len() >= self.ledgers.len(),
            "{} Hellos",
            hellos.len()
        );
        for hello in hellos.values() {
            assert_eq!(hello.protocol, DataProtocol::Founding);
            assert_eq!(hello.route, self.definition.route());
            assert_eq!(hello.split, None);
        }
        notes.pass(format!(
            "{} peers sent Hello 8 with the full Net, genesis and no split",
            hellos.len()
        ));
        // Each daemon fetched checked objects from A over its own
        // connection; a later block may also come from another archive.
        let requests = publisher.requests_by_peer();
        for (ledger, key) in self.ledgers.iter().zip(&self.keys) {
            assert!(
                requests.get(key).is_some_and(|&count| count > 0),
                "{} fetched nothing from A",
                ledger.name
            );
            assert!(
                hellos.contains_key(key),
                "{} sent no Hello to A",
                ledger.name
            );
        }
        let tip = self.a.chain.tip();
        let from_a: Vec<_> = self
            .keys
            .iter()
            .map(|key| publisher.served_to(*key, 5, tip))
            .collect();
        self.evidence.write(
            "requests-a.json",
            &json!({"by_peer":requests
                .iter()
                .map(|(peer, count)| (hex(*peer), *count))
                .collect::<BTreeMap<_, _>>(),
                "tip_header_from_a":self.ledgers.iter().zip(&from_a)
                    .map(|(ledger, count)| (ledger.name, *count))
                    .collect::<BTreeMap<_, _>>()}),
        );
        notes.pass(format!(
            "each of B, C and D sent Hello 8 to A and fetched checked objects from it ({} \
             requests by peer; tip header fetched from A by B, C, D: {from_a:?})",
            requests.values().sum::<u32>()
        ));
        for (name, probe) in &self.probes {
            let requests = probe.requests_by_peer();
            assert!(requests.is_empty(), "{name} peer served {requests:?}");
        }
        notes.pass("no daemon fetched from the wrong-genesis or the data/7 peer");
    }

    fn teardown(mut self) {
        let mut pids = Vec::new();
        for ledger in &mut self.ledgers {
            if let Some(daemon) = &ledger.daemon {
                pids.push(daemon.pid());
            }
            ledger.stop(&self.install);
        }
        for (_, probe) in self.probes.drain(..) {
            probe.shutdown();
        }
        if let Some(publisher) = self.publisher.take() {
            publisher.shutdown();
        }
        drop(self.seed.take());
        no_process_left(&pids);
        println!(
            "evidence in {} ({})",
            self.evidence.dir.display(),
            if self.evidence.persistent {
                "kept"
            } else {
                "removed with the run tree"
            }
        );
    }
}

// --------------------------------------------------------------- definition

/// Both founding profiles derive from the 17 sources with the shapes of
/// chapter 16. Independent pins come from the offline generator.
fn pins(network: &mut Network, notes: &mut Notes) {
    let tiny = &network.definition;
    let production = Definition::new(&directory(&network.tree.0, "production"), Profile::Nacre);
    // The production founding with the InitialWork measured at founding.
    let measured = Definition::with_work(
        &directory(&network.tree.0, "measured"),
        Profile::Nacre,
        Some(MEASURED_WORK),
    );
    for (name, definition) in [
        ("tiny", tiny),
        ("production", &production),
        ("measured", &measured),
    ] {
        let bundle = &definition.bundle;
        let formats = bundle.formats();
        assert_eq!(formats.catalog().len(), 16, "{name}");
        assert!(
            formats
                .catalog()
                .iter()
                .all(|format| format.version == nacre_rules::FOUNDING_FORMAT_VERSION),
            "{name}"
        );
        let table = definition.table.encode_to_vec();
        assert_eq!(table.len(), 13_287, "{name}");
        assert_eq!(table[..4], [0x01, 0x00, 0xc1, 0x01], "{name}");
        assert_eq!(definition.table.value(6, "Version"), Some(8), "{name}");
        assert!(!definition.table.outcome_enabled(), "{name}");
        assert_eq!(definition.pool[..2], [4, 0], "{name}: Pool 4");
        assert_eq!(bundle.genesis.encode_to_vec().len(), 274, "{name}");
        assert_eq!(bundle.state.encode_to_vec().len(), 131, "{name}");
        assert_eq!(
            (bundle.state.supply, bundle.state.ledger),
            (0, [0; 32]),
            "{name}"
        );
        nacre_rules::verify_founding(
            bundle,
            &bundle.genesis,
            &bundle.rules,
            bundle.formats(),
            &definition.table,
        )
        .unwrap();
        network.evidence.write(
            &format!("genesis-{name}.json"),
            &json!({"genesis":hex(bundle.genesis.hash()),"rules":hex(bundle.genesis.rules),
                "parameters":hex(bundle.genesis.parameters),"pool":hex(bundle.genesis.pool),
                "guards":hex(bundle.genesis.guards),"tokenizer":hex(bundle.genesis.tokenizer),
                "reward_table":hex(bundle.genesis.reward_table),"state":hex(bundle.genesis.initial_state),
                "zero_model":hex(bundle.genesis.zero_model),"formats":hex(bundle.rules.formats),
                "spec":hex(bundle.rules.spec_hash),"network":NETWORK,"time_ms":GENESIS_MS.to_string()}),
        );
    }
    assert_ne!(tiny.genesis().hash(), production.genesis().hash());
    // The measured table changes InitialWork alone; it founds on policy 3
    // on the same catalog and zero model under its own table and genesis.
    let changed: Vec<_> = production
        .table
        .rows()
        .iter()
        .zip(measured.table.rows())
        .filter(|(a, b)| a != b)
        .map(|(_, b)| (b.file, b.name.as_str().to_owned(), b.value))
        .collect();
    assert_eq!(
        changed,
        [(6, "InitialWork".to_owned(), u128::from(MEASURED_WORK))]
    );
    assert_eq!(
        (
            production.table.founding_policy(),
            measured.table.founding_policy()
        ),
        (Some(3), Some(3))
    );
    assert_eq!(measured.genesis().pool, production.genesis().pool);
    assert_eq!(
        measured.genesis().zero_model,
        production.genesis().zero_model
    );
    assert_eq!(measured.genesis().parameters, measured.table.hash());
    assert_ne!(measured.genesis().hash(), production.genesis().hash());
    // The test-only production founding on the synthetic policy 3 catalog.
    assert_eq!(production.genesis().pool, text_catalog::text_catalog().pool);
    assert_eq!(
        hex(production.genesis().hash()),
        "8da95328f6dd13b4a33e955575f19ea71bdef24cecc179bc455b74419d89cfc7"
    );
    notes.pass(
        "tiny, production and measured production founding definitions derived: 16 formats at version 10, 193-row \
         table of 13287 bytes from 01 00 c1 01, Version 8 without answers, Pool 4, genesis 274 \
         and State 131 bytes, empty ledger and zero supply",
    );
    // Each profile separately through the offline generator, its export
    // and both verifiers; the tiny bundle is what the ledger nodes install.
    let root = directory(&network.tree.0, "generator");
    let mut reports = Vec::new();
    let mut measured_export = None;
    let (hashes, seconds) = MEASURED_RATE;
    let rate = nacre_founding::derive::Rate { hashes, seconds };
    for (name, definition, calibration) in [
        ("tiny", tiny, None),
        ("production", &production, None),
        ("measured", &measured, Some(rate)),
    ] {
        let exported = export_calibrated(definition, &directory(&root, name), calibration);
        assert_eq!(exported.genesis, definition.genesis().hash(), "{name} G");
        network.evidence.write(
            &format!("generator-{name}.json"),
            &json!({"genesis":hex(exported.genesis),"revision":hex(definition.revision),
                "report":exported.report}),
        );
        reports.push(format!("{name} G {}", hex(exported.genesis)));
        fs::copy(
            &exported.inventory,
            network
                .evidence
                .dir
                .join(format!("generator-{name}.inventory.json")),
        )
        .unwrap();
        match name {
            "tiny" => network.exported = Some(exported),
            "measured" => measured_export = Some(exported),
            _ => {}
        }
    }
    notes.pass(format!(
        "offline generator, export and the Rust and Python verifiers agree with the \
         in-test derivation for each profile separately ({}), with identical reports",
        reports.join(", ")
    ));
    measured_node(network, &measured, &measured_export.unwrap(), notes);
}

/// Provision a node from the measured production bundle with the expected
/// genesis, then start and restart it on the installed copy: each start
/// rebuilds the same genesis from the committed table.
fn measured_node(network: &Network, measured: &Definition, exported: &Exported, notes: &mut Notes) {
    let genesis = hex(measured.genesis().hash());
    let root = directory(&network.tree.0, "measured-ledger");
    let mut ledger = Ledger::with_bundle(&root, "measured", measured.genesis().clone(), |dir| {
        copy_tree(&exported.bundle, dir)
    });
    ledger
        .provision(&network.install)
        .expect("the measured production bundle provisions");
    let inputs = ledger.home.data.join("initial-inputs");
    assert_eq!(
        fs::read(inputs.join("parameters.nbe")).unwrap(),
        measured.table.encode_to_vec()
    );
    assert_eq!(
        fs::read(inputs.join("genesis.nbe")).unwrap(),
        measured.genesis().encode_to_vec()
    );
    ledger.home.grants(&LEDGER_OPERATIONS, &["node/status"]);
    for start in ["start", "restart"] {
        ledger
            .start(&network.install)
            .unwrap_or_else(|refusal| panic!("measured production {start}: {refusal}"));
        let status = ledger.status(&network.install);
        assert_eq!(
            status["head"]["block_id"],
            genesis.as_str(),
            "{start}: {status}"
        );
        assert_eq!(status["head"]["height"], "0", "{start}: {status}");
        ledger.stop(&network.install);
    }
    network.evidence.write(
        "measured-production.json",
        &json!({"genesis":genesis,"parameters":hex(measured.table.hash()),
            "initial_work":MEASURED_WORK.to_string(),
            "rate":{"hashes":MEASURED_RATE.0,"seconds":MEASURED_RATE.1}}),
    );
    notes.pass(format!(
        "measured production founding: InitialWork {MEASURED_WORK} from {}/{} per second \
         through the generator, export, both verifiers, node provision, start and restart \
         at G {genesis}",
        MEASURED_RATE.0, MEASURED_RATE.1
    ));
}

/// One generated, exported and twice verified founding definition.
struct Exported {
    /// The public import bundle, a directory named `founding`.
    bundle: PathBuf,
    inventory: PathBuf,
    genesis: Hash,
    report: String,
}

/// Run the offline generator on the definition's sources and the staged
/// fixture catalog, export the public bundle and verify it in Rust and in
/// the independent Python reference, which must print the same report.
fn export_definition(definition: &Definition, dir: &Path) -> Exported {
    export_calibrated(definition, dir, None)
}

/// [`export_definition`] with the operator's measured rate, which the
/// generator records and calibrates the production InitialWork from.
fn export_calibrated(
    definition: &Definition,
    dir: &Path,
    calibration: Option<nacre_founding::derive::Rate>,
) -> Exported {
    use nacre_founding::{
        derive::Settings,
        export::{self, Export},
        generate::{self, Generate},
        verify::{self, Expectations},
    };
    let sources = directory(dir, "sources");
    let objects = directory(dir, "objects");
    fs::write(sources.join("founding.md"), &definition.document).unwrap();
    for (name, raw) in nacre_rules::DEFINITION_FILES
        .into_iter()
        .zip(&definition.definitions)
    {
        fs::write(sources.join(name), raw).unwrap();
    }
    let reward = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nacre-rules/tests/fixtures/reward-table.nbe");
    let typed = [
        ("parameters.nbe", definition.table.encode_to_vec()),
        ("reward-table.nbe", fs::read(reward).unwrap()),
        (
            "tokenizer.nbe",
            nacre_rules::TokenizerBundle::pinned()
                .unwrap()
                .encode_to_vec(),
        ),
        (
            "scorer.nbe",
            nacre_rules::genesis_scorer(definition.model)
                .unwrap()
                .encode_to_vec(),
        ),
        (
            "coefficients.nbe",
            nacre_scorer::nonlinear::Coefficients.encode_to_vec(),
        ),
        (
            "inverse-root.nbe",
            match definition.model {
                Profile::NacreTiny => nacre_scorer::nonlinear::InverseRoot.encode_to_vec(),
                Profile::Nacre => nacre_scorer::nonlinear::ProductionInverseRoot.encode_to_vec(),
            },
        ),
    ];
    for (name, raw) in &typed {
        fs::write(sources.join(name), raw).unwrap();
    }
    // The staged `<kind>-<id>` catalog: the profile's test catalog records
    // and Pool 4.
    match definition.model {
        Profile::NacreTiny => {
            let kinds = [
                "Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool",
            ];
            let trace = nacre_replay::fixture_genesis_objects(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            )
            .unwrap();
            for record in trace.records() {
                if let Some(kind) = kinds.iter().position(|kind| *kind == record.kind())
                    && record.kind() != "Pool"
                {
                    fs::write(
                        objects.join(format!("{}-{}", 24 + kind, hex(record.id()))),
                        record.wire(),
                    )
                    .unwrap();
                }
            }
        }
        Profile::Nacre => {
            for object in text_catalog::text_catalog().objects {
                let name = format!("{}-{}", object.kind as u8, hex(object.id));
                fs::write(objects.join(name), object.wire).unwrap();
            }
        }
    }
    let genesis = definition.genesis();
    fs::write(
        objects.join(format!("30-{}", hex(genesis.pool))),
        &definition.pool,
    )
    .unwrap();
    let tokenizer = PathBuf::from(env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let out = dir.join("definition");
    let derived = generate::generate(&Generate {
        sources,
        objects: objects.clone(),
        tokenizer: tokenizer.clone(),
        settings: Settings {
            network: NETWORK,
            fork: 0,
            time_ms: GENESIS_MS,
            profile: definition.model,
            revision: definition.revision,
            spec: "founding.md".into(),
            calibration,
        },
        out: out.clone(),
    })
    .unwrap();
    assert_eq!(
        derived.bundle, definition.bundle,
        "generated founding bundle"
    );
    let bundle = dir.join("founding");
    let inventory = dir.join("founding.inventory.json");
    export::export(&Export {
        definition: out,
        objects,
        tokenizer,
        bundle: bundle.clone(),
        inventory: inventory.clone(),
    })
    .unwrap();
    let report = verify::verify(
        &bundle,
        &inventory,
        &Expectations {
            genesis: Some(derived.genesis_id()),
            revision: Some(definition.revision),
        },
    )
    .unwrap()
    .report();
    let python = Command::new(env::var_os("NACRE_TEST_PYTHON").expect("NACRE_TEST_PYTHON"))
        .args(["-I", "-B"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/py/check_founding.py"))
        .arg("verify")
        .arg("--bundle")
        .arg(&bundle)
        .arg("--inventory")
        .arg(&inventory)
        .arg("--genesis")
        .arg(hex(derived.genesis_id()))
        .arg("--revision")
        .arg(hex(definition.revision))
        .output()
        .unwrap();
    assert!(python.status.success(), "{python:?}");
    assert_eq!(String::from_utf8(python.stdout).unwrap(), report);
    Exported {
        bundle,
        inventory,
        genesis: derived.genesis_id(),
        report,
    }
}

/// One prefix paying every block to a single author.
fn control_prefix(definition: &Definition, evidence: &Evidence, store: &Path) -> String {
    let mut seeds = BTreeMap::new();
    let author = Account::fresh("control-author", &mut seeds);
    let mut control = Archive::open(definition, store);
    let start = Instant::now();
    let mut first = None;
    for _ in 1..=CONTROL.last().unwrap().0 {
        let produced = control.extend(author.id, &[], &[]);
        if first.is_none() {
            assert_eq!(produced.input.header[..2], [8, 0]);
            assert_eq!(produced.input.body, wire8::EMPTY_BODY);
            first = Some(produced.input.header.len());
        }
        trace_block(evidence, "control", &control, &produced, "control-author");
    }
    for (height, expected) in CONTROL {
        assert_eq!(
            control.spendable(height, author.id),
            expected,
            "control spendable at {height}"
        );
    }
    format!(
        "control prefix of {} empty BlockHeader 8 blocks (first header {} bytes, body \
         08 00 00 00 00 00 00 00 00) mined and checked in {:.0} s: spendable 0, 100000, \
         3900000, 4000000 at 100, 101, 139, 140",
        control.height(),
        first.unwrap(),
        start.elapsed().as_secs_f64()
    )
}

/// A pledged Commitment 8 of `author` for the start at the next height,
/// with the private opening material the author retains until filing.
struct Pledged {
    signed: Vec<u8>,
    id: Hash,
    fee: u128,
    start: u64,
    /// The trial's last possible carrying block b.
    landing: u64,
    context: nacre_rules::trials::TrainingContext,
    salt: Hash,
    payload: Hash,
    raw: Vec<u8>,
    /// The active rules the registration names.
    rules: Hash,
}

/// A one-cell replacement of the parent's final norm: a disposable edit for
/// enrollment checks that never needs to land.
fn norm_edit(archive: &Archive, value: f32) -> nacre_edit::EditPayload {
    cell_edit(archive, &["norm.weight"], value, "enrollment")
}

/// The scripted unit-diagonal edit of the replay fixtures: one cell each of
/// the embedding, final norm and head. It qualifies only for an isolated
/// control, never for the rehearsal's own history.
fn diagonal_edit(archive: &Archive) -> nacre_edit::EditPayload {
    cell_edit(
        archive,
        &["embed_tokens.weight", "norm.weight", "lm_head.weight"],
        1.0,
        "unit-diagonal",
    )
}

fn cell_edit(
    archive: &Archive,
    names: &[&str],
    value: f32,
    method: &str,
) -> nacre_edit::EditPayload {
    use nacre_edit::{EditPayload, Kind, Op, Origin, Recipe, Region, Span};
    let manifest = archive.node.read(Select::Head).unwrap().manifest().unwrap();
    let operations = names
        .iter()
        .map(|name| {
            let (tensor_id, tensor) = manifest
                .tensors()
                .iter()
                .enumerate()
                .find(|(_, tensor)| tensor.name() == *name)
                .unwrap();
            Op::Replace {
                dst: Region {
                    tensor_id: tensor_id as u64,
                    slot: None,
                    axes: (0..tensor.shape().len())
                        .map(|_| Span { lo: 0, hi: 1 })
                        .collect(),
                },
                values: vec![value.to_bits()],
            }
        })
        .collect();
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations,
        recipe: Recipe {
            method: method.into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "rehearsal".into(),
            },
        },
    }
}

/// Every authority of an account carries its rule while the ledger has
/// none installed: a registration authority does not install it.
fn needs_rule(pin: &nacre_order::node::ReadPin<'_>, account: Hash) -> bool {
    pin.ledger()
        .ledger()
        .account(account)
        .unwrap()
        .and_then(|account| account.auth)
        .is_none()
}

/// Sign `edit` as a pledged registration of `author`, who also pays, for
/// the start at the next height of `archive`. Each authority carries the
/// author's rule while the ledger has none for the account.
fn pledged(
    archive: &Archive,
    pledge: u128,
    author: &Account,
    salt: Hash,
    edit: &nacre_edit::EditPayload,
) -> Pledged {
    pledged_as(archive, pledge, author, salt, edit, false)
}

/// As [`pledged`], optionally as a standalone repair registration.
fn pledged_as(
    archive: &Archive,
    pledge: u128,
    author: &Account,
    salt: Hash,
    edit: &nacre_edit::EditPayload,
    repair_only: bool,
) -> Pledged {
    let pin = archive.node.read(Select::Head).unwrap();
    let reveal = needs_rule(&pin, author.id);
    let next = pin.next_registration().unwrap();
    let manifest = pin.manifest().unwrap();
    let limits = next.wire.edit;
    let raw = edit.encode(&limits).unwrap();
    let payload = h(HashContext::EditPayload, &raw);
    let declaration = edit.declaration(pin.at().height, &limits).unwrap();
    let context = next.start.context;
    let (fee, bits) = next
        .parameters
        .terms(context, declaration.uses.len() as u128, false)
        .unwrap();
    let declaration = declaration.encode(&limits).unwrap();
    let tuple = wire8::TrialTuple {
        network: context.net.0,
        fork: context.net.1,
        anchor: context.anchor,
        start: context.start,
        trial: context.trial,
    };
    let mut core = PledgedCore {
        context,
        rules: next.rules,
        pool: next.pool,
        author: author.id,
        payer: author.id,
        hidden: wire8::commit_hide(tuple, &author.id, &salt, &payload),
        bounty: None,
        expected: Some(manifest.model_hash()),
        declaration: &declaration,
        fee,
        deposit: pledge,
        repair_only,
        stamp: 0,
    };
    let wire = loop {
        let wire = core.wire();
        if nacre_rules::admission::stamp_passes(&wire, bits) {
            break wire;
        }
        core.stamp += 1;
    };
    let policy = next.wire.authority;
    let mut signed = wire.clone();
    signed.extend(author.authority(SigningPurpose::CommitSign, &wire, policy, reveal));
    signed.push(0);
    signed.extend(author.authority(SigningPurpose::SafetyPledge, &wire, policy, reveal));
    Pledged {
        id: h(HashContext::Commit, &signed),
        signed,
        fee,
        start: context.start,
        landing: next.start.heights.landing,
        context,
        salt,
        payload,
        raw,
        rules: next.rules,
    }
}

/// One landed edit at H on an archive, with the trial inputs its author
/// filed and the endpoints a finding names.
struct Landed {
    height: u64,
    block: Hash,
    decision: LandingDecision,
    proof: TrialProof,
    reveal: Vec<u8>,
    draw: Hash,
    before: Hash,
    after: Hash,
}

/// Mine `archive` to b − 1 of `pledged`'s trial, then reveal it with a
/// fresh delay proof and the draw the node derives, and produce, mine and
/// stage the scored landing at b. Returns the producer's decision when the
/// comparison does not land.
fn land(
    archive: &mut Archive,
    evidence: &Evidence,
    branch: &str,
    payout: Hash,
    author: &Account,
    pledged: &Pledged,
) -> Result<Landed, String> {
    let b = pledged.landing;
    while archive.height() + 1 < b {
        let produced = archive.extend(payout, &[], &[]);
        trace_block(evidence, branch, archive, &produced, "producer");
    }
    let head = archive.node.read(Select::Head).unwrap();
    let before = head.release().point.model;
    let start = pledged.start;
    let trial = head.trial(start).unwrap();
    assert_eq!(trial.heights.b, b);
    let anchor = archive
        .node
        .read_on(head.snapshot(), Select::Height(start - 1))
        .unwrap();
    let draw_at = head.ancestor(trial.heights.s).unwrap();
    let input = DrawInput {
        network: draw_at.network,
        fork: draw_at.fork,
        s: draw_at.height,
        block_id: draw_at.block_id,
    };
    let parameters = OrderParameters::from_founding(anchor.parameters()).unwrap();
    let (delay, seed) = DelayProof::generate(&input, &parameters).unwrap();
    let proof = TrialProof {
        anchor: trial.anchor,
        start,
        trial: trial.heights.j,
        draw_height: draw_at.height,
        draw_block: draw_at.block_id,
        seed: seed.hash(),
        delay,
    };
    let draw = head
        .exam_plan(start, Some(&proof.delay))
        .unwrap()
        .draw
        .expect("the trial's draw at b - 1");
    let core = nacre_rules::trials::RevealCore {
        context: pledged.context,
        commit: pledged.id,
        author: author.id,
        draw,
        salt: pledged.salt,
        payload: pledged.payload,
        length: pledged.raw.len() as u64,
        signals: 0,
    };
    let mut reveal = nacre_rules::pledged_reveal_wire(core);
    let policy = SettlementParameters::from_checked_table(&head.parameters().encode_to_vec())
        .unwrap()
        .authority_policy();
    let initial = needs_rule(&head, author.id);
    reveal.extend(author.authority(SigningPurpose::RevealSign, &reveal, policy, initial));
    let payloads = BTreeMap::from([(pledged.payload, pledged.raw.clone())]);
    let snapshot = head.snapshot();
    let mut decision = None;
    let start_scoring = Instant::now();
    let template = archive
        .node
        .prepare_scored_block_explained(
            snapshot,
            payout,
            Archive::time(b),
            &proof,
            &[&reveal],
            &payloads,
            &mut |decided| decision = Some(decided),
        )
        .unwrap();
    let scored = start_scoring.elapsed();
    let decision = decision.expect("a decided comparison");
    evidence.append(
        "resources.jsonl",
        &json!({"branch":branch,"height":b,"event":"landing comparison",
            "seconds":scored.as_secs_f64(),"gain":decision.gain,
            "required_gain":decision.required_gain.to_string(),"guards_pass":decision.guards_pass,
            "gain_pass":decision.gain_pass}),
    );
    let Some((input, _, key)) = template else {
        return Err(format!(
            "no landing at b = {b}: gain {} against required {}, gain pass {}, guards pass {}",
            decision.gain, decision.required_gain, decision.gain_pass, decision.guards_pass
        ));
    };
    let input = mine(input, &key);
    let block = archive.node.stage(input.clone()).unwrap();
    archive.node.follow([]).unwrap();
    archive.chain.append(&input);
    archive.blocks.push(input);
    let after = archive
        .node
        .read(Select::Head)
        .unwrap()
        .release()
        .point
        .model;
    Ok(Landed {
        height: b,
        block,
        decision,
        proof,
        reveal,
        draw,
        before,
        after,
    })
}

/// Ledger facts of one landed pledged edit at H: the accepted commit at
/// position 0 with its author, the pledge marked landed, the producer's
/// immature credit and the safety fund allocation.
fn landed_facts(
    archive: &Archive,
    pledged: &Pledged,
    author: Hash,
    landed: &Landed,
    payout: Hash,
    pledge: u128,
) -> String {
    let h = landed.height;
    let at = |height| {
        archive
            .node
            .read(Select::Height(height))
            .unwrap()
            .ledger()
            .ledger()
            .clone()
    };
    let (before, after) = (at(h - 1), at(h));
    let accepted = after.accepted_commit(pledged.id).unwrap().unwrap();
    assert_eq!((accepted.height, accepted.accepted_position), (h, 0));
    assert_eq!(accepted.author, author);
    let held = after.pledge(pledged.id).unwrap().unwrap();
    assert!(held.landed && held.principal == pledge, "{held:?}");
    assert_eq!(held.landing, pledged.landing);
    assert!(
        !before.pledge(pledged.id).unwrap().unwrap().landed,
        "landed before H"
    );
    let credits = after.immature_credits(payout).unwrap();
    assert!(!credits.is_empty(), "no producer credit");
    let fund = (before.safety_fund().unwrap(), after.safety_fund().unwrap());
    format!(
        "landed at H = {h} (block {}): accepted at position 0 with gain {} (required {}), pledge \
         {pledge} held and marked landed (release due H + 2017 = {}), producer immature credits \
         {} totalling {} (first due {:?}), safety fund {} -> {}",
        hex(landed.block),
        landed.decision.gain,
        landed.decision.required_gain,
        h + 2017,
        credits.len(),
        credits.values().sum::<u128>(),
        credits.keys().next(),
        fund.0,
        fund.1
    )
}

/// After a landing the pledge is not returned at b + 1.
fn held_after_landing(archive: &Archive, pledged: &Pledged) -> String {
    let b = pledged.landing;
    let ledger = archive.node.read(Select::Height(b + 1)).unwrap();
    let held = ledger
        .ledger()
        .ledger()
        .pledge(pledged.id)
        .unwrap()
        .unwrap();
    assert!(held.landed, "pledge returned at b + 1 after its landing");
    format!("the landed pledge is still held at b + 1 = {}", b + 1)
}

/// A pledged registration at the next start, checked as enrolled: the
/// pledge is held, not landed, assigned landing b.
fn enrolled(archive: &Archive, pledged: &Pledged, pledge: u128) {
    let pin = archive.node.read(Select::Head).unwrap();
    let held = pin.ledger().ledger().pledge(pledged.id).unwrap().unwrap();
    assert_eq!(
        (held.principal, held.landing, held.landed),
        (pledge, pledged.landing, false)
    );
}

/// Mine round-robin blocks until `account` can spend `amount`.
fn earn(network: &mut Network, account: usize, amount: u128) {
    while network.spendable(account) < amount {
        network.advance(&[], &[]);
    }
    network.wallet_trace(&format!(
        "{} can spend {amount}",
        network.accounts[account].label
    ));
}

/// Mine until the next height starts a trial.
fn to_start(network: &mut Network) {
    while network
        .a
        .node
        .read(Select::Head)
        .unwrap()
        .next_registration()
        .is_err()
    {
        network.advance(&[], &[]);
    }
}

/// A one-unit short pledged enrollment is skipped and spends nothing; the
/// exact one holds the full pledge. The enrolling account holds only
/// transferred, earned units. Returns the enrolled commit and its start.
fn enrollment(network: &mut Network, notes: &mut Notes) -> Pledged {
    let mut seeds = BTreeMap::new();
    assert_eq!(network.accounts.len(), ENROLLMENT);
    network
        .accounts
        .push(Account::fresh("enrollment", &mut seeds));
    network.seeds.extend(seeds);
    network.save_seeds();
    let probe = network.accounts[ENROLLMENT].id;
    let policy = network.definition.policy();
    let pledge = network.definition.money().author_pledge;
    // Measure the fee of this declaration at the first open start.
    to_start(network);
    let edit = norm_edit(&network.a, 2.0);
    let estimate = pledged(
        &network.a,
        pledge,
        &network.accounts[ENROLLMENT],
        [1; 32],
        &edit,
    )
    .fee;
    // The repair author, producer and fee accounts fund the enrollment
    // account from what they earned, each keeping a fee reserve.
    const RESERVE: u128 = 1_000_000;
    let sources = [2, 3, FEES];
    let need = pledge + estimate;
    while sources
        .iter()
        .map(|&source| network.spendable(source).saturating_sub(RESERVE))
        .sum::<u128>()
        < need
    {
        network.advance(&[], &[]);
    }
    network.wallet_trace("sources can fund the enrollment account");
    let valid = network.a.height() + 32;
    let mut remaining = need - 1;
    let mut funding = Vec::new();
    for source in sources {
        let amount = network
            .spendable(source)
            .saturating_sub(RESERVE)
            .min(remaining);
        if amount > 0 {
            remaining -= amount;
            let action = transfer(probe, amount);
            funding.push(network.accounts[source].sign(policy, valid, 500_000, &[&action]));
        }
    }
    let funding: Vec<_> = funding.iter().map(Vec::as_slice).collect();
    let produced = network.advance(&[], &funding);
    assert_eq!(
        produced.template.transactions.included.len(),
        funding.len(),
        "{:?}",
        produced.template.transactions.omitted
    );
    let mut short = None;
    let mut round = 0u8;
    // Hold exactly one unit less than the debit, then register.
    let (skipped, held) = loop {
        round += 1;
        assert!(round < 8, "registration fee does not settle");
        to_start(network);
        let candidate = pledged(
            &network.a,
            pledge,
            &network.accounts[ENROLLMENT],
            [round; 32],
            &edit,
        );
        let target = pledge + candidate.fee - u128::from(short.is_none());
        let balance = network.spendable_of(probe);
        if balance != target {
            assert!(balance < target, "enrollment account above its target");
            let valid = network.a.height() + 32;
            let amount = transfer(probe, target - balance);
            let tx = network.accounts[FEES].sign(policy, valid, 500_000, &[&amount]);
            let produced = network.advance(&[], &[&tx]);
            assert_eq!(produced.template.transactions.included.len(), 1);
            continue;
        }
        let before = balance;
        let produced = network.advance(&[&candidate.signed], &[]);
        let ledger = network.a.node.read(Select::Head).unwrap();
        let ledger = ledger.ledger().ledger();
        if short.is_none() {
            network.evidence.append(
                "inclusion.jsonl",
                &json!({"branch":"main","height":network.a.height(),"skipped":hex(candidate.id),
                    "reason":"one unit short of pledge plus fee"}),
            );
            assert!(produced.registered.is_empty(), "short enrollment accepted");
            assert_eq!(ledger.pledge(candidate.id).unwrap(), None);
            assert_eq!(ledger.spendable(probe).unwrap(), before);
            short = Some(candidate.id);
            continue;
        }
        assert_eq!(produced.registered, [candidate.id]);
        let held = ledger.pledge(candidate.id).unwrap().unwrap();
        assert_eq!(held.principal, pledge);
        assert_eq!(ledger.spendable(probe).unwrap(), 0);
        break (short.unwrap(), candidate);
    };
    network.wallet_trace("enrollment held");
    notes.pass(format!(
        "an enrollment one unit short of pledge {pledge} plus fee was skipped and spent \
         nothing; the exact one at start {} holds the full pledge {pledge}",
        held.start
    ));
    let _ = skipped;
    held
}

impl Network {
    fn spendable_of(&self, account: Hash) -> u128 {
        self.a.spendable(self.a.height(), account)
    }

    /// The At value of A's main block at `height`.
    fn at(&self, height: u64) -> Value {
        let at = self.a.node.read(Select::Height(height)).unwrap().at();
        json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
            "block_id":hex(at.block_id)})
    }

    /// Wait until B, C and D verified A's tip, which can take one scored
    /// comparison per node. Returns the seconds it took.
    fn sync_ledgers(&self, what: &str) -> f64 {
        let tip = hex(self.a.chain.tip());
        let start = Instant::now();
        for ledger in &self.ledgers {
            loop {
                let status = ledger.status(&self.install);
                if status["verified"]["block_id"] == tip.as_str() {
                    break;
                }
                assert!(
                    start.elapsed() < LANDING_WAIT,
                    "{} did not verify {what} at A's tip {tip}: {status}",
                    ledger.name
                );
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        let seconds = start.elapsed().as_secs_f64();
        self.evidence.append(
            "resources.jsonl",
            &json!({"branch":"main","height":self.a.height(),"event":format!("ledger nodes verified {what}"),
                "seconds":seconds}),
        );
        seconds
    }

    /// Wait until the ledger nodes at `indices` verified A's tip.
    fn sync_some(&self, indices: &[usize], what: &str) -> f64 {
        let tip = hex(self.a.chain.tip());
        let start = Instant::now();
        for &index in indices {
            let ledger = &self.ledgers[index];
            loop {
                let status = ledger.status(&self.install);
                if status["verified"]["block_id"] == tip.as_str() {
                    break;
                }
                assert!(
                    start.elapsed() < LANDING_WAIT,
                    "{} did not verify {what} at A's tip {tip}: {status}",
                    ledger.name
                );
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        start.elapsed().as_secs_f64()
    }

    /// Holdings of every account and the safety records of `commits` and
    /// `reservations` at A's head, for the money traces.
    fn money_trace(&self, event: &str, commits: &[Hash]) {
        let value = holdings(&self.a, &self.accounts, commits, &self.reservations);
        self.evidence.append(
            "wallet.jsonl",
            &json!({"height":self.a.height(),"branch":"main","event":event,"holdings":value}),
        );
    }
}

/// The money state an economics replay needs at `archive`'s head.
fn holdings(
    archive: &Archive,
    accounts: &[Account],
    commits: &[Hash],
    reservations: &[Hash],
) -> Value {
    let pin = archive.node.read(Select::Head).unwrap();
    let settled = pin.ledger();
    let ledger = settled.ledger();
    let amount = |value: u128| value.to_string();
    let accounts: BTreeMap<_, _> = accounts
        .iter()
        .map(|account| {
            let immature = ledger.immature_credits(account.id).unwrap();
            (
                account.label,
                json!({"spendable":amount(ledger.spendable(account.id).unwrap()),
                    "immature":immature.iter().map(|(unlock, value)| json!([unlock, amount(*value)]))
                        .collect::<Vec<_>>()}),
            )
        })
        .collect();
    let commits: Vec<_> = commits
        .iter()
        .map(|&commit| {
            let lots: Vec<_> = [0u8, 1]
                .into_iter()
                .filter_map(|kind| {
                    ledger.author_lot(commit, kind).unwrap().map(|lot| {
                        json!({"kind":kind,"author":hex(lot.author),"H":lot.landing,
                            "O":lot.origin,"p":amount(lot.amount),"unpaid":amount(lot.unpaid),
                            "next":lot.next})
                    })
                })
                .collect();
            json!({
                "commit":hex(commit),
                "pledge":ledger.pledge(commit).unwrap().map(|pledge| json!({
                    "author":hex(pledge.author),"b":pledge.landing,
                    "principal":amount(pledge.principal),"landed":pledge.landed})),
                "accepted":ledger.accepted_commit(commit).unwrap().map(|fact| json!({
                    "H":fact.height,"position":fact.accepted_position,"gain":fact.gain})),
                "lots":lots,
                "collection":ledger.collection(commit).unwrap().map(|fact| json!({
                    "H":fact.landing,"f":fact.filed,"reporter":hex(fact.reporter),
                    "seized":amount(fact.seized),"direct":amount(fact.direct),
                    "burn":amount(fact.burn),"topup":amount(fact.topup)})),
                "clearing":ledger.clearing(commit).unwrap().map(|fact| json!({
                    "episode":fact.episode,"H":fact.landing,"count":fact.count,
                    "author":hex(fact.author),"funded":fact.funded})),
            })
        })
        .collect();
    let reservations: Vec<_> = reservations
        .iter()
        .filter_map(|&id| {
            ledger.reservation(id).unwrap().map(|held| {
                json!({"reservation":hex(id),"reporter":hex(held.reporter),
                    "commit":hex(held.target.commit),"posted":held.posted,
                    "principal":amount(held.principal)})
            })
        })
        .collect();
    let queue = ledger.order_queue().unwrap();
    let orders: Vec<_> = queue
        .iter()
        .flat_map(|queue| queue.head..queue.tail)
        .filter_map(|sequence| {
            ledger.order(sequence).unwrap().map(|order| {
                json!({"sequence":sequence.to_string(),"kind":order.kind,"commit":hex(order.commit),
                    "recipient":hex(order.recipient),"amount":amount(order.amount),
                    "canceled":order.canceled})
            })
        })
        .collect();
    let behavior = ledger.behavior().unwrap();
    json!({
        "accounts":accounts,
        "fund":amount(ledger.safety_fund().unwrap()),
        "supply":amount(settled.state().supply),
        "behavior":{"count":behavior.count,"cleared_through":behavior.cleared_through,
            "open_since":behavior.open_since},
        "queue":queue.map(|queue| json!({"head":queue.head.to_string(),"tail":queue.tail.to_string()})),
        "orders":orders,
        "commits":commits,
        "reservations":reservations,
    })
}

/// The omitted registration's principal returns at b + 1 only, and its
/// fee stays burned.
fn omission(network: &mut Network, enrolled: &Pledged, notes: &mut Notes) {
    let (commit, start, b) = (enrolled.id, enrolled.start, enrolled.landing);
    while network.a.height() < b + 1 {
        network.advance(&[], &[]);
    }
    let held = |height| {
        network
            .a
            .node
            .read(Select::Height(height))
            .unwrap()
            .ledger()
            .ledger()
            .pledge(commit)
            .unwrap()
    };
    assert!(held(b).is_some(), "pledge released before b + 1");
    assert!(held(b + 1).is_none(), "pledge still held at b + 1");
    notes.pass(format!(
        "the unrevealed pledged registration for start {start} held its principal through \
         b = {b} and released it at b + 1"
    ));
}

// ----------------------------------------------------------------- the runs

fn bootstrap(network: &mut Network) -> Outcome {
    let mut notes = Notes::default();
    network.save_seeds();
    pins(network, &mut notes);
    // The control prefix mines on its own archive beside the network run.
    let (definition, evidence) = (network.definition.clone(), network.evidence.clone());
    let store = directory(&network.tree.0, "control");
    network.started = std::thread::scope(|scope| {
        let control = scope.spawn(|| control_prefix(&definition, &evidence, &store));
        let started = network.start_ledgers(&mut notes);
        if !started {
            notes.wait(
                "wrong-genesis and data/7 peer refusal at the ledger nodes, which need them \
                 started",
            );
        }
        let enrolled = enrollment(network, &mut notes);
        omission(network, &enrolled, &mut notes);
        match control.join() {
            Ok(note) => notes.pass(note),
            Err(panic) => std::panic::resume_unwind(panic),
        }
        started
    });
    if network.started {
        network.converge(&mut notes);
    }
    let reporter = network.spendable(REPORTER);
    let author = network.spendable(AUTHOR);
    notes.pass(format!(
        "round-robin payouts to author, reporter, repair author, producer and fee accounts \
         through height {}: author {author}, reporter {reporter} spendable",
        network.a.height()
    ));
    checkpoint(network, "bootstrap");
    notes.outcome()
}

/// A verified checkpoint of A's head and its branch manifest.
fn checkpoint(network: &Network, name: &str) {
    let pin = network.a.node.read(Select::Head).unwrap();
    let at = pin.at();
    network.evidence.append(
        "checkpoints.jsonl",
        &json!({"name":name,"height":at.height,"block":hex(at.block_id),
            "chainwork":pin.chainwork().to_string(),"model":hex(pin.release().point.model),
            "state":hex(pin.header().map_or([0; 32], |header| header.state)),
            "finalized":pin.finalized().map(|at| at.height).ok()}),
    );
    network.evidence.append(
        "manifests.jsonl",
        &json!({"name":name,"height":at.height,"model":hex(pin.release().point.model),
            "manifest_bytes":pin.manifest_bytes().map(|bytes| bytes.to_string()).ok()}),
    );
}

const PAIR: &str = "a qualifying training pair for the founding exam: an improvement whose \
    probe shows a reproducible off-draw behavior change between its endpoints, and a second \
    candidate that clears it. The tiny zero model answers every prompt greedily with ID 0 on \
    both endpoints, scripted edits qualify only for isolated controls, and no trained pair is \
    staged (set NACRE_FOUNDING_PAIR to a private directory holding one)";

/// A staged qualifying pair: the improvement with its off-draw behavior
/// change and the candidate that clears it, as EditPayload bytes.
struct Pair {
    dir: PathBuf,
    improvement: Vec<u8>,
    clearing: Vec<u8>,
}

fn staged_pair() -> Option<Pair> {
    let dir = PathBuf::from(env::var_os("NACRE_FOUNDING_PAIR")?);
    let read = |name: &str| {
        fs::read(dir.join(name))
            .unwrap_or_else(|error| panic!("{name} in the staged pair: {error}"))
    };
    Some(Pair {
        improvement: read("improvement.nbe"),
        clearing: read("clearing.nbe"),
        dir,
    })
}

/// The step 2 edit on the main history: its registration at a, the
/// author's balance around it and the landing at H = b.
struct MainLanding {
    registration: Pledged,
    /// The height of the block that carried the registration.
    registered_at: u64,
    /// The author's spendable before the registration and the credit that
    /// matured at its height.
    spendable_before: u128,
    matured: u128,
    landed: Landed,
    /// The payout account of the landing block.
    producer: Hash,
    /// A's store at b − 1, before the opening.
    before_landing: PathBuf,
}

/// The credit of `account` that matures at `height`, read at its parent.
fn maturing(archive: &Archive, account: Hash, height: u64) -> u128 {
    archive
        .node
        .read(Select::Height(height - 1))
        .unwrap()
        .ledger()
        .ledger()
        .immature_credits(account)
        .unwrap()
        .get(&height)
        .copied()
        .unwrap_or(0)
}

/// Register the staged improvement at the first funded start and land it
/// at H = b through one unbacked comparison on the main history.
fn land_real_edit(network: &mut Network) -> Outcome {
    let mut notes = Notes::default();
    let Some(pair) = staged_pair() else {
        notes.block(format!("missing fixture: {PAIR}"));
        return notes.outcome();
    };
    let limits = network.a.node.read(Select::Head).unwrap().edit_limits();
    let edit = nacre_edit::EditPayload::decode(&pair.improvement, &limits)
        .expect("staged improvement decodes under the current limits");
    assert_eq!(edit.encode(&limits).unwrap(), pair.improvement);
    nacre_edit::EditPayload::decode(&pair.clearing, &limits)
        .expect("staged clearing candidate decodes under the current limits");
    let pledge = network.definition.money().author_pledge;
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).unwrap();
    to_start(network);
    let estimate = pledged(&network.a, pledge, &network.accounts[AUTHOR], salt, &edit).fee;
    earn(network, AUTHOR, pledge + estimate);
    to_start(network);
    let registration = pledged(&network.a, pledge, &network.accounts[AUTHOR], salt, &edit);
    let author = network.accounts[AUTHOR].id;
    let spendable_before = network.spendable(AUTHOR);
    let produced = network.advance(&[&registration.signed], &[]);
    let registered_at = network.a.height();
    assert_eq!(produced.registered, [registration.id]);
    enrolled(&network.a, &registration, pledge);
    let matured = maturing(&network.a, author, registered_at);
    network.money_trace("registration", &[registration.id]);
    trace_action(
        &network.evidence,
        "main",
        registered_at,
        "registration",
        json!({"role":"author","commit":hex(registration.id),"fee":registration.fee.to_string(),
            "pledge":pledge.to_string(),"start":registration.start,"b":registration.landing}),
    );
    notes.pass(format!(
        "the author's pledged registration of the staged improvement ({} payload bytes) \
         enrolled at height {registered_at} for start {} with landing b = {} and fee {}",
        pair.improvement.len(),
        registration.start,
        registration.landing,
        registration.fee
    ));
    while network.a.height() + 1 < registration.landing {
        network.advance(&[], &[]);
    }
    let producer = network.accounts[network.payout(registration.landing)].id;
    let (before_landing, _) = prove::snapshot(network, "fork-before-landing");
    let landed = land(
        &mut network.a,
        &network.evidence,
        "main",
        producer,
        &network.accounts[AUTHOR],
        &registration,
    );
    let landed = match landed {
        Ok(landed) => landed,
        Err(refusal) => {
            notes.block(format!(
                "the staged improvement does not qualify on the founding exam: {refusal}"
            ));
            return notes.outcome();
        }
    };
    trace_landing(network, "main", &landed);
    if let Some(publisher) = &network.publisher {
        publisher.set_chain(network.served());
    }
    notes.pass(landed_facts(
        &network.a,
        &registration,
        author,
        &landed,
        producer,
        pledge,
    ));
    network.money_trace("landing", &[registration.id]);
    network.advance(&[], &[]);
    notes.pass(held_after_landing(&network.a, &registration));
    checkpoint(network, "landing");
    network.landing = Some(MainLanding {
        registration,
        registered_at,
        spendable_before,
        matured,
        landed,
        producer,
        before_landing,
    });
    notes.outcome()
}

/// The landing block in the public traces: its prefix row and trace row,
/// with the comparison's statistics.
fn trace_landing(network: &Network, branch: &str, landed: &Landed) {
    let input = network.a.blocks.last().unwrap();
    let (id, header) = super::support::header(&input.header);
    assert_eq!(id, landed.block);
    let pin = network.a.node.read(Select::Head).unwrap();
    network.evidence.append(
        "prefix.jsonl",
        &json!({"branch":branch,"height":header.height,"id":hex(id),"parent":hex(header.parent),
            "header":hex_bytes(&input.header),"body":hex_bytes(&input.body),
            "payloads":input.payloads.keys().map(|id| hex(*id)).collect::<Vec<_>>()}),
    );
    network.evidence.append(
        "blocks.jsonl",
        &json!({"branch":branch,"height":header.height,"id":hex(id),"time_ms":header.time_ms.to_string(),
            "work":header.work.to_string(),"chainwork":pin.chainwork().to_string(),
            "payout":"producer","txs":header.tx_count,"items":header.item_count.to_string(),
            "package_bytes":header.package_bytes.to_string(),"body_bytes":input.body.len(),
            "nonce":header.nonce.to_string(),"landing":hex(landed.decision.models[1]),
            "fund":network.a.ledger_at(header.height).safety_fund().unwrap().to_string(),
            "supply":pin.ledger().state().supply.to_string()}),
    );
}

/// The registration, reveal and landing checks of the step 2 edit. Without
/// it, exercise the same path in an isolated control: a side archive
/// replays the main prefix and lands the scripted unit-diagonal edit. The
/// control is not part of the rehearsal history and never counts as a pass.
fn register_and_reveal(network: &mut Network) -> Outcome {
    let mut notes = Notes::default();
    if network.landing.is_some() {
        notes.attempt("registration and landing facts", |notes| {
            settle::registration_and_landing(network, notes)
        });
        notes.attempt("parallel control without the opening", |notes| {
            settle::omitted_control(network, notes)
        });
        if network.started {
            notes.attempt("the landing at every archive", |notes| {
                settle::saved_landing(network, notes)
            });
        } else {
            notes.wait(
                "B, C and D started on the founding definition to save the signed landing, \
                 row, paths and original endpoints at all three archives",
            );
        }
        return notes.outcome();
    }
    notes.wait("the step 2 edit to register, reveal and land on the main history");
    let start = Instant::now();
    let mut control = Archive::open(
        &network.definition,
        &directory(&network.tree.0, "landing-control"),
    );
    for input in &network.a.blocks {
        control.replay(input);
    }
    let replayed = start.elapsed();
    let pledge = network.definition.money().author_pledge;
    let producer = network.accounts[3].id;
    // The enrollment account holds its released pledge again; the paid
    // author keeps its units for the main history.
    let author = &network.accounts[ENROLLMENT];
    while control
        .node
        .read(Select::Head)
        .unwrap()
        .next_registration()
        .is_err()
    {
        let produced = control.extend(producer, &[], &[]);
        trace_block(
            &network.evidence,
            "isolated-control",
            &control,
            &produced,
            "producer",
        );
    }
    let edit = diagonal_edit(&control);
    let registration = pledged(&control, pledge, author, [0x5d; 32], &edit);
    let before = control.spendable(control.height(), author.id);
    let produced = control.extend(producer, &[&registration.signed], &[]);
    trace_block(
        &network.evidence,
        "isolated-control",
        &control,
        &produced,
        "producer",
    );
    assert_eq!(
        produced.registered,
        [registration.id],
        "control registration"
    );
    enrolled(&control, &registration, pledge);
    assert_eq!(
        before - control.spendable(control.height(), author.id),
        pledge + registration.fee
    );
    match land(
        &mut control,
        &network.evidence,
        "isolated-control",
        producer,
        author,
        &registration,
    ) {
        Ok(landed) => {
            let facts = landed_facts(
                &control,
                &registration,
                author.id,
                &landed,
                producer,
                pledge,
            );
            control.extend(producer, &[], &[]);
            let held = held_after_landing(&control, &registration);
            notes.pass(format!(
                "isolated control (scripted edit on a side archive that replayed {} main blocks \
                 in {:.0} s, not part of the rehearsal history): pledged registration enrolled \
                 with debit pledge plus fee {}; {facts}; {held}",
                network.a.height(),
                replayed.as_secs_f64(),
                registration.fee
            ));
        }
        Err(refusal) => notes.wait(format!(
            "an improvement that lands; the isolated control's scripted edit did not: {refusal}"
        )),
    }
    notes.outcome()
}

/// What a step still needs from the shared history and the ledger nodes.
fn needs(network: &Network, finding: bool, nodes: &str) -> Notes {
    let mut notes = Notes::default();
    if network.landing.is_none() {
        notes.wait(if finding {
            "a landed step 2 edit with an outstanding off-draw behavior finding"
        } else {
            "a landed step 2 edit"
        });
    }
    if !network.started {
        notes.wait(format!(
            "B, C and D started on the founding definition ({nodes})"
        ));
    }
    notes
}

/// Report the outstanding finding at c = H + 25 with a fresh seal, open it
/// at f = c + 1, and restart D with the reservation live.
fn report_and_prove(network: &mut Network) -> Outcome {
    if network.landing.is_none() {
        return needs(
            network,
            true,
            "D restarts with the reservation live and C is killed and reopened after settlement",
        )
        .outcome();
    }
    let (outcome, filed) = prove::report_and_prove(network);
    network.filed = filed;
    outcome
}

/// Partition B and C from A and D at c, heal with the heavier suffix and
/// compare every node to a clean replay.
fn replace_reversible(network: &mut Network) -> Outcome {
    let mut notes = needs(
        network,
        true,
        "B and C mine the heavier suffix from c and every node selects it after healing",
    );
    if network.filed.is_none() {
        notes.wait("the step 4 filing at c and f");
        return notes.outcome();
    }
    reorg::replace_reversible(network, &mut notes);
    notes.outcome()
}

/// Register and land the clearing repair on the winning branch, then fill
/// the fund with ordinary improvements and pay the finder before repair.
fn clear_and_pay(network: &mut Network) -> Outcome {
    let mut notes = needs(
        network,
        true,
        "all stores restart and compare to independent replay",
    );
    if staged_pair().is_none() {
        notes.block("missing fixture: the clearing candidate of the step 2 pair");
    }
    if network.landing.is_none() || network.filed.is_none() || staged_pair().is_none() {
        return notes.outcome();
    }
    clear::clear_and_pay(network, &mut notes);
    notes.outcome()
}

/// Only the founding definition pins of the bootstrap: both profiles
/// derived in the test and through the offline generator and verifiers.
#[test]
#[ignore = "run in the loopback sandbox with --ignored --exact"]
fn founding_definitions_match_the_offline_generator() {
    let mut network = Network::new();
    let mut notes = Notes::default();
    pins(&mut network, &mut notes);
    let outcome = notes.outcome();
    println!("{}", outcome.text());
    assert_eq!(outcome.label(), "passed", "{}", outcome.text());
}

/// The full history from zero through the first settlement and repair.
#[test]
#[ignore = "long: run in the loopback sandbox with --ignored --exact"]
fn short_history() {
    let mut network = Network::new();
    let mut steps = Steps::new("short");
    let evidence = network.evidence.clone();
    evidence.reset();
    steps.run(&evidence, "bootstrap from zero", || bootstrap(&mut network));
    steps.run(&evidence, "land a real edit", || {
        land_real_edit(&mut network)
    });
    steps.after(&evidence, "register and reveal", &[1], || {
        register_and_reveal(&mut network)
    });
    steps.after(&evidence, "report, restart and prove", &[2], || {
        report_and_prove(&mut network)
    });
    steps.after(&evidence, "replace only reversible work", &[4], || {
        replace_reversible(&mut network)
    });
    steps.after(&evidence, "clear and pay", &[4], || {
        clear_and_pay(&mut network)
    });
    network.teardown();
    steps.finish();
}

/// Verify the short history's public prefix from genesis before
/// extending it, then the alternate outcomes.
#[test]
#[ignore = "long: run in the loopback sandbox with --ignored --exact"]
fn long_history() {
    let mut network = Network::new();
    let mut steps = Steps::new("long");
    let evidence = network.evidence.clone();
    steps.run(&evidence, "verify the short history binding", || {
        bind(&mut network)
    });
    let long = [
        (
            "keep a second target",
            1usize,
            "a second qualifying edit J and the short history landing through H + 8800",
        ),
        (
            "stage an unrelated Rules proposal",
            2,
            "10000000000 spendable for the proposer, earned over about 100000 mature awards",
        ),
        (
            "vote and interrupt",
            3,
            "a posted proposal and signed ordinary gains voting for it",
        ),
        (
            "select alternate continuations",
            4,
            "the vote windows of step 3 on checked continuations",
        ),
    ];
    for (name, needs, waits) in long {
        steps.after(&evidence, name, &[needs], || Outcome::Waits(waits.into()));
    }
    steps.after(&evidence, "lose the miner", &[1], || {
        lose::lose_the_miner(&mut network)
    });
    steps.after(&evidence, "old proof and epoch", &[2], || {
        Outcome::Waits("a history past J + 29801 and ordinal 12960".into())
    });
    network.teardown();
    steps.finish();
}

/// Replay the saved main prefix from genesis on a fresh archive and
/// require each block ID and every checkpoint to match.
fn bind(network: &mut Network) -> Outcome {
    let mut notes = Notes::default();
    let Some(rows) = network.evidence.read_lines("prefix.jsonl") else {
        notes.wait("a short history prefix under $CHECK_DIR/network to bind");
        return notes.outcome();
    };
    let genesis = hex(network.definition.genesis().hash());
    // The selected main history: walk the parent links back from the last
    // main block, so blocks a switch displaced stay out of it.
    let main_rows: Vec<_> = rows.iter().filter(|row| row["branch"] == "main").collect();
    let by_id: BTreeMap<&str, &Value> = main_rows
        .iter()
        .map(|row| (row["id"].as_str().unwrap(), *row))
        .collect();
    let mut main = Vec::new();
    let mut next = main_rows.last().map(|row| row["id"].as_str().unwrap());
    while let Some(row) = next.and_then(|id| by_id.get(id)) {
        main.push(*row);
        next = row["parent"].as_str();
    }
    main.reverse();
    let first_parent = main
        .first()
        .map(|row| row["parent"].as_str().unwrap().to_owned());
    if first_parent.as_deref() != Some(genesis.as_str()) {
        notes.wait(
            "a short history prefix on this definition; the saved one starts on another genesis \
             (fresh signing seeds give each run its own payouts, not its own genesis: check the \
             definition inputs)",
        );
        return notes.outcome();
    }
    // Landing blocks carry edit payloads, which the public prefix names by
    // ID only: the replay reads them from the staged pair.
    let staged: BTreeMap<Hash, Vec<u8>> = staged_pair()
        .map(|pair| {
            [pair.improvement, pair.clearing]
                .into_iter()
                .map(|raw| (h(HashContext::EditPayload, &raw), raw))
                .collect()
        })
        .unwrap_or_default();
    let start = Instant::now();
    let mut landings = 0;
    for row in &main {
        let bytes = |field: &str| -> Vec<u8> {
            let text = row[field].as_str().unwrap();
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let mut payloads = BTreeMap::new();
        for id in row["payloads"].as_array().into_iter().flatten() {
            let id = hash_from_hex(id.as_str().unwrap());
            let Some(raw) = staged.get(&id) else {
                notes.wait(format!(
                    "the payload {} of the landing at {} (set NACRE_FOUNDING_PAIR to the staged \
                     pair the short history used)",
                    hex(id),
                    row["height"]
                ));
                return notes.outcome();
            };
            payloads.insert(id, raw.clone());
            landings += 1;
        }
        let input = BlockInput {
            header: bytes("header"),
            body: bytes("body"),
            payloads,
        };
        network.a.replay(&input);
        assert_eq!(hex(network.a.chain.tip()), row["id"].as_str().unwrap());
    }
    if let Some(checkpoints) = network.evidence.read_lines("checkpoints.jsonl") {
        for checkpoint in checkpoints {
            let height = checkpoint["height"].as_u64().unwrap();
            if height > network.a.height() {
                continue;
            }
            let pin = network.a.node.read(Select::Height(height)).unwrap();
            assert_eq!(
                hex(pin.at().block_id),
                checkpoint["block"].as_str().unwrap()
            );
            assert_eq!(
                pin.chainwork().to_string(),
                checkpoint["chainwork"].as_str().unwrap()
            );
        }
    }
    notes.pass(format!(
        "replayed the {} selected blocks from genesis ({landings} scored landings, of {} main \
         rows written) with every block ID and checkpoint equal in {:.0} s",
        main.len(),
        main_rows.len(),
        start.elapsed().as_secs_f64()
    ));
    notes.outcome()
}
