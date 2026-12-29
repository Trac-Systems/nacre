//! A disposable exchange of one safety proposal between the Python reference
//! (`reference/py/cross_founding_proposals.py`) and the node: its posting,
//! one full voting window to lock-in, the scheduled migration at its
//! activation height and one block under the new rules, with the refusals
//! both implementations must reproduce (10 §§2.2-4 and 6, 16 Landing).
//!
//! Test-only genesis: the founding derivation of `founding_bundle` plus one
//! disposable allocation of `ALLOCATION` units to FUNDER, the only source of
//! the proposal principal. A founding genesis holds no balance (16 Founding
//! catalog), so this genesis is a separate test definition; no production
//! definition, table or amount changes. Both sides derive it from the same
//! definition and allocation.
//!
//! Work: both sides use the test-only header digest of `work::test_work`
//! instead of RandomX, so the full 2016-block windows stay cheap; the main
//! founding exchange keeps RandomX.
//!
//! Rows are those of the main exchange, except that every full row carries
//! its ledger stream as the changes from its parent's row (`changes`, a
//! removed leaf as null) and its eligible heights as inclusive ranges, so
//! rows stay small over 6050 heights.

use super::super::super::exchange::{run_reference, spawn_reference};
use super::super::super::founding_network::{
    FoundingNode, FoundingSource, Holder, PledgedEdit, founding_bundle, founding_table, mine,
    transfer,
};
use super::super::super::founding_upgrade::stage_founding_predecessor;
use super::super::super::{genesis_allocation, payment, upgrades::proposal_action};
use super::*;
use nacre_codec::{BoundedString, SortedSet, merkle_root};
use nacre_rules::{FoundingBundle, Migration, Proposal, ProposalKind, RuleSet};
use std::collections::VecDeque;

/// The funded test account and the account whose posting is one unit short.
const FUNDER: u8 = 0x47;
const SHORT: u8 = 0x49;
/// The disposable test allocation: two proposal principals and their fees.
const ALLOCATION: u128 = 30_000_000_000;
/// The unit limit of every posting and transfer.
const LIMIT: u64 = 500_000;
/// The first posting at height 1 votes in [2017, 4033), locks at 4033 and
/// activates at 6049; the later posting starts at 4033 and is superseded.
const START: u64 = 2017;
const LOCK: u64 = 4033;
const ACTIVATION: u64 = 6049;
/// The vote's registration height: its trial lands 17 heights later.
const REGISTER: u64 = 2020;

/// One staged upgrade object: 11 kind, ID and exact bytes.
type Object = (u8, Hash, Vec<u8>);

/// The successor table: one CommitBase unit above the founding table.
fn successor_table() -> ParameterTable {
    let table = founding_table();
    let base = table.value(7, "CommitBase").unwrap();
    let next = table.with_values(&[(7, "CommitBase", base + 1)]).unwrap();
    assert!(next.is_founding());
    next
}

/// The tensors whose first value the candidate sets to one: the unit cells
/// the vote's fixture edit lands (embedding, final norm and output head)
/// and one value of the first MLP down projection, whose input is zero.
const CANDIDATE_CELLS: [&str; 4] = [
    "embed_tokens.weight",
    "norm.weight",
    "lm_head.weight",
    "layers.0.mlp.down_proj.weight",
];

/// The candidate of the migration: the model the vote lands plus one inert
/// value, so its measured comparison against that baseline is level. Its
/// distinct chunks are (digest, wrapper, raw length) in digest order.
fn candidate(bundle: &FoundingBundle) -> (Manifest, Vec<(Hash, Vec<u8>, u32)>) {
    let zero = &bundle.zero_model;
    let mut chunks = BTreeMap::new();
    let manifest = Manifest::build(zero.config().clone(), |tensor, geometry, ordinal| {
        let elements = geometry.chunk_elements(ordinal)?;
        if ordinal != 0 || !CANDIDATE_CELLS.iter().any(|name| tensor.name == *name) {
            return nacre_store::zero_hash(elements);
        }
        let mut payload = vec![0; elements * 4];
        payload[..4].copy_from_slice(&1f32.to_le_bytes());
        let chunk = nacre_store::Chunk::new(payload)?;
        let digest = chunk.digest();
        chunks.insert(digest, (chunk.encode()?, 4 * elements as u32));
        Ok(digest)
    })
    .unwrap();
    let chunks = chunks
        .into_iter()
        .map(|(digest, (wrapper, length))| (digest, wrapper, length))
        .collect();
    (manifest, chunks)
}

/// A mapping-zero Migration proposal from the genesis rules to the
/// successor table under `title`, with every object it stages.
fn proposal(
    bundle: &FoundingBundle,
    title: &str,
    bit: u8,
    start: u64,
    timeout: u64,
) -> (Proposal, Vec<Object>) {
    let table = successor_table();
    let spec = h(HashContext::UpgradeSpec, title.as_bytes());
    let next = RuleSet {
        predecessor: bundle.genesis.rules,
        spec_hash: spec,
        parameters: table.hash(),
        ..bundle.rules.clone()
    };
    let successor = next.hash();
    let (manifest, chunks) = candidate(bundle);
    let manifest_bytes = manifest.encode().unwrap();
    let transform = b"founding mapping zero".to_vec();
    let fields: Vec<_> = chunks
        .iter()
        .map(|(digest, _, length)| {
            let mut field = digest.to_vec();
            length.encode(&mut field);
            field
        })
        .collect();
    let wrappers: usize = chunks.iter().map(|(_, wrapper, _)| wrapper.len()).sum();
    let migration = Migration {
        old_rules: bundle.genesis.rules,
        candidate: manifest.model_hash(),
        transform: h(HashContext::MigrationTransform, &transform),
        comparison: bundle.genesis.rules,
        inventory: merkle_root(&fields),
        staging_bytes: (manifest_bytes.len() + wrappers) as u64,
        staging_parts: 1 + chunks.len() as u64,
        mapping: 0,
    };
    let raw = migration.encode_to_vec();
    let artifact = h(HashContext::Migration, &raw);
    let mut roots = vec![
        successor,
        spec,
        next.formats,
        next.parameters,
        next.tokenizer,
        next.scorer,
        next.pool,
        next.guards,
        next.reward_table,
        artifact,
    ];
    roots.sort_unstable();
    roots.dedup();
    let mut objects = vec![
        (32, table.hash(), table.encode_to_vec()),
        (41, successor, next.encode_to_vec()),
        (43, spec, title.as_bytes().to_vec()),
        (45, artifact, raw),
        (46, migration.transform, transform),
        (17, migration.candidate, manifest_bytes),
    ];
    objects.extend(
        chunks
            .into_iter()
            .map(|(digest, wrapper, _)| (16, digest, wrapper)),
    );
    let proposal = Proposal {
        kind: ProposalKind::Migration,
        title: BoundedString::new(title.into()).unwrap(),
        spec,
        base: bundle.genesis.rules,
        successor,
        artifact: Some(artifact),
        roots: SortedSet::new(roots).unwrap(),
        bit,
        start,
        timeout,
        activation_delay: 1,
    };
    (proposal, objects)
}

/// The founding bundle of the test-only genesis: the founding derivation
/// with this thread's genesis allocation in its initial state.
fn funded_bundle(table: &ParameterTable) -> (FoundingBundle, FoundingSource) {
    let (mut bundle, source) = founding_bundle(table);
    let state = &bundle.state;
    let (allocated, _) = genesis_allocation(nacre_ledger::SettlementState {
        ledger: state.ledger,
        minimum: state.minimum,
        supply: state.supply,
        epoch_supply: state.epoch_supply,
        tail: state.tail,
        base_rate: state.base_rate,
        upgrade: state.upgrade,
    })
    .unwrap();
    bundle.state.ledger = allocated.ledger;
    bundle.state.supply = allocated.supply;
    bundle.genesis.initial_state = bundle.state.hash();
    (bundle, source)
}

/// A store over the test-only genesis with the installed founding RuleSet
/// and its typed dependencies staged, as a posting's checks need.
fn open_funded(dir: &Temp) -> FoundingNode {
    let table = founding_table();
    let (bundle, source) = funded_bundle(&table);
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
    let tokenizer = Arc::new(Tokenizer::load(tokenizer).unwrap());
    let node =
        Coordinator::fixture_with_tokenizer(&dir.0, &bundle.genesis, &table, source, tokenizer)
            .unwrap();
    stage_founding_predecessor(&node, &bundle, &dir.0);
    node
}

/// Stage the upgrade objects a record carries before staging the record.
fn stage_objects(node: &FoundingNode, record: &Value) {
    for object in record["objects"].as_array().into_iter().flatten() {
        let kind = u8::try_from(object[0].as_u64().unwrap()).unwrap();
        let id = bytes(&object[1]).try_into().unwrap();
        node.stage_upgrade_object(kind, id, &bytes(&object[2]))
            .unwrap();
    }
}

fn objects_json(objects: &[Object]) -> Value {
    json!(
        objects
            .iter()
            .map(|(kind, id, raw)| json!([kind, hex(id), hex(raw)]))
            .collect::<Vec<_>>()
    )
}

/// A ledger stream by space and hex key, with hex values.
type Stream = BTreeMap<(u64, String), String>;

/// Full rows with their ledger stream as the changes from the parent's row
/// and their eligible heights as inclusive ranges.
#[derive(Default)]
struct Compact {
    /// The ledger streams of the latest full rows by block ID.
    recent: VecDeque<(String, Stream)>,
}

impl Compact {
    fn rows(&mut self, rows: Vec<Value>) -> Vec<Value> {
        rows.into_iter().map(|row| self.row(row)).collect()
    }

    fn row(&mut self, mut row: Value) -> Value {
        if let Some(eligible) = row.pointer("/history/eligible").cloned() {
            row["history"]["eligible"] = ranges(&eligible);
        }
        let Some(leaves) = row.pointer("/ledger/leaves").cloned() else {
            return row;
        };
        let stream: Stream = leaves
            .as_array()
            .unwrap()
            .iter()
            .map(|leaf| {
                let key = (
                    leaf[0].as_u64().unwrap(),
                    leaf[1].as_str().unwrap().to_owned(),
                );
                (key, leaf[2].as_str().unwrap().to_owned())
            })
            .collect();
        if let Some(parent) = row["parent"].as_str() {
            let (_, before) = self
                .recent
                .iter()
                .find(|(id, _)| id == parent)
                .expect("the parent's full row");
            let keys: BTreeSet<_> = before.keys().chain(stream.keys()).collect();
            let changes: Vec<_> = keys
                .into_iter()
                .filter(|key| before.get(*key) != stream.get(*key))
                .map(|key| json!([key.0, key.1, stream.get(key)]))
                .collect();
            let ledger = row["ledger"].as_object_mut().unwrap();
            ledger.remove("leaves");
            ledger.insert("changes".into(), json!(changes));
        }
        let id = row["origin"]["id"].as_str().unwrap().to_owned();
        self.recent.push_back((id, stream));
        if self.recent.len() > 4 {
            self.recent.pop_front();
        }
        row
    }
}

/// The eligible heights of a predecessor list as inclusive ranges.
fn ranges(eligible: &Value) -> Value {
    let mut ranges: Vec<[u64; 2]> = Vec::new();
    for (height, predecessor) in eligible.as_array().unwrap().iter().enumerate() {
        let height = height as u64;
        if predecessor.as_u64() != Some(height) {
            continue;
        }
        match ranges.last_mut() {
            Some(last) if last[1] + 1 == height => last[1] = height,
            _ => ranges.push([height, height]),
        }
    }
    json!(ranges)
}

/// Each Receipt 2's status and failed action of the head.
fn receipts(node: &FoundingNode) -> Vec<(u8, Option<u16>)> {
    let pin = node.read(Select::Head).unwrap();
    let height = pin.at().height;
    (0..)
        .map_while(|i| pin.history_transaction(height, i).ok())
        .map(|row| {
            let receipt = row.receipt_bytes;
            let failed =
                (receipt[35] == 1).then(|| u16::from_le_bytes(receipt[36..38].try_into().unwrap()));
            (receipt[34], failed)
        })
        .collect()
}

/// The Rust production of the proposal history and its own rows.
struct Exchange {
    store: Store,
    stream: Vec<Value>,
    rows: Vec<Value>,
    compact: Compact,
}

impl Exchange {
    fn new() -> Self {
        let store = Store::opened_by(open_funded);
        let mut compact = Compact::default();
        let rows = vec![compact.row(store.genesis_row())];
        #[cfg(not(windows))]
        let store = {
            let mut store = store;
            store.node.archive.buffer_fixture_commits(true);
            store
        };
        Self {
            store,
            stream: Vec::new(),
            rows,
            compact,
        }
    }

    fn submit(&mut self, record: Value, expect: &str) {
        stage_objects(&self.store.node, &record);
        let rows = self.store.stage(&record);
        assert_eq!(
            rows.last().unwrap()["outcome"],
            expect,
            "own record {} {}: {:?}",
            record["height"],
            record["case"],
            rows.last().unwrap()["errors"]
        );
        let rows = self.compact.rows(rows);
        self.stream.push(record);
        self.rows.extend(rows);
    }

    fn height(&self) -> u64 {
        self.store.node.tip().ledger.height()
    }

    /// The next block through the production path with `transactions`.
    fn produce(&mut self, case: &str, transactions: &[Vec<u8>]) -> Value {
        let (miner, _) = holders();
        let record = Production::build(&self.store.node, miner.id, "main", case, transactions);
        self.submit(record.clone(), "accepted");
        record
    }

    /// The next block listing `transactions` as given, also a failing
    /// posting, which the production path omits; its record carries
    /// `objects`, which the producer stages first.
    fn listed(&mut self, case: &str, transactions: &[Vec<u8>], objects: &[Object]) {
        let (miner, _) = holders();
        let node = &self.store.node;
        let mut record = json!({"objects": objects_json(objects)});
        stage_objects(node, &record);
        let input = payment(node, self.store.head(), miner.id, transactions).unwrap();
        let listed = super::record("main", case, &input, transactions, &[]);
        if objects.is_empty() {
            record = listed;
        } else {
            record
                .as_object_mut()
                .unwrap()
                .extend(listed.as_object().unwrap().clone());
        }
        self.submit(record, "accepted");
    }

    fn idle_until(&mut self, height: u64) {
        while self.height() < height {
            self.produce("idle", &[]);
        }
    }

    fn spendable(&self, account: Hash) -> u128 {
        self.store
            .node
            .tip()
            .ledger
            .ledger()
            .spendable(account)
            .unwrap()
    }

    /// The units a posting of `proposal` debits beyond its fee reservation.
    fn posting_debit(&self, proposal: &Proposal) -> u128 {
        let rate = self.store.node.tip().rules.terms.deposit_rate();
        rate * (146 + proposal.encode_to_vec().len() as u128) + nacre_rules::PROPOSAL_PRINCIPAL
    }

    /// The posting, its refusals, the vote, lock-in, the scheduled
    /// migration and one block under the successor rules.
    fn run() -> Self {
        let mut this = Self::new();
        let funder = Holder::new(FUNDER);
        let short = Holder::new(SHORT);
        let table = founding_table();
        let (bundle, _) = funded_bundle(&table);
        let (first, objects) = proposal(&bundle, "founding migration", 0, START, LOCK);
        let (later, later_objects) =
            proposal(&bundle, "later founding migration", 1, LOCK, ACTIVATION);

        // Height 1: the funder posts the migration; its first record
        // reveals its rule.
        let post = |node: &FoundingNode, holder: &Holder, nonce: u64, proposal: &Proposal| {
            let head = node.tip().ledger.height();
            holder.sign(node, nonce, head + 80, LIMIT, &[&proposal_action(proposal)])
        };
        let staged = json!({"objects": objects_json(&objects)});
        stage_objects(&this.store.node, &staged);
        let signed = post(&this.store.node, &funder, 0, &first);
        let mut posting = Production::build(
            &this.store.node,
            holders().0.id,
            "main",
            "posting",
            &[signed],
        );
        posting["objects"] = objects_json(&objects);
        this.submit(posting, "accepted");
        assert_eq!(receipts(&this.store.node), [(0, None)]);
        // Height 2: a second posting of the same proposal fails at its
        // action with the fee kept.
        let again = post(&this.store.node, &funder, 1, &first);
        this.listed("second-posting", &[again], &[]);
        assert_eq!(receipts(&this.store.node), [(1, Some(0))]);
        // Heights 3-6: the later proposal posted from an account funded one
        // unit short of its fee reservation, deposit and principal fails;
        // with that unit and the spent fee it posts.
        let base = this.store.node.tip().ledger.state().base_rate;
        let needed = nacre_rewards::base_fee(base, LIMIT).unwrap() + this.posting_debit(&later);
        let head = this.height();
        let funding = funder.sign(
            &this.store.node,
            2,
            head + 80,
            1_500_000,
            &[&transfer(short.id, needed - 1)],
        );
        this.produce("fund-short", &[funding]);
        let short_post = post(&this.store.node, &short, 0, &later);
        this.listed("short-posting", &[short_post], &later_objects);
        assert_eq!(receipts(&this.store.node), [(1, Some(0))]);
        let missing = needed - this.spendable(short.id);
        let head = this.height();
        let top_up = funder.sign(
            &this.store.node,
            3,
            head + 80,
            LIMIT,
            &[&transfer(short.id, missing)],
        );
        this.produce("top-up", &[top_up]);
        assert_eq!(this.spendable(short.id), needed);
        let exact = post(&this.store.node, &short, 1, &later);
        this.produce("exact-posting", &[exact]);
        assert_eq!(receipts(&this.store.node), [(0, None)]);

        // The funder's pledged edit registers at 2020 for the trial opening
        // there; its landing at 2037 signals bit 0, the only vote of the
        // window [2017, 4033).
        this.idle_until(REGISTER - 1);
        let edit = this.register(&funder);
        let tip = this.store.head();
        let trial = this.store.node.cursors[&tip].trial_at(edit.start).unwrap();
        this.idle_until(trial.heights.b - 1);
        let (landing, _) =
            Production::signalling_landing(&this.store.node, &funder, &edit, "landing", 1);
        this.submit(landing, "accepted");
        let live = |node: &FoundingNode, proposal: &Proposal| {
            node.read(Select::Head)
                .unwrap()
                .upgrade_proposal(proposal.hash())
                .unwrap()
        };
        let (_, window) = live(&this.store.node, &first).unwrap();
        let window = window.unwrap();
        assert!(window.yes > 0 && window.yes == window.total);
        // The window closes at the end of 4032: the first proposal locks
        // for activation at 6049 and supersedes the later one; both
        // principals are refunded at 4033.
        this.idle_until(LOCK - 1);
        let (_, window) = live(&this.store.node, &first).unwrap();
        let window = window.unwrap();
        assert_eq!(window.status, nacre_rules::ProposalStatus::LockedIn);
        assert_eq!(
            (window.lock, window.activation),
            (Some(LOCK), Some(ACTIVATION))
        );
        // The superseded proposal keeps only its retiring leaf until its
        // refund is paid.
        assert!(live(&this.store.node, &later).unwrap().1.is_none());
        let before = (this.spendable(funder.id), this.spendable(short.id));
        this.produce("refunds", &[]);
        assert_eq!(
            this.spendable(funder.id) - before.0,
            nacre_rules::PROPOSAL_PRINCIPAL
        );
        assert!(this.spendable(short.id) - before.1 >= nacre_rules::PROPOSAL_PRINCIPAL);
        assert!(live(&this.store.node, &later).is_none());

        // The scheduled height: an ordinary body is refused; the measured
        // migration installs the candidate under the successor rules, with
        // its coverage option absent.
        this.idle_until(ACTIVATION - 1);
        let (miner, _) = holders();
        let idle = this.stream.last().unwrap().clone();
        let migration = Production::build(&this.store.node, miner.id, "main", "migration", &[]);
        this.submit(this.with_body(&migration, &idle, "unmigrated"), "invalid");
        this.submit(migration.clone(), "accepted");
        assert_eq!(bytes(&migration["body"]).last(), Some(&0));
        let (model, ..) = candidate(&bundle);
        {
            let pin = this.store.node.read(Select::Head).unwrap();
            assert_eq!(pin.header().unwrap().rules, first.successor);
            assert_eq!(pin.release().point.model, model.model_hash());
        }
        // The migration body one height late is refused; the next block
        // carries a transfer under the successor table.
        let idle = Production::build(&this.store.node, miner.id, "main", "idle", &[]);
        this.submit(
            this.with_body(&idle, &migration, "late-migration"),
            "invalid",
        );
        let head = this.height();
        let payment = funder.sign(
            &this.store.node,
            4,
            head + 80,
            LIMIT,
            &[&transfer(short.id, 1)],
        );
        this.produce("successor", &[payment]);
        {
            let pin = this.store.node.read(Select::Head).unwrap();
            assert_eq!(pin.parameters().hash(), successor_table().hash());
        }
        this
    }

    /// The Commitment 8 of the fixture edit by `author` in the next block.
    fn register(&mut self, author: &Holder) -> PledgedEdit {
        let (miner, _) = holders();
        let edit = PledgedEdit::by(&self.store.node, author, &[], 1.0, false);
        let template = {
            let head = self.store.node.read(Select::Head).unwrap();
            let height = head.at().height + 1;
            let time = head.order.median_at(0).unwrap() + 600_000 * height;
            self.store
                .node
                .prepare_transaction_block(
                    head.snapshot(),
                    miner.id,
                    time,
                    [edit.signed.as_slice()],
                    [],
                )
                .unwrap()
        };
        assert_eq!(template.registered, [edit.id]);
        let input = mine(template.input, &template.work_key);
        let record = record(
            "main",
            "registration",
            &input,
            &[],
            std::slice::from_ref(&edit.signed),
        );
        self.submit(record, "accepted");
        edit
    }

    /// `record`'s header committing to `other`'s body, payloads and items,
    /// mined again as `case`.
    fn with_body(&self, record: &Value, other: &Value, case: &str) -> Value {
        let envelope = HeaderEnvelope::decode_framed(&bytes(&record["header"])).unwrap();
        let source = HeaderEnvelope::decode_framed(&bytes(&other["header"])).unwrap();
        let from = source.fields();
        let mut header = envelope.fields().clone();
        header.body_id = from.body_id;
        header.item_count = from.item_count;
        header.item_root = from.item_root;
        header.package_bytes = from.package_bytes;
        header.part_root = from.part_root;
        let parent = &self.store.node.cursors[&header.parent];
        let input = mine(
            BlockInput {
                header: HeaderEnvelope::new(envelope.version(), header).encode_to_vec(),
                body: Vec::new(),
                payloads: BTreeMap::new(),
            },
            &parent.next_work_key().unwrap(),
        );
        let mut changed = record.clone();
        changed["header"] = json!(hex(&input.header));
        changed["case"] = json!(case);
        for key in ["body", "payloads", "transactions", "registrations"] {
            changed[key] = other[key].clone();
        }
        changed
    }
}

/// The Rust replay of another implementation's stream from the test-only
/// genesis, ending with the restart row of its reopened store.
fn replay(directory: &Path) -> Vec<Value> {
    let mut store = Store::opened_by(open_funded);
    #[cfg(not(windows))]
    store.node.archive.buffer_fixture_commits(true);
    let mut compact = Compact::default();
    let mut rows = vec![compact.row(store.genesis_row())];
    for record in read_jsonl(&directory.join("blocks.jsonl")) {
        stage_objects(&store.node, &record);
        let staged = store.stage(&record);
        rows.extend(compact.rows(staged));
    }
    rows.push(compact.row(store.restart()));
    rows
}

/// Both implementations produce the proposal history from the test-only
/// genesis; each replays the other's stream with identical rows at every
/// height and a restart row equal to the producer's head.
#[test]
fn python_and_rust_replay_each_others_proposal_history() {
    let _work = crate::work::test_work();
    let _allocation =
        super::super::super::with_genesis_allocation(Holder::new(FUNDER).id, ALLOCATION);
    let cross = check_dir().join("proposals");
    let (python_dir, rust_dir) = (cross.join("python"), cross.join("rust"));
    let module = OsStr::new("reference.py.cross_founding_proposals");
    let python = spawn_reference(&[
        OsStr::new("-m"),
        module,
        OsStr::new("produce"),
        python_dir.as_os_str(),
    ]);
    let exchange = Exchange::run();
    std::fs::create_dir_all(&rust_dir).unwrap();
    write_jsonl(&rust_dir.join("blocks.jsonl"), &exchange.stream);
    write_jsonl(&rust_dir.join("heights.jsonl"), &exchange.rows);
    python.wait();
    let replayed = rust_dir.join("replay-python.jsonl");
    run_reference(&[
        OsStr::new("-m"),
        module,
        OsStr::new("replay"),
        rust_dir.as_os_str(),
        replayed.as_os_str(),
    ]);
    same_replay(
        "Python replay of the Rust stream",
        &exchange.rows,
        &read_jsonl(&replayed),
    );

    let python_rows = read_jsonl(&python_dir.join("heights.jsonl"));
    let rows = replay(&python_dir);
    write_jsonl(&python_dir.join("replay-rust.jsonl"), &rows);
    same_replay("Rust replay of the Python stream", &python_rows, &rows);
    for group in GROUPS {
        assert!(rows.iter().any(|row| !row[group].is_null()), "{group}");
    }
}
