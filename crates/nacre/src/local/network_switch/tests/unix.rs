//! The Unix move: a disposable tiny founding target exported as the
//! release pair, an earlier installation with keys and settings beside its
//! network state, and an interruption at every boundary.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use nacre_codec::{Encode, HashContext, Network, h};
use nacre_founding::{
    bundle::{Entry, Inventory},
    derive::Settings,
    export::{self, Export},
    generate::{self, Generate},
};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_FILES, DEFINITION_PATHS, ParameterTable, SafetyMoney, TokenizerBundle,
    genesis_scorer,
};
use sha2::{Digest, Sha256};

use super::super::{
    assets::{self, ustar},
    transaction::{self, Fetch, NoFetch},
    *,
};
use crate::local::{
    daemon::{Headroom, Options, object, open},
    launcher::{Launcher, RootKind, save_approval},
    roots::tests::TestTree,
};

const NT1: u32 = u32::from_le_bytes(*b"NT1\0");
const SPEC: &str = "founding.nbe";
const REWARD: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/reward-table.nbe");
const CATALOG_KINDS: [&str; 7] = [
    "Blob", "Source", "Document", "Problem", "Shard", "Suites", "Pool",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tokenizer_dir() -> PathBuf {
    std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .expect("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory")
        .into()
}

fn private_dir(path: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .unwrap();
}

fn private_file(path: &Path, raw: &[u8]) {
    private_dir(path.parent().unwrap());
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    std::io::Write::write_all(&mut options.open(path).unwrap(), raw).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The node's own endpoint sockets, relative to the data root.
const ENDPOINTS: [&str; 2] = ["api.sock", "sidecar/sidecar.sock"];

/// A private socket at `path` below the data root, bound and closed so
/// nothing listens on it. It binds at a short path beside the data root,
/// within the native address width, and is renamed into place.
fn leave_socket(home: &Home, path: &str) {
    use std::os::unix::fs::FileTypeExt;
    let bound = home.tree.0.join("bound.sock");
    drop(std::os::unix::net::UnixListener::bind(&bound).unwrap());
    chmod(&bound, 0o600);
    let placed = home.data().join(path);
    fs::rename(&bound, &placed).unwrap();
    assert!(
        fs::symlink_metadata(&placed)
            .unwrap()
            .file_type()
            .is_socket()
    );
}

/// What a stopped node leaves in its data root: both endpoint sockets.
fn leave_endpoints(home: &Home) {
    for path in ENDPOINTS {
        if fs::symlink_metadata(home.data().join(path)).is_err() {
            leave_socket(home, path);
        }
    }
}

/// The exported target: the archive and inventory bytes and its record
/// pins, shared by every test in the process.
struct Target {
    bundle: Vec<u8>,
    inventory: Vec<u8>,
    genesis: nacre_codec::Hash,
    revision: nacre_codec::Hash,
}

fn kind_number(name: &str) -> u8 {
    24 + CATALOG_KINDS.iter().position(|kind| *kind == name).unwrap() as u8
}

fn source_revision(spec: &[u8], definitions: &[Vec<u8>]) -> nacre_codec::Hash {
    let mut sha = Sha256::new();
    for raw in std::iter::once(spec).chain(definitions.iter().map(Vec::as_slice)) {
        sha.update((raw.len() as u64).to_le_bytes());
        sha.update(raw);
    }
    sha.finalize().into()
}

/// Generate and export a disposable tiny founding network on the test
/// network, then write it as the deterministic release pair.
fn target() -> &'static Target {
    static TARGET: OnceLock<Target> = OnceLock::new();
    TARGET.get_or_init(|| {
        let tree = TestTree::new();
        let sources = tree.0.join("sources");
        let objects = tree.0.join("objects");
        fs::create_dir(&sources).unwrap();
        fs::create_dir(&objects).unwrap();
        let trace = nacre_replay::fixture_genesis_objects(repo()).unwrap();
        let (mut stored_pool, mut suites) = (None, None);
        for record in trace.records() {
            if !CATALOG_KINDS.contains(&record.kind()) {
                continue;
            }
            let name = format!("{}-{}", kind_number(record.kind()), hex(&record.id()));
            fs::write(objects.join(name), record.wire()).unwrap();
            match record.kind() {
                "Pool" => stored_pool = Some(record.wire().to_vec()),
                "Suites" => suites = Some(record.id()),
                _ => {}
            }
        }
        let stored = stored_pool.unwrap();
        let mut pool = vec![4, 0, 0, 2, 0];
        pool.extend_from_slice(&stored[5..]);
        pool.extend([1, 0, 8]);
        let pool_id = h(HashContext::ExamPool, &pool);
        fs::write(objects.join(format!("30-{}", hex(&pool_id))), &pool).unwrap();

        let spec_dir = repo().join("spec");
        let mut spec = fs::read(spec_dir.join("16-safety.md")).unwrap();
        spec.extend(
            format!(
                "\n\n## Exam catalog report\n\n```json\n{{\"version\":1,\"pool\":\"{}\",\"suites\":\"{}\",\"draw_rows\":{}}}\n```\n",
                hex(&pool_id),
                hex(&suites.unwrap()),
                nacre_codec::exam::SAFETY_ROWS
            )
            .into_bytes(),
        );
        let definitions: Vec<Vec<u8>> = DEFINITION_PATHS
            .iter()
            .map(|path| fs::read(spec_dir.join(path)).unwrap())
            .collect();
        fs::write(sources.join(SPEC), &spec).unwrap();
        for (name, raw) in DEFINITION_FILES.iter().zip(&definitions) {
            fs::write(sources.join(name), raw).unwrap();
        }
        let typed: [(&str, Vec<u8>); 6] = [
            (
                "parameters.nbe",
                ParameterTable::founding_tiny(SafetyMoney::default())
                    .unwrap()
                    .encode_to_vec(),
            ),
            ("reward-table.nbe", REWARD.to_vec()),
            (
                "tokenizer.nbe",
                TokenizerBundle::pinned().unwrap().encode_to_vec(),
            ),
            (
                "scorer.nbe",
                genesis_scorer(Profile::NacreTiny).unwrap().encode_to_vec(),
            ),
            (
                "coefficients.nbe",
                nacre_scorer::nonlinear::Coefficients.encode_to_vec(),
            ),
            (
                "inverse-root.nbe",
                nacre_scorer::nonlinear::InverseRoot.encode_to_vec(),
            ),
        ];
        for (name, raw) in &typed {
            fs::write(sources.join(name), raw).unwrap();
        }
        let revision = source_revision(&spec, &definitions);
        let settings = Settings {
            network: NT1,
            fork: 0,
            time_ms: 1_800_000_000_000,
            profile: Profile::NacreTiny,
            revision,
            spec: SPEC.into(),
            calibration: None,
        };
        let definition = tree.0.join("definition");
        generate::generate(&Generate {
            sources,
            objects: objects.clone(),
            tokenizer: tokenizer_dir(),
            settings,
            out: definition.clone(),
        })
        .unwrap();
        let bundle_dir = tree.0.join("founding");
        let inventory_path = tree.0.join("founding.inventory.json");
        let verified = export::export(&Export {
            definition,
            objects,
            tokenizer: tokenizer_dir(),
            bundle: bundle_dir.clone(),
            inventory: inventory_path.clone(),
        })
        .unwrap();
        let inventory = fs::read(&inventory_path).unwrap();
        let parsed = Inventory::parse(&inventory).unwrap();
        let members: Vec<(String, Vec<u8>)> = parsed
            .files
            .iter()
            .map(|entry| {
                (
                    format!("founding/{}", entry.name),
                    fs::read(bundle_dir.join(&entry.name)).unwrap(),
                )
            })
            .collect();
        Target {
            bundle: ustar::archive(&members),
            inventory,
            genesis: verified.derived.genesis_id(),
            revision,
        }
    })
}

fn sha(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}

/// An earlier Genesis on the test network.
fn old_genesis(seed: u8) -> nacre_rules::Genesis {
    nacre_rules::Genesis {
        network: Network::from_id(NT1).unwrap(),
        time_ms: u64::from(seed),
        zero_model: [seed; 32],
        initial_state: [seed; 32],
        rules: [seed; 32],
        parameters: [seed; 32],
        reward_table: [seed; 32],
        pool: [seed; 32],
        guards: [seed; 32],
        tokenizer: [seed; 32],
    }
}

fn record_for(target: &Target, replaced: Vec<nacre_codec::Hash>) -> Record {
    Record {
        network: NT1,
        tag: "v0.0.11".into(),
        source_revision: target.revision,
        genesis: target.genesis,
        bundle_bytes: target.bundle.len() as u64,
        bundle_sha256: sha(&target.bundle),
        inventory_bytes: target.inventory.len() as u64,
        inventory_sha256: sha(&target.inventory),
        replaced,
    }
}

/// A private tree short enough that the endpoint sockets of its data root
/// fit the native address width, as a node's must for it to bind them and
/// for the switch to probe them: under `/tmp`, not the longer per-user
/// temporary directory.
struct ShortTree(PathBuf);

impl ShortTree {
    fn new() -> Self {
        let path = Path::new("/tmp").join(format!("nacre-sw-{:016x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for ShortTree {
    fn drop(&mut self) {
        let removed = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            removed.unwrap();
        }
    }
}

/// An approved data root holding an earlier installation, its network
/// state and the keys and settings that stay.
struct Home {
    tree: ShortTree,
    config: Root,
}

/// Kept bytes, by path relative to the data root.
const KEPT_FILES: &[&str] = &[
    "keys/wallet-v1.key",
    "sidecar/keys/peer.key",
    "sidecar/keys/swarm.key",
    "sessions/policy.json",
    "journal/usage-v1",
    "archive-read-grants.json",
    "model-publishers.json",
    "mining-host/signer-v1.nbe",
    "mining-host/enrolled-v1.json",
    "follow/peers.json",
    "service/policy.json",
    "training/policy.json",
    "training/periods.json",
    "contributor/source-policy.json",
    "contributor/control.json",
    "contributor/sources.json",
    "contributor/status.json",
    "contributor/history.jsonl",
];

/// Network state that retires, by path relative to the data root.
const RETIRED_FILES: &[&str] = &[
    "exam/state",
    "model/head",
    "upgrades/split",
    "launch-jobs/job",
    "sidecar/cores/log",
    "mining-host/grant-tx-1",
    "follow/state.json",
    "service/started.json",
    "training/status.json",
    "contributor/attempt.json",
    "light/trust.json",
    "api.port",
];

impl Home {
    fn new(flat: bool, genesis: &nacre_rules::Genesis) -> Self {
        let tree = ShortTree::new();
        let config_path = tree.0.join("config");
        private_dir(&config_path);
        let config = Root::test_approved(&config_path);
        let data = tree.0.join("data");
        private_dir(&data);
        private_dir(&tree.0.join("import"));
        let inputs = if flat {
            data.clone()
        } else {
            data.join(INITIAL_INPUTS)
        };
        private_file(&inputs.join("genesis.nbe"), &genesis.encode_to_vec());
        private_file(&inputs.join("parameters.nbe"), b"earlier table");
        private_file(&inputs.join("objects").join("aa"), b"earlier object");
        for (index, path) in KEPT_FILES.iter().chain(RETIRED_FILES).enumerate() {
            private_file(&data.join(path), format!("{path} {index}").as_bytes());
        }
        save_approval(&config, RootKind::Data, &data).unwrap();
        save_approval(&config, RootKind::Import, &tree.0.join("import")).unwrap();
        Self { tree, config }
    }

    fn data(&self) -> PathBuf {
        self.tree.0.join("data")
    }

    fn launcher(&self) -> Launcher {
        Launcher::from_config(&self.config, &self.data()).unwrap()
    }

    fn stage_pair(&self, target: &Target) {
        let dir = self
            .tree
            .0
            .join("import")
            .join(format!("network-{}", hex(&target.genesis)));
        private_file(&dir.join(BUNDLE_ASSET), &target.bundle);
        private_file(&dir.join(INVENTORY_ASSET), &target.inventory);
    }

    /// Every path below the tree with its bytes, mode and inode.
    fn snapshot(&self) -> BTreeMap<String, (Vec<u8>, u32, u64)> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, (Vec<u8>, u32, u64)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let name = path.strip_prefix(base).unwrap().display().to_string();
                if meta.is_dir() {
                    out.insert(name, (Vec::new(), meta.mode() & 0o7777, meta.ino()));
                    walk(base, &path, out);
                } else {
                    let raw = fs::read(&path).unwrap_or_default();
                    out.insert(name, (raw, meta.mode() & 0o7777, meta.ino()));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.tree.0, &self.tree.0, &mut out);
        out
    }

    fn siblings(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(&self.tree.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("nacre-retired-")
            })
            .collect();
        out.sort();
        out
    }
}

fn code<T>(result: Result<T, Failure>) -> Code {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(failure) => failure.details().1,
    }
}

fn busy<T>(result: Result<T, Failure>) {
    let Err(failure) = result else {
        panic!("expected busy");
    };
    assert_eq!(failure.details().1, Code::Busy);
    assert_eq!(failure.details().2, MOVING);
}

/// What the CLI's status read, and so `node stop-check`, answers with no
/// listener.
fn status_without_listener(home: &Home) -> Result<(), Failure> {
    let launcher = home.launcher();
    let runtime = crate::local::cli::daemon_runtime().unwrap();
    let codec = crate::local::codec::OperationCodec::new("node/status").unwrap();
    runtime
        .block_on(launcher.request(&codec, b"{}", crate::local::grants::Client::Cli))
        .map(drop)
}

type Snapshot = BTreeMap<String, (Vec<u8>, u32, u64)>;

/// What a contributor loop writes while the node is down: a replaced
/// status file, an appended history line and the temporary file of its
/// next replacement. Both files stay in place, now with these bytes.
fn loop_writes(home: &Home, round: u32, before: &mut Snapshot) {
    let dir = home.data().join("contributor");
    let temporary = dir.join(format!("status.json.tmp-{round}"));
    private_file(&temporary, format!("status {round}").as_bytes());
    fs::rename(&temporary, dir.join("status.json")).unwrap();
    let mut history = fs::OpenOptions::new()
        .append(true)
        .open(dir.join("history.jsonl"))
        .unwrap();
    std::io::Write::write_all(&mut history, format!("line {round}\n").as_bytes()).unwrap();
    let pending = dir.join("status.json.tmp-424242");
    if !pending.exists() {
        private_file(&pending, b"partial");
    }
    let now = home.snapshot();
    for path in ["contributor/status.json", "contributor/history.jsonl"] {
        let key = format!("data/{path}");
        before.insert(key.clone(), now[&key].clone());
    }
}

#[test]
fn selection_reads_only_genesis_and_refuses_before_any_write() {
    let target = target();
    let old = old_genesis(7);
    let unlisted = old_genesis(8);
    let record = record_for(target, vec![old.hash()]);
    for flat in [false, true] {
        let home = Home::new(flat, &old);
        let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
        assert_eq!(
            classify(&data, &home.data(), &record).unwrap(),
            Selection::Replace {
                old: old.hash(),
                flat
            }
        );
        // An empty record, another network and the current ID start as before.
        let mut empty = record.clone();
        empty.replaced.clear();
        assert_eq!(
            classify(&data, &home.data(), &empty).unwrap(),
            Selection::Unchanged
        );
        let mut other = record.clone();
        other.network = 1;
        assert_eq!(
            classify(&data, &home.data(), &other).unwrap(),
            Selection::Unchanged
        );
        let mut current = record.clone();
        current.genesis = old.hash();
        current.replaced = vec![[9; 32]];
        assert_eq!(
            classify(&data, &home.data(), &current).unwrap(),
            Selection::Unchanged
        );

        // An unlisted ID refuses with the fixed text and changes nothing,
        // even with the pair staged and the start initiating.
        let home = Home::new(flat, &unlisted);
        home.stage_pair(target);
        let before = home.snapshot();
        let failure = transaction::switch(&home.launcher(), &record, &NoFetch)
            .err()
            .expect("an unlisted network refuses");
        let (exit, code, message, _) = failure.details();
        assert_eq!((exit, code, message), (3, Code::WrongBranch, NOT_REPLACED));
        assert_eq!(home.snapshot(), before);
    }

    // No installation is ordinary; both layouts or a damaged Genesis refuse.
    let home = Home::new(false, &old);
    let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
    fs::remove_file(home.data().join(INITIAL_INPUTS).join("genesis.nbe")).unwrap();
    assert_eq!(
        classify(&data, &home.data(), &record).unwrap(),
        Selection::Unchanged
    );
    private_file(
        &home.data().join(INITIAL_INPUTS).join("genesis.nbe"),
        &old.encode_to_vec(),
    );
    private_file(&home.data().join("genesis.nbe"), &old.encode_to_vec());
    let before = home.snapshot();
    assert_eq!(
        code(classify(&data, &home.data(), &record).map(drop)),
        Code::Unverified
    );
    fs::remove_file(home.data().join("genesis.nbe")).unwrap();
    let mut raw = old.encode_to_vec();
    raw.push(0);
    fs::write(home.data().join(INITIAL_INPUTS).join("genesis.nbe"), &raw).unwrap();
    assert_eq!(
        code(classify(&data, &home.data(), &record).map(drop)),
        Code::Unverified
    );
    drop(before);
}

/// After a move: the target installed, every kept file unchanged in place,
/// every retired file only in the one sibling holding the old chain, and
/// only the completion notice in the switch directory.
fn assert_moved(home: &Home, before: &BTreeMap<String, (Vec<u8>, u32, u64)>, flat: bool) {
    let data = home.data();
    let root = Root::approve_data(data.to_str().unwrap()).unwrap();
    // The move itself reverified the installed target before committing.
    let (genesis, flat_now) = installed_genesis(&root).unwrap().unwrap();
    assert_eq!((genesis.hash(), flat_now), (target().genesis, false));
    let after = home.snapshot();
    for path in KEPT_FILES {
        let key = format!("data/{path}");
        assert_eq!(after.get(&key), before.get(&key), "{key}");
        assert_eq!(after[&key].1, 0o600);
    }
    let full: Vec<_> = home
        .siblings()
        .into_iter()
        .filter(|sibling| {
            let inputs = if flat {
                sibling.join("genesis.nbe")
            } else {
                sibling.join(INITIAL_INPUTS).join("genesis.nbe")
            };
            inputs.exists()
        })
        .collect();
    assert_eq!(full.len(), 1, "{:?}", home.siblings());
    let sibling = &full[0];
    assert_eq!(fs::metadata(sibling).unwrap().mode() & 0o7777, 0o700);
    let name = sibling.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with(&format!("nacre-retired-{}-", hex(&old_genesis(7).hash()))));
    for path in RETIRED_FILES {
        assert!(!data.join(path).exists(), "{path}");
        let key = format!("data/{path}");
        assert_eq!(
            fs::read(sibling.join(path)).unwrap(),
            before[&key].0,
            "{path}"
        );
    }
    for secret in ["keys", "sidecar/keys", "sessions"] {
        assert!(!sibling.join(secret).exists(), "{secret}");
    }
    // Stale endpoint sockets are gone, never retired.
    for path in ENDPOINTS {
        assert!(fs::symlink_metadata(data.join(path)).is_err(), "{path}");
        assert!(fs::symlink_metadata(sibling.join(path)).is_err(), "{path}");
    }
    let old_inputs = if flat {
        sibling.to_path_buf()
    } else {
        sibling.join(INITIAL_INPUTS)
    };
    assert_eq!(
        fs::read(old_inputs.join("objects").join("aa")).unwrap(),
        b"earlier object"
    );
    let switch: Vec<_> = fs::read_dir(data.join(SWITCH_DIR))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(switch, vec!["moved.json".to_owned()]);
    assert!(completion_notice(&root));
}

#[test]
fn listed_network_moves_from_the_import_root_and_keeps_keys_and_settings() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![[3; 32], old.hash()]);
    for flat in [false, true] {
        let home = Home::new(flat, &old);
        home.stage_pair(target);
        // A stopped node leaves its endpoint sockets behind.
        leave_endpoints(&home);
        let before = home.snapshot();
        transaction::reset_steps();
        let held = transaction::switch(&home.launcher(), &record, &NoFetch)
            .unwrap()
            .expect("the switch writer");
        let root = Root::approve_data(home.data().to_str().unwrap()).unwrap();
        // The writer passes into startup: until readiness, status and
        // stop-check answer busy, never a stopped node.
        busy(gate(&root, &home.config, false));
        busy(status_without_listener(&home));
        drop(held);
        gate(&root, &home.config, false).unwrap();
        assert_moved(&home, &before, flat);
        let installed = crate::status::local_installed(&root).unwrap();
        assert_eq!(installed.bundle.genesis.hash(), target.genesis);
        drop(installed);
        // A restart on the current network changes nothing.
        let moved = home.snapshot();
        assert!(
            transaction::switch(&home.launcher(), &record, &NoFetch)
                .unwrap()
                .is_none()
        );
        assert_eq!(home.snapshot(), moved);
        // The notice is retired once at readiness.
        let root = Root::approve_data(home.data().to_str().unwrap()).unwrap();
        take_completion_notice(&root).unwrap();
        assert!(!completion_notice(&root));
        take_completion_notice(&root).unwrap();
    }
}

/// Delivery beside the import root writes both assets as a download would.
struct Delivered<'a>(&'a [u8], &'a [u8]);

impl Fetch for Delivered<'_> {
    fn fetch(&self, _: &Record, dir: &Root) -> Result<Option<(fs::File, fs::File)>, Failure> {
        for (name, raw) in [(BUNDLE_ASSET, self.0), (INVENTORY_ASSET, self.1)] {
            std::io::Write::write_all(&mut dir.create_private(name).unwrap(), raw).unwrap();
        }
        Ok(Some((
            dir.open_read(BUNDLE_ASSET).unwrap(),
            dir.open_read(INVENTORY_ASSET).unwrap(),
        )))
    }
}

#[test]
fn delivery_and_pair_failures_leave_the_old_installation_intact() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);

    // A delivered pair moves as the staged one does.
    let home = Home::new(false, &old);
    let before = home.snapshot();
    transaction::switch(
        &home.launcher(),
        &record,
        &Delivered(&target.bundle, &target.inventory),
    )
    .unwrap();
    assert_moved(&home, &before, false);

    let mut truncated = target.bundle.clone();
    truncated.truncate(truncated.len() - 1);
    let mut flipped = target.bundle.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 1;
    let mut changed_pins = record.clone();
    changed_pins.bundle_sha256[0] ^= 1;
    let mut wrong_target = record.clone();
    wrong_target.genesis[0] ^= 1;
    let mut wrong_revision = record.clone();
    wrong_revision.source_revision[0] ^= 1;
    let cases: [(&Record, &dyn Fetch, Code); 6] = [
        (&record, &NoFetch, Code::Unavailable),
        (
            &record,
            &Delivered(&truncated, &target.inventory),
            Code::Unverified,
        ),
        (
            &record,
            &Delivered(&flipped, &target.inventory),
            Code::Unverified,
        ),
        (
            &changed_pins,
            &Delivered(&target.bundle, &target.inventory),
            Code::Unverified,
        ),
        (
            &wrong_target,
            &Delivered(&target.bundle, &target.inventory),
            Code::WrongBranch,
        ),
        (
            &wrong_revision,
            &Delivered(&target.bundle, &target.inventory),
            Code::WrongBranch,
        ),
    ];
    for (record, fetch, expected) in cases {
        let home = Home::new(false, &old);
        let before = home.snapshot();
        assert_eq!(
            code(transaction::switch(&home.launcher(), record, fetch)),
            expected
        );
        let after = home.snapshot();
        // Only an empty sibling may remain; nothing else changed.
        assert!(home.siblings().is_empty());
        assert_eq!(after, before);
    }

    // A changed staged pair refuses rather than falling back to delivery.
    let home = Home::new(false, &old);
    let mut bad = Target {
        bundle: flipped,
        inventory: target.inventory.clone(),
        genesis: target.genesis,
        revision: target.revision,
    };
    home.stage_pair(&bad);
    let before = home.snapshot();
    assert_eq!(
        code(transaction::switch(
            &home.launcher(),
            &record,
            &Delivered(&target.bundle, &target.inventory)
        )),
        Code::Unverified
    );
    assert_eq!(home.snapshot(), before);
    bad.bundle.clear();
}

/// The old installation in place: every listed file unchanged.
fn assert_intact(home: &Home, before: &BTreeMap<String, (Vec<u8>, u32, u64)>) {
    let after = home.snapshot();
    let inputs = format!("data/{INITIAL_INPUTS}/genesis.nbe");
    for key in KEPT_FILES
        .iter()
        .chain(RETIRED_FILES)
        .map(|path| format!("data/{path}"))
        .chain([inputs])
    {
        assert_eq!(after.get(&key), before.get(&key), "{key}");
    }
}

#[test]
fn an_interrupted_move_finishes_on_restart_from_every_boundary() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);
    let home = Home::new(false, &old);
    home.stage_pair(target);
    transaction::reset_steps();
    transaction::switch(&home.launcher(), &record, &NoFetch).unwrap();
    let total = transaction::steps();
    drop(home);
    let planned = |home: &Home| home.data().join(SWITCH_DIR).join("plan.json").exists();

    // Before the plan: an interruption leaves the old installation in
    // place, and the restart prepares again from the start.
    let mut first_planned = None;
    for stop in 1..=total {
        let home = Home::new(false, &old);
        home.stage_pair(target);
        leave_endpoints(&home);
        let before = home.snapshot();
        transaction::reset_steps();
        transaction::STOP_AT.set(stop);
        let interrupted = transaction::switch(&home.launcher(), &record, &NoFetch);
        transaction::STOP_AT.set(0);
        assert!(interrupted.is_err(), "boundary {stop}");
        if planned(&home) {
            first_planned = Some(stop);
            break;
        }
        assert_intact(&home, &before);
        let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
        // An abandoned preparation does not keep status busy.
        gate(&data, &home.config, false).unwrap();
        // The old node may run and stop again before the next attempt.
        leave_endpoints(&home);
        for _ in 0..2 {
            transaction::reset_steps();
            transaction::switch(&home.launcher(), &record, &NoFetch)
                .unwrap_or_else(|failure| panic!("boundary {stop}: {:?}", failure.details()));
        }
        assert_moved(&home, &before, false);
    }
    let first_planned = first_planned.expect("a boundary after the plan");

    // After the plan: one home interrupted at every later boundary in
    // turn. Each restart finishes what the plan records and stops one
    // boundary further on; none fetches or stages again.
    let home = Home::new(false, &old);
    home.stage_pair(target);
    leave_endpoints(&home);
    let mut before = home.snapshot();
    transaction::reset_steps();
    transaction::STOP_AT.set(first_planned);
    assert!(transaction::switch(&home.launcher(), &record, &NoFetch).is_err());
    let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
    // Remove the staged pair: recovery needs no download.
    fs::remove_dir_all(
        home.tree
            .0
            .join("import")
            .join(format!("network-{}", hex(&target.genesis))),
    )
    .unwrap();
    let mut restarts = 0;
    for stop in 1.. {
        assert!(planned(&home));
        // A durable plan blocks status, stop-check, stop and other opens.
        let failure = gate(&data, &home.config, false).unwrap_err();
        assert_eq!(failure.details().1, Code::Busy, "restart {stop}");
        assert_eq!(failure.details().2, MOVING);
        assert_eq!(code(start(&home.launcher(), false)), Code::Busy);
        // The recovering start itself may proceed to the lock.
        gate(&data, &home.config, true).unwrap();
        // With the target published and the plan still durable, the writer
        // admission refuses before any store opens.
        if matches!(installed_genesis(&data), Ok(Some((genesis, false))) if genesis.hash() == target.genesis)
        {
            let options = Options::from_fields(&object([])).unwrap();
            assert_eq!(
                code(open(&home.launcher(), &options, &Headroom(u128::MAX))),
                Code::Busy
            );
            assert!(!home.data().join("chain").exists());
        }
        if stop == 1 {
            // What stays must still have its exact private mode on recovery:
            // a read-only key, a read-only mixed directory or a sticky kept
            // directory refuses with nothing more moved.
            let paused = home.snapshot();
            for (path, mode, private) in [
                ("keys/wallet-v1.key", 0o400, 0o600),
                ("training", 0o500, 0o700),
                ("sessions", 0o1700, 0o700),
            ] {
                chmod(&home.data().join(path), mode);
                transaction::reset_steps();
                let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
                chmod(&home.data().join(path), private);
                assert!(refused.is_err(), "{path}");
                assert_eq!(home.snapshot(), paused, "{path}");
            }
            // With no listener, the CLI's status read answers busy with the
            // fixed text and no deadline; a foreground start goes on.
            let launcher = home.launcher();
            let runtime = crate::local::cli::daemon_runtime().unwrap();
            let codec = crate::local::codec::OperationCodec::new("node/status").unwrap();
            let failure = runtime
                .block_on(launcher.request(&codec, b"{}", crate::local::grants::Client::Cli))
                .err()
                .expect("no listener answers");
            assert_eq!(failure.details().0, 3);
            assert_eq!(failure.details().1, Code::Busy);
            assert_eq!(failure.details().2, MOVING);
            let mut json = Vec::new();
            failure.write_json_failure(&mut json).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(json["ok"], false);
            assert_eq!(json["error"]["deadline"], serde_json::Value::Null);
            assert!(
                runtime
                    .block_on(launcher.running_status())
                    .unwrap()
                    .is_none()
            );
        }
        // The contributor loop keeps reporting while the node is down; its
        // writes never touch a planned entry.
        loop_writes(&home, stop, &mut before);
        transaction::reset_steps();
        transaction::STOP_AT.set(stop);
        let result = transaction::switch(&home.launcher(), &record, &NoFetch).map(drop);
        transaction::STOP_AT.set(0);
        restarts += 1;
        if result.is_ok() {
            break;
        }
        if !planned(&home) {
            // Interrupted after completion became durable.
            transaction::reset_steps();
            transaction::switch(&home.launcher(), &record, &NoFetch).unwrap();
            break;
        }
    }
    assert!(restarts > RETIRED_FILES.len(), "{restarts}");
    transaction::reset_steps();
    transaction::switch(&home.launcher(), &record, &NoFetch).unwrap();
    assert_eq!(transaction::steps(), 0);
    assert_moved(&home, &before, false);
    // The loop's pending temporary file stayed where its writer expects it.
    assert!(
        home.data()
            .join("contributor/status.json.tmp-424242")
            .exists()
    );
    gate(&data, &home.config, false).unwrap();
}

#[test]
fn substitutions_links_and_shared_modes_refuse_before_the_plan() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);

    // A link among the retired entries, a group-readable kept key, a
    // hard-linked kept file and any kept or mixed entry without its exact
    // private mode each refuse with the old installation intact: a
    // read-only mixed directory, a sticky kept directory, a read-only key
    // and a group-readable publisher list.
    let setups: [&dyn Fn(&Path); 7] = [
        &|data| std::os::unix::fs::symlink("/", data.join("cache")).unwrap(),
        &|data| chmod(&data.join("keys/wallet-v1.key"), 0o640),
        &|data| fs::hard_link(data.join("exam/state"), data.join("exam-copy")).unwrap(),
        &|data| chmod(&data.join("training"), 0o500),
        &|data| chmod(&data.join("sessions"), 0o1700),
        &|data| chmod(&data.join("keys/wallet-v1.key"), 0o400),
        &|data| chmod(&data.join("model-publishers.json"), 0o640),
    ];
    for (index, setup) in setups.iter().enumerate() {
        let home = Home::new(false, &old);
        home.stage_pair(target);
        setup(&home.data());
        let before = home.snapshot();
        let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
        let after = home.snapshot();
        chmod(&home.data().join("training"), 0o700);
        assert!(refused.is_err(), "setup {index}");
        assert_eq!(after, before, "setup {index}");
    }
}

/// Only the node's own endpoint sockets are stale. Any other socket, in
/// the data root, a mixed or a kept directory, or at an endpoint name in
/// another directory, refuses with the old installation intact and stays
/// where it is. Without it the same root moves over.
#[test]
fn an_unexpected_socket_refuses_before_the_plan() {
    use std::os::unix::fs::FileTypeExt;
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);
    for path in [
        "relay.sock",
        "sidecar/peer.sock",
        "follow/api.sock",
        "keys/api.sock",
    ] {
        let home = Home::new(false, &old);
        home.stage_pair(target);
        leave_endpoints(&home);
        leave_socket(&home, path);
        let placed = home.data().join(path);
        let inode = fs::symlink_metadata(&placed).unwrap().ino();
        let before = home.snapshot();
        let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
        assert_eq!(code(refused), Code::PermissionDenied, "{path}");
        assert_intact(&home, &before);
        let meta = fs::symlink_metadata(&placed).unwrap();
        assert!(meta.file_type().is_socket(), "{path}");
        assert_eq!(meta.ino(), inode, "{path}");
        assert!(home.siblings().is_empty(), "{path}");
        assert!(!home.data().join(SWITCH_DIR).exists(), "{path}");

        fs::remove_file(&placed).unwrap();
        leave_endpoints(&home);
        transaction::reset_steps();
        transaction::switch(&home.launcher(), &record, &NoFetch)
            .unwrap_or_else(|failure| panic!("{path}: {:?}", failure.details()));
        assert_moved(&home, &before, false);
    }
}

/// An endpoint socket that a process of this account still listens on,
/// without the writer lock, and one with a second link both stay where
/// they are and refuse as any unexpected socket does. Once the listener is
/// gone or the other link removed, the same socket is stale and the root
/// moves over.
#[test]
fn a_listening_or_linked_endpoint_socket_stays_and_refuses() {
    use std::os::unix::{
        fs::FileTypeExt,
        net::{UnixListener, UnixStream},
    };
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);
    for path in ENDPOINTS {
        let listening = path == "api.sock";
        let home = Home::new(false, &old);
        home.stage_pair(target);
        let placed = home.data().join(path);
        let linked = home.tree.0.join("linked.sock");
        let listener = if listening {
            let listener = UnixListener::bind(&placed).unwrap();
            chmod(&placed, 0o600);
            Some(listener)
        } else {
            leave_socket(&home, path);
            fs::hard_link(&placed, &linked).unwrap();
            None
        };
        leave_endpoints(&home);
        let inode = fs::symlink_metadata(&placed).unwrap().ino();
        let before = home.snapshot();
        let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
        assert_eq!(code(refused), Code::PermissionDenied, "{path}");
        assert_intact(&home, &before);
        let meta = fs::symlink_metadata(&placed).unwrap();
        assert!(meta.file_type().is_socket(), "{path}");
        assert_eq!(meta.ino(), inode, "{path}");
        assert!(home.siblings().is_empty(), "{path}");
        assert!(!home.data().join(SWITCH_DIR).exists(), "{path}");
        if let Some(listener) = listener {
            // The listener still answers at its address.
            let _client = UnixStream::connect(&placed).unwrap();
            listener.accept().unwrap();
        } else {
            assert_eq!(meta.nlink(), 2, "{path}");
            fs::remove_file(&linked).unwrap();
        }

        leave_endpoints(&home);
        transaction::reset_steps();
        transaction::switch(&home.launcher(), &record, &NoFetch)
            .unwrap_or_else(|failure| panic!("{path}: {:?}", failure.details()));
        assert_moved(&home, &before, false);
    }
}

/// A plan the previous release saved names its own tag. The pins bind it:
/// a record with every pin equal finishes it under another tag, and a
/// record with any pin different refuses with nothing moved.
#[test]
fn a_plan_of_another_release_finishes_when_every_pin_matches() {
    let target = target();
    let old = old_genesis(7);
    let saved = record_for(target, vec![old.hash()]);
    let mut current = saved.clone();
    current.tag = "v0.0.12".into();
    let home = Home::new(false, &old);
    home.stage_pair(target);
    leave_endpoints(&home);
    let before = home.snapshot();
    let plan = home.data().join(SWITCH_DIR).join("plan.json");
    // The earlier release stops just after its plan became durable.
    for stop in 1.. {
        transaction::reset_steps();
        transaction::STOP_AT.set(stop);
        let interrupted = transaction::switch(&home.launcher(), &saved, &NoFetch);
        transaction::STOP_AT.set(0);
        assert!(interrupted.is_err(), "boundary {stop}");
        if plan.exists() {
            break;
        }
    }
    let written: serde_json::Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    assert_eq!(written["tag"], "v0.0.11");

    let changed: [&dyn Fn(&mut Record); 4] = [
        &|record| record.genesis[0] ^= 1,
        &|record| record.bundle_sha256[0] ^= 1,
        &|record| record.inventory_sha256[0] ^= 1,
        &|record| record.replaced = vec![old_genesis(8).hash()],
    ];
    let paused = home.snapshot();
    for (index, change) in changed.iter().enumerate() {
        let mut record = current.clone();
        change(&mut record);
        transaction::reset_steps();
        let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
        assert_eq!(code(refused), Code::Unverified, "pin {index}");
        assert_eq!(home.snapshot(), paused, "pin {index}");
        assert!(plan.exists(), "pin {index}");
    }

    transaction::reset_steps();
    transaction::switch(&home.launcher(), &current, &NoFetch)
        .unwrap()
        .expect("the switch writer");
    assert_moved(&home, &before, false);
}

/// The status files an earlier contributor loop wrote readable by group
/// or others narrow to 0600 and the move completes. A writable loop file,
/// another kept file with a read bit, a link or a hard link still refuses
/// with nothing changed.
#[test]
fn loop_status_files_readable_by_others_narrow_and_others_refuse() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);

    let home = Home::new(false, &old);
    home.stage_pair(target);
    let loop_files = [
        ("contributor/status.json", 0o644),
        ("contributor/history.jsonl", 0o640),
    ];
    for (path, mode) in loop_files {
        chmod(&home.data().join(path), mode);
    }
    let mut before = home.snapshot();
    for (path, mode) in loop_files {
        let entry = before.get_mut(&format!("data/{path}")).unwrap();
        assert_eq!(entry.1, mode);
        entry.1 = 0o600;
    }
    transaction::reset_steps();
    drop(
        transaction::switch(&home.launcher(), &record, &NoFetch)
            .unwrap()
            .expect("the switch writer"),
    );
    assert_moved(&home, &before, false);

    let setups: [&dyn Fn(&Path); 7] = [
        &|data| chmod(&data.join("contributor/status.json"), 0o666),
        &|data| chmod(&data.join("contributor/status.json"), 0o660),
        &|data| chmod(&data.join("contributor/history.jsonl"), 0o620),
        &|data| chmod(&data.join("contributor/sources.json"), 0o644),
        &|data| chmod(&data.join("training/policy.json"), 0o640),
        &|data| {
            let status = data.join("contributor/status.json");
            fs::remove_file(&status).unwrap();
            chmod(&data.join("contributor/attempt.json"), 0o644);
            std::os::unix::fs::symlink("attempt.json", &status).unwrap();
        },
        &|data| {
            chmod(&data.join("contributor/history.jsonl"), 0o644);
            fs::hard_link(
                data.join("contributor/history.jsonl"),
                data.parent().unwrap().join("history-copy"),
            )
            .unwrap();
        },
    ];
    for (index, setup) in setups.iter().enumerate() {
        let home = Home::new(false, &old);
        home.stage_pair(target);
        setup(&home.data());
        let before = home.snapshot();
        transaction::reset_steps();
        let refused = transaction::switch(&home.launcher(), &record, &NoFetch);
        assert!(refused.is_err(), "setup {index}");
        assert_eq!(home.snapshot(), before, "setup {index}");
    }
}

/// The marker is durable before the walk, so a start that holds the
/// writer lock answers busy from its selection on. The walk then refuses
/// as before, and a crash before it blocks nothing.
#[test]
fn the_switch_is_busy_from_its_walk_on() {
    use crate::local::auth::Auth;

    let old = old_genesis(7);
    let record = record_for(target_pins(), vec![old.hash()]);
    let home = Home::new(false, &old);
    // A hard link the walk refuses.
    fs::hard_link(
        home.data().join("exam/state"),
        home.data().join("exam-copy"),
    )
    .unwrap();
    let before = home.snapshot();
    transaction::reset_steps();
    transaction::STOP_AT.set(1);
    let interrupted = transaction::switch(&home.launcher(), &record, &NoFetch);
    transaction::STOP_AT.set(0);
    assert_eq!(code(interrupted), Code::Internal);
    assert!(home.data().join(SWITCH_DIR).join("preparing.json").exists());
    let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
    {
        let _writer = Auth::lock_data_for_start(&data, &home.config).unwrap();
        busy(gate(&data, &home.config, false));
        busy(status_without_listener(&home));
    }
    gate(&data, &home.config, false).unwrap();
    assert!(matches!(
        status_without_listener(&home),
        Err(Failure::DaemonUnavailable)
    ));
    transaction::reset_steps();
    assert_eq!(
        code(transaction::switch(&home.launcher(), &record, &NoFetch)),
        Code::PermissionDenied
    );
    assert_eq!(home.snapshot(), before);
}

/// The switch removes only entries its preparation creates. The shipped
/// empty record does no switch housekeeping at all.
#[test]
fn only_the_preparation_own_entries_are_ever_removed() {
    let old = old_genesis(7);
    let record = record_for(target_pins(), vec![old.hash()]);
    let home = Home::new(false, &old);
    let switch = home.data().join(SWITCH_DIR);
    // Saved files no switch wrote.
    private_file(&switch.join("backup").join("saved"), b"saved");
    private_file(&switch.join("notes.txt"), b"notes");
    // What an interrupted preparation leaves.
    private_file(&switch.join("preparing.json"), b"{}\n");
    private_file(&switch.join("bundle").join("member"), b"partial");
    private_file(
        &switch
            .join(".nacre-provision-0123456789abcdef")
            .join("genesis.nbe"),
        b"partial",
    );
    private_file(&switch.join(".plan.json.0123456789abcdef.tmp"), b"partial");
    let names = || {
        let mut names: Vec<String> = fs::read_dir(&switch)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let before = home.snapshot();

    let mut empty = record.clone();
    empty.replaced.clear();
    assert!(
        transaction::switch(&home.launcher(), &empty, &NoFetch)
            .unwrap()
            .is_none()
    );
    assert_eq!(home.snapshot(), before);

    // A record for another network clears the preparation's own entries.
    let mut other = record.clone();
    other.network = 1;
    assert!(
        transaction::switch(&home.launcher(), &other, &NoFetch)
            .unwrap()
            .is_none()
    );
    assert_eq!(names(), ["backup", "notes.txt"]);
    assert_eq!(fs::read(switch.join("backup/saved")).unwrap(), b"saved");

    // A failed preparation keeps them and the old installation.
    assert_eq!(
        code(transaction::switch(&home.launcher(), &record, &NoFetch)),
        Code::Unavailable
    );
    assert_eq!(names(), ["backup", "notes.txt"]);
    assert_intact(&home, &before);
    assert!(home.siblings().is_empty());
}

/// A plan the recovery reader would refuse is never published: the widest
/// plan these moves can take refuses before anything is fetched or moved.
#[test]
fn an_oversized_plan_refuses_before_anything_moves() {
    let target = target();
    let old = old_genesis(7);
    let record = record_for(target, vec![old.hash()]);
    let home = Home::new(false, &old);
    home.stage_pair(target);
    let training = home.data().join("training");
    for index in 0..4000 {
        private_file(
            &training.join(format!("{index:04}-{}", "x".repeat(235))),
            b"",
        );
    }
    let before = home.snapshot();
    assert!(transaction::switch(&home.launcher(), &record, &NoFetch).is_err());
    assert_eq!(home.snapshot(), before);
    assert!(home.siblings().is_empty());
}

/// The verified target must belong to the record's network: a test-network
/// export behind network-1 pins refuses before anything is staged.
#[test]
fn a_target_on_another_network_refuses_before_staging() {
    let target = target();
    let mut old = old_genesis(7);
    old.network = Network::from_id(1).unwrap();
    let mut record = record_for(target, vec![old.hash()]);
    record.network = 1;
    let home = Home::new(false, &old);
    home.stage_pair(target);
    let before = home.snapshot();
    assert_eq!(
        code(transaction::switch(&home.launcher(), &record, &NoFetch)),
        Code::WrongBranch
    );
    assert_eq!(home.snapshot(), before);
    assert!(home.siblings().is_empty());
}

fn member_inventory(members: &[(&str, &str, Vec<u8>)]) -> Inventory {
    Inventory {
        version: 1,
        genesis: hex(&[1; 32]),
        source_revision: hex(&[2; 32]),
        files: members
            .iter()
            .map(|(name, kind, raw)| Entry {
                name: (*name).into(),
                kind: (*kind).into(),
                length: raw.len() as u64,
                sha256: hex(&sha(raw)),
            })
            .collect(),
    }
}

#[test]
fn archive_members_must_be_canonical_and_in_inventory_order() {
    let object = format!("objects/{}", hex(&[0xab; 32]));
    let members = vec![
        ("genesis.nbe", "Genesis", vec![1u8; 274]),
        (object.as_str(), "Blob", vec![2u8; 700]),
        (
            "tokenizer/TOKENIZER-LICENSE",
            "License",
            nacre_text::TOKENIZER_LICENSE.to_vec(),
        ),
    ];
    let inventory = member_inventory(&members);
    let tar = |list: &[(&str, &Vec<u8>)]| {
        ustar::archive(
            &list
                .iter()
                .map(|(name, raw)| (format!("founding/{name}"), (*raw).clone()))
                .collect::<Vec<_>>(),
        )
    };
    let ordered: Vec<(&str, &Vec<u8>)> = members.iter().map(|(n, _, r)| (*n, r)).collect();
    let good = tar(&ordered);
    let run = |raw: &[u8], inventory: &Inventory| {
        let tree = TestTree::new();
        let path = tree.0.join("bundle");
        fs::write(&path, raw).unwrap();
        private_dir(&tree.0.join("out"));
        let out = Root::test_approved(&tree.0.join("out"));
        let mut pair = assets::Pair {
            bundle: fs::File::open(&path).unwrap(),
            inventory: inventory.clone(),
        };
        let result = assets::extract(&mut pair, &out)
            .map(|()| fs::read(tree.0.join("out").join(object.as_str())).unwrap());
        result.map_err(|failure| failure.details().1)
    };
    assert_eq!(run(&good, &inventory).unwrap(), vec![2u8; 700]);

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut swapped = ordered.clone();
    swapped.swap(0, 1);
    cases.push(("order", tar(&swapped)));
    cases.push(("missing", tar(&ordered[..2])));
    let extra = vec![0u8; 3];
    let mut more = ordered.clone();
    more.push(("tokenizer/extra", &extra));
    cases.push(("extra", tar(&more)));
    let mut twice = ordered.clone();
    twice.insert(1, ordered[0]);
    cases.push(("duplicate", tar(&twice)));
    let mut trailing = good.clone();
    trailing.push(0);
    cases.push(("trailing", trailing));
    let mut short = good.clone();
    short.truncate(short.len() - 512);
    cases.push(("terminator", short));
    let mut checksum = good.clone();
    checksum[148] ^= 1;
    cases.push(("checksum", checksum));
    let header = |edit: &dyn Fn(&mut [u8; 512])| {
        let mut raw = good.clone();
        let mut block: [u8; 512] = raw[..512].try_into().unwrap();
        edit(&mut block);
        block[148..156].copy_from_slice(b"        ");
        let sum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        raw[..512].copy_from_slice(&block);
        raw
    };
    cases.push(("symlink", header(&|block| block[156] = b'2')));
    cases.push(("directory", header(&|block| block[156] = b'5')));
    cases.push(("link name", header(&|block| block[157] = b'x')));
    cases.push(("prefix", header(&|block| block[345] = b'x')));
    cases.push((
        "size form",
        header(&|block| block[124..136].copy_from_slice(b" 0000000422\0")),
    ));
    cases.push((
        "magic",
        header(&|block| block[257..265].copy_from_slice(b"ustar  \0")),
    ));
    cases.push((
        "name",
        header(&|block| block[..20].copy_from_slice(b"founding/genesis.nbf")),
    ));
    let mut digest = good.clone();
    digest[600] ^= 1;
    cases.push(("digest", digest));
    let mut padding = good.clone();
    padding[512 + 274] = 1;
    cases.push(("padding", padding));
    for (label, raw) in cases {
        assert_eq!(run(&raw, &inventory), Err(Code::Unverified), "{label}");
    }

    // A listed kind or bound that the member's role refuses.
    let mut wrong_kind = inventory.clone();
    wrong_kind.files[0].kind = "Blob".into();
    assert_eq!(run(&good, &wrong_kind), Err(Code::Unverified));
    let mut outside = inventory.clone();
    outside.files[2].name = "../escape".into();
    assert_eq!(run(&good, &outside), Err(Code::Unverified));
}

/// The release script writes the archive the node reads, byte for byte,
/// and a record the node accepts. A stub stands in for the offline
/// verifier, which the founding tests cover.
#[test]
fn release_script_writes_the_canonical_archive_and_record() {
    use std::os::unix::fs::PermissionsExt;

    let tree = TestTree::new();
    let object = format!("objects/{}", hex(&[0xcd; 32]));
    let members = vec![
        ("genesis.nbe", "Genesis", vec![1u8; 274]),
        (object.as_str(), "Blob", vec![2u8; 1300]),
    ];
    let bundle = tree.0.join("founding");
    for (name, _, raw) in &members {
        let path = bundle.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }
    let mut inventory = member_inventory(&members);
    inventory.genesis = "ab".repeat(32);
    inventory.source_revision = "cd".repeat(32);
    let inventory_path = tree.0.join("founding.inventory.json");
    fs::write(&inventory_path, inventory.to_bytes()).unwrap();
    let verifier = tree.0.join("verifier");
    let report = |lines: &str| {
        fs::write(&verifier, format!("#!/bin/sh\n{lines}exit 0\n")).unwrap();
        fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755)).unwrap();
    };
    report("echo 'network 1'\n");
    let record = tree.0.join("replaced-networks.json");
    let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let out = tree.0.join("assets");
    let run = |extra: &[&str]| {
        std::process::Command::new(&python)
            .arg("-I")
            .arg(repo().join("packaging/network_release.py"))
            .arg("--verifier")
            .arg(&verifier)
            .arg("--bundle")
            .arg(&bundle)
            .arg("--inventory")
            .arg(&inventory_path)
            .args([
                "--genesis",
                &"ab".repeat(32),
                "--revision",
                &"cd".repeat(32),
            ])
            .args(["--tag", "v0.0.11", "--out"])
            .arg(&out)
            .arg("--record")
            .arg(&record)
            .args(extra)
            .env_clear()
            .output()
            .unwrap()
    };
    // A self-map refuses before anything is written.
    let refused = run(&["--replaced", &"ab".repeat(32)]);
    assert!(!refused.status.success());
    assert!(!out.exists() && !record.exists());
    // So does an export the verifier reports on another network, or on none.
    for lines in [
        &format!("echo 'network {NT1}'\n")[..],
        "",
        "echo 'network 1'\necho 'network 1'\n",
    ] {
        report(lines);
        let refused = run(&["--replaced", &"ef".repeat(32)]);
        assert!(!refused.status.success(), "{lines}");
        assert!(!out.exists() && !record.exists(), "{lines}");
    }
    report("echo 'network 1'\n");

    let output = run(&["--replaced", &"ef".repeat(32)]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let archive = fs::read(out.join(BUNDLE_ASSET)).unwrap();
    let expected = ustar::archive(
        &members
            .iter()
            .map(|(name, _, raw)| (format!("founding/{name}"), raw.clone()))
            .collect::<Vec<_>>(),
    );
    assert_eq!(archive, expected);
    assert_eq!(
        fs::read(out.join(INVENTORY_ASSET)).unwrap(),
        inventory.to_bytes()
    );
    let parsed = Record::parse(&fs::read(&record).unwrap()).unwrap();
    assert_eq!(parsed.tag, "v0.0.11");
    assert_eq!(parsed.genesis, [0xab; 32]);
    assert_eq!(parsed.source_revision, [0xcd; 32]);
    assert_eq!(parsed.replaced, vec![[0xef; 32]]);
    assert_eq!(parsed.bundle_bytes, archive.len() as u64);
    assert_eq!(parsed.bundle_sha256, sha(&archive));
    assert_eq!(parsed.inventory_sha256, sha(&inventory.to_bytes()));
    // An existing asset directory is never overwritten.
    assert!(!run(&["--replaced", &"ef".repeat(32)]).status.success());
}

/// While another start holds the writer lock during a switch, status,
/// stop and a concurrent start answer busy. A preparation abandoned by a
/// crash blocks nothing; a durable plan blocks everything but the start
/// that can take the lock and finish it.
#[test]
fn busy_follows_the_writer_lock_and_the_plan() {
    use crate::local::auth::Auth;

    let home = Home::new(false, &old_genesis(7));
    let data = Root::approve_data(home.data().to_str().unwrap()).unwrap();
    gate(&data, &home.config, false).unwrap();
    held_gate(&data).unwrap();
    let switch = home.data().join(SWITCH_DIR);
    private_file(&switch.join("preparing.json"), b"{}\n");
    {
        let _writer = Auth::lock_data_for_start(&data, &home.config).unwrap();
        busy(gate(&data, &home.config, false));
        busy(gate(&data, &home.config, true));
    }
    gate(&data, &home.config, false).unwrap();
    gate(&data, &home.config, true).unwrap();
    held_gate(&data).unwrap();
    private_file(&switch.join("plan.json"), b"{}\n");
    busy(gate(&data, &home.config, false));
    gate(&data, &home.config, true).unwrap();
    busy(held_gate(&data));
    {
        let _writer = Auth::lock_data_for_start(&data, &home.config).unwrap();
        busy(gate(&data, &home.config, true));
    }
    // A plan this executable cannot bind refuses the recovering start and
    // stays in place.
    let record = record_for(target_pins(), vec![old_genesis(7).hash()]);
    assert_eq!(
        code(transaction::switch(&home.launcher(), &record, &NoFetch)),
        Code::Unverified
    );
    assert!(switch.join("plan.json").exists());
}

/// Record pins without the exported fixture.
fn target_pins() -> &'static Target {
    static PINS: OnceLock<Target> = OnceLock::new();
    PINS.get_or_init(|| Target {
        bundle: vec![1; 1024],
        inventory: vec![2; 64],
        genesis: [0x21; 32],
        revision: [0x22; 32],
    })
}
