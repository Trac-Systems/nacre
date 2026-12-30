//! Generate, export and verify a disposable tiny founding network with the
//! existing test founding derivation (repository definitions, the fixture
//! catalog under a Pool 4 root, the bound money values), in the Rust and
//! the Python verifier, and refuse each changed input in both.
//!
//! The public catalog walk needs the pinned tokenizer artifacts in
//! `NACRE_TEXT_TOKENIZER_DIR`. The Python verifier runs with
//! `NACRE_TEST_PYTHON`, or `python3`.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_founding::{
    Error,
    bundle::Inventory,
    derive::{Rate, Settings, TYPED_INPUTS},
    export::{self, Export},
    generate::{self, Generate},
    hex,
    verify::{self, Expectations},
};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_FILES, DEFINITION_PATHS, ParameterTable, SafetyMoney, TokenizerBundle,
    genesis_scorer,
};
use sha2::{Digest, Sha256};

#[path = "../../nacre/tests/fixtures/text_catalog.rs"]
mod text_catalog;

const NETWORK: u32 = u32::from_le_bytes(*b"NT1\0");
const TIME_MS: u64 = 1_800_000_000_000;
const SPEC: &str = "founding.nbe";
const REWARD: &[u8] = include_bytes!("../../nacre-rules/tests/fixtures/reward-table.nbe");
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

struct Temp(PathBuf);

impl Temp {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-founding-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn kind_number(name: &str) -> u8 {
    24 + CATALOG_KINDS.iter().position(|kind| *kind == name).unwrap() as u8
}

/// The founding Pool 4 form of the stored Pool 2: policy 2, generator 1, quota 8.
fn pool4(stored: &[u8]) -> Vec<u8> {
    let mut raw = vec![4, 0, 0, 2, 0];
    raw.extend_from_slice(&stored[5..]);
    raw.extend([1, 0, 8]);
    raw
}

fn report(pool: Hash, suites: Hash, draw_rows: usize) -> String {
    format!(
        "\n\n## Exam catalog report\n\n```json\n{{\"version\":1,\"pool\":\"{}\",\"suites\":\"{}\",\"draw_rows\":{draw_rows}}}\n```\n",
        hex::encode(&pool),
        hex::encode(&suites)
    )
}

fn source_revision(spec: &[u8], definitions: &[Vec<u8>]) -> Hash {
    let mut sha = Sha256::new();
    for raw in std::iter::once(spec).chain(definitions.iter().map(Vec::as_slice)) {
        sha.update((raw.len() as u64).to_le_bytes());
        sha.update(raw);
    }
    sha.finalize().into()
}

/// Disposable founding inputs: an objects workspace in the staged
/// `<kind>-<id>` layout and a sources directory.
struct Inputs {
    _root: Temp,
    sources: PathBuf,
    objects: PathBuf,
    settings: Settings,
    pool: Hash,
}

fn inputs() -> Inputs {
    inputs_for(Profile::NacreTiny, NETWORK)
}

/// The same disposable inputs for one profile and network. The six money
/// values are the bound founding values.
fn inputs_for(profile: Profile, network: u32) -> Inputs {
    inputs_with(profile, network, profile)
}

/// The inputs of `profile` on the test catalog of `catalog`'s profile.
fn inputs_with(profile: Profile, network: u32, catalog: Profile) -> Inputs {
    let root = Temp::new("inputs");
    let sources = root.0.join("sources");
    let objects = root.0.join("objects");
    fs::create_dir(&sources).unwrap();
    fs::create_dir(&objects).unwrap();
    // The test-only catalog of the profile: the trace catalog with its
    // stored Pool in the Pool 4 policy 2 form for tiny, the synthetic
    // policy 3 catalog for production.
    let (pool_id, suites, draw_rows) = match catalog {
        Profile::NacreTiny => {
            let trace = nacre_replay::fixture_genesis_objects(repo()).unwrap();
            let mut stored_pool = None;
            let mut suites = None;
            for record in trace.records() {
                if !CATALOG_KINDS.contains(&record.kind()) {
                    continue;
                }
                let name = format!(
                    "{}-{}",
                    kind_number(record.kind()),
                    hex::encode(&record.id())
                );
                fs::write(objects.join(name), record.wire()).unwrap();
                match record.kind() {
                    "Pool" => stored_pool = Some(record.wire().to_vec()),
                    "Suites" => suites = Some(record.id()),
                    _ => {}
                }
            }
            let pool = pool4(&stored_pool.unwrap());
            let pool_id = h(HashContext::ExamPool, &pool);
            fs::write(objects.join(format!("30-{}", hex::encode(&pool_id))), &pool).unwrap();
            (pool_id, suites.unwrap(), nacre_codec::exam::SAFETY_ROWS)
        }
        Profile::Nacre => {
            let catalog = text_catalog::text_catalog();
            for object in &catalog.objects {
                let name = format!("{}-{}", object.kind as u8, hex::encode(&object.id));
                fs::write(objects.join(name), &object.wire).unwrap();
            }
            let name = format!("30-{}", hex::encode(&catalog.pool));
            fs::write(objects.join(name), &catalog.pool_wire).unwrap();
            (
                catalog.pool,
                catalog.suites,
                nacre_codec::exam::rows(nacre_codec::exam::TEXT_POLICY),
            )
        }
    };

    let spec_dir = repo().join("spec");
    let mut spec = fs::read(spec_dir.join("16-safety.md")).unwrap();
    spec.extend(report(pool_id, suites, draw_rows).into_bytes());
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
            match profile {
                Profile::NacreTiny => ParameterTable::founding_tiny(SafetyMoney::default()),
                Profile::Nacre => ParameterTable::founding(SafetyMoney::default()),
            }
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
            genesis_scorer(profile).unwrap().encode_to_vec(),
        ),
        (
            "coefficients.nbe",
            nacre_scorer::nonlinear::Coefficients.encode_to_vec(),
        ),
        (
            "inverse-root.nbe",
            match profile {
                Profile::NacreTiny => nacre_scorer::nonlinear::InverseRoot.encode_to_vec(),
                Profile::Nacre => nacre_scorer::nonlinear::ProductionInverseRoot.encode_to_vec(),
            },
        ),
    ];
    for (name, raw) in &typed {
        fs::write(sources.join(name), raw).unwrap();
    }
    let settings = Settings {
        network,
        fork: 0,
        time_ms: TIME_MS,
        profile,
        revision: source_revision(&spec, &definitions),
        spec: SPEC.into(),
        calibration: None,
    };
    Inputs {
        _root: root,
        sources,
        objects,
        settings,
        pool: pool_id,
    }
}

fn generate_args(inputs: &Inputs, out: &Path) -> Generate {
    Generate {
        sources: inputs.sources.clone(),
        objects: inputs.objects.clone(),
        tokenizer: tokenizer_dir(),
        settings: inputs.settings.clone(),
        out: out.into(),
    }
}

fn tool() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nacre-founding"))
}

fn python_command() -> Command {
    let mut command = Command::new(
        std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| OsString::from("python3")),
    );
    command.args(["-I", "-B"]);
    command
}

/// The isolated Python entry point.
fn python(bundle: &Path, inventory: &Path, extra: &[String]) -> Output {
    python_command()
        .arg(repo().join("reference/py/check_founding.py"))
        .arg("verify")
        .arg("--bundle")
        .arg(bundle)
        .arg("--inventory")
        .arg(inventory)
        .args(extra)
        .output()
        .unwrap()
}

/// The same verifier with the `blake3` package hidden: the standard library
/// BLAKE3 fallback computes every ID.
fn python_stdlib(bundle: &Path, inventory: &Path) -> Output {
    let reference = repo().join("reference/py");
    let program = format!(
        "import sys; sys.modules['blake3'] = None; sys.path.insert(0, {:?}); \
         from nacre_ref.founding_check import main; sys.exit(main(sys.argv[1:]))",
        reference.to_str().unwrap()
    );
    python_command()
        .args(["-c", &program, "verify", "--bundle"])
        .arg(bundle)
        .arg("--inventory")
        .arg(inventory)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn line<'a>(report: &'a str, key: &str) -> &'a str {
    report
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or_else(|| panic!("no {key} line"))
}

/// One generated definition and its exported bundle, shared by the cases.
struct Exported {
    _inputs: Inputs,
    dir: Temp,
    definition: PathBuf,
    bundle: PathBuf,
    inventory: PathBuf,
    genesis: Hash,
    report: String,
}

fn exported() -> Exported {
    let inputs = inputs();
    let dir = Temp::new("export");
    let definition = dir.0.join("definition");
    let bundle = dir.0.join("founding");
    let inventory = dir.0.join("founding.inventory.json");
    let settings = &inputs.settings;
    let generated = text(
        &tool()
            .arg("generate")
            .arg("--sources")
            .arg(&inputs.sources)
            .arg("--objects")
            .arg(&inputs.objects)
            .arg("--tokenizer")
            .arg(tokenizer_dir())
            .args(["--spec", SPEC, "--network"])
            .arg(settings.network.to_string())
            .args(["--fork", "0", "--time-ms"])
            .arg(settings.time_ms.to_string())
            .args(["--profile", "nacre-tiny", "--revision"])
            .arg(hex::encode(&settings.revision))
            .arg("--out")
            .arg(&definition)
            .output()
            .unwrap(),
    );
    let genesis = hex::parse_hash(line(&generated, "G ")).unwrap();
    assert_eq!(line(&generated, "genesis "), hex::encode(&genesis));
    let exported = text(
        &tool()
            .arg("export")
            .arg("--definition")
            .arg(&definition)
            .arg("--objects")
            .arg(&inputs.objects)
            .arg("--tokenizer")
            .arg(tokenizer_dir())
            .arg("--bundle")
            .arg(&bundle)
            .arg("--inventory")
            .arg(&inventory)
            .output()
            .unwrap(),
    );
    assert_eq!(line(&exported, "G "), hex::encode(&genesis));
    let report = text(
        &tool()
            .arg("verify")
            .arg("--bundle")
            .arg(&bundle)
            .arg("--inventory")
            .arg(&inventory)
            .arg("--genesis")
            .arg(hex::encode(&genesis))
            .arg("--revision")
            .arg(hex::encode(&settings.revision))
            .output()
            .unwrap(),
    );
    Exported {
        _inputs: inputs,
        dir,
        definition,
        bundle,
        inventory,
        genesis,
        report,
    }
}

#[test]
fn founding_round_trip_matches_in_both_verifiers() {
    let exported = exported();
    let report = &exported.report;
    print!(
        "{}",
        report
            .lines()
            .filter(|l| !l.starts_with("preimage"))
            .map(|l| format!("{l}\n"))
            .collect::<String>()
    );
    assert_eq!(line(report, "G "), hex::encode(&exported.genesis));
    assert_eq!(line(report, "profile "), "nacre-tiny");
    assert_eq!(line(report, "network "), NETWORK.to_string());
    assert_eq!(line(report, "state ledger "), "0".repeat(64));
    assert_eq!(line(report, "state supply "), "0");
    assert_eq!(line(report, "state epoch-supply "), "0");
    assert_eq!(line(report, "state balances "), "0");
    assert_eq!(line(report, "upgrade proposals "), "0");
    assert_eq!(
        line(report, "state base-rate "),
        ParameterTable::founding_tiny(SafetyMoney::default())
            .unwrap()
            .value(7, "BaseInitial")
            .unwrap()
            .to_string()
    );
    assert_eq!(line(report, "upgrade active "), line(report, "id RuleSet "));
    assert_eq!(line(report, "catalog-objects "), "7311");

    // The definition record has the operator's envelope and field set.
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(exported.definition.join("definition.json")).unwrap())
            .unwrap();
    assert_eq!(record["version"], 1);
    let data = record["data"].as_object().unwrap();
    let mut keys: Vec<_> = data.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "calibration",
            "documents",
            "expected",
            "network",
            "profile",
            "revision",
            "spec",
            "spec_hash",
            "splits",
            "time_ms"
        ]
    );
    assert_eq!(data["profile"], "nacre-tiny");
    assert_eq!(data["splits"], serde_json::json!([]));
    assert!(data["calibration"].is_null());
    assert_eq!(data["documents"].as_array().unwrap().len(), 16);
    assert!(
        data["documents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pin| pin["version"] == 10)
    );
    let expected: Vec<Hash> = serde_json::from_value(data["expected"].clone()).unwrap();
    assert_eq!(expected[5], exported.genesis);
    for (name, id) in [
        ("formats", 0),
        ("manifest", 1),
        ("state", 2),
        ("upgrade", 3),
        ("rules", 4),
        ("genesis", 5),
    ] {
        let pin = fs::read(exported.definition.join("pins").join(format!("{name}.nbe"))).unwrap();
        let context = [
            HashContext::Formats,
            HashContext::Manifest,
            HashContext::State,
            HashContext::UpgradeState,
            HashContext::Rules,
            HashContext::Genesis,
        ][id];
        assert_eq!(h(context, &pin), expected[id], "{name}");
    }
    let mut raw: Vec<_> = fs::read_dir(exported.definition.join("raw"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    raw.sort();
    let mut names: Vec<String> = std::iter::once(SPEC)
        .chain(DEFINITION_FILES)
        .chain(TYPED_INPUTS)
        .map(String::from)
        .collect();
    names.sort();
    assert_eq!(raw, names);

    // Exactly the public members.
    let mut top: Vec<_> = fs::read_dir(&exported.bundle)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    top.sort();
    assert_eq!(
        top,
        [
            "definition",
            "genesis.nbe",
            "objects",
            "parameters.nbe",
            "tokenizer"
        ]
    );
    let inventory = Inventory::parse(&fs::read(&exported.inventory).unwrap()).unwrap();
    assert_eq!(inventory.genesis, hex::encode(&exported.genesis));
    assert_eq!(
        inventory.files.len(),
        2 + 1 + 16 + 5 + 7311 + nacre_text::ARTIFACTS.len() + 1
    );
    // The stored Pool 2 of the workspace is not a member of the founding catalog.
    assert!(
        !inventory.files.iter().any(|entry| entry.kind == "Pool"
            && !entry.name.ends_with(&hex::encode(&exported._inputs.pool)))
    );

    // The independent Python verifier prints the same report, with the
    // blake3 package and with the standard library alone.
    let python_report = text(&python(
        &exported.bundle,
        &exported.inventory,
        &["--genesis".into(), hex::encode(&exported.genesis)],
    ));
    assert_eq!(python_report, *report);
    let stdlib_report = text(&python_stdlib(&exported.bundle, &exported.inventory));
    assert_eq!(stdlib_report, *report);
}

/// One change to the exported bundle and inventory, undone when dropped.
struct Case<'a> {
    bundle: &'a Path,
    inventory_path: PathBuf,
    inventory: Inventory,
    undo: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl<'a> Case<'a> {
    fn new(exported: &'a Exported) -> Self {
        Self {
            bundle: &exported.bundle,
            inventory_path: exported.dir.0.join("case-inventory.json"),
            inventory: Inventory::parse(&fs::read(&exported.inventory).unwrap()).unwrap(),
            undo: Vec::new(),
        }
    }

    fn save(&mut self, name: &str) -> PathBuf {
        let path = self.bundle.join(name);
        self.undo.push((path.clone(), fs::read(&path).ok()));
        path
    }

    fn remove(&mut self, name: &str) {
        fs::remove_file(self.save(name)).unwrap();
    }

    fn add_unlisted(&mut self, name: &str, raw: &[u8]) {
        fs::write(self.save(name), raw).unwrap();
    }

    fn entry(&mut self, name: &str) -> &mut nacre_founding::bundle::Entry {
        self.inventory
            .files
            .iter_mut()
            .find(|entry| entry.name == name)
            .unwrap()
    }

    /// Change one member and record its new length and digest.
    fn rewrite(&mut self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let path = self.save(name);
        let mut raw = fs::read(&path).unwrap();
        change(&mut raw);
        fs::write(&path, &raw).unwrap();
        let entry = self.entry(name);
        entry.length = raw.len() as u64;
        entry.sha256 = hex::encode(&Sha256::digest(&raw));
    }

    fn add(&mut self, name: &str, kind: &str, raw: &[u8]) {
        self.add_unlisted(name, raw);
        self.inventory.files.push(nacre_founding::bundle::Entry {
            name: name.into(),
            kind: kind.into(),
            length: raw.len() as u64,
            sha256: hex::encode(&Sha256::digest(raw)),
        });
        self.inventory
            .files
            .sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    }

    fn unlist(&mut self, name: &str) {
        self.inventory.files.retain(|entry| entry.name != name);
    }

    fn first(&self, kind: &str) -> String {
        self.inventory
            .files
            .iter()
            .find(|entry| entry.kind == kind)
            .unwrap()
            .name
            .clone()
    }

    /// Both verifiers must refuse. Returns the two refusals.
    fn refused(&self, expect: Expectations) -> (String, String) {
        let path = &self.inventory_path;
        fs::write(path, self.inventory.to_bytes()).unwrap();
        let rust = match verify::verify(self.bundle, path, &expect) {
            Ok(_) => panic!("the Rust verifier accepted the changed bundle"),
            Err(error) => error.to_string(),
        };
        let mut extra = Vec::new();
        if let Some(genesis) = expect.genesis {
            extra.extend(["--genesis".into(), hex::encode(&genesis)]);
        }
        if let Some(revision) = expect.revision {
            extra.extend(["--revision".into(), hex::encode(&revision)]);
        }
        let output = python(self.bundle, path, &extra);
        assert_eq!(
            output.status.code(),
            Some(1),
            "the Python verifier accepted the changed bundle: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(output.stdout.is_empty());
        (
            rust,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        )
    }
}

impl Drop for Case<'_> {
    fn drop(&mut self) {
        for (path, raw) in self.undo.drain(..).rev() {
            match raw {
                Some(raw) => fs::write(&path, raw).unwrap(),
                None => fs::remove_file(&path).unwrap(),
            }
        }
        let _ = fs::remove_file(&self.inventory_path);
    }
}

fn blob(data: &[u8]) -> Vec<u8> {
    let mut wire = vec![1, 0];
    nacre_codec::VarU64(data.len() as u64).encode(&mut wire);
    wire.extend_from_slice(data);
    wire
}

#[test]
fn founding_verifiers_refuse_each_changed_input() {
    let exported = exported();
    let none = Expectations::default();
    let other_model = nacre_store::Manifest::genesis(Profile::Nacre)
        .unwrap()
        .model_hash();
    type Change = Box<dyn Fn(&mut Case) -> Expectations>;
    let genesis = exported.genesis;
    let cases: Vec<(&str, Change)> = vec![
        (
            "changed source revision",
            Box::new(move |case| {
                case.rewrite("definition/00-conventions.md", |raw| raw.push(b'\n'));
                none
            }),
        ),
        (
            "unexpected source revision",
            Box::new(|_| Expectations {
                genesis: None,
                revision: Some([0x11; 32]),
            }),
        ),
        (
            "changed founding document",
            Box::new(move |case| {
                case.rewrite("definition/founding.nbe", |raw| raw.insert(0, b' '));
                none
            }),
        ),
        (
            "changed table byte",
            Box::new(move |case| {
                case.rewrite("parameters.nbe", |raw| *raw.last_mut().unwrap() ^= 1);
                none
            }),
        ),
        (
            "changed time",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| raw[10] ^= 1);
                none
            }),
        ),
        (
            "changed time with a matching inventory G",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| raw[10] ^= 1);
                let raw = fs::read(case.bundle.join("genesis.nbe")).unwrap();
                case.inventory.genesis = hex::encode(&h(HashContext::Genesis, &raw));
                Expectations {
                    genesis: Some(genesis),
                    revision: None,
                }
            }),
        ),
        (
            "changed profile",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| {
                    raw[18..50].copy_from_slice(&other_model)
                });
                none
            }),
        ),
        (
            "changed initial state root",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| raw[50] ^= 1);
                none
            }),
        ),
        (
            "changed rules root",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| raw[82] ^= 1);
                none
            }),
        ),
        (
            "changed catalog object",
            Box::new(move |case| {
                let name = case.first("Problem");
                case.rewrite(&name, |raw| *raw.last_mut().unwrap() ^= 1);
                none
            }),
        ),
        (
            "changed tokenizer file",
            Box::new(move |case| {
                case.rewrite("tokenizer/chat_template.jinja", |raw| raw[0] ^= 1);
                none
            }),
        ),
        (
            "changed tokenizer license",
            Box::new(move |case| {
                case.rewrite("tokenizer/TOKENIZER-LICENSE", |raw| raw[0] ^= 1);
                none
            }),
        ),
        (
            "changed typed scorer input",
            Box::new(move |case| {
                case.rewrite("definition/coefficients.nbe", |raw| raw[3] ^= 1);
                none
            }),
        ),
        (
            "unlisted extra member",
            Box::new(move |case| {
                case.add_unlisted(&format!("objects/{}", "ab".repeat(32)), b"x");
                none
            }),
        ),
        (
            "listed extra member",
            Box::new(move |case| {
                case.add("stage.json", "Stage", b"{}");
                none
            }),
        ),
        (
            "listed unreached catalog object",
            Box::new(move |case| {
                let wire = blob(b"not in the catalog");
                let name = format!("objects/{}", hex::encode(&h(HashContext::ExamBlob, &wire)));
                case.add(&name, "Blob", &wire);
                none
            }),
        ),
        (
            "missing listed member",
            Box::new(move |case| {
                case.remove("definition/07-rewards.md");
                none
            }),
        ),
        (
            "missing unlisted catalog object",
            Box::new(move |case| {
                let name = case.first("Shard");
                case.remove(&name);
                case.unlist(&name);
                none
            }),
        ),
        (
            "missing unlisted definition",
            Box::new(move |case| {
                case.remove("definition/03-scorer.md");
                case.unlist("definition/03-scorer.md");
                none
            }),
        ),
        (
            "missing unlisted tokenizer file",
            Box::new(move |case| {
                case.remove("tokenizer/tokenizer_config.json");
                case.unlist("tokenizer/tokenizer_config.json");
                none
            }),
        ),
        (
            "wrong inventory digest",
            Box::new(move |case| {
                case.entry("genesis.nbe").sha256 = "0".repeat(64);
                none
            }),
        ),
        (
            "wrong inventory length",
            Box::new(move |case| {
                case.entry("parameters.nbe").length += 1;
                none
            }),
        ),
        (
            "oversized member",
            Box::new(move |case| {
                case.rewrite("genesis.nbe", |raw| raw.push(0));
                none
            }),
        ),
        (
            "wrong inventory object kind",
            Box::new(move |case| {
                let name = case.first("Blob");
                case.entry(&name).kind = "Source".into();
                none
            }),
        ),
        (
            "wrong inventory member kind",
            Box::new(move |case| {
                case.entry("genesis.nbe").kind = "State".into();
                none
            }),
        ),
        (
            "wrong inventory genesis",
            Box::new(move |case| {
                case.inventory.genesis = "1".repeat(64);
                none
            }),
        ),
        (
            "unexpected genesis",
            Box::new(|_| Expectations {
                genesis: Some([0x22; 32]),
                revision: None,
            }),
        ),
    ];
    for (name, change) in cases {
        let mut case = Case::new(&exported);
        let expect = change(&mut case);
        let (rust, python) = case.refused(expect);
        println!("{name}\n  rust:   {rust}\n  python: {python}");
    }
    // Every change was undone: the exported bundle verifies again.
    let expect = Expectations {
        genesis: Some(exported.genesis),
        revision: None,
    };
    verify::verify(&exported.bundle, &exported.inventory, &expect).unwrap();
}

fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    match result {
        Ok(value) => panic!("accepted: {value:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn founding_production_profile_on_network_one_matches_in_both_verifiers() {
    // The production founding uses Pool policy 3, the text founding base,
    // here on the synthetic test-only policy 3 catalog.
    let inputs = inputs_for(Profile::Nacre, 1);
    let dir = Temp::new("production");
    let definition = dir.0.join("definition");
    let derived = generate::generate(&generate_args(&inputs, &definition)).unwrap();
    let bundle = dir.0.join("founding");
    let inventory = dir.0.join("founding.inventory.json");
    let verified = export::export(&Export {
        definition,
        objects: inputs.objects.clone(),
        tokenizer: tokenizer_dir(),
        bundle: bundle.clone(),
        inventory: inventory.clone(),
    })
    .unwrap();
    assert_eq!(verified.derived.genesis_id(), derived.genesis_id());
    let report = verify::verify(
        &bundle,
        &inventory,
        &Expectations {
            genesis: Some(derived.genesis_id()),
            revision: Some(inputs.settings.revision),
        },
    )
    .unwrap()
    .report();
    assert_eq!(line(&report, "network "), "1");
    assert_eq!(line(&report, "profile "), "nacre");
    assert_eq!(
        line(&report, "id Manifest "),
        "046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0"
    );
    assert_eq!(line(&report, "state minimum "), "549913472");
    assert_eq!(inputs.pool, text_catalog::text_catalog().pool);
    assert_eq!(
        hex::encode(&inputs.pool),
        "19abfc2800259fc68377a061db40ec6bf3fd450db5dfd68587f1620b9a7485ec"
    );
    assert_eq!(
        line(&report, "G "),
        "3124f7bb4b42cd66218fdcb3bea23715c775bcbc68fdd26ba6333be42cb8eebf"
    );
    let python_report = text(&python(&bundle, &inventory, &[]));
    assert_eq!(python_report, report);

    // The full policy 2 catalog of the tiny profile is refused here.
    let stored = inputs_with(Profile::Nacre, 1, Profile::NacreTiny);
    let error = generate::generate(&generate_args(&stored, &dir.0.join("policy-2"))).unwrap_err();
    assert!(
        error.to_string().contains("founds on Pool policy 3, not 2"),
        "{error}"
    );
}

/// The production founding with the InitialWork measured at founding. The
/// operator prepares parameters.nbe with the value calibrated from the
/// sustained rate (960000 at 1600/s) and generates with the same rate.
/// Generation, export and both verifiers then agree on that table, which the
/// genesis commits. A rate and table that disagree refuse before anything is
/// written, and a bundle with a substituted InitialWork refuses in both
/// verifiers.
#[test]
fn founding_measured_production_round_trip_matches_in_both_verifiers() {
    let inputs = inputs_for(Profile::Nacre, 1);
    let money = SafetyMoney::default();
    let measured = ParameterTable::founding_measured(money, 960_000).unwrap();
    let reference = ParameterTable::founding(money).unwrap();
    let table = inputs.sources.join("parameters.nbe");
    assert_eq!(fs::read(&table).unwrap(), reference.encode_to_vec());
    fs::write(&table, measured.encode_to_vec()).unwrap();
    let dir = Temp::new("measured");
    let settings = inputs.settings.clone();
    let generate = |rate: Option<&str>, out: &Path| {
        let mut command = tool();
        command
            .arg("generate")
            .arg("--sources")
            .arg(&inputs.sources)
            .arg("--objects")
            .arg(&inputs.objects)
            .arg("--tokenizer")
            .arg(tokenizer_dir())
            .args(["--spec", SPEC, "--network"])
            .arg(settings.network.to_string())
            .args(["--fork", "0", "--time-ms"])
            .arg(settings.time_ms.to_string())
            .args(["--profile", "nacre", "--revision"])
            .arg(hex::encode(&settings.revision))
            .arg("--out")
            .arg(out);
        if let Some(rate) = rate {
            command.args(["--calibration", rate]);
        }
        command.output().unwrap()
    };
    let refused = |output: Output, reason: &str| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(reason), "{reason}: {stderr}");
        println!("{}", stderr.trim());
    };

    // The measured table needs its own rate: no rate, a nearby rate or a
    // rate inside the reference band (9000/s calibrates 5400000) refuses.
    let out = dir.0.join("refused");
    for (rate, reason) in [
        (
            None,
            "parameters.nbe InitialWork 960000 differs from 6000000 of the reference",
        ),
        (
            Some("1601/1"),
            "parameters.nbe InitialWork 960000 differs from 960600 of the --calibration rate",
        ),
        (
            Some("9000/1"),
            "parameters.nbe InitialWork 960000 differs from 5400000 of the --calibration rate",
        ),
        (Some("0/1"), "initial work or sustained rate out of range"),
        (
            Some("1/1"),
            "InitialWork clamps cannot support the target block time",
        ),
    ] {
        refused(generate(rate, &out), reason);
        assert!(!out.exists(), "{rate:?}");
    }
    // The reference table under a rate that calibrates another value, and a
    // measured table with one more changed row.
    fs::write(&table, reference.encode_to_vec()).unwrap();
    refused(
        generate(Some("1600/1"), &out),
        "parameters.nbe InitialWork 6000000 differs from 960000 of the --calibration rate",
    );
    refused(
        generate(Some("9000/1"), &out),
        "parameters.nbe InitialWork 6000000 differs from 5400000 of the --calibration rate",
    );
    let work_min = measured.with_values(&[(6, "WorkMin", 1_025)]).unwrap();
    fs::write(&table, work_min.encode_to_vec()).unwrap();
    refused(
        generate(Some("1600/1"), &out),
        "parameters.nbe differs from the founding table of its money terms and profile",
    );
    assert!(!out.exists());

    // The prepared table and the same rate agree.
    fs::write(&table, measured.encode_to_vec()).unwrap();
    let definition = dir.0.join("definition");
    let generated = text(&generate(Some("1600/1"), &definition));
    let genesis = hex::parse_hash(line(&generated, "G ")).unwrap();
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(definition.join("definition.json")).unwrap()).unwrap();
    assert_eq!(
        record["data"]["calibration"],
        serde_json::json!({"hashes": 1600, "seconds": 1})
    );
    assert_eq!(
        fs::read(definition.join("raw/parameters.nbe")).unwrap(),
        measured.encode_to_vec()
    );
    let bundle = dir.0.join("founding");
    let inventory = dir.0.join("founding.inventory.json");
    let exported = text(
        &tool()
            .arg("export")
            .arg("--definition")
            .arg(&definition)
            .arg("--objects")
            .arg(&inputs.objects)
            .arg("--tokenizer")
            .arg(tokenizer_dir())
            .arg("--bundle")
            .arg(&bundle)
            .arg("--inventory")
            .arg(&inventory)
            .output()
            .unwrap(),
    );
    assert_eq!(line(&exported, "G "), hex::encode(&genesis));
    assert_eq!(
        fs::read(bundle.join("parameters.nbe")).unwrap(),
        measured.encode_to_vec()
    );
    let expect = Expectations {
        genesis: Some(genesis),
        revision: Some(settings.revision),
    };
    let verified = verify::verify(&bundle, &inventory, &expect).unwrap();
    assert_eq!(verified.derived.genesis_id(), genesis);
    assert_eq!(verified.derived.table, measured);
    assert_eq!(verified.derived.table.founding_policy(), Some(3));
    let bundled = &verified.derived.bundle;
    assert_eq!(bundled.rules.parameters, measured.hash());
    assert_eq!(bundled.genesis.parameters, measured.hash());
    assert_eq!(bundled.rules.pool, inputs.pool);
    let report = verified.report();
    assert_eq!(line(&report, "network "), "1");
    assert_eq!(line(&report, "profile "), "nacre");
    assert_eq!(line(&report, "G "), hex::encode(&genesis));
    assert_eq!(
        line(&report, "id ParameterTable "),
        hex::encode(&measured.hash())
    );
    let cli = text(
        &tool()
            .arg("verify")
            .arg("--bundle")
            .arg(&bundle)
            .arg("--inventory")
            .arg(&inventory)
            .arg("--genesis")
            .arg(hex::encode(&genesis))
            .arg("--revision")
            .arg(hex::encode(&settings.revision))
            .output()
            .unwrap(),
    );
    assert_eq!(cli, report);
    let python_report = text(&python(
        &bundle,
        &inventory,
        &["--genesis".into(), hex::encode(&genesis)],
    ));
    assert_eq!(python_report, report);

    // Export re-derives from the record: a changed recorded rate refuses.
    let record_path = definition.join("definition.json");
    let original = fs::read(&record_path).unwrap();
    let changed = String::from_utf8(original.clone()).unwrap().replace(
        "\"calibration\":{\"hashes\":1600,",
        "\"calibration\":{\"hashes\":1601,",
    );
    assert_ne!(changed.as_bytes(), original);
    fs::write(&record_path, changed).unwrap();
    let changed_dir = dir.0.join("changed-rate");
    fs::create_dir(&changed_dir).unwrap();
    let error = export::export(&Export {
        definition: definition.clone(),
        objects: inputs.objects.clone(),
        tokenizer: tokenizer_dir(),
        bundle: changed_dir.join("founding"),
        inventory: changed_dir.join("founding.inventory.json"),
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("parameters.nbe InitialWork 960000 differs from 960600"),
        "{error}"
    );
    assert!(!changed_dir.join("founding").exists());
    fs::write(&record_path, original).unwrap();

    // A substituted InitialWork in the public bundle refuses in both
    // verifiers, with or without the expected G.
    let exported = Exported {
        _inputs: inputs,
        dir,
        definition,
        bundle,
        inventory,
        genesis,
        report,
    };
    for (work, expect) in [(6_000_000, Expectations::default()), (960_001, expect)] {
        let mut case = Case::new(&exported);
        let substituted = ParameterTable::founding_measured(money, work)
            .unwrap()
            .encode_to_vec();
        case.rewrite("parameters.nbe", |raw| *raw = substituted);
        let (rust, python) = case.refused(expect);
        println!("InitialWork {work}: {rust} | {python}");
        assert!(rust.contains("genesis.nbe differs"), "{rust}");
    }
    verify::verify(&exported.bundle, &exported.inventory, &expect).unwrap();
}

#[test]
fn founding_generator_refuses_missing_and_out_of_range_inputs() {
    let inputs = inputs();
    let dir = Temp::new("generate");
    let out = dir.0.join("definition");
    let base = generate_args(&inputs, &out);
    let mut cases: Vec<(&str, Generate)> = Vec::new();
    let mut with = |name, change: &dyn Fn(&mut Generate)| {
        let mut args = generate_args(&inputs, &out);
        change(&mut args);
        cases.push((name, args));
    };
    with("changed source revision", &|a| a.settings.revision[0] ^= 1);
    with("zero time", &|a| a.settings.time_ms = 0);
    with("nonzero fork", &|a| a.settings.fork = 1);
    with("zero network", &|a| a.settings.network = 0);
    with("other profile", &|a| a.settings.profile = Profile::Nacre);
    with("tiny calibration", &|a| {
        a.settings.calibration = Some(Rate {
            hashes: 1,
            seconds: 600,
        })
    });
    with("definition file as document name", &|a| {
        a.settings.spec = "05-exam.md".into()
    });
    with("missing document", &|a| {
        a.settings.spec = "absent.md".into()
    });
    with("missing tokenizer directory", &|a| {
        a.tokenizer = a.tokenizer.join("absent")
    });
    for (name, args) in cases {
        println!("{name}: {}", refusal(generate::generate(&args)));
        assert!(!out.exists(), "{name}");
    }

    let changed = |name: &str, file: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let path = base.sources.join(file);
        let original = fs::read(&path).unwrap();
        let mut raw = original.clone();
        change(&mut raw);
        fs::write(&path, &raw).unwrap();
        // Bind the changed sources' own revision, so that the check of the
        // changed input itself refuses.
        let read = |name: &str| fs::read(base.sources.join(name)).unwrap();
        let definitions: Vec<_> = DEFINITION_FILES.iter().map(|name| read(name)).collect();
        let mut args = generate_args(&inputs, &out);
        args.settings.revision = source_revision(&read(SPEC), &definitions);
        println!("{name}: {}", refusal(generate::generate(&args)));
        assert!(!out.exists(), "{name}");
        fs::write(&path, original).unwrap();
    };
    changed("changed table byte", "parameters.nbe", &|raw| {
        *raw.last_mut().unwrap() ^= 1
    });
    changed(
        "production table for a tiny profile",
        "parameters.nbe",
        &|raw| {
            *raw = ParameterTable::founding(SafetyMoney::default())
                .unwrap()
                .encode_to_vec()
        },
    );
    changed("changed tokenizer object", "tokenizer.nbe", &|raw| {
        raw[4] ^= 1
    });
    changed("changed scorer object", "scorer.nbe", &|raw| raw[4] ^= 1);
    changed("changed inverse root", "inverse-root.nbe", &|raw| {
        raw[4] ^= 1
    });
    changed("changed reward table", "reward-table.nbe", &|raw| {
        raw[40] ^= 1
    });
    let spec = fs::read(base.sources.join(SPEC)).unwrap();
    let text = String::from_utf8(spec.clone()).unwrap();
    let (body, _) = text.rsplit_once("\n\n## Exam catalog report").unwrap();
    changed("report with prepared draw rows", SPEC, &|raw| {
        let mut changed = body.as_bytes().to_vec();
        let current = std::str::from_utf8(&spec[body.len()..]).unwrap();
        changed.extend(
            current
                .replace("\"draw_rows\":1552", "\"draw_rows\":1544")
                .into_bytes(),
        );
        *raw = changed;
    });
    changed("document without a report", SPEC, &|raw| {
        raw.truncate(body.len())
    });
    let pool_file = inputs
        .objects
        .join(format!("30-{}", hex::encode(&inputs.pool)));
    let pool = fs::read(&pool_file).unwrap();
    fs::remove_file(&pool_file).unwrap();
    println!(
        "missing Pool object: {}",
        refusal(generate::generate(&base))
    );
    fs::write(&pool_file, &pool).unwrap();

    // Revision must also match the documents when only a definition changes.
    let definition = base.sources.join("06-consensus.md");
    let original = fs::read(&definition).unwrap();
    fs::write(&definition, [original.as_slice(), b"\n"].concat()).unwrap();
    println!("changed definition: {}", refusal(generate::generate(&base)));
    fs::write(&definition, &original).unwrap();

    // A changed tokenizer artifact refuses before anything is written.
    let tokenizer = dir.0.join("tokenizer");
    fs::create_dir(&tokenizer).unwrap();
    for pin in nacre_text::ARTIFACTS {
        fs::copy(tokenizer_dir().join(pin.name), tokenizer.join(pin.name)).unwrap();
    }
    let template = tokenizer.join("chat_template.jinja");
    let mut raw = fs::read(&template).unwrap();
    raw[0] ^= 1;
    fs::write(&template, raw).unwrap();
    let args = Generate {
        tokenizer: tokenizer.clone(),
        ..generate_args(&inputs, &out)
    };
    println!(
        "changed tokenizer artifact: {}",
        refusal(generate::generate(&args))
    );
    assert!(!out.exists());

    // The checked inputs generate; an occupied output then refuses.
    let derived = generate::generate(&base).unwrap();
    assert_eq!(derived.ids[5], derived.genesis_id());
    println!("existing output: {}", refusal(generate::generate(&base)));
}

#[test]
fn founding_export_refuses_changed_definitions_and_catalogs() {
    let inputs = inputs();
    let dir = Temp::new("export-refusals");
    let definition = dir.0.join("definition");
    generate::generate(&generate_args(&inputs, &definition)).unwrap();
    let args = |bundle: &str, inventory: &str| Export {
        definition: definition.clone(),
        objects: inputs.objects.clone(),
        tokenizer: tokenizer_dir(),
        bundle: dir.0.join(bundle),
        inventory: dir.0.join(inventory),
    };
    println!(
        "bundle not named founding: {}",
        refusal(export::export(&args("public", "inventory.json")))
    );
    let inside = Export {
        inventory: dir.0.join("founding").join("inventory.json"),
        ..args("founding", "unused")
    };
    println!(
        "inventory inside the bundle: {}",
        refusal(export::export(&inside))
    );

    let state = definition.join("pins/state.nbe");
    let original = fs::read(&state).unwrap();
    let mut raw = original.clone();
    raw[3] ^= 1;
    fs::write(&state, &raw).unwrap();
    println!(
        "changed pin: {}",
        refusal(export::export(&args("founding", "inventory.json")))
    );
    fs::write(&state, &original).unwrap();

    let record_path = definition.join("definition.json");
    let record = fs::read_to_string(&record_path).unwrap();
    let changed = record.replace("\"time_ms\":1800000000000", "\"time_ms\":1800000000001");
    assert_ne!(changed, record);
    fs::write(&record_path, changed).unwrap();
    println!(
        "changed record time: {}",
        refusal(export::export(&args("founding", "inventory.json")))
    );
    fs::write(&record_path, &record).unwrap();

    // A reached object missing from the workspace refuses as an omission.
    let shard = fs::read_dir(&inputs.objects)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("28-")
        })
        .unwrap();
    let raw = fs::read(&shard).unwrap();
    fs::remove_file(&shard).unwrap();
    println!(
        "missing staged object: {}",
        refusal(export::export(&args("founding", "inventory.json")))
    );
    // A changed staged copy refuses too.
    let mut wrong = raw.clone();
    *wrong.last_mut().unwrap() ^= 1;
    fs::write(&shard, &wrong).unwrap();
    println!(
        "changed staged object: {}",
        refusal(export::export(&args("founding", "inventory.json")))
    );
    fs::write(&shard, &raw).unwrap();
    assert!(!dir.0.join("founding").exists());
    assert!(!dir.0.join("inventory.json").exists());

    let verified = export::export(&args("founding", "inventory.json")).unwrap();
    assert_eq!(verified.catalog_objects, 7311);
    println!(
        "existing bundle: {}",
        refusal(export::export(&args("founding", "other.json")))
    );
}
