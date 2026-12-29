use std::{
    ffi::{OsStr, OsString},
    path::Path,
    process::{Command, Output},
};

fn invoke(home: &Path, args: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nacre"))
        .env("HOME", home)
        .arg("--json")
        .args(args)
        .output()
        .expect("run the offline CLI")
}

fn words(parts: &[&OsStr]) -> Vec<OsString> {
    parts.iter().copied().map(OsStr::to_os_string).collect()
}

fn expect(home: &Path, args: &[OsString], status: i32, value: &str) {
    let output = invoke(home, args);
    assert_eq!(
        output.status.code(),
        Some(status),
        "{args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "{args:?}");
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    if status == 0 {
        assert_eq!(
            response,
            serde_json::json!({"ok": true, "data": {"text": value}})
        );
    } else {
        let error = &response["error"];
        assert_eq!(response, serde_json::json!({"ok": false, "error": error}));
        let (message, hint) = match value {
            "invalid-argument" => {
                let message = error["message"].as_str().unwrap();
                let hint = error["hint"].as_str().unwrap();
                assert!(!message.is_empty());
                assert!(hint.starts_with("Usage:\n"));
                (message, hint)
            }
            "permission-denied" => (
                "The inspection data directory is not approved.",
                "Check the launcher approvals. To approve a data root, run nacre approve-dir --data PATH.",
            ),
            "missing-data" => ("Required data is missing.", ""),
            "unverified" => ("The operation could not verify the required data.", ""),
            "limit-exceeded" => ("An operation limit was exceeded.", ""),
            "unsupported" => (
                "Command unavailable in this build.",
                "Use an available local command.",
            ),
            _ => panic!("missing expected error text for {value}"),
        };
        assert_eq!(
            error,
            &serde_json::json!({"code": value, "message": message, "hint": hint, "deadline": null}),
            "{args:?}"
        );
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(!text.contains(home.to_string_lossy().as_ref()));
        for private in ["private-approval-fixture-9001", "base-spec.md", "custodian"] {
            assert!(!text.contains(private));
        }
    }
}

fn syntax(home: &Path, args: &[OsString]) {
    for index in (2..args.len()).step_by(2) {
        let mut missing = args.to_vec();
        missing.drain(index..index + 2);
        expect(home, &missing, 1, "invalid-argument");

        let mut repeated = args.to_vec();
        repeated.extend_from_slice(&args[index..index + 2]);
        expect(home, &repeated, 1, "invalid-argument");

        let mut empty = args.to_vec();
        empty[index + 1] = OsString::new();
        expect(home, &empty, 1, "invalid-argument");
    }
    for trailing in [
        &["--unknown", "value"][..],
        &["trailing"][..],
        &["--approval", "yes"][..],
    ] {
        let mut invalid = args.to_vec();
        invalid.extend(trailing.iter().map(OsString::from));
        expect(home, &invalid, 1, "invalid-argument");
    }
}

struct Arguments {
    import: Vec<OsString>,
    build: Vec<OsString>,
    stage: Vec<OsString>,
    check: Vec<OsString>,
}

impl Arguments {
    fn new(data: &Path) -> Self {
        let objects = data.join("objects");
        let text = OsStr::new;
        Self {
            import: words(&[
                text("exam"),
                text("import"),
                text("--inventory"),
                text("cleared"),
                text("--objects"),
                objects.as_os_str(),
                text("--tokenizer"),
                text("d3"),
            ]),
            build: words(&[
                text("exam"),
                text("build"),
                text("--objects"),
                objects.as_os_str(),
                text("--report"),
                text("report.md"),
            ]),
            stage: words(&[
                text("exam"),
                text("stage"),
                text("--definition"),
                text("network"),
                text("--objects"),
                objects.as_os_str(),
                text("--tokenizer"),
                text("d3"),
            ]),
            check: words(&[
                text("genesis"),
                text("check"),
                text("--definition"),
                text("network"),
                text("--data"),
                data.as_os_str(),
            ]),
        }
    }

    fn all(&self) -> [&[OsString]; 4] {
        [&self.import, &self.build, &self.stage, &self.check]
    }
}

#[test]
fn pilot_domain_operator_roundtrip() {
    #[cfg(unix)]
    {
        checked_owner_bounds();
        unix_roundtrip();
    }

    #[cfg(not(unix))]
    {
        let dir = std::env::temp_dir();
        let data = dir.join("nacre-offline-unavailable");
        for args in Arguments::new(&data).all() {
            syntax(&dir, args);
            expect(&dir, args, 3, "unsupported");
        }
    }
}

#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog/build.rs"]
mod build;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog.rs"]
mod catalog;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared fixture exposes inputs for several cards"
)]
#[path = "support/pilot_catalog.rs"]
mod catalog_fixture;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared fixture exposes inputs for several cards"
)]
#[path = "support/pilot_definition.rs"]
mod definition_fixture;
#[cfg(unix)]
#[path = "../src/genesis.rs"]
mod genesis;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog/inventory.rs"]
mod inventory;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog/records.rs"]
mod records;
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "The shared catalog owners have separate bound tests"
)]
#[path = "../src/catalog/report.rs"]
mod report;
#[cfg(unix)]
#[path = "pilot_search/scratch.rs"]
mod scratch;

#[cfg(unix)]
use scratch::Scratch;
#[cfg(unix)]
impl Scratch {
    fn file(&self, name: &str) -> fs::File {
        fs::File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.0.join(name))
            .unwrap()
    }
}

#[cfg(unix)]
use std::{fs, path::PathBuf};
#[cfg(unix)]
use {
    build::{CatalogRecord, FormReviews, FrozenForm, ReviewBudget, ReviewInput, SuiteProblem},
    catalog_fixture::{Fixture, LIMITS, label},
    inventory::{
        Approval, IndependentReview, InventoryBudget, InventoryInput, InventoryLimits, Lineage,
        OriginEvidence, OriginFinding, Predecessor, ReviewAuthority, ReviewRecord,
        prepare_inventory_review,
    },
    nacre_codec::{Encode, Hash, HashContext, h},
    nacre_exam::{
        ObjectKey, ObjectKind,
        offline::{FamilyBudget, FamilyCandidate, FamilyProvenance, InventoryRole},
    },
    nacre_host::publish::StorageAllowance,
    nacre_model::Profile,
    nacre_text::{ARTIFACTS, Tokenizer},
    records::{
        Approved, Evidence, EvidenceRef, Limits, OriginRef, Replay, Roots, Selection,
        TokenizerBinding,
    },
    report::{Observations, ReportInput, ReportedCatalog},
    serde_json::{Value, json},
};

#[cfg(unix)]
const SPEC: &str = "# Disposable private definition\n";
#[cfg(unix)]
const PRIVATE: &[u8] = b"private-approval-fixture-9001";
#[cfg(unix)]
const REVIEW: InventoryBudget = InventoryBudget {
    reconciliation: InventoryLimits {
        rows: usize::MAX,
        content_bytes: usize::MAX,
        evidence_bytes: usize::MAX,
        retained_bytes: usize::MAX,
    },
    catalog: ReviewBudget {
        preparation: LIMITS,
        family: FamilyBudget {
            index_bytes: usize::MAX,
            pair_bytes: usize::MAX,
            workspace_bytes: usize::MAX,
            work: u64::MAX,
        },
    },
    family_disk_bytes: u64::MAX,
    transcript_bytes: u64::MAX,
};

#[cfg(unix)]
fn checked_owner_bounds() {
    use catalog::forms;

    for (field, upper) in [128, 2048, 256, 64, 2048, 4096].into_iter().enumerate() {
        for size in [0, 1, 2, upper - 1, upper, upper + 1] {
            let mut fields = [1; 6];
            fields[field] = size;
            assert_eq!(
                forms::source_wire_len(fields).is_ok(),
                (1..=upper).contains(&size)
            );
        }
    }
    for kind in [
        ObjectKind::Blob,
        ObjectKind::Source,
        ObjectKind::Document,
        ObjectKind::Problem,
        ObjectKind::Shard,
        ObjectKind::Suites,
        ObjectKind::Pool,
    ] {
        let upper = kind.max_bytes();
        for size in [0, 1, 2, upper - 1, upper, upper + 1] {
            assert_eq!(
                forms::checked_wire_len(kind, size).is_ok(),
                (1..=upper).contains(&size)
            );
        }
    }
    for bytes in [0, 1, 2, 16_777_215, 16_777_216, 16_777_217] {
        assert_eq!(
            forms::blob_wire_len(bytes).is_ok(),
            (1..=16_777_216).contains(&bytes)
        );
    }
    for sources in [0, 1, 2, 4095, 4096, 4097] {
        assert_eq!(
            forms::document_wire_len(0, sources, 160).is_ok(),
            (1..=4096).contains(&sources)
        );
    }
    for (kind, min) in [(0, 160), (6, 2048)] {
        for ids in [min - 1, min, min + 1, 2_097_151, 2_097_152, 2_097_153] {
            assert_eq!(
                forms::document_wire_len(kind, 1, ids).is_ok(),
                (min..=2_097_152).contains(&ids)
            );
        }
    }
    for id in [154_879, 154_880, 154_881] {
        assert_eq!(forms::check_ids(&[id]).is_ok(), id < 154_880);
    }
    for bytes in [0, 1, 2, 1_048_575, 1_048_576, 1_048_577] {
        assert_eq!(
            report::document_length(bytes).is_ok(),
            (1..=1_048_576).contains(&bytes)
        );
    }
    for allowance in [11, 12, 13] {
        assert_eq!(
            records::admitted(allowance, 3, 4, "record bytes").ok(),
            allowance.checked_sub(12)
        );
    }
    assert!(records::admitted(usize::MAX, usize::MAX, 2, "record bytes").is_err());
    assert!(genesis::sum([u64::MAX, 1]).is_err());
}

#[cfg(unix)]
fn private(path: PathBuf) -> PathBuf {
    rustix::fs::mkdir(&path, rustix::fs::Mode::RWXU).unwrap();
    path
}

#[cfg(unix)]
fn wire_name(key: ObjectKey) -> String {
    format!("{}-{}", key.kind as u8, definition_fixture::hex_id(key.id))
}

#[cfg(unix)]
fn write_json(path: &Path, data: &Value) {
    fs::write(path, serde_json::to_vec(data).unwrap()).unwrap();
}

#[cfg(unix)]
fn clear_inventory(root: &Path, d3: &Path, tokenizer: &Tokenizer) -> ReportedCatalog {
    let generations = private(root.join("generations"));
    let custodian = private(root.join("custodian"));
    let objects = private(root.join("objects"));
    let fixture = Fixture::new(tokenizer);
    let importer = catalog::Importer::load(d3).unwrap();
    let rows: Vec<_> = fixture
        .records
        .iter()
        .map(|record| {
            let kind = record.kind;
            CatalogRecord {
                id: label(record.index + 1),
                role: InventoryRole::Proposed,
                provenance: FamilyProvenance::Cleared,
                project: None,
                sources: &record.sources,
                document: record.document,
                candidate: Some(
                    record
                        .document
                        .map_or(FamilyCandidate::Behavior { kind }, |document| {
                            FamilyCandidate::Loss { kind, document }
                        }),
                ),
            }
        })
        .collect();
    let origins: Vec<_> = rows
        .iter()
        .map(|row| OriginEvidence {
            role: row.role,
            member: row.id,
            finding: OriginFinding::Human,
            record: PRIVATE,
        })
        .collect();
    let forms = [(
        rows[0].id,
        FrozenForm {
            document: ObjectKey::new(ObjectKind::Document, rows[0].document.unwrap()),
            kind: 0,
        },
    )]
    .into();
    let variants: Vec<_> = rows
        .iter()
        .filter(|row| row.document.is_none())
        .map(|row| {
            [prefixes::Variant {
                id: row.id,
                sources: row.sources,
            }]
        })
        .collect();
    let archives: Vec<_> = fixture
        .records
        .iter()
        .filter_map(|row| row.suite.as_ref())
        .zip(&variants)
        .map(|((problem, evidence), variant)| {
            let wire = problem.encode_to_vec();
            let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
            (key, wire, evidence.recipes(key.id, variant[0]))
        })
        .collect();
    let suites: Vec<_> = archives
        .iter()
        .zip(&variants)
        .map(|((key, wire, recipe), variants)| SuiteProblem {
            review: prefixes::Review {
                problem: *key,
                variants,
                recipes: recipe,
            },
            wire: wire.clone(),
        })
        .collect();
    let input = || ReviewInput {
        preimages: &fixture.objects,
        catalog: &rows,
        other_splits: Vec::new(),
        links: &[],
        forms: Some(FormReviews {
            importer: &importer,
            documents: &forms,
            approved_generators: &[],
        }),
        suites: &suites,
    };
    let inventory = || InventoryInput {
        catalog: input(),
        origins: &origins,
    };
    let lineage = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let review = prepare_inventory_review(
        &inventory(),
        &lineage,
        tokenizer,
        &mut { REVIEW.reconciliation },
        &mut { REVIEW.catalog.preparation },
    )
    .unwrap();
    let frozen = review.manifest();
    let revision = frozen.revision().unwrap();
    let excluded_roster = frozen.roles[6].unwrap();
    let evidence = IndependentReview {
        operator: ReviewRecord {
            principal: [41; 32],
            revision,
            record: PRIVATE,
        },
        custodian: ReviewRecord {
            principal: [42; 32],
            revision,
            record: b"custodian approved this disposable inventory",
        },
        exclusions: excluded_roster,
        residual_relatedness: b"custodian private risk assessment",
    };
    let (operator_reference, custodian_reference) =
        evidence.references(&mut { REVIEW.reconciliation }).unwrap();
    let authority = ReviewAuthority {
        operator: evidence.operator.principal,
        custodian: evidence.custodian.principal,
        operator_reference,
        custodian_reference,
        excluded_roster,
        contributors: &[],
        predecessor: None,
    };
    let approved = Approved {
        revision,
        authority: &authority,
    };
    let evidence_file = |name, bytes: &[u8]| {
        fs::write(custodian.join(name), bytes).unwrap();
        EvidenceRef::new(name, bytes).unwrap()
    };
    let origin = evidence_file("origins", PRIVATE);
    let references: Vec<_> = origins
        .iter()
        .map(|entry| OriginRef {
            role: entry.role,
            member: entry.member,
            finding: entry.finding,
            evidence: origin,
        })
        .collect();
    let selection = Selection {
        manifest: frozen,
        input: input(),
        retained_sources: &[],
        evidence: Evidence {
            origins: &references,
            operator: evidence_file("operator", evidence.operator.record),
            custodian: evidence_file("custodian", evidence.custodian.record),
            residual: evidence_file("residual", evidence.residual_relatedness),
        },
    };
    for (&key, raw) in &fixture.objects {
        fs::write(objects.join(wire_name(key)), raw).unwrap();
    }
    for (key, raw, _) in &archives {
        fs::write(objects.join(wire_name(*key)), raw).unwrap();
    }
    let roots = Roots {
        generations: &generations,
        custodian: &custodian,
        tokenizer_dir: d3,
    };
    let receipt = records::publish(
        &selection,
        TokenizerBinding::bind(d3, tokenizer).unwrap(),
        Replay {
            roots: &roots,
            approved: &approved,
            predecessor: Predecessor::First,
            budget: REVIEW,
        },
        |key| fs::File::open(objects.join(wire_name(key))),
        &mut Limits {
            visits: usize::MAX,
            handles: usize::MAX,
            read: usize::MAX,
            output: usize::MAX,
            retained: usize::MAX,
        },
        StorageAllowance::UNLIMITED,
    )
    .unwrap();
    write_json(
        &root.join("inventory.json"),
        &json!({
            "version": 1,
            "data": {
                "generation": receipt.digest,
                "generation_bytes": receipt.bytes,
                "revision": revision,
                "operator": authority.operator,
                "custodian": authority.custodian,
                "operator_reference": operator_reference,
                "custodian_reference": custodian_reference,
                "excluded_count": excluded_roster.count,
                "excluded_digest": excluded_roster.digest,
                "contributors": [],
                "spec": blake3::hash(SPEC.as_bytes()).as_bytes(),
            }
        }),
    );
    fs::write(root.join("base-spec.md"), SPEC).unwrap();
    let (publication, _) = report::rebuild(
        ReportInput {
            inventory: inventory(),
            lineage: &lineage,
            approval: Approval {
                frozen,
                evidence: &evidence,
                authority: &authority,
            },
            observations: Observations { draws: None },
            spec: SPEC,
        },
        tokenizer,
        &custodian,
        REVIEW,
        &mut { LIMITS },
        &mut { LIMITS },
        std::io::sink(),
    )
    .unwrap();
    publication
}

#[cfg(unix)]
fn network(dir: &Path, publication: &ReportedCatalog) -> (Value, Hash) {
    let raw = private(dir.join("raw"));
    let pins = private(dir.join("pins"));
    let pool = ObjectKey::new(ObjectKind::Pool, publication.built.commitments.pool());
    let suites = ObjectKey::new(ObjectKind::Suites, publication.built.commitments.guards());
    let mut definition = definition_fixture::Fixture::with_catalog(
        Profile::NacreTiny,
        &publication.built.objects[&pool],
        &publication.built.objects[&suites],
    );
    definition.raw.insert(
        definition_fixture::SPEC,
        publication.document.as_bytes().to_vec(),
    );
    let reference = definition.reference(definition_fixture::NETWORK, definition_fixture::TIME);
    let pinned = reference.pins(Profile::NacreTiny);
    for (name, pin) in [
        ("formats.nbe", pinned.formats),
        ("manifest.nbe", pinned.manifest),
        ("state.nbe", pinned.state),
        ("upgrade.nbe", pinned.upgrade),
        ("rules.nbe", pinned.rules),
        ("genesis.nbe", pinned.genesis),
    ] {
        fs::write(pins.join(name), pin.bytes).unwrap();
    }
    for (name, contents) in &definition.raw {
        if !matches!(*name, "pool.nbe" | "suites.nbe") {
            fs::write(raw.join(name), contents).unwrap();
        }
    }
    let documents: Vec<_> = definition_fixture::files()
        .into_iter()
        .map(|file| {
            json!({
                "name": file.name, "version": file.version, "revision": file.revision,
            })
        })
        .collect();
    let descriptor = json!({
        "version": 1,
        "data": {
            "revision": pinned.revision,
            "spec": pinned.spec_name,
            "spec_hash": pinned.spec_hash,
            "network": pinned.network,
            "time_ms": pinned.time_ms,
            "profile": "nacre-tiny",
            "documents": documents,
            "splits": [],
            "calibration": null,
            "expected": [pinned.formats.id, pinned.manifest.id, pinned.state.id, pinned.upgrade.id,
                         pinned.rules.id, pinned.genesis.id],
        }
    });
    write_json(&dir.join("definition.json"), &descriptor);
    (descriptor, pinned.genesis.id)
}

#[cfg(unix)]
fn retained_files(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            files.extend(retained_files(&path));
        } else {
            files.insert(path.clone(), fs::read(path).unwrap());
        }
    }
    files
}

#[cfg(unix)]
fn unix_roundtrip() {
    let scratch = scratch::Scratch::new();
    let base = scratch.0.canonicalize().unwrap();
    let home = private(base.join("home"));
    let config = private(home.join(".nacre"));
    let data = private(base.join("data"));
    let cleared = private(data.join("cleared"));
    let d3 = private(data.join("d3"));
    let objects = private(data.join("objects"));
    let net = private(data.join("network"));
    let args = Arguments::new(&data);

    for command in args.all() {
        syntax(&home, command);
        expect(&home, command, 3, "permission-denied");
    }
    let approvals = config.join("approvals.json");
    write_json(&approvals, &json!({"version": 1, "data": data}));
    rustix::fs::chmod(&approvals, rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR).unwrap();
    expect(&home, &args.build, 3, "missing-data");
    expect(&home, &args.stage, 3, "missing-data");
    expect(&home, &args.check, 3, "missing-data");

    let tokenizer_input = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("set profile 0 tokenizer directory"),
    );
    for artifact in ARTIFACTS {
        fs::copy(tokenizer_input.join(artifact.name), d3.join(artifact.name)).unwrap();
    }
    let tokenizer = Tokenizer::load(&d3).unwrap();
    let publication = clear_inventory(&cleared, &d3, &tokenizer);
    let (definition, genesis) = network(&net, &publication);

    let mut traversal = args.import.clone();
    traversal[3] = "../cleared".into();
    expect(&home, &traversal, 1, "invalid-argument");
    let mut alias = args.import.clone();
    alias[7] = "objects".into();
    expect(&home, &alias, 3, "unverified");
    // A symlink in the approved data root cannot redirect a relative selector.
    rustix::fs::symlink(&cleared, data.join("alias")).unwrap();
    alias = args.import.clone();
    alias[3] = "alias".into();
    expect(&home, &alias, 3, "unverified");

    let approval = cleared.join("inventory.json");
    let contents = fs::read(&approval).unwrap();
    fs::write(&approval, [&contents[..], b"{}"].concat()).unwrap();
    expect(&home, &args.import, 3, "unverified");
    let mut stale: Value = serde_json::from_slice(&contents).unwrap();
    stale["data"]["revision"][0] = json!(0);
    write_json(&approval, &stale);
    expect(&home, &args.import, 3, "unverified");
    assert!(!objects.join("imported").exists());
    fs::write(&approval, &contents).unwrap();

    let generation = fs::read_dir(cleared.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    let private_marker = generation.join("complete");
    let marker = fs::read(&private_marker).unwrap();
    for replacement in [
        marker[..marker.len() - 1].to_vec(),
        [&marker[..], &[0]].concat(),
    ] {
        fs::write(&private_marker, replacement).unwrap();
        expect(&home, &args.import, 3, "unverified");
        assert!(!objects.join("imported").exists());
    }
    fs::write(private_marker, marker).unwrap();

    // Exact profile 0 artifact lengths: short, exact and trailing.
    for artifact in ARTIFACTS {
        let path = d3.join(artifact.name);
        let raw = fs::read(&path).unwrap();
        fs::write(&path, &raw[..raw.len() - 1]).unwrap();
        expect(&home, &args.import, 3, "unverified");
        fs::write(&path, [&raw[..], &[0]].concat()).unwrap();
        expect(&home, &args.import, 3, "unverified");
        fs::write(path, raw).unwrap();
    }

    expect(&home, &args.import, 0, "Exam import checked.\n");
    fs::remove_dir_all(cleared.join("objects")).unwrap();
    let original_d3 = data.join("d3-original");
    fs::rename(&d3, &original_d3).unwrap();
    private(d3.clone());
    for artifact in ARTIFACTS {
        fs::copy(original_d3.join(artifact.name), d3.join(artifact.name)).unwrap();
    }
    expect(&home, &args.build, 3, "unverified");
    fs::remove_dir_all(&d3).unwrap();
    fs::rename(original_d3, &d3).unwrap();
    write_json(&approval, &stale);
    expect(&home, &args.build, 3, "unverified");
    assert!(!objects.join("built").exists());
    fs::write(&approval, contents).unwrap();
    expect(&home, &args.build, 0, "Exam build checked.\n");
    let built = objects.join("built");
    assert_eq!(
        fs::read(built.join("report.md")).unwrap(),
        publication.document.as_bytes()
    );
    let built_inventory = fs::read(built.join("record.json")).unwrap();
    let receipt: Value = serde_json::from_slice(&built_inventory).unwrap();
    let expected: Vec<_> = publication.inventory.iter().map(|item| json!({
        "kind": item.key.kind as u8, "id": item.key.id, "bytes": item.bytes, "parts": item.parts,
    })).collect();
    assert_eq!(receipt["data"]["inventory"], json!(expected));

    let staged = data.join("operator-stages/network");
    let base_spec = cleared.join("base-spec.md");
    let original_spec = fs::read(&base_spec).unwrap();
    fs::write(&base_spec, [&original_spec[..], b"\n"].concat()).unwrap();
    expect(&home, &args.stage, 3, "unverified");
    assert!(!staged.exists());
    fs::write(base_spec, original_spec).unwrap();

    let stale_definition = net.join("definition.json");
    let pins = net.join("pins/genesis.nbe");
    let expected_genesis = fs::read(&pins).unwrap();
    for id in [1u32, u32::from_le_bytes(*b"NT1\0")] {
        let mut fixture_domain = definition.clone();
        let mut wire = expected_genesis.clone();
        wire[2..6].copy_from_slice(&id.to_le_bytes());
        fixture_domain["data"]["network"] = json!(id);
        fixture_domain["data"]["expected"][5] = json!(h(HashContext::Genesis, &wire));
        fs::write(&pins, wire).unwrap();
        write_json(&stale_definition, &fixture_domain);
        expect(&home, &args.stage, 3, "unverified");
        assert!(!staged.exists());
    }
    fs::write(&pins, &expected_genesis).unwrap();
    for count in [15, 17] {
        let mut wrong_count = definition.clone();
        let docs = wrong_count["data"]["documents"].as_array_mut().unwrap();
        docs.resize(count, docs[0].clone());
        write_json(&stale_definition, &wrong_count);
        expect(&home, &args.stage, 3, "unverified");
    }
    write_json(&stale_definition, &definition);
    for wire in [
        expected_genesis[..expected_genesis.len() - 1].to_vec(),
        [&expected_genesis[..], &[0]].concat(),
    ] {
        fs::write(&pins, wire).unwrap();
        expect(&home, &args.stage, 3, "unverified");
        assert!(!staged.exists());
    }
    fs::write(pins, expected_genesis).unwrap();

    let object = publication
        .inventory
        .iter()
        .find(|item| item.key.kind == ObjectKind::Blob)
        .unwrap();
    let wire = built.join("objects").join(wire_name(object.key));
    let original_wire = fs::read(&wire).unwrap();
    fs::write(&wire, &original_wire[..original_wire.len() - 1]).unwrap();
    expect(&home, &args.stage, 3, "unverified");
    assert!(!staged.exists());
    fs::write(&wire, [&original_wire[..], &[0]].concat()).unwrap();
    expect(&home, &args.stage, 3, "unverified");
    assert!(!staged.exists());
    fs::write(&wire, &original_wire).unwrap();

    let pending = private(data.join("operator-stages/.pending-network"));
    fs::write(pending.join("record.json"), b"{").unwrap();
    expect(&home, &args.stage, 0, "Exam stage checked.\n");
    assert!(!pending.exists());
    assert!(!data.join("chain").exists());
    assert!(!data.join("api.sock").exists());
    let accepted = fs::read(staged.join("complete")).unwrap();
    let stage_record = fs::read(staged.join("record.json")).unwrap();
    let stage_receipt: Value = serde_json::from_slice(&stage_record).unwrap();
    assert_eq!(stage_receipt["data"]["genesis"], json!(genesis));
    assert_eq!(stage_receipt["data"]["build"], receipt["data"]);
    for replica in ["first", "second"] {
        let copy = staged.join(replica);
        let bytes = fs::read(copy.join("raw").join(definition_fixture::SPEC)).unwrap();
        assert_eq!(
            h(HashContext::UpgradeSpec, &bytes),
            h(HashContext::UpgradeSpec, publication.document.as_bytes())
        );
        assert!(!copy.join("custodian").exists());
        assert_eq!(
            fs::read(copy.join("objects").join(wire_name(object.key))).unwrap(),
            original_wire
        );
    }

    let intact = retained_files(&staged);
    fs::write(&wire, &original_wire[..original_wire.len() - 1]).unwrap();
    expect(&home, &args.stage, 3, "unverified");
    assert!(retained_files(&staged) == intact);
    fs::write(&wire, &original_wire).unwrap();

    let rules = fs::read_dir(staged.join("first/archive/upgrades"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let saved_rules = fs::read(&rules).unwrap();
    fs::remove_file(&rules).unwrap();
    let identity = staged.join("second/archive/chain/00000000000000000000.nbe");
    let saved_identity = fs::read(&identity).unwrap();
    fs::remove_file(&identity).unwrap();
    let incomplete = retained_files(&staged);
    expect(&home, &args.check, 3, "missing-data");
    assert!(retained_files(&staged) == incomplete);
    expect(&home, &args.stage, 3, "missing-data");
    assert!(retained_files(&staged) == incomplete);
    fs::write(identity, saved_identity).unwrap();
    fs::write(rules, saved_rules).unwrap();
    drop(incomplete);
    expect(&home, &args.stage, 0, "Exam stage checked.\n");
    assert!(retained_files(&staged) == intact);

    let mut changed_pin = definition.clone();
    changed_pin["data"]["revision"][0] = json!(0);
    write_json(&stale_definition, &changed_pin);
    expect(&home, &args.stage, 3, "unverified");
    assert!(retained_files(&staged) == intact);

    for source in [cleared, net, objects, d3] {
        fs::remove_dir_all(source).unwrap();
    }
    let completion = staged.join("complete");
    fs::remove_file(&completion).unwrap();
    expect(&home, &args.check, 3, "missing-data");
    for marker in [
        accepted[..accepted.len() - 1].to_vec(),
        [&accepted[..], &[0]].concat(),
    ] {
        fs::write(&completion, marker).unwrap();
        expect(&home, &args.check, 3, "unverified");
    }
    fs::write(&completion, &accepted).unwrap();
    let retained = staged.join("definition.json");
    let retained_bytes = fs::read(&retained).unwrap();
    write_json(&retained, &changed_pin);
    expect(&home, &args.check, 3, "unverified");
    fs::write(&retained, retained_bytes).unwrap();
    expect(&home, &args.check, 0, "Genesis checked.\n");
    assert!(retained_files(&staged) == intact);
}
