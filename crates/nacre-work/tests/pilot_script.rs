use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_codec::{Encode, Hash, HashContext, Hasher, VarU64, h};
use nacre_edit::{
    DataRef, EditPayload, Error as EditError, Kind, Limits, Op, Origin, Probe, Recipe, Region,
    Span, TrialContext, probe_result_hash, recipe_input_hash,
};
use nacre_model::Config;
use nacre_store::{Manifest, PinnedVersion, Point, Release, Store};
use nacre_work::{
    APPROXIMATE_OPTIMIZER, Error, ReplayMetadata, Result, RunEvidence, ScriptAllowance,
    ScriptObject, ScriptObjectKind as Object, ScriptOrigin as Source, ScriptOutput, ScriptRecord,
    ScriptStep, VerifiedScript, archive_script_recipe, read_run_log, script_log_extent,
    verify_run_log, verify_script_artifact,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-script-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn allowances() -> ScriptAllowance {
    ScriptAllowance {
        log_bytes: u128::MAX,
        storage_bytes: u128::MAX,
        reread_bytes: u128::MAX,
        hash_bytes: u128::MAX,
        opens: u128::MAX,
    }
}

fn key(kind: Object, id: Hash) -> String {
    format!(
        "{kind:?}-{}",
        id.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn save(root: &Path, kind: Object, id: Hash, raw: &[u8]) -> Result<()> {
    fs::write(root.join(key(kind, id)), raw)?;
    Ok(())
}

fn open(root: &Path, kind: Object, id: Hash) -> Result<Option<File>> {
    match File::open(root.join(key(kind, id))) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn object(kind: Object, raw: &[u8], limits: &Limits) -> ScriptObject {
    let id = match kind {
        Object::Payload => h(HashContext::EditPayload, raw),
        Object::Data | Object::Log => recipe_input_hash(raw, limits).unwrap(),
        Object::ProbeResult => probe_result_hash(raw, limits).unwrap(),
        _ => {
            let label = match kind {
                Object::Program => "ScriptProgram",
                Object::Environment => "ScriptEnvironment",
                Object::Result => "ScriptResult",
                _ => unreachable!(),
            };
            let mut h = Hasher::new(HashContext::ApiObject);
            h.update(&VarU64(label.len() as u64).encode_to_vec());
            h.update(label.as_bytes());
            h.update(raw);
            h.finalize()
        }
    };
    ScriptObject {
        id,
        bytes: raw.len() as u64,
        origin: Source::Fixture,
    }
}

fn fixture_pin(root: &Path) -> PinnedVersion {
    let store = Store::open(root.join("model")).unwrap();
    let manifest = Manifest::zero(Config::nacre_tiny()).unwrap();
    let release = Release::new(
        42,
        0,
        [2; 32],
        Point {
            height: 7,
            model: manifest.model_hash(),
        },
    )
    .unwrap();
    store.publish(&release, &manifest, |_| Ok(())).unwrap();
    drop(store);
    Store::open(root.join("model"))
        .unwrap()
        .pin(&release, |_| Ok(()))
        .unwrap()
}

fn run_record(pin: &PinnedVersion, limits: &Limits) -> ScriptRecord {
    let data = [b"a", b"b"].map(|v| object(Object::Data, v, limits));
    let probe = object(Object::ProbeResult, b"p", limits);
    ScriptRecord {
        release: *pin.release(),
        revision: 3,
        origin: Source::Fixture,
        program: object(Object::Program, b"abc", limits),
        environment: object(Object::Environment, b"cpu", limits),
        recipe: Recipe {
            method: "fixture-v1".into(),
            optimizer: "none".into(),
            settings: vec![],
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "fixture-builder".into(),
            },
            probes: vec![Probe {
                name: "loss".into(),
                config: vec![9],
                result_hash: probe.id,
            }],
            data: data
                .iter()
                .map(|r| DataRef {
                    content_hash: r.id,
                    license: "CC0-1.0".into(),
                    locator: Some("example".into()),
                })
                .collect(),
        },
        data: data.into(),
        probes: vec![probe],
        order: vec![
            ScriptStep::Data(0),
            ScriptStep::Probe(0),
            ScriptStep::Data(1),
        ],
    }
}

fn region() -> Region {
    Region {
        tensor_id: 0,
        slot: None,
        axes: vec![Span { lo: 0, hi: 1 }; 2],
    }
}

fn payload(recipe: Recipe, value: f32, limits: &Limits) -> Vec<u8> {
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations: vec![Op::Replace {
            dst: region(),
            values: vec![value.to_bits()],
        }],
        recipe,
    }
    .encode(limits)
    .unwrap()
}

fn complete(root: &Path, record: &ScriptRecord, limits: &Limits) -> ScriptOutput {
    fs::create_dir_all(root).unwrap();
    for (kind, raw) in [
        (Object::Program, b"abc".as_slice()),
        (Object::Environment, b"cpu".as_slice()),
        (Object::Data, b"a"),
        (Object::Data, b"b"),
        (Object::ProbeResult, b"p"),
    ] {
        save(root, kind, object(kind, raw, limits).id, raw).unwrap();
    }
    let recipe = archive_script_recipe(record, limits, &mut allowances(), |id, bytes| {
        save(root, Object::Log, id, bytes)
    })
    .unwrap();
    // The inert script copies its ordered data and observes the probes.
    let mut result_bytes = Vec::new();
    for step in &record.order {
        let (kind, reference) = match *step {
            ScriptStep::Data(i) => (Object::Data, record.data[i as usize]),
            ScriptStep::Probe(i) => (Object::ProbeResult, record.probes[i as usize]),
        };
        let raw = fs::read(root.join(key(kind, reference.id))).unwrap();
        assert_eq!(object(kind, &raw, limits), reference);
        if kind == Object::Data {
            result_bytes.extend_from_slice(&raw);
        }
    }
    let result = object(Object::Result, &result_bytes, limits);
    save(root, Object::Result, result.id, &result_bytes).unwrap();
    let bytes = payload(recipe, 1.0, limits);
    assert_eq!(&bytes[..2], &2u16.to_le_bytes());
    let payload = object(Object::Payload, &bytes, limits);
    save(root, Object::Payload, payload.id, &bytes).unwrap();
    ScriptOutput { result, payload }
}

fn verify(
    root: &Path,
    pin: &PinnedVersion,
    limits: &Limits,
    approved: (&ScriptRecord, ScriptOutput),
    completed: (&ScriptRecord, ScriptOutput),
    budget: &mut ScriptAllowance,
) -> Result<VerifiedScript> {
    verify_script_artifact((pin, 3), approved, completed, limits, budget, |kind, id| {
        open(root, kind, id)
    })
}

fn invalid<T: std::fmt::Debug>(result: Result<T>, field: &'static str) {
    assert!(
        matches!(result, Err(Error::Invalid(s)) if s == field),
        "{result:?}"
    );
}

fn limited<T: std::fmt::Debug>(result: Result<T>, field: &'static str) {
    assert!(
        matches!(result, Err(Error::Limit(s)) if s == field),
        "{result:?}"
    );
}

fn run_agreement(root: &Path, pin: &PinnedVersion, limits: &Limits) {
    let first = run_record(pin, limits);
    let second = run_record(pin, limits);
    let first_root = root.join("first");
    let second_root = root.join("second");
    let a = complete(&first_root, &first, limits);
    let b = complete(&second_root, &second, limits);
    assert_eq!(a, b);
    for (path, record, output) in [(&first_root, &first, a), (&second_root, &second, b)] {
        let receipt = verify(
            path,
            pin,
            limits,
            (&first, a),
            (record, output),
            &mut allowances(),
        )
        .unwrap();
        assert_eq!(receipt.origin(), Source::Fixture);
        assert_eq!(receipt.output(), a);
        let raw = fs::read(path.join(key(Object::Payload, output.payload.id))).unwrap();
        let actual = EditPayload::decode(&raw, limits).unwrap();
        assert_eq!(
            actual.recipe.encode(limits).unwrap(),
            first.recipe.encode(limits).unwrap()
        );
        assert_eq!(
            actual.recipe.encode(limits).unwrap()[..2],
            1u16.to_le_bytes()
        );
        assert_eq!(actual.id(limits).unwrap(), a.payload.id);
        nacre_work::replay_edit_footprint(
            pin,
            TrialContext {
                anchor: *pin.release(),
                rules: [5; 32],
                start: 8,
                trial: 0,
                first_inclusion: 15,
                last_inclusion: 15,
            },
            &raw,
            4,
            limits,
        )
        .unwrap();
    }
    invalid(
        verify_script_artifact(
            (pin, 4),
            (&first, a),
            (&second, b),
            limits,
            &mut allowances(),
            |_, _| -> Result<Option<File>> { panic!("opened object for stale run") },
        ),
        "script revision",
    );
    type Change = fn(&mut ScriptRecord);
    let changes: [(&str, Change); 13] = [
        ("script revision", |r| r.revision += 1),
        ("script release", |r| r.release.block_id[0] ^= 1),
        ("script builder", |r| {
            r.recipe.contributor = Origin::Script {
                builder_id: "other".into(),
            }
        }),
        ("script program", |r| r.program.id[0] ^= 1),
        ("script environment", |r| r.environment.id[0] ^= 1),
        ("script seed", |r| r.recipe.seed[0] = 9),
        ("script method", |r| r.recipe.method.push('2')),
        ("script optimizer settings", |r| r.recipe.settings.push(1)),
        ("script probes", |r| r.recipe.probes[0].config.push(1)),
        ("script data inventory", |r| {
            r.recipe.data[0].license = "other-license".into()
        }),
        ("script data inventory", |r| {
            r.recipe.data.swap(0, 1);
            r.data.swap(0, 1);
        }),
        ("script execution order", |r| r.order.swap(0, 1)),
        ("script model use", |r| r.origin = Source::ModelAssisted),
    ];
    for (error, change) in changes {
        let mut observed = second.clone();
        change(&mut observed);
        invalid(
            verify_script_artifact(
                (pin, 3),
                (&first, a),
                (&observed, b),
                limits,
                &mut allowances(),
                |_, _| -> Result<Option<File>> { panic!("opened object before binding checks") },
            ),
            error,
        );
    }
    for (expected, modify) in [
        ("script private metadata", Source::PrivateMetadata),
        ("script unverified origin", Source::Unverified),
    ] {
        let mut observed = second.clone();
        observed.origin = modify;
        invalid(
            verify(
                &second_root,
                pin,
                limits,
                (&first, a),
                (&observed, b),
                &mut allowances(),
            ),
            expected,
        );
    }
    let mut contaminated = first.clone();
    contaminated.origin = Source::Reviewed;
    assert!(!matches!(a.result.origin, Source::Reviewed));
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&contaminated, a),
            (&contaminated, a),
            &mut allowances(),
        ),
        "script fixture input",
    );
    let mut assisted = first.clone();
    assisted.recipe.contributor = Origin::Model {
        model_id: "inert".into(),
        requests: vec!["1".into()],
    };
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&assisted, a),
            (&assisted, a),
            &mut allowances(),
        ),
        "script model use",
    );
    for (kind, reference) in [
        (Object::Program, first.program),
        (Object::Environment, first.environment),
        (Object::Data, first.data[1]),
        (Object::ProbeResult, first.probes[0]),
        (Object::Result, a.result),
        (Object::Payload, a.payload),
    ] {
        let path = first_root.join(key(kind, reference.id));
        let raw = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        invalid(
            verify(
                &first_root,
                pin,
                limits,
                (&first, a),
                (&first, a),
                &mut allowances(),
            ),
            "missing script object",
        );
        fs::write(&path, raw).unwrap();
    }
    let mut output = a;
    output.result.id[0] ^= 1;
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&first, a),
            (&first, output),
            &mut allowances(),
        ),
        "script intended result",
    );
    output = a;
    output.payload.id[0] ^= 1;
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&first, a),
            (&first, output),
            &mut allowances(),
        ),
        "script intended payload",
    );
    for (kind, reference, altered) in [
        (
            Object::Payload,
            a.payload,
            payload(first.recipe.clone(), 2.0, limits),
        ),
        (Object::Environment, first.environment, b"gpu".to_vec()),
        (Object::Result, a.result, b"ba".to_vec()),
    ] {
        let path = first_root.join(key(kind, reference.id));
        let raw = fs::read(&path).unwrap();
        fs::write(&path, altered).unwrap();
        invalid(
            verify(
                &first_root,
                pin,
                limits,
                (&first, a),
                (&first, a),
                &mut allowances(),
            ),
            "script object digest",
        );
        fs::write(&path, raw).unwrap();
    }

    let mut wrong = first.recipe.clone();
    wrong.seed[0] = 1;
    let wrong = payload(wrong, 1.0, limits);
    output.payload = object(Object::Payload, &wrong, limits);
    output.result = a.result;
    save(&first_root, Object::Payload, output.payload.id, &wrong).unwrap();
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&first, output),
            (&first, output),
            &mut allowances(),
        ),
        "script payload recipe",
    );

    let mut replay = first.clone();
    replay.recipe.optimizer = APPROXIMATE_OPTIMIZER.into();
    replay.recipe.settings = ReplayMetadata {
        region: region(),
        seed: [7; 32],
        steps: 1,
        learning_rate: 0.25,
        limits: nacre_work::Limits {
            region_cells: 1,
            graph_nodes: 1,
            graph_elements: 1,
        },
        objective_settings: vec![],
    }
    .encode_settings()
    .unwrap();
    invalid(
        archive_script_recipe(&replay, limits, &mut allowances(), |_, _| Ok(())),
        "script seed",
    );
    replay.recipe.seed = [7; 32];
    assert_eq!(
        archive_script_recipe(&replay, limits, &mut allowances(), |_, _| Ok(())).unwrap(),
        replay.recipe
    );

    let data = first_root.join(key(Object::Data, first.data[0].id));
    fs::write(&data, b"ab").unwrap();
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&first, a),
            (&first, a),
            &mut allowances(),
        ),
        "trailing script object bytes",
    );
    fs::write(&data, []).unwrap();
    invalid(
        verify(
            &first_root,
            pin,
            limits,
            (&first, a),
            (&first, a),
            &mut allowances(),
        ),
        "short script object",
    );
}

fn with_data(run: &mut ScriptRecord, count: usize) {
    let object = object(Object::Data, b"a", &Limits::default());
    let data = DataRef {
        content_hash: object.id,
        license: "CC0-1.0".into(),
        locator: None,
    };
    run.data = vec![object; count];
    run.recipe.data = vec![data; count];
    reset_order(run);
}

fn with_probes(run: &mut ScriptRecord, count: usize) {
    let object = object(Object::ProbeResult, b"p", &Limits::default());
    let probe = Probe {
        name: "loss".into(),
        config: vec![],
        result_hash: object.id,
    };
    run.probes = vec![object; count];
    run.recipe.probes = vec![probe; count];
    reset_order(run);
}

fn reset_order(run: &mut ScriptRecord) {
    run.order = (0..run.data.len() as u64)
        .map(ScriptStep::Data)
        .chain((0..run.probes.len() as u64).map(ScriptStep::Probe))
        .collect();
}

fn text_of_size(bytes: usize) -> String {
    format!("é{}", "a".repeat(bytes - 2))
}

type Shape = fn(&mut ScriptRecord, usize);

fn recipe_limits(pin: &PinnedVersion) {
    let limits = Limits::production();
    let shapes: [(usize, &str, Shape); 7] = [
        (limits.recipe_bytes as usize, "encoded bytes", |r, len| {
            // Four configs and settings can reach RecipeBytes without
            // exceeding any individual field. Length-prefix widths are
            // stable at the three requested sizes.
            with_probes(r, 13);
            for p in &mut r.recipe.probes {
                p.config.resize(4000, 3);
            }
            r.recipe.settings.resize(12_000, 4);
            let roomy = Limits {
                recipe_bytes: 262_144,
                ..Limits::production()
            };
            let current = r.recipe.encode(&roomy).unwrap().len();
            r.recipe.settings.resize(12_000 + len - current, 4);
            assert_eq!(r.recipe.encode(&roomy).unwrap().len(), len);
        }),
        (limits.probes as usize, "count", with_probes),
        (limits.data as usize, "count", with_data),
        (limits.text_bytes as usize, "string bytes", |r, n| {
            r.recipe.method = "m".repeat(n)
        }),
        (limits.locator_bytes as usize, "string bytes", |r, n| {
            r.recipe.data[0].locator = Some(text_of_size(n))
        }),
        (limits.config_bytes as usize, "count", |r, n| {
            r.recipe.probes[0].config.resize(n, 5)
        }),
        (limits.settings_bytes as usize, "count", |r, n| {
            r.recipe.settings.resize(n, 6)
        }),
    ];
    for (limit, typed_error, shape) in shapes {
        for size in [limit - 1, limit, limit + 1] {
            let mut r = run_record(pin, &limits);
            shape(&mut r, size);
            let mut archive = Archive::default();
            let recipe = archive.make(&r, &limits, &mut allowances());
            if size <= limit {
                let recipe = recipe.unwrap();
                assert_eq!(recipe, r.recipe);
                assert!(archive.records.is_empty());
                let image = recipe.encode(&limits).unwrap();
                assert_eq!(Recipe::decode(&image, &limits).unwrap(), recipe);
            } else {
                assert!(
                    matches!(r.recipe.encode(&limits), Err(EditError::Limit(s)) if s == typed_error)
                );
                if r.recipe.method.len() as u128 > limits.text_bytes {
                    invalid(recipe, "public run metadata");
                    assert!(archive.records.is_empty());
                } else {
                    archive.assert_log(&r, &limits, &recipe.unwrap());
                }
            }
        }
    }
    let mut r = run_record(pin, &limits);
    for (_, recipe) in [("empty", String::new()), ("non-NFC", "e\u{301}".into())] {
        r.recipe.method.clone_from(&recipe);
        assert!(archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())).is_err());
        r.recipe
            .settings
            .resize(limits.settings_bytes as usize + 1, 0);
        assert!(archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())).is_err());
    }
    r = run_record(pin, &limits);
    r.recipe.contributor = Origin::Script {
        builder_id: text_of_size(limits.text_bytes as usize + 1),
    };
    limited(
        archive_script_recipe(&r, &limits, &mut allowances(), |_, _| {
            panic!("unrepresentable header")
        }),
        "recipe text bytes",
    );
    r = run_record(pin, &limits);
    r.recipe
        .settings
        .resize(limits.settings_bytes as usize + 1, 0);
    for settings_bytes in [31, 32, 33] {
        let digest_limits = Limits {
            settings_bytes,
            ..limits
        };
        let mut archive = Archive::default();
        let result = archive.make(&r, &digest_limits, &mut allowances());
        if settings_bytes < 32 {
            limited(result, "recipe settings bytes");
            assert!(archive.records.is_empty());
        } else {
            archive.assert_log(&r, &digest_limits, &result.unwrap());
        }
    }
    for config_bytes in [31, 32, 33] {
        let digest_limits = Limits {
            config_bytes,
            ..limits
        };
        let mut archive = Archive::default();
        let result = archive.make(&r, &digest_limits, &mut allowances());
        if config_bytes < 32 {
            assert!(matches!(
                result,
                Err(Error::Edit(EditError::Limit("count")))
            ));
            assert!(archive.records.is_empty());
        } else {
            archive.assert_log(&r, &digest_limits, &result.unwrap());
        }
    }

    r = run_record(pin, &limits);
    r.recipe.probes.clear();
    invalid(
        archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())),
        "script reference inventory",
    );
    r.probes.clear();
    r.recipe.data.clear();
    invalid(
        archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())),
        "script reference inventory",
    );
    r.data.clear();
    invalid(
        archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())),
        "script execution order",
    );
    r.order.clear();
    assert_eq!(
        archive_script_recipe(&r, &limits, &mut allowances(), |_, _| Ok(())).unwrap(),
        r.recipe
    );

    for size in [limits.ref_bytes - 1, limits.ref_bytes, limits.ref_bytes + 1] {
        let mut r = run_record(pin, &limits);
        r.probes[0].bytes = u64::try_from(size).unwrap();
        let admitted = archive_script_recipe(&r, &limits, &mut allowances(), |_, _| panic!());
        if size > limits.ref_bytes {
            limited(admitted, "recipe reference bytes");
        } else {
            assert_eq!(admitted.unwrap(), r.recipe);
        }
    }
}

#[derive(Default)]
struct Archive {
    records: BTreeMap<Hash, Vec<u8>>,
    emissions: Vec<(Hash, usize)>,
}

impl Archive {
    fn make(
        &mut self,
        r: &ScriptRecord,
        limits: &Limits,
        budget: &mut ScriptAllowance,
    ) -> Result<Recipe> {
        archive_script_recipe(r, limits, budget, |id, bytes| {
            self.emissions.push((id, bytes.len()));
            self.records.insert(id, bytes.to_vec());
            Ok(())
        })
    }

    fn assert_log(&self, r: &ScriptRecord, limits: &Limits, recipe: &Recipe) {
        assert_eq!(recipe.method, "log/nacre-run-v1");
        assert_eq!(recipe.settings.len(), 32);
        assert_eq!(recipe.probes.len(), r.probes.len().min(1));
        assert_eq!(recipe.data.len(), r.data.len().min(1));
        if let Some((short, full)) = recipe.probes.first().zip(r.recipe.probes.first()) {
            assert_eq!(short.name, full.name);
            assert_eq!(short.result_hash, full.result_hash);
            assert_eq!(short.config, metadata_digest(&full.config));
        }
        if let Some((short, full)) = recipe.data.first().zip(r.recipe.data.first()) {
            assert_eq!(short.content_hash, full.content_hash);
            assert_eq!(short.license, full.license);
            assert_eq!(short.locator, None);
        }
        let root = recipe.settings.as_slice().try_into().unwrap();
        assert_eq!(
            recipe_input_hash(&self.records[&root], limits).unwrap(),
            root
        );
        let fetch = |id| Ok(self.records[&id].clone());
        let mut bytes = Vec::new();
        let expected = expected_log(r);
        read_run_log(root, limits, expected.len() as u64, fetch, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        let Origin::Script { builder_id } = &r.recipe.contributor else {
            panic!()
        };
        let mut opened = Vec::new();
        verify_run_log(
            recipe,
            &r.recipe,
            RunEvidence::Script { builder_id },
            limits,
            expected.len() as u64,
            |id| {
                opened.push((id, self.records[&id].len()));
                fetch(id)
            },
        )
        .unwrap();
        opened.sort_unstable();
        let mut emitted = self.emissions.clone();
        emitted.sort_unstable();
        assert_eq!(opened, emitted);
        let total: usize = emitted.iter().map(|(_, size)| size).sum();
        assert_eq!(
            script_log_extent(bytes.len() as u128, limits).unwrap(),
            (total as u128, emitted.len() as u128)
        );
    }
}

struct Short<R>(R);

impl<R: Read> Read for Short<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(23);
        self.0.read(&mut out[..n])
    }
}

fn metadata_digest(raw: &[u8]) -> Hash {
    let mut framed = vec![1, 0];
    VarU64(raw.len() as u64).encode(&mut framed);
    framed.extend(raw);
    h(HashContext::RecipeInput, &framed)
}

/// Encode the expected public records independently of the importer.
fn expected_log(r: &ScriptRecord) -> Vec<u8> {
    fn text(out: &mut Vec<u8>, value: &str) {
        VarU64(value.len() as u64).encode(out);
        out.extend_from_slice(value.as_bytes());
    }
    let recipe = &r.recipe;
    let Origin::Script { builder_id } = &recipe.contributor else {
        panic!()
    };
    let mut bytes = vec![1, 0];
    text(&mut bytes, &recipe.method);
    text(&mut bytes, &recipe.optimizer);
    recipe.seed.encode(&mut bytes);
    metadata_digest(&recipe.settings).encode(&mut bytes);
    VarU64(recipe.probes.len() as u64).encode(&mut bytes);
    for probe in &recipe.probes {
        text(&mut bytes, &probe.name);
        metadata_digest(&probe.config).encode(&mut bytes);
        probe.result_hash.encode(&mut bytes);
    }
    VarU64(recipe.data.len() as u64).encode(&mut bytes);
    for data in &recipe.data {
        data.content_hash.encode(&mut bytes);
        text(&mut bytes, &data.license);
    }
    bytes.push(0);
    text(&mut bytes, builder_id);
    bytes
}

fn reference_limits(root: &Path, pin: &PinnedVersion) {
    let limits = Limits {
        ref_bytes: 68,
        ..Limits::default()
    };
    for kind in [Object::Data, Object::ProbeResult] {
        for size in [67, 68, 69] {
            let raw = vec![6; size];
            let mut r = run_record(pin, &limits);
            let roomy = Limits {
                ref_bytes: 69,
                ..limits
            };
            let reference = object(kind, &raw, &roomy);
            match kind {
                Object::Data => {
                    r.data[0] = reference;
                    r.recipe.data[0].content_hash = reference.id;
                }
                Object::ProbeResult => {
                    r.probes[0] = reference;
                    r.recipe.probes[0].result_hash = reference.id;
                }
                _ => unreachable!(),
            }
            if size > 68 {
                limited(
                    archive_script_recipe(&r, &limits, &mut allowances(), |_, _| panic!()),
                    "recipe reference bytes",
                );
                continue;
            }
            let path = root.join(format!("ref-{kind:?}-{size}"));
            fs::create_dir(&path).unwrap();
            save(&path, kind, reference.id, &raw).unwrap();
            let output = complete(&path, &r, &limits);
            verify(
                &path,
                pin,
                &limits,
                (&r, output),
                (&r, output),
                &mut allowances(),
            )
            .unwrap();
        }
    }
}

fn log_boundaries(pin: &PinnedVersion) {
    for reference in [67, 68, 69] {
        let limits = Limits {
            ref_bytes: reference,
            settings_bytes: 32,
            ..Limits::default()
        };
        let mut r = run_record(pin, &limits);
        r.recipe.settings = vec![7; 33];
        let mut archive = Archive::default();
        let result = archive.make(&r, &limits, &mut allowances());
        if reference == 67 {
            limited(result, "run log index record");
            assert!(archive.records.is_empty());
        } else {
            archive.assert_log(&r, &limits, &result.unwrap());
        }
    }
}

type AllowanceField = fn(&mut ScriptAllowance) -> &mut u128;

fn archive_and_budgets(root: &Path, pin: &PinnedVersion) {
    let limits = Limits {
        ref_bytes: 68,
        settings_bytes: 32,
        ..Limits::default()
    };
    let mut r = run_record(pin, &limits);
    r.recipe.settings = (0..310).map(|i| (i % 251) as u8).collect();
    let mut archive = Archive::default();
    let recipe = archive.make(&r, &limits, &mut allowances()).unwrap();
    archive.assert_log(&r, &limits, &recipe);
    let extent = expected_log(&r).len() as u128;
    let storage: u128 = archive.emissions.iter().map(|(_, n)| *n as u128).sum();
    let metadata_bytes = (r.recipe.settings.len() + r.recipe.probes[0].config.len()) as u128;
    let archive_fields: [(&str, u128, AllowanceField); 3] = [
        ("script log bytes", extent, |b| &mut b.log_bytes),
        ("script storage bytes", storage, |b| &mut b.storage_bytes),
        ("script hash bytes", storage + metadata_bytes, |b| {
            &mut b.hash_bytes
        }),
    ];
    for (label, demand, budget_field) in archive_fields {
        for available in [demand - 1, demand, demand + 1] {
            let mut attempt = Archive::default();
            let mut limit = allowances();
            *budget_field(&mut limit) = available;
            let result = attempt.make(&r, &limits, &mut limit);
            if available < demand {
                limited(result, label);
                assert!(attempt.emissions.is_empty());
                assert_eq!(*budget_field(&mut limit), available);
            } else {
                assert_eq!(result.unwrap(), recipe);
                assert_eq!(attempt.emissions, archive.emissions);
                assert_eq!(*budget_field(&mut limit), available - demand);
            }
        }
        let mut limit = allowances();
        *budget_field(&mut limit) = 2 * demand;
        for _ in 0..2 {
            assert_eq!(
                Archive::default().make(&r, &limits, &mut limit).unwrap(),
                recipe
            );
        }
        limited(Archive::default().make(&r, &limits, &mut limit), label);
    }

    let staged = Scratch::new();
    let mut reached = Vec::new();
    let mut fail_budget = allowances();
    let failed = archive_script_recipe(&r, &limits, &mut fail_budget, |id, bytes| {
        reached.push(bytes.len() as u128);
        if reached.len() == 2 {
            return Err(io::Error::other("fixture archive write failure").into());
        }
        save(&staged.0, Object::Log, id, bytes)
    });
    assert!(
        matches!(failed, Err(Error::Io(e)) if e.to_string() == "fixture archive write failure")
    );
    assert_eq!(fs::read_dir(&staged.0).unwrap().count(), 1);
    let staged_path = staged.0.clone();
    drop(staged);
    assert!(!staged_path.exists());
    assert_eq!(
        allowances().storage_bytes - fail_budget.storage_bytes,
        reached.iter().sum::<u128>()
    );
    assert_eq!(
        allowances().hash_bytes - fail_budget.hash_bytes,
        metadata_bytes + reached.iter().sum::<u128>()
    );
    assert_eq!(
        Archive::default()
            .make(&r, &limits, &mut allowances())
            .unwrap(),
        recipe
    );

    let path = root.join("indexed");
    let output = complete(&path, &r, &limits);
    let reopen = |budget: &mut ScriptAllowance| {
        verify_script_artifact(
            (pin, 3),
            (&r, output),
            (&r, output),
            &limits,
            budget,
            |kind, id| Ok(open(&path, kind, id)?.map(Short)),
        )
    };
    let receipt = reopen(&mut allowances()).unwrap();
    let direct = [r.program, r.environment, output.result, output.payload]
        .into_iter()
        .chain(r.data.iter().chain(&r.probes).copied());
    let mut opened = archive.emissions.len() as u128;
    let mut reread = storage;
    for o in direct {
        opened += 1;
        reread += o.bytes as u128;
    }
    let mut old_budget = ScriptAllowance {
        hash_bytes: reread + 2 * metadata_bytes,
        ..allowances()
    };
    limited(reopen(&mut old_budget), "script hash bytes");
    let reopen_fields: [(&str, u128, AllowanceField); 3] = [
        ("script reread bytes", reread + opened, |b| {
            &mut b.reread_bytes
        }),
        (
            "script hash bytes",
            reread + storage + 2 * metadata_bytes,
            |b| &mut b.hash_bytes,
        ),
        ("script object opens", opened, |b| &mut b.opens),
    ];
    for (label, demand, budget_field) in reopen_fields {
        for available in [demand - 1, demand, demand + 1] {
            let mut limit = allowances();
            *budget_field(&mut limit) = available;
            let result = reopen(&mut limit);
            if available < demand {
                limited(result, label);
            } else {
                assert_eq!(result.unwrap(), receipt);
                assert_eq!(*budget_field(&mut limit), available - demand);
            }
        }
        let mut limit = allowances();
        *budget_field(&mut limit) = demand * 2;
        for _ in 0..2 {
            assert_eq!(reopen(&mut limit).unwrap(), receipt);
        }
        limited(reopen(&mut limit), label);
    }

    let (&leaf, raw) = archive.records.iter().find(|(_, raw)| raw[2] == 0).unwrap();
    let file = path.join(key(Object::Log, leaf));
    fs::remove_file(&file).unwrap();
    invalid(reopen(&mut allowances()), "missing script log record");
    fs::write(&file, &raw[..raw.len() - 1]).unwrap();
    assert!(
        matches!(reopen(&mut allowances()), Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
    let mut corrupt = raw.clone();
    corrupt[3] ^= 1;
    fs::write(&file, corrupt).unwrap();
    invalid(reopen(&mut allowances()), "run log index digest or depth");
    fs::write(&file, raw).unwrap();
    let root_id = recipe.settings.as_slice().try_into().unwrap();
    let index = path.join(key(Object::Log, root_id));
    let root_bytes = fs::read(&index).unwrap();
    assert_eq!(root_bytes[2], 1);
    let mut altered = root_bytes.clone();
    altered[4] ^= 1;
    fs::write(&index, altered).unwrap();
    invalid(reopen(&mut allowances()), "run log index digest or depth");
    fs::write(&index, root_bytes).unwrap();
    assert_eq!(reopen(&mut allowances()).unwrap(), receipt);

    let before = recipe.settings;
    with_probes(&mut r, 4);
    for (label, demand, budget_field) in archive_fields {
        let mut small = allowances();
        *budget_field(&mut small) = demand;
        limited(Archive::default().make(&r, &limits, &mut small), label);
    }
    let mut larger = Archive::default();
    let new = larger.make(&r, &limits, &mut allowances()).unwrap();
    assert_ne!(before, new.settings);
    larger.assert_log(&r, &limits, &new);
    let bigger = root.join("larger");
    let output = complete(&bigger, &r, &limits);
    for (label, demand, budget_field) in reopen_fields {
        let mut small = allowances();
        *budget_field(&mut small) = demand;
        limited(
            verify(
                &bigger,
                pin,
                &limits,
                (&r, output),
                (&r, output),
                &mut small,
            ),
            label,
        );
    }
    verify(
        &bigger,
        pin,
        &limits,
        (&r, output),
        (&r, output),
        &mut allowances(),
    )
    .unwrap();
}

#[test]
fn pilot_recipe_script_reopen() {
    let root = Scratch::new();
    let pin = fixture_pin(&root.0);
    run_agreement(&root.0, &pin, &Limits::production());
    recipe_limits(&pin);
    reference_limits(&root.0, &pin);
    log_boundaries(&pin);
    archive_and_budgets(&root.0, &pin);
}

#[test]
fn indexed_script_log_omits_private_inputs() {
    let root = Scratch::new();
    let pin = fixture_pin(&root.0);
    let limits = Limits {
        ref_bytes: 68,
        settings_bytes: 32,
        ..Limits::default()
    };
    let mut run = run_record(&pin, &limits);
    let locator = "private://fixture/data-location";
    let settings = b"private fixture settings beyond the inline limit";
    let config = b"private fixture probe configuration";
    let data = b"private fixture input bytes";
    run.recipe.data[0].locator = Some(locator.to_owned());
    run.recipe.settings = settings.to_vec();
    run.recipe.probes[0].config = config.to_vec();
    run.data[0] = object(Object::Data, data, &limits);
    run.recipe.data[0].content_hash = run.data[0].id;

    let mut archive = Archive::default();
    let recipe = archive.make(&run, &limits, &mut allowances()).unwrap();
    archive.assert_log(&run, &limits, &recipe);
    let mut records = Vec::new();
    read_run_log(
        recipe.settings.as_slice().try_into().unwrap(),
        &limits,
        expected_log(&run).len() as u64,
        |id| Ok(archive.records[&id].clone()),
        &mut records,
    )
    .unwrap();
    for bytes in [records, recipe.encode(&limits).unwrap()] {
        for private in [locator.as_bytes(), settings.as_slice(), config, data] {
            assert!(!bytes.windows(private.len()).any(|window| window == private));
        }
    }
}
