use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, VarU64, h};
use nacre_edit::{
    DataRef, EditPayload, Error as EditError, Kind, Limits, Op, Origin, Probe, Recipe, Region,
    Span, probe_result_hash, recipe_input_hash,
};
use nacre_work::{
    Error, Result, RunEvidence, commit_run_log, read_run_log, script_log_extent, verify_run_log,
};

use nacre_work::model::{
    Allowance, Artifact, Attempt, Binding, Evidence, Job, Metadata, Object, ObjectRef, Outcome,
    Record, VerifiedModel, archive_model_recipe, verify_model_artifact,
};

const JOB: Job = Job {
    id: [1; 32],
    principal: [2; 32],
    grant: [3; 32],
    network: 42,
    fork: 7,
};
const APPROVED: Binding<'static> = Binding {
    job: JOB,
    model_id: "fixture-model",
    endpoint: "https://provider.invalid/in-process",
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-lineage-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn key(&self, object: Object, id: Hash) -> PathBuf {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        self.0.join(format!("{object:?}-{hex}"))
    }

    fn write(&self, object: Object, id: Hash, body: &[u8]) -> Result<()> {
        fs::write(self.key(object, id), body)?;
        Ok(())
    }

    fn reopen(&self, object: Object, id: Hash) -> Result<Option<Short<File>>> {
        match File::open(self.key(object, id)) {
            Ok(file) => Ok(Some(Short(file))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Short<R>(R);

impl<R: Read> Read for Short<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = 23.min(out.len());
        self.0.read(&mut out[..n])
    }
}

/// Inert responses and metering-free checked evidence, with a separate
/// journal copy of every attempt. No production transport is linked.
struct Fixture {
    recipe: Recipe,
    data: Vec<u64>,
    probes: Vec<u64>,
}

impl Fixture {
    fn new(ids: &[String], limits: &Limits) -> Self {
        let mut fixture = Self {
            recipe: Recipe {
                method: "fixture-v1".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Model {
                    model_id: APPROVED.model_id.into(),
                    requests: ids.to_vec(),
                },
                probes: vec![],
                data: vec![],
            },
            data: vec![],
            probes: vec![],
        };
        fixture.with_data(2, limits);
        fixture.with_probes(2, limits);
        fixture
    }

    fn evidence(ids: &[String]) -> Vec<Attempt<'_>> {
        ids.iter()
            .enumerate()
            .map(|(i, id)| Attempt {
                job: JOB,
                number: i as u64 + 1,
                retry_of: (i == 1).then_some(1),
                request: [7; 32],
                request_id: Some(id),
                response: Some(h(HashContext::ApiObject, id.as_bytes())),
                outcome: if i == 0 && ids.len() > 1 {
                    Outcome::ProviderFailed
                } else {
                    Outcome::Completed
                },
            })
            .collect()
    }

    fn record<'a>(&'a self, receipt: &'a [Attempt<'a>], ledger: &'a [Attempt<'a>]) -> Record<'a> {
        Record {
            approved: APPROVED,
            receipt: Evidence {
                binding: APPROVED,
                attempts: receipt,
                metadata: Metadata::Fixture,
            },
            ledger: Evidence {
                binding: APPROVED,
                attempts: ledger,
                metadata: Metadata::Fixture,
            },
            recipe: &self.recipe,
            metadata: Metadata::Fixture,
            data_bytes: &self.data,
            probe_bytes: &self.probes,
        }
    }

    fn with_data(&mut self, n: usize, limits: &Limits) {
        self.recipe.data = vec![
            DataRef {
                content_hash: recipe_input_hash(b"input", limits).unwrap(),
                license: "CC0-1.0".into(),
                locator: Some("example".into()),
            };
            n
        ];
        self.data = vec![5; n];
    }

    fn with_probes(&mut self, n: usize, limits: &Limits) {
        self.recipe.probes = vec![
            Probe {
                name: "loss".into(),
                config: vec![9],
                result_hash: probe_result_hash(b"probe", limits).unwrap(),
            };
            n
        ];
        self.probes = vec![5; n];
    }
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("fixture-request-{i}")).collect()
}

fn allowance() -> Allowance {
    Allowance {
        records: u128::MAX,
        recipe_bytes: u128::MAX,
        storage_bytes: u128::MAX,
        reread_bytes: u128::MAX,
        hash_bytes: u128::MAX,
        opens: u128::MAX,
    }
}

fn invalid<T: std::fmt::Debug>(result: Result<T>, label: &'static str) {
    assert!(
        matches!(result, Err(Error::Invalid(s)) if s == label),
        "{result:?}"
    );
}

fn limited<T: std::fmt::Debug>(result: Result<T>, label: &'static str) {
    assert!(
        matches!(result, Err(Error::Limit(s)) if s == label),
        "{result:?}"
    );
}

fn payload(recipe: Recipe, value: f32, limits: &Limits) -> Vec<u8> {
    EditPayload {
        kind: Kind::Replace,
        rebase: false,
        operations: vec![Op::Replace {
            dst: Region {
                tensor_id: 0,
                slot: None,
                axes: vec![Span { lo: 0, hi: 1 }; 2],
            },
            values: vec![value.to_bits()],
        }],
        recipe,
    }
    .encode(limits)
    .unwrap()
}

fn artifact(attempt: Attempt<'_>, bytes: &[u8]) -> Artifact<'static> {
    Artifact {
        binding: APPROVED,
        attempt: attempt.number,
        response: attempt.response.unwrap(),
        payload: ObjectRef {
            id: h(HashContext::EditPayload, bytes),
            bytes: bytes.len() as u64,
        },
    }
}

#[derive(Default)]
struct Archive {
    objects: BTreeMap<Hash, Vec<u8>>,
    emissions: Vec<usize>,
}

impl Archive {
    fn make(
        &mut self,
        record: &Record<'_>,
        limits: &Limits,
        budget: &mut Allowance,
    ) -> Result<Recipe> {
        archive_model_recipe(record, limits, budget, |id, bytes| {
            self.objects.insert(id, bytes.to_vec());
            self.emissions.push(bytes.len());
            Ok(())
        })
    }

    fn check(&self, original: &Recipe, projected: &Recipe, limits: &Limits) -> Vec<Hash> {
        assert_eq!(projected.method, "log/nacre-run-v1");
        assert_eq!(projected.settings.len(), 32);
        assert_eq!(projected.seed, original.seed);
        assert_eq!(projected.optimizer, original.optimizer);
        assert_eq!(projected.probes.len(), original.probes.len().min(1));
        assert_eq!(projected.data.len(), original.data.len().min(1));
        if let Some((a, b)) = projected.probes.first().zip(original.probes.first()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.result_hash, b.result_hash);
            assert_eq!(a.config, metadata_digest(&b.config));
        }
        if let Some((a, b)) = projected.data.first().zip(original.data.first()) {
            assert_eq!(a.content_hash, b.content_hash);
            assert_eq!(a.license, b.license);
            assert_eq!(a.locator, None);
        }
        let Origin::Model { model_id, requests } = &original.contributor else {
            panic!()
        };
        assert_eq!(
            projected.contributor,
            Origin::Model {
                model_id: model_id.clone(),
                requests: requests[..1].to_vec(),
            }
        );
        let root: Hash = projected.settings[..32].try_into().unwrap();
        let mut raw = Vec::new();
        let mut leaves = Vec::new();
        self.visit(root, limits, &mut raw, &mut leaves);
        assert_eq!(raw, public_records(original));
        let fetch = |id| Ok(self.objects[&id].clone());
        let mut expanded = Vec::new();
        read_run_log(root, limits, raw.len() as u64, fetch, &mut expanded).unwrap();
        assert_eq!(expanded, raw);
        let evidence = RunEvidence::Model { model_id, requests };
        verify_run_log(
            projected,
            original,
            evidence,
            limits,
            raw.len() as u64,
            fetch,
        )
        .unwrap();
        let bytes = self.emissions.iter().map(|&len| len as u128).sum();
        assert_eq!(
            script_log_extent(raw.len() as u128, limits).unwrap(),
            (bytes, self.emissions.len() as u128)
        );
        let mut rebuilt_archive = Archive::default();
        let rebuilt = commit_run_log(original.clone(), evidence, limits, |id, bytes| {
            rebuilt_archive.objects.insert(id, bytes.to_vec());
            rebuilt_archive.emissions.push(bytes.len());
            Ok(())
        })
        .unwrap();
        assert_eq!(&rebuilt, projected);
        assert_eq!(rebuilt_archive.objects, self.objects);
        assert_eq!(rebuilt_archive.emissions, self.emissions);
        leaves
    }

    fn visit(&self, id: Hash, limits: &Limits, raw: &mut Vec<u8>, leaves: &mut Vec<Hash>) {
        let record = &self.objects[&id];
        assert_eq!(recipe_input_hash(record, limits).unwrap(), id);
        let mut reader = Reader::new(record);
        assert_eq!(u16::decode(&mut reader).unwrap(), 1);
        match u8::decode(&mut reader).unwrap() {
            0 => {
                leaves.push(id);
                raw.extend_from_slice(&record[3..]);
            }
            1 => {
                let VarU64(count) = VarU64::decode(&mut reader).unwrap();
                for _ in 0..count {
                    self.visit(Hash::decode(&mut reader).unwrap(), limits, raw, leaves);
                }
                assert_eq!(reader.remaining(), 0);
            }
            other => panic!("unexpected run log record kind {other}"),
        }
    }
}

fn metadata_digest(raw: &[u8]) -> Hash {
    let mut framed = vec![1, 0];
    VarU64(raw.len() as u64).encode(&mut framed);
    framed.extend(raw);
    h(HashContext::RecipeInput, &framed)
}

fn public_records(recipe: &Recipe) -> Vec<u8> {
    fn text(out: &mut Vec<u8>, value: &str) {
        VarU64(value.len() as u64).encode(out);
        out.extend_from_slice(value.as_bytes());
    }
    let Origin::Model { model_id, requests } = &recipe.contributor else {
        panic!()
    };
    let mut out = vec![1, 0];
    text(&mut out, &recipe.method);
    text(&mut out, &recipe.optimizer);
    recipe.seed.encode(&mut out);
    metadata_digest(&recipe.settings).encode(&mut out);
    VarU64(recipe.probes.len() as u64).encode(&mut out);
    for probe in &recipe.probes {
        text(&mut out, &probe.name);
        metadata_digest(&probe.config).encode(&mut out);
        probe.result_hash.encode(&mut out);
    }
    VarU64(recipe.data.len() as u64).encode(&mut out);
    for data in &recipe.data {
        data.content_hash.encode(&mut out);
        text(&mut out, &data.license);
    }
    out.push(1);
    text(&mut out, model_id);
    VarU64(requests.len() as u64).encode(&mut out);
    for id in requests {
        text(&mut out, id);
    }
    out
}

fn full_recipe(recipe: &Recipe) -> Vec<u8> {
    fn len(out: &mut Vec<u8>, n: usize) {
        VarU64(n as u64).encode(out);
    }
    fn bytes(out: &mut Vec<u8>, data: impl AsRef<[u8]>) {
        let data = data.as_ref();
        len(out, data.len());
        out.extend_from_slice(data);
    }
    let mut out = vec![1, 0];
    bytes(&mut out, &recipe.method);
    len(&mut out, recipe.probes.len());
    for p in &recipe.probes {
        bytes(&mut out, &p.name);
        bytes(&mut out, &p.config);
        p.result_hash.encode(&mut out);
    }
    len(&mut out, recipe.data.len());
    for d in &recipe.data {
        d.content_hash.encode(&mut out);
        bytes(&mut out, &d.license);
        out.push(u8::from(d.locator.is_some()));
        if let Some(locator) = &d.locator {
            bytes(&mut out, locator);
        }
    }
    bytes(&mut out, &recipe.optimizer);
    bytes(&mut out, &recipe.settings);
    recipe.seed.encode(&mut out);
    let Origin::Model { model_id, requests } = &recipe.contributor else {
        panic!()
    };
    out.push(1);
    bytes(&mut out, model_id);
    len(&mut out, requests.len());
    for id in requests {
        bytes(&mut out, id);
    }
    out
}

fn verify_cold(
    store: &Scratch,
    record: &Record<'_>,
    expected: Artifact<'_>,
    completed: Artifact<'_>,
    limits: &Limits,
    budget: &mut Allowance,
) -> Result<VerifiedModel> {
    verify_model_artifact(record, expected, completed, limits, budget, |kind, id| {
        store.reopen(kind, id)
    })
}

fn save_inputs(store: &Scratch, recipe: &Recipe) {
    for data in &recipe.data {
        store
            .write(Object::Data, data.content_hash, b"input")
            .unwrap();
    }
    for probe in &recipe.probes {
        store
            .write(Object::ProbeResult, probe.result_hash, b"probe")
            .unwrap();
    }
}

fn check_agreement(store: &Scratch, limits: &Limits) {
    let ids = ids(2);
    let fixture = Fixture::new(&ids, limits);
    let receipt = Fixture::evidence(&ids);
    let ledger = Fixture::evidence(&ids);
    let record = fixture.record(&receipt, &ledger);
    assert_eq!(receipt[0].request_id, Some(ids[0].as_str()));
    assert!(receipt[0].outcome == Outcome::ProviderFailed);
    assert_eq!(receipt[1].retry_of, Some(receipt[0].number));
    assert_ne!(receipt[0].response, receipt[1].response);
    let recipe = archive_model_recipe(&record, limits, &mut allowance(), |_, _| panic!()).unwrap();
    assert_eq!(recipe, fixture.recipe);
    assert_eq!(full_recipe(&recipe), recipe.encode(limits).unwrap());
    save_inputs(store, &fixture.recipe);
    let raw = payload(recipe.clone(), 1.0, limits);
    assert_eq!(&raw[..2], &[2, 0]);
    let intended = artifact(receipt[1], &raw);
    store
        .write(Object::Payload, intended.payload.id, &raw)
        .unwrap();
    let verified =
        verify_cold(store, &record, intended, intended, limits, &mut allowance()).unwrap();
    assert_eq!(verified.payload(), intended.payload);
    assert!(verified.is_fixture());
    let reopened = fs::read(store.key(Object::Payload, intended.payload.id)).unwrap();
    assert_eq!(reopened, raw);
    assert_eq!(
        EditPayload::read_sized(&reopened[..], reopened.len() as u64, limits)
            .unwrap()
            .recipe,
        recipe
    );

    for (binding, why) in [
        (
            Binding {
                model_id: "different",
                ..APPROVED
            },
            "model profile",
        ),
        (
            Binding {
                endpoint: "https://substitute.invalid/",
                ..APPROVED
            },
            "model endpoint",
        ),
        (
            Binding {
                job: Job {
                    principal: [9; 32],
                    ..JOB
                },
                ..APPROVED
            },
            "model job scope",
        ),
        (
            Binding {
                job: Job { id: [9; 32], ..JOB },
                ..APPROVED
            },
            "model job scope",
        ),
        (
            Binding {
                job: Job {
                    grant: [9; 32],
                    ..JOB
                },
                ..APPROVED
            },
            "model job scope",
        ),
        (
            Binding {
                job: Job { fork: 9, ..JOB },
                ..APPROVED
            },
            "model job scope",
        ),
    ] {
        let mut wrong = fixture.record(&receipt, &ledger);
        wrong.receipt.binding = binding;
        invalid(
            verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
            why,
        );
        wrong.receipt.binding = APPROVED;
        wrong.ledger.binding = binding;
        invalid(
            verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
            why,
        );
        let substituted = Artifact {
            binding,
            ..intended
        };
        invalid(
            verify_cold(
                store,
                &record,
                intended,
                substituted,
                limits,
                &mut allowance(),
            ),
            why,
        );
    }

    let mut wrong = fixture.record(&receipt, &ledger);
    wrong.receipt.attempts = &[];
    invalid(
        verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
        "model request count",
    );
    let reversed = [receipt[1], receipt[0]];
    wrong.receipt.attempts = &reversed;
    invalid(
        verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
        "model attempt ledger",
    );
    wrong.ledger.attempts = &reversed;
    invalid(
        verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
        "model attempt order",
    );
    let injected = [
        receipt[0],
        receipt[1],
        Attempt {
            request_id: Some("unapproved"),
            ..receipt[1]
        },
    ];
    wrong.receipt.attempts = &injected;
    invalid(
        verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
        "model request count",
    );

    for (row, why) in [
        (
            Attempt {
                request_id: None,
                ..receipt[1]
            },
            "model request ID",
        ),
        (
            Attempt {
                request_id: receipt[0].request_id,
                ..receipt[1]
            },
            "model request ID",
        ),
        (
            Attempt {
                request_id: Some("injected"),
                ..receipt[1]
            },
            "model request ID",
        ),
        (
            Attempt {
                response: None,
                ..receipt[1]
            },
            "model unresolved attempt",
        ),
        (
            Attempt {
                outcome: Outcome::Unresolved,
                ..receipt[1]
            },
            "model unresolved attempt",
        ),
        (
            Attempt {
                retry_of: Some(0),
                ..receipt[1]
            },
            "model retry",
        ),
        (
            Attempt {
                request: [9; 32],
                ..receipt[1]
            },
            "model retry",
        ),
        (
            Attempt {
                job: Job { id: [9; 32], ..JOB },
                ..receipt[1]
            },
            "model attempt order",
        ),
    ] {
        let attempts = [receipt[0], row];
        let wrong = fixture.record(&attempts, &attempts);
        invalid(
            verify_cold(store, &wrong, intended, intended, limits, &mut allowance()),
            why,
        );
    }

    for metadata in [Metadata::Private, Metadata::Unreviewed, Metadata::Reviewed] {
        let mut wrong = fixture.record(&receipt, &ledger);
        wrong.receipt.metadata = metadata;
        invalid(
            archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
            "model metadata review",
        );
        wrong.receipt.metadata = Metadata::Fixture;
        wrong.ledger.metadata = metadata;
        invalid(
            archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
            "model metadata review",
        );
        wrong.ledger.metadata = Metadata::Fixture;
        wrong.metadata = metadata;
        invalid(
            archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
            "model metadata review",
        );
    }

    let mut wrong_recipe = fixture.recipe.clone();
    wrong_recipe.contributor = Origin::Script {
        builder_id: "fixture".into(),
    };
    let mut wrong = fixture.record(&receipt, &ledger);
    wrong.recipe = &wrong_recipe;
    invalid(
        archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
        "model origin",
    );
    wrong_recipe.contributor = Origin::Model {
        model_id: APPROVED.model_id.into(),
        requests: ids.iter().rev().cloned().collect(),
    };
    let mut wrong = fixture.record(&receipt, &ledger);
    wrong.recipe = &wrong_recipe;
    invalid(
        archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
        "model request ID",
    );

    let mut private_recipe = fixture.recipe.clone();
    private_recipe.settings = b"fixture-private-setting".to_vec();
    let mut private = fixture.record(&receipt, &ledger);
    private.recipe = &private_recipe;
    private.metadata = Metadata::Private;
    invalid(
        archive_model_recipe(&private, limits, &mut allowance(), |_, _| panic!()),
        "model metadata review",
    );

    let mut claiming = fixture.recipe.clone();
    claiming.contributor = Origin::Model {
        model_id: "unapproved-model".into(),
        requests: ids.clone(),
    };
    let mut wrong = fixture.record(&receipt, &ledger);
    wrong.recipe = &claiming;
    invalid(
        archive_model_recipe(&wrong, limits, &mut allowance(), |_, _| panic!()),
        "model profile",
    );

    let repeated = vec![ids[0].clone(); 2];
    let duplicate = Fixture::new(&repeated, limits);
    let attempts = Fixture::evidence(&repeated);
    invalid(
        archive_model_recipe(
            &duplicate.record(&attempts, &attempts),
            limits,
            &mut allowance(),
            |_, _| panic!(),
        ),
        "model request ID",
    );

    let failed = artifact(receipt[0], &raw);
    invalid(
        verify_cold(store, &record, failed, failed, limits, &mut allowance()),
        "model provider response",
    );
    let substitute = Artifact {
        response: [8; 32],
        ..intended
    };
    invalid(
        verify_cold(
            store,
            &record,
            intended,
            substitute,
            limits,
            &mut allowance(),
        ),
        "model artifact response",
    );
    invalid(
        verify_cold(
            store,
            &record,
            substitute,
            substitute,
            limits,
            &mut allowance(),
        ),
        "model provider response",
    );
    let no_attempt = Artifact {
        attempt: 0,
        ..intended
    };
    invalid(
        verify_cold(
            store,
            &record,
            no_attempt,
            no_attempt,
            limits,
            &mut allowance(),
        ),
        "model provider response",
    );

    let size = u128::from(intended.payload.bytes);
    for payload_bytes in [size - 1, size, size + 1] {
        let limits = Limits {
            payload_bytes,
            ..*limits
        };
        let result = verify_cold(
            store,
            &record,
            intended,
            intended,
            &limits,
            &mut allowance(),
        );
        if payload_bytes < size {
            limited(result, "model payload bytes");
        } else {
            assert_eq!(result.unwrap().payload(), intended.payload);
        }
    }

    let altered = payload(recipe, 2.0, limits);
    let changed = artifact(receipt[1], &altered);
    invalid(
        verify_cold(store, &record, intended, changed, limits, &mut allowance()),
        "model intended payload",
    );
    store
        .write(Object::Payload, intended.payload.id, &altered)
        .unwrap();
    invalid(
        verify_cold(store, &record, intended, intended, limits, &mut allowance()),
        "model object digest",
    );
    store
        .write(Object::Payload, intended.payload.id, &raw)
        .unwrap();

    for (kind, id) in [
        (Object::Data, fixture.recipe.data[0].content_hash),
        (Object::ProbeResult, fixture.recipe.probes[0].result_hash),
        (Object::Payload, intended.payload.id),
    ] {
        let path = store.key(kind, id);
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        invalid(
            verify_cold(store, &record, intended, intended, limits, &mut allowance()),
            "missing model object",
        );
        fs::write(path, bytes).unwrap();
    }
}

fn check_request_counts(limits: &Limits) {
    for active in [1, limits.requests] {
        let limits = Limits {
            requests: active,
            ..*limits
        };
        for n in [
            0,
            1,
            2,
            active as usize - 1,
            active as usize,
            active as usize + 1,
        ] {
            let ids = ids(n);
            let f = Fixture::new(&ids, &limits);
            let receipt = Fixture::evidence(&ids);
            let ledger = receipt.clone();
            let record = f.record(&receipt, &ledger);
            let mut archive = Archive::default();
            let built = archive.make(&record, &limits, &mut allowance());
            if n == 0 {
                invalid(built, "model request count");
            } else if n as u128 > active {
                assert!(matches!(
                    f.recipe.encode(&limits),
                    Err(EditError::Limit("count"))
                ));
                archive.check(&f.recipe, &built.unwrap(), &limits);
            } else {
                assert_eq!(built.unwrap(), f.recipe);
                assert!(archive.objects.is_empty());
            }
        }
    }
}

fn text(n: usize) -> String {
    format!("é{}", "a".repeat(n - 2))
}

fn check_fields(limits: &Limits) {
    type Shape = fn(&mut Fixture, usize, &Limits);
    let shapes: [(u128, &str, Shape); 7] = [
        (limits.recipe_bytes, "encoded bytes", |f, n, limits| {
            f.with_probes(13, limits);
            for p in &mut f.recipe.probes {
                p.config.resize(4000, 3);
            }
            f.recipe.settings.resize(12_000, 4);
            let current = full_recipe(&f.recipe).len();
            f.recipe.settings.resize(12_000 + n - current, 4);
            assert_eq!(full_recipe(&f.recipe).len(), n);
        }),
        (limits.probes, "count", Fixture::with_probes),
        (limits.data, "count", Fixture::with_data),
        (limits.text_bytes, "string bytes", |f, n, _| {
            f.recipe.method = "m".repeat(n)
        }),
        (limits.locator_bytes, "string bytes", |f, n, _| {
            f.recipe.data[0].locator = Some(text(n))
        }),
        (limits.config_bytes, "count", |f, n, _| {
            f.recipe.probes[0].config.resize(n, 5)
        }),
        (limits.settings_bytes, "count", |f, n, _| {
            f.recipe.settings.resize(n, 6)
        }),
    ];
    let ids = ids(2);
    let receipt = Fixture::evidence(&ids);
    for (cap, typed_error, shape) in shapes {
        for n in [cap - 1, cap, cap + 1] {
            let mut f = Fixture::new(&ids, limits);
            shape(&mut f, n as usize, limits);
            let record = f.record(&receipt, &receipt);
            let mut archive = Archive::default();
            let recipe = archive.make(&record, limits, &mut allowance());
            if n <= cap {
                let recipe = recipe.unwrap();
                assert_eq!(recipe, f.recipe);
                assert!(archive.objects.is_empty());
                assert_eq!(
                    Recipe::decode(&recipe.encode(limits).unwrap(), limits).unwrap(),
                    recipe
                );
            } else {
                assert!(
                    matches!(f.recipe.encode(limits), Err(EditError::Limit(s)) if s == typed_error)
                );
                if f.recipe.method.len() as u128 > limits.text_bytes {
                    invalid(recipe, "public run metadata");
                    assert!(archive.objects.is_empty());
                } else {
                    archive.check(&f.recipe, &recipe.unwrap(), limits);
                }
            }
        }
    }
    for n in [
        limits.text_bytes - 1,
        limits.text_bytes,
        limits.text_bytes + 1,
    ] {
        let id = vec![text(n as usize)];
        let f = Fixture::new(&id, limits);
        let receipt = Fixture::evidence(&id);
        let result = archive_model_recipe(
            &f.record(&receipt, &receipt),
            limits,
            &mut allowance(),
            |_, _| panic!(),
        );
        if n <= limits.text_bytes {
            assert_eq!(result.unwrap(), f.recipe);
        } else {
            limited(result, "recipe text bytes");
        }
    }
    for wrong in ["", "e\u{301}"] {
        let id = [wrong.to_owned()];
        let mut f = Fixture::new(&id, limits);
        let evidence = Fixture::evidence(&id);
        for settings in [0, limits.settings_bytes as usize + 1] {
            f.recipe.settings.resize(settings, 7);
            assert!(
                archive_model_recipe(
                    &f.record(&evidence, &evidence),
                    limits,
                    &mut allowance(),
                    |_, _| panic!()
                )
                .is_err()
            );
        }
    }
    let mut f = Fixture::new(&ids, limits);
    f.recipe.probes.clear();
    invalid(
        archive_model_recipe(
            &f.record(&receipt, &receipt),
            limits,
            &mut allowance(),
            |_, _| panic!(),
        ),
        "model reference inventory",
    );
    f.probes.clear();
    f.recipe.data.clear();
    invalid(
        archive_model_recipe(
            &f.record(&receipt, &receipt),
            limits,
            &mut allowance(),
            |_, _| panic!(),
        ),
        "model reference inventory",
    );
    f.data.clear();
    assert_eq!(
        archive_model_recipe(
            &f.record(&receipt, &receipt),
            limits,
            &mut allowance(),
            |_, _| panic!()
        )
        .unwrap(),
        f.recipe
    );
    for settings_bytes in [31, 32, 33] {
        let limits = Limits {
            settings_bytes,
            ..*limits
        };
        f.recipe.settings.resize(34, 3);
        let mut archive = Archive::default();
        let result = archive.make(&f.record(&receipt, &receipt), &limits, &mut allowance());
        if settings_bytes == 31 {
            limited(result, "recipe settings bytes");
            assert!(archive.emissions.is_empty());
        } else {
            archive.check(&f.recipe, &result.unwrap(), &limits);
        }
    }
}

fn check_references(store: &Scratch, limits: &Limits) {
    let ids = ids(1);
    let evidence = Fixture::evidence(&ids);
    let cap = limits.ref_bytes;
    for n in [cap - 1, cap, cap + 1] {
        let mut f = Fixture::new(&ids, limits);
        f.data[0] = n as u64;
        f.probes[0] = n as u64;
        let result = archive_model_recipe(
            &f.record(&evidence, &evidence),
            limits,
            &mut allowance(),
            |_, _| panic!(),
        );
        if n <= cap {
            assert_eq!(result.unwrap(), f.recipe);
        } else {
            limited(result, "recipe reference bytes");
        }
    }
    let limits = Limits {
        ref_bytes: 68,
        ..*limits
    };
    for n in [67, 68, 69] {
        let bytes = vec![7; n];
        let roomy = Limits {
            ref_bytes: 69,
            ..limits
        };
        let mut f = Fixture::new(&ids, &limits);
        f.with_data(1, &limits);
        f.with_probes(1, &limits);
        f.data[0] = n as u64;
        f.probes[0] = n as u64;
        f.recipe.data[0].content_hash = recipe_input_hash(&bytes, &roomy).unwrap();
        f.recipe.probes[0].result_hash = probe_result_hash(&bytes, &roomy).unwrap();
        let record = f.record(&evidence, &evidence);
        let raw = payload(f.recipe.clone(), 1.0, &limits);
        let expected = artifact(evidence[0], &raw);
        store
            .write(Object::Payload, expected.payload.id, &raw)
            .unwrap();
        store
            .write(Object::Data, f.recipe.data[0].content_hash, &bytes)
            .unwrap();
        store
            .write(Object::ProbeResult, f.recipe.probes[0].result_hash, &bytes)
            .unwrap();
        let got = verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance(),
        );
        if n > 68 {
            limited(got, "recipe reference bytes");
        } else {
            assert_eq!(got.unwrap().payload(), expected.payload);
        }
    }
}

fn check_stream_geometry(limits: &Limits) {
    let ids = ids(2);
    let evidence = Fixture::evidence(&ids);
    for ref_bytes in [67, 68, 69] {
        let limits = Limits {
            ref_bytes,
            settings_bytes: 32,
            ..*limits
        };
        let mut f = Fixture::new(&ids, &limits);
        f.recipe.settings.resize(33, 7);
        let mut archive = Archive::default();
        let result = archive.make(&f.record(&evidence, &evidence), &limits, &mut allowance());
        if ref_bytes == 67 {
            limited(result, "run log index record");
            assert!(archive.emissions.is_empty());
        } else {
            archive.check(&f.recipe, &result.unwrap(), &limits);
        }
    }
}

fn check_indexed_cold(store: &Scratch, limits: &Limits) {
    let limits = Limits {
        requests: 2,
        ref_bytes: 68,
        ..*limits
    };
    let ids = ids(13);
    let f = Fixture::new(&ids, &limits);
    let attempts = Fixture::evidence(&ids);
    let ledger = attempts.clone();
    let record = f.record(&attempts, &ledger);
    let mut archive = Archive::default();
    let recipe = archive.make(&record, &limits, &mut allowance()).unwrap();
    let leaves = archive.check(&f.recipe, &recipe, &limits);
    for (&id, bytes) in &archive.objects {
        store.write(Object::Log, id, bytes).unwrap();
    }
    save_inputs(store, &f.recipe);
    let raw = payload(recipe.clone(), 1.0, &limits);
    let last = *attempts.last().unwrap();
    let expected = artifact(last, &raw);
    store
        .write(Object::Payload, expected.payload.id, &raw)
        .unwrap();
    assert_eq!(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance()
        )
        .unwrap()
        .payload(),
        expected.payload
    );
    let disk = fs::read(store.key(Object::Payload, expected.payload.id)).unwrap();
    assert_eq!(disk, raw);
    assert_eq!(
        EditPayload::read_sized(&disk[..], disk.len() as u64, &limits)
            .unwrap()
            .recipe,
        recipe
    );

    let leaf = *leaves.last().unwrap();
    let bytes = &archive.objects[&leaf];
    assert!(bytes.ends_with(ids.last().unwrap().as_bytes()));
    let mut wrong = bytes.clone();
    *wrong.last_mut().unwrap() = b'X';
    store.write(Object::Log, leaf, &wrong).unwrap();
    invalid(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance(),
        ),
        "run log index digest or depth",
    );
    store
        .write(Object::Log, leaf, &bytes[..bytes.len() - 1])
        .unwrap();
    assert!(matches!(
        verify_cold(store, &record, expected, expected, &limits, &mut allowance()),
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
    fs::remove_file(store.key(Object::Log, leaf)).unwrap();
    invalid(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance(),
        ),
        "missing model log record",
    );
    store.write(Object::Log, leaf, bytes).unwrap();
    wrong = bytes.clone();
    wrong.push(1);
    store.write(Object::Log, leaf, &wrong).unwrap();
    invalid(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance(),
        ),
        "trailing model object bytes",
    );
    store.write(Object::Log, leaf, bytes).unwrap();

    let mut altered = f.recipe.clone();
    let Origin::Model { requests, .. } = &mut altered.contributor else {
        panic!()
    };
    requests.last_mut().unwrap().push('X');
    let Origin::Model { model_id, requests } = &altered.contributor else {
        panic!()
    };
    let substituted = commit_run_log(
        altered.clone(),
        RunEvidence::Model { model_id, requests },
        &limits,
        |id, bytes| store.write(Object::Log, id, bytes),
    )
    .unwrap();
    assert_eq!(substituted.contributor, recipe.contributor);
    assert_ne!(substituted.settings, recipe.settings);

    let mut noncanonical = recipe.clone();
    let root: Hash = recipe.settings.as_slice().try_into().unwrap();
    let root_bytes = &archive.objects[&root];
    assert_eq!(&root_bytes[..3], &[1, 0, 1]);
    // The same index count encoded as a non-minimal VarU64.
    let mut overlong = root_bytes[..3].to_vec();
    overlong.extend_from_slice(&[root_bytes[3] | 128, 0]);
    overlong.extend_from_slice(&root_bytes[4..]);
    let alternative = recipe_input_hash(
        &overlong,
        &Limits {
            ref_bytes: 69,
            ..limits
        },
    )
    .unwrap();
    noncanonical.settings = alternative.to_vec();
    store.write(Object::Log, alternative, &overlong).unwrap();

    for claim in [substituted, noncanonical] {
        let bytes = payload(claim, 1.0, &limits);
        let wrong_payload = artifact(last, &bytes);
        store
            .write(Object::Payload, wrong_payload.payload.id, &bytes)
            .unwrap();
        invalid(
            verify_cold(
                store,
                &record,
                wrong_payload,
                wrong_payload,
                &limits,
                &mut allowance(),
            ),
            "model payload recipe",
        );
    }
}

type BudgetField = fn(&mut Allowance) -> &mut u128;

fn check_budgets(store: &Scratch, limits: &Limits) {
    let limits = Limits {
        requests: 2,
        ref_bytes: 68,
        ..*limits
    };
    let ids = ids(19);
    let attempts = Fixture::evidence(&ids);
    let mut f = Fixture::new(&ids, &limits);
    f.recipe.settings = vec![3; 7];
    let record = f.record(&attempts, &attempts);
    let mut archive = Archive::default();
    let recipe = archive.make(&record, &limits, &mut allowance()).unwrap();
    let recipe_bytes = full_recipe(&f.recipe).len() as u128;
    let storage_bytes = archive
        .emissions
        .iter()
        .map(|&len| len as u128)
        .sum::<u128>();
    let metadata_bytes = f.recipe.settings.len() as u128
        + f.recipe
            .probes
            .iter()
            .map(|probe| probe.config.len() as u128)
            .sum::<u128>();
    let records = 1 + (2 * ids.len() + f.recipe.data.len() + f.recipe.probes.len()) as u128;
    let staging = Allowance {
        records,
        recipe_bytes,
        storage_bytes,
        hash_bytes: storage_bytes + metadata_bytes,
        ..Allowance::default()
    };
    let mut old_stage = Allowance {
        hash_bytes: storage_bytes,
        ..staging
    };
    limited(
        Archive::default().make(&record, &limits, &mut old_stage),
        "model hash bytes",
    );

    let stage_fields: [(&str, BudgetField); 4] = [
        ("model records", |b| &mut b.records),
        ("model recipe bytes", |b| &mut b.recipe_bytes),
        ("model storage bytes", |b| &mut b.storage_bytes),
        ("model hash bytes", |b| &mut b.hash_bytes),
    ];
    for (label, field) in stage_fields {
        let mut measured = staging;
        let demand = *field(&mut measured);
        for available in [demand - 1, demand, demand + 1] {
            let mut budget = staging;
            *field(&mut budget) = available;
            let mut result = Archive::default();
            let built = result.make(&record, &limits, &mut budget);
            if available < demand {
                limited(built, label);
                assert!(result.emissions.is_empty());
            } else {
                assert_eq!(built.unwrap(), recipe);
                assert_eq!(result.objects, archive.objects);
                assert_eq!(result.emissions, archive.emissions);
                assert_eq!(*field(&mut budget), available - demand);
            }
        }
    }

    let mut reached = staging;
    let mut failed = Archive::default();
    let failure = archive_model_recipe(&record, &limits, &mut reached, |id, bytes| {
        failed.emissions.push(bytes.len());
        if failed.emissions.len() == 2 {
            return Err(io::Error::other("fixture archive write").into());
        }
        failed.objects.insert(id, bytes.to_vec());
        Ok(())
    });
    assert!(matches!(failure, Err(Error::Io(e)) if e.to_string() == "fixture archive write"));
    assert_eq!(failed.emissions, archive.emissions[..2]);
    let charged = failed.emissions.iter().map(|&n| n as u128).sum::<u128>();
    assert_eq!(reached.storage_bytes, staging.storage_bytes - charged);
    assert_eq!(
        reached.hash_bytes,
        staging.hash_bytes - metadata_bytes - charged
    );
    drop(failed);
    let mut duplicate = Archive::default();
    let mut retry_budget = staging;
    assert_eq!(
        duplicate.make(&record, &limits, &mut retry_budget).unwrap(),
        recipe
    );
    assert_eq!(duplicate.objects, archive.objects);

    let raw = payload(recipe.clone(), 1.0, &limits);
    let expected = artifact(*attempts.last().unwrap(), &raw);
    for (&id, bytes) in &archive.objects {
        store.write(Object::Log, id, bytes).unwrap();
    }
    save_inputs(store, &f.recipe);
    store
        .write(Object::Payload, expected.payload.id, &raw)
        .unwrap();
    let opens = (archive.emissions.len() + f.recipe.data.len() + f.recipe.probes.len() + 1) as u128;
    let reread = storage_bytes
        + raw.len() as u128
        + f.data
            .iter()
            .chain(&f.probes)
            .map(|&n| n as u128)
            .sum::<u128>();
    let reading = Allowance {
        records,
        recipe_bytes,
        reread_bytes: reread + opens,
        hash_bytes: reread + storage_bytes + 2 * metadata_bytes,
        opens,
        ..Allowance::default()
    };
    for hash_bytes in [reread, reread + storage_bytes] {
        let mut budget = Allowance {
            hash_bytes,
            ..reading
        };
        limited(
            verify_cold(store, &record, expected, expected, &limits, &mut budget),
            "model hash bytes",
        );
    }
    let read_fields: [(&str, BudgetField); 5] = [
        ("model records", |b| &mut b.records),
        ("model recipe bytes", |b| &mut b.recipe_bytes),
        ("model reread bytes", |b| &mut b.reread_bytes),
        ("model hash bytes", |b| &mut b.hash_bytes),
        ("model object opens", |b| &mut b.opens),
    ];
    for (label, field) in read_fields {
        let mut measured = reading;
        let demand = *field(&mut measured);
        for available in [demand - 1, demand, demand + 1] {
            let mut budget = reading;
            *field(&mut budget) = available;
            let mut opened = 0;
            let result = verify_model_artifact(
                &record,
                expected,
                expected,
                &limits,
                &mut budget,
                |kind, id| {
                    opened += 1;
                    store.reopen(kind, id)
                },
            );
            if available < demand {
                limited(result, label);
                assert_eq!(opened, 0);
            } else {
                assert_eq!(result.unwrap().payload(), expected.payload);
                assert_eq!(opened, opens);
                assert_eq!(*field(&mut budget), available - demand);
            }
        }
    }

    let mut cumulative = Allowance {
        records: reading.records * 2,
        recipe_bytes: reading.recipe_bytes * 2,
        reread_bytes: reading.reread_bytes * 2,
        hash_bytes: reading.hash_bytes * 2,
        opens: reading.opens * 2,
        ..Allowance::default()
    };
    for _ in 0..2 {
        assert_eq!(
            verify_cold(store, &record, expected, expected, &limits, &mut cumulative)
                .unwrap()
                .payload(),
            expected.payload
        );
    }
    assert_eq!(cumulative, Allowance::default());
    limited(
        verify_cold(store, &record, expected, expected, &limits, &mut cumulative),
        "model records",
    );

    let more_ids = self::ids(2 * ids.len());
    let larger = Fixture::new(&more_ids, &limits);
    let more_attempts = Fixture::evidence(&more_ids);
    let record = larger.record(&more_attempts, &more_attempts);
    let mut archive = Archive::default();
    let mut smaller_stage = staging;
    limited(
        archive.make(&record, &limits, &mut smaller_stage),
        "model records",
    );
    let recipe = archive.make(&record, &limits, &mut allowance()).unwrap();
    archive.check(&larger.recipe, &recipe, &limits);
    for (&id, bytes) in &archive.objects {
        store.write(Object::Log, id, bytes).unwrap();
    }
    let raw = payload(recipe, 1.0, &limits);
    let expected = artifact(*more_attempts.last().unwrap(), &raw);
    store
        .write(Object::Payload, expected.payload.id, &raw)
        .unwrap();
    let mut smaller_read = reading;
    limited(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut smaller_read,
        ),
        "model records",
    );
    assert_eq!(
        verify_cold(
            store,
            &record,
            expected,
            expected,
            &limits,
            &mut allowance()
        )
        .unwrap()
        .payload(),
        expected.payload
    );
}

#[test]
fn pilot_recipe_model_lineage() {
    let limits = Limits::production();
    let store = Scratch::new();
    check_agreement(&store, &limits);
    check_request_counts(&limits);
    check_fields(&limits);
    check_references(&store, &limits);
    check_stream_geometry(&limits);
    check_indexed_cold(&store, &limits);
    check_budgets(&store, &limits);
}
