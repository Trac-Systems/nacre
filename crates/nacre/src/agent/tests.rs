use std::{
    io::Write,
    sync::{Arc, Barrier},
    thread,
};

use std::path::PathBuf;

use serde_json::{Value, json};

use super::{
    models::tests::{ENDPOINT, MODEL_A, MODEL_B, list},
    scheduler::{Outcome, State},
    *,
};
pub(super) struct TestTree(pub(super) PathBuf, crate::local::roots::tests::TestTree);

impl TestTree {
    pub(super) fn new() -> Self {
        let guard = crate::local::roots::tests::TestTree::new();
        Self(guard.0.clone(), guard)
    }

    pub(super) fn root(&self) -> Root {
        #[cfg(unix)]
        return Root::test_approved(&self.1.0);
        #[cfg(windows)]
        self.1.root()
    }
}

pub(super) fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

pub(super) const MODEL_C: &str = "example-model-c";

fn job_json(run: &str, model: &str, mode: &str, stream: bool) -> Value {
    json!({
        "run": run, "step": 0, "mode": mode, "timeout_seconds": 30,
        "public_provenance": true,
        "chat": {
            "model": model, "messages": [{"role":"user","content":"synthetic fixture"}],
            "stream": stream,
            "max_tokens": 2048,
        },
    })
}

pub(super) fn job(run: &str, model: &str, mode: &str, stream: bool) -> Job {
    serde_json::from_value(job_json(run, model, mode, stream)).unwrap()
}

/// The example list: the first model for every role, one request at a
/// time, the second for batch contributor work, two at a time.
pub(super) fn configured() -> Models {
    models::tests::models(&list())
}

/// Each model for every role with its own number of requests in flight.
pub(super) fn every_role(entries: &[(&str, u8)]) -> Models {
    let models: Vec<_> = entries
        .iter()
        .map(|(id, in_flight)| {
            json!({"id": id, "roles": ["interactive", "contributor", "teacher"],
                   "max_in_flight": in_flight})
        })
        .collect();
    models::tests::models(&json!({"version": 1, "endpoint": ENDPOINT, "models": models}))
}

/// Reserve `task` on its model, which admits up to eight requests at once.
pub(super) fn reserve(
    state: &mut State,
    task: &Job,
    role: Role,
    now: u64,
    payload: Hash,
) -> Result<String> {
    let models = every_role(&[(&task.chat.model, 8)]);
    state.reserve(task, role, &models.models()[0], now, payload)
}

/// Holder locks kept as `nacre agent` processes keep their own while their
/// requests are in flight. Declared after the fixture tree, the collection
/// drops before it, so no lease outlives the test and Windows can remove the
/// tree.
#[derive(Default)]
pub(super) struct Holders(std::cell::RefCell<Vec<scheduler::Holder>>);

impl Holders {
    /// `admit` under a new holder lock, kept until the collection drops.
    pub(super) fn keep<T>(&self, config: &Root, admit: impl FnOnce(&scheduler::Holder) -> T) -> T {
        let holder = Scheduler(config).hold().unwrap();
        let result = admit(&holder);
        self.0.borrow_mut().push(holder);
        result
    }
}

pub(super) fn fixtures(root: &Root) {
    for role in [Role::Contributor, Role::Teacher] {
        root.create_dir(role.fixtures()).unwrap();
    }
}

#[test]
fn build_evidence_requires_the_whole_contributor_batch_within_its_window() {
    let tree = TestTree::new();
    let root = tree.root();
    let config = root.create_dir("config").unwrap();
    let data = root.create_dir("data").unwrap();
    let models = every_role(&[(MODEL_A, 2)]);
    private::replace(
        &config,
        "models.json",
        &serde_json::to_vec(&json!({
            "version":1,"endpoint":ENDPOINT,
            "models":[{"id":MODEL_A,"roles":["contributor","interactive"]}]
        }))
        .unwrap(),
    )
    .unwrap();
    let scheduler = Scheduler(&config);
    let holder = scheduler.hold().unwrap();
    let origin = evidence_domain(&data).unwrap();
    let finish = |value: &Value, request: &str| {
        let job: Job = serde_json::from_value(value.clone()).unwrap();
        let key = scheduler
            .update(|state| {
                state.reserve_held(
                    &job,
                    Role::Contributor,
                    models.model(MODEL_A).unwrap(),
                    10,
                    ([4; 32], Some(origin)),
                    &holder,
                )
            })
            .unwrap();
        scheduler
            .settle(|state| {
                state.finish(
                    &job,
                    &key,
                    Outcome::Completed {
                        id: request.into(),
                        output: Some(blob_id(b"test reply")),
                    },
                    at(12),
                    0,
                    client::input_digest(&client::payload(&job)?),
                )
            })
            .unwrap();
        serde_json::to_vec(value).unwrap()
    };
    let mut batch = job_json("batch-run", MODEL_A, "batch", false);
    let jobs = [finish(&batch, "first"), {
        batch["step"] = 1.into();
        finish(&batch, "second")
    }];
    let expected = ["first", "second"];
    let build_run = |ordinals: &[usize]| EvidenceRun {
        id: "batch-run",
        role: EvidenceRole::Contributor,
        steps: ordinals
            .iter()
            .map(|&ordinal| EvidenceStep {
                ordinal,
                request: expected[ordinal],
                job: &jobs[ordinal],
                reply: "test reply",
            })
            .collect(),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let verify = |run, window| {
        verify_build_evidence(&config, &data, MODEL_A, &[run], Some(window), deadline)
    };
    assert!(verify(build_run(&[0, 1]), 10_000..=12_000).is_ok());
    assert!(verify(build_run(&[0, 1]), 10_000..=11_999).is_err());
    assert!(verify(build_run(&[1, 0]), 10_000..=12_000).is_err());
    assert!(verify(build_run(&[0]), 10_000..=12_000).is_err());

    let mut interactive = job_json("interactive-run", MODEL_A, "interactive", false);
    finish(&interactive, "interactive");
    interactive["mode"] = "batch".into();
    let saved = serde_json::to_vec(&interactive).unwrap();
    assert!(
        verify(
            EvidenceRun {
                id: "interactive-run",
                role: EvidenceRole::Contributor,
                steps: vec![EvidenceStep {
                    ordinal: 0,
                    request: "interactive",
                    job: &saved,
                    reply: "test reply"
                }],
            },
            10_000..=12_000
        )
        .is_err()
    );
}

#[test]
fn teacher_evidence_reopens_separate_runs_without_relabeling_steps() {
    let tree = TestTree::new();
    let root = tree.root();
    let config = root.create_dir("config").unwrap();
    let data = root.create_dir("data").unwrap();
    let other = root.create_dir("other").unwrap();
    let models = configured();
    private::replace(
        &config,
        "models.json",
        &serde_json::to_vec(&list()).unwrap(),
    )
    .unwrap();
    let scheduler = Scheduler(&config);
    let origin = evidence_domain(&data).unwrap();
    let reply = |request: &str| {
        json!({
            "id": request, "model": MODEL_A, "choices": [{
                "index":0, "message":{"content":"fixture evidence"}, "finish_reason":"stop",
            }],
        })
        .to_string()
    };
    let record = |run, step: usize, request: &str| {
        let mut raw = job_json(run, MODEL_A, "batch", false);
        raw["step"] = json!(step);
        let job_bytes = serde_json::to_vec(&raw).unwrap();
        let job: Job = decode(&job_bytes).unwrap();
        let payload = client::payload(&job).unwrap();
        let binding = request_binding(&job, &payload);
        let input = client::input_digest(&payload);
        let mut capture = evidence::Capture::open(&scheduler, &job, origin, binding).unwrap();
        let holder = scheduler.hold().unwrap();
        let admit = || {
            scheduler
                .update(|state| {
                    state.reserve_held(
                        &job,
                        Role::Teacher,
                        models.model(MODEL_A).unwrap(),
                        10,
                        (binding, Some(origin)),
                        &holder,
                    )
                })
                .unwrap()
        };
        let key = admit();
        capture.publish_request(&job, &job_bytes).unwrap();
        let raw_reply = reply(request);
        let delivered = client::checked_saved_reply(&job, &raw_reply).unwrap();
        capture.retain(&key, &delivered).unwrap();
        assert_eq!(capture.completed(&job, Role::Teacher, input).unwrap(), None);
        let recovered = capture.pending(&job, &key).unwrap().unwrap();
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        assert!(matches!(
            deliver(
                &data,
                &scheduler,
                &job,
                &key,
                input,
                recovered,
                false,
                &mut Reply::new(BufWriter::new(writer), false),
            ),
            Err(Failure::OutputUnavailable)
        ));
        assert_eq!(capture.completed(&job, Role::Teacher, input).unwrap(), None);
        assert_eq!(admit(), key);
        let recovered = capture.pending(&job, &key).unwrap().unwrap();
        let mut reply = Reply::new(Vec::new(), false);
        deliver(
            &data, &scheduler, &job, &key, input, recovered, false, &mut reply,
        )
        .unwrap();
        assert_eq!(reply.out, raw_reply.as_bytes());
        drop(capture);
        let reopened = evidence::Capture::open(&scheduler, &job, origin, binding).unwrap();
        assert_eq!(
            reopened.completed(&job, Role::Teacher, input).unwrap(),
            Some(raw_reply)
        );
        job_bytes
    };
    // Two retained answers share the first prompt. The other ten completed
    // requests have receipts but are not part of this review.
    let requests: Vec<_> = (0..13).map(|step| format!("response-a-{step}")).collect();
    let jobs: Vec<_> = requests
        .iter()
        .enumerate()
        .map(|(step, id)| record("run-a", step, id))
        .collect();
    let b = record("run-b", 0, "response-b");
    let mut runs = [
        EvidenceRun {
            id: "run-a",
            role: EvidenceRole::Teacher,
            steps: [0, 3, 5]
                .into_iter()
                .map(|ordinal| EvidenceStep {
                    ordinal,
                    request: &requests[ordinal],
                    job: &jobs[ordinal],
                    reply: "fixture evidence",
                })
                .collect(),
        },
        EvidenceRun {
            id: "run-b",
            role: EvidenceRole::Teacher,
            steps: vec![EvidenceStep {
                ordinal: 0,
                request: "response-b",
                job: &b,
                reply: "fixture evidence",
            }],
        },
    ];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    assert!(verify_build_evidence(&config, &data, MODEL_A, &runs, None, deadline).is_ok());
    use crate::{
        failure::{RefusalReason, with_request_refusal},
        local::Verification,
    };
    let verify = |data: &Root, runs: &[EvidenceRun<'_>]| {
        with_request_refusal(|| verify_build_evidence(&config, data, MODEL_A, runs, None, deadline))
    };
    assert_eq!(
        verify(&other, &runs).1,
        Some(RefusalReason::Verification(Verification::RunIdentity))
    );
    runs[1].role = EvidenceRole::Contributor;
    assert!(verify_build_evidence(&config, &data, MODEL_A, &runs, None, deadline).is_err());
    runs[1].role = EvidenceRole::Teacher;
    runs[1].steps[0].reply = "altered fixture evidence";
    assert_eq!(
        verify(&data, &runs).1,
        Some(RefusalReason::Verification(Verification::ReceiptMismatch))
    );
    runs[1].steps[0].reply = "fixture evidence";
    runs[1].steps[0].ordinal = 1;
    assert!(verify_build_evidence(&config, &data, MODEL_A, &runs, None, deadline).is_err());
    runs[1].steps[0].ordinal = 0;

    // A review can cite earlier completed steps of a partial shard. A
    // later unfinished request still prevents verification of that run.
    let mut next = job("run-a", MODEL_A, "batch", false);
    next.step = jobs.len();
    let payload = client::payload(&next).unwrap();
    let holder = scheduler.hold().unwrap();
    let key = scheduler
        .update(|state| {
            state.reserve_held(
                &next,
                Role::Teacher,
                models.model(MODEL_A).unwrap(),
                seconds(SystemTime::now())?,
                (request_binding(&next, &payload), Some(origin)),
                &holder,
            )
        })
        .unwrap();
    assert_eq!(
        verify(&data, &runs).1,
        Some(RefusalReason::Verification(Verification::RunActive))
    );
    scheduler
        .settle(|state| {
            state.finish(
                &next,
                &key,
                Outcome::Unfinished,
                SystemTime::now(),
                0,
                client::input_digest(&payload),
            )
        })
        .unwrap();
    assert_eq!(
        verify(&data, &runs),
        (
            Err(crate::local::manifest::schema::Code::Unverified),
            Some(RefusalReason::Verification(Verification::RunPending)),
        )
    );
}

pub(super) fn put(data: &Root, name: &str, content: &[u8]) {
    data.create_private(name)
        .unwrap()
        .write_all(content)
        .unwrap();
}

#[test]
fn jobs_reach_only_listed_models_with_the_role_their_mode_needs() {
    let models = configured();
    for model in [
        "unknown/model",
        MODEL_C,
        "EXAMPLE-MODEL-A",
        "example-model-a/extra",
        "",
    ] {
        for (role, mode) in [
            (Role::Contributor, "interactive"),
            (Role::Contributor, "batch"),
            (Role::Teacher, "batch"),
        ] {
            assert!(
                job("test", model, mode, true)
                    .identify(role, &models)
                    .is_err()
            );
        }
    }
    for field in [
        "proxy",
        "model_proxy",
        "proxy_selector",
        "fallback",
        "fallback_models",
        "models",
        "provider",
        "base_url",
        "endpoint",
        "headers",
    ] {
        let mut raw = job_json("test", MODEL_A, "interactive", true);
        raw["chat"][field] = json!("synthetic-route");
        assert!(serde_json::from_value::<Job>(raw).is_err(), "{field}");
    }
    for (model, role, mode, allowed) in [
        (MODEL_A, Role::Contributor, "interactive", true),
        (MODEL_A, Role::Contributor, "batch", true),
        (MODEL_A, Role::Teacher, "batch", true),
        (MODEL_A, Role::Teacher, "interactive", false),
        (MODEL_B, Role::Contributor, "batch", true),
        (MODEL_B, Role::Contributor, "interactive", false),
        (MODEL_B, Role::Teacher, "batch", false),
        (MODEL_B, Role::Teacher, "interactive", false),
    ] {
        let identified = job("test", model, mode, false).identify(role, &models);
        assert_eq!(
            identified.map(Model::id),
            if allowed {
                Ok(model)
            } else {
                Err(Error::Policy)
            },
            "{model} {role:?} {mode}"
        );
    }
}

#[test]
fn separate_fixture_trees_are_required_and_checked_recursively() {
    let tree = TestTree::new();
    let root = tree.root();
    let mut hashes = BTreeSet::new();
    fixture_tree(&root, Some(&mut hashes)).unwrap();
    assert!(hashes.is_empty());
    for role in [Role::Contributor, Role::Teacher] {
        let mut entries = std::fs::read_dir(tree.0.join(role.fixtures())).unwrap();
        assert!(entries.next().is_none(), "{role:?}");
    }
    require_fixture_trees(&root).unwrap();

    let other = TestTree::new();
    let other_root = other.root();
    other_root.create_dir(Role::Contributor.fixtures()).unwrap();
    require_fixture_trees(&other_root).unwrap();
    assert!(other.0.join(Role::Teacher.fixtures()).is_dir());
    let blocked = TestTree::new();
    let blocked_root = blocked.root();
    put(&blocked_root, Role::Teacher.fixtures(), b"not a folder");
    assert!(require_fixture_trees(&blocked_root).is_err());
    assert!(fixture_tree(&blocked_root, None).is_err());

    fixtures(&root);
    put(
        &root,
        "agent-fixtures/contributor/nested/sample.txt",
        b"fixture  test",
    );
    put(&root, "agent-fixtures/teacher/example.txt", b"teacher test");
    fixture_tree(&root, Some(&mut hashes)).unwrap();
    assert!(hashes.contains(&blob_id(b"fixture test")));
    assert!(hashes.contains(&blob_id(b"teacher test")));
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        tree.0.join("agent-fixtures/contributor"),
        tree.0.join("agent-fixtures/copy"),
    )
    .unwrap();
    #[cfg(unix)]
    assert!(fixture_tree(&root, Some(&mut hashes)).is_err());
}

#[test]
fn each_model_admits_up_to_its_max_in_flight_requests() {
    let models = configured();
    let [one, two] = models.models() else {
        panic!("two models");
    };
    let mut state = State::default();
    let batch = |run: &str, model: &str| job(run, model, "batch", false);
    let first = batch("first", MODEL_B);
    let second = batch("second", MODEL_B);
    let third = batch("third", MODEL_B);
    let first_key = state
        .reserve(&first, Role::Contributor, two, 5, [1; 32])
        .unwrap();
    state
        .reserve(&second, Role::Contributor, two, 5, [2; 32])
        .unwrap();
    assert_eq!(
        state.reserve(&third, Role::Contributor, two, 5, [3; 32]),
        Err(Error::Capacity)
    );
    // Another model has its own limit, and no limit spans the models.
    let teacher = batch("teacher", MODEL_A);
    state
        .reserve(&teacher, Role::Teacher, one, 5, [4; 32])
        .unwrap();
    assert_eq!(
        state.reserve(
            &batch("fourth", MODEL_A),
            Role::Contributor,
            one,
            5,
            [5; 32]
        ),
        Err(Error::Capacity)
    );
    // A job must name the model it is admitted to.
    assert_eq!(
        state.reserve(&third, Role::Contributor, one, 5, [3; 32]),
        Err(Error::Capacity)
    );
    state
        .finish(
            &first,
            &first_key,
            Outcome::Completed {
                id: "fixture-receipt".into(),
                output: None,
            },
            at(5),
            0,
            [0; 32],
        )
        .unwrap();
    state
        .reserve(&third, Role::Contributor, two, 5, [3; 32])
        .unwrap();
}

#[test]
fn a_list_wide_limit_counts_requests_across_every_model() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let mut value = list();
    value["max_in_flight"] = json!(1);
    let models = models::tests::models(&value);
    let teacher = job("teacher", MODEL_A, "batch", false);
    let contributor = job("contributor", MODEL_B, "batch", false);
    let admit = |task: &Job, role: Role, total: Option<usize>| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                role,
                models.model(&task.chat.model).unwrap(),
                total,
                [6; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let key = admit(&teacher, Role::Teacher, models.max_in_flight()).unwrap();
    // The other model has a free place of its own, but the list is full.
    assert_eq!(
        admit(&contributor, Role::Contributor, models.max_in_flight()),
        Err(Error::Capacity)
    );
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &teacher,
                &key,
                Outcome::Completed {
                    id: "fixture-receipt".into(),
                    output: None,
                },
                at(100),
                0,
                [0; 32],
            )
        })
        .unwrap();
    admit(&contributor, Role::Contributor, models.max_in_flight()).unwrap();
    // Without the list-wide limit only each model's own limit applies.
    let other = job("another-teacher", MODEL_A, "batch", false);
    assert_eq!(
        admit(&other, Role::Teacher, models.max_in_flight()),
        Err(Error::Capacity)
    );
    admit(&other, Role::Teacher, None).unwrap();
}

/// Each role reads the key file named for it and never falls back to
/// another role's key, also when its own file is unavailable.
#[cfg(unix)]
#[test]
fn each_role_reads_its_own_key_file_and_never_another() {
    use std::os::unix::fs::DirBuilderExt;

    let tree = TestTree::new();
    let data = tree.0.join("data");
    let keys = tree.0.join("keys");
    for dir in [&data, &keys] {
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let data_root = Root::test_approved(&data);
    put(
        &Root::test_approved(&keys),
        "contributor-key",
        b"contributor-secret\n",
    );
    put(
        &Root::test_approved(&keys),
        "teacher-key",
        b"teacher-secret\n",
    );
    let path = |name: &str| keys.join(name).to_str().unwrap().to_owned();
    let mut value = list();
    value["key_file"] = json!(path("contributor-key"));
    value["key_files"] = json!({"teacher": path("teacher-key")});
    let models = models::tests::models(&value);
    let key = |task: &Job, role: Role| {
        credential(&models, task, role, &[&data_root])
            .map(|key| key.map(|key| key.expose().to_owned()))
    };
    let teacher = job("teacher", MODEL_A, "batch", false);
    let batch = job("batch", MODEL_A, "batch", false);
    let interactive = job("interactive", MODEL_A, "interactive", false);
    assert_eq!(
        key(&teacher, Role::Teacher).unwrap().as_deref(),
        Some("teacher-secret")
    );
    for (task, role) in [
        (&batch, Role::Contributor),
        (&interactive, Role::Contributor),
    ] {
        assert_eq!(
            key(task, role).unwrap().as_deref(),
            Some("contributor-secret")
        );
    }
    // Teacher work in interactive mode needs no key: it is refused first.
    assert_eq!(key(&interactive, Role::Teacher), Err(Error::Policy));

    std::fs::remove_file(keys.join("teacher-key")).unwrap();
    assert_eq!(key(&teacher, Role::Teacher), Err(Error::Credential));
    assert_eq!(
        key(&batch, Role::Contributor).unwrap().as_deref(),
        Some("contributor-secret")
    );

    // A role without an entry and without the shared key file sends no key.
    value.as_object_mut().unwrap().remove("key_file");
    value["key_files"] = json!({"contributor": path("contributor-key")});
    let models = models::tests::models(&value);
    assert_eq!(
        credential(&models, &teacher, Role::Teacher, &[&data_root]).map(|key| key.is_none()),
        Ok(true)
    );
}

#[test]
fn the_durable_scheduler_counts_both_roles_and_uncertain_streams() {
    let tree = TestTree::new();
    let root = tree.root();
    let models = every_role(&[(MODEL_A, 2)]);
    let model = &models.models()[0];
    let barrier = Arc::new(Barrier::new(3));
    let entries = [
        ("teacher", Role::Teacher),
        ("contributor", Role::Contributor),
        ("another", Role::Contributor),
    ];
    let results = thread::scope(|scope| {
        let threads = entries.map(|(run, role)| {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                let task = job(run, MODEL_A, "batch", true);
                barrier.wait();
                Scheduler(&root).update(|state| state.reserve(&task, role, model, 7, [0; 32]))
            })
        });
        threads.map(|thread| thread.join().unwrap())
    });
    let accepted: Vec<_> = results
        .iter()
        .enumerate()
        .filter_map(|(i, key)| key.as_ref().ok().map(|key| (i, key)))
        .collect();
    assert_eq!(accepted.len(), 2);

    let (index, key) = accepted[0];
    let (run, _) = entries[index];
    let partial = job(run, MODEL_A, "batch", true);
    let scheduler = Scheduler(&root);
    scheduler
        .update(|state| state.finish(&partial, key, Outcome::Unknown, at(7), 0, [0; 32]))
        .unwrap();
    // The unresolved request frees its place; its run waits for the same request.
    let role = entries[index].1;
    assert_eq!(
        scheduler.update(|state| state.reserve(&partial, role, model, 1000, [1; 32])),
        Err(Error::Policy)
    );
    assert!(
        scheduler
            .update(|state| state.confirm_cancel(run, "wrong-key"))
            .is_err()
    );
    scheduler
        .update(|state| state.confirm_cancel(run, key))
        .unwrap();
    assert_eq!(
        scheduler.update(|state| state.reserve(&partial, role, model, 1000, [0; 32])),
        Err(Error::Policy)
    );
    let new = job("new", MODEL_A, "interactive", false);
    scheduler
        .update(|state| state.reserve(&new, Role::Contributor, model, 1000, [0; 32]))
        .unwrap();
}

#[test]
fn retry_after_payload_identity_jitter_and_model_parking() {
    let mut state = State::default();
    let task = job("retry", MODEL_B, "batch", false);
    let key = reserve(&mut state, &task, Role::Contributor, 10, [0; 32]).unwrap();
    state
        .finish(&task, &key, Outcome::Retry(Some(60)), at(10), 2, [0; 32])
        .unwrap();
    let again = |state: &mut State, at, payload| {
        reserve(state, &task, Role::Contributor, at, [payload; 32])
    };
    assert_eq!(again(&mut state, 59, 0), Err(Error::Capacity));
    assert_eq!(again(&mut state, 60, 1), Err(Error::Policy));
    assert_eq!(again(&mut state, 60, 0).unwrap(), key);
    state
        .finish(&task, &key, Outcome::Retry(None), at(60), 3, [0; 32])
        .unwrap();
    assert_eq!(again(&mut state, 72, 0), Err(Error::Capacity));
    assert_eq!(again(&mut state, 73, 0).unwrap(), key);
    state
        .finish(
            &task,
            &key,
            Outcome::Retry(None),
            at(73) + std::time::Duration::from_millis(250),
            0,
            [0; 32],
        )
        .unwrap();
    assert_eq!(again(&mut state, 673, 0), Err(Error::Capacity));
    assert_eq!(again(&mut state, 674, 0).unwrap(), key);
    state
        .finish(
            &task,
            &key,
            Outcome::Conflict { completed: true },
            at(674),
            0,
            [0; 32],
        )
        .unwrap();
    // A reply that named another model suspends this model only.
    let another = job("another", MODEL_B, "batch", false);
    assert_eq!(
        reserve(&mut state, &another, Role::Contributor, 10_000, [0; 32]),
        Err(Error::Capacity)
    );
    let elsewhere = job("elsewhere", MODEL_A, "batch", false);
    assert!(reserve(&mut state, &elsewhere, Role::Contributor, 10_000, [0; 32]).is_ok());
}

#[test]
fn recipe_entry_checks_the_full_ledger_before_writing_archive_objects() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("private").unwrap();
    let models = configured();
    let listed = Some(&models);
    let mut task = job("contributor", MODEL_A, "batch", false);
    for (step, id) in ["r1", "r2"].into_iter().enumerate() {
        task.step = step;
        Scheduler(&config)
            .update(|state| {
                let time = 10;
                let key = reserve(state, &task, Role::Contributor, time, [1; 32])?;
                state.finish(
                    &task,
                    &key,
                    Outcome::Completed {
                        id: id.into(),
                        output: Some([3; 32]),
                    },
                    at(time),
                    0,
                    [2; 32],
                )
            })
            .unwrap();
    }
    let raw = |origin: Value| {
        serde_json::to_vec(&json!({
            "run": task.run, "method": "test", "optimizer": "none",
            "settings": ([0u8;32]), "seed": ([0u8;32]),
            "probes": [], "data": [], "origin": origin,
        }))
        .unwrap()
    };
    for requests in [vec![], vec!["r1"], vec!["r2", "r1"]] {
        let input = raw(json!({"type": "model", "model": MODEL_A, "requests": requests}));
        assert_eq!(
            commit_recipe(&data, Scheduler(&config), listed, &input),
            Err(Error::Provenance)
        );
        assert!(data.open_dir("agent-recipe-objects").is_err());
    }
    let input = raw(json!({"type": "model", "model": MODEL_A, "requests": ["r1", "r2"]}));
    // The contributor model must still be listed for a contributor role.
    let teacher_only = models::tests::models(&json!({
        "version": 1, "endpoint": ENDPOINT,
        "models": [{"id": MODEL_A, "roles": ["teacher"]}],
    }));
    for models in [None, Some(&teacher_only)] {
        assert_eq!(
            commit_recipe(&data, Scheduler(&config), models, &input),
            Err(Error::Policy)
        );
    }
    let indexed = commit_recipe(&data, Scheduler(&config), listed, &input).unwrap();
    let null_requests = raw(json!({"type": "model", "model": MODEL_A, "requests": null}));
    assert_eq!(
        commit_recipe(&data, Scheduler(&config), listed, &null_requests),
        Err(Error::Policy)
    );
    let from_ledger = raw(json!({"type": "model", "model": MODEL_A}));
    assert_eq!(
        commit_recipe(&data, Scheduler(&config), listed, &from_ledger).unwrap(),
        indexed
    );
    let (pairs, rest) = indexed.trim().as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    let wire = pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let limits = Limits::default();
    let recipe = Recipe::decode(&wire, &limits).unwrap();
    assert_eq!(
        recipe.contributor,
        Origin::Model {
            model_id: MODEL_A.into(),
            requests: vec!["r1".into()]
        }
    );
    let archive = data.open_dir("agent-recipe-objects").unwrap();
    let mut out = Vec::new();
    nacre_work::read_run_log(
        recipe.settings.try_into().unwrap(),
        &limits,
        1024,
        |hash| {
            let mut bytes = Vec::new();
            archive.open_read(&hex(&hash))?.read_to_end(&mut bytes)?;
            Ok(bytes)
        },
        &mut out,
    )
    .unwrap();
    assert!(out.ends_with(b"\x02r1\x02r2"));
    assert_eq!(
        commit_recipe(&data, Scheduler(&config), listed, &input).unwrap(),
        indexed
    );
}

#[test]
fn workbench_local_blob_digest_matches_exam_wire_bytes() {
    let bytes = b"synthetic immutable content";
    let blob = nacre_exam::Blob {
        data: nacre_codec::BoundedBytes::new(bytes.to_vec()).unwrap(),
    };
    assert_eq!(
        blob_id(bytes),
        nacre_codec::h(HashContext::ExamBlob, &blob.encode_to_vec())
    );
}

#[test]
fn jobs_carry_at_most_one_output_limit_in_the_wire_payload() {
    let models = configured();
    for (count, tokens, completion) in [
        (0, None, None),
        (1, Some(1), None),
        (1, None, Some(262_145)),
        (2, Some(1), Some(1)),
    ] {
        let mut raw = job_json("limit", MODEL_A, "interactive", false);
        raw["chat"]["max_tokens"] = json!(tokens);
        raw["chat"]["max_completion_tokens"] = json!(completion);
        let task: Job = serde_json::from_value(raw).unwrap();
        let admission = task.identify(Role::Contributor, &models).map(Model::id);
        if count == 2 {
            assert_eq!(admission, Err(Error::Policy));
            continue;
        }
        assert_eq!(admission, Ok(MODEL_A));
        let payload = serde_json::to_value(&task.chat).unwrap();
        let fields = payload.as_object().unwrap();
        assert_eq!(
            usize::from(fields.contains_key("max_tokens"))
                + usize::from(fields.contains_key("max_completion_tokens")),
            count
        );
        if count == 1 {
            let name = if tokens.is_some() {
                "max_tokens"
            } else {
                "max_completion_tokens"
            };
            assert_eq!(payload[name], json!(tokens.or(completion)));
        }
    }
}

#[test]
fn a_stop_refuses_dispatch_and_an_interrupted_request_replays_only_with_its_key() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = configured();
    let interrupted = job("interrupted", MODEL_A, "interactive", true);
    let after_stop = job("other-model", MODEL_B, "batch", false);
    let admit = |task: &Job| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Contributor,
                models.model(&task.chat.model).unwrap(),
                models.max_in_flight(),
                [2; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let key = admit(&interrupted).unwrap();
    put(&data, STOP, b"");
    Scheduler(&config)
        .settle(|state| {
            state.observe_stop();
            state.finish(&interrupted, &key, Outcome::Unknown, at(100), 0, [0; 32])
        })
        .unwrap();
    assert_eq!(admit(&after_stop), Err(Error::Capacity));
    assert_eq!(admit(&interrupted), Err(Error::Capacity));
    std::fs::remove_file(tree.0.join(STOP)).unwrap();
    // The interrupted request freed its place; its run resumes with its key.
    let other = admit(&after_stop).unwrap();
    Scheduler(&config)
        .settle(|state| state.finish(&after_stop, &other, Outcome::Unsent, at(100), 0, [0; 32]))
        .unwrap();
    assert_eq!(admit(&interrupted).unwrap(), key);
}

#[test]
fn pausing_training_while_at_capacity_refuses_batch_planning() {
    let node = Unfinished::new();
    let control = node.data.create_dir("contributor").unwrap();
    let busy = job("busy", MODEL_A, "batch", false);
    let planning = job("planning", MODEL_A, "batch", false);
    let key = node.admit(&busy, 1, 100).unwrap();
    assert_eq!(node.admit(&planning, 2, 100), Err(Error::Capacity));
    private::replace(&control, "control.json", br#"{"run":false}"#).unwrap();
    node.settle(&busy, &key, Outcome::Unsent, 100).unwrap();
    assert_eq!(node.admit(&planning, 2, 100), Err(Error::Capacity));
    private::replace(&control, "control.json", br#"{"run":true}"#).unwrap();
    assert!(node.admit(&planning, 2, 100).is_ok());
}

#[cfg(unix)]
#[test]
fn a_capacity_refusal_leaves_no_evidence_and_equivalent_jobs_retry() {
    let node = Unfinished::new();
    let mut list = list();
    list["endpoint"] = "http://127.0.0.1:1/v1/chat/completions".into();
    let models = models::tests::models(&list);
    private::replace(
        &node.config,
        "models.json",
        &serde_json::to_vec(&list).unwrap(),
    )
    .unwrap();
    let busy = job("busy", MODEL_A, "batch", false);
    let key = node.admit(&busy, 1, 100).unwrap();
    let dispatch_job = |input| {
        dispatch(
            &node.data,
            Scheduler(&node.config),
            &[&node.data, &node.config],
            &models,
            Role::Contributor,
            input,
            &mut Reply::new(io::sink(), false),
        )
        .unwrap_err()
    };
    let input = job_json("evidence", MODEL_A, "batch", false).to_string();
    assert_eq!(
        dispatch_job(input.as_bytes()).details(),
        Failure::from(Error::Capacity).details()
    );
    let absent = matches!(
        node.config.open_dir("agent-evidence-v1"),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    );
    node.settle(&busy, &key, Outcome::Unsent, 100).unwrap();
    let retry = format!("{input}\n");
    // The local port refuses the connection after the request is admitted.
    for equivalent in [&retry, &input] {
        assert_eq!(
            dispatch_job(equivalent.as_bytes()).details(),
            Failure::from(Error::Transport).details()
        );
    }
    assert!(absent);
    let mut changed = job_json("evidence", MODEL_A, "batch", false);
    changed["timeout_seconds"] = 60.into();
    assert_eq!(
        dispatch_job(changed.to_string().as_bytes()).details(),
        Failure::from(Error::Provenance).details()
    );
}

#[test]
fn legacy_tool_call_receipts_cannot_authorize_public_origins() {
    let mut state = State::default();
    let task = job("tool", MODEL_A, "interactive", false);
    let key = reserve(&mut state, &task, Role::Contributor, 100, [0; 32]).unwrap();
    state
        .finish(
            &task,
            &key,
            Outcome::Completed {
                id: "old-tool-call".into(),
                output: None,
            },
            at(100),
            0,
            [0; 32],
        )
        .unwrap();
    assert!(matches!(
        state.verified_run(&task.run, Role::Contributor, Some(1), |_| Ok(())),
        Err(Error::Provenance)
    ));
}

#[test]
fn recipe_refuses_before_writing_objects_when_completion_space_is_needed() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    put(
        &config,
        INVENTORY,
        br#"{"version":1,"scripts":{"batch":"builder"}}"#,
    );
    let task = job("reserved", MODEL_A, "interactive", false);
    Scheduler(&config)
        .update(|s| reserve(s, &task, Role::Contributor, 100, [0; 32]))
        .unwrap();
    let archive = tree.0.join("agent-recipe-objects");
    let data_entry = json!({"content":([5;32]),"license":"MIT"});
    let input = serde_json::to_vec(&json!({
        "run":"batch","method":"test","optimizer":"none","settings":([0;32]),"seed":([1;32]),
        "origin":{"type":"script","builder":"builder"},"probes":[],"data":vec![data_entry;1850]
    }))
    .unwrap();
    assert!(input.len() < MAX_BYTES as usize);
    assert!(!archive.exists());
    let attempt = |measured| {
        scheduler::TEST_SPACE.with(|space| {
            space.set(Some(measured));
            let result = commit_recipe(&data, Scheduler(&config), None, &input);
            space.set(None);
            result
        })
    };
    for measured in [(18 * 4096, 4096, None), (256 * 4096, 4096, Some(10))] {
        assert_eq!(attempt(measured), Err(Error::Storage));
        assert!(!archive.exists());
    }
    let committed = attempt((256 * 4096, 4096, Some(20))).unwrap();
    assert_eq!(std::fs::read_dir(archive).unwrap().count(), 2);
    assert_eq!(attempt((0, 4096, Some(0))), Ok(committed));
}

#[test]
fn local_agent_files_can_exceed_the_interface_limit() {
    let n = MAX_BYTES as usize;
    assert_eq!(
        read_bounded(std::io::repeat(b'a').take(n as u64))
            .unwrap()
            .len(),
        n
    );
    assert_eq!(
        read_bounded(std::io::repeat(b'a').take(n as u64 + 1)),
        Err(Error::Storage)
    );
    let tree = TestTree::new();
    let data = tree.root();
    fixtures(&data);
    let file = data
        .create_private("agent-fixtures/contributor/example")
        .unwrap();
    file.set_len(n as u64).unwrap();
    let collect = || fixture_tree(&data, Some(&mut BTreeSet::new())).map(|_| ());
    // The Windows fixture tree pins each input with read-only sharing, so a
    // file that is still open for writing is refused. Close each writer first.
    #[cfg(windows)]
    assert_eq!(collect(), Err(Error::Provenance));
    drop(file);
    assert_eq!(collect(), Ok(()));
    std::fs::OpenOptions::new()
        .write(true)
        .open(tree.0.join("agent-fixtures/contributor/example"))
        .unwrap()
        .set_len(n as u64 + 1)
        .unwrap();
    assert_eq!(collect(), Ok(()));
    let sample = [b"a".as_slice(), &vec![b' '; 32 * 1024], b"b\t"].concat();
    put(&data, "sample", &sample);
    assert_eq!(
        fixture_ids(&data.open_read("sample").unwrap()).unwrap(),
        [blob_id(&sample), blob_id(b"a b")],
    );
}

#[test]
fn retry_after_survives_confirmed_cancellation() {
    for delivery in [
        Outcome::Retry(Some(160)),
        Outcome::AmbiguousOverload {
            resume_at: Some(160),
            conflict: false,
        },
    ] {
        let tree = TestTree::new();
        let root = tree.root();
        let task = job("late", MODEL_B, "batch", true);
        let other = job("other", MODEL_B, "batch", true);
        let admit = |task: &Job, t| {
            Scheduler(&root).update(|state| reserve(state, task, Role::Contributor, t, [1; 32]))
        };
        let key = admit(&task, 100).unwrap();
        Scheduler(&root)
            .settle(|s| s.confirm_cancel(&task.run, &key))
            .unwrap();
        let late =
            Scheduler(&root).settle(|s| s.finish(&task, &key, delivery, at(100), 0, [0; 32]));
        assert_eq!(late, Ok(()));
        assert_eq!(admit(&other, 101), Err(Error::Capacity));
        assert_eq!(admit(&other, 159), Err(Error::Capacity));
        assert_eq!(admit(&task, 160), Err(Error::Policy));
        assert!(admit(&other, 160).is_ok());
    }
}

#[test]
fn output_limits_need_only_a_positive_value_in_either_field() {
    let models = configured();
    for name in ["max_tokens", "max_completion_tokens"] {
        for limit in [0, 1, 262_144, 262_145, u32::MAX] {
            let mut raw = job_json("job", MODEL_A, "interactive", false);
            raw["chat"].as_object_mut().unwrap().remove("max_tokens");
            raw["chat"][name] = json!(limit);
            let task: Job = serde_json::from_value(raw).unwrap();
            assert_eq!(task.identify(Role::Contributor, &models).is_ok(), limit > 0);
        }
    }
}

#[test]
fn run_ids_timeouts_and_efforts_are_the_only_job_bounds() {
    let models = configured();
    for len in [0, 1, 255, 256, 257] {
        let task = job(&"r".repeat(len), MODEL_A, "interactive", false);
        assert_eq!(
            task.identify(Role::Contributor, &models).is_ok(),
            (1..=256).contains(&len)
        );
    }
    let mut task = job("timeout", MODEL_A, "batch", false);
    for timeout in [0, 1, 21_600, 21_601, 604_800] {
        task.timeout_seconds = timeout;
        assert_eq!(task.identify(Role::Teacher, &models).is_ok(), timeout > 0);
    }
    for (effort, allowed) in [
        ("low", true),
        ("xhigh", true),
        ("level_2-fast", true),
        ("", false),
        ("two words", false),
        ("e".repeat(33).as_str(), false),
    ] {
        let mut raw = job_json("effort", MODEL_A, "interactive", false);
        raw["chat"]["reasoning_effort"] = json!(effort);
        let task: Job = serde_json::from_value(raw).unwrap();
        assert_eq!(
            task.identify(Role::Contributor, &models).is_ok(),
            allowed,
            "{effort}"
        );
    }

    // Requests to different models are admitted side by side.
    let models = every_role(&[(MODEL_A, 1), (MODEL_B, 1), (MODEL_C, 1)]);
    let mut state = State::default();
    for (run, model) in [("first", MODEL_A), ("second", MODEL_B), ("third", MODEL_C)] {
        state
            .reserve(
                &job(run, model, "interactive", false),
                Role::Contributor,
                models.model(model).unwrap(),
                77,
                [1; 32],
            )
            .unwrap();
    }
}

#[cfg(windows)]
#[test]
fn win_agent_fixture_tree_pins_input_files_and_directories() {
    use std::{fs, time::Duration};

    let tree = TestTree::new();
    let data = tree.root();
    fixtures(&data);
    let leaf = "agent-fixtures/contributor/input";
    put(&data, leaf, b"before");
    let path = tree.0.join(leaf);
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(123_456);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(time)
        .unwrap();
    let identity = FileIdentity::read(&data.open_read(leaf).unwrap()).unwrap();
    let mut hashes = BTreeSet::new();
    let snapshot = fixture_tree(&data, Some(&mut hashes)).unwrap();
    assert!(hashes.contains(&blob_id(b"before")));
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    assert!(fs::rename(&path, tree.0.join("moved-file")).is_err());
    assert!(
        fs::rename(
            tree.0.join("agent-fixtures/contributor"),
            tree.0.join("moved-dir")
        )
        .is_err()
    );
    assert!(fixture_tree(&data, None).unwrap() == snapshot);
    drop(snapshot);

    fs::rename(&path, tree.0.join("moved-file")).unwrap();
    put(&data, leaf, b"after!");
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(time)
        .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), time);
    assert!(FileIdentity::read(&data.open_read(leaf).unwrap()).unwrap() != identity);
    hashes.clear();
    fixture_tree(&data, Some(&mut hashes)).unwrap();
    assert!(hashes.contains(&blob_id(b"after!")));
}

#[cfg(windows)]
#[test]
fn win_agent_same_volume_charges_outstanding_work_once() {
    use crate::local::agent::scheduler::TEST_SPACE;

    let tree = TestTree::new();
    let parent = tree.root();
    let config = parent.private_child("config", true).unwrap();
    let data = parent.private_child("data", true).unwrap();
    assert!(storage::same_volume(&config, &data).unwrap());
    let task = job("using-volume", MODEL_A, "interactive", false);
    Scheduler(&config)
        .update(|state| reserve(state, &task, Role::Contributor, 100, [0; 32]))
        .unwrap();
    Scheduler(&config)
        .update(|state| {
            // The individual file fits. The outstanding settlement on this
            // volume claims the same available blocks, so a new recipe cannot.
            TEST_SPACE.set(Some((2 * 4096, 4096, None)));
            let same = state
                .recipe_space(&data, false)
                .map(|mut charge| charge(16));
            TEST_SPACE.set(None);
            assert!(matches!(same, Err(Error::Storage)));
            if let Some(path) = std::env::var_os("NACRE_TEST_AGENT_OTHER_VOLUME") {
                let path = Path::new(&path);
                let other = Root::open_native(path).unwrap_or_else(|error| {
                    panic!(
                        "open second fixed NTFS fixture volume {}: {error}",
                        path.display()
                    )
                });
                assert!(
                    !storage::same_volume(&config, &other).unwrap(),
                    "expected a separate fixed NTFS fixture volume at {}",
                    path.display()
                );
                TEST_SPACE.set(Some((2 * 4096, 4096, None)));
                let remote = state
                    .recipe_space(&other, false)
                    .and_then(|mut charge| charge(16));
                TEST_SPACE.set(None);
                assert_eq!(remote, Ok(()));
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn the_selection_names_ids_roles_and_planners_but_no_route() {
    let mut value = list();
    value["key_file"] = json!("/fixture/key");
    value["models"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": MODEL_C, "roles": ["teacher"]}));
    let models = models::tests::models(&value);
    let read = |steering: &str| -> Value {
        serde_json::from_str(&selection(Some(&models), steering)).unwrap()
    };
    let auto = read("auto");
    assert_eq!(
        auto,
        json!({
            "configured": true,
            "models": [
                {"id": MODEL_A, "roles": ["interactive", "contributor", "teacher"], "max_in_flight": 1},
                {"id": MODEL_B, "roles": ["contributor"], "max_in_flight": 2},
                {"id": MODEL_C, "roles": ["teacher"], "max_in_flight": 1},
            ],
            "steering": "auto",
            "planners": [MODEL_A, MODEL_B],
            "teachers": [MODEL_A, MODEL_C],
        })
    );
    let text = auto.to_string();
    for secret in [ENDPOINT, "/fixture/key", "X-Example-Route", "batch"] {
        assert!(!text.contains(secret), "{secret}");
    }
    assert_eq!(read(MODEL_B)["planners"], json!([MODEL_B]));
    assert_eq!(read("off")["planners"], json!([]));
    let off: Value = serde_json::from_str(&selection(None, "auto")).unwrap();
    assert_eq!(
        off,
        json!({"configured": false, "models": [], "steering": "auto", "planners": [], "teachers": []})
    );
}

/// A full model list makes a selection longer than generic text may be; it
/// prints whole, as the reply of a teacher or contributor job does, while the
/// other agent operations keep the generic text bound.
#[test]
fn a_full_selection_and_model_replies_print_as_documents() {
    use crate::failure::{Output, write_success_text};

    let entries: Vec<_> = (0..MAX_MODELS)
        .map(|index| {
            json!({"id": format!("{index:02}{}", "m".repeat(MAX_ID_BYTES - 2)),
                   "roles": ["interactive", "contributor", "teacher"], "max_in_flight": 8})
        })
        .collect();
    let models =
        models::tests::models(&json!({"version": 1, "endpoint": ENDPOINT, "models": entries}));
    let text = selection(Some(&models), "auto");
    assert!(text.len() > 4096, "{}", text.len());
    let operation = |name: &str| output(&[name, "--data", "/data"].map(OsString::from));
    let mut printed = Vec::new();
    write_success_text(&mut printed, &text, operation("models")).unwrap();
    let envelope: Value = serde_json::from_slice(&printed).unwrap();
    assert_eq!(envelope["data"]["text"], text.as_str());
    assert_eq!(operation("teacher"), Output::Document);
    assert_eq!(operation("contributor"), Output::Document);
    for name in [
        "recipe",
        "check-post",
        "check-pool",
        "pack-history",
        "fingerprint",
    ] {
        assert_eq!(operation(name), Output::Text, "{name}");
    }
}

#[test]
fn a_changed_list_refuses_the_reservation_of_a_job_checked_against_the_old_one() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = configured();
    let task = job("changed-list", MODEL_B, "batch", false);
    let admit = || {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                &task,
                Role::Contributor,
                models.model(MODEL_B).unwrap(),
                models.max_in_flight(),
                [3; 32],
                holder,
                || {
                    same_list(&config, &models)?;
                    Ok(100)
                },
            )
        })
    };
    let mut lower = list();
    lower["models"][1]["max_in_flight"] = json!(1);
    put(&config, models::FILE, &serde_json::to_vec(&lower).unwrap());
    assert_eq!(admit(), Err(Error::Policy));
    std::fs::remove_file(tree.0.join("config").join(models::FILE)).unwrap();
    put(&config, models::FILE, &serde_json::to_vec(&list()).unwrap());
    assert!(admit().is_ok());
}

/// A list of the two example models with one request in flight across both.
fn one_at_a_time() -> Models {
    let mut value = list();
    value["max_in_flight"] = json!(1);
    models::tests::models(&value)
}

fn completed(id: &str) -> Outcome {
    Outcome::Completed {
        id: id.into(),
        output: None,
    }
}

/// A request whose outcome is unknown, such as one its timeout cut, frees
/// its place at once. Its run continues only with the same request, which
/// is sent again with the same idempotency key.
#[test]
fn an_unknown_outcome_frees_its_place_and_replays_only_with_its_key() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = one_at_a_time();
    let task = job("timed-out", MODEL_A, "batch", false);
    let other = job("other", MODEL_B, "batch", false);
    let admit = |task: &Job, payload: u8| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Contributor,
                models.model(&task.chat.model).unwrap(),
                models.max_in_flight(),
                [payload; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let settle = |task: &Job, key: &str, outcome| {
        Scheduler(&config).settle(|state| state.finish(task, key, outcome, at(100), 0, [0; 32]))
    };
    let key = admit(&task, 1).unwrap();
    settle(&task, &key, Outcome::Unknown).unwrap();
    let other_key = admit(&other, 2).unwrap();
    settle(&other, &other_key, completed("fixture-receipt")).unwrap();
    // Another request at that step is refused; the same one keeps its key.
    assert_eq!(admit(&task, 3), Err(Error::Policy));
    assert_eq!(admit(&task, 1).unwrap(), key);
    settle(&task, &key, Outcome::Unknown).unwrap();
    // The owner can still confirm its cancellation, which ends the run.
    assert!(
        Scheduler(&config)
            .settle(|state| state.confirm_cancel(&task.run, "wrong-key"))
            .is_err()
    );
    Scheduler(&config)
        .settle(|state| state.confirm_cancel(&task.run, &key))
        .unwrap();
    assert_eq!(admit(&task, 1), Err(Error::Policy));
    assert!(admit(&job("third", MODEL_B, "batch", false), 2).is_ok());
}

/// One model at a time on a fresh scheduler: admit a request of `task`
/// with this payload at `now`, and record its outcome at `now`.
struct Unfinished {
    holders: Holders,
    data: Root,
    config: Root,
    models: Models,
    _tree: TestTree,
}

impl Unfinished {
    fn new() -> Self {
        let tree = TestTree::new();
        let data = tree.root();
        let config = data.create_dir("config").unwrap();
        Self {
            holders: Holders::default(),
            data,
            config,
            models: one_at_a_time(),
            _tree: tree,
        }
    }

    fn admit(&self, task: &Job, payload: u8, now: u64) -> Result<String> {
        self.holders.keep(&self.config, |holder| {
            reserve_dispatch(
                &self.data,
                &Scheduler(&self.config),
                task,
                Role::Contributor,
                self.models.model(&task.chat.model).unwrap(),
                self.models.max_in_flight(),
                [payload; 32],
                holder,
                || Ok(now),
            )
        })
    }

    fn settle(&self, task: &Job, key: &str, outcome: Outcome, now: u64) -> Result<()> {
        Scheduler(&self.config)
            .settle(|state| state.finish(task, key, outcome, at(now), 0, [0; 32]))
    }
}

/// A complete reply without a finished answer, such as one cut at
/// max_tokens, records nothing at its step. The identical request is asked
/// again there under a new idempotency key, and its finished reply
/// completes the step.
#[test]
fn an_unfinished_reply_lets_the_identical_request_finish_under_a_new_key() {
    let node = Unfinished::new();
    let task = job("unfinished", MODEL_A, "batch", false);
    let first = node.admit(&task, 1, 100).unwrap();
    node.settle(&task, &first, Outcome::Unfinished, 100)
        .unwrap();
    assert_eq!(refusal(&Outcome::Unfinished, None), Error::Unfinished);
    let second = node.admit(&task, 1, 100).unwrap();
    assert_ne!(second, first);
    node.settle(&task, &second, completed("fixture-receipt"), 100)
        .unwrap();
    // The step is complete: the run continues at its next step only.
    assert_eq!(node.admit(&task, 1, 100), Err(Error::Policy));
    let next = Job {
        step: 1,
        ..job("unfinished", MODEL_A, "batch", false)
    };
    assert!(node.admit(&next, 2, 100).is_ok());
}

#[test]
fn a_teacher_shard_counts_fresh_keys_and_recovers_the_last_key_at_capacity() {
    let node = Unfinished::new();
    let mut task = job("shard", MODEL_A, "batch", false);
    let admit = |task: &Job| {
        let scheduler = Scheduler(&node.config);
        scheduler.update(|state| reserve(state, task, Role::Teacher, 100, [1; 32]))
    };
    let unfinished = admit(&task).unwrap();
    node.settle(&task, &unfinished, Outcome::Unfinished, 100)
        .unwrap();
    for step in 0..249 {
        task.step = step;
        let key = admit(&task).unwrap();
        assert_ne!(key, unfinished);
        if step == 248 {
            node.settle(&task, &key, Outcome::Unknown, 100).unwrap();
            assert_eq!(admit(&task).unwrap(), key);
        }
        node.settle(&task, &key, completed("fixture-receipt"), 100)
            .unwrap();
    }
    task.step = 249;
    assert_eq!(admit(&task), Err(Error::Policy));
}

/// The identical request may be asked again at most three times. After a
/// fourth reply without a finished answer, its run cannot continue at that
/// step. Each attempt comes after the 600 s park of a third failure.
#[test]
fn a_fourth_unfinished_reply_is_refused_another_attempt() {
    let node = Unfinished::new();
    let task = job("unfinished", MODEL_A, "batch", false);
    let mut keys = std::collections::BTreeSet::new();
    for attempt in 0..4 {
        let now = 100 + 1_000 * attempt;
        let key = node.admit(&task, 1, now).unwrap();
        assert!(keys.insert(key.clone()), "a reused idempotency key");
        node.settle(&task, &key, Outcome::Unfinished, now).unwrap();
    }
    assert_eq!(node.admit(&task, 1, 10_000), Err(Error::Policy));
}

/// Only the identical request follows a reply without a finished answer.
/// Another request at that step is refused as before, and the refusal
/// leaves the identical request its new attempt.
#[test]
fn a_changed_request_after_an_unfinished_reply_is_refused() {
    let node = Unfinished::new();
    let task = job("unfinished", MODEL_A, "batch", false);
    let key = node.admit(&task, 1, 100).unwrap();
    node.settle(&task, &key, Outcome::Unfinished, 100).unwrap();
    assert_eq!(node.admit(&task, 2, 100), Err(Error::Policy));
    let again = node.admit(&task, 1, 100).unwrap();
    assert_ne!(again, key);
}

/// A client error status or a reply that is no chat completion of the
/// requested model is rejected: final, the identical request is refused at
/// that step. Each class names itself in its message.
#[test]
fn a_rejected_reply_is_final() {
    let node = Unfinished::new();
    let task = job("rejected", MODEL_A, "batch", false);
    let key = node.admit(&task, 1, 100).unwrap();
    node.settle(&task, &key, Outcome::Failed, 100).unwrap();
    assert_eq!(node.admit(&task, 1, 100), Err(Error::Policy));
    assert_eq!(refusal(&Outcome::Failed, None), Error::Rejected);
    assert_eq!(
        refusal(&Outcome::Conflict { completed: true }, None),
        Error::Rejected
    );
    // An incomplete reply of another model has no verified outcome.
    assert_eq!(
        refusal(&Outcome::Conflict { completed: false }, None),
        Error::Transport
    );
    #[cfg(unix)]
    for (error, phrase) in [
        (Error::Transport, "has no verified outcome"),
        (Error::Unfinished, "ended without a finished answer"),
        (Error::Rejected, "the run cannot continue"),
    ] {
        let Failure::Agent(message) = Failure::from(error) else {
            panic!("an agent refusal");
        };
        assert!(message.contains(phrase), "{message}");
    }
}

/// A reply that arrives while another caller holds the scheduler lock for
/// longer than an admission waits is still settled, so the completed
/// request never stays in flight.
#[test]
fn settling_waits_for_the_lock_longer_than_an_admission() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = one_at_a_time();
    let task = job("held", MODEL_A, "batch", false);
    let other = job("other", MODEL_B, "batch", false);
    let admit = |task: &Job| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Contributor,
                models.model(&task.chat.model).unwrap(),
                models.max_in_flight(),
                [4; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let key = admit(&task).unwrap();
    let held = Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            Scheduler(&config).update(|_| {
                held.wait();
                thread::sleep(std::time::Duration::from_secs(6));
                Ok(())
            })
        });
        held.wait();
        Scheduler(&config)
            .settle(|state| {
                state.finish(
                    &task,
                    &key,
                    completed("fixture-receipt"),
                    at(100),
                    0,
                    [0; 32],
                )
            })
            .unwrap();
    });
    admit(&other).unwrap();
}

/// A `nacre agent` process that ends without recording its outcome, for
/// example when a signal stops it mid-request, gives its place back: the
/// next admission finds its holder lock free and takes the request as one
/// whose outcome is unknown. Its run continues only with the same request
/// under the same key. A place whose process is still running stays held.
#[test]
fn a_place_whose_process_ended_unrecorded_is_freed() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let models = one_at_a_time();
    let task = job("signalled", MODEL_A, "batch", false);
    let next = job("next", MODEL_A, "batch", false);
    let admit = |task: &Job, payload: u8, holder: &scheduler::Holder| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Teacher,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [payload; 32],
            holder,
            || Ok(100),
        )
    };
    let ended = Scheduler(&config).hold().unwrap();
    let key = admit(&task, 1, &ended).unwrap();
    // While its process holds the lock, the one place stays taken.
    let running = Scheduler(&config).hold().unwrap();
    assert_eq!(admit(&next, 2, &running), Err(Error::Capacity));
    drop(running);
    // The process ends without settling: its lock is free, and the next
    // admission, which may take that same lock, frees the place.
    drop(ended);
    let holder = Scheduler(&config).hold().unwrap();
    let next_key = admit(&next, 2, &holder).unwrap();
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &next,
                &next_key,
                completed("fixture-receipt"),
                at(100),
                0,
                [0; 32],
            )
        })
        .unwrap();
    // The abandoned request may have reached the model: another request at
    // its step is refused, and the same one is asked again with its key.
    assert_eq!(admit(&task, 3, &holder), Err(Error::Policy));
    assert_eq!(admit(&task, 1, &holder).unwrap(), key);
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &task,
                &key,
                completed("fixture-receipt-2"),
                at(100),
                0,
                [0; 32],
            )
        })
        .unwrap();
}

/// A reservation that names no holder, as an earlier version writes it, may
/// still have that version's `nacre agent` waiting on the endpoint: it stays
/// counted, also across refused admissions, and that process settles it as
/// usual. One whose process ended is freed once it is older than
/// `LEGACY_REQUEST_SECONDS`, counted from when this version first found it,
/// and its run continues only with the same request under the same key.
#[test]
fn an_earlier_versions_place_stays_until_older_than_any_request() {
    use scheduler::LEGACY_REQUEST_SECONDS;

    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holder = Scheduler(&config).hold().unwrap();
    let models = one_at_a_time();
    let admit = |task: &Job, payload: u8, now: u64| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Teacher,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [payload; 32],
            &holder,
            || Ok(now),
        )
    };
    // An earlier version records the origin of a public batch run, as this
    // one does, but no holder.
    let origin = evidence_domain(&data).unwrap();
    let earlier = |task: &Job, payload: u8| {
        Scheduler(&config)
            .update(|state| {
                state.reserve_from(
                    task,
                    Role::Teacher,
                    models.model(MODEL_A).unwrap(),
                    100,
                    ([payload; 32], Some(origin)),
                )
            })
            .unwrap()
    };
    let settle = |task: &Job, key: &str, receipt: &str| {
        Scheduler(&config)
            .settle(|state| state.finish(task, key, completed(receipt), at(100), 0, [0; 32]))
            .unwrap()
    };

    // The earlier version's process is still waiting on its request.
    let waiting = job("earlier-waiting", MODEL_A, "batch", false);
    let waiting_key = earlier(&waiting, 5);
    let next = job("next", MODEL_A, "batch", false);
    for now in [100, 100 + LEGACY_REQUEST_SECONDS] {
        assert_eq!(admit(&next, 6, now), Err(Error::Capacity), "{now}");
    }
    settle(&waiting, &waiting_key, "earlier-receipt");
    let next_key = admit(&next, 6, 200).unwrap();
    settle(&next, &next_key, "next-receipt");

    // The earlier version's process ended without settling.
    let ended = job("earlier-ended", MODEL_A, "batch", false);
    let ended_key = earlier(&ended, 7);
    let other = job("other", MODEL_A, "batch", false);
    let control = data.create_dir("contributor").unwrap();
    put(&control, "control.json", br#"{"run":false}"#);
    let in_flight = || {
        Scheduler(&config)
            .settle(|state| Ok(state.in_flight()))
            .unwrap()
    };
    assert_eq!(admit(&other, 8, 1_000), Err(Error::Capacity));
    assert_eq!(
        admit(&other, 8, 1_000 + LEGACY_REQUEST_SECONDS),
        Err(Error::Capacity)
    );
    assert_eq!(in_flight(), 1);
    assert_eq!(
        admit(&other, 8, 1_001 + LEGACY_REQUEST_SECONDS),
        Err(Error::Capacity)
    );
    assert_eq!(in_flight(), 0);
    private::replace(&control, "control.json", br#"{"run":true}"#).unwrap();
    let other_key = admit(&other, 8, 1_001 + LEGACY_REQUEST_SECONDS).unwrap();
    settle(&other, &other_key, "other-receipt");
    // Its request may have reached the model.
    assert_eq!(admit(&ended, 9, 9_000), Err(Error::Policy));
    assert_eq!(admit(&ended, 7, 9_000).unwrap(), ended_key);
}

/// A reply that the caller does not receive, because it closed the pipe
/// before the reply was written, completes no step: its place is free, and
/// only the same request, under the same key, fetches the reply again. A
/// reply written and flushed completes its step, as raw text or in the
/// `--json` envelope.
#[test]
fn a_reply_the_caller_does_not_receive_completes_no_step() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = one_at_a_time();
    let admit = |task: &Job, payload: u8| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Teacher,
                models.model(MODEL_A).unwrap(),
                models.max_in_flight(),
                [payload; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let text = "A reply from the model.";
    let deliver_to = |task: &Job, key: &str, out: &mut Reply<&mut dyn Write>| {
        deliver(
            &data,
            &Scheduler(&config),
            task,
            key,
            [0; 32],
            client::Delivery {
                outcome: completed("fixture-receipt"),
                response: Some(text.into()),
                refusal: None,
            },
            false,
            out,
        )
    };
    let mut task = job("unread", MODEL_A, "batch", false);
    let key = admit(&task, 1).unwrap();
    for json in [false, true] {
        let (reader, mut writer) = io::pipe().unwrap();
        drop(reader);
        let mut closed = Reply::new(&mut writer as &mut dyn Write, json);
        assert!(matches!(
            deliver_to(&task, &key, &mut closed),
            Err(Failure::OutputUnavailable)
        ));
        assert_eq!(closed.json_failure(), json);
        // Another request at that step is refused; the same one keeps its key.
        assert_eq!(admit(&task, 2), Err(Error::Policy));
        assert_eq!(admit(&task, 1).unwrap(), key);
    }
    let mut written = Vec::new();
    let mut plain = Reply::new(&mut written as &mut dyn Write, false);
    deliver_to(&task, &key, &mut plain).unwrap();
    assert_eq!(written, text.as_bytes());
    assert_eq!(admit(&task, 1), Err(Error::Policy));
    task.step = 1;
    let key = admit(&task, 3).unwrap();
    let mut written = Vec::new();
    let mut json = Reply::new(&mut written as &mut dyn Write, true);
    deliver_to(&task, &key, &mut json).unwrap();
    let envelope: Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(envelope["data"]["text"], text);
    assert_eq!(admit(&task, 3), Err(Error::Policy));
}

#[test]
fn a_flushed_json_reply_keeps_settlement_errors_off_stdout_and_can_recover() {
    struct BlockSettlementAfterFlush<'a> {
        bytes: Vec<u8>,
        config: &'a Root,
    }

    impl Write for BlockSettlementAfterFlush<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            // Block the settlement staging file after the reply reaches stdout.
            self.config.create_dir("agent-scheduler-staged-v1.json")?;
            Ok(())
        }
    }

    let node = Unfinished::new();
    let scheduler = Scheduler(&node.config);
    let mut list = list();
    list["endpoint"] = "http://127.0.0.1:1/v1/chat/completions".into();
    private::replace(
        &node.config,
        "models.json",
        &serde_json::to_vec(&list).unwrap(),
    )
    .unwrap();
    let models = models::tests::models(&list);
    let request = job_json("flushed", MODEL_A, "batch", false).to_string();
    let task: Job = decode(request.as_bytes()).unwrap();
    let payload = client::payload(&task).unwrap();
    let input = client::input_digest(&payload);
    let binding = request_binding(&task, &payload);
    let origin = evidence_domain(&node.data).unwrap();
    let mut capture = evidence::Capture::open(&scheduler, &task, origin, binding).unwrap();
    let holder = scheduler.hold().unwrap();
    let key = reserve_dispatch(
        &node.data,
        &scheduler,
        &task,
        Role::Contributor,
        models.model(MODEL_A).unwrap(),
        models.max_in_flight(),
        binding,
        &holder,
        || Ok(100),
    )
    .unwrap();
    capture.publish_request(&task, request.as_bytes()).unwrap();
    let text = json!({
        "id": "fixture-receipt", "model": MODEL_A, "choices": [{
            "index":0, "message":{"content":"fixture reply"}, "finish_reason":"stop",
        }],
    })
    .to_string();
    let delivery = client::checked_saved_reply(&task, &text).unwrap();
    capture.retain(&key, &delivery).unwrap();
    let mut reply = Reply::new(
        BlockSettlementAfterFlush {
            bytes: Vec::new(),
            config: &node.config,
        },
        true,
    );
    let failure = deliver(
        &node.data, &scheduler, &task, &key, input, delivery, false, &mut reply,
    )
    .unwrap_err();
    assert_eq!(failure.details(), Failure::from(Error::Storage).details(),);
    let envelope: Value = serde_json::from_slice(&reply.out.bytes).unwrap();
    assert_eq!(envelope["data"]["text"], text);
    assert!(!reply.json_failure());
    std::fs::remove_dir(node._tree.0.join("config/agent-scheduler-staged-v1.json")).unwrap();
    assert_eq!(
        capture.completed(&task, Role::Contributor, input).unwrap(),
        None
    );
    drop(holder);
    let recover = |request: &str| {
        let mut recovered = Reply::new(Vec::new(), true);
        dispatch(
            &node.data,
            Scheduler(&node.config),
            &[&node.data, &node.config],
            &models,
            Role::Contributor,
            request.as_bytes(),
            &mut recovered,
        )
        .unwrap();
        assert_eq!(recovered.out, reply.out.bytes);
    };
    recover(&request);
    assert_eq!(
        capture.completed(&task, Role::Contributor, input).unwrap(),
        Some(text)
    );
    let control = node.data.create_dir("contributor").unwrap();
    private::replace(&control, "control.json", br#"{"run":false}"#).unwrap();
    recover(&format!("{request}\n"));
}

/// A complete reply saved before it reached the caller is delivered again
/// under its original key, from the saved copy: neither paused training nor
/// a model with no free place refuses it, as nothing is sent. That holds
/// for a reply whose output closed and for one whose process ended first. A
/// new request is still refused while training is paused.
#[test]
fn a_saved_reply_reaches_the_caller_while_training_is_paused() {
    let node = Unfinished::new();
    let scheduler = Scheduler(&node.config);
    let mut list = list();
    list["endpoint"] = "http://127.0.0.1:1/v1/chat/completions".into();
    private::replace(
        &node.config,
        "models.json",
        &serde_json::to_vec(&list).unwrap(),
    )
    .unwrap();
    let models = models::tests::models(&list);
    let origin = evidence_domain(&node.data).unwrap();
    // Admit the first step of `run` and save its complete reply, as
    // `dispatch` does before delivery.
    let save = |run: &str, model: &str| {
        let request = job_json(run, model, "batch", false).to_string();
        let task: Job = decode(request.as_bytes()).unwrap();
        let payload = client::payload(&task).unwrap();
        let binding = request_binding(&task, &payload);
        let mut capture = evidence::Capture::open(&scheduler, &task, origin, binding).unwrap();
        let holder = scheduler.hold().unwrap();
        let key = reserve_dispatch(
            &node.data,
            &scheduler,
            &task,
            Role::Contributor,
            models.model(model).unwrap(),
            models.max_in_flight(),
            binding,
            &holder,
            || Ok(100),
        )
        .unwrap();
        capture.publish_request(&task, request.as_bytes()).unwrap();
        let text = json!({
            "id": format!("receipt-{run}"), "model": model, "choices": [{
                "index":0, "message":{"content":"fixture reply"}, "finish_reason":"stop",
            }],
        })
        .to_string();
        let delivery = client::checked_saved_reply(&task, &text).unwrap();
        capture.retain(&key, &delivery).unwrap();
        (request, text, task, key, holder, delivery)
    };
    let (closed, closed_text, task, key, holder, delivery) = save("closed", MODEL_A);
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    assert!(matches!(
        deliver(
            &node.data,
            &scheduler,
            &task,
            &key,
            client::input_digest(&client::payload(&task).unwrap()),
            delivery,
            false,
            &mut Reply::new(BufWriter::new(writer), false),
        ),
        Err(Failure::OutputUnavailable)
    ));
    drop(holder);
    // Another run takes the first model's only place.
    node.admit(&job("busy", MODEL_A, "interactive", false), 1, 100)
        .unwrap();
    // This process ends before it delivers or records anything.
    let (ended, ended_text, ..) = save("ended", MODEL_B);
    let control = node.data.create_dir("contributor").unwrap();
    private::replace(&control, "control.json", br#"{"run":false}"#).unwrap();
    let send = |request: &str| {
        let mut reply = Reply::new(Vec::new(), false);
        dispatch(
            &node.data,
            Scheduler(&node.config),
            &[&node.data, &node.config],
            &models,
            Role::Contributor,
            request.as_bytes(),
            &mut reply,
        )
        .map(|()| reply.out)
    };
    for (request, text) in [(&ended, &ended_text), (&closed, &closed_text)] {
        assert_eq!(send(request).unwrap(), text.as_bytes());
        // The step is complete: its reply is read back as such.
        assert_eq!(send(request).unwrap(), text.as_bytes());
    }
    let mut next = job_json("closed", MODEL_A, "batch", false);
    next["step"] = 1.into();
    for fresh in [next, job_json("fresh", MODEL_B, "batch", false)] {
        assert_eq!(
            send(&fresh.to_string()).unwrap_err().details(),
            Failure::from(Error::Capacity).details()
        );
    }
}

/// A run keeps the provenance mode of its first step. A public step after
/// a private one would have no origin to verify its evidence against, so it
/// is refused before dispatch; a fresh run takes it.
#[test]
fn a_run_keeps_the_provenance_mode_it_started_with() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let holders = Holders::default();
    let models = configured();
    let admit = |task: &Job, payload: u8| {
        holders.keep(&config, |holder| {
            reserve_dispatch(
                &data,
                &Scheduler(&config),
                task,
                Role::Contributor,
                models.model(MODEL_A).unwrap(),
                models.max_in_flight(),
                [payload; 32],
                holder,
                || Ok(100),
            )
        })
    };
    let complete = |task: &Job, key: &str| {
        Scheduler(&config)
            .settle(|state| {
                state.finish(task, key, completed("fixture-receipt"), at(100), 0, [0; 32])
            })
            .unwrap();
    };
    for (run, first) in [("private-first", false), ("public-first", true)] {
        let mut task = job(run, MODEL_A, "batch", false);
        task.public_provenance = first;
        let key = admit(&task, 1).unwrap();
        complete(&task, &key);
        task.step = 1;
        task.public_provenance = !first;
        assert_eq!(admit(&task, 2), Err(Error::Policy));
        task.public_provenance = first;
        let key = admit(&task, 2).unwrap();
        complete(&task, &key);
    }
    let fresh = job("public-fresh", MODEL_A, "batch", false);
    assert!(admit(&fresh, 2).is_ok());
}

/// A completed reply too large for the command's result is never recorded
/// as a completed step: the request is refused as too large. With `--json`
/// the bound is the whole envelope; without it the text prints as it is, so
/// only the raw bound applies. A reply that fits is delivered as it is. A
/// request the endpoint refused as busy before processing it is refused for
/// capacity.
#[test]
fn only_a_reply_that_prints_completes_its_step() {
    use crate::local::manifest::schema::JSON_BYTES;

    let delivered = |text: &str, json: bool| {
        deliverable(
            client::Delivery {
                outcome: completed("fixture-receipt"),
                response: Some(text.into()),
                refusal: None,
            },
            &Reply::new(io::sink(), json),
        )
    };
    let refused = |delivery: client::Delivery| {
        assert!(delivery.response.is_none());
        assert!(matches!(delivery.outcome, Outcome::Failed));
        assert_eq!(delivery.refusal, Some(Error::OutputTooLarge));
        assert!(matches!(
            Failure::from(delivery.refusal.unwrap()),
            Failure::OutputTooLarge
        ));
    };
    let printed = |delivery: client::Delivery, text: &str| {
        assert_eq!(delivery.response.as_deref(), Some(text));
        assert!(matches!(delivery.outcome, Outcome::Completed { .. }));
    };
    // Each quote prints as two bytes in the envelope: half of it does not
    // fit. Nine MiB of backslashes take eighteen there.
    let large = "\"".repeat(JSON_BYTES / 2);
    let backslashes = "\\".repeat(9 << 20);
    for text in [&large, &backslashes] {
        refused(delivered(text, true));
        printed(delivered(text, false), text);
    }
    let fits = "\"".repeat(JSON_BYTES / 2 - 64);
    printed(delivered(&fits, true), &fits);
    let raw = "x".repeat(JSON_BYTES);
    printed(delivered(&raw, false), &raw);
    refused(delivered(&format!("{raw}x"), false));
    assert_eq!(refusal(&Outcome::Retry(None), None), Error::Capacity);
    assert_eq!(refusal(&Outcome::Unknown, None), Error::Transport);
    assert_eq!(
        refusal(&Outcome::Retry(None), Some(Error::OutputTooLarge)),
        Error::OutputTooLarge
    );
}
