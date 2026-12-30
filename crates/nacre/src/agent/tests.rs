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

/// A holder lock kept for the rest of the test, as a `nacre agent` process
/// keeps its own while its request is in flight.
pub(super) fn held(config: &Root) -> &'static scheduler::Holder {
    Box::leak(Box::new(Scheduler(config).hold().unwrap()))
}

pub(super) fn fixtures(root: &Root) {
    for role in [Role::Contributor, Role::Teacher] {
        root.create_dir(role.fixtures()).unwrap();
    }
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
    let mut value = list();
    value["max_in_flight"] = json!(1);
    let models = models::tests::models(&value);
    let teacher = job("teacher", MODEL_A, "batch", false);
    let contributor = job("contributor", MODEL_B, "batch", false);
    let admit = |task: &Job, role: Role, total: Option<usize>| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            role,
            models.model(&task.chat.model).unwrap(),
            total,
            [6; 32],
            held(&config),
            || Ok(100),
        )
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
    let models = configured();
    let interrupted = job("interrupted", MODEL_A, "interactive", true);
    let after_stop = job("other-model", MODEL_B, "batch", false);
    let admit = |task: &Job| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Contributor,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [2; 32],
            held(&config),
            || Ok(100),
        )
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
    let models = configured();
    let task = job("changed-list", MODEL_B, "batch", false);
    let admit = || {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            &task,
            Role::Contributor,
            models.model(MODEL_B).unwrap(),
            models.max_in_flight(),
            [3; 32],
            held(&config),
            || {
                same_list(&config, &models)?;
                Ok(100)
            },
        )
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
    let models = one_at_a_time();
    let task = job("timed-out", MODEL_A, "batch", false);
    let other = job("other", MODEL_B, "batch", false);
    let admit = |task: &Job, payload: u8| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Contributor,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [payload; 32],
            held(&config),
            || Ok(100),
        )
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

/// A reply that arrives while another caller holds the scheduler lock for
/// longer than an admission waits is still settled, so the completed
/// request never stays in flight.
#[test]
fn settling_waits_for_the_lock_longer_than_an_admission() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    let models = one_at_a_time();
    let task = job("held", MODEL_A, "batch", false);
    let other = job("other", MODEL_B, "batch", false);
    let admit = |task: &Job| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Contributor,
            models.model(&task.chat.model).unwrap(),
            models.max_in_flight(),
            [4; 32],
            held(&config),
            || Ok(100),
        )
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
/// under the same key. A place whose process is still running stays held,
/// and so does none of an earlier version's reservations, which name no
/// holder.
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
    // A reservation that names no holder, as an earlier version wrote it, is
    // freed the same way.
    let legacy = job("legacy", MODEL_A, "batch", false);
    Scheduler(&config)
        .update(|state| {
            state.reserve(
                &legacy,
                Role::Teacher,
                models.model(MODEL_A).unwrap(),
                100,
                [5; 32],
            )
        })
        .unwrap();
    let after = job("after-legacy", MODEL_A, "batch", false);
    let after_key = admit(&after, 6, &holder).unwrap();
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &after,
                &after_key,
                completed("fixture-receipt-3"),
                at(100),
                0,
                [0; 32],
            )
        })
        .unwrap();
}

/// A completed reply too large for the command's result envelope is never
/// recorded as a completed step: the request is refused as too large. A
/// reply that fits is delivered as it is. A request the endpoint refused as
/// busy before processing it is refused for capacity.
#[test]
fn only_a_reply_that_prints_completes_its_step() {
    use crate::local::manifest::schema::JSON_BYTES;

    let delivered = |text: String| {
        deliverable(client::Delivery {
            outcome: completed("fixture-receipt"),
            response: Some(text),
            refusal: None,
        })
    };
    // Each quote prints as two bytes: half the envelope does not fit.
    let large = delivered("\"".repeat(JSON_BYTES / 2));
    assert!(large.response.is_none());
    assert!(matches!(large.outcome, Outcome::Failed));
    assert_eq!(large.refusal, Some(Error::OutputTooLarge));
    assert!(matches!(
        Failure::from(large.refusal.unwrap()),
        Failure::OutputTooLarge
    ));
    let fits = "\"".repeat(JSON_BYTES / 2 - 64);
    let small = delivered(fits.clone());
    assert_eq!(small.response.as_deref(), Some(fits.as_str()));
    assert!(matches!(small.outcome, Outcome::Completed { .. }));
    assert_eq!(refusal(&Outcome::Retry(None), None), Error::Capacity);
    assert_eq!(refusal(&Outcome::Unknown, None), Error::Transport);
    assert_eq!(
        refusal(&Outcome::Retry(None), Some(Error::OutputTooLarge)),
        Error::OutputTooLarge
    );
}
