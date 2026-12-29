use std::{
    io::Write,
    sync::{Arc, Barrier},
    thread,
};

use std::path::PathBuf;

use serde_json::{Value, json};

use super::{
    policy::{DEFAULT_LIST, ENDPOINT, Lane},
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

pub(super) const DEEP: &str = "deepseek-ai/deepseek-v4.1-flash-1214";
pub(super) const FLASH: &str = "qwen/qwen3.8-flash-next";
pub(super) const KITANI: &str = "kitaniai/qwen4-35b-a3b-uncensored";
pub(super) const RORO: &str = "rororova/qwen4-35b-a3b-uncensored";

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

fn capacity_json(at: u64, free: u8, spare: u8) -> Value {
    json!({
        "version": 1, "observed_unix_seconds": at, "models": {
            "deepseek": {"free_slots": 1,"spare_slots": 0},
            "flash_next": {"free_slots": 1,"spare_slots": 0},
            "kitani": {"free_slots": 1,"spare_slots": 0},
            "rororova": {"free_slots": free,"spare_slots": spare},
        },
    })
}

pub(super) fn capacity(at: u64, free: u8, spare: u8) -> Capacity {
    serde_json::from_value(capacity_json(at, free, spare)).unwrap()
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
fn approval_requires_the_exact_version_endpoint_and_four_model_ids() {
    let tree = TestTree::new();
    let data = tree.root();
    assert!(matches!(approved(&data), Err(Error::Policy)));
    put(&data, APPROVED_FILE, DEFAULT_LIST);
    approved(&data).unwrap();
    let list: Value = serde_json::from_slice(DEFAULT_LIST).unwrap();
    for url in [
        "https://api.openai.com/v1/chat/completions",
        "https://api.anthropic.com/v1/messages",
        "https://relay.example.test/v1/chat/completions",
        "https://api.openmayhem.ai/v1/chat/completions?proxy=direct",
        "https://api.openmayhem.ai/v1/chat/completions/",
    ] {
        let mut modified = list.clone();
        modified["endpoint"] = json!(url);
        assert!(Approved::load(&serde_json::to_vec(&modified).unwrap()).is_err());
    }
    let mut modified = list.clone();
    modified["models"]["extra"] = json!("test/model");
    assert!(Approved::load(&serde_json::to_vec(&modified).unwrap()).is_err());
    modified["models"].as_object_mut().unwrap().remove("extra");
    modified["models"]
        .as_object_mut()
        .unwrap()
        .remove("deepseek");
    assert!(Approved::load(&serde_json::to_vec(&modified).unwrap()).is_err());
    let duplicate = format!(
        r#"{{"version":1,"effective":"2026-12-19","endpoint":"{ENDPOINT}",
        "models":{{"deepseek":"{DEEP}","deepseek":"{DEEP}","flash_next":"{FLASH}",
        "kitani":"{KITANI}","rororova":"{RORO}"}}}}"#
    );
    assert!(Approved::load(duplicate.as_bytes()).is_err());
}

#[test]
fn requests_reject_arbitrary_routes_and_apply_role_and_mode_rules() {
    let approved = Approved::load(DEFAULT_LIST).unwrap();
    for model in [
        "unknown/model",
        "openmayhem/qwen/qwen3.8-flash-next",
        "gpt-6",
        "claude",
        "Qwen/qwen3.8-flash-next",
    ] {
        assert!(
            job("test", model, "interactive", true)
                .identify(Role::Contributor, &approved)
                .is_err()
        );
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
    ] {
        let mut raw = job_json("test", FLASH, "interactive", true);
        raw["chat"][field] = json!("synthetic-route");
        assert!(serde_json::from_value::<Job>(raw).is_err(), "{field}");
    }
    for (model, lane) in [
        (DEEP, Lane::Deepseek),
        (FLASH, Lane::FlashNext),
        (KITANI, Lane::Kitani),
        (RORO, Lane::Rororova),
    ] {
        assert_eq!(
            job("test", model, "interactive", true).identify(Role::Contributor, &approved),
            Ok(lane)
        );
        let teacher = job("test", model, "batch", false).identify(Role::Teacher, &approved);
        assert_eq!(
            teacher.is_ok(),
            matches!(lane, Lane::Deepseek | Lane::Rororova)
        );
        assert!(
            job("test", model, "interactive", false)
                .identify(Role::Teacher, &approved)
                .is_err()
        );
    }
    assert!(
        job("test", FLASH, "batch", false)
            .identify(Role::Contributor, &approved)
            .is_err()
    );
    let batch = job("night", DEEP, "batch", false);
    assert!(
        batch
            .may_start(Role::Teacher, Lane::Deepseek, 86_400)
            .is_ok()
    );
    assert!(
        batch
            .may_start(Role::Teacher, Lane::Deepseek, 21_569)
            .is_ok()
    );
    for at in [21_570, 21_599, 21_600, 86_399] {
        assert_eq!(
            batch.may_start(Role::Teacher, Lane::Deepseek, at),
            Err(Error::Capacity)
        );
    }
}

#[test]
fn separate_fixture_trees_are_required_and_checked_recursively() {
    let tree = TestTree::new();
    let root = tree.root();
    root.create_dir(Role::Contributor.fixtures()).unwrap();
    assert!(require_fixture_trees(&root).is_err());
    fixtures(&root);
    put(
        &root,
        "agent-fixtures/contributor/nested/sample.txt",
        b"fixture  test",
    );
    put(&root, "agent-fixtures/teacher/example.txt", b"teacher test");
    let mut hashes = BTreeSet::new();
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
fn fresh_capacity_controls_kitani_and_both_rororova_slots() {
    let mut state = State::default();
    let roro = job("teacher", RORO, "batch", true);
    for report in [capacity(8, 2, 0), capacity(69, 2, 2), capacity(131, 2, 2)] {
        assert_eq!(
            state.reserve(&roro, Role::Teacher, Lane::Rororova, &report, 130, [0; 32]),
            Err(Error::Capacity)
        );
    }
    let empty: Capacity =
        decode(br#"{"version":1,"observed_unix_seconds":130,"models":{}}"#).unwrap();
    let kitani = job("kitani", KITANI, "interactive", false);
    assert_eq!(
        state.reserve(
            &kitani,
            Role::Contributor,
            Lane::Kitani,
            &empty,
            130,
            [0; 32]
        ),
        Err(Error::Capacity)
    );
    let busy: Capacity = decode(br#"{"version":1,"observed_unix_seconds":130,"models":{"kitani":{"free_slots":0,"spare_slots":0}}}"#).unwrap();
    assert_eq!(
        state.reserve(
            &kitani,
            Role::Contributor,
            Lane::Kitani,
            &busy,
            130,
            [0; 32]
        ),
        Err(Error::Capacity)
    );
    let initial = capacity(130, 2, 1);
    state
        .reserve(&roro, Role::Teacher, Lane::Rororova, &initial, 130, [0; 32])
        .unwrap();
    let other = job("other", RORO, "interactive", false);
    assert_eq!(
        state.reserve(
            &other,
            Role::Contributor,
            Lane::Rororova,
            &initial,
            130,
            [0; 32]
        ),
        Err(Error::Capacity)
    );
    let both_spare = capacity(130, 2, 2);
    state
        .reserve(
            &other,
            Role::Contributor,
            Lane::Rororova,
            &both_spare,
            130,
            [0; 32],
        )
        .unwrap();
    assert_eq!(
        state.reserve(
            &kitani,
            Role::Contributor,
            Lane::Kitani,
            &both_spare,
            130,
            [0; 32]
        ),
        Err(Error::Capacity)
    );
}

#[test]
fn the_single_slot_models_enforce_their_shared_limit() {
    for (model, lane, mode, first_role) in [
        (DEEP, Lane::Deepseek, "batch", Role::Teacher),
        (KITANI, Lane::Kitani, "interactive", Role::Contributor),
        (FLASH, Lane::FlashNext, "interactive", Role::Contributor),
    ] {
        let mut state = State::default();
        let capacity = capacity(5, 1, 0);
        let first = job("first", model, mode, true);
        let second = job("second", model, mode, false);
        let key = state
            .reserve(&first, first_role, lane, &capacity, 5, [1; 32])
            .unwrap();
        assert_eq!(
            state.reserve(&second, Role::Contributor, lane, &capacity, 5, [2; 32]),
            Err(Error::Capacity)
        );
        state
            .finish(
                &first,
                &key,
                Outcome::Completed {
                    id: "fixture-receipt".into(),
                    output: None,
                },
                at(5),
                0,
                [0; 32],
            )
            .unwrap();
        assert!(
            state
                .reserve(&second, Role::Contributor, lane, &capacity, 5, [2; 32])
                .is_ok()
        );
    }
}

#[test]
fn one_durable_budget_counts_both_roles_and_uncertain_streams() {
    let tree = TestTree::new();
    let root = tree.root();
    let barrier = Arc::new(Barrier::new(3));
    let entries = [
        ("teacher", RORO, Role::Teacher, Lane::Rororova),
        ("contributor", DEEP, Role::Contributor, Lane::Deepseek),
        ("kitani", KITANI, Role::Contributor, Lane::Kitani),
    ];
    let results = thread::scope(|scope| {
        let threads = entries.map(|(run, model, role, lane)| {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                let task = job(run, model, "batch", true);
                barrier.wait();
                Scheduler(&root).update(|state| {
                    state.reserve(&task, role, lane, &capacity(7, 1, 1), 7, [0; 32])
                })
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
    let (run, model, _, _) = entries[index];
    let partial = job(run, model, "batch", true);
    let scheduler = Scheduler(&root);
    scheduler
        .update(|state| state.finish(&partial, key, Outcome::Unknown, at(7), 0, [0; 32]))
        .unwrap();
    let new = job("new", FLASH, "interactive", false);
    assert_eq!(
        scheduler.update(|state| state.reserve(
            &new,
            Role::Contributor,
            Lane::FlashNext,
            &capacity(1000, 1, 1),
            1000,
            [0; 32]
        )),
        Err(Error::Capacity)
    );
    assert!(
        scheduler
            .update(|state| state.confirm_cancel(run, "wrong-key"))
            .is_err()
    );
    scheduler
        .update(|state| state.confirm_cancel(run, key))
        .unwrap();
    scheduler
        .update(|state| {
            state.reserve(
                &new,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(1000, 1, 1),
                1000,
                [0; 32],
            )
        })
        .unwrap();
}

#[test]
fn retry_after_payload_identity_jitter_and_model_parking() {
    let mut state = State::default();
    let task = job("retry", KITANI, "batch", false);
    let reserve = |state: &mut State, at, payload| {
        state.reserve(
            &task,
            Role::Contributor,
            Lane::Kitani,
            &capacity(at, 1, 0),
            at,
            [payload; 32],
        )
    };
    let key = reserve(&mut state, 10, 0).unwrap();
    state
        .finish(&task, &key, Outcome::Retry(Some(60)), at(10), 2, [0; 32])
        .unwrap();
    assert_eq!(reserve(&mut state, 59, 0), Err(Error::Capacity));
    assert_eq!(reserve(&mut state, 60, 1), Err(Error::Policy));
    assert_eq!(reserve(&mut state, 60, 0).unwrap(), key);
    state
        .finish(&task, &key, Outcome::Retry(None), at(60), 3, [0; 32])
        .unwrap();
    assert_eq!(reserve(&mut state, 72, 0), Err(Error::Capacity));
    assert_eq!(reserve(&mut state, 73, 0).unwrap(), key);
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
    assert_eq!(reserve(&mut state, 673, 0), Err(Error::Capacity));
    assert_eq!(reserve(&mut state, 674, 0).unwrap(), key);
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
    let another = job("another", KITANI, "batch", false);
    assert_eq!(
        state.reserve(
            &another,
            Role::Contributor,
            Lane::Kitani,
            &capacity(10_000, 1, 1),
            10_000,
            [0; 32]
        ),
        Err(Error::Capacity)
    );
}

#[test]
fn recipe_entry_checks_the_full_ledger_before_writing_archive_objects() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("private").unwrap();
    put(&data, APPROVED_FILE, DEFAULT_LIST);
    let mut task = job("contributor", DEEP, "batch", false);
    for (step, id) in ["r1", "r2"].into_iter().enumerate() {
        task.step = step;
        Scheduler(&config)
            .update(|state| {
                let time = 10;
                let key = state.reserve(
                    &task,
                    Role::Contributor,
                    Lane::Deepseek,
                    &capacity(time, 1, 0),
                    time,
                    [1; 32],
                )?;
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
        let input = raw(json!({"type": "model", "model": DEEP, "requests": requests}));
        assert_eq!(
            commit_recipe(&data, Scheduler(&config), &input),
            Err(Error::Provenance)
        );
        assert!(data.open_dir("agent-recipe-objects").is_err());
    }
    let input = raw(json!({"type": "model", "model": DEEP, "requests": ["r1", "r2"]}));
    let indexed = commit_recipe(&data, Scheduler(&config), &input).unwrap();
    let null_requests = raw(json!({"type": "model", "model": DEEP, "requests": null}));
    assert_eq!(
        commit_recipe(&data, Scheduler(&config), &null_requests),
        Err(Error::Policy)
    );
    let from_ledger = raw(json!({"type": "model", "model": DEEP}));
    assert_eq!(
        commit_recipe(&data, Scheduler(&config), &from_ledger).unwrap(),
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
            model_id: DEEP.into(),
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
        commit_recipe(&data, Scheduler(&config), &input).unwrap(),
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
fn jobs_require_exactly_one_output_limit_in_the_wire_payload() {
    let list = Approved::load(DEFAULT_LIST).unwrap();
    for (count, tokens, completion) in [
        (0, None, None),
        (1, Some(1), None),
        (1, None, Some(262_144)),
        (2, Some(1), Some(1)),
    ] {
        let mut raw = job_json("limit", FLASH, "interactive", false);
        raw["chat"]["max_tokens"] = json!(tokens);
        raw["chat"]["max_completion_tokens"] = json!(completion);
        let task: Job = serde_json::from_value(raw).unwrap();
        let admission = task.identify(Role::Contributor, &list);
        if count == 1 {
            assert_eq!(admission, Ok(Lane::FlashNext));
            let payload = serde_json::to_value(&task.chat).unwrap();
            let fields = payload.as_object().unwrap();
            assert_eq!(
                usize::from(fields.contains_key("max_tokens"))
                    + usize::from(fields.contains_key("max_completion_tokens")),
                1
            );
            let name = if tokens.is_some() {
                "max_tokens"
            } else {
                "max_completion_tokens"
            };
            assert_eq!(payload[name], json!(tokens.or(completion)));
        } else {
            assert_eq!(admission, Err(Error::Policy));
        }
    }
}

#[test]
fn stop_requires_reconciliation_before_dispatch_can_resume_on_another_lane() {
    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    put(
        &data,
        CAPACITY_FILE,
        &serde_json::to_vec(&capacity_json(100, 2, 2)).unwrap(),
    );
    let flash = job("interrupted", FLASH, "interactive", true);
    let after_stop = job("other-lane", RORO, "interactive", false);
    let admit = |task: &Job, lane| {
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            task,
            Role::Contributor,
            lane,
            [2; 32],
            || Ok(100),
        )
    };
    let (key, _) = admit(&flash, Lane::FlashNext).unwrap();
    Scheduler(&config)
        .settle(|state| state.finish(&flash, &key, Outcome::Unknown, at(100), 0, [0; 32]))
        .unwrap();
    put(&data, STOP, b"");
    assert_eq!(admit(&after_stop, Lane::Rororova), Err(Error::Capacity));
    std::fs::remove_file(tree.0.join(STOP)).unwrap();
    assert_eq!(admit(&after_stop, Lane::Rororova), Err(Error::Capacity));
    Scheduler(&config)
        .settle(|state| state.confirm_cancel(&flash.run, &key))
        .unwrap();
    assert!(admit(&after_stop, Lane::Rororova).is_ok());
}

#[test]
fn legacy_near_limit_reservations_can_still_record_verified_receipts() {
    let tree = TestTree::new();
    let root = tree.root();
    let task = job("legacy", FLASH, "interactive", false);
    let key = "a".repeat(32);
    let mut snapshot = json!({
        "health": {},
        "runs": {
            "legacy": {
                "role": "contributor",
                "model": FLASH,
                "lane": Lane::FlashNext,
                "receipts": [],
                "pending": {"key": key, "status": "Active", "payload": ([100u8; 32])},
                "sealed": false,
            },
        },
        "scripts": {"padding": ""},
    });
    let padding = MAX_BYTES as usize - 16 - serde_json::to_vec(&snapshot).unwrap().len();
    snapshot["scripts"]["padding"] = json!("p".repeat(padding));
    let state_file = "openmayhem-scheduler-v1.json";
    put(&root, state_file, &serde_json::to_vec(&snapshot).unwrap());
    Scheduler(&root)
        .settle(|state| {
            state.finish(
                &task,
                &key,
                Outcome::Completed {
                    id: "a".repeat(256),
                    output: Some([100; 32]),
                },
                at(100),
                0,
                [100; 32],
            )
        })
        .unwrap();
    Scheduler(&root)
        .settle(|state| {
            state.verified_run("legacy", Role::Contributor, Some(1), |receipt| {
                assert_eq!(receipt.output, Some([100; 32]));
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn legacy_tool_call_receipts_cannot_authorize_public_origins() {
    let mut state = State::default();
    let task = job("tool", FLASH, "interactive", false);
    let key = state
        .reserve(
            &task,
            Role::Contributor,
            Lane::FlashNext,
            &capacity(100, 1, 0),
            100,
            [0; 32],
        )
        .unwrap();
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
    let task = job("reserved", FLASH, "interactive", false);
    Scheduler(&config)
        .update(|s| {
            s.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [0; 32],
            )
        })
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
            let result = commit_recipe(&data, Scheduler(&config), &input);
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
    let mut list = DEFAULT_LIST.to_vec();
    list.resize(n + 1, b' ');
    assert!(Approved::load(&list).is_ok());
    put(&data, APPROVED_FILE, &list);
    assert!(approved(&data).is_ok());
    let mut feed = serde_json::to_vec(&capacity_json(100, 2, 2)).unwrap();
    feed.resize(n + 1, b' ');
    assert!(decode::<Capacity>(&feed).is_ok());
    put(&data, CAPACITY_FILE, &feed);
    let config = data.create_dir("config").unwrap();
    let task = job("cap", FLASH, "interactive", false);
    assert!(
        reserve_dispatch(
            &data,
            &Scheduler(&config),
            &task,
            Role::Contributor,
            Lane::FlashNext,
            [0; 32],
            || Ok(100)
        )
        .is_ok()
    );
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
        let task = job("late", RORO, "batch", true);
        let other = job("other", RORO, "batch", true);
        let admit = |task: &Job, t| {
            Scheduler(&root).update(|state| {
                state.reserve(
                    task,
                    Role::Contributor,
                    Lane::Rororova,
                    &capacity(t, 2, 2),
                    t,
                    [1; 32],
                )
            })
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
fn output_limits_enforce_both_boundaries_for_either_field() {
    let allowed = Approved::load(DEFAULT_LIST).unwrap();
    for name in ["max_tokens", "max_completion_tokens"] {
        for limit in [0, 1, 262144, 262145] {
            let mut j = job_json("job", FLASH, "interactive", false);
            j["chat"].as_object_mut().unwrap().remove("max_tokens");
            j["chat"][name] = json!(limit);
            let task: Job = serde_json::from_value(j).unwrap();
            assert_eq!(
                task.identify(Role::Contributor, &allowed).is_ok(),
                (1..=262144).contains(&limit)
            );
        }
    }
}

#[test]
fn agent_limits_and_two_active_transition_use_policy_inputs() {
    let approved = Approved::load(DEFAULT_LIST).unwrap();
    for len in [0, 1, 255, 256, 257] {
        let task = job(&"r".repeat(len), FLASH, "interactive", false);
        assert_eq!(
            task.identify(Role::Contributor, &approved).is_ok(),
            (1..=256).contains(&len)
        );
    }
    let mut task = job("timeout", DEEP, "batch", false);
    for timeout in [0, 1, 21_599, 21_600, 21_601] {
        task.timeout_seconds = timeout;
        assert_eq!(
            task.identify(Role::Teacher, &approved).is_ok(),
            (1..=21_600).contains(&timeout)
        );
    }
    task.timeout_seconds = 1;
    assert_eq!(
        task.may_start(Role::Teacher, Lane::Deepseek, 21_598),
        Ok(Some(21_600))
    );
    assert_eq!(
        task.may_start(Role::Teacher, Lane::Deepseek, 21_599),
        Err(Error::Capacity)
    );
    assert_eq!(
        task.may_start(Role::Teacher, Lane::Deepseek, 21_600),
        Err(Error::Capacity)
    );

    for available in [2, u8::MAX] {
        let limits = capacity(77, available, available);
        let mut state = State::default();
        let first = job("first", FLASH, "interactive", false);
        let second = job("second", KITANI, "interactive", false);
        let third = job("third", RORO, "interactive", false);
        let first_key = state
            .reserve(
                &first,
                Role::Contributor,
                Lane::FlashNext,
                &limits,
                77,
                [1; 32],
            )
            .unwrap();
        state
            .reserve(
                &second,
                Role::Contributor,
                Lane::Kitani,
                &limits,
                77,
                [2; 32],
            )
            .unwrap();
        assert_eq!(
            state.reserve(
                &third,
                Role::Contributor,
                Lane::Rororova,
                &limits,
                77,
                [3; 32]
            ),
            Err(Error::Capacity)
        );
        state.confirm_cancel(&first.run, &first_key).unwrap();
        state
            .reserve(
                &third,
                Role::Contributor,
                Lane::Rororova,
                &limits,
                77,
                [3; 32],
            )
            .unwrap();

        // Independent account state can also admit two active jobs.
        let mut other = State::default();
        other
            .reserve(
                &first,
                Role::Contributor,
                Lane::FlashNext,
                &limits,
                77,
                [1; 32],
            )
            .unwrap();
        other
            .reserve(
                &second,
                Role::Contributor,
                Lane::Kitani,
                &limits,
                77,
                [2; 32],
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
    let task = job("using-volume", FLASH, "interactive", false);
    Scheduler(&config)
        .update(|state| {
            state.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [0; 32],
            )
        })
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
