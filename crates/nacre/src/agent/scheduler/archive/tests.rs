use std::io::{BufWriter, Write};

use serde_json::json;

use super::*;
use crate::local::{
    agent::tests::TestTree,
    agent::{
        MAX_BYTES, Scheduler,
        policy::{Lane, Role},
        scheduler::{Outcome, State},
        tests::{FLASH, RORO, at, capacity, job},
    },
};

#[test]
fn scheduler_refuses_admission_when_the_worst_case_receipts_cannot_fit() {
    let mut state = State::default();
    let first = job("first", FLASH, "interactive", false);
    let second = job("second", RORO, "interactive", false);
    state
        .reserve(
            &first,
            Role::Contributor,
            Lane::FlashNext,
            &capacity(100, 2, 0),
            100,
            [1; 32],
        )
        .unwrap();
    let one = Transaction {
        parent: Some(Parent::Empty),
        import_source: None,
        importing: false,
        live: state.live.clone(),
        updates: std::mem::take(&mut state.updates),
    };
    // The first reservation remains live when a second is admitted.
    state
        .reserve(
            &second,
            Role::Contributor,
            Lane::Rororova,
            &capacity(100, 2, 0),
            100,
            [2; 32],
        )
        .unwrap();
    let two = Transaction {
        parent: Some(Parent::Empty),
        import_source: None,
        importing: false,
        live: state.live,
        updates: state.updates,
    };
    let measure = |bytes, inodes| Space {
        bytes,
        block: 4096,
        inodes: Some(inodes),
        #[cfg(windows)]
        logical: bytes,
    };
    let admit = |mut space: Space, transaction: &Transaction| {
        space.reserve(
            &transaction.live,
            &transaction.updates,
            encode(transaction).unwrap().len() + 1,
        )
    };
    assert!(admit(measure(80 * 1024, 64), &one).is_ok());
    assert_eq!(admit(measure(80 * 1024, 64), &two), Err(Error::Storage));
    assert!(admit(measure(256 * 1024, 64), &two).is_ok());
    assert_eq!(admit(measure(256 * 1024, 9), &two), Err(Error::Storage));
    assert!(admit(measure(256 * 1024, 16), &two).is_ok());
}

#[test]
fn restart_replays_an_interrupted_archive_without_losing_or_duplicating_receipts() {
    for interruption in 0..4 {
        let tree = TestTree::new();
        let config = tree.root();
        let scheduler = Scheduler(&config);
        let task = job("interrupted-archive", FLASH, "interactive", false);
        let key = scheduler
            .update(|state| {
                state.reserve(
                    &task,
                    Role::Contributor,
                    Lane::FlashNext,
                    &capacity(100, 1, 0),
                    100,
                    [1; 32],
                )
            })
            .unwrap();
        let mut state = State {
            config: Some(config.clone()),
            live: load(&config).unwrap(),
            ..State::default()
        };
        state
            .finish(
                &task,
                &key,
                Outcome::Completed {
                    id: "request-0".into(),
                    output: Some([2; 32]),
                },
                at(100),
                0,
                [3; 32],
            )
            .unwrap();
        let transaction = Transaction::new(&config, state.live, state.updates, false).unwrap();
        Scheduler(&config)
            .update(|state| {
                assert!(state.live.active.contains_key(&task.run));
                Ok(())
            })
            .unwrap();
        publish_journal(&config, &encode(&transaction).unwrap()).unwrap();
        let snapshot = transaction.snapshot().unwrap();
        if interruption == 1 {
            let dir = run_dir(&config, &task.run).unwrap().unwrap();
            append(&dir, &transaction.updates[&task.run].segments[0]).unwrap();
        }
        if interruption >= 2 {
            publish_archive(&config, &transaction, &digest(&encode(&snapshot).unwrap())).unwrap();
        }
        if interruption == 3 {
            publish_live(&config, &snapshot).unwrap();
        }
        drop(transaction);

        for _ in 0..2 {
            Scheduler(&config)
                .update(|state| {
                    assert!(state.live.active.is_empty());
                    state.verified_run(&task.run, Role::Contributor, Some(1), |receipt| {
                        assert_eq!(receipt.id, "request-0");
                        assert_eq!(receipt.input, [3; 32]);
                        assert_eq!(receipt.output, Some([2; 32]));
                        Ok(())
                    })?;
                    Ok(())
                })
                .unwrap();
            assert!(config.open_read(NEXT).is_err());
        }
    }
}

#[test]
fn ledger_larger_than_one_message_reloads_and_verifies_receipts_in_order() {
    let tree = TestTree::new();
    let config = tree.root();
    let mut task = job("large-ledger", FLASH, "interactive", false);
    let steps = 34_000usize;
    let request_id = |step: usize| format!("{}-{step:06}", "r".repeat(249));
    let mut legacy = BufWriter::new(config.create_private(LEGACY).unwrap());
    write!(legacy, "{{\"health\":{{}},\"scripts\":{{}},\"runs\":{{\"{}\":{{\"role\":\"contributor\",\"lane\":\"flash_next\",\"model\":\"{}\",\"pending\":null,\"sealed\":false,\"receipts\":[", task.run, FLASH).unwrap();
    for step in 0..steps {
        if step != 0 {
            legacy.write_all(b",").unwrap();
        }
        serde_json::to_writer(
            &mut legacy,
            &Receipt {
                id: request_id(step),
                input: [255; 32],
                output: Some([255; 32]),
            },
        )
        .unwrap();
    }
    legacy.write_all(b"]}}}").unwrap();
    legacy.flush().unwrap();
    drop(legacy);
    assert!(config.open_read(LEGACY).unwrap().metadata().unwrap().len() > MAX_BYTES);

    // This first reload alone was refused by the v1 scheduler's file reader.
    Scheduler(&config).update(|_| Ok(())).unwrap();
    task.step = steps;
    let key = Scheduler(&config)
        .update(|state| {
            state.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [2; 32],
            )
        })
        .unwrap();
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &task,
                &key,
                Outcome::Completed {
                    id: request_id(steps),
                    output: Some([255; 32]),
                },
                at(100),
                0,
                [255; 32],
            )
        })
        .unwrap();
    let live_bytes = std::fs::read(tree.0.join(LIVE)).unwrap();
    assert!(live_bytes.len() < 1024);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&live_bytes).unwrap()["active"],
        json!({})
    );

    std::fs::remove_file(tree.0.join(LEGACY)).unwrap();
    let verify = || {
        Scheduler(&config).update(|state| {
            let mut step = 0;
            assert_eq!(
                state.verified_run(&task.run, Role::Contributor, Some(steps + 1), |receipt| {
                    assert_eq!(receipt.id, request_id(step));
                    assert_eq!(receipt.input, [255; 32]);
                    assert_eq!(receipt.output, Some([255; 32]));
                    step += 1;
                    Ok(())
                })?,
                FLASH
            );
            assert_eq!(step, steps + 1);
            Ok(())
        })
    };
    verify().unwrap();
    let path = tree
        .0
        .join(LEDGER)
        .join(hex(&digest(task.run.as_bytes())))
        .join(segment_name(steps));
    let archived_bytes: u64 = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum();
    assert!(archived_bytes > MAX_BYTES);
    let prior = std::fs::read(&path).unwrap();
    let mut changed = prior.clone();
    changed.push(b' ');
    std::fs::write(&path, changed).unwrap();
    assert_eq!(verify(), Err(Error::Storage));
    std::fs::remove_file(path).unwrap();
    assert_eq!(verify(), Err(Error::Storage));
}

#[test]
fn repeated_provider_id_across_segments_cannot_verify_a_public_run() {
    let tree = TestTree::new();
    let config = tree.root();
    let mut task = job("repeat-id", FLASH, "interactive", false);
    for step in 0..2 {
        task.step = step;
        let key = Scheduler(&config)
            .update(|state| {
                state.reserve(
                    &task,
                    Role::Contributor,
                    Lane::FlashNext,
                    &capacity(100, 1, 0),
                    100,
                    [1; 32],
                )
            })
            .unwrap();
        Scheduler(&config)
            .settle(|state| {
                state.finish(
                    &task,
                    &key,
                    Outcome::Completed {
                        id: "repeated-request".into(),
                        output: Some([2; 32]),
                    },
                    at(100),
                    0,
                    [3; 32],
                )
            })
            .unwrap();
    }
    assert_eq!(
        Scheduler(&config).update(|state| {
            state.verified_run(&task.run, Role::Contributor, Some(2), |_| Ok(()))
        }),
        Err(Error::Provenance)
    );
}

fn complete_step(config: &Root, id: &str, step: usize) {
    let mut task = job(id, FLASH, "interactive", false);
    task.step = step;
    let key = Scheduler(config)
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
    Scheduler(config)
        .settle(|s| {
            s.finish(
                &task,
                &key,
                Outcome::Completed {
                    id: format!("r{step}"),
                    output: Some([3; 32]),
                },
                at(100),
                0,
                [2; 32],
            )
        })
        .unwrap();
}
#[test]
fn lost_live_cannot_shorten_a_migrated_run() {
    let tree = TestTree::new();
    let config = tree.root();
    let old = json!({"health":{},"scripts":{},"runs":{"test":{"role":"contributor","lane":"flash_next","model":FLASH,"pending":null,"sealed":false,"receipts":[{"id":"r0","input":([2;32]),"output":([3;32])}]}}});
    private::replace(&config, LEGACY, &encode(&old).unwrap()).unwrap();
    complete_step(&config, "test", 1);
    use crate::local::agent::{
        commit_recipe,
        policy::{APPROVED_FILE, DEFAULT_LIST},
        tests::put,
    };
    let data = config.create_dir("data").unwrap();
    put(&data, APPROVED_FILE, DEFAULT_LIST);
    let recipe =
        |origin: serde_json::Value| {
            commit_recipe(&data,Scheduler(&config),&encode(&json!({
        "run":"test","method":"test","optimizer":"none","settings":([0;32]),"seed":([1;32]),
        "origin":origin,"probes":[],"data":[]
    })).unwrap())
        };
    let derived = || recipe(json!({"type":"model","model":FLASH}));
    let complete = || recipe(json!({"type":"model","model":FLASH,"requests":["r0","r1"]}));
    let first = derived().unwrap();
    assert_eq!(complete().unwrap(), first);
    std::fs::remove_file(tree.0.join(LIVE)).unwrap();
    assert_eq!(derived(), Err(Error::Storage));
    assert_eq!(complete(), Err(Error::Storage));
    let dir = run_dir(&config, "test").unwrap().unwrap();
    assert!(dir.open_read(&segment_name(1)).is_ok());
}
#[test]
fn lost_live_cannot_restart_an_unresolved_step() {
    let tree = TestTree::new();
    let config = tree.root();
    let task = job("ambiguous", FLASH, "interactive", true);
    let reserve = || {
        Scheduler(&config).update(|s| {
            s.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [1; 32],
            )
        })
    };
    let key = reserve().unwrap();
    Scheduler(&config)
        .settle(|s| s.finish(&task, &key, Outcome::Unknown, at(100), 0, [0; 32]))
        .unwrap();
    assert!(reserve().is_err());
    std::fs::remove_file(tree.0.join(LIVE)).unwrap();
    assert_eq!(reserve(), Err(Error::Storage));
}

#[test]
fn recovers_completion_synced_before_journal_rename() {
    let tree = TestTree::new();
    let config = tree.root();
    let task = job("test", FLASH, "interactive", false);
    let key = Scheduler(&config)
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
    {
        let mut s = State {
            config: Some(config.clone()),
            live: load(&config).unwrap(),
            ..State::default()
        };
        s.finish(
            &task,
            &key,
            Outcome::Completed {
                id: "r0".into(),
                output: Some([3; 32]),
            },
            at(100),
            0,
            [2; 32],
        )
        .unwrap();
        let data = encode(&Transaction::new(&config, s.live, s.updates, false).unwrap()).unwrap();
        stage_journal(&config, &data).unwrap();
    }
    for _ in 0..2 {
        assert!(!load(&config).unwrap().active.contains_key("test"));
        Scheduler(&config)
            .update(|state| {
                state.verified_run("test", Role::Contributor, Some(1), |receipt| {
                    assert_eq!(receipt.id, "r0");
                    assert_eq!(receipt.input, [2; 32]);
                    assert_eq!(receipt.output, Some([3; 32]));
                    Ok(())
                })
            })
            .unwrap();
    }
}

fn read_run(config: &Root, id: &str) -> Result<Vec<String>> {
    Scheduler(config).update(|s| {
        let mut ids = Vec::new();
        s.verified_run(id, Role::Contributor, None, |r| {
            ids.push(r.id.clone());
            Ok(())
        })?;
        Ok(ids)
    })
}
#[test]
fn restoring_a_previous_run_head_cannot_hide_a_receipt() {
    let tree = TestTree::new();
    let config = tree.root();
    complete_step(&config, "test", 0);
    let dir = run_dir(&config, "test").unwrap().unwrap();
    let prior = private::read(&dir, HEAD, 4096).unwrap();
    complete_step(&config, "test", 1);
    assert_eq!(read_run(&config, "test").unwrap(), ["r0", "r1"]);
    private::replace(&dir, HEAD, &prior).unwrap();
    assert_eq!(read_run(&config, "test"), Err(Error::Storage));
    assert!(dir.open_read(&segment_name(1)).is_ok());
}

#[test]
fn receipt_replay_refuses_a_conflicting_segment_or_broken_previous_digest() {
    let tree = TestTree::new();
    let config = tree.root();
    for step in 0..3 {
        complete_step(&config, "chain", step);
    }
    let dir = run_dir(&config, "chain").unwrap().unwrap();
    let name = segment_name(2);
    let original = private::read(&dir, &name, 4096).unwrap();
    let mut segment: Segment = serde_json::from_slice(&original).unwrap();
    segment.previous = Some([42; 32]);
    assert_eq!(append(&dir, &segment), Err(Error::Storage));
    assert_eq!(private::read(&dir, &name, 4096).unwrap(), original);

    let damage = encode(&segment).unwrap();
    private::replace(&dir, &name, &damage).unwrap();
    let Some(Entry::Model(mut run)) = entry(&config, "chain").unwrap() else {
        panic!()
    };
    run.tail = Some(digest(&damage));
    private::replace(&dir, HEAD, &encode(&Entry::Model(run)).unwrap()).unwrap();
    assert_eq!(read_run(&config, "chain"), Err(Error::Storage));
}

#[test]
fn dispatch_checks_measured_blocks_and_inodes_before_reserving() {
    let tree = TestTree::new();
    let config = tree.root();
    let first = job("first", FLASH, "interactive", false);
    let second = job("second", RORO, "interactive", false);
    let reserve = |task: &super::super::Job, lane, bytes, inodes| {
        TEST_SPACE.set(Some((bytes, 4096, Some(inodes))));
        let result = Scheduler(&config).update(|state| {
            state.reserve(
                task,
                Role::Contributor,
                lane,
                &capacity(100, 2, 0),
                100,
                [0; 32],
            )
        });
        TEST_SPACE.set(None);
        result
    };
    assert_eq!(
        reserve(&first, Lane::FlashNext, 0, 100),
        Err(Error::Storage)
    );
    assert!(entry(&config, &first.run).unwrap().is_none());
    assert_eq!(
        reserve(&first, Lane::FlashNext, 1 << 20, 10),
        Err(Error::Storage)
    );
    assert!(reserve(&first, Lane::FlashNext, 1 << 20, 11).is_ok());
    assert_eq!(
        reserve(&second, Lane::Rororova, 1 << 20, 15),
        Err(Error::Storage)
    );
    assert!(entry(&config, &second.run).unwrap().is_none());
    assert!(reserve(&second, Lane::Rororova, 1 << 20, 16).is_ok());
}

#[test]
fn incomplete_staged_journal_keeps_the_existing_reservation() {
    let tree = TestTree::new();
    let config = tree.root();
    let task = job("partial", FLASH, "interactive", true);
    let reserve = || {
        Scheduler(&config).update(|state| {
            state.reserve(
                &task,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [0; 32],
            )
        })
    };
    let key = reserve().unwrap();
    private::stage(&config, STAGED, b"{\"live\":").unwrap();
    assert_eq!(load(&config).unwrap().active[&task.run].attempt.key, key);
    assert!(config.open_read(STAGED).is_err());
    assert_eq!(
        entry(&config, &task.run).unwrap().map(|entry| {
            let Entry::Model(run) = entry else { panic!() };
            run.steps
        }),
        Some(0)
    );
}

#[test]
fn interrupted_v1_import_resumes_from_its_separate_directory() {
    let tree = TestTree::new();
    let config = tree.root();
    let receipts: Vec<_> = (0..257)
        .map(|i| {
            Some(Receipt {
                id: format!("r{i}"),
                input: [2; 32],
                output: Some([3; 32]),
            })
        })
        .collect();
    let old = json!({"health":{},"scripts":{},"runs":{"test":{"role":"contributor",
        "lane":"flash_next","model":FLASH,"pending":null,"sealed":false,"receipts":receipts}}});
    private::replace(&config, LEGACY, &encode(&old).unwrap()).unwrap();
    let staged = create_import(
        &config,
        legacy_digest(&config).unwrap().unwrap(),
        &mut Space::measure(&config).unwrap(),
    )
    .unwrap();
    let dir = staged.create_dir(&hex(&digest(b"test"))).unwrap();
    let mut run = Run::new(Role::Contributor, FLASH.into(), Lane::FlashNext);
    append(
        &dir,
        &Segment::append(&mut run, receipts[..128].to_vec()).unwrap(),
    )
    .unwrap();
    drop((dir, staged));
    let expected: Vec<_> = (0..257).map(|i| format!("r{i}")).collect();

    for _ in 0..2 {
        assert_eq!(read_run(&config, "test").unwrap(), expected);
        assert!(config.open_dir(IMPORT).is_err());
    }
}

fn rev_c97c_reserve(config: &Root, id: &str) -> Result<String> {
    Scheduler(config).update(|s| {
        s.reserve(
            &job(id, FLASH, "interactive", false),
            Role::Contributor,
            Lane::FlashNext,
            &capacity(100, 1, 0),
            100,
            [0; 32],
        )
    })
}

#[test]
fn restoring_an_older_live_file_cannot_readmit_an_unresolved_step() {
    let tree = TestTree::new();
    let config = tree.root();
    complete_step(&config, "before", 0);
    let earlier = private::read(&config, LIVE, 4096).unwrap();
    let key = rev_c97c_reserve(&config, "a").unwrap();
    Scheduler(&config)
        .settle(|state| {
            state.finish(
                &job("a", FLASH, "interactive", false),
                &key,
                Outcome::Unknown,
                at(100),
                0,
                [0; 32],
            )
        })
        .unwrap();
    assert!(rev_c97c_reserve(&config, "a").is_err());
    let current = private::read(&config, LIVE, 4096).unwrap();

    private::replace(&config, LIVE, &earlier).unwrap();
    assert_eq!(rev_c97c_reserve(&config, "a"), Err(Error::Storage));

    private::replace(&config, LIVE, &current).unwrap();
    assert_eq!(load(&config).unwrap().active["a"].attempt.key, key);
    assert!(rev_c97c_reserve(&config, "a").is_err());
}

fn rev_c97c_completion(config: &Root, key: &str) -> Transaction {
    let mut s = State {
        config: Some(config.clone()),
        live: load(config).unwrap(),
        ..State::default()
    };
    s.finish(
        &job("a", FLASH, "interactive", false),
        key,
        Outcome::Completed {
            id: "r0".into(),
            output: Some([3; 32]),
        },
        at(100),
        0,
        [2; 32],
    )
    .unwrap();
    Transaction::new(config, s.live, s.updates, false).unwrap()
}
#[test]
fn rev_c97c_staged_replay() {
    let tree = TestTree::new();
    let config = tree.root();
    let key = rev_c97c_reserve(&config, "a").unwrap();
    let tx = rev_c97c_completion(&config, &key);
    // Save the transaction with r0 while no other reservation is live.
    let bytes = encode(&tx).unwrap();
    publish_journal(&config, &bytes).unwrap();
    apply(&config, &tx).unwrap();
    let next = rev_c97c_reserve(&config, "other").unwrap();
    // Model restoring the earlier staged file only.
    stage_journal(&config, &bytes).unwrap();
    let opened = load(&config);
    let survived = opened
        .as_ref()
        .is_ok_and(|l| l.active.contains_key("other"));
    let fresh = rev_c97c_reserve(&config, "other").is_ok_and(|k| k != next);
    eprintln!(
        "old staged transaction accepted={} later reservation present={survived} reissued={fresh}",
        opened.is_ok()
    );
    assert!(matches!(opened, Err(Error::Storage)));
    assert!(!fresh);
    storage::remove_file(&config, STAGED).unwrap();
    assert_eq!(load(&config).unwrap().active["other"].attempt.key, next);
}
#[test]
fn rev_c97c_old_journal() {
    let tree = TestTree::new();
    let config = tree.root();
    let key = rev_c97c_reserve(&config, "a").unwrap();
    let tx = rev_c97c_completion(&config, &key);
    private::replace(&config, LIVE, &encode(&load(&config).unwrap()).unwrap()).unwrap();
    std::fs::remove_file(tree.0.join(LEDGER).join(LIVE_DIGEST)).unwrap();
    let mut v = serde_json::to_value(&tx).unwrap();
    v.as_object_mut().unwrap().remove("parent");
    v.as_object_mut().unwrap().remove("importing");
    private::replace(&config, NEXT, &encode(&v).unwrap()).unwrap();
    for _ in 0..2 {
        assert!(load(&config).unwrap().active.is_empty());
        assert_eq!(read_run(&config, "a").unwrap(), ["r0"]);
    }
}

#[test]
fn staged_journal_without_parent_recovers_unbound_live_file() {
    let tree = TestTree::new();
    let config = tree.root();
    let key = rev_c97c_reserve(&config, "a").unwrap();
    let mut transaction = rev_c97c_completion(&config, &key);
    transaction.parent = None;
    let unbound = load(&config).unwrap();
    publish_live(&config, &unbound).unwrap();
    std::fs::remove_file(tree.0.join(LEDGER).join(LIVE_DIGEST)).unwrap();

    stage_journal(&config, &encode(&transaction).unwrap()).unwrap();
    assert!(matches!(load(&config), Ok(live) if live.active.is_empty()));
    assert!(config.open_read(STAGED).is_err());
    assert!(config.open_read(NEXT).is_err());
    let live = read::<Live>(&config, LIVE).unwrap().unwrap();
    assert_eq!(live.ledger_revision, Some(transaction.revision().unwrap()));
    verify_live(&config, Some(&live)).unwrap();
    assert_eq!(read_run(&config, "a").unwrap(), ["r0"]);
}

#[test]
fn staged_journal_without_parent_refuses_live_revision_fields() {
    for legacy_revision in [false, true] {
        let tree = TestTree::new();
        let config = tree.root();
        let key = rev_c97c_reserve(&config, "a").unwrap();
        let mut transaction = rev_c97c_completion(&config, &key);
        transaction.parent = None;
        let mut live = read::<Live>(&config, LIVE).unwrap().unwrap();
        if legacy_revision {
            live.revision = live.ledger_revision.take();
            publish_live(&config, &live).unwrap();
            std::fs::remove_file(tree.0.join(LEDGER).join(LIVE_DIGEST)).unwrap();
        }
        verify_live(&config, Some(&live)).unwrap();

        stage_journal(&config, &encode(&transaction).unwrap()).unwrap();
        assert!(matches!(load(&config), Err(Error::Storage)));
        assert!(config.open_read(STAGED).is_ok());
        assert!(config.open_read(NEXT).is_err());
        assert!(read::<Live>(&config, LIVE).unwrap().as_ref() == Some(&live));
        verify_live(&config, Some(&live)).unwrap();
    }
}

#[test]
fn rev_c97c_mixed_import() {
    for interruption in ["unmarked", "marked", "staged", "promoted"] {
        let tree = TestTree::new();
        let config = tree.root();
        let old = json!({"health":{},"scripts":{},"runs":{"orphan":{"role":"contributor","lane":"flash_next","model":FLASH,"pending":null,"sealed":false,"receipts":[{"id":"old","input":([2;32]),"output":([3;32])}]}}});
        private::replace(&config, LEGACY, &encode(&old).unwrap()).unwrap();
        let source = legacy_digest(&config).unwrap().unwrap();
        let tmp = if interruption == "unmarked" {
            config.create_dir(IMPORT).unwrap()
        } else {
            create_import(&config, source, &mut Space::measure(&config).unwrap()).unwrap()
        };
        let dir = tmp.create_dir(&hex(&digest(b"orphan"))).unwrap();
        let mut run = Run::new(Role::Contributor, FLASH.into(), Lane::FlashNext);
        let segment = Segment::append(
            &mut run,
            vec![Some(Receipt {
                id: "old".into(),
                input: [2; 32],
                output: Some([3; 32]),
            })],
        )
        .unwrap();
        apply_update(
            &dir,
            &Update {
                entry: Entry::Model(run),
                segments: vec![segment],
            },
        )
        .unwrap();
        storage::sync(&tmp).unwrap();
        drop((dir, tmp));
        if matches!(interruption, "staged" | "promoted") {
            let mut tx =
                Transaction::new(&config, Live::default(), Default::default(), true).unwrap();
            tx.import_source = Some(source);
            stage_journal(&config, &encode(&tx).unwrap()).unwrap();
            if interruption == "promoted" {
                promote_journal(&config).unwrap();
            }
        }
        private::replace(
            &config,
            LEGACY,
            &encode(&json!({"health":{},"scripts":{},"runs":{}})).unwrap(),
        )
        .unwrap();
        let result = read_run(&config, "orphan");
        eprintln!("{interruption}: authoritative v1 runs=0 orphan lookup={result:?}");
        assert!(result.is_err());
        assert!(ledger(&config, false).unwrap().is_some());
        assert!(run_dir(&config, "orphan").unwrap().is_none());
        assert!(config.open_dir(IMPORT).is_err());
    }
}

#[test]
fn rev_c97c_v1_space() {
    let tree = TestTree::new();
    let config = tree.root();
    let old = json!({"health":{},"scripts":{},"runs":{"a":{"role":"contributor","lane":"flash_next","model":FLASH,"pending":{"payload":([0;32]),"key":"123","status":"Active"},"sealed":false,"receipts":[]}}});
    private::replace(&config, LEGACY, &encode(&old).unwrap()).unwrap();
    for (blocks, inodes) in [(9, 6), (9, 64), (64, 6)] {
        TEST_SPACE.set(Some((blocks * 4096, 4096, Some(inodes))));
        let result = load(&config);
        TEST_SPACE.set(None);
        assert!(
            matches!(result, Err(Error::Storage)),
            "{blocks} blocks and {inodes} inodes"
        );
        for name in [LIVE, NEXT, STAGED] {
            assert!(config.open_read(name).is_err());
        }
        for name in [IMPORT, LEDGER] {
            assert!(config.open_dir(name).is_err());
        }
    }
    assert_eq!(load(&config).unwrap().active["a"].attempt.key, "123");
}

#[test]
fn staged_transaction_decodes_from_zero_even_if_the_cursor_is_elsewhere() {
    use std::io::{Seek, SeekFrom};

    let tree = TestTree::new();
    let config = tree.root();
    let transaction =
        Transaction::new(&config, Live::default(), Default::default(), false).unwrap();
    let mut bytes = encode(&transaction).unwrap();
    bytes.push(b'\n');
    private::replace(&config, STAGED, &bytes).unwrap();
    let mut file = private::open(&config, STAGED).unwrap();
    file.seek(SeekFrom::End(0)).unwrap();
    let decoded = read_staged(&mut file).unwrap().unwrap();
    assert_eq!(encode(&decoded).unwrap(), encode(&transaction).unwrap());
}

#[test]
fn win_agent_archive_restart() {
    fn read_ids(config: &Root) -> Vec<String> {
        let Entry::Model(run) = entry(config, "migrated").unwrap().unwrap() else {
            panic!("expected model run");
        };
        let mut ids = Vec::new();
        receipts(config, "migrated", &run, |receipt| {
            ids.push(receipt.unwrap().id);
            Ok(())
        })
        .unwrap();
        ids
    }

    let tree = TestTree::new();
    let config = tree.root();
    let archived = |step: usize| Receipt {
        id: format!("receipt-{step}"),
        input: [2; 32],
        output: Some([3; 32]),
    };
    let old = json!({
        "health": {}, "scripts": {},
        "runs": {
            "migrated": {
                "role": "contributor", "lane": "flash_next", "model": FLASH,
                "pending": null, "sealed": false,
                "receipts": (0..SEGMENT_STEPS).map(archived).collect::<Vec<_>>(),
            },
        },
    });
    private::replace(&config, LEGACY, &encode(&old).unwrap()).unwrap();
    let expected: Vec<_> = (0..SEGMENT_STEPS).map(|step| archived(step).id).collect();
    load(&config).unwrap();
    assert_eq!(read_ids(&config), expected);
    let mut next = job("migrated", FLASH, "interactive", false);
    next.step = SEGMENT_STEPS;
    let key = Scheduler(&config)
        .update(|state| {
            state.reserve(
                &next,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [9; 32],
            )
        })
        .unwrap();

    // Interrupt settlement after the journal is flushed, before promotion.
    let mut restored = State {
        config: Some(config.clone()),
        live: load(&config).unwrap(),
        ..State::default()
    };
    let receipt = archived(next.step);
    restored
        .finish(
            &next,
            &key,
            Outcome::Completed {
                id: receipt.id,
                output: receipt.output,
            },
            at(100),
            0,
            receipt.input,
        )
        .unwrap();
    let transaction = Transaction::new(&config, restored.live, restored.updates, false).unwrap();
    stage_journal(&config, &encode(&transaction).unwrap()).unwrap();
    drop(config);

    let config = tree.root();
    let expected: Vec<_> = (0..=SEGMENT_STEPS).map(|step| archived(step).id).collect();
    for _ in 0..2 {
        load(&config).unwrap();
        assert_eq!(read_ids(&config), expected);
        assert!(config.open_read(NEXT).is_err());
        assert!(config.open_read(STAGED).is_err());
    }
    let dir = run_dir(&config, "migrated").unwrap().unwrap();
    let before: Segment = read(&dir, &segment_name(0)).unwrap().unwrap();
    let after: Segment = read(&dir, &segment_name(SEGMENT_STEPS)).unwrap().unwrap();
    assert_eq!((before.first, before.steps.len()), (0, SEGMENT_STEPS));
    assert_eq!((after.first, after.steps.len()), (SEGMENT_STEPS, 1));

    next.step += 1;
    let original = Scheduler(&config)
        .update(|state| {
            state.reserve(
                &next,
                Role::Contributor,
                Lane::FlashNext,
                &capacity(100, 1, 0),
                100,
                [8; 32],
            )
        })
        .unwrap();
    Scheduler(&config)
        .settle(|state| state.confirm_cancel(&next.run, &original))
        .unwrap();
    drop((dir, config));

    let config = tree.root();
    let scheduler = Scheduler(&config);
    scheduler
        .update(|state| {
            let Entry::Model(run) = state.entry(&next.run)?.unwrap() else {
                panic!("expected model run")
            };
            assert_eq!(run.steps, SEGMENT_STEPS + 1);
            assert!(!state.live.active.contains_key(&next.run));
            assert_eq!(
                state.confirm_cancel(&next.run, &original),
                Err(Error::Policy)
            );
            assert_eq!(
                state.reserve(
                    &next,
                    Role::Contributor,
                    Lane::FlashNext,
                    &capacity(100, 1, 0),
                    100,
                    [8; 32]
                ),
                Err(Error::Policy)
            );
            assert_eq!(
                state.finish(
                    &next,
                    &original,
                    Outcome::Completed {
                        id: "late".into(),
                        output: Some([4; 32])
                    },
                    at(100),
                    0,
                    [8; 32]
                ),
                Err(Error::Storage)
            );
            Ok(())
        })
        .unwrap();
    assert!(
        read::<Segment>(
            &run_dir(&config, "migrated").unwrap().unwrap(),
            &segment_name(next.step)
        )
        .unwrap()
        .is_none()
    );
}

#[cfg(windows)]
#[test]
fn win_agent_ntfs_scratch_charges_allocation_and_quota_growth() {
    let tree = TestTree::new();
    let config = tree.root();
    let file = storage::scratch(&config).unwrap();
    let unit = storage::disk(&config).unwrap().allocation_unit.get();
    let offset = unit + 16;
    let end = offset + 1;
    let physical = 2 * u128::from(unit);
    let stream = u128::from(end);
    for (bytes, logical, expected) in [
        (physical - 1, stream, Err(Error::Storage)),
        (physical, stream - 1, Err(Error::Storage)),
        (physical, stream, Ok(())),
        (physical + 1, stream + 1, Ok(())),
    ] {
        let mut space = Space {
            bytes,
            block: unit.into(),
            logical,
            inodes: None,
        };
        assert_eq!(
            space.charge_scratch_extents(&file, [(0, 1), (offset, 1), (offset, 1)]),
            expected,
        );
        assert_eq!(file.metadata().unwrap().len(), 0);
        if expected.is_ok() {
            assert_eq!(space.bytes, bytes - physical);
            assert_eq!(space.logical, logical - stream);
        }
    }
    file.write_all_at(b"x", offset).unwrap();
    assert_eq!(file.metadata().unwrap().len(), end);
    let evidence = storage::file_stamp(&file).unwrap();
    let mut space = Space {
        bytes: 0,
        block: unit.into(),
        logical: 0,
        inodes: None,
    };
    space.charge_scratch_write(&file, offset, 1).unwrap();
    assert_eq!(storage::file_stamp(&file).unwrap(), evidence);
}
