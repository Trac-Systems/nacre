use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

#[test]
fn host_drains_scope_after_worker_stop_or_reconcile() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..6 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();

    for (reconcile, drop_host) in [(false, false), (false, true), (true, false)] {
        let mut miner = MiningWork::new([2; 32], None);
        let [caller, sibling] = miner.start(&node).unwrap().try_into().ok().unwrap();
        let scope = Arc::clone(&caller.scope);
        if reconcile {
            node.stage_fixture_payment(tip, [1; 32]).unwrap();
            node.follow([]).unwrap();
            assert_ne!(
                scope.binding().parent,
                node.read(Select::Head).unwrap().snapshot()
            );
        }

        let (entered, paused) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let sibling = thread::spawn(move || {
            sibling.generate(|| {
                entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(8)).unwrap();
            })
        });
        paused.recv_timeout(Duration::from_secs(5)).unwrap();

        let mut miner = thread::scope(|threads| {
            let (finished, returned) = mpsc::channel();
            let node = &node;
            threads.spawn(move || {
                let result = caller.generate(|| {
                    if reconcile {
                        assert!(miner.refresh(node).unwrap().is_empty());
                    } else {
                        miner.stop();
                        assert!(miner.start(node).unwrap().is_empty());
                    }
                });
                assert!(matches!(result, Err(WorkFailure::Stale)));
                finished.send(miner).unwrap();
            });
            returned.recv_timeout(Duration::from_secs(2)).unwrap()
        });
        assert!(scope.cancelled());
        assert_eq!(scope.active_workers(), [1, 0]);

        let replacement = thread::scope(|threads| {
            let (started, stopping) = mpsc::channel();
            let (finished, stopped) = mpsc::channel();
            let node = &node;
            threads.spawn(move || {
                started.send(()).unwrap();
                let result = if drop_host {
                    drop(miner);
                    None
                } else {
                    let jobs = if reconcile {
                        let jobs = miner.refresh(node).unwrap();
                        assert!(miner.refresh(node).unwrap().is_empty());
                        assert!(miner.refresh(node).unwrap().is_empty());
                        jobs
                    } else {
                        miner.stop();
                        miner.start(node).unwrap()
                    };
                    Some((miner, jobs))
                };
                finished.send(result).unwrap();
            });
            stopping.recv_timeout(Duration::from_secs(5)).unwrap();
            let early_return = stopped.recv_timeout(Duration::from_millis(100));
            release.send(()).unwrap();
            assert!(matches!(early_return, Err(mpsc::RecvTimeoutError::Timeout)));
            stopped.recv_timeout(Duration::from_secs(2)).unwrap()
        });
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(node.fixture_mining_retirements(), (0, 0));
        assert!(matches!(sibling.join().unwrap(), Err(WorkFailure::Stale)));
        if let Some((_miner, replacement)) = replacement {
            assert_eq!(replacement.len(), if reconcile { 3 } else { 2 });
            assert!(
                replacement
                    .iter()
                    .all(|job| !Arc::ptr_eq(&job.scope, &scope) && !job.scope.cancelled())
            );
        }
    }
}

#[test]
fn refresh_resumes_worker_first_changes_until_explicit_stop() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let miners = [false, true].map(|stop| {
        let mut miner = MiningWork::new([2; 32], None);
        assert!(miner.refresh(&node).unwrap().is_empty());
        let [job] = miner.start(&node).unwrap().try_into().ok().unwrap();
        (stop, miner, job)
    });
    let tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    node.follow([]).unwrap();
    for (stop, mut miner, job) in miners {
        let old = Arc::clone(&job.scope);
        assert!(matches!(
            job.generate(|| assert!(miner.refresh(&node).unwrap().is_empty())),
            Err(WorkFailure::Stale)
        ));
        assert_eq!(old.active_workers(), [0, 0]);
        if stop {
            miner.stop();
        }
        let new = miner.refresh(&node).unwrap();
        assert!(miner.refresh(&node).unwrap().is_empty());
        assert!(miner.refresh(&node).unwrap().is_empty());
        assert_eq!(new.len(), if stop { 0 } else { 2 });
        let status = miner.status(&node).unwrap();
        assert_eq!(status.node.candidate.active, Some(!stop));
        if !stop {
            assert_eq!(new[0].scope.binding().parent.head.block_id, tip);
        }
    }

    let mut miner = MiningWork::new([2; 32], None);
    let [job, _held] = miner.start(&node).unwrap().try_into().ok().unwrap();
    let old = Arc::clone(&job.scope);
    let mut changed = old.binding();
    changed.key = WorkDatasetKey::for_child(bundle.genesis.rules, 2049, |height| {
        assert_eq!(height, 1984);
        Some([17; 32])
    })
    .unwrap();
    assert_ne!(changed.key, old.binding().key);
    assert!(matches!(
        job.generate(|| assert!(old.cancel_if_stale(changed))),
        Err(WorkFailure::Stale)
    ));
    let new = miner.refresh(&node).unwrap();
    assert_eq!(new.len(), 2);
    assert!(!Arc::ptr_eq(&old, &new[0].scope));
    assert_eq!(new[0].scope.binding(), old.binding());
    assert!(miner.refresh(&node).unwrap().is_empty());
    assert!(miner.refresh(&node).unwrap().is_empty());
}

#[test]
fn unrelated_checkpoint_rebinds_idle_miner_and_signals_stop_under_host_lock() {
    let _account = lock_work_account();
    use std::sync::{Mutex, TryLockError};

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let mut miner = MiningWork::new([2; 32], None);
    let mut other = MiningWork::new([3; 32], None);
    let [old] = miner.start(&node).unwrap().try_into().ok().unwrap();
    let [callback] = other.start(&node).unwrap().try_into().ok().unwrap();
    node.stage_fixture_payment(tip, [1; 32]).unwrap();
    node.follow([]).unwrap();
    let mut rebound = None;
    let _done = callback
        .generate(|| {
            if rebound.is_none() {
                rebound = Some(miner.refresh(&node).unwrap());
            }
        })
        .unwrap();
    let jobs = rebound.unwrap();
    assert!(old.scope.cancelled());
    assert_eq!(old.scope.active_workers(), [0, 0]);
    assert_eq!(jobs.len(), 2);
    assert!(miner.refresh(&node).unwrap().is_empty());

    let shared = Arc::new(Mutex::new(miner));
    let mut host = shared.lock().unwrap();
    let [job, _held] = jobs.try_into().ok().unwrap();
    let scope = Arc::clone(&job.scope);
    let shared = Arc::clone(&shared);
    let (entered, checkpoint) = mpsc::channel();
    let worker = thread::spawn(move || {
        job.generate(|| {
            assert!(matches!(shared.try_lock(), Err(TryLockError::WouldBlock)));
            scope.request_stop();
            entered.send(()).unwrap();
        })
    });
    checkpoint.recv_timeout(Duration::from_secs(2)).unwrap();
    host.stop();
    assert!(matches!(worker.join().unwrap(), Err(WorkFailure::Stale)));
    assert!(host.refresh(&node).unwrap().is_empty());
}

#[test]
fn replacement_drains_native_cache_setup_after_callback_stop_or_drop() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;
    for (drop_owner, payout) in [(false, [2; 32]), (true, [2; 32]), (true, [3; 32])] {
        let mut miner = MiningWork::new([2; 32], None);
        let [delay] = miner.start(&node).unwrap().try_into().ok().unwrap();
        let nonce = miner.nonce(&node, time).unwrap();
        let scope = Arc::clone(&nonce.scope);
        let (entered, setup) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let native = thread::spawn(move || {
            let mut polls = 0;
            let result = nonce.search_with_checkpoints(0, 1, NonZeroUsize::MIN, |checkpoint| {
                assert_eq!(checkpoint, None);
                polls += 1;
                if polls == 1 {
                    entered.send(()).unwrap();
                    released.recv().unwrap();
                }
            });
            assert!(matches!(result, Err(WorkFailure::Stale)));
            assert_eq!(polls, 1);
        });
        setup.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut owner = Some(miner);
        let mut other = MiningWork::new(payout, None);
        assert!(matches!(
            delay.generate(|| {
                // The delay worker is running. Let the nonce thread enter the
                // native cache call after its first checkpoint, then stop it.
                release.send(()).unwrap();
                thread::sleep(Duration::from_millis(50));
                if drop_owner {
                    drop(owner.take().unwrap());
                    assert!(other.start(&node).unwrap().is_empty());
                } else {
                    owner.as_mut().unwrap().stop();
                }
            }),
            Err(WorkFailure::Stale)
        ));
        assert_eq!(scope.active_workers(), [0, 1]);
        let same_owner = owner.is_some();
        let mut replacement_owner = owner.unwrap_or(other);
        let [replacement]: [DelayWork; 1] = if same_owner {
            replacement_owner.start(&node)
        } else {
            replacement_owner.refresh(&node)
        }
        .unwrap()
        .try_into()
        .ok()
        .unwrap();
        assert!(!Arc::ptr_eq(&replacement.scope, &scope));
        let _done = replacement
            .generate(|| {
                assert_eq!(scope.active_workers(), [0, 0]);
                assert_eq!(scope.dataset_key(), None);
            })
            .unwrap();
        native.join().unwrap();
    }
}

#[test]
fn setup_checkpoint_rejects_nested_search_on_owning_thread() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut miner = MiningWork::new([2; 32], None);
    miner.start(&node).unwrap();
    let time = bundle.genesis.time_ms + 600_000;
    let outer = miner.nonce(&node, time).unwrap();
    let mut inner = Some(miner.nonce(&node, time).unwrap());
    let scope = Arc::clone(&outer.scope);
    let (entered, checkpoint) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    let worker = thread::spawn(move || {
        let result = outer.search_with_checkpoints(0, 0, NonZeroUsize::MIN, |nonce| {
            assert_eq!(nonce, None);
            entered.send(()).unwrap();
            let result = inner
                .take()
                .unwrap()
                .search(0, 0, NonZeroUsize::MIN, |_| {});
            assert!(matches!(result, Err(WorkFailure::ReentrantSearch)));
        });
        finished.send(result).unwrap();
    });
    checkpoint.recv_timeout(Duration::from_secs(5)).unwrap();
    let result = done.recv_timeout(Duration::from_millis(500));
    if matches!(result, Err(mpsc::RecvTimeoutError::Timeout)) {
        scope.request_stop();
    }
    worker.join().unwrap();
    assert!(
        miner
            .complete_nonce(&node, result.unwrap().unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(scope.active_workers(), [0, 0]);
    assert!(!scope.cancelled());
}

#[test]
fn callback_can_stop_delay_and_host_drop_drains_it() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();

    for inside in [true, false] {
        let mut miner = MiningWork::new([2; 32], None);
        let [job] = miner.start(&node).unwrap().try_into().ok().unwrap();
        let scope = Arc::clone(&job.scope);
        let work_scope = Arc::clone(&scope);
        let (entered, checkpoint) = mpsc::channel();
        let (finished, drained) = mpsc::channel();
        let (mut owner, outside) = if inside {
            (Some(miner), None)
        } else {
            (None, Some(miner))
        };
        let worker = thread::spawn(move || {
            let result = job.generate(|| {
                entered.send(()).unwrap();
                if let Some(miner) = &mut owner {
                    miner.stop();
                } else {
                    wait_for_cancellation(&work_scope);
                }
            });
            assert!(matches!(result, Err(WorkFailure::Stale)));
            finished.send(()).unwrap();
        });
        checkpoint.recv_timeout(Duration::from_secs(5)).unwrap();
        if let Some(miner) = outside {
            assert_eq!(scope.active_workers(), [1, 0]);
            drop(miner);
            assert_eq!(scope.active_workers(), [0, 0]);
        }
        drained.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(scope.dataset_key(), None);
    }
}

#[test]
fn callback_can_stop_nonce_and_host_drop_drains_it() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let workers = NonZeroUsize::new(4).unwrap();
    let time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;

    for action in ["callback stop", "callback drop", "host drop"] {
        let mut miner = MiningWork::new([2; 32], None);
        let [delay] = miner.start(&node).unwrap().try_into().ok().unwrap();
        let job = miner.nonce(&node, time).unwrap();
        let scope = Arc::clone(&job.scope);
        let work_scope = Arc::clone(&scope);
        let (entered, checkpoint) = mpsc::channel();
        let (finished, drained) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (mut owner, outside) = if action != "host drop" {
            (Some(miner), None)
        } else {
            (None, Some(miner))
        };
        let worker = thread::spawn(move || {
            let result = job.search(0, 100, workers, |nonce| {
                entered.send(nonce).unwrap();
                // This access also requires the scope lock to be available.
                assert_eq!(work_scope.active_workers(), [0, 4]);
                if action == "callback stop" {
                    let miner = owner.as_mut().unwrap();
                    miner.stop();
                } else if action == "callback drop" {
                    drop(owner.take().unwrap());
                } else {
                    resume.recv_timeout(Duration::from_secs(8)).unwrap();
                }
            });
            assert!(matches!(result, Err(WorkFailure::Stale)));
            finished.send(()).unwrap();
        });
        assert!(checkpoint.recv_timeout(Duration::from_secs(600)).unwrap() < 100);
        if let Some(mut miner) = outside {
            assert_eq!(scope.active_workers(), [0, 4]);
            assert!(matches!(
                delay.generate(|| miner.stop()),
                Err(WorkFailure::Stale)
            ));
            assert_eq!(scope.active_workers(), [0, 4]);
            let (finished, dropped) = mpsc::channel();
            let host = thread::spawn(move || {
                drop(miner);
                finished.send(()).unwrap();
            });
            let early_drop = dropped.recv_timeout(Duration::from_millis(100));
            release.send(()).unwrap();
            assert_eq!(early_drop, Err(mpsc::RecvTimeoutError::Timeout));
            dropped.recv_timeout(Duration::from_secs(2)).unwrap();
            host.join().unwrap();
            assert_eq!(scope.active_workers(), [0, 0]);
        }
        drained.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(scope.dataset_key(), None);
    }
}

#[test]
fn cold_cache_and_dataset_setup_drain_on_stop_refresh_and_drop() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    for workers in [NonZeroUsize::MIN, NonZeroUsize::new(4).unwrap()] {
        // The parallel setup polls once per launch before steady range polling.
        let dataset_poll = 3 + if workers.get() > 1 {
            workers.get() as u64
        } else {
            0
        };
        for (phase, first_poll) in [("cache", 1), ("dataset", dataset_poll)] {
            for action in ["stop", "refresh", "drop"] {
                check_setup_drain(
                    &objects, &table, &bundle, workers, phase, first_poll, action,
                );
            }
        }
    }
}

fn check_setup_drain(
    objects: &TraceFile,
    table: &ParameterTable,
    bundle: &GenesisBundle,
    workers: NonZeroUsize,
    phase: &str,
    first_poll: u64,
    action: &str,
) {
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, table, Source(objects), vec![]).unwrap();
    let mut miner = MiningWork::new([2; 32], None);
    miner.start(&node).unwrap();
    let job = miner
        .nonce(&node, bundle.genesis.time_ms + 600_000)
        .unwrap();
    let scope = Arc::clone(&job.scope);
    if action == "refresh" {
        node.stage_fixture_payment(node.tip().release.block_id, [1; 32])
            .unwrap();
        node.follow([]).unwrap();
        assert_ne!(
            node.read(Select::Head).unwrap().snapshot(),
            scope.binding().parent
        );
    }
    let polls = Arc::new(AtomicU64::new(0));
    let worker_polls = Arc::clone(&polls);
    let cache_phase = phase == "cache";
    let target_poll = first_poll + u64::from(!cache_phase);
    let worker_scope = Arc::clone(&scope);
    let (started, setup) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut cache_start = None;
        let mut cache_elapsed = None;
        let result = job.search_with_checkpoints(0, 1, workers, |nonce| {
            assert_eq!(nonce, None, "setup must cancel before a nonce hash");
            let poll = worker_polls.fetch_add(1, Ordering::SeqCst) + 1;
            if poll == 1 {
                cache_start = Some(Instant::now());
            } else if poll == 2 {
                cache_elapsed = cache_start.map(|time| time.elapsed());
            }
            if poll == target_poll {
                started.send(()).unwrap();
                if !cache_phase {
                    // Hold the dataset checkpoint until the host requests cancellation.
                    wait_for_cancellation(&worker_scope);
                }
            }
        });
        assert!(matches!(result, Err(WorkFailure::Stale)));
        (cache_elapsed, cache_start.unwrap().elapsed())
    });
    setup.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|error| {
        panic!(
            "{action} during {phase} with {workers} workers: waiting for setup poll {target_poll}: \
             {error}; observed {} polls, active workers {:?}",
            polls.load(Ordering::SeqCst),
            scope.active_workers(),
        );
    });
    if cache_phase {
        // There is no checkpoint inside the native cache call.
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(scope.active_workers(), [0, 1]);
    assert_eq!(polls.load(Ordering::SeqCst), target_poll);
    let start = Instant::now();
    match action {
        "stop" => miner.stop(),
        "refresh" => {
            miner.refresh(&node).unwrap();
            let time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;
            let replacement = miner.nonce(&node, time).unwrap();
            assert_ne!(replacement.scope.binding(), scope.binding());
        }
        "drop" => drop(miner),
        _ => unreachable!(),
    }
    let elapsed = start.elapsed();
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(scope.dataset_key(), None);
    let (cache_elapsed, total_elapsed) = worker.join().unwrap();
    eprintln!(
        "{action} during {phase}, {workers} workers: {elapsed:?}; cache window {:?}",
        cache_elapsed.unwrap_or(total_elapsed)
    );
    assert!(elapsed < Duration::from_secs(10));
}

#[test]
fn finished_retirements_disappear_without_a_rebind() {
    let _account = lock_work_account();
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let time = bundle.genesis.time_ms + 600_000;
    let limit = nacre_host::available_parallelism().unwrap().get();
    for count in [0, 1, limit - 1, limit, limit + 1, 1_000] {
        let owners = (0..count)
            .map(|_| {
                let mut owner = MiningWork::new([2; 32], None);
                owner.start(&node).unwrap();
                owner
            })
            .collect::<Vec<_>>();
        drop(owners);
        assert_eq!(node.fixture_mining_retirements(), (0, 0), "{count} owners");
    }

    let mut owner = Some(MiningWork::new([2; 32], None));
    owner.as_mut().unwrap().start(&node).unwrap();
    let ticket = owner.as_ref().unwrap().nonce(&node, time).unwrap();
    let scope = Arc::clone(&ticket.scope);
    let unwind = catch_unwind(AssertUnwindSafe(|| {
        let _ = ticket.search_with_checkpoints(0, 0, NonZeroUsize::MIN, |_| {
            drop(owner.take());
            scope.request_stop();
            assert_eq!(node.fixture_mining_retirements(), (1, 0));
            assert!(node.try_bind_mining_scope().is_none());
            std::panic::resume_unwind(Box::new("checkpoint"));
        });
    }));
    assert_eq!(
        *unwind.unwrap_err().downcast::<&str>().unwrap(),
        "checkpoint"
    );
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(node.fixture_mining_retirements(), (0, 0));

    let mut owner = MiningWork::new([2; 32], None);
    owner.start(&node).unwrap();
    owner.stop();
    owner.stop();
    drop(owner);
    assert_eq!(node.fixture_mining_retirements(), (0, 0));
}

#[test]
fn delay_checkpoint_rejects_busy_nonce_template_on_another_thread() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();

    let mut owner = MiningWork::new([2; 32], None);
    let [delay] = owner.start(&node).unwrap().try_into().ok().unwrap();
    let time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;
    let nonce = owner.nonce(&node, time).unwrap();
    let mut nested = Some(owner.nonce(&node, time).unwrap());
    let scope = Arc::clone(&nonce.scope);
    let (entered, setup) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let nonce = thread::spawn(move || {
        nonce.search_with_checkpoints(0, 0, NonZeroUsize::MIN, |_| {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        })
    });
    setup.recv_timeout(Duration::from_secs(5)).unwrap();

    let old = Arc::clone(&scope);
    let (finished, result) = mpsc::channel();
    let delay = thread::spawn(move || {
        delay.generate(|| {
            assert_eq!(old.active_workers(), [1, 1]);
            let result = nested
                .take()
                .unwrap()
                .search(0, 0, NonZeroUsize::MIN, |_| {});
            finished.send(result).unwrap();
            old.request_stop();
        })
    });
    let outcome = result.recv_timeout(Duration::from_secs(2));
    release.send(()).unwrap();
    let _ = nonce.join().unwrap();
    assert!(matches!(delay.join().unwrap(), Err(WorkFailure::Stale)));
    assert!(matches!(
        outcome.unwrap(),
        Err(WorkFailure::ReentrantSearch)
    ));
    assert_eq!(scope.active_workers(), [0, 0]);
}

#[test]
fn replacement_waits_for_checkpoint_destruction_on_return_and_unwind() {
    let _account = lock_work_account();
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct OnDrop<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            self.0.take().unwrap()();
        }
    }

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;

    for (delay, unwind) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut owner = MiningWork::new([2; 32], None);
        let [job] = owner.start(&node).unwrap().try_into().ok().unwrap();
        let nonce = owner.nonce(&node, time).unwrap();
        let scope = Arc::clone(&nonce.scope);
        let mut replacement = MiningWork::new([3; 32], None);
        let token = Arc::new(());
        let captured = Arc::clone(&token);
        let node = &node;
        let old = &scope;
        let next = &mut replacement;
        let capture = OnDrop(Some(move || {
            assert_eq!(
                old.active_workers(),
                [usize::from(delay), usize::from(!delay)]
            );
            assert!(next.start(node).unwrap().is_empty());
            assert!(matches!(next.nonce(node, time), Err(WorkFailure::Stale)));
            drop(captured);
        }));
        let checkpoint = move || {
            std::hint::black_box(&capture);
            old.request_stop();
            if unwind {
                std::panic::resume_unwind(Box::new("checkpoint"));
            }
        };
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            if delay {
                job.generate(checkpoint).map(|_| ())
            } else {
                nonce
                    .search_with_checkpoints(0, 0, NonZeroUsize::MIN, move |_| checkpoint())
                    .map(|_| ())
            }
        }));
        if unwind {
            assert_eq!(
                *outcome.unwrap_err().downcast::<&str>().unwrap(),
                "checkpoint"
            );
        } else {
            assert!(matches!(outcome.unwrap(), Err(WorkFailure::Stale)));
        }
        assert_eq!(Arc::strong_count(&token), 1);
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(node.fixture_mining_retirements(), (0, 0));
        replacement.refresh(node).unwrap();
        assert!(replacement.nonce(node, time).is_ok());
    }
}

#[test]
fn matching_snapshots_on_distinct_coordinators_bind_distinct_scopes() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dirs = [Scratch::new(), Scratch::new()];
    let [a, b] = dirs.each_ref().map(|dir| {
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap()
    });
    assert_eq!(
        a.read(Select::Head).unwrap().snapshot(),
        b.read(Select::Head).unwrap().snapshot()
    );
    let time = bundle.genesis.time_ms + 600_000;
    let mut owner = MiningWork::new([2; 32], None);
    owner.start(&a).unwrap();
    let original = owner.nonce(&a, time).unwrap().scope;
    assert!(matches!(owner.nonce(&b, time), Err(WorkFailure::Stale)));
    owner.refresh(&b).unwrap();
    let ticket = owner.nonce(&b, time).unwrap();
    let scope = Arc::clone(&ticket.scope);
    assert!(!Arc::ptr_eq(&original, &scope));
    assert!(original.cancelled());

    let mut owner = Some(owner);
    let mut replacement = MiningWork::new([3; 32], None);
    assert!(matches!(
        ticket.search_with_checkpoints(0, 0, NonZeroUsize::MIN, |_| {
            drop(owner.take());
            assert!(a.try_bind_mining_scope().is_some());
            assert!(b.try_bind_mining_scope().is_none());
            assert!(replacement.start(&b).unwrap().is_empty());
            assert!(matches!(
                replacement.nonce(&b, time),
                Err(WorkFailure::Stale)
            ));
        }),
        Err(WorkFailure::Stale)
    ));
    assert_eq!(scope.active_workers(), [0, 0]);
    replacement.refresh(&b).unwrap();
    assert!(replacement.nonce(&b, time).is_ok());
}

#[test]
fn delay_workers_obey_the_shared_allowance() {
    use nacre_host::Request;

    // This case owns the full process allowance while its workers are parked.
    const CHILD: &str = "NACRE_TEST_DELAY_ALLOWANCE";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "stale::cancel::delay_workers_obey_the_shared_allowance",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();

    let budget = node.mining_work_budget();
    let request = Request {
        fixed_bytes: 0,
        setup_bytes: 0,
        workers: nacre_host::available_parallelism().unwrap(),
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let measure = || budget.try_reserve(&request).unwrap().unwrap().workers();
    let limit = measure();
    let timeout = Duration::from_secs(10);
    for count in [limit - 1, limit, limit + 1] {
        let mut owners = Vec::new();
        let mut workers = Vec::new();
        for index in 0..count {
            let mut owner = MiningWork::new([2; 32], None);
            let [delay] = owner.start(&node).unwrap().try_into().ok().unwrap();
            let scope = Arc::clone(&delay.scope);
            owners.push(owner);
            if index == limit {
                assert!(matches!(
                    delay.generate(|| panic!("refused delay ran a checkpoint")),
                    Err(WorkFailure::Node(Failure::Pending))
                ));
                assert_eq!(scope.active_workers(), [0, 0]);
                continue;
            }

            let stop = Arc::clone(&scope);
            let (entered, checkpoint) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let worker = thread::spawn(move || {
                delay.generate(|| {
                    entered.send(()).unwrap();
                    resume.recv_timeout(timeout).unwrap();
                    stop.request_stop();
                })
            });
            checkpoint.recv_timeout(timeout).unwrap();
            workers.push((scope, worker, release));
        }
        let active = workers
            .iter()
            .map(|(scope, _, _)| scope.active_workers()[0])
            .sum::<usize>();
        assert_eq!(active, count.min(limit));
        let spare = budget
            .try_reserve(&request)
            .unwrap()
            .map_or(0, |charge| charge.workers());
        assert_eq!(spare, limit - active);
        for (scope, worker, release) in workers {
            release.send(()).unwrap();
            assert!(matches!(worker.join().unwrap(), Err(WorkFailure::Stale)));
            assert_eq!(scope.active_workers(), [0, 0]);
        }
        assert_eq!(measure(), limit);
    }
}

#[test]
fn delay_proof_bytes_stay_charged_until_released() {
    use nacre_host::Request;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const CHILD: &str = "NACRE_TEST_DELAY_PROOF_BYTES";
    const LIMIT: u64 = 1 << 30;
    const PROOF_BYTES: u64 = 128;
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "stale::cancel::delay_proof_bytes_stay_charged_until_released",
            ])
            .env(CHILD, "1")
            .env("NACRE_RANDOMX_MEMORY_BYTES", LIMIT.to_string())
            .env("NACRE_RANDOMX_WORKERS", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut tip = node.tip().release.block_id;
    for _ in 0..5 {
        tip = node.stage_fixture_payment(tip, [1; 32]).unwrap();
    }
    node.follow([]).unwrap();
    assert_eq!(
        DelayProof::allocation_bytes(&OrderParameters::from_table(&table).unwrap()),
        Ok(PROOF_BYTES)
    );

    let budget = node.mining_work_budget();
    while budget.reclaim_idle() {}
    let reserve = |bytes| {
        budget
            .try_reserve(&Request {
                fixed_bytes: bytes,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .unwrap()
    };
    for free in [0, PROOF_BYTES - 1, PROOF_BYTES, PROOF_BYTES + 1] {
        let mut owner = MiningWork::new([2; 32], None);
        let [ticket] = owner.start(&node).unwrap().try_into().ok().unwrap();
        let scope = Arc::clone(&ticket.scope);
        let held = reserve(LIMIT - free).unwrap().split(LIMIT - free, 0);
        assert!(reserve(free + 1).is_none());
        let mut polls = 0;
        let done = ticket.generate(|| polls += 1);
        assert_eq!(scope.active_workers(), [0, 0]);
        if free < PROOF_BYTES {
            assert!(matches!(done, Err(WorkFailure::Node(Failure::Pending))));
            assert_eq!(polls, 0);
            assert_eq!(owner.refresh(&node).unwrap().len(), 1);
            assert!(reserve(free).is_some());
        } else {
            let done = done.unwrap();
            assert!(polls > 0);
            let spare = free - PROOF_BYTES;
            assert!(reserve(spare).is_some());
            assert!(reserve(spare + 1).is_none());
            if free == PROOF_BYTES {
                drop(done);
                assert!(reserve(free).is_some());
            } else {
                owner.complete_delay(&node, done).unwrap();
                assert!(owner.refresh(&node).unwrap().is_empty());
                assert!(reserve(spare).is_some());
                assert!(reserve(spare + 1).is_none());
            }
        }
        owner.stop();
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(node.fixture_mining_retirements(), (0, 0));
        assert!(reserve(free).is_some());
        drop(held);
        assert!(reserve(LIMIT).is_some());
    }

    // Poll 2 follows allocation. Poll 7 starts verification of the full proof.
    for poll in [2, 7] {
        for unwind in [false, true] {
            let mut owner = MiningWork::new([2; 32], None);
            let [ticket] = owner.start(&node).unwrap().try_into().ok().unwrap();
            let scope = Arc::clone(&ticket.scope);
            let mut polls = 0;
            let result = catch_unwind(AssertUnwindSafe(|| {
                ticket.generate(|| {
                    polls += 1;
                    if polls == poll {
                        assert!(reserve(0).is_none());
                        scope.request_stop();
                        if unwind {
                            std::panic::resume_unwind(Box::new("delay checkpoint"));
                        }
                    }
                })
            }));
            assert_eq!(polls, poll);
            if unwind {
                let Err(payload) = result else {
                    panic!("checkpoint did not unwind");
                };
                assert_eq!(payload.downcast_ref::<&str>(), Some(&"delay checkpoint"));
            } else {
                assert!(matches!(result.unwrap(), Err(WorkFailure::Stale)));
            }
            assert_eq!(scope.active_workers(), [0, 0]);
            assert_eq!(node.fixture_mining_retirements(), (0, 0));
            assert!(reserve(LIMIT).is_some());
        }
    }

    let mut owner = MiningWork::new([2; 32], None);
    let [ticket] = owner.start(&node).unwrap().try_into().ok().unwrap();
    let scope = Arc::clone(&ticket.scope);
    let done = ticket.generate(|| {}).unwrap();
    owner.stop();
    assert!(reserve(LIMIT - PROOF_BYTES).is_some());
    assert!(reserve(LIMIT - PROOF_BYTES + 1).is_none());
    assert!(matches!(
        owner.complete_delay(&node, done),
        Err(WorkFailure::Stale)
    ));
    assert!(reserve(LIMIT).is_some());
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(node.fixture_mining_retirements(), (0, 0));
}

#[test]
fn nonce_callbacks_do_not_wait_on_each_others_scopes() {
    let _account = lock_work_account();
    use super::mining::lifecycle::NonceWork;

    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let [a, b] = [2, 3].map(|payout| {
        let mut owner = MiningWork::new([payout; 32], None);
        owner.start(&node).unwrap();
        owner
    });
    let time = bundle.genesis.time_ms + 600_000;
    let nonce = |owner: &MiningWork| owner.nonce(&node, time).unwrap();
    let [outer_a, outer_b] = [nonce(&a), nonce(&b)];
    let scopes = [Arc::clone(&outer_a.scope), Arc::clone(&outer_b.scope)];
    let (entered, ready) = mpsc::channel();
    let (finished, results) = mpsc::channel();
    let timeout = Duration::from_secs(10);
    let run = |outer: NonceWork, nested: NonceWork| {
        let (search, start) = mpsc::channel();
        let (release, done) = mpsc::channel();
        let (entered, finished) = (entered.clone(), finished.clone());
        let worker = thread::spawn(move || {
            let mut nested = Some(nested);
            outer.search_with_checkpoints(0, 0, NonZeroUsize::MIN, |_| {
                entered.send(()).unwrap();
                start.recv_timeout(timeout).unwrap();
                let result = nested
                    .take()
                    .unwrap()
                    .search(0, 0, NonZeroUsize::MIN, |_| {});
                finished.send(result.map(|_| ())).unwrap();
                let _ = done.recv_timeout(timeout);
            })
        });
        (worker, search, release)
    };
    let workers = [run(outer_a, nonce(&b)), run(outer_b, nonce(&a))];
    for _ in 0..2 {
        ready.recv_timeout(timeout).unwrap();
    }
    assert!(scopes.iter().all(|scope| scope.active_workers() == [0, 1]));
    for (_, search, _) in &workers {
        search.send(()).unwrap();
    }
    let nested = [results.recv_timeout(timeout), results.recv_timeout(timeout)];
    if nested.iter().any(|result| result.is_err()) {
        for scope in &scopes {
            scope.request_stop();
        }
    }
    for (worker, _, release) in workers {
        let _ = release.send(());
        let _ = worker.join().unwrap();
    }
    for result in nested {
        assert!(matches!(result.unwrap(), Err(WorkFailure::ReentrantSearch)));
    }

    let mut idle = Some(nonce(&b));
    nonce(&a)
        .search_with_checkpoints(0, 0, NonZeroUsize::MIN, |_| {
            assert!(
                idle.take()
                    .unwrap()
                    .search(0, 0, NonZeroUsize::MIN, |_| {})
                    .is_ok()
            );
        })
        .unwrap();
    assert!(idle.is_none());
    drop((a, b));
    assert!(scopes.iter().all(|scope| scope.active_workers() == [0, 0]));
    assert_eq!(node.fixture_mining_retirements(), (0, 0));
}
