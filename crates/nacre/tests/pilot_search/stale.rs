use std::sync::atomic::{AtomicU64, Ordering};

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use nacre_order::node::{At, BranchSnapshot, MiningMode};
use nacre_order::{DelayProof, DrawInput, OrderParameters};

use super::mining::WorkBinding;
use super::mining::lifecycle::{
    DelayWork, MiningSigner, MiningWork, SigningState, WorkFailure, WorkScope,
};
use super::*;

#[path = "cancel.rs"]
mod cancel;

type Node<'a> = Coordinator<Source<'a>, nacre_exam::Fixture>;

fn check_epoch_cancellation() {
    let rules = [1; 32];
    let genesis = [2; 32];
    let first = [3; 32];
    let second = [4; 32];
    let select = |height| {
        WorkDatasetKey::for_child(rules, height, |key_height| match key_height {
            0 => Some(genesis),
            1984 => Some(first),
            4032 => Some(second),
            _ => None,
        })
        .unwrap()
    };
    // Hold the parent fixed to isolate the key comparison used by refresh.
    let parent = BranchSnapshot {
        head: At {
            network: u32::from_le_bytes(*b"NT1\0"),
            fork: 0,
            height: 2048,
            block_id: [5; 32],
        },
        split_id: [6; 32],
        revision: 0,
    };
    let binding = |height| WorkBinding {
        parent,
        key: select(height),
    };
    for (preparation, boundary, old, new) in
        [(1984, 2048, genesis, first), (4032, 4096, first, second)]
    {
        let old_scope = WorkScope::new(binding(preparation - 1));
        let new_scope = WorkScope::new(binding(boundary + 1));
        for (height, prepares) in [
            (preparation - 1, false),
            (preparation, true),
            (preparation + 1, false),
        ] {
            assert_eq!(nacre_rules::preparation_height(height), prepares);
            assert_eq!(binding(height).key.ancestor_id(), old, "height {height}");
            assert!(!old_scope.cancel_if_stale(binding(height)));
        }
        for height in [boundary - 1, boundary] {
            assert_eq!(select(height).ancestor_id(), old, "height {height}");
            assert!(!old_scope.cancel_if_stale(binding(height)));
        }
        assert_eq!(select(boundary + 1).ancestor_id(), new);
        assert!(old_scope.cancel_if_stale(binding(boundary + 1)));
        for height in [boundary + 1, boundary + 2] {
            assert_eq!(select(height).ancestor_id(), new, "height {height}");
            assert!(!new_scope.cancel_if_stale(binding(height)));
        }
        assert!(old_scope.cancelled());
        assert!(!new_scope.cancelled());
        assert_eq!(old_scope.active_workers(), [0, 0]);
    }
}

fn check_delay_checkpoints(table: &ParameterTable) {
    let input = DrawInput {
        network: u32::from_le_bytes(*b"NT1\0"),
        fork: 0,
        s: 5,
        block_id: [3; 32],
    };
    // The tiny profile uses four segments. The expected poll counts follow
    // from 1,024 steps per batch and the calls at the ends of the trajectory.
    for (steps, generate_polls, verify_polls) in [
        (1023, 6, 5),
        (1024, 6, 5),
        (1025, 10, 9),
        (4095, 18, 17),
        (4096, 18, 17),
        (4097, 22, 21),
    ] {
        let parameters =
            OrderParameters::from_table(&table.with_values(&[(6, "Steps", steps)]).unwrap())
                .unwrap();
        let mut checkpoints = 0;
        let (proof, expected) = DelayProof::generate_while(&input, &parameters, || {
            checkpoints += 1;
            true
        })
        .unwrap()
        .unwrap();
        assert_eq!(checkpoints, generate_polls, "generate at {steps} steps");
        checkpoints = 0;
        assert_eq!(
            proof
                .verify_while(&input, &parameters, || {
                    checkpoints += 1;
                    true
                })
                .unwrap(),
            Some(expected)
        );
        assert_eq!(checkpoints, verify_polls, "verify at {steps} steps");
        checkpoints = 0;
        assert!(
            DelayProof::generate_while(&input, &parameters, || {
                checkpoints += 1;
                checkpoints < 3
            })
            .unwrap()
            .is_none()
        );
        assert_eq!(checkpoints, 3);
        checkpoints = 0;
        assert!(
            proof
                .verify_while(&input, &parameters, || {
                    checkpoints += 1;
                    checkpoints < 2
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(checkpoints, 2);
    }
}

fn wait_for_cancellation(scope: &WorkScope) {
    // Bound the wait so a failed assertion cannot strand a worker.
    let until = Instant::now() + Duration::from_secs(30);
    while !scope.cancelled() && Instant::now() < until {
        thread::park_timeout(Duration::from_millis(1));
    }
}

fn check_status(
    miner: &MiningWork,
    node: &Node<'_>,
    active: bool,
    template: Option<Hash>,
    signing: SigningState,
) {
    let status = miner.status(node).unwrap();
    assert_eq!(status.signing, signing);
    assert_eq!(status.node.candidate.active, Some(active));
    assert_eq!(
        status.node.candidate.mode,
        Some(if template.is_some() {
            MiningMode::Rowless
        } else {
            MiningMode::Idle
        })
    );
    assert_eq!(status.node.candidate.template, template);
    assert_eq!(status.node.grant.usable_bond, 0);
}

struct TestSigner(Arc<AtomicU64>, bool);

impl MiningSigner for TestSigner {
    fn enable(&mut self) -> nacre_order::node::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        self.1.then_some(()).ok_or(Failure::Unverified)
    }
}

fn check_active_key_switch(
    node: &Node<'_>,
    miner: &MiningWork,
    time: u64,
    workers: NonZeroUsize,
    delay: DelayWork,
    scope: &Arc<WorkScope>,
) {
    let parent = node.read(Select::Head).unwrap();
    let rules = parent.header().unwrap().rules;
    let genesis = parent.ancestor(0).unwrap().block_id;
    // Keep parent and rules fixed to exercise cancellation on the key alone.
    let select = |height| WorkBinding {
        parent: scope.binding().parent,
        key: WorkDatasetKey::for_child(rules, height, |key| match key {
            0 => Some(genesis),
            1984 => Some([0x19; 32]),
            _ => None,
        })
        .unwrap(),
    };
    let new = WorkScope::new(select(2049));
    let job = miner.nonce(node, time).unwrap();
    let (progress, entered) = mpsc::channel();
    let hashed = progress.clone();
    let worker_scope = Arc::clone(scope);
    let nonce = thread::spawn(move || {
        job.search(0, 100, workers, |_| {
            hashed.send(()).unwrap();
            wait_for_cancellation(&worker_scope);
        })
    });
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    let worker_scope = Arc::clone(scope);
    let delay = thread::spawn(move || {
        delay.generate(|| {
            progress.send(()).unwrap();
            wait_for_cancellation(&worker_scope);
        })
    });
    entered.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(scope.active_workers(), [1, 4]);
    for height in [1983, 1984, 1985, 2047, 2048] {
        assert_eq!(select(height).key.ancestor_id(), genesis);
        assert!(!scope.cancel_if_stale(select(height)));
    }
    assert!(scope.cancel_if_stale(select(2049)));
    assert!(matches!(nonce.join().unwrap(), Err(WorkFailure::Stale)));
    assert!(matches!(delay.join().unwrap(), Err(WorkFailure::Stale)));
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(scope.dataset_key(), None);
    for height in [2049, 2050] {
        assert_eq!(select(height).key.ancestor_id(), [0x19; 32]);
        assert!(!new.cancel_if_stale(select(height)));
    }
}

#[test]
fn pilot_stale_work_cancels_on_parent_and_key_switch() {
    let _account = lock_work_account();
    check_epoch_cancellation();
    let (objects, table, bundle) = fixture(1);
    check_delay_checkpoints(&table);
    let dir = Scratch::new();
    let open =
        || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let mut node = open();
    let mut old = node.read(Select::Head).unwrap().at().block_id;
    for _ in 1..=4 {
        old = node.stage_fixture_payment(old, [1; 32]).unwrap();
    }
    let common = old;
    let old_five = node.stage_fixture_payment(common, [1; 32]).unwrap();
    let old = node.stage_fixture_payment(old_five, [1; 32]).unwrap();
    node.follow([]).unwrap();
    let old_parent = node.read(Select::Head).unwrap();
    assert_eq!(old_parent.at().block_id, old);
    let old_time = old_parent.header().unwrap().time_ms + 600_000;

    let payout = [0x73; 32];
    let grant = Some([0x74; 32]);
    let mut miner = MiningWork::new(payout, grant);
    check_status(&miner, &node, false, None, SigningState::Locked);
    let [queued, running_delay] = miner.start(&node).unwrap().try_into().ok().unwrap();
    assert_eq!([queued.start(), running_delay.start()], [1, 2]);
    let old_scope = Arc::clone(&queued.scope);
    assert!(miner.refresh(&node).unwrap().is_empty());
    drop(queued);
    let [queued] = miner.refresh(&node).unwrap().try_into().ok().unwrap();
    assert_eq!(queued.start(), 1);
    assert!(miner.refresh(&node).unwrap().is_empty());

    let workers = NonZeroUsize::new(4).unwrap();
    check_status(&miner, &node, true, None, SigningState::Locked);
    let late = miner
        .nonce(&node, old_time)
        .unwrap()
        .search(0, 1, workers, |_| {})
        .unwrap();
    assert_eq!(old_scope.active_workers(), [0, 0]);
    assert_eq!(old_scope.dataset_key(), Some(old_scope.binding().key));
    let running = miner.nonce(&node, old_time).unwrap();
    assert!(Arc::ptr_eq(&running.scope, &old_scope));
    let (old_template, _, _) = node
        .prepare_empty_block(old_scope.binding().parent, payout, old_time)
        .unwrap();
    let old_header = BlockHeader::decode_exact(&old_template.header).unwrap();
    assert_eq!(old_header.work, 1);
    assert_eq!(old_header.nonce, 0);
    check_status(&miner, &node, true, None, SigningState::Locked);

    let replacement_five = node.stage_fixture_payment(common, [2; 32]).unwrap();
    let replacement_six = node
        .stage_fixture_payment(replacement_five, [2; 32])
        .unwrap();
    let replacement = node
        .stage_fixture_payment(replacement_six, [2; 32])
        .unwrap();
    let waiting = miner.nonce(&node, old_time + 1).unwrap();
    let new_jobs = thread::scope(|scope| {
        let (entered, receive) = mpsc::sync_channel(1);
        let work_scope = Arc::clone(&old_scope);
        let search = scope.spawn(move || {
            running.search(0, 100, workers, |nonce| {
                entered.send(nonce).unwrap();
                wait_for_cancellation(&work_scope);
            })
        });
        assert!(receive.recv_timeout(Duration::from_secs(300)).unwrap() < 100);
        check_status(
            &miner,
            &node,
            true,
            Some(old_header.id()),
            SigningState::Locked,
        );
        let waiting = scope.spawn(move || {
            waiting.search(0, 1, workers, |_| panic!("queued nonce used the engine"))
        });
        let (entered_delay, receive_delay) = mpsc::sync_channel(1);
        let delay_scope = Arc::clone(&old_scope);
        let delay = scope.spawn(move || {
            let mut checkpoints = 0;
            running_delay.generate(|| {
                checkpoints += 1;
                if checkpoints == 3 {
                    entered_delay.send(()).unwrap();
                    wait_for_cancellation(&delay_scope);
                }
            })
        });
        receive_delay.recv_timeout(Duration::from_secs(15)).unwrap();
        assert_eq!(old_scope.active_workers(), [1, 4]);
        assert_eq!(node.follow([]).unwrap().common_height, 4);
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, replacement);
        // The coordinator already changed, even before reconciling local jobs.
        assert!(matches!(
            miner.complete_nonce(&node, late),
            Err(WorkFailure::Stale)
        ));
        let new_jobs = miner.refresh(&node).unwrap();
        assert_eq!(old_scope.active_workers(), [0, 0]);
        assert_eq!(old_scope.dataset_key(), None);
        assert!(matches!(search.join().unwrap(), Err(WorkFailure::Stale)));
        assert!(matches!(waiting.join().unwrap(), Err(WorkFailure::Stale)));
        assert!(matches!(delay.join().unwrap(), Err(WorkFailure::Stale)));
        new_jobs
    });
    assert!(matches!(queued.generate(|| {}), Err(WorkFailure::Stale)));
    assert_eq!(old_scope.active_workers(), [0, 0]);
    assert_eq!(
        new_jobs.iter().map(|job| job.start()).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let new_scope = Arc::clone(&new_jobs[0].scope);
    assert_eq!(new_scope.binding().parent.head.block_id, replacement);
    assert_eq!(new_scope.binding().key, old_scope.binding().key);
    assert_eq!(new_scope.dataset_key(), None);
    let [first, second, delay_at_shutdown] = new_jobs.try_into().ok().unwrap();
    miner
        .complete_delay(&node, first.generate(|| {}).unwrap())
        .unwrap();
    let done = second.generate(|| {}).unwrap();
    assert!(miner.refresh(&node).unwrap().is_empty());
    drop(done);
    let [second] = miner.refresh(&node).unwrap().try_into().ok().unwrap();
    assert_eq!(second.start(), 2);
    assert!(miner.refresh(&node).unwrap().is_empty());
    let proof = miner.eligible_delay(&node, 1).unwrap().unwrap().clone();
    assert_eq!(proof.draw_block, replacement_five);
    assert_eq!(new_scope.active_workers(), [0, 0]);

    let new_time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;
    let hit = miner
        .nonce(&node, new_time)
        .unwrap()
        .search(0, 1, workers, |_| {})
        .unwrap();
    let (candidate, digest) = miner.complete_nonce(&node, hit).unwrap().unwrap();
    let header = BlockHeader::decode_exact(&candidate.header).unwrap();
    assert_eq!((header.parent, header.producer), (replacement, payout));
    assert_eq!(
        digest,
        work_hash(&new_scope.binding().key.ancestor_id(), &candidate.header).unwrap()
    );
    assert_eq!(new_scope.active_workers(), [0, 0]);
    let queued_at_shutdown = miner.nonce(&node, new_time).unwrap();
    let nonce_done_at_shutdown = miner
        .nonce(&node, new_time)
        .unwrap()
        .search(0, 1, workers, |_| {})
        .unwrap();
    let done_at_shutdown = second.generate(|| {}).unwrap();
    assert_eq!(miner.eligible_delay(&node, 1).unwrap(), Some(&proof));
    let enables = Arc::new(AtomicU64::new(0));
    assert!(
        miner
            .enable_signing(Box::new(TestSigner(Arc::clone(&enables), false)))
            .is_err()
    );
    check_status(&miner, &node, true, None, SigningState::Locked);
    miner
        .enable_signing(Box::new(TestSigner(Arc::clone(&enables), true)))
        .unwrap();
    check_status(&miner, &node, true, None, SigningState::Unlocked);
    miner.stop();
    check_status(&miner, &node, false, None, SigningState::Unlocked);
    drop(miner);
    assert_eq!(new_scope.active_workers(), [0, 0]);
    assert_eq!(new_scope.dataset_key(), None);
    drop(node);

    let node = open();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, replacement);
    let mut miner = MiningWork::new(payout, grant);
    assert!(miner.refresh(&node).unwrap().is_empty());
    assert!(matches!(
        miner.nonce(&node, new_time),
        Err(WorkFailure::Stale)
    ));
    assert!(matches!(
        queued_at_shutdown.search(0, 1, workers, |_| {}),
        Err(WorkFailure::Stale)
    ));
    assert!(matches!(
        miner.complete_nonce(&node, nonce_done_at_shutdown),
        Err(WorkFailure::Stale)
    ));
    assert!(matches!(
        delay_at_shutdown.generate(|| {}),
        Err(WorkFailure::Stale)
    ));
    assert!(matches!(
        miner.complete_delay(&node, done_at_shutdown),
        Err(WorkFailure::Stale)
    ));
    check_status(&miner, &node, false, None, SigningState::Locked);
    let status = miner.status(&node).unwrap();
    assert_eq!(status.node.at.block_id, replacement);
    assert_eq!(status.node.grant.configured, grant);
    assert_eq!(enables.load(Ordering::SeqCst), 2);

    let [_, delay, _] = miner.start(&node).unwrap().try_into().ok().unwrap();
    let job = miner.nonce(&node, new_time).unwrap();
    let scope = Arc::clone(&job.scope);
    assert_eq!(scope.binding().parent.head.block_id, replacement);
    let hit = job.search(0, 1, workers, |_| {}).unwrap();
    let (candidate, _) = miner.complete_nonce(&node, hit).unwrap().unwrap();
    assert_eq!(
        BlockHeader::decode_exact(&candidate.header).unwrap().parent,
        replacement
    );
    check_status(&miner, &node, true, None, SigningState::Locked);
    check_active_key_switch(&node, &miner, new_time, workers, delay, &scope);
    check_status(&miner, &node, false, None, SigningState::Locked);
    let resumed = miner.refresh(&node).unwrap();
    assert_eq!(resumed.len(), 3);
    assert!(!Arc::ptr_eq(&resumed[0].scope, &scope));
    check_status(&miner, &node, true, None, SigningState::Locked);
    assert!(miner.refresh(&node).unwrap().is_empty());
    miner
        .enable_signing(Box::new(TestSigner(Arc::clone(&enables), true)))
        .unwrap();
    drop(miner);
    drop(node);

    let node = open();
    let miner = MiningWork::new(payout, grant);
    check_status(&miner, &node, false, None, SigningState::Locked);
    assert_eq!(enables.load(Ordering::SeqCst), 3);
}

#[test]
fn same_key_head_change_reuses_the_dataset_but_rejects_old_work() {
    let _account = lock_work_account();
    let (objects, table, bundle) = fixture(1);
    let dir = Scratch::new();
    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap();
    let account = checked_search::Account::measure(node.mining_work_budget());
    let mut miner = MiningWork::new([2; 32], None);
    miner.start(&node).unwrap();
    let workers = NonZeroUsize::new(4).unwrap();
    let time = bundle.genesis.time_ms + 600_000;
    let first = miner.nonce(&node, time).unwrap();
    let old = Arc::clone(&first.scope);
    let key = old.binding().key;
    let peer = node
        .stage_fixture_payment(old.binding().parent.head.block_id, [1; 32])
        .unwrap();

    // Publish a competing child while the search is in flight. As in the
    // foreground runner, rebind only after rejecting the old completion.
    let late = first
        .search(0, 1, workers, |_| {
            node.follow([]).unwrap();
        })
        .unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, peer);
    assert!(matches!(
        miner.complete_nonce(&node, late),
        Err(WorkFailure::Stale)
    ));
    miner.refresh(&node).unwrap();
    assert!(old.cancelled());
    assert_eq!(old.dataset_key(), None);

    let next_time = node.read(Select::Head).unwrap().header().unwrap().time_ms + 600_000;
    let next = miner.nonce(&node, next_time).unwrap();
    let current = Arc::clone(&next.scope);
    assert_eq!(current.binding().key, key);
    assert_eq!(current.dataset_key(), Some(key));
    account.assert_released(Some(key));
    let done = next
        .search(0, 1, workers, |_| {
            assert_eq!(old.active_workers(), [0, 0]);
            assert_eq!(current.active_workers(), [0, 1]);
        })
        .unwrap();
    let (candidate, digest) = miner.complete_nonce(&node, done).unwrap().unwrap();
    assert_eq!(
        BlockHeader::decode_exact(&candidate.header).unwrap().parent,
        peer
    );
    assert_eq!(
        digest,
        work_hash(&key.ancestor_id(), &candidate.header).unwrap()
    );

    // A compatible dataset must still yield its reservation when a light
    // check would no longer fit alongside it.
    node.stage_fixture_payment(peer, [1; 32]).unwrap();
    node.follow([]).unwrap();
    account.assert_released(Some(key));
    let pressure = account.hold_light_check_headroom();
    miner.refresh(&node).unwrap();
    drop(pressure);
    assert_eq!(current.dataset_key(), None);
    account.assert_released(None);
    miner.stop();
}
