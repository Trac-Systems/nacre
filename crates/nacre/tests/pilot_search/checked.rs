use std::io::ErrorKind;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use nacre_host::{Budget, Request, Reservation};
use nacre_order::{CheckedWorkTemplate, WorkSearchBudget};

use super::mining::WorkBinding;
use super::mining::lifecycle::{MiningWork, WorkFailure};
use super::*;

/// Probe the process account with reservations that never allocate native memory.
pub(super) struct Account<'a> {
    budget: &'a Budget,
    workers: NonZeroUsize,
    bytes: u64,
    exact: bool,
}

impl<'a> Account<'a> {
    pub(super) fn measure(budget: &'a Budget) -> Self {
        let cap = std::env::var("NACRE_RANDOMX_MEMORY_BYTES")
            .ok()
            .map(|bytes| bytes.parse().unwrap());
        let mut account = Self {
            budget,
            workers: NonZeroUsize::MAX,
            bytes: cap.unwrap_or(DATASET_BYTES + CACHE_BYTES),
            exact: cap.is_some(),
        };
        while account.budget.reclaim_idle() {}
        account.workers = NonZeroUsize::new(account.reserve(0).workers()).unwrap();
        account.assert_released(None);
        account
    }

    fn probe(&self, bytes: u64) -> Result<Reservation, ErrorKind> {
        self.budget
            .try_reserve_with_status(&Request {
                fixed_bytes: bytes,
                setup_bytes: 0,
                workers: self.workers,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .unwrap()
    }

    fn reserve(&self, bytes: u64) -> Reservation {
        self.probe(bytes)
            .unwrap_or_else(|err| panic!("reserving {bytes} free work bytes: {err}"))
    }

    /// Leave no worker for a light check. With a fixed byte cap, also
    /// reserve the remaining bytes beside the retained dataset.
    pub(super) fn hold_light_check_headroom(&self) -> Reservation {
        self.reserve(self.bytes - DATASET_BYTES)
    }

    pub(super) fn assert_released(&self, retained: Option<WorkDatasetKey>) {
        self.assert_headroom(retained, None);
    }

    fn assert_headroom(&self, retained: Option<WorkDatasetKey>, held: Option<&Reservation>) {
        // Light caches are independently retained by verification. Drain those
        // idle allocations to isolate the range's known dataset charge.
        while self.budget.reclaim_idle() {}
        let free =
            self.bytes - retained.map_or(0, |_| DATASET_BYTES) - held.map_or(0, Reservation::bytes);
        assert_eq!(
            self.reserve(free).workers(),
            self.workers.get() - held.map_or(0, Reservation::workers)
        );
        if self.exact {
            assert!(matches!(self.probe(free + 1), Err(ErrorKind::OutOfMemory)));
        }
    }
}

fn assert_time<T>(result: Result<T, WorkFailure>) {
    assert!(matches!(
        result,
        Err(WorkFailure::Node(Failure::StagingCapacity(
            "nonce search time"
        )))
    ));
}

pub(super) fn queue_deadline<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    host: &mut MiningWork,
    checked: &CheckedWorkTemplate,
    account: &Account<'_>,
) {
    let one = NonZeroUsize::MIN;
    let allowance = WorkSearchBudget {
        deadline: Instant::now() + Duration::from_secs(2),
        dataset_bytes: DATASET_BYTES,
        scratch_bytes: CACHE_BYTES,
        attempts: 1,
    };
    let a = host
        .checked_nonce(node, checked.clone(), allowance)
        .unwrap();
    let scope = a.scope.clone();
    let (entered, setup) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    thread::scope(|threads| {
        let worker = threads.spawn(move || {
            a.search_with_checkpoints(0, 1, one, |_| {
                entered.send(()).unwrap();
                // Bound the fixture latch to A's deadline if B fails to return.
                let left = allowance.deadline.saturating_duration_since(Instant::now());
                let _ = resume.recv_timeout(left);
            })
        });
        setup.recv_timeout(Duration::from_secs(1)).unwrap();
        let queued = Instant::now();
        let b = host
            .checked_nonce(
                node,
                checked.clone(),
                WorkSearchBudget {
                    deadline: queued + Duration::from_millis(10),
                    ..allowance
                },
            )
            .unwrap();
        assert_time(
            b.search_with_checkpoints(0, 1, one, |_| panic!("expired queued range entered")),
        );
        let elapsed = queued.elapsed();
        assert!(
            elapsed >= Duration::from_millis(10),
            "queued expiry: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "queued expiry: {elapsed:?}"
        );
        assert_eq!(scope.active_workers(), [0, 1]);
        account.assert_released(None);
        eprintln!(
            "queued checked range returned nonce search time after {elapsed:?} while the first range was active"
        );
        scope.request_stop();
        release.send(()).unwrap();
        assert!(matches!(worker.join().unwrap(), Err(WorkFailure::Stale)));
    });
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(scope.dataset_key(), None);
    account.assert_released(None);
    host.refresh(node).unwrap();
}

pub(super) fn cancel_cold_setup<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    host: &mut MiningWork,
    checked: &CheckedWorkTemplate,
    account: &Account<'_>,
) {
    let allowance = WorkSearchBudget {
        deadline: Instant::now() + Duration::from_secs(5),
        dataset_bytes: DATASET_BYTES,
        scratch_bytes: CACHE_BYTES,
        attempts: 1,
    };
    let ticket = host
        .checked_nonce(node, checked.clone(), allowance)
        .unwrap();
    let scope = ticket.scope.clone();
    let mut reached_dataset = false;
    let mut polls = 0;
    let result = ticket.search_with_checkpoints(0, 1, NonZeroUsize::MIN, |nonce| {
        assert_eq!(nonce, None);
        polls += 1;
        if polls == 2 {
            reached_dataset = true;
            thread::sleep(allowance.deadline.saturating_duration_since(Instant::now()));
        }
    });
    assert!(
        reached_dataset,
        "expiry should occur after cache setup and admission"
    );
    assert_time(result);
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(scope.dataset_key(), None);
    account.assert_released(None);

    for workers in [NonZeroUsize::MIN, NonZeroUsize::new(4).unwrap()] {
        let allowance = WorkSearchBudget {
            deadline: Instant::now() + Duration::from_secs(30),
            dataset_bytes: DATASET_BYTES,
            scratch_bytes: CACHE_BYTES,
            attempts: 1,
        };
        let ticket = host
            .checked_nonce(node, checked.clone(), allowance)
            .unwrap();
        let scope = ticket.scope.clone();
        let mut polls = 0;
        // Stop at a range checkpoint with one writer, or once the calling
        // thread starts polling the launched parallel writers.
        let target = if workers == NonZeroUsize::MIN {
            4
        } else {
            3 + workers.get()
        };
        let result = ticket.search_with_checkpoints(0, 1, workers, |nonce| {
            assert_eq!(nonce, None, "no hash should run after a cold stop");
            polls += 1;
            if polls == target {
                assert_eq!(scope.active_workers(), [0, 1]);
                scope.request_stop();
            }
        });
        assert_eq!(polls, target);
        assert!(matches!(result, Err(WorkFailure::Stale)));
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(scope.dataset_key(), None);
        account.assert_released(None);
        eprintln!(
            "scored cold setup stopped at checkpoint {polls} with {workers} requested writers"
        );
        host.refresh(node).unwrap();
    }
}

pub(super) fn warm_limits<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    host: &MiningWork,
    checked: &CheckedWorkTemplate,
    budget: WorkSearchBudget,
    account: &Account<'_>,
) {
    let key = checked.binding().1;
    let tick = Duration::from_nanos(1);
    for (now, live) in [
        (budget.deadline - tick, true),
        (budget.deadline, false),
        (budget.deadline + tick, false),
    ] {
        let result = budget.remaining_at(now);
        if live {
            assert_eq!(result.unwrap(), Duration::from_nanos(1));
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("nonce search time"))
            ));
        }
    }

    let one = NonZeroUsize::MIN;
    let four = NonZeroUsize::new(4).unwrap();
    assert!(
        account.workers >= four,
        "named case needs four process worker slots"
    );
    for (bytes, expected) in [
        (VM_BYTES - 1, 0),
        (VM_BYTES, 1),
        (VM_BYTES + 1, 1),
        (VM_BYTES * 3 - 1, 2),
        (VM_BYTES * 3, 3),
        (VM_BYTES * 3 + 1, 3),
        (VM_BYTES * 4 - 1, 3),
        (VM_BYTES * 4, 4),
        (VM_BYTES * 4 + 1, 4),
    ] {
        let ticket = host
            .checked_nonce(
                node,
                checked.clone(),
                WorkSearchBudget {
                    scratch_bytes: bytes,
                    attempts: 4,
                    ..budget
                },
            )
            .unwrap();
        let scope = ticket.scope.clone();
        assert_eq!(scope.dataset_key(), Some(key));
        let mut observed = 0;
        let result = ticket.search(0, 4, four, |_| {
            observed = observed.max(scope.active_workers()[1]);
        });
        if expected == 0 {
            assert!(matches!(
                result,
                Err(WorkFailure::Node(Failure::StagingCapacity(
                    "nonce scratch bytes"
                )))
            ));
        } else {
            assert!(result.is_ok());
        }
        assert_eq!(observed, expected, "scratch bytes {bytes}");
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(scope.dataset_key(), Some(key));
        account.assert_released(Some(key));
    }

    for slots in [1, 2, 3] {
        let pressure = account
            .budget
            .try_reserve(&Request {
                fixed_bytes: 0,
                setup_bytes: 0,
                workers: NonZeroUsize::new(account.workers.get() - slots).unwrap(),
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .unwrap()
            .unwrap();
        let ticket = host
            .checked_nonce(
                node,
                checked.clone(),
                WorkSearchBudget {
                    attempts: 4,
                    ..budget
                },
            )
            .unwrap();
        let scope = ticket.scope.clone();
        let mut observed = 0;
        ticket
            .search(0, 4, four, |_| {
                observed = observed.max(scope.active_workers()[1]);
            })
            .unwrap();
        assert_eq!(observed, slots);
        assert_eq!(scope.active_workers(), [0, 0]);
        assert_eq!(scope.dataset_key(), Some(key));
        drop(pressure);
        account.assert_released(Some(key));
    }

    let ticket = host.checked_nonce(node, checked.clone(), budget).unwrap();
    assert!(matches!(
        ticket.search(u128::MAX, 2, one, |_| panic!("overflow hashed")),
        Err(WorkFailure::Node(Failure::Encoding(Error::InvalidValue(
            "nonce range overflow"
        ))))
    ));
    account.assert_released(Some(key));
}

pub(super) fn switch_active_key<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    host: &mut MiningWork,
    checked: &CheckedWorkTemplate,
    budget: WorkSearchBudget,
    account: &Account<'_>,
    status: impl FnOnce(&MiningWork),
) {
    let ticket = host.checked_nonce(node, checked.clone(), budget).unwrap();
    let scope = ticket.scope.clone();
    let future_key = WorkDatasetKey::for_child(checked.header().rules, 2049, |height| {
        assert_eq!(height, 1984);
        Some([0x19; 32])
    })
    .unwrap();
    let mut binding = WorkBinding {
        parent: scope.binding().parent,
        key: checked.binding().1,
    };
    assert!(!scope.cancel_if_stale(binding));
    binding.key = future_key;
    assert_ne!(scope.binding(), binding);
    let (progress, hashed) = mpsc::channel();
    thread::scope(|threads| {
        let retired = scope.clone();
        let switch = threads.spawn(move || {
            hashed.recv_timeout(Duration::from_secs(30)).unwrap();
            assert!(retired.cancel_if_stale(binding));
        });
        let mut status = Some(status);
        let result = ticket.search(0, 2, NonZeroUsize::new(4).unwrap(), |_| {
            status
                .take()
                .expect("only one checkpoint before the key switch")(host);
            progress.send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(10);
            while !scope.cancelled() {
                assert!(
                    Instant::now() < end,
                    "key switch did not cancel its active scored range"
                );
                thread::yield_now();
            }
        });
        switch.join().unwrap();
        assert!(matches!(result, Err(WorkFailure::Stale)));
    });
    assert_eq!(scope.active_workers(), [0, 0]);
    assert_eq!(scope.dataset_key(), None);
    account.assert_released(None);
    eprintln!("active scored range returned stale and released its dataset at the key switch");
    host.refresh(node).unwrap();
}

pub(super) fn signed_transfer(
    net: nacre_crypto::Net,
    sender: Hash,
    key: &nacre_crypto::HybridSecretKey,
    nonce: u64,
    expiry: u64,
    amount: u128,
) -> Vec<u8> {
    signed_action(
        net,
        key,
        master(sender, key, nonce),
        expiry,
        &transfer(amount),
        (TX_UNITS, 1),
    )
}

const RECIPIENT: Hash = [0x52; 32];
// The first transfer creates the fixture recipient.
const TX_UNITS: u64 = 400_000 + nacre_ledger::NEW_ACCOUNT_WORK;

fn transfer(amount: u128) -> Vec<u8> {
    let mut action = vec![0];
    RECIPIENT.encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    action
}

fn master(
    account: Hash,
    key: &nacre_crypto::HybridSecretKey,
    nonce: u64,
) -> nacre_ledger::TxSender {
    use nacre_ledger::{AuthRule, Signer, TxParticipant, TxSender};

    TxSender {
        participant: TxParticipant {
            account,
            lane: 0,
            nonce,
            initial: (nonce == 0).then(|| AuthRule::Single(Box::new(key.public_key().unwrap()))),
        },
        signer: Signer::Master,
    }
}

fn signed_action(
    net: nacre_crypto::Net,
    key: &nacre_crypto::HybridSecretKey,
    sender: nacre_ledger::TxSender,
    expiry: u64,
    action: &[u8],
    (unit_limit, tip): (u64, u128),
) -> Vec<u8> {
    use nacre_crypto::SigningPurpose;
    use nacre_ledger::{Proof, SigningContext};

    let mut core = vec![1, 0];
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    sender
        .encode_with_caps(Default::default(), &mut core)
        .unwrap();
    1u128.encode(&mut core);
    tip.encode(&mut core);
    unit_limit.encode(&mut core);
    expiry.encode(&mut core);
    core.extend([0, 1]); // No sponsor, one action.
    core.extend(action);
    core.push(0); // No memo.
    let context = SigningContext::from_core(
        net,
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        &core,
    )
    .unwrap();
    let mut wire = vec![1, 0];
    wire.extend(core);
    Proof::new(vec![key.sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0); // No payer witness.
    wire
}

pub(super) fn mine_ordinary_registration<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    key: &nacre_crypto::HybridSecretKey,
    time_ms: u64,
    edit: &[u8],
) -> (
    nacre_order::node::BlockInput,
    Vec<nacre_ledger::Receipt>,
    Hash,
) {
    use nacre_codec::{HashContext, List, SortedSet, h};
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_ledger::{
        AssetLimit, AuthRule, AuthorityAction, AuthorityContent, BlockContext, BlockKind, Outcome,
        Proof, SessionEntry, SessionGrant, SettlementParameters, Signer, SigningContext,
        TxParticipant, TxSender,
    };
    use nacre_order::CheckedWorkRequest;
    use nacre_rules::admission::{CommitmentCore, stamp_passes};
    use nacre_rules::trials::{TrainingContext, hiding_preimage};

    let pin = node.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let height = parent.head.height + 1;
    let wire = pin.training_wire(height).unwrap();
    let net = wire.attempt.net;
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let sender = h(HashContext::Account, &rule.encode_to_vec());
    let context = TrainingContext {
        net: (net.network_id(), net.fork_id()),
        anchor: wire.attempt.anchor,
        start: height,
        trial: wire.attempt.trial,
    };
    let genesis = pin.genesis();
    let parameters = pin.parameters();
    let declared = nacre_edit::EditPayload::decode(edit, &wire.edit)
        .unwrap()
        .declaration(height - 1, &wire.edit)
        .unwrap();
    assert!(declared.changes.is_empty());
    assert!(u128::from(height) > parameters.value(7, "Maturity").unwrap());
    assert!(u128::from(context.trial) < parameters.value(7, "FreeTrial").unwrap());
    let fee = parameters.value(7, "CommitBase").unwrap()
        + parameters.value(7, "CommitUse").unwrap() * declared.uses.len() as u128;
    let declaration = declared.encode(&wire.edit).unwrap();
    let mut core = CommitmentCore {
        context,
        rules: genesis.rules,
        pool: genesis.pool,
        author: sender,
        payer: sender,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(
                context,
                sender,
                [0x64; 32],
                h(HashContext::EditPayload, edit),
            ),
        ),
        bounty: None,
        expected: Some(genesis.zero_model),
        declaration: &declaration,
        fee,
        stamp: 0,
    };
    let bits = u32::try_from(parameters.value(6, "StampBits").unwrap()).unwrap();
    let mut registration = loop {
        let bytes = core.wire();
        if stamp_passes(&bytes, bits) {
            break bytes;
        }
        core.stamp = core.stamp.checked_add(1).unwrap();
    };
    let purpose = SigningPurpose::CommitSign;
    let signing =
        SigningContext::from_core(net, purpose, purpose.signer_role(), &registration).unwrap();
    registration.extend(
        AuthorityContent {
            signer: Signer::Master,
            initial: Some(rule),
            proof: Proof::new(vec![key.sign(signing.message()).unwrap()]).unwrap(),
        }
        .to_nbe(wire.authority.caps)
        .unwrap(),
    );
    registration.push(0);
    let commit = h(HashContext::Commit, &registration);
    let registrations = [registration.as_slice()];
    let preview = |registrations: &[&[u8]], transactions: &[&[u8]]| {
        CheckedWorkTemplate::prepare(
            node,
            parent,
            sender,
            time_ms,
            CheckedWorkRequest::Transactions {
                registrations,
                transactions,
            },
        )
        .unwrap()
        .unwrap()
    };
    let registered = node
        .prepare_registration_block(parent, sender, time_ms, registrations)
        .unwrap();
    assert_eq!(registered.3, [commit]);

    let terms = SettlementParameters::from_checked_table(&parameters.encode_to_vec()).unwrap();
    let start = pin
        .ledger()
        .begin_height(
            &terms,
            BlockContext {
                net,
                genesis: genesis.hash(),
                parent: parent.head.block_id,
                pool: genesis.pool,
                kind: BlockKind::Ordinary(wire.attempt),
            },
        )
        .unwrap();
    let balance = start.ledger().account(sender).unwrap().unwrap().balance;
    let base_rate = pin.ledger().state().base_rate;
    assert_eq!(base_rate, 1);
    let reserve = nacre_ledger::base_fee(base_rate, TX_UNITS).unwrap();
    for (registrations, largest) in [
        (&registrations[..], balance - fee - reserve),
        (&[][..], balance - reserve),
    ] {
        for (amount, expected) in [
            (largest - 1, Outcome::Success),
            (largest, Outcome::Success),
            (largest + 1, Outcome::Reverted(0)),
        ] {
            let tx = signed_action(
                net,
                key,
                master(sender, key, 0),
                height,
                &transfer(amount),
                (TX_UNITS, 0),
            );
            let plan = preview(registrations, &[&tx]);
            let [receipt] = plan.transactions().receipts.as_slice() else {
                panic!("expected one receipt at transfer {amount}");
            };
            assert_eq!(
                receipt.outcome, expected,
                "registration fee {fee}, transfer {amount}, boundary {largest}"
            );
        }
    }

    let session_key = HybridSecretKey::from_seeds(&[0x45; 32], &[0x46; 32]).unwrap();
    let mining_key = HybridSecretKey::from_seeds(&[0x47; 32], &[0x48; 32]).unwrap();
    let session = SessionGrant {
        key: Box::new(session_key.public_key().unwrap()),
        co_key: None,
        expiry_height: height + 10,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 2_000_000,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![RECIPIENT]).unwrap()),
        actions: 1,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let session_deposit = SessionEntry {
        depositor: sender,
        rate: wire.authority.deposit_rate,
        deposit: 0,
        epoch: 0,
        grant: session.clone(),
        spent: List::new(vec![Default::default()]).unwrap(),
    }
    .required_deposit()
    .unwrap();
    let spare = balance.checked_sub(fee + session_deposit).unwrap_or_else(|| {
        panic!("ordinary balance {balance} cannot fund registration {fee} and session deposit {session_deposit}")
    });
    let session_units = u64::try_from(spare / base_rate).unwrap().min(2_000_000);
    let add_session = signed_action(
        net,
        key,
        master(sender, key, 0),
        height,
        &AuthorityAction::AddSessionKey(Box::new(session)).encode_to_vec(),
        (session_units, 0),
    );
    let mut grant = vec![42];
    grant.extend(mining_key.public_key().unwrap().to_nbe());
    250_000u128.encode(&mut grant);
    let add_grant = signed_action(
        net,
        key,
        master(sender, key, 1),
        height,
        &grant,
        (500_000, 0),
    );
    let spend = signed_action(
        net,
        &session_key,
        TxSender {
            participant: TxParticipant {
                account: sender,
                lane: 1,
                nonce: 0,
                initial: None,
            },
            signer: Signer::Session { key_id: 0 },
        },
        height,
        &transfer(200_000),
        (TX_UNITS, 0),
    );
    let plan = preview(&registrations, &[&spend, &add_grant, &add_session]);
    let outcome = plan.transactions();
    assert!(
        outcome.omitted.is_empty(),
        "ordinary balance {balance}, fee {fee}, session allowance {session_units}: {outcome:?}"
    );
    let [session_receipt, grant_receipt, spend_receipt] = outcome.receipts.as_slice() else {
        panic!(
            "expected three ordered ordinary receipts: {:?}",
            outcome.receipts
        );
    };
    assert!(
        outcome
            .receipts
            .iter()
            .all(|receipt| receipt.outcome == Outcome::Success),
        "{:?}",
        outcome.receipts
    );
    let id = |raw| {
        nacre_ledger::SignedTx::read(&mut nacre_codec::Reader::new(raw), wire.authority)
            .unwrap()
            .sibling_frame(net, height)
            .unwrap()
            .id
    };
    assert_eq!(session_receipt.tx_id, id(&add_session));
    assert_eq!(grant_receipt.tx_id, id(&add_grant));
    assert_eq!(spend_receipt.tx_id, id(&spend));

    let mut header = plan.header().clone();
    let key_id = plan.binding().1.ancestor_id();
    while header.verify_work(&key_id) == Err(Error::InvalidValue("block puzzle")) {
        header.nonce += 1;
    }
    header.verify_work(&key_id).unwrap();
    let account = Account::measure(node.mining_work_budget());
    let cold_peak = DATASET_BYTES + CACHE_BYTES;
    let pressure = account.exact.then(|| {
        account
            .budget
            .try_reserve(&Request {
                fixed_bytes: account.bytes - cold_peak,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })
            .unwrap()
            .unwrap()
    });
    let mut host = MiningWork::new(sender, None);
    host.start(node).unwrap();
    let ticket = host
        .checked_nonce(
            node,
            plan.clone(),
            WorkSearchBudget {
                dataset_bytes: DATASET_BYTES,
                scratch_bytes: CACHE_BYTES,
                attempts: 1,
                deadline: Instant::now() + Duration::from_secs(1_200),
            },
        )
        .unwrap();
    let scope = ticket.scope.clone();
    // One nonce uses one scratchpad. Several setup writers fit in the same
    // cold byte allowance because their work precedes VM creation.
    let done = ticket
        .search(header.nonce, 1, NonZeroUsize::new(4).unwrap(), |_| {})
        .unwrap();
    assert_eq!(scope.dataset_key(), Some(plan.binding().1));
    account.assert_headroom(scope.dataset_key(), pressure.as_ref());
    let (input, digest) = host
        .complete_checked_nonce(node, done, &plan)
        .unwrap()
        .unwrap();
    assert_eq!(input.header, header.encode_to_vec());
    assert_eq!(digest, work_hash(&key_id, &input.header).unwrap());
    if pressure.is_some() {
        assert_eq!(
            scope.dataset_key(),
            None,
            "light check needs the idle dataset's bytes at the cold peak"
        );
        eprintln!("completed at the {cold_peak}-byte cold peak after idle dataset eviction");
    }
    account.assert_headroom(scope.dataset_key(), pressure.as_ref());
    drop(pressure);
    host.stop();
    assert_eq!(scope.active_workers(), [0, 0]);
    account.assert_released(None);
    (input, outcome.receipts.clone(), grant_receipt.tx_id)
}

pub(super) fn check_rank_boundary(
    raw: &[u8],
    limits: &nacre_edit::Limits,
    table: &ParameterTable,
) -> [Vec<u8>; 3] {
    use nacre_edit::{EditPayload, Op, Span};
    use nacre_rules::admission::{EditResourceUnits, ResourceCharge, check_regular_one_unit};
    use nacre_rules::capacity::{CapacityParameters, Exponents};

    let edit = EditPayload::decode(raw, limits).unwrap();
    let [Op::Replace { dst, values }, ..] = edit.operations.as_slice() else {
        panic!("expected one-cell replacement at the beginning of the tiny edit");
    };
    assert_eq!(dst.axes, [Span { lo: 0, hi: 1 }; 2]);
    let [value] = values.as_slice() else {
        panic!("one destination cell");
    };
    let rank_limit = table.value(4, "Rank").unwrap();
    assert_eq!(rank_limit, limits.rank);
    let capacity = CapacityParameters::from_table(table);
    let units = EditResourceUnits {
        cells: limits.cells,
        structural_cells: limits.structural_cells,
        rank: rank_limit,
        operations: limits.operations,
        uses: limits.uses,
        declaration_bytes: limits.declaration_bytes,
    };
    let unbonded = table.value(6, "UnbondedBudget").unwrap();
    let doubled_data = Exponents {
        data: 1,
        ..Exponents::default()
    };
    let doubled = units.limits(capacity, doubled_data, unbonded);
    let expanded = nacre_edit::Limits {
        rank: doubled.rank,
        ..*limits
    };
    [rank_limit - 1, rank_limit, rank_limit + 1].map(|rank| {
        let mut variant = edit.clone();
        let mut left = vec![0; rank as usize];
        let mut right = left.clone();
        // Add the same bit-exact value to the zero cell, with every other
        // product zero. The nonzero edit and the score rows remain comparable.
        left[0] = 1.0f32.to_bits();
        right[0] = *value;
        variant.operations[0] = Op::LowRankAdd {
            dst: dst.clone(),
            rank: u32::try_from(rank).unwrap(),
            left,
            right,
            scale: 1.0f32.to_bits(),
        };
        let (raw, usage) = variant.encode_with_usage(&expanded).unwrap();
        assert_eq!(usage.max_rank, rank);
        let charge = ResourceCharge {
            cells: usage.destination_cells,
            source_cells: usage.max_source_cells,
            rank: usage.max_rank,
            operations: usage.operations,
            values: usage.values,
            products: usage.products,
            payload_bytes: usage.bytes,
            ..ResourceCharge::default()
        };
        assert!(ResourceCharge::default().combine(charge, doubled).is_ok());
        let one_unit = check_regular_one_unit(units, capacity, unbonded, charge, true);
        assert_eq!(
            one_unit.is_ok(),
            rank <= rank_limit,
            "one-unit rank {rank}: {one_unit:?}"
        );
        if rank > rank_limit {
            assert!(matches!(
                EditPayload::decode(&raw, limits),
                Err(nacre_edit::Error::Limit("LowRankAdd rank"))
            ));
        } else {
            assert_eq!(EditPayload::decode(&raw, limits).unwrap(), variant);
        }
        raw
    })
}
