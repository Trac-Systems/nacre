#[path = "../src/training/session.rs"]
mod session;

use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, List, Reader, SortedSet, h, merkle_root,
};
use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose};
use nacre_edit::{Change, Declaration, Limits, Mode, Region, Span, Use};
use nacre_ledger::{
    AcceptedAward, Account, AssetLimit, AuthRule, AuthorityAction, AuthorityContent,
    AuthorityPolicy, BlockContext, BlockKind, ClosedHeight, HeightClose, HeightJournal, Ledger,
    LedgerKey, LedgerLeaf, Outcome, Proof, Receipt, Ring, RingSlot, ScoreTemplate, SessionEntry,
    SessionGrant, SettledLedger, SettlementError, SettlementParameters, SettlementState, SignedTx,
    Signer, TrainingAttempt, TxParticipant, TxSender, VerifiedCommitment, verify_commitment,
    verify_reveal,
};
use nacre_rules::{
    ParameterTable,
    admission::{
        AdmissionError, CommitmentCore, EnrollmentContext, LiveRegistrations,
        RegistrationCandidate, RegistrationParameters, RegistrationStart, stamp_passes,
    },
    capacity::Exponents,
    trials::{RevealCore, TrainingContext, TrialParameters, hiding_preimage},
};
use session::{
    GrantJournal, GrantReview, GrantTerms, RegistrationTerms, SessionScope, Sponsorship,
    TRAINING_ACTIONS,
};

const Z: Hash = [0; 32];
const ANCHOR: Hash = [71; 32];
const POOL: Hash = [72; 32];
const PRODUCER: Hash = [73; 32];
const DONOR_FUNDS: u128 = 30_000_000;
const TX_RESERVE: u64 = 4_000_000;
const PAID: u128 = 1_100;

struct Actor {
    key: HybridSecretKey,
    rule: AuthRule,
    id: Hash,
}

impl Actor {
    fn new(seed: u8) -> Self {
        let key = HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        let id = h(HashContext::Account, &rule.encode_to_vec());
        Self { key, rule, id }
    }

    fn account(&self, ledger: &mut Ledger, balance: u128) {
        ledger
            .insert(
                LedgerKey::Account(self.id),
                LedgerLeaf::Account(Box::new(Account {
                    balance,
                    auth: Some(self.rule.clone()),
                    auth_epoch: 7,
                    ..Account::default()
                })),
            )
            .unwrap();
    }

    fn proof(&self, purpose: SigningPurpose, core: &[u8]) -> Proof {
        let message = SigningMessage::from_core(net(), purpose, core).unwrap();
        Proof::new(vec![self.key.sign(&message).unwrap()]).unwrap()
    }

    fn authority(&self, purpose: SigningPurpose, core: &[u8], signer: Signer) -> AuthorityContent {
        AuthorityContent {
            signer,
            initial: None,
            proof: self.proof(purpose, core),
        }
    }
}

fn net() -> Net {
    Net::new(u32::from_le_bytes(*b"NT1\0"), 0).unwrap()
}

fn snapshot(height: u64, ledger: Ledger) -> SettledLedger {
    SettledLedger::from_state(
        height,
        1,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: Z,
        },
        ledger,
    )
    .unwrap()
}

fn start(a: u64, j: u64) -> RegistrationStart {
    RegistrationStart {
        context: TrainingContext {
            net: (net().network_id(), net().fork_id()),
            anchor: ANCHOR,
            start: a,
            trial: j,
        },
        heights: TrialParameters::default().opening(a).unwrap(),
        frozen: Exponents::default(),
    }
}

fn attempt(start: &RegistrationStart) -> TrainingAttempt {
    TrainingAttempt {
        net: net(),
        anchor: ANCHOR,
        start: start.heights.start,
        trial: start.context.trial,
    }
}

fn block(kind: BlockKind) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: Z,
        parent: ANCHOR,
        pool: POOL,
        kind,
    }
}

fn ordinary(height: u64) -> BlockContext {
    block(BlockKind::Ordinary(attempt(&start(height, 0))))
}

fn close(
    parent: &SettledLedger,
    journal: HeightJournal<'_>,
    params: &SettlementParameters,
    awards: &[AcceptedAward],
) -> ClosedHeight {
    let input = HeightClose {
        accepted: awards,
        gain: awards.iter().map(|award| award.gain).sum(),
        model: Z,
        minimum: 1,
        upgrade: Z,
        producer: PRODUCER,
    };
    let roots = journal.transaction_roots();
    let header = ScoreTemplate {
        version: 6,
        network: net().network_id(),
        fork: net().fork_id(),
        genesis: Z,
        height: journal.height(),
        parent: ANCHOR,
        time_ms: journal.height(),
        work: 1,
        producer: PRODUCER,
        rules: Z,
        parameters: params.hash(),
        pool: POOL,
        guards: Z,
        model: input.model,
        state: journal.preview_state(input).unwrap().hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: 1544 * awards.len() as u64,
        item_root: merkle_root(&[] as &[Hash]),
        gain: input.gain,
        last_target: 17180,
        improvements: parent.improvements() + u64::from(!awards.is_empty()),
        package_bytes: 7,
        part_root: Z,
        body_id: [74; 32],
        bond: 0,
    };
    journal.close(input, &header, None, 0).unwrap()
}

fn signed_tx(
    owner: &Actor,
    journal: &HeightJournal<'_>,
    auth: Signer,
    lane: u16,
    action: &[u8],
    policy: AuthorityPolicy,
    signer: &Actor,
) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    net().network_id().encode(&mut core);
    net().fork_id().encode(&mut core);
    TxSender {
        participant: TxParticipant {
            account: owner.id,
            lane,
            nonce: journal.ledger().account(owner.id).unwrap().unwrap().lanes[lane as usize],
            initial: None,
        },
        signer: auth,
    }
    .encode_with_caps(policy.caps, &mut core)
    .unwrap();
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    TX_RESERVE.encode(&mut core);
    journal.height().encode(&mut core);
    core.extend([0, 1]); // no sponsor, one action
    core.extend(action);
    core.push(0); // empty memo
    let proof = signer.proof(SigningPurpose::Tx, &core);
    let mut signed = 1u16.encode_to_vec();
    signed.extend(core);
    proof.encode(&mut signed);
    Option::<Proof>::None.encode(&mut signed);
    signed
}

fn transfer(to: Hash, value: u128) -> Vec<u8> {
    let mut action = vec![0];
    to.encode(&mut action);
    Z.encode(&mut action);
    value.encode(&mut action);
    action
}

fn execute(
    journal: &mut HeightJournal<'_>,
    signed: &[u8],
    policy: AuthorityPolicy,
) -> Result<Receipt, SettlementError> {
    let mut reader = Reader::new(signed);
    let tx = SignedTx::read(&mut reader, policy).unwrap();
    assert_eq!(reader.remaining(), 0);
    journal.include_transaction(&tx.request(net(), 1))?;
    journal.execute_actions()?;
    Ok(journal.receipts().last().unwrap().clone())
}

fn grant(key: &Actor, cap: u128, expiry_height: u64) -> SessionGrant {
    SessionGrant {
        key: Box::new(key.key.public_key().unwrap()),
        co_key: None,
        expiry_height,
        max_per_day: List::new(vec![AssetLimit {
            asset: Z,
            limit: cap,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(Vec::new()).unwrap()),
        actions: TRAINING_ACTIONS,
        lane: 15,
        calls: SortedSet::new(Vec::new()).unwrap(),
    }
}

fn grant_terms(author: &Actor, grant: SessionGrant, paid: &RegistrationStart) -> GrantTerms {
    GrantTerms {
        author: author.id,
        grant,
        trial: paid.heights,
        self_paid_fee: PAID,
        unit_limit: TX_RESERVE,
    }
}

fn assert_price_boundaries(params: &SettlementParameters) {
    let admission = RegistrationParameters::default();
    for a in [99, 100, 101] {
        for j in [2, 3, 4] {
            let trial = start(a, j);
            let work_only = a <= 100 || j >= 3;
            assert_eq!(
                params.commitment.work_only(a, j).unwrap(),
                work_only,
                "a={a} j={j}"
            );
            for structural in [false, true] {
                for uses in [0, 1, 2, 3] {
                    let expected = if work_only {
                        0
                    } else {
                        1_000 + 100 * u128::from(uses) + if structural { 100_000 } else { 0 }
                    };
                    assert_eq!(
                        params.commitment.fee(a, j, uses, structural).unwrap(),
                        expected
                    );
                    assert_eq!(
                        admission
                            .terms(trial.context, uses.into(), structural)
                            .unwrap(),
                        (
                            expected,
                            20 + 4 * u32::from(structural) + 4 * u32::from(work_only)
                        ),
                    );
                }
            }
        }
    }
    let paid = start(101, 2);
    assert_eq!(
        admission.terms(paid.context, u128::MAX, true),
        Err(AdmissionError::Arithmetic)
    );
}

fn mature_transfer(params: &SettlementParameters, donor: &Actor, author: &Actor) -> SettledLedger {
    let mut ledger = Ledger::new();
    donor.account(&mut ledger, 0);
    author.account(&mut ledger, 0);
    let award_height = 1;
    let unlock = award_height + params.commitment.maturity;
    ledger
        .schedule_credit(unlock, donor.id, DONOR_FUNDS)
        .unwrap();
    let award = LedgerKey::ImmatureCredit {
        unlock,
        account: donor.id,
    };
    let due = award.due_key(unlock).unwrap();

    let parent = snapshot(unlock - 2, ledger);
    let block99 = parent.begin_height(params, ordinary(unlock - 1)).unwrap();
    assert_eq!(block99.height(), award_height + 99);
    assert_eq!(block99.ledger().spendable(donor.id).unwrap(), 0);
    let policy = params.authority_policy();
    let transfer_at = |journal: &HeightJournal<'_>| {
        signed_tx(
            donor,
            journal,
            Signer::Master,
            0,
            &transfer(author.id, DONOR_FUNDS - u128::from(TX_RESERVE)),
            policy,
            donor,
        )
    };
    let mut block99 = block99;
    let signed = transfer_at(&block99);
    let before = block99.ledger().root();
    assert!(matches!(
        execute(&mut block99, &signed, policy),
        Err(SettlementError::Ledger(_))
    ));
    assert_eq!(block99.ledger().root(), before);
    assert!(block99.ledger().get(&award).unwrap().is_some());
    assert!(block99.ledger().get(&due).unwrap().is_some());
    let last_immature = close(&parent, block99, params, &[]).settled;

    let mut block100 = last_immature
        .begin_height(params, ordinary(unlock))
        .unwrap();
    assert_eq!(
        block100.effective_parent().spendable(donor.id).unwrap(),
        DONOR_FUNDS
    );
    assert_eq!(block100.ledger().get(&award).unwrap(), None);
    assert_eq!(block100.ledger().get(&due).unwrap(), None);
    let signed = transfer_at(&block100);
    let receipt = execute(&mut block100, &signed, policy).unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(
        block100.ledger().spendable(donor.id).unwrap(),
        u128::from(TX_RESERVE) - receipt.fee_burned,
    );
    let matured = close(&last_immature, block100, params, &[]).settled;
    let block101 = matured.begin_height(params, ordinary(unlock + 1)).unwrap();
    assert_eq!(block101.height(), award_height + 101);
    assert_eq!(
        block101.effective_parent().spendable(donor.id),
        matured.ledger().spendable(donor.id)
    );
    assert_eq!(block101.ledger().get(&award).unwrap(), None);
    assert_eq!(block101.ledger().get(&due).unwrap(), None);
    assert_eq!(
        block101.ledger().spendable(author.id).unwrap(),
        DONOR_FUNDS - u128::from(TX_RESERVE)
    );
    matured
}

fn approve(review: &GrantReview, journal: &GrantJournal<'_>, author: &Actor) -> Vec<u8> {
    review
        .authorize(journal, |_| true, |message| author.key.sign(message))
        .unwrap()
}

fn entry(ledger: &Ledger, author: &Actor, id: u32) -> SessionEntry {
    ledger.session(author.id, id).unwrap().unwrap()
}

fn changed_balance(parent: &SettledLedger, owner: &Actor, balance: u128) -> SettledLedger {
    let mut ledger = parent.ledger().clone();
    let mut body = ledger.account(owner.id).unwrap().unwrap();
    body.balance = balance;
    ledger.update_account(owner.id, body).unwrap();
    snapshot(parent.height(), ledger)
}

fn check_grant_parent_pin(
    params: &SettlementParameters,
    parent: &SettledLedger,
    author: &Actor,
    proposed: &SessionGrant,
    paid: &RegistrationStart,
) {
    let height = parent.height() + 1;
    let block = ordinary(height);
    let with_state = |state| {
        SettledLedger::from_state(
            parent.height(),
            parent.improvements(),
            state,
            parent.ledger().clone(),
        )
        .unwrap()
    };
    let at_rate = |rate| {
        let mut state = parent.state().clone();
        state.base_rate = rate;
        with_state(state)
    };
    let reviewed = at_rate(2);
    let checked = GrantJournal::open(&reviewed, params, block).unwrap();
    let review =
        GrantReview::prepare(&checked, grant_terms(author, proposed.clone(), paid)).unwrap();
    // The reserve is base(unit_limit) = ceil(2 x TX_RESERVE / 1000000).
    assert_eq!(
        review.costs().0,
        nacre_ledger::base_fee(2, TX_RESERVE).unwrap()
    );
    let refuse = |probe: &GrantJournal<'_>| {
        assert_eq!(probe.journal().height(), checked.journal().height());
        assert_eq!(probe.ledger().root(), checked.ledger().root());
        assert_eq!(
            review.authorize(
                probe,
                |_| panic!("changed parent requested approval"),
                |_| panic!("changed parent requested a signature"),
            ),
            Err(Error::InvalidValue("training grant state changed")),
        );
    };
    for rate in [1, 2, 3] {
        let selected = at_rate(rate);
        let mut probe = GrantJournal::open(&selected, params, block).unwrap();
        if rate == 2 {
            let mut approvals = 0;
            let mut signatures = 0;
            let signed = review
                .authorize(
                    &probe,
                    |_| {
                        approvals += 1;
                        true
                    },
                    |message| {
                        signatures += 1;
                        author.key.sign(message)
                    },
                )
                .unwrap();
            assert_eq!((approvals, signatures), (1, 1));
            assert_eq!(probe.execute(&signed).unwrap().outcome, Outcome::Success);
        } else {
            refuse(&probe);
        }
    }

    let mut other_branch = block;
    other_branch.parent = [75; 32];
    let mut other_attempt = attempt(&start(height, 0));
    other_attempt.anchor = other_branch.parent;
    other_branch.kind = BlockKind::Ordinary(other_attempt);
    refuse(&GrantJournal::open(&reviewed, params, other_branch).unwrap());

    let mut changed_state = reviewed.state().clone();
    changed_state.minimum += 1;
    let other_state = with_state(changed_state);
    refuse(&GrantJournal::open(&other_state, params, block).unwrap());

    // BaseInitial 15,626 raises the first-use deposit by one unit per byte.
    let other_table = ParameterTable::private_tiny()
        .with_values(&[(7, "BaseInitial", 15_626)])
        .unwrap();
    let other_params =
        SettlementParameters::from_checked_table(&other_table.encode_to_vec()).unwrap();
    assert_eq!(
        other_params.authority_policy().deposit_rate,
        params.authority_policy().deposit_rate + 1
    );
    refuse(&GrantJournal::open(&reviewed, &other_params, block).unwrap());
}

fn fund_sessions(
    params: &SettlementParameters,
    matured: &SettledLedger,
    author: &Actor,
    session_key: &Actor,
    paid: &RegistrationStart,
) -> (SettledLedger, SessionScope) {
    let height = matured.height() + 1;
    let mut journal = GrantJournal::open(matured, params, ordinary(height)).unwrap();

    // A prior funded grant holds a real space-3 lock while the reviewed grant
    // is assessed against the remaining spendable amount.
    let prior = GrantReview::prepare(
        &journal,
        grant_terms(author, grant(session_key, PAID, 300), paid),
    )
    .unwrap();
    let signed = approve(&prior, &journal, author);
    let receipt = journal.execute(&signed).unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    let locked = entry(journal.ledger(), author, 0).deposit;
    assert_eq!(
        journal
            .ledger()
            .account(author.id)
            .unwrap()
            .unwrap()
            .locked_deposit,
        locked
    );
    let parent = close(matured, journal.into_journal(), params, &[]).settled;

    let height = height + 1;
    let mut journal = GrantJournal::open(&parent, params, ordinary(height)).unwrap();
    let proposed = grant(session_key, PAID, 240);
    check_grant_parent_pin(params, &parent, author, &proposed, paid);
    let review =
        GrantReview::prepare(&journal, grant_terms(author, proposed.clone(), paid)).unwrap();
    assert_eq!(review.trial(), paid.heights);
    let (review_author, key_id, epoch, reviewed) = review.scope().details();
    assert_eq!(
        (review_author, key_id, epoch, reviewed),
        (author.id, 1, 7, &proposed)
    );
    let (reserve, deposit, fee) = review.costs();
    let rate = parent.state().base_rate;
    assert_eq!(
        (reserve, fee),
        (nacre_ledger::base_fee(rate, TX_RESERVE).unwrap(), PAID)
    );
    assert_eq!(deposit, locked);
    let required = reserve + deposit + fee;
    for available in [required - 1, required, required + 1] {
        let funds = changed_balance(&parent, author, available);
        let mut trial = GrantJournal::open(&funds, params, ordinary(height)).unwrap();
        let next = GrantReview::prepare(&trial, grant_terms(author, proposed.clone(), paid));
        if available < required {
            assert_eq!(
                next.unwrap_err(),
                Error::InvalidValue("training grant spendable funds")
            );
            assert!(trial.ledger().session(author.id, key_id).unwrap().is_none());
        } else {
            let signed = approve(&next.unwrap(), &trial, author);
            let receipt = trial.execute(&signed).unwrap();
            assert_eq!(receipt.outcome, Outcome::Success);
            assert_eq!(
                trial.ledger().spendable(author.id).unwrap(),
                available - deposit - receipt.fee_burned,
            );
        }
        assert_eq!(
            funds
                .ledger()
                .account(author.id)
                .unwrap()
                .unwrap()
                .locked_deposit,
            locked
        );
        assert!(funds.ledger().session(author.id, key_id).unwrap().is_none());
    }
    for cap in [PAID - 1, PAID, PAID + 1] {
        let review = GrantReview::prepare(
            &journal,
            grant_terms(author, grant(session_key, cap, 240), paid),
        );
        if cap < PAID {
            assert_eq!(
                review.unwrap_err(),
                Error::InvalidValue("training grant gross allowance")
            );
        } else {
            assert_eq!(
                review.unwrap().scope().details().3,
                &grant(session_key, cap, 240)
            );
        }
    }
    assert_eq!(
        GrantReview::prepare(
            &journal,
            GrantTerms {
                self_paid_fee: u128::MAX,
                ..grant_terms(author, proposed.clone(), paid)
            },
        )
        .unwrap_err(),
        Error::InvalidValue("training grant arithmetic"),
    );
    let root = journal.ledger().root();
    assert_eq!(
        review.authorize(&journal, |_| false, |_| panic!("denied grant used Master")),
        Err(Error::InvalidValue("training grant approval")),
    );
    assert!(matches!(
        review.authorize(&journal, |_| true, |message| session_key.key.sign(message)),
        Err(Error::InvalidValue("authority witness slot")),
    ));
    assert_eq!(journal.ledger().root(), root);

    let signed = approve(&review, &journal, author);
    let receipt = journal.execute(&signed).unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(
        review.authorize(
            &journal,
            |_| panic!("stale review requested approval"),
            |_| panic!("stale review signed"),
        ),
        Err(Error::InvalidValue("training grant state changed")),
    );
    let persisted = entry(journal.ledger(), author, key_id);
    assert_eq!(persisted.depositor, author.id);
    assert_eq!(persisted.epoch, epoch);
    assert_eq!(persisted.grant, proposed);
    assert_eq!(persisted.deposit, deposit);
    assert_eq!(persisted.required_deposit().unwrap(), deposit);
    assert_eq!(persisted.spent.as_slice(), &[Ring::default()]);
    let body = journal.ledger().account(author.id).unwrap().unwrap();
    assert_eq!(
        (
            body.session_count,
            body.session_key_next_id,
            body.locked_deposit
        ),
        (2, 2, locked + deposit)
    );
    assert_eq!(
        body.balance,
        parent.ledger().spendable(author.id).unwrap() - deposit - receipt.fee_burned,
    );

    // Independently measured dispatch units. Exhaustion leaves no grant
    // while charging only the reached transaction, and either larger limit
    // produces the same ledger as the first successful dispatch.
    let units = receipt.units;
    for limit in [units - 1, units, units + 1] {
        let mut meter = GrantJournal::open(&parent, params, ordinary(height)).unwrap();
        let metered = GrantReview::prepare(
            &meter,
            GrantTerms {
                unit_limit: limit,
                ..grant_terms(author, proposed.clone(), paid)
            },
        )
        .unwrap();
        let raw = approve(&metered, &meter, author);
        let actual = meter.execute(&raw).unwrap();
        if limit < units {
            assert!(matches!(actual.outcome, Outcome::Exhausted(_)));
            assert_eq!(meter.ledger().session(author.id, key_id).unwrap(), None);
            assert_eq!(actual.units, limit);
            assert_eq!(
                meter.ledger().spendable(author.id).unwrap(),
                parent.ledger().spendable(author.id).unwrap() - actual.fee_burned
            );
        } else {
            assert_eq!((actual.outcome, actual.units), (Outcome::Success, units));
            assert_eq!(meter.ledger().root(), journal.ledger().root());
        }
    }
    (
        close(&parent, journal.into_journal(), params, &[]).settled,
        review.scope().clone(),
    )
}

fn grant_boundaries(
    params: &SettlementParameters,
    author: &Actor,
    key: &Actor,
    paid: &RegistrationStart,
) {
    let policy = params.authority_policy();
    let mut ledger = Ledger::new();
    author.account(&mut ledger, 250_000_000);
    let parent = snapshot(110, ledger);
    let mut journal = GrantJournal::open(&parent, params, ordinary(111)).unwrap();

    for count in [7, 8, 9] {
        let limits = List::new(
            (0..count)
                .map(|id| AssetLimit {
                    asset: [id; 32],
                    limit: PAID,
                })
                .collect(),
        );
        match limits {
            Ok(limits) => {
                let mut proposed = grant(key, PAID, 240);
                proposed.max_per_day = limits;
                let review =
                    GrantReview::prepare(&journal, grant_terms(author, proposed, paid)).unwrap();
                let id = review.scope().details().1;
                let signed = approve(&review, &journal, author);
                assert_eq!(journal.execute(&signed).unwrap().outcome, Outcome::Success);
                let stored = entry(journal.ledger(), author, id);
                assert_eq!(
                    stored.spent.as_slice(),
                    vec![Ring::default(); count as usize]
                );
                assert_eq!(stored.deposit, review.costs().1);
            }
            Err(error) => {
                assert_eq!(count, 9);
                assert_eq!(error, Error::LengthLimit { length: 9, max: 8 });
                let proposed = grant(key, PAID, 240);
                let mut wire = proposed.encode_to_vec();
                wire[proposed.key.to_nbe().len() + 1 + 8] = 9;
                assert_eq!(SessionGrant::decode_exact(&wire), Err(error));
            }
        }
    }
    for count in [63, 64, 65] {
        let recipients = SortedSet::new((1..=count).map(|id| [id; 32]).collect());
        let mut proposed = grant(key, PAID, 240);
        match recipients {
            Ok(recipients) => {
                proposed.recipients = Some(recipients);
                let review =
                    GrantReview::prepare(&journal, grant_terms(author, proposed.clone(), paid))
                        .unwrap();
                let id = review.scope().details().1;
                let signed = approve(&review, &journal, author);
                assert_eq!(journal.execute(&signed).unwrap().outcome, Outcome::Success);
                assert_eq!(
                    entry(journal.ledger(), author, id).grant.recipients,
                    proposed.recipients
                );
            }
            Err(error) => {
                assert_eq!(count, 65);
                assert_eq!(
                    error,
                    Error::LengthLimit {
                        length: 65,
                        max: 64
                    }
                );
                let mut wire = proposed.encode_to_vec();
                let count_at = proposed.key.to_nbe().len() + 1 + 8 + 1 + 32 + 16 + 1;
                wire[count_at] = 65;
                assert_eq!(SessionGrant::decode_exact(&wire), Err(error));
            }
        }
    }
    for lane in [15, 16, 17] {
        let proposed = SessionGrant {
            lane,
            ..grant(key, PAID, 240)
        };
        let review = GrantReview::prepare(&journal, grant_terms(author, proposed, paid));
        if lane == 15 {
            assert_eq!(review.unwrap().scope().details().3.lane, lane);
        } else {
            assert_eq!(
                review.unwrap_err(),
                Error::InvalidValue("session grant constraints")
            );
        }
    }
    for actions in [
        TRAINING_ACTIONS | (1 << 0),
        TRAINING_ACTIONS | (1 << 41),
        1 << 48,
        1 << 49,
    ] {
        let proposed = SessionGrant {
            actions,
            ..grant(key, PAID, 240)
        };
        assert_eq!(
            GrantReview::prepare(&journal, grant_terms(author, proposed, paid)).unwrap_err(),
            Error::InvalidValue("training session actions"),
        );
    }
    let b = paid.heights.landing;
    for expiry in [b - 1, b, b + 1] {
        let proposed = grant(key, PAID, expiry);
        let review = GrantReview::prepare(&journal, grant_terms(author, proposed, paid));
        assert_eq!(review.is_ok(), expiry == b + 1);
    }
    for expiry in [110, 111, 112] {
        let proposed = grant(key, PAID, expiry);
        assert_eq!(proposed.validate(111, policy).is_ok(), expiry == 112);
    }

    // Fill real entries and carry them past expiration, where they still
    // count against the current epoch until an explicit revoke.
    let expiring = AuthorityAction::AddSessionKey(Box::new(grant(key, PAID, 112))).encode_to_vec();
    for _ in 4..15 {
        let signed = signed_tx(
            author,
            journal.journal(),
            Signer::Master,
            0,
            &expiring,
            policy,
            author,
        );
        assert_eq!(journal.execute(&signed).unwrap().outcome, Outcome::Success);
    }
    let filled = snapshot(111, journal.ledger().clone());
    let mut next = GrantJournal::open(&filled, params, ordinary(112)).unwrap();
    assert_eq!(
        next.ledger()
            .account(author.id)
            .unwrap()
            .unwrap()
            .session_count,
        15
    );
    let review =
        GrantReview::prepare(&next, grant_terms(author, grant(key, PAID, 240), paid)).unwrap();
    let signed = approve(&review, &next, author);
    assert_eq!(next.execute(&signed).unwrap().outcome, Outcome::Success);
    let mut overflowing = next.ledger().account(author.id).unwrap().unwrap();
    assert_eq!(overflowing.session_count, 16);
    assert_eq!(
        GrantReview::prepare(&next, grant_terms(author, grant(key, PAID, 240), paid),).unwrap_err(),
        Error::InvalidValue("too many current sessions"),
    );
    overflowing.session_count = 17;
    let mut checked = next.ledger().clone();
    let root = checked.root();
    assert!(checked.update_account(author.id, overflowing).is_err());
    assert_eq!(checked.root(), root);

    for key_id in [u32::MAX - 2, u32::MAX - 1, u32::MAX] {
        let mut ledger = parent.ledger().clone();
        let mut body = ledger.account(author.id).unwrap().unwrap();
        body.session_key_next_id = key_id;
        ledger.update_account(author.id, body).unwrap();
        let snapshot = snapshot(110, ledger);
        let mut journal = GrantJournal::open(&snapshot, params, ordinary(111)).unwrap();
        let review =
            GrantReview::prepare(&journal, grant_terms(author, grant(key, PAID, 240), paid));
        if key_id == u32::MAX {
            assert_eq!(
                review.unwrap_err(),
                Error::InvalidValue("training grant arithmetic")
            );
            assert!(
                journal
                    .journal()
                    .ledger()
                    .session(author.id, key_id)
                    .unwrap()
                    .is_none()
            );
        } else {
            let signed = approve(&review.unwrap(), &journal, author);
            assert_eq!(journal.execute(&signed).unwrap().outcome, Outcome::Success);
            assert_eq!(
                journal
                    .journal()
                    .ledger()
                    .account(author.id)
                    .unwrap()
                    .unwrap()
                    .session_key_next_id,
                key_id + 1
            );
            assert_eq!(entry(journal.ledger(), author, key_id).grant.lane, 15);
        }
    }
}

fn declaration(count: u64, changes: usize) -> Vec<u8> {
    Declaration {
        rebase: false,
        layout_version: 0,
        changes: vec![Change::AddLayer; changes],
        uses: (0..count)
            .map(|tensor_id| Use {
                mode: Mode::Write,
                expected: 0,
                region: Region {
                    tensor_id,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }],
                },
            })
            .collect(),
    }
    .encode(&Limits::default())
    .unwrap()
}

const SALT: Hash = [79; 32];
const PAYLOAD: Hash = [80; 32];

fn core<'a>(
    trial: &RegistrationStart,
    author: Hash,
    payer: Hash,
    declaration: &'a [u8],
    fee: u128,
) -> CommitmentCore<'a> {
    CommitmentCore {
        context: trial.context,
        rules: [75; 32],
        pool: POOL,
        author,
        payer,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(trial.context, author, SALT, PAYLOAD),
        ),
        bounty: None,
        expected: None,
        declaration,
        fee,
        stamp: 0,
    }
}

fn stamped(
    mut core: CommitmentCore<'_>,
    registration: RegistrationParameters,
) -> CommitmentCore<'_> {
    let limits = Limits::default();
    let mut reader = Reader::new(core.declaration);
    let framed = Declaration::decode_registration_from(&mut reader, &limits).unwrap();
    let (_, bits) = registration
        .terms(
            core.context,
            framed.uses.len() as u128,
            !framed.changes.is_empty(),
        )
        .unwrap();
    let mut bytes = core.wire();
    let stamp_at = bytes.len() - 8;
    for stamp in 0u64.. {
        bytes[stamp_at..].copy_from_slice(&stamp.to_le_bytes());
        if stamp_passes(&bytes, bits) {
            core.stamp = stamp;
            return core;
        }
    }
    unreachable!("disposable stamp range exhausted");
}

fn record(
    core: CommitmentCore<'_>,
    author: &AuthorityContent,
    sponsor: Option<&AuthorityContent>,
    policy: AuthorityPolicy,
) -> Vec<u8> {
    let mut raw = core.wire();
    raw.extend(author.to_nbe(policy.caps).unwrap());
    raw.push(u8::from(sponsor.is_some()));
    if let Some(sponsor) = sponsor {
        raw.extend(sponsor.to_nbe(policy.caps).unwrap());
    }
    raw
}

fn candidate(raw: &[u8]) -> RegistrationCandidate<'_> {
    let limits = Limits::default();
    let mut counts = None;
    let core = CommitmentCore::decode_prefix(&mut Reader::new(raw), |reader| {
        let framed = Declaration::decode_registration_from(reader, &limits)
            .map_err(|_| Error::InvalidValue("fixture declaration"))?;
        counts = Some((framed.uses.len() as u128, !framed.changes.is_empty()));
        Ok::<(), Error>(())
    })
    .unwrap();
    let (uses, structural) = counts.unwrap();
    RegistrationCandidate {
        signed: raw,
        core,
        uses,
        structural,
    }
}

fn enroll(
    journal: &mut HeightJournal<'_>,
    trial: &RegistrationStart,
    terms: RegistrationParameters,
    records: &[RegistrationCandidate<'_>],
    verified: &[&VerifiedCommitment],
    live: &LiveRegistrations,
) -> Result<(LiveRegistrations, BTreeMap<Hash, VerifiedCommitment>), AdmissionError> {
    let starts = BTreeMap::from([(trial.heights.start, *trial)]);
    journal.enroll_training(
        terms,
        EnrollmentContext {
            height: journal.height(),
            last_transition: 0,
            starts: &starts,
        },
        records,
        live,
        |candidate, _| {
            let id = h(HashContext::Commit, candidate.signed);
            Ok(verified
                .iter()
                .find(|commit| commit.id() == id)
                .map(|commit| (*commit).clone()))
        },
    )
}

fn opening(trial: &RegistrationStart, commit: &VerifiedCommitment) -> Vec<u8> {
    RevealCore {
        context: trial.context,
        commit: commit.id(),
        author: commit.author(),
        draw: [81; 32],
        salt: SALT,
        payload: PAYLOAD,
        length: 1,
        signals: 0,
    }
    .wire()
}

struct Rehearsal<'a> {
    ledger: &'a SettledLedger,
    author: &'a Actor,
    key: &'a Actor,
    sponsor: &'a Actor,
    scope: &'a SessionScope,
    params: &'a SettlementParameters,
    registration: RegistrationParameters,
}

impl Rehearsal<'_> {
    fn terms<'a>(&self, trial: &'a RegistrationStart, limits: &'a Limits) -> RegistrationTerms<'a> {
        RegistrationTerms {
            start: trial,
            parameters: self.registration,
            edit_limits: limits,
            policy: self.params.authority_policy(),
        }
    }

    fn signer(&self) -> Signer {
        Signer::Session {
            key_id: self.scope.details().1,
        }
    }

    fn author_proof(&self, core: CommitmentCore<'_>) -> AuthorityContent {
        self.key
            .authority(SigningPurpose::CommitSign, &core.wire(), self.signer())
    }

    fn entry(&self, ledger: &Ledger) -> SessionEntry {
        entry(ledger, self.author, self.scope.details().1)
    }
}

fn rehearsal_paid(rehearsal: &Rehearsal<'_>, trial: &RegistrationStart) {
    let Rehearsal {
        ledger,
        author,
        key,
        sponsor,
        scope,
        params,
        registration,
    } = *rehearsal;
    let policy = params.authority_policy();
    let limits = Limits::default();
    let a = trial.heights.start;
    let h = trial.heights.close;
    let b = trial.heights.landing;
    assert_eq!((a, h, b), (143, 144, 160));
    let before_start = snapshot(a - 1, ledger.ledger().clone());
    let start_journal = before_start
        .begin_height(params, block(BlockKind::Ordinary(attempt(trial))))
        .unwrap();
    let start_ledger = start_journal.effective_parent();
    let declared = declaration(1, 0);
    let base = core(trial, author.id, author.id, &declared, PAID);

    // Independent start checks for available spendable and allowance. Locks
    // and unused ring allowance cannot make a short balance spendable.
    let sample = stamped(base, registration);
    let sample_auth = rehearsal.author_proof(sample);
    for balance in [PAID - 1, PAID, PAID + 1] {
        let funds = changed_balance(&before_start, author, balance);
        let result = scope.commitment(
            funds.ledger(),
            sample,
            &sample_auth,
            rehearsal.terms(trial, &limits),
            None,
        );
        if balance < PAID {
            assert_eq!(
                result.unwrap_err(),
                Error::InvalidValue("commitment spendable funds")
            );
        } else {
            assert_eq!(result.unwrap().verified().fee(), PAID);
        }
    }
    let verify = |state: &Ledger, core, auth: &AuthorityContent| {
        scope.commitment(state, core, auth, rehearsal.terms(trial, &limits), None)
    };
    let wrong_author = CommitmentCore {
        author: sponsor.id,
        ..sample
    };
    assert_eq!(
        verify(
            start_ledger,
            wrong_author,
            &rehearsal.author_proof(wrong_author)
        )
        .unwrap_err(),
        Error::InvalidValue("training session commitment scope"),
    );
    let wrong_key = key.authority(
        SigningPurpose::CommitSign,
        &sample.wire(),
        Signer::Session { key_id: 0 },
    );
    assert_eq!(
        verify(start_ledger, sample, &wrong_key).unwrap_err(),
        Error::InvalidValue("training session signer")
    );
    let wrong_witness = sponsor.authority(
        SigningPurpose::CommitSign,
        &sample.wire(),
        rehearsal.signer(),
    );
    assert_eq!(
        verify(start_ledger, sample, &wrong_witness).unwrap_err(),
        Error::InvalidValue("authority witness slot")
    );

    let mut tx = before_start.begin_height(params, ordinary(a)).unwrap();
    let signed = signed_tx(
        author,
        &tx,
        rehearsal.signer(),
        15,
        &transfer(sponsor.id, 1),
        policy,
        key,
    );
    let root = tx.ledger().root();
    assert_eq!(
        execute(&mut tx, &signed, policy),
        Err(Error::InvalidValue("session lane or action permission").into()),
    );
    assert_eq!(tx.ledger().root(), root);
    let mut binding = rehearsal.entry(start_ledger).grant;
    assert!(binding.permits_recipient(author.id, author.id));
    assert!(!binding.permits_recipient(author.id, sponsor.id));
    // Bind recipient scope independently of the already forbidden transfer.
    binding.actions = 1 << 0;
    assert_eq!(
        binding.check_recipients(author.id, 0, &[sponsor.id]),
        Err(Error::InvalidValue("session recipient scope"))
    );
    binding
        .check_recipients(author.id, 0, &[author.id])
        .unwrap();

    let delegation = Key::new(key.key.public_key().unwrap(), policy.caps.key_bytes).unwrap();
    let mut delegation_core = sample.wire()[..58].to_vec(); // exact v6 TrainingContext
    author.id.encode(&mut delegation_core);
    delegation_core.extend(delegation.to_nbe(policy.caps.key_bytes).unwrap());
    let grant = Sig::new(
        author
            .proof(SigningPurpose::TrainingDelegate, &delegation_core)
            .as_slice()[0]
            .clone(),
        policy.caps.sig_bytes,
    )
    .unwrap();
    let delegated = key.authority(
        SigningPurpose::CommitSign,
        &sample.wire(),
        Signer::TrainingDelegate {
            delegate: Box::new(delegation),
            grant: Box::new(grant),
        },
    );
    assert_eq!(
        verify(start_ledger, sample, &delegated).unwrap_err(),
        Error::InvalidValue("training session signer")
    );
    let mut uninstalled = Ledger::new();
    sponsor.account(&mut uninstalled, 0);
    uninstalled
        .insert(
            LedgerKey::Account(author.id),
            LedgerLeaf::Account(Box::new(Account::with_balance(PAID))),
        )
        .unwrap();
    let delegated = AuthorityContent {
        initial: Some(author.rule.clone()),
        ..delegated
    };
    assert_eq!(
        verify_commitment(
            &uninstalled,
            attempt(trial),
            &sample.wire(),
            &delegated,
            None,
            policy
        )
        .unwrap_err(),
        Error::InvalidValue("training delegation role"),
    );

    // In full-body byte order the bad signed fee precedes two separately
    // valid declarations from the same author. Only the first eligible turn
    // burns at h, despite both commitments passing the a snapshot alone.
    let lower = stamped(
        CommitmentCore {
            hidden: [0; 32],
            fee: PAID - 1,
            ..base
        },
        registration,
    );
    let later = stamped(
        CommitmentCore {
            hidden: [255; 32],
            ..base
        },
        registration,
    );
    let lower_auth = rehearsal.author_proof(lower);
    let later_auth = rehearsal.author_proof(later);
    let bytes = [
        record(lower, &lower_auth, None, policy),
        record(sample, &sample_auth, None, policy),
        record(later, &later_auth, None, policy),
    ];
    let candidates: Vec<_> = bytes.iter().map(|raw| candidate(raw)).collect();
    let winning = verify(start_ledger, sample, &sample_auth).unwrap();
    let skipped = verify(start_ledger, later, &later_auth).unwrap();
    let bad_fee = verify_commitment(
        start_ledger,
        attempt(trial),
        &lower.wire(),
        &lower_auth,
        None,
        policy,
    )
    .unwrap();
    let verified = [winning.verified(), skipped.verified(), &bad_fee];
    let actual = snapshot(h - 1, start_ledger.clone());
    let carrying = block(BlockKind::Ordinary(attempt(trial)));
    let no_turns = LiveRegistrations::default();
    let mut bad_order = actual.begin_height(params, carrying).unwrap();
    let reversed = [candidates[1], candidates[0], candidates[2]];
    assert!(matches!(
        enroll(
            &mut bad_order,
            trial,
            registration,
            &reversed,
            &verified,
            &no_turns
        ),
        Err(AdmissionError::Order),
    ));
    assert_eq!(bad_order.ledger().root(), actual.ledger().root());

    let short = changed_balance(&actual, author, PAID - 1);
    let mut starved = short.begin_height(params, carrying).unwrap();
    let (_, rejected) = enroll(
        &mut starved,
        trial,
        registration,
        &candidates,
        &verified,
        &no_turns,
    )
    .unwrap();
    assert!(rejected.is_empty());
    assert_eq!(starved.ledger().root(), short.ledger().root());

    let replay = || {
        let mut journal = actual.begin_height(params, carrying).unwrap();
        let before = rehearsal.entry(journal.ledger());
        let (live, enrolled) = enroll(
            &mut journal,
            trial,
            registration,
            &candidates,
            &verified,
            &no_turns,
        )
        .unwrap();
        let id = winning.verified().id();
        assert_eq!(enrolled.keys().copied().collect::<Vec<_>>(), [id]);
        let turn = live.get(&id).unwrap();
        assert_eq!(
            (turn.height, turn.start, turn.landing, turn.fee, turn.uses),
            (h, a, b, PAID, 1)
        );
        assert!(live.get(&skipped.verified().id()).is_none());
        assert_eq!(
            journal.ledger().spendable(author.id).unwrap(),
            start_ledger.spendable(author.id).unwrap() - PAID
        );
        let spent = rehearsal.entry(journal.ledger());
        assert_eq!(before.spent.as_slice(), &[Ring::default()]);
        assert_eq!(
            spent.spent.as_slice()[0].slots()[0],
            RingSlot {
                height: h,
                amount: PAID
            }
        );
        assert_eq!(
            spent.spent.as_slice()[0]
                .slots()
                .iter()
                .filter(|slot| slot.amount > 0)
                .count(),
            1
        );
        assert_eq!(spent.remaining(h, Z).unwrap(), 0);
        let height = close(&actual, journal, params, &[]);
        assert_eq!(height.burned, PAID);
        (height.settled, live)
    };
    let (paid, live) = replay();
    assert_eq!(
        rehearsal.entry(actual.ledger()).spent.as_slice(),
        &[Ring::default()]
    );
    assert!(no_turns.get(&winning.verified().id()).is_none());
    let (again, replayed) = replay();
    assert_eq!(again.state(), paid.state());
    assert_eq!(again.ledger().root(), paid.ledger().root());
    assert_eq!(
        replayed.get(&winning.verified().id()),
        live.get(&winning.verified().id())
    );

    let raw_open = opening(trial, winning.verified());
    let proof = key.authority(SigningPurpose::RevealSign, &raw_open, rehearsal.signer());
    let landing = block(BlockKind::Improvement {
        attempt: attempt(trial),
        start_root: winning.verified().start_root(),
    });
    let parent = snapshot(b - 1, paid.ledger().clone());
    let mut journal = parent
        .begin_staggered_height(params, landing, None)
        .unwrap();
    let funded_root = journal.ledger().root();
    let wrong_reveal_key = key.authority(
        SigningPurpose::RevealSign,
        &raw_open,
        Signer::Session { key_id: 0 },
    );
    assert_eq!(
        winning.open(&mut journal, &live, &raw_open, &wrong_reveal_key),
        Err(Error::InvalidValue("training session signer").into())
    );
    assert_eq!(
        winning.open(&mut journal, &no_turns, &raw_open, &proof),
        Err(Error::InvalidValue("training session landing").into())
    );
    for height in [b - 1, b + 1] {
        let parent = snapshot(height - 1, paid.ledger().clone());
        let mut journal = parent
            .begin_staggered_height(params, ordinary(height), None)
            .unwrap();
        assert_eq!(
            winning.open(&mut journal, &live, &raw_open, &proof),
            Err(Error::InvalidValue("training session landing").into())
        );
    }
    winning
        .open(&mut journal, &live, &raw_open, &proof)
        .unwrap();
    assert_eq!(journal.ledger().root(), funded_root);
    assert_eq!(
        rehearsal.entry(journal.ledger()),
        rehearsal.entry(paid.ledger())
    );
    assert_eq!(
        winning.open(&mut journal, &live, &raw_open, &proof),
        Err(Error::InvalidValue("opening settlement context").into())
    );
    let accepted = AcceptedAward {
        commit: winning.verified().id(),
        author: author.id,
        gain: 1,
        bounty: None,
    };
    let landed = close(&parent, journal, params, &[accepted]);
    assert_eq!(landed.burned, 0);
    assert_eq!(
        rehearsal.entry(landed.settled.ledger()),
        rehearsal.entry(paid.ledger())
    );
    let mut live = live;
    assert!(
        live.finish_height(b - 1, false, &BTreeSet::new())
            .is_empty()
    );
    assert!(live.get(&accepted.commit).is_some());
    assert!(
        live.finish_height(b, false, &BTreeSet::from([accepted.commit]))
            .is_empty()
    );
    assert!(live.get(&accepted.commit).is_none());
    let silent = parent
        .begin_staggered_height(params, block(BlockKind::Ordinary(attempt(trial))), None)
        .unwrap();
    let missed = close(&parent, silent, params, &[]).settled;
    let mut forfeited = replayed.clone();
    assert_eq!(
        forfeited.finish_height(b, false, &BTreeSet::new()),
        [accepted.commit],
    );
    assert_eq!(
        rehearsal.entry(missed.ledger()),
        rehearsal.entry(paid.ledger())
    );
    assert_eq!(
        missed.ledger().spendable(author.id),
        paid.ledger().spendable(author.id)
    );
    check_work_only(rehearsal, &missed, &forfeited);

    // Drop the paid branch's later state and replay its signed revoke from
    // the same immutable parent. Only the recorded depositor gets principal.
    let pre_revoke = snapshot(b - 2, paid.ledger().clone());
    let revoking_at = b - 1;
    let revoke = AuthorityAction::RevokeSessionKey {
        account: author.id,
        key_id: scope.details().1,
    }
    .encode_to_vec();
    let pinned = pre_revoke
        .begin_height(params, ordinary(revoking_at))
        .unwrap();
    let signed = signed_tx(author, &pinned, Signer::Master, 0, &revoke, policy, author);
    let revoke_once = || {
        let mut journal = pre_revoke
            .begin_height(params, ordinary(revoking_at))
            .unwrap();
        let balance = journal.ledger().spendable(author.id).unwrap();
        let deposit = rehearsal.entry(journal.ledger()).deposit;
        let sponsor_balance = journal.ledger().spendable(sponsor.id).unwrap();
        let receipt = execute(&mut journal, &signed, policy).unwrap();
        assert_eq!(receipt.outcome, Outcome::Success);
        assert_eq!(
            journal.ledger().spendable(author.id).unwrap(),
            balance + deposit - receipt.fee_burned
        );
        assert_eq!(
            journal.ledger().spendable(sponsor.id).unwrap(),
            sponsor_balance
        );
        assert_eq!(
            journal
                .ledger()
                .session(author.id, scope.details().1)
                .unwrap(),
            None
        );
        let account = journal.ledger().account(author.id).unwrap().unwrap();
        assert_eq!(
            (
                account.session_count,
                account.session_key_next_id,
                account.auth_epoch
            ),
            (1, 2, 7)
        );
        assert_eq!(
            account.locked_deposit,
            entry(journal.ledger(), author, 0).deposit
        );
        close(&pre_revoke, journal, params, &[]).settled
    };
    let revoked = revoke_once();
    assert_eq!(revoke_once().state(), revoked.state());
    assert_eq!(
        rehearsal.entry(pre_revoke.ledger()),
        rehearsal.entry(paid.ledger())
    );
    let mut opening_after_revoke = revoked
        .begin_staggered_height(params, landing, None)
        .unwrap();
    assert_eq!(
        winning.open(&mut opening_after_revoke, &replayed, &raw_open, &proof),
        Err(Error::InvalidValue("missing session grant").into())
    );
    assert_eq!(
        verify(revoked.ledger(), sample, &sample_auth).unwrap_err(),
        Error::InvalidValue("missing session grant")
    );
    assert_eq!(
        verify_reveal(
            revoked.ledger(),
            b,
            winning.verified(),
            &raw_open,
            &proof,
            policy
        ),
        Err(Error::InvalidValue("missing session grant"))
    );

    let mut rotated = pre_revoke
        .begin_height(params, ordinary(revoking_at))
        .unwrap();
    let rotate = AuthorityAction::SetAuth(author.rule.clone()).encode_to_vec();
    let signed = signed_tx(author, &rotated, Signer::Master, 0, &rotate, policy, author);
    assert_eq!(
        execute(&mut rotated, &signed, policy).unwrap().outcome,
        Outcome::Success
    );
    assert_eq!(
        rotated
            .ledger()
            .account(author.id)
            .unwrap()
            .unwrap()
            .auth_epoch,
        8
    );
    assert_eq!(
        verify(rotated.ledger(), sample, &sample_auth).unwrap_err(),
        Error::InvalidValue("training session scope changed")
    );
    assert_eq!(
        verify_reveal(
            rotated.ledger(),
            b,
            winning.verified(),
            &raw_open,
            &proof,
            policy
        ),
        Err(Error::InvalidValue("stale session epoch"))
    );
}

fn check_work_only(rehearsal: &Rehearsal<'_>, parent: &SettledLedger, live: &LiveRegistrations) {
    let trial = start(parent.height() + 1, 3);
    let params = rehearsal.params;
    let author = rehearsal.author;
    let policy = params.authority_policy();
    let mut journal = parent
        .begin_height(params, block(BlockKind::Ordinary(attempt(&trial))))
        .unwrap();
    let declared = declaration(1, 0);
    let core = stamped(
        core(&trial, author.id, author.id, &declared, 0),
        rehearsal.registration,
    );
    let auth = rehearsal.author_proof(core);
    let limits = Limits::default();
    let verified = rehearsal
        .scope
        .commitment(
            journal.effective_parent(),
            core,
            &auth,
            rehearsal.terms(&trial, &limits),
            None,
        )
        .unwrap();
    let raw = record(core, &auth, None, policy);
    let root = journal.ledger().root();
    let spent = rehearsal.entry(journal.ledger()).spent.encode_to_vec();
    assert_eq!(
        rehearsal
            .entry(journal.ledger())
            .remaining(journal.height(), Z)
            .unwrap(),
        0
    );
    let (live, enrolled) = enroll(
        &mut journal,
        &trial,
        rehearsal.registration,
        &[candidate(&raw)],
        &[verified.verified()],
        live,
    )
    .unwrap();
    let id = verified.verified().id();
    assert_eq!(live.get(&id).unwrap().fee, 0);
    assert_eq!(enrolled.keys().copied().collect::<Vec<_>>(), [id]);
    assert_eq!(journal.ledger().root(), root);
    assert_eq!(
        rehearsal.entry(journal.ledger()).spent.encode_to_vec(),
        spent
    );
    let closed = close(parent, journal, params, &[]);
    assert_eq!(closed.burned, 0);
    let mut repeat = closed
        .settled
        .begin_height(params, block(BlockKind::Ordinary(attempt(&trial))))
        .unwrap();
    let root = repeat.ledger().root();
    let (_, admitted) = enroll(
        &mut repeat,
        &trial,
        rehearsal.registration,
        &[candidate(&raw)],
        &[verified.verified()],
        &live,
    )
    .unwrap();
    assert!(admitted.is_empty());
    assert_eq!(repeat.ledger().root(), root);
}

fn check_sponsorship(rehearsal: &Rehearsal<'_>, trial: &RegistrationStart) {
    let Rehearsal {
        ledger,
        author,
        key,
        sponsor,
        scope,
        params,
        registration,
    } = *rehearsal;
    let policy = params.authority_policy();
    let limits = Limits::default();
    let second_author = Actor::new(95);
    let mut working = ledger.ledger().clone();
    second_author.account(&mut working, 20_000_000);
    let synthetic = snapshot(ledger.height(), working);
    let height = synthetic.height() + 1;
    let mut setup = GrantJournal::open(&synthetic, params, ordinary(height)).unwrap();
    let review = GrantReview::prepare(
        &setup,
        grant_terms(&second_author, grant(key, PAID, 240), trial),
    )
    .unwrap();
    let signed = approve(&review, &setup, &second_author);
    assert_eq!(setup.execute(&signed).unwrap().outcome, Outcome::Success);
    let second_scope = review.scope();
    let parent = snapshot(trial.heights.start - 1, setup.ledger().clone());
    let parent = changed_balance(&parent, author, 0);
    let parent = changed_balance(&parent, &second_author, 0);
    let parent = changed_balance(&parent, sponsor, PAID);
    let mut journal = parent
        .begin_height(params, block(BlockKind::Ordinary(attempt(trial))))
        .unwrap();
    let start_ledger = journal.effective_parent();
    let declared = declaration(1, 0);
    let first = stamped(
        core(trial, author.id, sponsor.id, &declared, PAID),
        registration,
    );
    let first_auth = rehearsal.author_proof(first);
    let verify = |approved: AuthorityContent| {
        scope.commitment(
            start_ledger,
            first,
            &first_auth,
            rehearsal.terms(trial, &limits),
            Some(Sponsorship {
                confirm: &mut |_| true,
                sign: &mut |_| Ok(approved.clone()),
            }),
        )
    };
    assert_eq!(
        scope
            .commitment(
                start_ledger,
                first,
                &first_auth,
                rehearsal.terms(trial, &limits),
                None
            )
            .unwrap_err(),
        Error::InvalidValue("training sponsor scope or approval"),
    );
    assert_eq!(
        scope
            .commitment(
                start_ledger,
                first,
                &first_auth,
                rehearsal.terms(trial, &limits),
                Some(Sponsorship {
                    confirm: &mut |_| false,
                    sign: &mut |_| panic!("denied sponsorship used Master"),
                }),
            )
            .unwrap_err(),
        Error::InvalidValue("human sponsor approval"),
    );
    let session_sponsor =
        key.authority(SigningPurpose::CommitPay, &first.wire(), rehearsal.signer());
    assert_eq!(
        verify(session_sponsor).unwrap_err(),
        Error::InvalidValue("training sponsor must use Master")
    );
    let wrong_master = author.authority(SigningPurpose::CommitPay, &first.wire(), Signer::Master);
    assert_eq!(
        verify(wrong_master).unwrap_err(),
        Error::InvalidValue("authority witness slot")
    );
    assert_eq!(
        verify_commitment(
            start_ledger,
            attempt(trial),
            &first.wire(),
            &first_auth,
            None,
            policy
        )
        .unwrap_err(),
        Error::InvalidValue("commitment fee authorization")
    );
    let pay_proof = sponsor.authority(SigningPurpose::CommitPay, &first.wire(), Signer::Master);
    let self_paid = stamped(
        CommitmentCore {
            payer: author.id,
            ..first
        },
        registration,
    );
    assert_eq!(
        verify_commitment(
            start_ledger,
            attempt(trial),
            &self_paid.wire(),
            &rehearsal.author_proof(self_paid),
            Some(&pay_proof),
            policy
        )
        .unwrap_err(),
        Error::InvalidValue("commitment fee authorization")
    );
    let mut first_proof = None;
    let approved = scope
        .commitment(
            start_ledger,
            first,
            &first_auth,
            rehearsal.terms(trial, &limits),
            Some(Sponsorship {
                confirm: &mut |reviewed| {
                    assert_eq!(reviewed.wire(), first.wire());
                    assert_ne!(reviewed.payer, reviewed.author);
                    assert_eq!(reviewed.fee, PAID);
                    true
                },
                sign: &mut |reviewed| {
                    let proof = sponsor.authority(
                        SigningPurpose::CommitPay,
                        &reviewed.wire(),
                        Signer::Master,
                    );
                    first_proof = Some(proof.clone());
                    Ok(proof)
                },
            }),
        )
        .unwrap();

    let second = stamped(
        core(trial, second_author.id, sponsor.id, &declared, PAID),
        registration,
    );
    let second_auth = key.authority(
        SigningPurpose::CommitSign,
        &second.wire(),
        Signer::Session {
            key_id: second_scope.details().1,
        },
    );
    let second_pay = sponsor.authority(SigningPurpose::CommitPay, &second.wire(), Signer::Master);
    let also_approved = second_scope
        .commitment(
            start_ledger,
            second,
            &second_auth,
            rehearsal.terms(trial, &limits),
            Some(Sponsorship {
                confirm: &mut |reviewed| {
                    assert_eq!(reviewed.wire(), second.wire());
                    true
                },
                sign: &mut |_| Ok(second_pay.clone()),
            }),
        )
        .unwrap();
    let mut raw = [
        record(first, &first_auth, first_proof.as_ref(), policy),
        record(second, &second_auth, Some(&second_pay), policy),
    ];
    raw.sort();
    let ordered = [candidate(&raw[0]), candidate(&raw[1])];
    let first_id = h(HashContext::Commit, &raw[0]);
    let second_id = h(HashContext::Commit, &raw[1]);
    let (live, enrolled) = enroll(
        &mut journal,
        trial,
        registration,
        &ordered,
        &[approved.verified(), also_approved.verified()],
        &LiveRegistrations::default(),
    )
    .unwrap();
    assert_eq!(enrolled.keys().copied().collect::<Vec<_>>(), [first_id]);
    assert!(live.get(&second_id).is_none());
    assert_eq!(live.get(&first_id).unwrap().payer, sponsor.id);
    for participant in [author, &second_author, sponsor] {
        assert_eq!(journal.ledger().spendable(participant.id).unwrap(), 0);
    }
    assert_eq!(
        rehearsal.entry(journal.ledger()).spent.as_slice(),
        &[Ring::default()]
    );
    assert_eq!(
        entry(journal.ledger(), &second_author, second_scope.details().1)
            .spent
            .as_slice(),
        &[Ring::default()]
    );
    let paid = close(&parent, journal, params, &[]);
    assert_eq!(paid.burned, PAID);
    let winner = if approved.verified().id() == first_id {
        &approved
    } else {
        &also_approved
    };
    let verified = winner.verified();
    let b = trial.heights.landing;
    let parent = snapshot(b - 1, paid.settled.ledger().clone());
    let context = block(BlockKind::Improvement {
        attempt: attempt(trial),
        start_root: verified.start_root(),
    });
    let mut landing = parent
        .begin_staggered_height(params, context, None)
        .unwrap();
    let raw_open = opening(trial, verified);
    let reveal_key_id = if verified.author() == author.id {
        scope.details().1
    } else {
        second_scope.details().1
    };
    let proof = key.authority(
        SigningPurpose::RevealSign,
        &raw_open,
        Signer::Session {
            key_id: reveal_key_id,
        },
    );
    let root = landing.ledger().root();
    winner.open(&mut landing, &live, &raw_open, &proof).unwrap();
    assert_eq!(landing.ledger().root(), root);
    assert_eq!(landing.ledger().spendable(sponsor.id).unwrap(), 0);
}

fn raw_grant(
    parent: &SettledLedger,
    params: &SettlementParameters,
    author: &Actor,
    grant: SessionGrant,
) -> SettledLedger {
    let height = parent.height() + 1;
    let policy = params.authority_policy();
    let mut journal = parent.begin_height(params, ordinary(height)).unwrap();
    let action = AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec();
    let signed = signed_tx(author, &journal, Signer::Master, 0, &action, policy, author);
    assert_eq!(
        execute(&mut journal, &signed, policy).unwrap().outcome,
        Outcome::Success
    );
    close(parent, journal, params, &[]).settled
}

fn check_recipient_and_refund(rehearsal: &Rehearsal<'_>) {
    let Rehearsal {
        ledger,
        author,
        key,
        sponsor,
        params,
        ..
    } = *rehearsal;
    let policy = params.authority_policy();
    let other = Actor::new(97);
    let mut staged = ledger.ledger().clone();
    other.account(&mut staged, 0);
    let parent = snapshot(ledger.height(), staged);
    let parent = changed_balance(&parent, sponsor, u128::from(TX_RESERVE));
    let expiry = parent.height() + 4;
    let key_id = parent
        .ledger()
        .account(author.id)
        .unwrap()
        .unwrap()
        .session_key_next_id;
    // The local training reviewer refuses this general-purpose grant. A
    // separate ledger fixture isolates the recipient and lane checks from
    // the training grant's independent prohibition on transferring.
    let grant = SessionGrant {
        recipients: Some(SortedSet::new(vec![sponsor.id]).unwrap()),
        actions: 1 << 0,
        ..grant(key, u128::from(TX_RESERVE) + 1, expiry)
    };
    let funded = raw_grant(&parent, params, author, grant);
    let deposit = entry(funded.ledger(), author, key_id).deposit;
    let selector = Signer::Session { key_id };
    let height = funded.height() + 1;
    let mut denied = funded.begin_height(params, ordinary(height)).unwrap();
    let root = denied.ledger().root();
    let wrong_lane = signed_tx(
        author,
        &denied,
        selector.clone(),
        14,
        &transfer(sponsor.id, 1),
        policy,
        key,
    );
    assert_eq!(
        execute(&mut denied, &wrong_lane, policy),
        Err(Error::InvalidValue("session lane or action permission").into()),
    );
    assert_eq!(denied.ledger().root(), root);

    for (recipient, allowed) in [(sponsor.id, true), (other.id, false)] {
        let mut carrying = funded.begin_height(params, ordinary(height)).unwrap();
        let before = carrying.ledger().spendable(recipient).unwrap();
        let signed = signed_tx(
            author,
            &carrying,
            selector.clone(),
            15,
            &transfer(recipient, 1),
            policy,
            key,
        );
        let receipt = execute(&mut carrying, &signed, policy).unwrap();
        assert_eq!(
            receipt.outcome,
            if allowed {
                Outcome::Success
            } else {
                Outcome::Reverted(0)
            },
        );
        assert_eq!(
            carrying.ledger().spendable(recipient).unwrap(),
            before + u128::from(allowed)
        );
        let spent = entry(carrying.ledger(), author, key_id);
        assert_eq!(
            spent.spent.as_slice()[0].used(height).unwrap(),
            receipt.fee_burned + u128::from(allowed)
        );
    }

    let revoke = AuthorityAction::RevokeSessionKey {
        account: author.id,
        key_id,
    }
    .encode_to_vec();
    for height in [expiry - 1, expiry, expiry + 1] {
        let parent = snapshot(height - 1, funded.ledger().clone());
        let mut journal = parent.begin_height(params, ordinary(height)).unwrap();
        let signed = signed_tx(
            sponsor,
            &journal,
            Signer::Master,
            0,
            &revoke,
            policy,
            sponsor,
        );
        let receipt = execute(&mut journal, &signed, policy).unwrap();
        let live = height < expiry;
        assert_eq!(
            receipt.outcome,
            if live {
                Outcome::Reverted(0)
            } else {
                Outcome::Success
            }
        );
        assert_eq!(
            journal
                .ledger()
                .session(author.id, key_id)
                .unwrap()
                .is_some(),
            live
        );
        assert_eq!(
            journal.ledger().spendable(author.id).unwrap(),
            parent.ledger().spendable(author.id).unwrap() + if live { 0 } else { deposit },
        );
        assert_eq!(
            journal.ledger().spendable(sponsor.id).unwrap(),
            parent.ledger().spendable(sponsor.id).unwrap() - receipt.fee_burned,
        );
    }
}

fn check_expiry_and_allowance(rehearsal: &Rehearsal<'_>, trial: &RegistrationStart) {
    let Rehearsal {
        ledger,
        author,
        key,
        params,
        registration,
        ..
    } = *rehearsal;
    let policy = params.authority_policy();
    let b = trial.heights.landing;
    let h = trial.heights.close;
    let key_id = ledger
        .ledger()
        .account(author.id)
        .unwrap()
        .unwrap()
        .session_key_next_id;
    let selector = Signer::Session { key_id };
    let declared = declaration(1, 0);
    let core = stamped(
        core(trial, author.id, author.id, &declared, PAID),
        registration,
    );
    let auth = key.authority(SigningPurpose::CommitSign, &core.wire(), selector.clone());
    let raw = record(core, &auth, None, policy);
    let admit = |funded: &SettledLedger, height: u64| {
        let parent = snapshot(height - 1, funded.ledger().clone());
        let mut journal = parent
            .begin_staggered_height(params, block(BlockKind::Ordinary(attempt(trial))), None)
            .unwrap();
        let verified = verify_commitment(
            funded.ledger(),
            attempt(trial),
            &core.wire(),
            &auth,
            None,
            policy,
        )?;
        let (live, admitted) = enroll(
            &mut journal,
            trial,
            registration,
            &[candidate(&raw)],
            &[&verified],
            &LiveRegistrations::default(),
        )
        .unwrap();
        let charged = admitted.contains_key(&verified.id());
        let closed = close(&parent, journal, params, &[]);
        Ok::<_, Error>((closed, live, verified, charged))
    };

    for cap in [PAID - 1, PAID, PAID + 1] {
        let funded = raw_grant(ledger, params, author, grant(key, cap, b + 1));
        let result = admit(&funded, h);
        if cap < PAID {
            assert!(matches!(
                result,
                Err(Error::InvalidValue("session commitment allowance"))
            ));
        } else {
            let (block, _, _, charged) = result.unwrap();
            assert!(charged);
            assert_eq!(block.burned, PAID);
            assert_eq!(
                entry(block.settled.ledger(), author, key_id)
                    .remaining(h, Z)
                    .unwrap(),
                cap - PAID
            );
        }
    }

    // Same carrying height, three offsets on its exclusive expiry. The
    // earlier snapshot can still pass when the grant expires at carrying.
    for expiry in [h - 1, h, h + 1] {
        let short = grant(key, PAID, expiry);
        assert_eq!(short.validate(h, policy).is_ok(), expiry == h + 1);
        let funded = raw_grant(ledger, params, author, short);
        let result = admit(&funded, h);
        if expiry == h - 1 {
            assert!(matches!(
                result,
                Err(Error::InvalidValue("session expired"))
            ));
        } else {
            let (block, live, commit, charged) = result.unwrap();
            assert_eq!(charged, expiry == h + 1);
            assert_eq!(live.get(&commit.id()).is_some(), charged);
            assert_eq!(block.burned, if charged { PAID } else { 0 });
            assert_eq!(
                entry(block.settled.ledger(), author, key_id)
                    .spent
                    .as_slice()[0]
                    .used(h)
                    .unwrap(),
                block.burned
            );
        }
    }

    // Raw Master grants can expire during a registration's turn; the local
    // reviewed grant rejects this schedule before signing. An already paid
    // turn survives expiration, but the ledger then rejects its opening.
    for expiry in [b - 1, b, b + 1] {
        let funded = raw_grant(ledger, params, author, grant(key, PAID, expiry));
        let (block_paid, live, verified, charged) = admit(&funded, h).unwrap();
        assert!(charged);
        assert!(live.get(&verified.id()).is_some());
        let parent = snapshot(b - 1, block_paid.settled.ledger().clone());
        let landing = block(BlockKind::Improvement {
            attempt: attempt(trial),
            start_root: verified.start_root(),
        });
        let mut journal = parent
            .begin_staggered_height(params, landing, None)
            .unwrap();
        let opening = opening(trial, &verified);
        let auth = key.authority(SigningPurpose::RevealSign, &opening, selector.clone());
        let root = journal.ledger().root();
        let result = journal.verify_enrolled_opening(&verified, &opening, &auth);
        if expiry <= b {
            assert_eq!(result, Err(Error::InvalidValue("session expired").into()));
        } else {
            result.unwrap();
        }
        assert_eq!(journal.ledger().root(), root);
        assert_eq!(
            entry(journal.ledger(), author, key_id)
                .remaining(b, Z)
                .unwrap(),
            0
        );
    }
}

fn check_paid_mode_enrollment(rehearsal: &Rehearsal<'_>) {
    let Rehearsal {
        author,
        key,
        params,
        registration,
        ..
    } = *rehearsal;
    let policy = params.authority_policy();
    let mut synthetic = Ledger::new();
    author.account(&mut synthetic, 20_000_000);
    let parent = snapshot(90, synthetic);
    let funded = raw_grant(&parent, params, author, grant(key, PAID, 240));
    let declared = declaration(1, 0);
    for a in [99, 100, 101] {
        for j in [2, 3, 4] {
            let trial = start(a, j);
            let fee_required = if a == 101 && j == 2 { PAID } else { 0 };
            let parent = snapshot(a - 1, funded.ledger().clone());
            for fee in [0, 1, PAID] {
                let mut journal = parent
                    .begin_height(params, block(BlockKind::Ordinary(attempt(&trial))))
                    .unwrap();
                let core = stamped(
                    core(&trial, author.id, author.id, &declared, fee),
                    registration,
                );
                let auth = key.authority(
                    SigningPurpose::CommitSign,
                    &core.wire(),
                    Signer::Session { key_id: 0 },
                );
                let checked = verify_commitment(
                    journal.effective_parent(),
                    attempt(&trial),
                    &core.wire(),
                    &auth,
                    None,
                    policy,
                )
                .unwrap();
                let raw = record(core, &auth, None, policy);
                let (live, admitted) = enroll(
                    &mut journal,
                    &trial,
                    registration,
                    &[candidate(&raw)],
                    &[&checked],
                    &LiveRegistrations::default(),
                )
                .unwrap();
                let exact = fee == fee_required;
                assert_eq!(
                    admitted.contains_key(&checked.id()),
                    exact,
                    "a={a} j={j} fee={fee}"
                );
                assert_eq!(live.get(&checked.id()).is_some(), exact);
                let burned = if exact { fee } else { 0 };
                assert_eq!(
                    entry(journal.ledger(), author, 0).spent.as_slice()[0]
                        .used(a)
                        .unwrap(),
                    burned
                );
                assert_eq!(close(&parent, journal, params, &[]).burned, burned);
            }
        }
    }
}

fn check_structural_fee(rehearsal: &Rehearsal<'_>, trial: &RegistrationStart) {
    let Rehearsal {
        ledger,
        author,
        key,
        params,
        registration,
        ..
    } = *rehearsal;
    let policy = params.authority_policy();
    let mut setup = GrantJournal::open(ledger, params, ordinary(ledger.height() + 1)).unwrap();
    let review = GrantReview::prepare(
        &setup,
        GrantTerms {
            self_paid_fee: 101_300,
            ..grant_terms(author, grant(key, 101_300, 240), trial)
        },
    )
    .unwrap();
    let signed = approve(&review, &setup, author);
    assert_eq!(setup.execute(&signed).unwrap().outcome, Outcome::Success);
    let scope = review.scope();
    let parent = snapshot(trial.heights.start - 1, setup.ledger().clone());
    let limits = Limits::default();
    for (uses, changes, fee, expected) in [
        (2, 0, 1_200, true),
        (2, 1, 101_200, true),
        (2, 2, 101_199, false),
        (2, 2, 101_200, true),
        (2, 2, 101_201, false),
        (3, 2, 101_200, false),
        (3, 2, 101_300, true),
    ] {
        let declared = declaration(uses, changes);
        let core = stamped(
            core(trial, author.id, author.id, &declared, fee),
            registration,
        );
        let auth = key.authority(
            SigningPurpose::CommitSign,
            &core.wire(),
            Signer::Session {
                key_id: scope.details().1,
            },
        );
        let mut journal = parent
            .begin_height(params, ordinary(trial.heights.start))
            .unwrap();
        let preflight = scope.commitment(
            journal.effective_parent(),
            core,
            &auth,
            rehearsal.terms(trial, &limits),
            None,
        );
        assert_eq!(
            preflight.is_ok(),
            expected,
            "uses={uses} changes={changes} fee={fee}"
        );
        let verified = verify_commitment(
            journal.effective_parent(),
            attempt(trial),
            &core.wire(),
            &auth,
            None,
            policy,
        )
        .unwrap();
        let raw = record(core, &auth, None, policy);
        let (_, enrolled) = enroll(
            &mut journal,
            trial,
            registration,
            &[candidate(&raw)],
            &[&verified],
            &LiveRegistrations::default(),
        )
        .unwrap();
        assert_eq!(enrolled.contains_key(&verified.id()), expected);
        let settled = close(&parent, journal, params, &[]);
        assert_eq!(settled.burned, if expected { fee } else { 0 });
    }
}

fn check_ring_vector() {
    let mut ring = Ring::default();
    ring.debit(144, 7, 9).unwrap();
    ring.debit(144, 2, 9).unwrap();
    assert_eq!(
        ring.slots()[0],
        RingSlot {
            height: 144,
            amount: 9
        }
    );
    for (elapsed, used) in [(143, 9), (144, 0), (145, 0)] {
        assert_eq!(ring.used(144 + elapsed).unwrap(), used);
    }
    let before = ring.encode_to_vec();
    assert_eq!(
        ring.debit(287, 1, 9),
        Err(Error::InvalidValue("session allowance exceeded"))
    );
    ring.debit(288, 0, 0).unwrap();
    assert_eq!(ring.encode_to_vec(), before);
    ring.debit(288, 1, 9).unwrap();
    assert_eq!(
        ring.slots()[0],
        RingSlot {
            height: 288,
            amount: 1
        }
    );
    assert_eq!(ring.used(288).unwrap(), 1);
    assert_eq!(
        ring.slots().iter().filter(|slot| slot.amount > 0).count(),
        1
    );

    for limit in [8, 9, 10, 100] {
        let mut ring = Ring::default();
        for height in 1..=8 {
            ring.debit(height, 1, limit).unwrap();
        }
        let before = ring.clone();
        let result = ring.debit(9, 1, limit);
        if limit == 8 {
            assert_eq!(
                result,
                Err(Error::InvalidValue("session allowance exceeded"))
            );
            assert_eq!(ring, before);
        } else {
            result.unwrap();
            assert_eq!(ring.used(9).unwrap(), 9);
        }
        if limit == 100 {
            for height in 10..=100 {
                ring.debit(height, 1, limit).unwrap();
            }
            assert_eq!(ring.used(100).unwrap(), 100);
        }
    }
    let mut overflow = Ring::default();
    overflow.debit(0, 0, 0).unwrap();
    assert_eq!(overflow, Ring::default());
    overflow.debit(0, u128::MAX, u128::MAX).unwrap();
    let checked = overflow.clone();
    assert_eq!(
        overflow.debit(1, 1, u128::MAX),
        Err(Error::InvalidValue("session allowance exceeded"))
    );
    assert_eq!(overflow, checked);
}

#[test]
fn pilot_authority_session_ring() {
    let table = ParameterTable::private_tiny();
    let params = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let registration = RegistrationParameters {
        stamp_bits: table.value(6, "StampBits").unwrap() as u32,
        free_bits: table.value(6, "FreeBits").unwrap() as u32,
        ..RegistrationParameters::default()
    };
    let author = Actor::new(85);
    let key = Actor::new(87);
    let sponsor = Actor::new(89);
    let paid = start(143, 2);
    assert_price_boundaries(&params);
    check_ring_vector();
    let matured = mature_transfer(&params, &sponsor, &author);
    let (ledger, scope) = fund_sessions(&params, &matured, &author, &key, &paid);
    grant_boundaries(&params, &author, &key, &paid);
    let rehearsal = Rehearsal {
        ledger: &ledger,
        author: &author,
        key: &key,
        sponsor: &sponsor,
        scope: &scope,
        params: &params,
        registration,
    };
    rehearsal_paid(&rehearsal, &paid);
    check_sponsorship(&rehearsal, &paid);
    check_recipient_and_refund(&rehearsal);
    check_expiry_and_allowance(&rehearsal, &paid);
    check_paid_mode_enrollment(&rehearsal);
    check_structural_fee(&rehearsal, &paid);
}
