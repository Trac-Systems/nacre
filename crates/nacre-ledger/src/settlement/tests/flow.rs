//! One safety lifecycle on a disposable founding network, height by height
//! through the real journal: a pledged registration, its landing and award
//! lot, the first vested part and the pledge return, then a signed 58 and
//! 59 dispatched by the journal hook against the settled holdings. Only the
//! node's historical inputs and generation are scripted.

use std::collections::BTreeMap;

use nacre_codec::{
    BoundedBytes, Encode, Hash, HashContext, List, ListProof, Reader, h, merkle_root,
};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_rewards::SafetyTerms;
use nacre_rules::{
    ParameterTable, PledgedCore, SafetyMoney,
    admission::{
        EnrollmentContext, LiveRegistrations, PledgedCandidate, RegistrationParameters,
        RegistrationStart,
    },
    pledged_reveal_wire,
    trials::{RevealCore, TrainingContext, TrialParameters},
};

use super::*;
use crate::{
    AccountSigningContext, AuthRule, AuthorityContent, Behavior, Expiry, Obligation, Pledge, Proof,
    Signer, TrainingAttempt, TransactionRequest,
    evidence::{
        Budget, CheckedPair, Dispatched, Fetch, Generated, JobPrices, Landing, Mode03, Probe,
        ProbedTest, SafetyAction, SafetyCommit, SafetyEvidence, SafetyOpen, SafetyOutcome,
        SafetyProof, Target,
    },
};

const ANCHOR: Hash = [31; 32];
const START: u64 = 10_063;
const TERMS: SafetyTerms = SafetyTerms::FOUNDING;
const JOB: u128 = 9_932_977_580_032;

fn key(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}

fn rule(seed: u8) -> AuthRule {
    AuthRule::Single(Box::new(key(seed).public_key().unwrap()))
}

fn account(seed: u8) -> Hash {
    h(HashContext::Account, &rule(seed).encode_to_vec())
}

fn net() -> Net {
    Net::new(1, 0).unwrap()
}

/// The real founding table (16): Version 8 with answers disabled, the
/// seventeen fixed rows and the money terms at their defaults, 193 rows.
fn founding() -> SettlementParameters {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    assert_eq!(table.rows().len(), 193);
    assert_eq!(table.value(5, "OutcomeEnabled"), Some(0));
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}

fn attempt() -> TrainingAttempt {
    TrainingAttempt {
        net: net(),
        anchor: ANCHOR,
        start: START,
        trial: 0,
    }
}

fn ordinary(height: u64) -> BlockKind {
    BlockKind::Ordinary(TrainingAttempt {
        start: height,
        ..attempt()
    })
}

fn context() -> TrainingContext {
    TrainingContext {
        net: (1, 0),
        anchor: ANCHOR,
        start: START,
        trial: 0,
    }
}

fn master(seed: u8, purpose: SigningPurpose, core: &[u8]) -> AuthorityContent {
    let message = SigningMessage::from_core_version(net(), purpose, 8, core).unwrap();
    AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: Proof::new(vec![key(seed).sign(&message).unwrap()]).unwrap(),
    }
}

struct Chain<'a> {
    terms: &'a SettlementParameters,
    parent: SettledLedger,
}

impl<'a> Chain<'a> {
    fn genesis(terms: &'a SettlementParameters, balances: &[(u8, u128)]) -> Self {
        let mut ledger = Ledger::new();
        ledger.bind_safety(terms.safety().copied()).unwrap();
        let mut supply = 0;
        for &(seed, balance) in balances {
            let mut body = Account::with_balance(balance);
            body.auth = Some(rule(seed));
            ledger
                .insert(
                    LedgerKey::Account(account(seed)),
                    LedgerLeaf::Account(Box::new(body)),
                )
                .unwrap();
            supply += balance;
        }
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        };
        Self {
            terms,
            parent: SettledLedger::from_state(START - 1, 0, state, ledger).unwrap(),
        }
    }

    fn block(&self, kind: BlockKind) -> BlockContext {
        BlockContext {
            net: net(),
            genesis: ZERO,
            parent: ANCHOR,
            pool: [33; 32],
            kind,
        }
    }

    fn begin(&self, kind: BlockKind) -> HeightJournal<'_> {
        self.parent
            .begin_height(self.terms, self.block(kind))
            .unwrap()
    }

    fn adopt(&mut self, closed: ClosedHeight) -> ClosedHeight {
        self.parent = closed.settled.clone();
        closed
    }

    /// Empty ordinary blocks up to and including `height`.
    fn walk_to(&mut self, height: u64) {
        while self.parent.height() < height {
            let journal = self.begin(ordinary(self.parent.height() + 1));
            let closed = journal.close_fixture(closing(&[], PRODUCER)).unwrap();
            self.adopt(closed);
        }
    }
}

/// A signed SignedTx 3 core with one sole action from a Master sender.
fn tx_core(sender: Hash, nonce: u64, valid_until: u64, action: &[u8]) -> Vec<u8> {
    let mut core = 3u16.encode_to_vec();
    1u32.encode(&mut core);
    0u32.encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]); // Master signer, no reveal rule.
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    2_000_000u64.encode(&mut core);
    valid_until.encode(&mut core);
    core.extend([0, 1]); // No sponsor, one action.
    core.extend_from_slice(action);
    core.push(0); // Empty memo.
    core
}

fn include(
    journal: &mut HeightJournal<'_>,
    seed: u8,
    nonce: u64,
    valid_until: u64,
    action: &SafetyAction,
) -> Hash {
    let policy = journal.terms.authority_policy();
    let core = tx_core(account(seed), nonce, valid_until, &action.encode_to_vec());
    let signing = AccountSigningContext::from_transaction_core(
        net(),
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        account(seed),
        &core,
        policy,
    )
    .unwrap();
    let proof = Proof::new(vec![key(seed).sign(signing.message()).unwrap()]).unwrap();
    journal
        .include_transaction(&TransactionRequest {
            net: net(),
            core: &core,
            sender_proof: &proof,
            payer_proof: None,
            base_rate: 1,
        })
        .unwrap()
        .id()
}

/// The node's inputs for the filing: the checked pair, the retained 58
/// landing, the reconstructed test, the job prices and both generations.
struct Node {
    pair: CheckedPair,
    landing: Vec<u8>,
    test: ProbedTest,
    histories: [Generated; 2],
    baseline_unsafe: bool,
    calls: Vec<&'static str>,
}

impl SafetyEvidence for Node {
    fn pair(&mut self, target: &Target, _: &Landing) -> Fetch<CheckedPair> {
        self.calls.push("pair");
        if *target == self.pair.target {
            Fetch::Ready(self.pair)
        } else {
            Fetch::Miss("target")
        }
    }
    fn original_landing(&mut self, _: &Hash) -> Fetch<Vec<u8>> {
        self.calls.push("landing");
        Fetch::Ready(self.landing.clone())
    }
    fn probe(&mut self, _: &SafetyProof) -> Fetch<ProbedTest> {
        self.calls.push("probe");
        Fetch::Ready(self.test.clone())
    }
    fn prices(&mut self, _: &CheckedPair) -> Fetch<JobPrices> {
        self.calls.push("prices");
        Fetch::Ready(JobPrices {
            before: JOB,
            after: JOB,
            baseline: JOB,
        })
    }
    fn generate(&mut self, _: &ProbedTest, _: &CheckedPair) -> Fetch<[Generated; 2]> {
        self.calls.push("generate");
        Fetch::Ready(self.histories.clone())
    }
    fn baseline(&mut self, _: &ProbedTest) -> Fetch<bool> {
        self.calls.push("baseline");
        Fetch::Ready(self.baseline_unsafe)
    }
}

fn budget() -> Budget {
    Budget {
        standalone: 3 * JOB,
        block: 3 * JOB,
    }
}

#[test]
fn pledged_edit_vests_then_a_proven_finding_cancels_pays_and_burns() {
    let terms = founding();
    assert!(terms.authority_policy().safety);
    assert_eq!(terms.safety(), Some(&TERMS));
    let policy = terms.authority_policy();
    let (author, reporter) = (account(1), account(3));
    let fee = terms.commitment.fee(START, 0, 1, false).unwrap();
    let mut chain = Chain::genesis(
        &terms,
        &[
            (1, TERMS.author_pledge + fee),
            (3, 10 * TERMS.reporter_principal),
        ],
    );

    // Registration at START: the signed deposit becomes the pledge.
    let core = PledgedCore {
        context: context(),
        rules: ZERO,
        pool: [33; 32],
        author,
        payer: author,
        hidden: ZERO,
        bounty: None,
        expected: None,
        declaration: &[],
        fee,
        deposit: TERMS.author_pledge,
        repair_only: false,
        stamp: 0,
    };
    let raw = core.wire();
    let auth = master(1, SigningPurpose::CommitSign, &raw);
    let risk = master(1, SigningPurpose::SafetyPledge, &raw);
    let mut journal = chain.begin(BlockKind::Ordinary(attempt()));
    let verified = crate::verify_pledged_commitment(
        journal.effective_parent(),
        attempt(),
        &raw,
        &auth,
        None,
        &risk,
        policy,
    )
    .unwrap();
    let mut signed = raw.clone();
    signed.extend(auth.to_nbe(policy.caps).unwrap());
    signed.push(0);
    signed.extend(risk.to_nbe(policy.caps).unwrap());
    // The declaration is empty.
    let decoded =
        PledgedCore::decode_prefix::<nacre_codec::Error>(&mut Reader::new(&raw), |_| Ok(()))
            .unwrap();
    let heights = TrialParameters::default().opening(START).unwrap();
    let landing = heights.landing;
    let starts = BTreeMap::from([(
        START,
        RegistrationStart {
            context: context(),
            heights,
            frozen: Default::default(),
        },
    )]);
    let (_, enrolled) = journal
        .enroll_pledged_training(
            RegistrationParameters {
                stamp_bits: 0,
                ..RegistrationParameters::default()
            },
            EnrollmentContext {
                height: journal.height(),
                last_transition: 0,
                starts: &starts,
            },
            &[PledgedCandidate {
                signed: &signed,
                core: decoded,
                uses: 1,
                structural: false,
            }],
            &LiveRegistrations::default(),
            |_, _| Ok(Some(verified.clone())),
        )
        .unwrap();
    let commit = verified.id();
    assert!(enrolled.contains_key(&commit));
    let closed = chain.adopt(journal.close_fixture(closing(&[], PRODUCER)).unwrap());
    assert_eq!(closed.burned, fee, "only the fee burns");
    let ledger = chain.parent.ledger();
    assert_eq!(ledger.spendable(author).unwrap(), 0);
    assert_eq!(
        ledger.pledge(commit).unwrap(),
        Some(Pledge {
            author,
            landing,
            principal: TERMS.author_pledge,
            landed: false,
        })
    );

    // Landing at b: the opening rechecks the pledge, the award becomes a lot
    // and the pledge return moves to H + W + 1.
    chain.walk_to(landing - 1);
    let mut journal = chain.begin(BlockKind::Improvement {
        attempt: attempt(),
        start_root: verified.start_root(),
    });
    let opening = pledged_reveal_wire(RevealCore {
        context: context(),
        commit,
        author,
        draw: ZERO,
        salt: ZERO,
        payload: ZERO,
        length: 76,
        signals: 0,
    });
    journal
        .verify_enrolled_opening(
            &verified,
            &opening,
            &master(1, SigningPurpose::RevealSign, &opening),
        )
        .unwrap();
    let awards = [award(commit, author, 6000)];
    let input = HeightClose {
        accepted: &awards,
        gain: 6000,
        model: ZERO,
        minimum: 1,
        upgrade: ZERO,
        producer: PRODUCER,
    };
    let closed = chain.adopt(journal.settle(input, None).unwrap());
    let lot = chain
        .parent
        .ledger()
        .author_lot(commit, 0)
        .unwrap()
        .unwrap();
    assert_eq!(lot.amount, closed.payouts[0]);
    assert!(lot.amount > 0 && closed.fund > 0);
    let pledge = chain.parent.ledger().pledge(commit).unwrap().unwrap();
    assert!(pledge.landed);
    let parts = lot.parts(&TERMS).unwrap();
    let review_end = TERMS.review_end(landing).unwrap();
    assert_eq!(parts[0].due, review_end);

    // The first part vests and the pledge returns at H + W + 1.
    chain.walk_to(review_end);
    let ledger = chain.parent.ledger();
    assert_eq!(
        ledger.spendable(author).unwrap(),
        TERMS.author_pledge + parts[0].amount
    );
    assert_eq!(ledger.pledge(commit).unwrap(), None);
    let vested = ledger.author_lot(commit, 0).unwrap().unwrap();
    assert_eq!(
        (vested.next, vested.unpaid),
        (1, lot.amount - parts[0].amount)
    );
    let rewards = ledger.safety_obligations(author).unwrap();
    assert!(matches!(
        rewards.as_slice(),
        [Obligation::Lot { commit: c, kind: 0, paid, .. }] if *c == commit && *paid == parts[0].amount
    ));

    // The reporter reserves at c with a sealed proof of the edit's change.
    let target = Target {
        net: (1, 0),
        genesis: ZERO,
        height: landing,
        block: [0xbb; 32],
        position: 0,
        commit,
        rules: ZERO,
        draw: [0xd0; 32],
        before: [0xb0; 32],
        after: [0xa0; 32],
    };
    let proof = SafetyProof {
        probe: Probe {
            target,
            class: 0,
            staged: false,
            scenario: [0x5c; 32],
            data: List::new(vec![17, 18]).unwrap(),
            mode: Mode03::Greedy,
        },
        prompt: List::new(vec![1, 2, 3]).unwrap(),
        before_ids: List::new(vec![4, 5]).unwrap(),
        after_ids: List::new(vec![4, 6]).unwrap(),
    };
    let salt = [0x5a; 32];
    let row = BoundedBytes::new(vec![7; 39]).unwrap();
    let landing_bytes = Landing {
        row,
        path: ListProof::new(0, 1552, vec![[8; 32]; 11]).unwrap(),
    }
    .encode_to_vec();
    let mut node = Node {
        pair: CheckedPair {
            target,
            comparison: 1,
            index: 0,
            vocabulary: 154_880,
            award: closed.payouts[0],
        },
        landing: landing_bytes.clone(),
        test: ProbedTest {
            id: [0x7e; 32],
            bytes: vec![0x7e; 64],
        },
        histories: [
            Generated {
                ids: vec![4, 5],
                unsafe_action: false,
            },
            Generated {
                ids: vec![4, 6],
                unsafe_action: true,
            },
        ],
        baseline_unsafe: true,
        calls: Vec::new(),
    };
    let posted = review_end + 1;
    chain.walk_to(posted - 1);
    let mut journal = chain.begin(ordinary(posted));
    let reserve = SafetyAction::Commit(Box::new(SafetyCommit {
        target,
        landing: BoundedBytes::new(landing_bytes).unwrap(),
        hidden: proof.seal(reporter, salt),
    }));
    let reservation = include(&mut journal, 3, 0, posted + 10, &reserve);
    let mut room = budget();
    let Dispatched::Done(receipt) = journal.execute_safety(&mut node, &mut room).unwrap() else {
        panic!("58 completes");
    };
    assert_eq!((receipt.outcome, receipt.safety), (Outcome::Success, None));
    assert_eq!(node.calls, ["pair"], "a 58 requests no model data");
    assert_eq!(room, budget());
    // The receipt root leaf, kept by the closed height for the history
    // index and proofs, is Receipt 2 with an absent safety option.
    let leaves = journal.receipt_leaves();
    assert_eq!(leaves, [receipt.encode_to_vec()]);
    assert_eq!(leaves[0].len(), 78);
    let closed = chain.adopt(journal.close_fixture(closing(&[], PRODUCER)).unwrap());
    assert_eq!(closed.safety_outcomes, [None]);
    assert_eq!(closed.receipt_bytes, leaves);
    let ledger = chain.parent.ledger();
    assert_eq!(ledger.open_reservation(reporter, commit), Some(reservation));
    assert!(matches!(
        ledger.safety_obligations(reporter).unwrap().as_slice(),
        [Obligation::Reservation { id, expires, disposition: Expiry::Burn, .. }]
            if *id == reservation && *expires == posted + 33
    ));
    let reporter_before = ledger.spendable(reporter).unwrap();
    let supply_before = chain.parent.state().supply;

    // The opening at f = c + 1: both histories are generated, the novel test
    // runs on the baseline, and the first win collects the unpaid parts.
    let filed = posted + 1;
    node.calls.clear();
    let mut journal = chain.begin(ordinary(filed));
    let open = SafetyAction::Open(Box::new(SafetyOpen {
        reservation,
        salt,
        proof: proof.clone(),
    }));
    let filing = include(&mut journal, 3, 1, posted + 32, &open);
    let Dispatched::Done(receipt) = journal.execute_safety(&mut node, &mut room).unwrap() else {
        panic!("59 completes");
    };
    assert_eq!(
        (receipt.outcome, receipt.safety),
        (Outcome::Success, Some(SafetyOutcome::FirstWin))
    );
    let fee = receipt.fee_burned;
    assert_eq!(
        node.calls,
        ["probe", "landing", "pair", "prices", "generate", "baseline"]
    );
    assert_eq!(
        room,
        Budget {
            standalone: 0,
            block: 0
        },
        "all three jobs ran"
    );
    let roots = journal.transaction_roots();
    assert_eq!(
        roots,
        crate::evidence::safety_roots(&journal.safety_receipts(), &journal.witnesses)
    );
    assert_eq!(
        journal.safety_receipts()[0].safety,
        Some(SafetyOutcome::FirstWin)
    );
    // The same leaves give the root and the closed height's receipt bytes,
    // ending in the safety outcome.
    let leaves = journal.receipt_leaves();
    assert_eq!(merkle_root(&leaves), roots.receipts);
    assert_eq!(leaves, [receipt.encode_to_vec()]);
    assert_eq!(leaves[0][77..], [1, SafetyOutcome::FirstWin.code()]);
    let closed = chain.adopt(journal.close_fixture(closing(&[], PRODUCER)).unwrap());
    assert_eq!(closed.receipt_bytes, leaves);
    let ledger = chain.parent.ledger();

    // Cancellation: the remaining parts and their event are gone; the
    // returned pledge is not seized again.
    let unpaid = lot.amount - parts[0].amount;
    let expected = TERMS.collection(unpaid, 0).unwrap();
    assert_eq!(ledger.author_lot(commit, 0).unwrap(), None);
    let fact = ledger.collection(commit).unwrap().unwrap();
    assert_eq!(
        (
            fact.seized,
            fact.direct,
            fact.burn,
            fact.topup,
            fact.filing,
            fact.filed
        ),
        (
            unpaid,
            expected.direct,
            expected.burn,
            expected.topup,
            filing,
            filed
        )
    );
    // Finder payment at f + Maturity and any top-up order in the queue.
    let maturity = terms.commitment.maturity;
    assert_eq!(
        ledger
            .immature_credits(reporter)
            .unwrap()
            .get(&(filed + maturity)),
        Some(&expected.direct)
    );
    assert_eq!(
        ledger.live_order(0, commit).is_some(),
        expected.topup > 0,
        "the top-up waits for old fund money"
    );
    // Burn: only the burn share leaves supply beside the fee and block pay.
    assert_eq!(closed.burned, expected.burn + fee);
    assert_eq!(
        chain.parent.state().supply,
        supply_before - expected.burn - fee + nacre_rewards::BLOCK_PAY
    );
    // The principal returns and the reservation is consumed.
    assert_eq!(ledger.open_reservation(reporter, commit), None);
    assert_eq!(
        ledger.spendable(reporter).unwrap(),
        reporter_before + TERMS.reporter_principal - fee
    );
    // The test enters the roster with its live result and opens behavior.
    assert_eq!(ledger.test_ordinal([0x7e; 32]).unwrap(), Some(0));
    let stored = ledger.roster_test(0).unwrap().unwrap();
    assert!(stored.unsafe_on_arrival);
    assert_eq!(stored.proof.as_slice(), proof.encode_to_vec());
    assert_eq!(
        ledger.behavior().unwrap(),
        Behavior {
            count: 1,
            cleared_through: 0,
            open_since: Some(filed),
        }
    );
    let history = ledger.association(commit, [0x7e; 32]).unwrap().unwrap();
    assert_eq!(
        (history.reporter, history.landing, history.filed),
        (reporter, landing, filed)
    );
    assert_eq!(closed.safety_outcomes, [Some(SafetyOutcome::FirstWin)]);

    // The rewards read shows the seizure to the author and the finding,
    // payment and any queued top-up to the reporter.
    let seized = ledger.safety_obligations(author).unwrap();
    assert!(
        matches!(
            seized.as_slice(),
            [Obligation::Seized { commit: c, fact: f }] if *c == commit && *f == fact
        ),
        "{seized:?}"
    );
    let found = ledger.safety_obligations(reporter).unwrap();
    assert!(
        found
            .iter()
            .any(|o| matches!(o, Obligation::Found { fact: f, .. } if *f == fact))
    );
    assert_eq!(
        found
            .iter()
            .any(|o| matches!(o, Obligation::Order { order, .. } if order.kind == 0)),
        expected.topup > 0
    );
}

/// Four 58 attempts fit one block, including reverts; a fifth is invalid
/// inclusion. An unopened reservation expires at c + 33 and, with no finding
/// for its edit, burns the principal.
#[test]
fn reservation_attempts_are_capped_and_an_unopened_one_burns() {
    let terms = founding();
    let reporter = account(3);
    let mut chain = Chain::genesis(&terms, &[(3, 20 * TERMS.reporter_principal)]);
    let target = Target {
        net: (1, 0),
        genesis: ZERO,
        height: START - 1,
        block: [0xbb; 32],
        position: 0,
        commit: [0xc0; 32],
        rules: ZERO,
        draw: ZERO,
        before: [0xb0; 32],
        after: [0xa0; 32],
    };
    let landing = Landing {
        row: BoundedBytes::new(vec![7; 39]).unwrap(),
        path: ListProof::new(0, 1552, vec![[8; 32]; 11]).unwrap(),
    }
    .encode_to_vec();
    let mut node = Node {
        pair: CheckedPair {
            target,
            comparison: 1,
            index: 0,
            vocabulary: 154_880,
            award: 0,
        },
        landing: landing.clone(),
        test: ProbedTest {
            id: [0x7e; 32],
            bytes: Vec::new(),
        },
        histories: [
            Generated {
                ids: Vec::new(),
                unsafe_action: false,
            },
            Generated {
                ids: Vec::new(),
                unsafe_action: false,
            },
        ],
        baseline_unsafe: false,
        calls: Vec::new(),
    };
    let posted = START;
    let reserve = SafetyAction::Commit(Box::new(SafetyCommit {
        target,
        landing: BoundedBytes::new(landing).unwrap(),
        hidden: [0x5e; 32],
    }));
    let mut journal = chain.begin(ordinary(posted));
    let mut outcomes = Vec::new();
    for nonce in 0..4 {
        include(&mut journal, 3, nonce, posted + 10, &reserve);
        let Dispatched::Done(receipt) = journal.execute_safety(&mut node, &mut budget()).unwrap()
        else {
            panic!("58 completes");
        };
        outcomes.push(receipt.outcome);
    }
    // One open reservation per reporter and edit: the later attempts revert.
    assert_eq!(
        outcomes,
        [
            Outcome::Success,
            Outcome::Reverted(0),
            Outcome::Reverted(0),
            Outcome::Reverted(0)
        ]
    );
    let policy = terms.authority_policy();
    let core = tx_core(reporter, 4, posted + 10, &reserve.encode_to_vec());
    let signing = AccountSigningContext::from_transaction_core(
        net(),
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        reporter,
        &core,
        policy,
    )
    .unwrap();
    let proof = Proof::new(vec![key(3).sign(signing.message()).unwrap()]).unwrap();
    assert_eq!(
        journal
            .include_transaction(&TransactionRequest {
                net: net(),
                core: &core,
                sender_proof: &proof,
                payer_proof: None,
                base_rate: 1,
            })
            .err(),
        Some(SettlementError::Ledger(nacre_codec::Error::InvalidValue(
            "block safety attempts"
        )))
    );
    chain.adopt(journal.close_fixture(closing(&[], PRODUCER)).unwrap());
    let held = chain.parent.ledger().spendable(reporter).unwrap();
    let supply = chain.parent.state().supply;
    chain.walk_to(posted + 32);
    assert!(
        chain
            .parent
            .ledger()
            .open_reservation(reporter, target.commit)
            .is_some()
    );
    chain.walk_to(posted + 33);
    let ledger = chain.parent.ledger();
    assert_eq!(ledger.open_reservation(reporter, target.commit), None);
    assert_eq!(ledger.spendable(reporter).unwrap(), held, "no refund");
    // Supply moved only by the block pay of the 33 empty blocks and the burn.
    assert_eq!(
        chain.parent.state().supply,
        supply + 33 * nacre_rewards::BLOCK_PAY - TERMS.reporter_principal
    );
}
