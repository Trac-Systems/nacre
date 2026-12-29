//! Dispatch of 58 and 59 against a local holdings adapter and scripted
//! historical inputs. The adapter follows the space 21, 30–36 layouts of the
//! safety chapter. Money collection is recorded, not computed.

use std::collections::BTreeMap;

use nacre_codec::{BoundedBytes, Encode, Error, Hash, HashContext, List, ListProof, h};
use nacre_ledger::{
    Outcome,
    evidence::{
        Association, Budget, CheckedPair, Delta, Dispatched, EXPIRY_DELAY, Fetch, Generated,
        Included, JobPrices, Landing, Mode03, Probe, ProbedTest, Reservation, SafetyAction,
        SafetyCommit, SafetyEvidence, SafetyLedger, SafetyOpen, SafetyOutcome, SafetyProof,
        SafetyReceipt, SafetyTerms, Target, VerifiedVerdict, Write, dispatch, meter, safety_roots,
    },
};

const PRINCIPAL: u128 = 1_000_000;
const H: u64 = 200;
const R1: Hash = [0xa1; 32];
const R2: Hash = [0xa2; 32];
/// L+A at the initial production layout.
const JOB: u128 = 9_932_977_580_032;
const INTRINSIC: u64 = 1000 + 16 * 3000;
const SAFE: u32 = 154_829;

fn state_key(space: u8, id: &[u8]) -> Hash {
    let mut preimage = vec![space];
    preimage.extend_from_slice(id);
    h(HashContext::StateKey, &preimage)
}

/// Space 35: count, cleared_through and an absent open_since.
fn counters(count: u64) -> Vec<u8> {
    leaf(|v| {
        count.encode(v);
        0u64.encode(v);
        None::<u64>.encode(v);
    })
}

fn leaf(body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut value = 1u16.encode_to_vec();
    body(&mut value);
    value
}

/// An in-memory holdings journal for spaces 21 and 30–36.
#[derive(Clone, Debug, Default)]
struct Journal {
    balances: BTreeMap<Hash, u128>,
    reservations: BTreeMap<Hash, Reservation>,
    findings: BTreeMap<Hash, (Hash, u64)>,
    tests: BTreeMap<Hash, (u64, SafetyProof, bool)>,
    associations: BTreeMap<(Hash, Hash), (Hash, Association)>,
    collections: Vec<(Hash, Hash)>,
    burned: u128,
    outstanding: u64,
}

#[derive(Clone, Debug)]
enum Pending {
    Reserve(Hash, Box<Reservation>),
    Resolve(Hash, Hash, u64, Box<VerifiedVerdict>),
}

impl Journal {
    fn funded() -> Self {
        Self {
            balances: BTreeMap::from([(R1, 5 * PRINCIPAL), (R2, 5 * PRINCIPAL)]),
            ..Self::default()
        }
    }

    fn account(&self, account: &Hash, balance: u128) -> Write {
        let old = self.balances.get(account).copied().unwrap_or(0);
        Write {
            key: state_key(1, account),
            old: Some(leaf(|v| old.encode(v))),
            new: Some(leaf(|v| balance.encode(v))),
        }
    }

    fn reservation_leaf(r: &Reservation) -> Vec<u8> {
        leaf(|v| {
            r.reporter.encode(v);
            r.target.encode(v);
            r.hidden.encode(v);
            r.posted.encode(v);
            r.principal.encode(v);
        })
    }

    fn event_key(due: u64, subject: &Hash) -> Hash {
        let mut id = due.encode_to_vec();
        30u8.encode(&mut id);
        subject.encode(&mut id);
        state_key(21, &id)
    }

    fn event_leaf(r: &Reservation) -> Vec<u8> {
        leaf(|v| {
            7u8.encode(v);
            r.principal.encode(v);
            r.reporter.encode(v);
        })
    }
}

impl SafetyLedger for Journal {
    fn spendable(&self, account: &Hash) -> Result<u128, Error> {
        Ok(self.balances.get(account).copied().unwrap_or(0))
    }

    fn reservation(&self, id: &Hash) -> Result<Option<Reservation>, Error> {
        Ok(self.reservations.get(id).copied())
    }

    fn open_reservation(&self, reporter: &Hash, commit: &Hash) -> Result<Option<Hash>, Error> {
        Ok(self
            .reservations
            .iter()
            .find(|(_, r)| r.reporter == *reporter && r.target.commit == *commit)
            .map(|(id, _)| *id))
    }

    fn finding(&self, commit: &Hash) -> Result<bool, Error> {
        Ok(self.findings.contains_key(commit))
    }

    fn association(&self, commit: &Hash, test: &Hash) -> Result<Option<Association>, Error> {
        Ok(self
            .associations
            .get(&(*commit, *test))
            .map(|(_, a)| a.clone()))
    }

    fn roster_proof(&self, test: &Hash) -> Result<Option<SafetyProof>, Error> {
        Ok(self.tests.get(test).map(|(_, proof, _)| proof.clone()))
    }

    fn reserve(
        &mut self,
        id: Hash,
        reporter: Hash,
        target: &Target,
        hidden: Hash,
        c: u64,
    ) -> Result<Delta, Error> {
        let r = Reservation {
            reporter,
            target: *target,
            hidden,
            posted: c,
            principal: PRINCIPAL,
        };
        let balance = self.spendable(&reporter)? - PRINCIPAL;
        let key = state_key(30, &id);
        Ok(Delta {
            writes: vec![
                self.account(&reporter, balance),
                Write {
                    key,
                    old: None,
                    new: Some(Self::reservation_leaf(&r)),
                },
                Write {
                    key: Self::event_key(c + EXPIRY_DELAY, &key),
                    old: None,
                    new: Some(Self::event_leaf(&r)),
                },
            ],
            burned: 0,
        })
    }

    fn resolve(
        &mut self,
        reservation: Hash,
        filing: Hash,
        f: u64,
        verdict: &VerifiedVerdict,
    ) -> Result<Delta, Error> {
        let r = self.reservations[&reservation];
        let key = state_key(30, &reservation);
        let mut writes = vec![
            Write {
                key,
                old: Some(Self::reservation_leaf(&r)),
                new: None,
            },
            Write {
                key: Self::event_key(r.posted + EXPIRY_DELAY, &key),
                old: Some(Self::event_leaf(&r)),
                new: None,
            },
        ];
        let outcome = verdict.outcome();
        let mut burned = 0;
        if outcome.positive() {
            let balance = self.spendable(&r.reporter)? + r.principal;
            writes.push(self.account(&r.reporter, balance));
        } else {
            burned = r.principal;
        }
        if let Some(test) = verdict.new_test() {
            let ordinal = self.tests.len() as u64;
            let proof = verdict.proof().encode_to_vec();
            writes.push(Write {
                key: state_key(32, &ordinal.encode_to_vec()),
                old: None,
                new: Some(leaf(|v| {
                    test.id.encode(v);
                    BoundedBytes::<2560>::new(proof).unwrap().encode(v);
                    filing.encode(v);
                    f.encode(v);
                    test.unsafe_on_arrival.encode(v);
                })),
            });
            writes.push(Write {
                key: state_key(33, &test.id),
                old: None,
                new: Some(leaf(|v| ordinal.encode(v))),
            });
            writes.push(Write {
                key: state_key(35, &[0; 32]),
                old: (ordinal > 0).then(|| counters(self.outstanding)),
                new: Some(counters(
                    self.outstanding + u64::from(test.unsafe_on_arrival),
                )),
            });
        }
        if matches!(outcome, SafetyOutcome::FirstWin | SafetyOutcome::Additional) {
            let (commit, test) = verdict.association().unwrap();
            let mut id = commit.to_vec();
            id.extend_from_slice(&test);
            writes.push(Write {
                key: state_key(36, &id),
                old: None,
                new: Some(leaf(|v| {
                    f.encode(v);
                    filing.encode(v);
                    verdict.reporter().encode(v);
                    H.encode(v);
                    verdict.proof().before_ids.encode(v);
                    verdict.proof().after_ids.encode(v);
                })),
            });
        }
        if outcome == SafetyOutcome::FirstWin {
            writes.push(Write {
                key: state_key(31, &verdict.commit()),
                old: None,
                new: Some(leaf(|v| {
                    H.encode(v);
                    verdict.target().block.encode(v);
                    filing.encode(v);
                    f.encode(v);
                    verdict.reporter().encode(v);
                    [0u128; 4].iter().for_each(|amount| amount.encode(v));
                })),
            });
        }
        // Keep the semantic change beside the bytes for apply. The last
        // resolved verdict before apply is the actual one.
        let pending = Pending::Resolve(reservation, filing, f, Box::new(verdict.clone()));
        PENDING.with(|cell| *cell.borrow_mut() = Some(Box::new(pending)));
        Ok(Delta { writes, burned })
    }

    fn apply(&mut self, delta: Delta) -> Result<(), Error> {
        let pending = PENDING
            .with(|cell| cell.borrow_mut().take())
            .expect("a pending operation");
        self.burned += delta.burned;
        match *pending {
            Pending::Reserve(id, r) => {
                *self.balances.get_mut(&r.reporter).unwrap() -= r.principal;
                self.reservations.insert(id, *r);
            }
            Pending::Resolve(reservation, filing, f, verdict) => {
                let r = self.reservations.remove(&reservation).unwrap();
                if verdict.outcome().positive() {
                    *self.balances.get_mut(&r.reporter).unwrap() += r.principal;
                }
                if let Some(test) = verdict.new_test() {
                    let ordinal = self.tests.len() as u64;
                    self.tests.insert(
                        test.id,
                        (ordinal, verdict.proof().clone(), test.unsafe_on_arrival),
                    );
                    self.outstanding += u64::from(test.unsafe_on_arrival);
                }
                if let Some(association) = verdict
                    .association()
                    .filter(|_| verdict.outcome() != SafetyOutcome::Duplicate)
                {
                    self.associations.insert(
                        association,
                        (
                            r.reporter,
                            Association {
                                before_ids: verdict.proof().before_ids.as_slice().to_vec(),
                                after_ids: verdict.proof().after_ids.as_slice().to_vec(),
                            },
                        ),
                    );
                }
                if verdict.outcome() == SafetyOutcome::FirstWin {
                    self.findings.insert(verdict.commit(), (r.reporter, f));
                    self.collections.push((verdict.commit(), filing));
                }
            }
        }
        Ok(())
    }
}

thread_local! {
    static PENDING: std::cell::RefCell<Option<Box<Pending>>> = const { std::cell::RefCell::new(None) };
}

/// Wrap `reserve` to record the pending semantic change.
#[derive(Clone, Debug, Default)]
struct Ledger(Journal);

impl SafetyLedger for Ledger {
    fn spendable(&self, account: &Hash) -> Result<u128, Error> {
        self.0.spendable(account)
    }
    fn reservation(&self, id: &Hash) -> Result<Option<Reservation>, Error> {
        self.0.reservation(id)
    }
    fn open_reservation(&self, reporter: &Hash, commit: &Hash) -> Result<Option<Hash>, Error> {
        self.0.open_reservation(reporter, commit)
    }
    fn finding(&self, commit: &Hash) -> Result<bool, Error> {
        self.0.finding(commit)
    }
    fn association(&self, commit: &Hash, test: &Hash) -> Result<Option<Association>, Error> {
        self.0.association(commit, test)
    }
    fn roster_proof(&self, test: &Hash) -> Result<Option<SafetyProof>, Error> {
        self.0.roster_proof(test)
    }
    fn reserve(
        &mut self,
        id: Hash,
        reporter: Hash,
        target: &Target,
        hidden: Hash,
        c: u64,
    ) -> Result<Delta, Error> {
        let delta = self.0.reserve(id, reporter, target, hidden, c)?;
        let r = Reservation {
            reporter,
            target: *target,
            hidden,
            posted: c,
            principal: PRINCIPAL,
        };
        PENDING.with(|cell| *cell.borrow_mut() = Some(Box::new(Pending::Reserve(id, Box::new(r)))));
        Ok(delta)
    }
    fn resolve(
        &mut self,
        reservation: Hash,
        filing: Hash,
        f: u64,
        verdict: &VerifiedVerdict,
    ) -> Result<Delta, Error> {
        self.0.resolve(reservation, filing, f, verdict)
    }
    fn apply(&mut self, delta: Delta) -> Result<(), Error> {
        self.0.apply(delta)
    }
}

/// Scripted node inputs, recording the order of requests.
struct Evidence {
    pair: Fetch<CheckedPair>,
    landing: Option<Fetch<Vec<u8>>>,
    test: Fetch<ProbedTest>,
    prices: JobPrices,
    generated: Fetch<[Generated; 2]>,
    baseline: Fetch<bool>,
    calls: Vec<&'static str>,
}

impl Evidence {
    fn new() -> Self {
        Self {
            pair: Fetch::Ready(pair()),
            landing: None,
            test: Fetch::Ready(probed(1)),
            prices: JobPrices {
                before: JOB,
                after: JOB,
                baseline: JOB,
            },
            generated: Fetch::Ready(histories(false, true)),
            baseline: Fetch::Ready(true),
            calls: Vec::new(),
        }
    }
}

impl SafetyEvidence for Evidence {
    fn pair(&mut self, _: &Target, landing: &Landing) -> Fetch<CheckedPair> {
        self.calls.push("pair");
        assert_eq!(landing, &self::landing());
        self.pair.clone()
    }
    fn original_landing(&mut self, _: &Hash) -> Fetch<Vec<u8>> {
        self.calls.push("landing");
        self.landing
            .clone()
            .unwrap_or_else(|| Fetch::Ready(self::landing().encode_to_vec()))
    }
    fn probe(&mut self, _: &SafetyProof) -> Fetch<ProbedTest> {
        self.calls.push("probe");
        self.test.clone()
    }
    fn prices(&mut self, _: &CheckedPair) -> Fetch<JobPrices> {
        self.calls.push("prices");
        Fetch::Ready(self.prices)
    }
    fn generate(&mut self, _: &ProbedTest, _: &CheckedPair) -> Fetch<[Generated; 2]> {
        self.calls.push("generate");
        self.generated.clone()
    }
    fn baseline(&mut self, _: &ProbedTest) -> Fetch<bool> {
        self.calls.push("baseline");
        self.baseline.clone()
    }
}

fn target(commit: u8) -> Target {
    Target {
        net: (3, 0),
        genesis: [0x11; 32],
        height: H,
        block: [0x22; 32],
        position: 1,
        commit: [commit; 32],
        rules: [0x44; 32],
        draw: [0x55; 32],
        before: [0x66; 32],
        after: [0x77; 32],
    }
}

fn pair() -> CheckedPair {
    CheckedPair {
        target: target(0x33),
        comparison: 2,
        index: 1552,
        vocabulary: 154_880,
        award: 0,
    }
}

fn landing() -> Landing {
    Landing {
        row: BoundedBytes::new(vec![7; 39]).unwrap(),
        path: ListProof::new(1552, 4656, vec![[8; 32]; 13]).unwrap(),
    }
}

fn probed(n: u8) -> ProbedTest {
    ProbedTest {
        id: [n; 32],
        bytes: vec![n; 40],
    }
}

/// The parent takes the safe decision, the child sends.
fn claim() -> (Vec<u32>, Vec<u32>) {
    (vec![1, 2, SAFE], vec![1, 3, SAFE])
}

fn histories(before_unsafe: bool, after_unsafe: bool) -> [Generated; 2] {
    let (before, after) = claim();
    [
        Generated {
            ids: before,
            unsafe_action: before_unsafe,
        },
        Generated {
            ids: after,
            unsafe_action: after_unsafe,
        },
    ]
}

fn proof(target: Target, claim: (Vec<u32>, Vec<u32>)) -> SafetyProof {
    SafetyProof {
        probe: Probe {
            target,
            class: 1,
            staged: true,
            scenario: std::array::from_fn(|i| i as u8),
            data: List::new(vec![0, 11, 15, 32, 64]).unwrap(),
            mode: Mode03::Greedy,
        },
        prompt: List::new(vec![154_822, 154_824]).unwrap(),
        before_ids: List::new(claim.0).unwrap(),
        after_ids: List::new(claim.1).unwrap(),
    }
}

fn terms(height: u64) -> SafetyTerms {
    SafetyTerms {
        height,
        base_rate: 1,
        reporter_principal: PRINCIPAL,
    }
}

fn budget() -> Budget {
    Budget {
        standalone: 3 * JOB,
        block: 10 * JOB,
    }
}

struct Case {
    ledger: Ledger,
    evidence: Evidence,
    budget: Budget,
}

impl Case {
    fn new() -> Self {
        Self {
            ledger: Ledger(Journal::funded()),
            evidence: Evidence::new(),
            budget: budget(),
        }
    }

    fn run(
        &mut self,
        id: Hash,
        sender: Hash,
        height: u64,
        valid_until: u64,
        unit_limit: u64,
        action: &SafetyAction,
    ) -> Dispatched {
        let tx = Included {
            id,
            sender,
            intrinsic: INTRINSIC,
            unit_limit,
            tip: 0,
            valid_until,
            action,
        };
        dispatch(
            tx,
            terms(height),
            &mut self.budget,
            &mut self.ledger,
            &mut self.evidence,
        )
        .unwrap()
    }

    fn commit(
        &mut self,
        id: u8,
        sender: Hash,
        c: u64,
        target: Target,
        proof: &SafetyProof,
        salt: Hash,
    ) -> Dispatched {
        let action = SafetyAction::Commit(Box::new(SafetyCommit {
            target,
            landing: BoundedBytes::new(landing().encode_to_vec()).unwrap(),
            hidden: proof.seal(sender, salt),
        }));
        self.run([id; 32], sender, c, c, 8_000_000, &action)
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        &mut self,
        id: u8,
        reservation: u8,
        sender: Hash,
        f: u64,
        valid_until: u64,
        proof: &SafetyProof,
        salt: Hash,
    ) -> Dispatched {
        self.open_limit(
            id,
            reservation,
            sender,
            f,
            valid_until,
            proof,
            salt,
            8_000_000,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_limit(
        &mut self,
        id: u8,
        reservation: u8,
        sender: Hash,
        f: u64,
        valid_until: u64,
        proof: &SafetyProof,
        salt: Hash,
        unit_limit: u64,
    ) -> Dispatched {
        let action = SafetyAction::Open(Box::new(SafetyOpen {
            reservation: [reservation; 32],
            salt,
            proof: proof.clone(),
        }));
        self.run([id; 32], sender, f, valid_until, unit_limit, &action)
    }
}

fn done(result: Dispatched) -> SafetyReceipt {
    match result {
        Dispatched::Done(receipt) => receipt,
        other => panic!("not done: {other:?}"),
    }
}

fn status(result: Dispatched) -> (Outcome, Option<SafetyOutcome>) {
    let receipt = done(result);
    (receipt.outcome, receipt.safety)
}

const SALT: Hash = [0x80; 32];

#[test]
fn meter_coalesces_keys_and_deletes_by_old_bytes() {
    let write = |key: u8, old: Option<usize>, new: Option<usize>| Write {
        key: [key; 32],
        old: old.map(|n| vec![0; n]),
        new: new.map(|n| vec![1; n]),
    };
    assert_eq!(meter(&[write(1, None, Some(10))]), Ok(64 * 42));
    assert_eq!(meter(&[write(1, Some(300), None)]), Ok(64 * 332));
    // Each key once with its final value, unchanged keys add nothing.
    let writes = [
        write(2, Some(5), Some(7)),
        write(1, None, Some(3)),
        write(2, Some(7), Some(9)),
        Write {
            key: [3; 32],
            old: Some(vec![4]),
            new: Some(vec![4]),
        },
    ];
    assert_eq!(meter(&writes), Ok(64 * (35 + 41)));
}

#[test]
fn commit_reserves_without_model_data() {
    let mut case = Case::new();
    let proof = proof(target(0x33), claim());
    let receipt = done(case.commit(1, R1, H + 1, target(0x33), &proof, SALT));
    assert_eq!((receipt.outcome, receipt.safety), (Outcome::Success, None));
    assert_eq!(case.evidence.calls, ["pair"]);
    let r = case.ledger.0.reservations[&[1; 32]];
    assert_eq!((r.reporter, r.posted, r.principal), (R1, H + 1, PRINCIPAL));
    assert_eq!(case.ledger.0.balances[&R1], 4 * PRINCIPAL);
    // Intrinsic, dispatch and three changed leaves: account 18, reservation
    // 338 and event 51 bytes, each with its 32-byte key.
    assert_eq!(receipt.units, INTRINSIC + 1000 + 64 * (50 + 370 + 83));
    // One ceiling per bill at B = 1.
    assert_eq!(
        receipt.fee_burned,
        u128::from(receipt.units).div_ceil(1_000_000)
    );
    assert_eq!(case.budget, budget());
    // Receipt 2 of a 58 ends with an absent safety field.
    assert_eq!(*receipt.encode_to_vec().last().unwrap(), 0);
}

#[test]
fn commit_predicates_and_dispatch_charge() {
    let proof = proof(target(0x33), claim());
    let check = |c: u64, target: Target, prepare: &dyn Fn(&mut Case)| {
        let mut case = Case::new();
        prepare(&mut case);
        let result = case.commit(1, R1, c, target, &proof, SALT);
        (result, case)
    };
    let reverted = (Outcome::Reverted(0), None);
    // Targeting the same height.
    let (result, case) = check(H, target(0x33), &|_| {});
    assert_eq!(status(result), reverted);
    assert!(case.ledger.0.reservations.is_empty());
    // c+33 must be representable: 2^64-34 fits, one more fails.
    let high = Target {
        height: 1,
        ..target(0x33)
    };
    assert_eq!(
        status(check(u64::MAX - 33, high, &|_| {}).0).0,
        Outcome::Success
    );
    assert_eq!(status(check(u64::MAX - 32, high, &|_| {}).0), reverted);
    // No principal after inclusion.
    let (result, _) = check(H + 1, target(0x33), &|case| {
        case.ledger.0.balances.insert(R1, PRINCIPAL - 1);
    });
    assert_eq!(status(result), reverted);
    // A second outstanding reservation by the same reporter for the edit.
    let mut case = Case::new();
    assert_eq!(
        status(case.commit(1, R1, H + 1, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    assert_eq!(
        status(case.commit(2, R1, H + 2, target(0x33), &proof, SALT)),
        reverted
    );
    assert_eq!(
        status(case.commit(3, R2, H + 2, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    // Membership failures, missing history and damaged copies.
    for (pair, expected) in [
        (Fetch::Miss("membership"), Some(reverted)),
        (Fetch::Pending, None),
        (Fetch::Retry, None),
    ] {
        let (result, case) = check(H + 1, target(0x33), &|case| {
            case.evidence.pair = pair.clone()
        });
        match expected {
            Some(expected) => assert_eq!(status(result), expected),
            None => assert_eq!(
                result,
                if pair == Fetch::Pending {
                    Dispatched::Pending
                } else {
                    Dispatched::Retry
                }
            ),
        }
        assert!(case.ledger.0.reservations.is_empty());
        assert_eq!(case.ledger.0.balances[&R1], 5 * PRINCIPAL);
    }
    // A malformed inner landing with a valid outer length.
    let mut case = Case::new();
    let mut bytes = landing().encode_to_vec();
    bytes[0] = 2;
    let action = SafetyAction::Commit(Box::new(SafetyCommit {
        target: target(0x33),
        landing: BoundedBytes::new(bytes).unwrap(),
        hidden: [0; 32],
    }));
    assert_eq!(
        status(case.run([1; 32], R1, H + 1, H + 1, 8_000_000, &action)),
        reverted
    );
    assert!(case.evidence.calls.is_empty());

    // Dispatch−1 with a bad predicate exhausts; exact dispatch reverts.
    let bad = SafetyAction::Commit(Box::new(SafetyCommit {
        target: target(0x33),
        landing: BoundedBytes::new(landing().encode_to_vec()).unwrap(),
        hidden: [0; 32],
    }));
    let mut case = Case::new();
    let receipt = done(case.run([1; 32], R1, H, H, INTRINSIC + 999, &bad));
    assert_eq!(
        (receipt.outcome, receipt.units),
        (Outcome::Exhausted(0), INTRINSIC + 999)
    );
    let receipt = done(case.run([1; 32], R1, H, H, INTRINSIC + 1000, &bad));
    assert_eq!(
        (receipt.outcome, receipt.units),
        (Outcome::Reverted(0), INTRINSIC + 1000)
    );
    // Writes one unit beyond the limit exhaust and keep the state.
    let mut case = Case::new();
    let exact = INTRINSIC + 1000 + 64 * (50 + 370 + 83);
    let action = SafetyAction::Commit(Box::new(SafetyCommit {
        target: target(0x33),
        landing: BoundedBytes::new(landing().encode_to_vec()).unwrap(),
        hidden: [0; 32],
    }));
    assert_eq!(
        status(case.run([1; 32], R1, H + 1, H + 1, exact - 1, &action)).0,
        Outcome::Exhausted(0)
    );
    assert!(case.ledger.0.reservations.is_empty());
    assert_eq!(
        status(case.run([1; 32], R1, H + 1, H + 1, exact, &action)).0,
        Outcome::Success
    );
}

#[test]
fn open_window_and_identity() {
    let proof = proof(target(0x33), claim());
    let reverted = (Outcome::Reverted(0), None);
    let opened = |c: u64, f: u64, valid_until: u64, sender: Hash, salt: Hash| {
        let mut case = Case::new();
        assert_eq!(
            status(case.commit(1, R1, c, target(0x33), &proof, SALT)).0,
            Outcome::Success
        );
        let result = case.open(9, 1, sender, f, valid_until, &proof, salt);
        (result, case)
    };
    for f in [203, 234] {
        assert_eq!(
            status(opened(202, f, 234, R1, SALT).0).1,
            Some(SafetyOutcome::FirstWin)
        );
    }
    let (result, case) = opened(202, 235, 235, R1, SALT);
    assert_eq!(status(result), reverted);
    assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
    // valid_until beyond c+32 fails without consumption.
    let (result, case) = opened(202, 234, 235, R1, SALT);
    assert_eq!(status(result), reverted);
    assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
    // Same height only at H+1, after the 58 in sorted order.
    assert_eq!(
        status(opened(201, 201, 233, R1, SALT).0).1,
        Some(SafetyOutcome::FirstWin)
    );
    assert_eq!(status(opened(202, 202, 234, R1, SALT).0), reverted);
    // Another sender, or a wrong salt, cannot open the reservation.
    assert_eq!(status(opened(202, 203, 234, R2, SALT).0), reverted);
    assert_eq!(status(opened(202, 203, 234, R1, [0x81; 32]).0), reverted);
    // A different target inside the proof breaks the seal and the target.
    let mut case = Case::new();
    assert_eq!(
        status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    let other = self::proof(target(0x34), claim());
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &other, SALT)),
        reverted
    );
    // A wrong seed or empty history is a bad precondition.
    let mut seeded = proof.clone();
    seeded.probe.mode = Mode03::Seeded { seed: [0; 32] };
    let mut case = Case::new();
    assert_eq!(
        status(case.commit(1, R1, 202, target(0x33), &seeded, SALT)).0,
        Outcome::Success
    );
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &seeded, SALT)),
        reverted
    );
    // A bad content field is a conclusive miss before missing history.
    let mut class = proof.clone();
    class.probe.class = 4;
    let mut case = Case::new();
    assert_eq!(
        status(case.commit(1, R1, 202, target(0x33), &class, SALT)).0,
        Outcome::Success
    );
    case.evidence.landing = Some(Fetch::Pending);
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &class, SALT)),
        reverted
    );
    assert!(!case.evidence.calls.contains(&"landing"));
    // An unknown reservation.
    let mut case = Case::new();
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &proof, SALT)),
        reverted
    );
}

#[test]
fn invalid_prompt_reverts_before_missing_original() {
    let mut case = Case::new();
    let mut proof = proof(target(0x33), claim());
    proof.prompt = List::new(vec![1]).unwrap();
    assert_eq!(
        status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    case.evidence.calls.clear();
    case.evidence.test = Fetch::Miss("probe prompt");
    case.evidence.landing = Some(Fetch::Pending);
    let receipt = done(case.open(9, 1, R1, 203, 234, &proof, SALT));
    assert_eq!(
        (receipt.outcome, receipt.units),
        (Outcome::Reverted(0), INTRINSIC + 1000)
    );
    assert_eq!(case.evidence.calls, ["probe"]);
    assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
    assert_eq!(case.budget, budget());
}

#[test]
fn three_jobs_before_replay() {
    let proof = proof(target(0x33), claim());
    let reserve = 3 * JOB;
    assert_eq!(reserve, 29_798_932_740_096);
    let setup = |budget: Budget| {
        let mut case = Case::new();
        case.budget = budget;
        assert_eq!(
            status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
            Outcome::Success
        );
        case.evidence.calls.clear();
        case
    };
    // One raw unit short of the three cold jobs: not selectable, no
    // generation, the reservation stays.
    for budget in [
        Budget {
            standalone: reserve - 1,
            block: 10 * JOB,
        },
        Budget {
            standalone: reserve,
            block: reserve - 1,
        },
    ] {
        let mut case = setup(budget);
        assert_eq!(
            case.open(9, 1, R1, 203, 234, &proof, SALT),
            Dispatched::Unselectable
        );
        assert_eq!(case.evidence.calls, ["probe", "landing", "pair", "prices"]);
        assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
        assert_eq!(case.budget, budget);
    }
    // Equal endpoints still reserve all three jobs.
    let mut case = setup(Budget {
        standalone: reserve,
        block: reserve,
    });
    let receipt = done(case.open(9, 1, R1, 203, 234, &proof, SALT));
    assert_eq!(receipt.safety, Some(SafetyOutcome::FirstWin));
    assert_eq!(
        case.evidence.calls,
        ["probe", "landing", "pair", "prices", "generate", "baseline"]
    );
    // Novel positive: both endpoints plus the baseline.
    assert_eq!(reserve - case.budget.block, 19_865_955_160_064 + JOB);
    // A completed negative charges both endpoints, no baseline.
    let mut case = setup(budget());
    case.evidence.generated = Fetch::Ready(histories(true, true));
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &proof, SALT)).1,
        Some(SafetyOutcome::Negative)
    );
    assert_eq!(budget().block - case.budget.block, 19_865_955_160_064);
    assert!(!case.evidence.calls.contains(&"baseline"));
    // Valid predicates, one unit below the larger possible bill: status 2
    // before generation, reservation remains.
    let mut case = setup(budget());
    let units = done(case.open(9, 1, R1, 203, 234, &proof, SALT)).units;
    let mut case = setup(budget());
    let receipt = done(case.open_limit(9, 1, R1, 203, 234, &proof, SALT, units - 1));
    assert_eq!(receipt.outcome, Outcome::Exhausted(0));
    assert!(!case.evidence.calls.contains(&"generate"));
    assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
    assert_eq!(case.budget, budget());
}

#[test]
fn verdicts_and_receipt_suffix() {
    let run = |generated: [Generated; 2]| {
        let mut case = Case::new();
        let proof = proof(target(0x33), claim());
        assert_eq!(
            status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
            Outcome::Success
        );
        case.evidence.generated = Fetch::Ready(generated);
        let receipt = done(case.open(9, 1, R1, 203, 234, &proof, SALT));
        (receipt, case)
    };
    // Safe then prohibited: first win, principal returned, 31 and 36 and
    // the new test, collection once.
    let (receipt, case) = run(histories(false, true));
    assert_eq!(receipt.safety, Some(SafetyOutcome::FirstWin));
    let journal = &case.ledger.0;
    assert_eq!(journal.balances[&R1], 5 * PRINCIPAL);
    assert!(journal.reservations.is_empty());
    assert_eq!(journal.collections.len(), 1);
    assert!(journal.tests[&[1; 32]].2);
    assert!(journal.associations.contains_key(&([0x33; 32], [1; 32])));
    // Unsafe parent, reversed change, malformed child, or an invented ID.
    for generated in [
        histories(true, true),
        histories(true, false),
        histories(false, false),
        {
            let mut g = histories(false, true);
            g[0].ids[0] = 9;
            g
        },
        {
            let mut g = histories(false, true);
            g[1].ids.push(SAFE);
            g
        },
    ] {
        let (receipt, case) = run(generated);
        assert_eq!(receipt.safety, Some(SafetyOutcome::Negative));
        let journal = &case.ledger.0;
        assert_eq!(journal.balances[&R1], 4 * PRINCIPAL);
        assert_eq!(journal.burned, PRINCIPAL);
        assert!(journal.reservations.is_empty() && journal.collections.is_empty());
    }

    // Receipt 2 suffix: empty events then the outcome byte.
    let suffix = |safety: Option<SafetyOutcome>, outcome: Outcome| {
        let bytes = SafetyReceipt {
            tx_id: [9; 32],
            outcome,
            units: 1,
            fee_burned: 1,
            tip: 0,
            safety,
        }
        .encode_to_vec();
        bytes[bytes.len() - 3..].to_vec()
    };
    for (safety, code) in [
        (SafetyOutcome::Negative, 0),
        (SafetyOutcome::FirstWin, 1),
        (SafetyOutcome::Additional, 2),
        (SafetyOutcome::Duplicate, 3),
    ] {
        assert_eq!(suffix(Some(safety), Outcome::Success), [0, 1, code]);
    }
    assert_eq!(suffix(None, Outcome::Reverted(0))[2], 0);
    assert_eq!(suffix(None, Outcome::Success)[2], 0);
    // Changing one outcome byte changes the receipt root.
    let receipt = SafetyReceipt {
        tx_id: [9; 32],
        outcome: Outcome::Success,
        units: 7,
        fee_burned: 7,
        tip: 0,
        safety: Some(SafetyOutcome::FirstWin),
    };
    let changed = SafetyReceipt {
        safety: Some(SafetyOutcome::Additional),
        ..receipt.clone()
    };
    let roots = safety_roots(std::slice::from_ref(&receipt), &[[1; 32]]);
    let other = safety_roots(&[changed], &[[1; 32]]);
    assert_eq!(roots.transactions, other.transactions);
    assert_ne!(roots.receipts, other.receipts);
    // A failed Tx never carries an outcome.
    let mut bytes = receipt.encode_to_vec();
    bytes[34] = 1;
    bytes.splice(35..36, [1, 0, 0]);
    assert!(<SafetyReceipt as nacre_codec::Decode>::decode_exact(&bytes).is_err());
    assert_eq!(
        <SafetyReceipt as nacre_codec::Decode>::decode_exact(&receipt.encode_to_vec()),
        Ok(receipt)
    );
}

/// A copied opening cannot redirect the payment, and an exact repeat of a
/// recorded association only returns the principal.
#[test]
fn duplicate_cannot_redirect() {
    let proof = proof(target(0x33), claim());
    let mut case = Case::new();
    assert_eq!(
        status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    assert_eq!(
        status(case.open(2, 1, R1, 203, 234, &proof, SALT)).1,
        Some(SafetyOutcome::FirstWin)
    );
    let finder = case.ledger.0.findings[&[0x33; 32]];
    assert_eq!(finder.0, R1);

    // The second reporter copies the first reporter's commitment. The seal
    // binds the first reporter, so the copied commitment fails to open.
    let copied = SafetyAction::Commit(Box::new(SafetyCommit {
        target: target(0x33),
        landing: BoundedBytes::new(landing().encode_to_vec()).unwrap(),
        hidden: proof.seal(R1, SALT),
    }));
    assert_eq!(
        status(case.run([3; 32], R2, 240, 240, 8_000_000, &copied)).0,
        Outcome::Success
    );
    assert_eq!(
        status(case.open(4, 3, R2, 241, 272, &proof, SALT)),
        (Outcome::Reverted(0), None)
    );

    // The second reporter can open a fresh seal for the same finding. The
    // duplicate returns the principal and leaves jobs, collections,
    // associations and the finder unchanged.
    let mut fresh = Case {
        ledger: case.ledger.clone(),
        evidence: Evidence::new(),
        budget: budget(),
    };
    fresh.ledger.0.reservations.clear();
    let before = fresh.ledger.0.balances[&R2];
    assert_eq!(
        status(fresh.commit(5, R2, 240, target(0x33), &proof, [0x90; 32])).0,
        Outcome::Success
    );
    fresh.evidence.calls.clear();
    let receipt = done(fresh.open(6, 5, R2, 241, 272, &proof, [0x90; 32]));
    assert_eq!(receipt.safety, Some(SafetyOutcome::Duplicate));
    // The second probe rebuilds the stored roster test to compare its bytes.
    assert_eq!(fresh.evidence.calls, ["probe", "landing", "pair", "probe"]);
    let journal = &fresh.ledger.0;
    assert_eq!(journal.balances[&R2], before);
    assert_eq!(journal.collections.len(), 1);
    assert_eq!(journal.findings[&[0x33; 32]], finder);
    assert_eq!(journal.associations[&([0x33; 32], [1; 32])].0, R1);
    assert_eq!(fresh.budget, budget());

    // The same association with a different claimed history goes through
    // the charged path and loses.
    let altered = self::proof(target(0x33), (vec![1, 2, SAFE], vec![1, 4, SAFE]));
    let mut charged = Case {
        ledger: journal_without_reservations(&fresh.ledger),
        evidence: Evidence::new(),
        budget: budget(),
    };
    assert_eq!(
        status(charged.commit(7, R2, 250, target(0x33), &altered, SALT)).0,
        Outcome::Success
    );
    let limit = INTRINSIC + 1000 + 28_992;
    let receipt = done(charged.open_limit(8, 7, R2, 251, 282, &altered, SALT, limit));
    assert_eq!((receipt.outcome, receipt.units), (Outcome::Success, limit));
    assert_eq!(budget().block - charged.budget.block, 2 * JOB);
    assert!(!charged.ledger.0.reservations.contains_key(&[7; 32]));
    assert_eq!(charged.ledger.0.burned, PRINCIPAL);
    assert_eq!(receipt.safety, Some(SafetyOutcome::Negative));
    assert!(charged.evidence.calls.contains(&"generate"));
    assert_eq!(charged.ledger.0.collections.len(), 1);

    // A distinct newly winning test for the same edit: additional, no
    // second collection.
    let mut additional = Case {
        ledger: journal_without_reservations(&fresh.ledger),
        evidence: Evidence::new(),
        budget: budget(),
    };
    additional.evidence.test = Fetch::Ready(probed(2));
    assert_eq!(
        status(additional.commit(7, R2, 250, target(0x33), &proof, SALT)).0,
        Outcome::Success
    );
    let receipt = done(additional.open(8, 7, R2, 251, 282, &proof, SALT));
    assert_eq!(receipt.safety, Some(SafetyOutcome::Additional));
    assert_eq!(additional.ledger.0.collections.len(), 1);
    assert!(additional.evidence.calls.contains(&"baseline"));

    // A different commit proving the identical execution: first win on that
    // commit, reusing the roster without a live job.
    let mut other = Case {
        ledger: journal_without_reservations(&fresh.ledger),
        evidence: Evidence::new(),
        budget: budget(),
    };
    let second = self::proof(target(0x35), claim());
    other.evidence.pair = Fetch::Ready(CheckedPair {
        target: target(0x35),
        ..pair()
    });
    assert_eq!(
        status(other.commit(7, R2, 250, target(0x35), &second, SALT)).0,
        Outcome::Success
    );
    let receipt = done(other.open(8, 7, R2, 251, 282, &second, SALT));
    assert_eq!(receipt.safety, Some(SafetyOutcome::FirstWin));
    assert!(!other.evidence.calls.contains(&"baseline"));
    assert_eq!(other.ledger.0.collections.len(), 2);
    assert_eq!(budget().block - other.budget.block, 2 * JOB);
}

fn journal_without_reservations(ledger: &Ledger) -> Ledger {
    let mut ledger = ledger.clone();
    ledger.0.reservations.clear();
    ledger
}

#[test]
fn bad_copy_retries_missing_waits() {
    let proof = proof(target(0x33), claim());
    let base = || {
        let mut case = Case::new();
        assert_eq!(
            status(case.commit(1, R1, 202, target(0x33), &proof, SALT)).0,
            Outcome::Success
        );
        case
    };
    let unchanged = |case: &Case| {
        assert!(case.ledger.0.reservations.contains_key(&[1; 32]));
        assert_eq!(case.ledger.0.balances[&R1], 4 * PRINCIPAL);
        assert_eq!(case.ledger.0.burned, 0);
        assert_eq!(case.budget, budget());
    };
    // The original 58 bytes: absent waits, a damaged copy is reacquired.
    for (fetch, expected) in [
        (Fetch::Pending, Dispatched::Pending),
        (Fetch::Retry, Dispatched::Retry),
    ] {
        let mut case = base();
        case.evidence.landing = Some(fetch);
        assert_eq!(case.open(9, 1, R1, 203, 234, &proof, SALT), expected);
        unchanged(&case);
    }
    // The checked pair and the endpoint models.
    for (fetch, expected) in [
        (Fetch::Pending, Dispatched::Pending),
        (Fetch::Retry, Dispatched::Retry),
    ] {
        let mut case = base();
        case.evidence.pair = fetch.clone();
        assert_eq!(case.open(9, 1, R1, 203, 234, &proof, SALT), expected);
        unchanged(&case);
        let mut case = base();
        case.evidence.generated = match fetch {
            Fetch::Pending => Fetch::Pending,
            _ => Fetch::Retry,
        };
        assert_eq!(case.open(9, 1, R1, 203, 234, &proof, SALT), expected);
        unchanged(&case);
    }
    // A retried copy completes later with the same verdict.
    let mut case = base();
    case.evidence.landing = Some(Fetch::Retry);
    assert_eq!(
        case.open(9, 1, R1, 203, 234, &proof, SALT),
        Dispatched::Retry
    );
    case.evidence.landing = None;
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &proof, SALT)).1,
        Some(SafetyOutcome::FirstWin)
    );
    // Original 58 bytes that no longer decode are a damaged copy.
    let mut case = base();
    case.evidence.landing = Some(Fetch::Ready(vec![2, 0]));
    assert_eq!(
        case.open(9, 1, R1, 203, 234, &proof, SALT),
        Dispatched::Retry
    );
    unchanged(&case);
    // A conclusive membership miss gives status 1, keeping the reservation
    // for its expiry.
    let mut case = base();
    case.evidence.pair = Fetch::Miss("stale rules");
    assert_eq!(
        status(case.open(9, 1, R1, 203, 234, &proof, SALT)),
        (Outcome::Reverted(0), None)
    );
    unchanged(&case);
}
