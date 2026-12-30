//! Founding money vectors: parameters, holdings and their exact bytes,
//! split and lots, pledges, collection, the fund queue, close roles and
//! supply reconciliation.
use nacre_codec::{BoundedBytes, BoundedString, Encode, List};
use nacre_rewards::SafetyTerms;
use nacre_rules::{FOUNDING_ADDITIONS, ParameterRow, ParameterTable, SafetyMoney};
use std::collections::BTreeMap;

use super::vesting::{Walk, encode_rows, founding_table, founding_terms, immature};
use super::*;
use crate::{
    AuthorLot, Behavior, Clearing, ClearingInput, CollectionFact, CoverageTest, DueEvent, History,
    Order, Pledge, Queue, Reservation, SafetyOutcome, SafetyTarget, VerifiedVerdict,
};

const C: Hash = [0x11; 32];
const A: Hash = [0x22; 32];
const B: Hash = [0x33; 32];
const D: Hash = [0x44; 32];
const E: Hash = [0x55; 32];
const REPORTER: Hash = [0x66; 32];
const PLEDGE: u128 = 4_000_000;
const PRINCIPAL: u128 = 1_000_000;
const TERMS: SafetyTerms = SafetyTerms::FOUNDING;

fn row(file: u8, name: &str, value: u128, low: u128, high: u128, unit: &str) -> ParameterRow {
    ParameterRow {
        file,
        name: BoundedString::new(name.to_owned()).unwrap(),
        value,
        low,
        high,
        unit: BoundedString::new(unit.to_owned()).unwrap(),
    }
}

fn read(bytes: &[u8]) -> Result<SettlementParameters, nacre_codec::Error> {
    SettlementParameters::from_checked_table(bytes)
}

fn target(commit: Hash, landing: u64) -> SafetyTarget {
    SafetyTarget {
        network: 1,
        fork: 0,
        genesis: ZERO,
        height: landing,
        block: [0xbb; 32],
        position: 0,
        commit,
        rules: ZERO,
        draw: ZERO,
        before: ZERO,
        after: ZERO,
    }
}

/// Only the founding table selects the money profile, and settlement reads
/// its terms through the founding selector. No optional, partial, ranged or
/// version 6 money row is a profile, and there is no fallback.
#[test]
fn founding_rows_select_the_money_profile() {
    let count = Some(nacre_codec::Error::InvalidValue(
        "settlement parameter count",
    ));
    let founding = read(&founding_table(&TERMS)).unwrap();
    assert_eq!(founding.safety(), Some(&TERMS));
    assert_eq!(founding.require_safety(), Ok(&TERMS));
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    assert_eq!(founding_table(&TERMS), table.encode_to_vec());
    assert_eq!(founding.hash(), table.hash());
    assert_eq!(table.founding_terms().unwrap().safety(), TERMS);
    let tiny = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    assert_eq!(read(&tiny.encode_to_vec()).unwrap().safety(), Some(&TERMS));
    // The plain tables keep their exact terms and carry no profile.
    for plain in [ParameterTable::default(), ParameterTable::active()] {
        let terms = read(&plain.encode_to_vec()).unwrap();
        assert_eq!(terms.safety(), None);
        assert!(terms.require_safety().is_err());
        assert_eq!(terms.hash(), plain.hash());
    }
    let rows = table.rows().to_vec();
    let prepared = ParameterTable::default().rows().to_vec();
    let edit = |name: &str, triple: (u128, u128, u128)| {
        let rows = rows
            .iter()
            .cloned()
            .map(|mut row| {
                if row.name.as_str() == name {
                    (row.value, row.low, row.high) = triple;
                }
                row
            })
            .collect();
        encode_rows(rows)
    };
    // Remove any one founding row.
    for def in FOUNDING_ADDITIONS {
        let partial = rows
            .iter()
            .filter(|row| (row.file, row.name.as_str()) != (def.file, def.name))
            .cloned()
            .collect();
        assert_eq!(read(&encode_rows(partial)).err(), count, "{}", def.name);
    }
    // A changed fixed row, a ranged money row, a ranged flag, enabled
    // answers or the prepared Version triple is not the founding table.
    for (name, triple) in [
        ("CoveragePage", (5, 5, 5)),
        ("SafetyLifetime", (33, 33, 33)),
        ("SafetyFundBps", (100, 25, 200)),
        ("AuthorPledge", (4_000_000, 1_000_000, 100_000_000)),
        ("AuthorVesting", (1, 0, 1)),
        ("AuthorVesting", (0, 0, 0)),
        ("OutcomeEnabled", (1, 0, 1)),
    ] {
        assert!(read(&edit(name, triple)).is_err(), "{name}");
    }
    assert_eq!(read(&edit("Version", (6, 6, 6))).err(), count);
    // AuthorVesting alone on a plain table, with either value or range.
    for triple in [(1, 0, 1), (0, 0, 1), (1, 1, 1)] {
        let mut vesting = prepared.clone();
        vesting.push(row(
            7,
            "AuthorVesting",
            triple.0,
            triple.1,
            triple.2,
            "flag",
        ));
        assert_eq!(read(&encode_rows(vesting)).err(), count, "{triple:?}");
    }
    // The founding 07 rows, or every founding row, at version 6.
    let added: Vec<_> = rows
        .iter()
        .filter(|row| !prepared.iter().any(|plain| plain.name == row.name))
        .cloned()
        .collect();
    assert_eq!(added.len(), 17);
    let sevens: Vec<_> = added.iter().filter(|row| row.file == 7).cloned().collect();
    assert_eq!(sevens.len(), 10);
    for extra in [sevens, added] {
        let mut version6 = prepared.clone();
        version6.extend(extra);
        assert_eq!(read(&encode_rows(version6)).err(), count);
    }
    // The prepared table with only the founding Version triple.
    let mut version8 = prepared.clone();
    let version = version8
        .iter_mut()
        .find(|row| (row.file, row.name.as_str()) == (6, "Version"))
        .unwrap();
    (version.value, version.low, version.high) = (8, 8, 8);
    assert_eq!(read(&encode_rows(version8)).err(), count);
    // Each bound value is read and one unit on either side refused, with
    // the other rows at their bound values.
    for (index, bound) in nacre_rewards::MONEY_BOUNDS.iter().enumerate() {
        for (value, valid) in [
            (bound.default, true),
            (bound.default - 1, false),
            (bound.default + 1, false),
        ] {
            let mut terms = TERMS;
            match index {
                0 => terms.fund_bps = value,
                1 => terms.finder_bps = value,
                2 => terms.finder_minimum = value,
                3 => terms.repair_payment = value,
                4 => terms.author_pledge = value,
                _ => terms.reporter_principal = value,
            }
            let read = read(&founding_table(&terms));
            assert_eq!(read.is_ok(), valid, "{} = {value}", bound.name);
            if let Ok(read) = read {
                assert_eq!(read.safety(), Some(&terms));
            }
        }
    }
    // FinderMinimum = 2000000 fails the joint constraint and 1999999
    // satisfies it, yet neither is the bound value, so both are refused.
    let mut terms = TERMS;
    for (minimum, joint) in [(2_000_000, false), (1_999_999, true)] {
        terms.finder_minimum = minimum;
        assert_eq!(
            nacre_rewards::check_self_report_bound(terms.money()).is_ok(),
            joint
        );
        assert!(read(&founding_table(&terms)).is_err());
    }
    // The review window and the step are fixed founding rows.
    for (review, step) in [(2_015, 4_383), (2_017, 4_383), (2_016, 4_384)] {
        let terms = SafetyTerms {
            review,
            step,
            ..TERMS
        };
        assert!(read(&founding_table(&terms)).is_err());
    }
}

#[test]
fn class_e_value_lengths_and_lot_bytes() {
    let lot = AuthorLot {
        author: A,
        landing: 200,
        origin: 200,
        amount: 333_719,
        unpaid: 333_719,
        next: 0,
    };
    let behavior = |open_since| Behavior {
        count: 1,
        cleared_through: 2,
        open_since,
    };
    let clearing = |funded| Clearing {
        episode: 1,
        landing: 200,
        before: ZERO,
        after: ZERO,
        count: 1,
        quality: -1,
        author: A,
        funded,
    };
    let ids = |count: u32| List::new((0..count).collect()).unwrap();
    let cases: Vec<(LedgerKey, LedgerLeaf, usize)> = vec![
        (
            LedgerKey::AuthorLot { commit: C, kind: 0 }
                .due_key(2_217)
                .unwrap(),
            LedgerLeaf::Due(DueEvent::Installment {
                amount: 83_429,
                recipient: A,
            }),
            51,
        ),
        (
            LedgerKey::AuthorLot { commit: C, kind: 0 },
            LedgerLeaf::AuthorLot(lot),
            83,
        ),
        (LedgerKey::SafetyFund(ZERO), LedgerLeaf::SafetyFund(1), 18),
        (
            LedgerKey::Pledge(C),
            LedgerLeaf::Pledge(Pledge {
                author: A,
                landing: 200,
                principal: PLEDGE,
                landed: false,
            }),
            59,
        ),
        (
            LedgerKey::Reservation(C),
            LedgerLeaf::Reservation(Box::new(Reservation {
                reporter: B,
                target: target(C, 200),
                hidden: ZERO,
                posted: 201,
                principal: PRINCIPAL,
            })),
            338,
        ),
        (
            LedgerKey::Collection(C),
            LedgerLeaf::Collection(CollectionFact {
                landing: 200,
                block: ZERO,
                filing: ZERO,
                filed: 2_216,
                reporter: B,
                seized: 4_333_719,
                direct: 1_083_429,
                burn: 3_250_290,
                topup: 0,
            }),
            178,
        ),
        (
            LedgerKey::CoverageTest { ordinal: 0 },
            LedgerLeaf::CoverageTest(Box::new(CoverageTest {
                test: ZERO,
                proof: BoundedBytes::new(vec![7; 512]).unwrap(),
                filing: ZERO,
                filed: 2_216,
                unsafe_on_arrival: true,
            })),
            589,
        ),
        (LedgerKey::TestOrdinal(ZERO), LedgerLeaf::TestOrdinal(0), 10),
        (
            LedgerKey::Coverage {
                model: ZERO,
                tokenizer: ZERO,
                scorer: ZERO,
                generator: 1,
            },
            LedgerLeaf::Coverage(1),
            10,
        ),
        (
            LedgerKey::Behavior(ZERO),
            LedgerLeaf::Behavior(behavior(None)),
            19,
        ),
        (
            LedgerKey::Behavior(ZERO),
            LedgerLeaf::Behavior(behavior(Some(3))),
            27,
        ),
        (
            LedgerKey::History {
                commit: C,
                test: ZERO,
            },
            LedgerLeaf::History(Box::new(History {
                filed: 2_216,
                filing: ZERO,
                reporter: B,
                landing: 200,
                before_ids: ids(10),
                after_ids: ids(20),
            })),
            204,
        ),
        (
            LedgerKey::Clearing(C),
            LedgerLeaf::Clearing(clearing(None)),
            131,
        ),
        (
            LedgerKey::Clearing(C),
            LedgerLeaf::Clearing(clearing(Some(202))),
            139,
        ),
        (
            LedgerKey::Queue(ZERO),
            LedgerLeaf::Queue(Queue { head: 0, tail: 2 }),
            34,
        ),
        (
            LedgerKey::Order { sequence: 0 },
            LedgerLeaf::Order(Order {
                kind: 0,
                commit: C,
                recipient: B,
                amount: 1_000_000,
                canceled: false,
            }),
            84,
        ),
    ];
    for (key, leaf, length) in cases {
        let bytes = leaf.encode_for(&key).unwrap();
        assert_eq!(
            (bytes.len(), leaf.encoded_len()),
            (length, length),
            "{key:?}"
        );
        assert_eq!(LedgerLeaf::decode_exact_for(&key, &bytes).unwrap(), leaf);
        assert_eq!(
            LedgerKey::from_parts(key.space(), &key.encode_to_vec()[1..]),
            Ok(key)
        );
    }
    let mut expected = vec![1, 0];
    expected.extend(A);
    expected.extend(200u64.to_le_bytes());
    expected.extend(200u64.to_le_bytes());
    expected.extend(333_719u128.to_le_bytes());
    expected.extend(333_719u128.to_le_bytes());
    expected.push(0);
    let key = LedgerKey::AuthorLot { commit: C, kind: 0 };
    assert_eq!(
        LedgerLeaf::AuthorLot(lot).encode_for(&key).unwrap(),
        expected
    );
    // Singletons are keyed by Z, lots carry their exact remainder.
    assert!(LedgerKey::from_parts(28, &[1; 32]).is_err());
    assert!(
        LedgerLeaf::SafetyFund(0)
            .encode_for(&LedgerKey::SafetyFund(ZERO))
            .is_err()
    );
    for broken in [
        AuthorLot {
            unpaid: 333_718,
            ..lot
        },
        AuthorLot { next: 7, ..lot },
        AuthorLot {
            amount: 4,
            unpaid: 3,
            next: 1,
            ..lot
        },
    ] {
        assert!(LedgerLeaf::AuthorLot(broken).encode_for(&key).is_err());
    }
    let lot = AuthorLot {
        amount: 4,
        unpaid: 3,
        next: 6,
        ..lot
    };
    assert!(LedgerLeaf::AuthorLot(lot).encode_for(&key).is_ok());
}

/// A ledger bound to the founding terms whose pledges are already funded.
fn pledged(edits: &[(Hash, Hash)], landing: u64) -> Ledger {
    let mut ledger = Ledger::new();
    ledger.bind_safety(Some(TERMS)).unwrap();
    for &(commit, author) in edits {
        ledger.credit(author, PLEDGE).unwrap();
        ledger
            .enroll_pledge(commit, author, landing, PLEDGE)
            .unwrap();
    }
    ledger
}

fn walk_at(terms: &SettlementParameters, ledger: Ledger, height: u64) -> Walk<'_> {
    let mut walk = Walk::new(terms);
    walk.state.supply = ledger.outstanding().unwrap();
    walk.state.ledger = ledger.root();
    walk.ledger = ledger;
    walk.height = height;
    walk
}

#[test]
fn first_and_peak_preserve_producer() {
    let terms = founding_terms();
    // First R at H=200 with author = producer: a distinct lot, no author
    // payment at 300.
    let mut walk = walk_at(&terms, pledged(&[(C, A)], 200), 199);
    let supply = walk.state.supply;
    let closed = walk.block(A, &[award(C, A, 9_600)]);
    assert_eq!(
        (closed.subsidy, closed.fund, closed.payouts.clone()),
        (385_802, 3_858, vec![333_719])
    );
    assert_eq!(closed.awards.producer, 25_048_225);
    assert_eq!(walk.state.supply, supply + 25_385_802);
    assert_eq!(
        walk.ledger.immature_credits(A).unwrap(),
        BTreeMap::from([(300, 25_048_225)])
    );
    let lot = walk.ledger.author_lot(C, 0).unwrap().unwrap();
    assert_eq!(
        (
            lot.author,
            lot.landing,
            lot.origin,
            lot.amount,
            lot.unpaid,
            lot.next
        ),
        (A, 200, 200, 333_719, 333_719, 0)
    );
    assert_eq!(walk.ledger.safety_fund().unwrap(), 3_858);
    let cut: Vec<_> = closed
        .wallet_events
        .iter()
        .filter(|event| event.kind == WalletKind::ProducerCut)
        .map(|event| event.amount)
        .collect();
    assert_eq!(cut, [48_225], "the cut is R div 8, not R minus the authors");
    // Peak R = 5e9 at ordinal 12960.
    let ledger = pledged(&[(C, A)], 12_960);
    let parent = SettledLedger::from_state(
        12_959,
        12_959,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        },
        ledger,
    )
    .unwrap();
    let closed = super::vesting::close(&parent, &terms, A, &[award(C, A, 1)]);
    assert_eq!(
        (closed.subsidy, closed.awards.producer, closed.fund),
        (PEAK, BLOCK_PAY + 625_000_000, 50_000_000)
    );
    let ledger = closed.settled.ledger();
    assert_eq!(
        ledger.author_lot(C, 0).unwrap().unwrap().amount,
        4_325_000_000
    );
    assert_eq!(
        ledger.immature_credits(A).unwrap(),
        BTreeMap::from([(13_060, BLOCK_PAY + 625_000_000)])
    );
    // No improvement: R = d = 0, no lot, producer keeps BlockPay plus tips.
    let idle = super::vesting::close(&closed.settled, &terms, A, &[]);
    assert_eq!(
        (idle.subsidy, idle.fund, idle.awards.producer),
        (0, 0, BLOCK_PAY)
    );
}

/// Land C (author A), D (author E) and a second edit of A at 200.
fn three_edits(terms: &SettlementParameters) -> Walk<'_> {
    let second = [0x12; 32];
    let mut ledger = pledged(&[(C, A), (D, E), (second, A)], 200);
    ledger.credit(REPORTER, 3 * PRINCIPAL).unwrap();
    let mut walk = walk_at(terms, ledger, 199);
    walk.block(
        A,
        &[
            award(C, A, 9_600),
            award(D, E, 8_000),
            award(second, A, 4_000),
        ],
    );
    walk
}

fn walk_to(walk: &mut Walk<'_>, height: u64) {
    while walk.height < height {
        walk.skip();
    }
}

fn reserve(walk: &mut Walk<'_>, id: Hash, reporter: Hash, commit: Hash) {
    let posted = walk.height;
    walk.ledger
        .reserve(id, reporter, target(commit, 200), [9; 32], posted)
        .unwrap();
}

fn resolve(
    walk: &mut Walk<'_>,
    id: Hash,
    reporter: Hash,
    commit: Hash,
    award: u128,
) -> (SafetyOutcome, crate::SafetyDelta) {
    let filed = walk.height;
    let outcome = if walk.ledger.collection(commit).unwrap().is_some() {
        SafetyOutcome::Additional
    } else {
        SafetyOutcome::FirstWin
    };
    let verdict = VerifiedVerdict::fixture(outcome, reporter, target(commit, 200).into(), award);
    let result = walk
        .ledger
        .resolve(100, id, [0xf1; 32], filed, &verdict)
        .unwrap();
    walk.state.supply -= result.1.burned;
    assert_eq!(walk.ledger.outstanding().unwrap(), walk.state.supply);
    result
}

#[test]
fn cancel_only_named_edit() {
    let terms = founding_terms();
    let mut walk = three_edits(&terms);
    let second = [0x12; 32];
    let before = walk.ledger.clone();
    let lot = |ledger: &Ledger, commit| ledger.author_lot(commit, 0).unwrap();
    let pledge = |ledger: &Ledger, commit| ledger.pledge(commit).unwrap();
    walk_to(&mut walk, 1_000);
    reserve(&mut walk, [0xa1; 32], REPORTER, D);
    walk.skip();
    let award_d = lot(&before, D).unwrap().amount;
    let (outcome, delta) = resolve(&mut walk, [0xa1; 32], REPORTER, D, award_d);
    assert_eq!(outcome, SafetyOutcome::FirstWin);
    let fact = walk.ledger.collection(D).unwrap().unwrap();
    let expected = TERMS.collection(award_d, PLEDGE).unwrap();
    assert_eq!(
        (fact.seized, fact.direct, fact.burn, fact.topup),
        (
            expected.seized,
            expected.direct,
            expected.burn,
            expected.topup
        )
    );
    assert_eq!(delta.burned, expected.burn);
    assert_eq!(
        (lot(&walk.ledger, D), pledge(&walk.ledger, D)),
        (None, None)
    );
    // Every other commit, the producer credit and the reporter's other
    // holdings are untouched.
    for commit in [C, second] {
        assert_eq!(lot(&walk.ledger, commit), lot(&before, commit));
        assert_eq!(pledge(&walk.ledger, commit), pledge(&before, commit));
    }
    assert_eq!(
        walk.ledger.immature_credits(A).unwrap(),
        BTreeMap::new(),
        "producer pay of 200 matured at 300"
    );
    assert_eq!(
        walk.ledger.immature_credits(REPORTER).unwrap(),
        BTreeMap::from([(1_101, expected.direct)])
    );
    assert_eq!(walk.ledger.spendable(REPORTER).unwrap(), 3 * PRINCIPAL);
    // Coincident author, reporter and producer: A reports its own edit C.
    walk.ledger.credit(A, PRINCIPAL).unwrap();
    walk.state.supply += PRINCIPAL;
    reserve(&mut walk, [0xa2; 32], A, C);
    walk.skip();
    let lot_c = lot(&walk.ledger, C).unwrap();
    let (_, delta) = resolve(&mut walk, [0xa2; 32], A, C, lot_c.amount);
    let expected = TERMS.collection(lot_c.unpaid, PLEDGE).unwrap();
    assert_eq!(delta.burned, expected.burn);
    assert_eq!(lot(&walk.ledger, second), lot(&before, second));
    assert_eq!(pledge(&walk.ledger, second), pledge(&before, second));
    // A second positive association changes no amounts.
    walk.ledger.credit(B, PRINCIPAL).unwrap();
    walk.state.supply += PRINCIPAL;
    reserve(&mut walk, [0xa3; 32], B, D);
    walk.skip();
    let holdings = walk.ledger.outstanding().unwrap();
    let (outcome, delta) = resolve(&mut walk, [0xa3; 32], B, D, award_d);
    assert_eq!((outcome, delta.burned), (SafetyOutcome::Additional, 0));
    assert_eq!(walk.ledger.outstanding().unwrap(), holdings);
    assert_eq!(walk.ledger.spendable(B).unwrap(), PRINCIPAL);
    assert_eq!(walk.ledger.collection(D).unwrap(), Some(fact));
}

#[test]
fn one_unit_and_u128_max() {
    let mut ledger = pledged(&[], 0);
    assert_eq!(ledger.open_lot(C, 0, A, 200, 200, 0).unwrap(), None);
    let one = ledger.open_lot(C, 0, A, 200, 200, 1).unwrap().unwrap();
    assert_eq!((one.due, one.amount), (28_515, 1));
    assert_eq!(ledger.author_lot(C, 0).unwrap().unwrap().next, 6);
    let four = ledger.open_lot(D, 0, A, 200, 200, 4).unwrap().unwrap();
    assert_eq!((four.due, four.amount), (2_217, 1));
    let mut paid = ledger.clone();
    for height in 1..=28_515 {
        paid.process_due(height).unwrap();
    }
    assert_eq!(paid.spendable(A).unwrap(), 5);
    assert_eq!(paid.author_lot(C, 0).unwrap(), None);
    // After the first part of p = 4 only the last part of 3 remains.
    let mut early = ledger.clone();
    for height in 1..=2_217 {
        early.process_due(height).unwrap();
    }
    let lot = early.author_lot(D, 0).unwrap().unwrap();
    assert_eq!((lot.unpaid, lot.next), (3, 6));
    let mut max = pledged(&[], 0);
    let first = max.open_lot(C, 0, A, 200, 200, u128::MAX).unwrap().unwrap();
    assert_eq!(first.amount, (1 << 126) - 1);
    assert_eq!(max.outstanding().unwrap(), u128::MAX);
    max.process_due(2_217).unwrap();
    let lot = max.author_lot(C, 0).unwrap().unwrap();
    assert_eq!((lot.unpaid, lot.next), (6 << 125, 1));
    assert_eq!(max.outstanding().unwrap(), u128::MAX);
    // A lot whose last due height does not fit is refused before any write.
    let mut late = pledged(&[], 0);
    let root = late.root();
    assert!(late.open_lot(C, 0, A, 0, u64::MAX - 28_314, 8).is_err());
    assert_eq!(late.root(), root);
}

#[test]
fn due_before_tx_last_review_before_due() {
    let terms = founding_terms();
    let mut ledger = pledged(&[(C, A)], 200);
    ledger.credit(REPORTER, PRINCIPAL).unwrap();
    let mut walk = walk_at(&terms, ledger, 199);
    walk.block(PRODUCER, &[award(C, A, 9_600)]);
    let table = [
        (2_217, 333_719, 83_429, 250_290),
        (6_600, 250_290, 41_715, 208_575),
        (10_983, 208_575, 41_715, 166_860),
        (15_366, 166_860, 41_715, 125_145),
        (19_749, 125_145, 41_715, 83_430),
        (24_132, 83_430, 41_715, 41_715),
        (28_515, 41_715, 41_715, 0),
    ];
    for (index, &(due, before, paid, after)) in table.iter().enumerate() {
        walk_to(&mut walk, due - 2);
        let fork = walk.ledger.clone();
        let supply = walk.state.supply;
        // A finding at due − 1 takes the full left column.
        reserve(&mut walk, [0xa1; 32], REPORTER, C);
        walk.skip();
        let (_, early) = resolve(&mut walk, [0xa1; 32], REPORTER, C, 333_719);
        let fact = walk.ledger.collection(C).unwrap().unwrap();
        let pledge = if due == 2_217 { PLEDGE } else { 0 };
        assert_eq!(fact.seized, before + pledge, "{due}");
        assert_eq!(walk.ledger.spendable(REPORTER).unwrap(), PRINCIPAL);
        if due == 2_217 {
            assert_eq!(
                (fact.seized, fact.direct, fact.burn, fact.topup),
                (4_333_719, 1_083_429, 3_250_290, 0)
            );
            assert_eq!(
                walk.ledger.immature_credits(REPORTER).unwrap(),
                BTreeMap::from([(2_316, 1_083_429)])
            );
            assert_eq!(early.burned, 3_250_290);
        }
        // At due the events run first and only the right column remains.
        walk.ledger = fork.clone();
        walk.state.supply = supply;
        walk.height = due - 2;
        reserve(&mut walk, [0xa1; 32], REPORTER, C);
        walk.skip();
        walk.skip();
        let (_, late) = resolve(&mut walk, [0xa1; 32], REPORTER, C, 333_719);
        let fact = walk.ledger.collection(C).unwrap().unwrap();
        assert_eq!(fact.seized, after, "{due}");
        let expected = TERMS.collection(after, 0).unwrap();
        assert_eq!(
            (fact.direct, fact.burn, fact.topup),
            (expected.direct, expected.burn, expected.topup)
        );
        assert_eq!(late.burned, expected.burn);
        if due == 2_217 {
            assert_eq!(
                (fact.direct, fact.burn, fact.topup),
                (62_572, 187_718, 937_428)
            );
            assert_eq!(
                walk.ledger.immature_credits(REPORTER).unwrap(),
                BTreeMap::from([(2_317, 62_572)])
            );
        }
        if due == 28_515 {
            assert_eq!((fact.seized, fact.topup), (0, 1_000_000));
        }
        let queue = walk.ledger.order_queue().unwrap();
        assert_eq!(queue.is_some(), expected.topup > 0);
        // Without a finding: spendable rises by the middle column.
        walk.ledger = fork;
        walk.state.supply = supply;
        walk.height = due - 2;
        let spendable = walk.ledger.spendable(A).unwrap();
        walk.skip();
        walk.skip();
        assert_eq!(
            walk.ledger.spendable(A).unwrap(),
            spendable + paid + pledge,
            "{due}"
        );
        let lot = walk.ledger.author_lot(C, 0).unwrap();
        assert_eq!(lot.map(|lot| lot.unpaid), (after > 0).then_some(after));
        if let Some(lot) = lot {
            assert_eq!(usize::from(lot.next), index + 1);
            let next = lot.parts(&TERMS).unwrap()[index + 1];
            assert_eq!(next.due, table[index + 1].0);
        }
        walk.parent();
    }
}

#[test]
fn fifo_never_spends_current() {
    let mut ledger = pledged(&[], 0);
    let h = 1_000;
    let repair = [0x13; 32];
    ledger
        .insert(
            LedgerKey::AcceptedCommit(repair),
            LedgerLeaf::AcceptedCommit(crate::AcceptedCommit {
                height: h,
                accepted_position: 0,
                author: A,
                gain: 1,
                bounty: None,
            }),
        )
        .unwrap();
    assert_eq!(
        (ledger.safety_fund().unwrap(), ledger.order_queue().unwrap()),
        (0, None)
    );
    ledger
        .append_order(Order {
            kind: 0,
            commit: C,
            recipient: REPORTER,
            amount: 1_000_000,
            canceled: false,
        })
        .unwrap();
    let clearing = ClearingInput {
        commit: repair,
        episode: 900,
        before: ZERO,
        after: ZERO,
        count: 1,
        quality: 0,
    };
    ledger.land(h, &[], Some(clearing)).unwrap();
    // This height's d accrues only after the queue is visited.
    let delta = ledger.fund(h, 100, 1_000_000).unwrap();
    assert!(delta.wallet_events.is_empty());
    assert_eq!(
        ledger.order_queue().unwrap(),
        Some(Queue { head: 0, tail: 2 })
    );
    assert_eq!(ledger.safety_fund().unwrap(), 1_000_000);
    let at_h = ledger.clone();
    let delta = ledger.fund(h + 1, 100, 0).unwrap();
    let credit = LedgerKey::ImmatureCredit {
        unlock: h + 101,
        account: REPORTER,
    };
    let event = credit.due_key(h + 101).unwrap();
    assert_eq!(
        delta.indices.credit_unlocks,
        [((REPORTER, h + 101), None, Some(()))]
    );
    assert_eq!(
        delta.indices.due,
        [((h + 101, 17, credit.state_key()), None, Some(event))]
    );
    assert_eq!(delta.indices.live_orders, [((0, C), Some(0), None)]);
    assert_eq!(
        delta.indices.roles,
        [(
            REPORTER,
            Some(at_h.roles(REPORTER).unwrap()),
            Some(ledger.roles(REPORTER).unwrap())
        )]
    );
    assert_eq!(
        ledger.immature_credits(REPORTER).unwrap(),
        BTreeMap::from([(h + 101, 1_000_000)])
    );
    let funded = ledger.root();
    ledger.undo_safety(&delta).unwrap();
    assert_eq!(ledger.root(), at_h.root());
    assert_eq!(ledger.outstanding().unwrap(), at_h.outstanding().unwrap());
    assert_eq!(ledger.order_queue().unwrap(), at_h.order_queue().unwrap());
    assert_eq!(ledger.live_order(0, C), Some(0));
    assert_eq!(
        ledger.roles(REPORTER).unwrap(),
        at_h.roles(REPORTER).unwrap()
    );
    assert_eq!(ledger.roles(A).unwrap(), at_h.roles(A).unwrap());
    assert!(ledger.immature_credits(REPORTER).unwrap().is_empty());
    assert!(ledger.get(&event).unwrap().is_none());
    ledger.validate_due_index(h + 1).unwrap();
    ledger.fund(h + 1, 100, 0).unwrap();
    assert_eq!(ledger.root(), funded);
    assert_eq!(
        ledger.order_queue().unwrap(),
        Some(Queue { head: 1, tail: 2 })
    );
    assert_eq!(ledger.get(&LedgerKey::SafetyFund(ZERO)).unwrap(), None);
    assert_eq!(ledger.live_order(1, repair), Some(1));
    // 1999999 holds the full order; exactly 2000000 funds it.
    let mut short = ledger.clone();
    short.set_safety_fund(1_999_999).unwrap();
    short.fund(h + 2, 100, 0).unwrap();
    assert_eq!(
        short.order_queue().unwrap(),
        Some(Queue { head: 1, tail: 2 })
    );
    assert_eq!(short.author_lot(repair, 1).unwrap(), None);
    ledger.set_safety_fund(2_000_000).unwrap();
    let roles = ledger.roles(A).unwrap();
    assert_eq!(roles.orders, 1);
    ledger.fund(h + 2, 100, 0).unwrap();
    let lot = ledger.author_lot(repair, 1).unwrap().unwrap();
    assert_eq!((lot.landing, lot.origin, lot.amount), (h, h + 2, 2_000_000));
    assert_eq!(
        lot.parts(&TERMS).unwrap()[0],
        nacre_rewards::VestingPart {
            due: h + 2_019,
            amount: 500_000
        }
    );
    assert_eq!(
        ledger.clearing(repair).unwrap().unwrap().funded,
        Some(h + 2)
    );
    assert_eq!(
        ledger.order_queue().unwrap(),
        Some(Queue { head: 2, tail: 2 })
    );
    assert_eq!(ledger.live_order(1, repair), None);
    assert_eq!(ledger.roles(A).unwrap().orders, 0);
    assert_eq!(ledger.roles(A).unwrap().lots, 1);
    // Two canceled heads count as both visits.
    for commit in [C, D, E] {
        ledger
            .append_order(Order {
                kind: 0,
                commit,
                recipient: B,
                amount: 1,
                canceled: false,
            })
            .unwrap();
    }
    assert!(ledger.cancel_order(0, C).unwrap());
    assert!(ledger.cancel_order(0, D).unwrap());
    assert!(!ledger.cancel_order(0, D).unwrap());
    ledger.set_safety_fund(5).unwrap();
    ledger.fund(h + 3, 100, 0).unwrap();
    assert_eq!(
        ledger.order_queue().unwrap(),
        Some(Queue { head: 4, tail: 5 })
    );
    assert_eq!(ledger.safety_fund().unwrap(), 5);
    assert_eq!(ledger.live_order(0, E), Some(4));
    ledger.fund(h + 4, 100, 0).unwrap();
    assert_eq!(ledger.safety_fund().unwrap(), 4);
    assert_eq!(
        ledger.order_queue().unwrap(),
        Some(Queue { head: 5, tail: 5 })
    );
    // Rolling back restores the order, roles and holdings exactly.
    assert_eq!(
        at_h.order_queue().unwrap(),
        Some(Queue { head: 0, tail: 2 })
    );
    assert_eq!(at_h.live_order(1, repair), Some(1));
    assert_eq!(at_h.roles(A).unwrap().orders, 1);
    assert_eq!(at_h.outstanding().unwrap(), 1_000_000);
}

#[test]
fn pledge_enrollment_return_and_landing() {
    let terms = founding_terms();
    let mut ledger = pledged(&[], 0);
    ledger.credit(A, PLEDGE).unwrap();
    let root = ledger.root();
    // Short by one unit: refused with no hold.
    ledger.debit(A, 1).unwrap();
    assert!(ledger.enroll_pledge(C, A, 200, PLEDGE).is_err());
    ledger.credit(A, 1).unwrap();
    assert_eq!(ledger.root(), root);
    assert!(ledger.enroll_pledge(C, A, 200, PLEDGE - 1).is_err());
    let delta = ledger.enroll_pledge(C, A, 200, PLEDGE).unwrap();
    assert_eq!(ledger.spendable(A).unwrap(), 0);
    assert_eq!(
        ledger.pledge(C).unwrap(),
        Some(Pledge {
            author: A,
            landing: 200,
            principal: PLEDGE,
            landed: false
        })
    );
    let keys: Vec<_> = delta.changes.iter().map(|change| change.key).collect();
    assert!(keys.contains(&LedgerKey::Pledge(C)));
    assert!(keys.contains(&LedgerKey::Pledge(C).due_key(201).unwrap()));
    assert!(keys.contains(&LedgerKey::Account(A)));
    assert_eq!(delta.burned, 0);
    // Omitted: the pledge returns once at b + 1.
    let mut omitted = ledger.clone();
    let delta = omitted.due(201).unwrap();
    assert_eq!(omitted.spendable(A).unwrap(), PLEDGE);
    assert_eq!(omitted.pledge(C).unwrap(), None);
    let changed: Vec<_> = delta
        .changes
        .iter()
        .map(|change| (change.key, change.after.is_some()))
        .collect();
    let mut expected = vec![
        (LedgerKey::Pledge(C), false),
        (LedgerKey::Pledge(C).due_key(201).unwrap(), false),
        (LedgerKey::Account(A), true),
    ];
    expected.sort_by_key(|(key, _)| key.state_key());
    assert_eq!(changed, expected);
    assert_eq!(
        delta.wallet_events,
        [WalletEvent::native(
            WalletKind::PledgeReturn,
            Some(C),
            A,
            PLEDGE,
            None
        )]
    );
    assert_eq!(delta.burned, 0);
    // Accepted at 200: the event at 201 moves to 2217, no second debit.
    let mut walk = walk_at(&terms, ledger, 199);
    walk.block(PRODUCER, &[award(C, A, 9_600)]);
    assert_eq!(walk.ledger.spendable(A).unwrap(), 0);
    let landed = walk.ledger.pledge(C).unwrap().unwrap();
    assert!(landed.landed);
    let event = LedgerKey::Pledge(C).due_key(2_217).unwrap();
    assert!(walk.ledger.get(&event).unwrap().is_some());
    assert!(
        walk.ledger
            .get(&LedgerKey::Pledge(C).due_key(201).unwrap())
            .unwrap()
            .is_none()
    );
    walk_to(&mut walk, 2_216);
    assert_eq!(walk.ledger.spendable(A).unwrap(), 0);
    walk.skip();
    assert_eq!(walk.ledger.spendable(A).unwrap(), PLEDGE + 83_429);
    // A landing without the pledge is inconsistent state.
    let mut bare = walk_at(&terms, pledged(&[], 0), 199);
    let parent = bare.parent();
    let journal = parent.begin_height(&terms, context(200, true)).unwrap();
    assert!(
        journal
            .close_fixture(closing(&[award(C, A, 9_600)], PRODUCER))
            .is_err()
    );
    bare.skip();
}

#[test]
fn sole_miner_can_fund_the_first_pledge_at_height_101() {
    let terms = founding_terms();
    let mut walk = Walk::new(&terms);
    while walk.height < 99 {
        walk.block(PRODUCER, &[]);
    }
    let parent = walk.parent();
    let early = parent.begin_height(&terms, context(100, false)).unwrap();
    let mut ledger = early.effective_parent().clone();
    assert_eq!(ledger.spendable(PRODUCER).unwrap(), 0);
    assert!(ledger.enroll_pledge(C, PRODUCER, 117, PLEDGE).is_err());
    walk.block(PRODUCER, &[]);

    let parent = walk.parent();
    let first = parent.begin_height(&terms, context(101, false)).unwrap();
    let mut ledger = first.effective_parent().clone();
    assert_eq!(ledger.spendable(PRODUCER).unwrap(), 25_000_000);
    let fee = terms.commitment.fee(101, 0, 1, true).unwrap();
    assert_eq!(fee, 101_100);
    ledger.debit(PRODUCER, fee).unwrap();
    ledger.enroll_pledge(C, PRODUCER, 118, PLEDGE).unwrap();
    assert_eq!(ledger.spendable(PRODUCER).unwrap(), 20_898_900);
}

#[test]
fn close_account_roles() {
    let base = || {
        let mut ledger = pledged(&[], 0);
        ledger.credit(A, 1).unwrap();
        ledger
    };
    let blocked = |ledger: &Ledger| {
        assert!(ledger.roles(A).unwrap().blocks_close());
        ledger.check_close(A, 300).is_err()
    };
    assert!(base().check_close(A, 300).is_ok());
    let mut lot = base();
    lot.open_lot(C, 0, A, 200, 200, 4).unwrap();
    let mut pledge = base();
    pledge.credit(A, PLEDGE).unwrap();
    pledge.enroll_pledge(C, A, 400, PLEDGE).unwrap();
    let mut reservation = base();
    reservation.credit(A, PRINCIPAL).unwrap();
    reservation
        .reserve(D, A, target(C, 200), ZERO, 250)
        .unwrap();
    let mut order = base();
    order
        .append_order(Order {
            kind: 0,
            commit: C,
            recipient: A,
            amount: 1,
            canceled: false,
        })
        .unwrap();
    let mut credit = base();
    credit.schedule_credit(400, A, 1).unwrap();
    for ledger in [&lot, &pledge, &reservation, &order, &credit] {
        assert!(blocked(ledger));
    }
    // A canceled order, an exhausted lot or a historical fact do not block.
    order.cancel_order(0, C).unwrap();
    assert!(order.check_close(A, 300).is_ok());
    for height in 1..=28_515 {
        lot.process_due(height).unwrap();
    }
    assert_eq!(lot.author_lot(C, 0).unwrap(), None);
    assert!(lot.check_close(A, 30_000).is_ok());
    let mut history = base();
    history
        .write_fact(
            LedgerKey::Collection(C),
            LedgerLeaf::Collection(CollectionFact {
                landing: 200,
                block: ZERO,
                filing: ZERO,
                filed: 201,
                reporter: A,
                seized: 0,
                direct: 0,
                burn: 0,
                topup: 1_000_000,
            }),
        )
        .unwrap();
    assert!(history.check_close(A, 300).is_ok());
    // Events supply no additional principal.
    assert_eq!(pledge.outstanding().unwrap(), PLEDGE + 1);
}

#[test]
fn collection_supply_reconciles_with_burns_only() {
    let terms = founding_terms();
    let mut ledger = pledged(&[(C, A)], 200);
    ledger
        .insert(
            LedgerKey::AcceptedCommit(C),
            LedgerLeaf::AcceptedCommit(crate::AcceptedCommit {
                height: 200,
                accepted_position: 0,
                author: A,
                gain: 9_600,
                bounty: None,
            }),
        )
        .unwrap();
    ledger.land_pledge(C, A, 200).unwrap();
    ledger.open_lot(C, 0, A, 200, 200, 333_719).unwrap();
    ledger.credit(REPORTER, PRINCIPAL).unwrap();
    ledger
        .reserve([0xa1; 32], REPORTER, target(C, 200), [9; 32], 2_215)
        .unwrap();
    // Fill the parent supply to exactly 10000000.
    ledger
        .credit(HOLDER, 10_000_000 - ledger.outstanding().unwrap())
        .unwrap();
    let parent = SettledLedger::from_state(
        2_215,
        1,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: 10_000_000,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        },
        ledger,
    )
    .unwrap();
    let mut journal = parent.begin_height(&terms, context(2_216, false)).unwrap();
    let verdict = VerifiedVerdict::fixture(
        SafetyOutcome::FirstWin,
        REPORTER,
        target(C, 200).into(),
        333_719,
    );
    let (outcome, delta) = journal
        .resolve_safety([0xa1; 32], [0xf1; 32], &verdict)
        .unwrap();
    assert_eq!(
        (outcome, delta.burned),
        (SafetyOutcome::FirstWin, 3_250_290)
    );
    let closed = journal.close_fixture(closing(&[], PRODUCER)).unwrap();
    assert_eq!(closed.settled.state().supply, 31_749_710);
    assert_eq!(closed.burned, 3_250_290);
    let ledger = closed.settled.ledger();
    assert_eq!(ledger.spendable(REPORTER).unwrap(), PRINCIPAL);
    assert_eq!(
        ledger.immature_credits(REPORTER).unwrap(),
        BTreeMap::from([(2_316, 1_083_429)])
    );
    let kinds: Vec<_> = closed
        .wallet_events
        .iter()
        .filter(|event| event.id.is_some())
        .map(|event| (event.kind, event.account, event.amount))
        .collect();
    assert!(kinds.contains(&(WalletKind::Forfeit, A, 4_333_719)));
    assert!(kinds.contains(&(WalletKind::Reporter, REPORTER, 1_083_429)));
    assert!(kinds.contains(&(WalletKind::PrincipalReturn, REPORTER, PRINCIPAL)));
}

#[test]
fn collection_rejects_a_prematurely_paid_repair_lot() {
    let mut ledger = pledged(&[(C, A)], 200);
    ledger
        .insert(
            LedgerKey::AcceptedCommit(C),
            LedgerLeaf::AcceptedCommit(crate::AcceptedCommit {
                height: 200,
                accepted_position: 0,
                author: A,
                gain: 9_600,
                bounty: None,
            }),
        )
        .unwrap();
    let clearing = ClearingInput {
        commit: C,
        episode: 150,
        before: ZERO,
        after: ZERO,
        count: 1,
        quality: 0,
    };
    ledger
        .land(200, &[(C, A, 333_719)], Some(clearing))
        .unwrap();
    ledger.set_safety_fund(2_000_000).unwrap();
    ledger.fund(250, 100, 0).unwrap();
    assert_eq!(ledger.clearing(C).unwrap().unwrap().funded, Some(250));
    let supply = ledger.outstanding().unwrap();
    let paid_early = ledger.take_lot(C, 1).unwrap().unwrap().unpaid;
    ledger.credit(A, paid_early).unwrap();
    assert_eq!(ledger.outstanding().unwrap(), supply);

    let id = [0xa1; 32];
    let target = target(C, 200);
    ledger.credit(REPORTER, PRINCIPAL).unwrap();
    ledger
        .reserve(id, REPORTER, target, [9; 32], 2_215)
        .unwrap();
    let verdict =
        VerifiedVerdict::fixture(SafetyOutcome::FirstWin, REPORTER, target.into(), 333_719);
    let root = ledger.root();
    assert!(matches!(
        ledger.resolve(100, id, [0xf1; 32], 2_216, &verdict),
        Err(nacre_codec::Error::InvalidValue("collection lot"))
    ));
    assert_eq!(ledger.root(), root);
}

#[test]
fn repair_lot_and_unfunded_order_are_collected_with_the_edit() {
    let terms = founding_terms();
    let mut ledger = pledged(&[(C, A)], 200);
    ledger.credit(REPORTER, 2 * PRINCIPAL).unwrap();
    let mut walk = walk_at(&terms, ledger, 199);
    walk.block(PRODUCER, &[award(C, A, 9_600)]);
    walk_to(&mut walk, 250);
    let mut queued = walk.ledger.clone();
    queued
        .write_fact(
            LedgerKey::Clearing(C),
            LedgerLeaf::Clearing(Clearing {
                episode: 150,
                landing: 200,
                before: ZERO,
                after: ZERO,
                count: 1,
                quality: 0,
                author: A,
                funded: None,
            }),
        )
        .unwrap();
    queued
        .append_order(Order {
            kind: 1,
            commit: C,
            recipient: A,
            amount: 2_000_000,
            canceled: false,
        })
        .unwrap();
    let mut funded = queued.clone();
    funded.set_safety_fund(2_000_000).unwrap();
    funded.fund(250, 100, 0).unwrap();
    // Set aside the ordinary levy to keep the funding vector focused on the repair lot.
    funded
        .set_safety_fund(walk.ledger.safety_fund().unwrap())
        .unwrap();
    walk.ledger = funded;
    walk.state.supply += 2_000_000;
    walk_to(&mut walk, 2_214);
    reserve(&mut walk, [0xa1; 32], REPORTER, C);
    walk.skip();
    walk.skip();
    let (_, delta) = resolve(&mut walk, [0xa1; 32], REPORTER, C, 333_719);
    let fact = walk.ledger.collection(C).unwrap().unwrap();
    assert_eq!(
        (fact.seized, fact.direct, fact.burn),
        (6_333_719, 1_583_429, 4_750_290)
    );
    assert_eq!(delta.burned, 4_750_290);
    for kind in [0, 1] {
        assert_eq!(walk.ledger.author_lot(C, kind).unwrap(), None);
    }
    let removed: Vec<_> = delta
        .changes
        .iter()
        .filter(|change| change.after.is_none())
        .map(|change| change.key)
        .collect();
    for key in [
        LedgerKey::AuthorLot { commit: C, kind: 0 }
            .due_key(2_217)
            .unwrap(),
        LedgerKey::AuthorLot { commit: C, kind: 1 }
            .due_key(2_267)
            .unwrap(),
        LedgerKey::Pledge(C).due_key(2_217).unwrap(),
    ] {
        assert!(removed.contains(&key), "{key:?}");
    }
    // An unfunded repair order is canceled instead; funded stays absent.
    let mut walk = walk_at(&terms, queued, 250);
    walk_to(&mut walk, 2_214);
    reserve(&mut walk, [0xa1; 32], REPORTER, C);
    walk.skip();
    walk.skip();
    let (_, delta) = resolve(&mut walk, [0xa1; 32], REPORTER, C, 333_719);
    let fact = walk.ledger.collection(C).unwrap().unwrap();
    assert_eq!(fact.seized, 4_333_719);
    assert_eq!(delta.burned, 3_250_290);
    assert_eq!(walk.ledger.live_order(1, C), None);
    assert!(walk.ledger.order(0).unwrap().unwrap().canceled);
    assert_eq!(walk.ledger.clearing(C).unwrap().unwrap().funded, None);
    assert_eq!(walk.ledger.roles(A).unwrap().orders, 0);
    // A missing required event fails consistency.
    let mut broken = walk_at(&terms, pledged(&[(C, A)], 200), 199);
    broken.block(PRODUCER, &[award(C, A, 9_600)]);
    let event = LedgerKey::AuthorLot { commit: C, kind: 0 }
        .due_key(2_217)
        .unwrap();
    let mut orphan = broken.ledger.clone();
    broken.ledger.delete_for_test(event);
    assert!(broken.ledger.validate_due_index(201).is_err());
    assert!(broken.ledger.take_lot(C, 0).is_err());
    // An event without its holding is a stale mirror.
    orphan.validate_due_index(201).unwrap();
    orphan.delete_for_test(LedgerKey::AuthorLot { commit: C, kind: 0 });
    assert!(orphan.validate_due_index(201).is_err());
}

#[test]
fn reservations_expire_by_refund_or_burn() {
    let terms = founding_terms();
    let mut walk = three_edits(&terms);
    walk.ledger.credit(B, 2 * PRINCIPAL).unwrap();
    walk.state.supply += 2 * PRINCIPAL;
    walk_to(&mut walk, 300);
    reserve(&mut walk, [0xb1; 32], B, C);
    reserve(&mut walk, [0xb2; 32], B, D);
    // One open reservation per (reporter, commit); others may reserve.
    assert!(
        walk.ledger
            .reserve([0xb3; 32], B, target(C, 200), ZERO, 300)
            .is_err()
    );
    assert_eq!(walk.ledger.open_reservation(B, C), Some([0xb1; 32]));
    walk.skip();
    reserve(&mut walk, [0xa1; 32], REPORTER, C);
    walk.skip();
    let award = walk.ledger.author_lot(C, 0).unwrap().unwrap().amount;
    resolve(&mut walk, [0xa1; 32], REPORTER, C, award);
    walk_to(&mut walk, 332);
    let supply = walk.state.supply;
    walk.skip();
    // Fact 31 exists for C: refund. None for D: burn.
    assert_eq!(walk.ledger.spendable(B).unwrap(), PRINCIPAL);
    assert_eq!(walk.state.supply, supply - PRINCIPAL);
    assert_eq!(walk.ledger.open_reservation(B, C), None);
    assert_eq!(walk.ledger.reservation([0xb2; 32]).unwrap(), None);
    // A negative verdict burns only the principal.
    reserve(&mut walk, [0xb4; 32], B, D);
    walk.skip();
    let verdict = VerifiedVerdict::fixture(SafetyOutcome::Negative, B, target(D, 200).into(), 0);
    let (outcome, delta) = walk
        .ledger
        .resolve(100, [0xb4; 32], ZERO, walk.height, &verdict)
        .unwrap();
    assert_eq!(
        (outcome, delta.burned),
        (SafetyOutcome::Negative, PRINCIPAL)
    );
    assert!(walk.ledger.collection(D).unwrap().is_none());
    // Duplicate verdicts return the principal without collection.
    walk.ledger.credit(B, PRINCIPAL).unwrap();
    reserve(&mut walk, [0xb5; 32], B, D);
    walk.skip();
    let verdict = VerifiedVerdict::fixture(SafetyOutcome::Duplicate, B, target(D, 200).into(), 0);
    let (outcome, delta) = walk
        .ledger
        .resolve(100, [0xb5; 32], ZERO, walk.height, &verdict)
        .unwrap();
    assert_eq!((outcome, delta.burned), (SafetyOutcome::Duplicate, 0));
    assert_eq!(walk.ledger.spendable(B).unwrap(), PRINCIPAL);
}

#[test]
fn trial_headroom_is_checked_at_opening() {
    let terms = founding_terms();
    let trial = terms.trial_blocks;
    let fits = u64::MAX - 28_315 - (trial - 1);
    let mut ledger = pledged(&[], 0);
    ledger.credit(HOLDER, 1).unwrap();
    for (start, ok) in [(fits, true), (fits + 1, false)] {
        let parent = SettledLedger::from_state(
            start - 1,
            0,
            SettlementState {
                ledger: ledger.root(),
                minimum: 1,
                supply: 1,
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: ZERO,
            },
            ledger.clone(),
        )
        .unwrap();
        assert_eq!(
            parent.begin_height(&terms, context(start, false)).is_ok(),
            ok,
            "{start}"
        );
    }
}

mod registration {
    use nacre_codec::Reader;
    use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
    use nacre_rules::PledgedCore;
    use nacre_rules::admission::{
        CommitmentCore, EnrollmentContext, LiveRegistrations, PledgedCandidate,
        RegistrationCandidate, RegistrationParameters, RegistrationStart,
    };
    use nacre_rules::trials::{TrainingContext, TrialParameters};

    use super::*;
    use crate::{AuthRule, AuthorityContent, Proof, Signer, SigningContext};

    const AUTHOR: Hash = *include_bytes!("../../../tests/fixtures/authority/a-account.bin");
    const ANCHOR: Hash = [31; 32];
    const START: u64 = 10_063;

    fn key() -> HybridSecretKey {
        HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap()
    }

    fn net() -> nacre_crypto::Net {
        nacre_crypto::Net::new(1, 0).unwrap()
    }

    fn attempt() -> TrainingAttempt {
        TrainingAttempt {
            net: net(),
            anchor: ANCHOR,
            start: START,
            trial: 0,
        }
    }

    /// Enroll one self-paid single-use registration and close the height.
    /// A founding table takes only the pledged Commitment 8 record, whose
    /// signed deposit is the pledge; a plain table takes the earlier record.
    fn enroll(terms: &SettlementParameters, balance: u128) -> (SettledLedger, ClosedHeight, bool) {
        enroll_signed(terms, balance, false, None)
    }

    /// As [`enroll`], with the signed repair flag and prediction of the
    /// pledged record.
    fn enroll_signed(
        terms: &SettlementParameters,
        balance: u128,
        repair_only: bool,
        expected: Option<Hash>,
    ) -> (SettledLedger, ClosedHeight, bool) {
        let mut ledger = Ledger::new();
        ledger.bind_safety(terms.safety().copied()).unwrap();
        let mut account = Account::with_balance(balance);
        account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(AUTHOR),
                LedgerLeaf::Account(Box::new(account)),
            )
            .unwrap();
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: balance,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        };
        let parent = SettledLedger::from_state(START - 1, 0, state, ledger).unwrap();
        let block = BlockContext {
            net: net(),
            genesis: ZERO,
            parent: ANCHOR,
            pool: [33; 32],
            kind: BlockKind::Ordinary(attempt()),
        };
        let mut journal = parent.begin_height(terms, block).unwrap();
        let fee = terms.commitment.fee(START, 0, 1, false).unwrap();
        let context = TrainingContext {
            net: (1, 0),
            anchor: ANCHOR,
            start: START,
            trial: 0,
        };
        let heights = TrialParameters::default().opening(START).unwrap();
        let starts = BTreeMap::from([(
            START,
            RegistrationStart {
                context,
                heights,
                frozen: Default::default(),
            },
        )]);
        let enrollment = EnrollmentContext {
            height: journal.height(),
            last_transition: 0,
            starts: &starts,
        };
        let registration = RegistrationParameters {
            stamp_bits: 0,
            ..RegistrationParameters::default()
        };
        let policy = terms.authority_policy();
        let (verified, enrolled) = if policy.safety {
            let raw = PledgedCore {
                context,
                rules: ZERO,
                pool: [33; 32],
                author: AUTHOR,
                payer: AUTHOR,
                hidden: ZERO,
                bounty: None,
                expected,
                declaration: &[],
                fee,
                deposit: PLEDGE,
                repair_only,
                stamp: 0,
            }
            .wire();
            let auth = master(SigningPurpose::CommitSign, &raw);
            let risk = master(SigningPurpose::SafetyPledge, &raw);
            // Verification already refuses a deposit above the spendable
            // balance; the block then skips the record.
            let verified = crate::verify_pledged_commitment(
                journal.effective_parent(),
                attempt(),
                &raw,
                &auth,
                None,
                &risk,
                policy,
            )
            .ok();
            let core = PledgedCore::decode_prefix::<nacre_codec::Error>(
                &mut Reader::new(&raw),
                |_| Ok(()),
            )
            .unwrap();
            let mut signed = raw.clone();
            signed.extend(auth.to_nbe(policy.caps).unwrap());
            signed.push(0);
            signed.extend(risk.to_nbe(policy.caps).unwrap());
            let (_, enrolled) = journal
                .enroll_pledged_training(
                    registration,
                    enrollment,
                    &[PledgedCandidate {
                        signed: &signed,
                        core,
                        uses: 1,
                        structural: false,
                    }],
                    &LiveRegistrations::default(),
                    |_, _| Ok(verified.clone()),
                )
                .unwrap();
            (verified, enrolled)
        } else {
            let raw = CommitmentCore {
                context,
                rules: ZERO,
                pool: [33; 32],
                author: AUTHOR,
                payer: AUTHOR,
                hidden: ZERO,
                bounty: None,
                expected: None,
                declaration: &[],
                fee,
                stamp: 0,
            }
            .wire_for(terms.policy_version());
            let purpose = SigningPurpose::CommitSign;
            let signing = SigningContext::from_training_core(
                net(),
                purpose,
                purpose.signer_role(),
                &raw,
                terms.policy_version(),
            )
            .unwrap();
            let auth = AuthorityContent {
                signer: Signer::Master,
                initial: None,
                proof: Proof::new(vec![key().sign(signing.message()).unwrap()]).unwrap(),
            };
            let verified = crate::verify_commitment(
                journal.effective_parent(),
                attempt(),
                &raw,
                &auth,
                None,
                policy,
            )
            .unwrap();
            let core = CommitmentCore::decode_prefix_for::<nacre_codec::Error>(
                &mut Reader::new(&raw),
                terms.policy_version(),
                |reader| {
                    reader.take(reader.remaining() - 24)?;
                    Ok(())
                },
            )
            .unwrap();
            let mut signed = raw.to_vec();
            signed.extend(auth.to_nbe(policy.caps).unwrap());
            signed.push(0);
            let (_, enrolled) = journal
                .enroll_training(
                    registration,
                    enrollment,
                    &[RegistrationCandidate {
                        signed: &signed,
                        core,
                        uses: 1,
                        structural: false,
                    }],
                    &LiveRegistrations::default(),
                    |_, _| Ok(Some(verified.clone())),
                )
                .unwrap();
            (Some(verified), enrolled)
        };
        let held = verified.is_some_and(|verified| enrolled.contains_key(&verified.id()));
        let closed = journal.close_fixture(closing(&[], PRODUCER)).unwrap();
        (parent, closed, held)
    }

    /// A Master authority over a Commitment 8 core for `purpose`.
    fn master(purpose: SigningPurpose, core: &[u8]) -> AuthorityContent {
        let message = SigningMessage::from_core_version(net(), purpose, 8, core).unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: None,
            proof: Proof::new(vec![key().sign(&message).unwrap()]).unwrap(),
        }
    }

    #[test]
    fn registration_holds_the_pledge_from_spendable_principal() {
        // The real founding table selects the pledged Commitment 8 path.
        let terms = founding_terms();
        assert!(terms.authority_policy().safety);
        let fee = terms.commitment.fee(START, 0, 1, false).unwrap();
        assert!(fee > 0);
        let landing = TrialParameters::default().opening(START).unwrap().landing;
        let (parent, closed, held) = enroll(&terms, PLEDGE + fee);
        assert!(held, "exact funds register");
        let ledger = closed.settled.ledger();
        assert_eq!(ledger.spendable(AUTHOR).unwrap(), 0);
        let commit = closed
            .wallet_events
            .iter()
            .find(|event| event.kind == WalletKind::Pledge)
            .and_then(|event| event.id)
            .unwrap();
        assert_eq!(
            ledger.pledge(commit).unwrap(),
            Some(Pledge {
                author: AUTHOR,
                landing,
                principal: PLEDGE,
                landed: false
            })
        );
        let event = LedgerKey::Pledge(commit).due_key(landing + 1).unwrap();
        assert!(ledger.get(&event).unwrap().is_some());
        // Only the fee is burned; the pledge stays in supply.
        assert_eq!(closed.burned, fee);
        assert_eq!(
            closed.settled.state().supply,
            parent.state().supply - fee + BLOCK_PAY
        );
        // One unit short: the registration skips with no fee and no hold.
        let (parent, closed, held) = enroll(&terms, PLEDGE + fee - 1);
        assert!(!held);
        let ledger = closed.settled.ledger();
        assert_eq!(ledger.spendable(AUTHOR).unwrap(), PLEDGE + fee - 1);
        assert_eq!(
            (closed.burned, ledger.roles(AUTHOR).unwrap().pledges),
            (0, 0)
        );
        assert_eq!(
            closed.settled.state().supply,
            parent.state().supply + BLOCK_PAY
        );
        // A repair without a prediction can never open: with exact funds it
        // skips with no fee, no hold and no turn. With one it registers.
        let (parent, closed, held) = enroll_signed(&terms, PLEDGE + fee, true, None);
        assert!(!held);
        let ledger = closed.settled.ledger();
        assert_eq!(ledger.spendable(AUTHOR).unwrap(), PLEDGE + fee);
        assert_eq!(
            (closed.burned, ledger.roles(AUTHOR).unwrap().pledges),
            (0, 0)
        );
        assert!(
            closed
                .wallet_events
                .iter()
                .all(|event| event.kind != WalletKind::Pledge)
        );
        assert_eq!(
            closed.settled.state().supply,
            parent.state().supply + BLOCK_PAY
        );
        let (_, closed, held) = enroll_signed(&terms, PLEDGE + fee, true, Some([6; 32]));
        assert!(held, "predicted repair");
        assert_eq!(closed.burned, fee);
        assert_eq!(closed.settled.ledger().spendable(AUTHOR).unwrap(), 0);
        // A plain table registers the earlier record and charges only the fee.
        let legacy = parameters(&[]);
        let (_, closed, held) = enroll(&legacy, fee);
        assert!(held, "legacy registration");
        assert_eq!(closed.settled.ledger().spendable(AUTHOR).unwrap(), 0);
        assert!(
            closed
                .wallet_events
                .iter()
                .all(|event| event.kind != WalletKind::Pledge)
        );
    }
}

#[test]
fn zero_gain_standalone_repair_settles_and_restores() {
    let terms = founding_terms();
    let mut walk = Walk::new(&terms);
    walk.height = 199;
    walk.improvements = 3;
    walk.ledger.bind_safety(Some(TERMS)).unwrap();
    walk.pledge(C, A, 200);
    // A standalone repair clears an open roster episode.
    walk.ledger
        .set_behavior(Behavior {
            count: 1,
            cleared_through: 0,
            open_since: Some(180),
        })
        .unwrap();
    walk.ledger.credit(PRODUCER, 11).unwrap();
    walk.state.supply += 11;
    let parent = walk.parent();

    let mut block = context(200, true);
    let BlockKind::Improvement {
        attempt,
        start_root,
    } = block.kind
    else {
        unreachable!();
    };
    block.kind = BlockKind::StandaloneRepair {
        attempt,
        start_root,
    };
    let mut journal = parent.begin_height(&terms, block).unwrap();
    journal.ledger.debit(PRODUCER, 11).unwrap();
    journal.tips = 11;
    journal
        .set_clearing(ClearingInput {
            commit: C,
            episode: 180,
            before: [1; 32],
            after: [2; 32],
            count: 1,
            quality: 0,
        })
        .unwrap();
    let mut input = closing(&[], PRODUCER);
    let accepted = [award(C, A, 0)];
    input.accepted = &accepted;
    input.model = [2; 32];
    let closed = journal.close_fixture(input).unwrap();
    assert_eq!(closed.settled.improvements(), 3);
    assert_eq!(
        (closed.subsidy, closed.fund, closed.payouts.as_slice()),
        (0, 0, &[0][..])
    );
    assert_eq!(
        closed.settled.state().epoch_supply,
        parent.state().epoch_supply
    );
    assert_eq!(closed.settled.state().tail, parent.state().tail);
    assert_eq!(
        closed.settled.state().supply,
        parent.state().supply + BLOCK_PAY
    );
    let restored = SettledLedger::from_state(
        200,
        3,
        closed.settled.state().clone(),
        closed.settled.ledger().clone(),
    )
    .unwrap();
    let ledger = restored.ledger();
    let mut snapshot = Vec::new();
    ledger.write_snapshot(&mut snapshot).unwrap();
    let mut reader = nacre_codec::Reader::new(&snapshot);
    assert_eq!(u16::decode(&mut reader).unwrap(), 1);
    let count = u64::decode(&mut reader).unwrap();
    restored
        .check_snapshot_leaves((0..count).map(|_| {
            let space = u8::decode(&mut reader)?;
            let id_len = nacre_codec::VarU64::decode(&mut reader)?.0 as usize;
            let mut key = vec![space];
            key.extend_from_slice(reader.take(id_len)?);
            let key = LedgerKey::decode_exact(&key)?;
            let len = nacre_codec::VarU64::decode(&mut reader)?.0 as usize;
            Ok((key, LedgerLeaf::decode_exact_for(&key, reader.take(len)?)?))
        }))
        .unwrap();
    assert_eq!(reader.remaining(), 0);
    assert_eq!(immature(ledger, PRODUCER), 25_000_011);
    assert_eq!(ledger.accepted_commit(C).unwrap().unwrap().gain, 0);
    assert!(ledger.author_lot(C, 0).unwrap().is_none());
    assert!(ledger.pledge(C).unwrap().unwrap().landed);
    assert!(
        ledger
            .get(&LedgerKey::Pledge(C).due_key(201).unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        ledger
            .get(&LedgerKey::Pledge(C).due_key(2217).unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(ledger.safety_fund().unwrap(), 0);
    assert_eq!(ledger.clearing(C).unwrap().unwrap().funded, None);
    assert_eq!(
        ledger.order(0).unwrap().unwrap().amount,
        TERMS.repair_payment
    );
}

/// The award edit ceiling divides by the narrowest comparison width: 1544
/// on plain and policy 2 founding tables, 1008 on the policy 3 founding.
#[test]
fn award_edit_ceiling_follows_the_founding_width() {
    let money = SafetyMoney::default();
    let production = read(&ParameterTable::founding(money).unwrap().encode_to_vec()).unwrap();
    let tiny = read(
        &ParameterTable::founding_tiny(money)
            .unwrap()
            .encode_to_vec(),
    )
    .unwrap();
    let plain = read(&ParameterTable::default().encode_to_vec()).unwrap();
    assert_eq!(production.founding_rows(), Some(1008));
    assert_eq!(tiny.founding_rows(), Some(1552));
    assert_eq!(production.edits, u64::MAX / 1008);
    assert_eq!(tiny.edits, u64::MAX / 1544);
    assert_eq!(plain.edits, u64::MAX / 1544);
}
