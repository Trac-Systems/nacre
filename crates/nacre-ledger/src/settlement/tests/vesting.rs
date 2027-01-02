//! Edit-author lots under the founding money profile: a quarter after the
//! review window, then six equal steps, each award on its own. The shared
//! vector `tests/fixtures/author-vesting.json` is also read by the Python
//! reference.
use nacre_codec::{Encode, SortedSet, Versioned};
use nacre_rewards::{SafetyTerms, vesting_parts};
use nacre_rules::{MAX_ROWS, ParameterRow, ParameterTable, SafetyMoney};
use serde_json::Value;
use std::collections::BTreeMap;

use super::*;

pub(super) fn vector() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/author-vesting.json")).unwrap()
}

/// Encode rows in canonical order without any schema check, so settlement's
/// own selector sees exactly these bytes.
pub(super) fn encode_rows(mut rows: Vec<ParameterRow>) -> Vec<u8> {
    rows.sort_by_key(|row| row.encode_to_vec());
    Versioned::<SortedSet<ParameterRow, MAX_ROWS>, 1>(SortedSet::new(rows).unwrap()).encode_to_vec()
}

/// The founding table (16) with the review window, the vesting step and
/// the six money rows set to `terms`, each with low = high = value. Values
/// outside the founding schema give bytes the founding selector refuses.
pub(super) fn founding_table(terms: &SafetyTerms) -> Vec<u8> {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let names = ["ReviewBlocks", "VestStep"]
        .into_iter()
        .chain(nacre_rewards::MONEY_BOUNDS.map(|bound| bound.name));
    let values = [u128::from(terms.review), u128::from(terms.step)]
        .into_iter()
        .chain(terms.money());
    let bound: BTreeMap<_, _> = names.zip(values).collect();
    let rows = table
        .rows()
        .iter()
        .cloned()
        .map(|mut row| {
            if row.file == 7
                && let Some(&value) = bound.get(row.name.as_str())
            {
                (row.value, row.low, row.high) = (value, value, value);
            }
            row
        })
        .collect();
    encode_rows(rows)
}

pub(super) fn founding_terms() -> SettlementParameters {
    SettlementParameters::from_checked_table(&founding_table(&SafetyTerms::FOUNDING)).unwrap()
}

pub(super) fn hash(value: &Value) -> Hash {
    nacre_replay::parse_hash(value.as_str().unwrap()).unwrap()
}

pub(super) fn units(value: &Value) -> u128 {
    value.as_str().unwrap().parse().unwrap()
}

pub(super) fn height(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

pub(super) fn immature(ledger: &Ledger, account: Hash) -> u128 {
    ledger.immature_credits(account).unwrap().values().sum()
}

/// Settled blocks at the listed heights; every other height only starts,
/// executing whatever is due, exactly as the next block's start would.
pub(super) struct Walk<'a> {
    pub terms: &'a SettlementParameters,
    pub ledger: Ledger,
    pub state: SettlementState,
    pub improvements: u64,
    pub height: u64,
}

impl<'a> Walk<'a> {
    pub fn new(terms: &'a SettlementParameters) -> Self {
        Self {
            terms,
            ledger: Ledger::new(),
            state: SettlementState {
                ledger: ZERO,
                minimum: 1,
                supply: 0,
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: ZERO,
            },
            improvements: 0,
            height: 0,
        }
    }

    pub fn parent(&self) -> SettledLedger {
        let mut state = self.state.clone();
        state.ledger = self.ledger.root();
        SettledLedger::from_state(self.height, self.improvements, state, self.ledger.clone())
            .unwrap()
    }

    pub fn skip(&mut self) {
        self.height += 1;
        let burned = self.ledger.process_due(self.height).unwrap();
        self.state.supply -= burned;
        self.state.ledger = self.ledger.root();
    }

    pub fn block(&mut self, producer: Hash, accepted: &[AcceptedAward]) -> ClosedHeight {
        let closed = close(&self.parent(), self.terms, producer, accepted);
        self.adopt(&closed.settled);
        closed
    }

    pub fn adopt(&mut self, settled: &SettledLedger) {
        self.ledger = settled.ledger().clone();
        self.state = settled.state().clone();
        self.improvements = settled.improvements();
        self.height = settled.height();
    }

    /// Synthetic matured funding of a registration: credit the author and
    /// hold the pledge for landing `landing`, counted in supply.
    pub fn pledge(&mut self, commit: Hash, author: Hash, landing: u64) {
        let principal = self.terms.safety().unwrap().author_pledge;
        self.ledger.credit(author, principal).unwrap();
        self.ledger
            .enroll_pledge(commit, author, landing, principal)
            .unwrap();
        self.state.supply += principal;
        self.state.ledger = self.ledger.root();
    }
}

pub(super) fn close(
    parent: &SettledLedger,
    terms: &SettlementParameters,
    producer: Hash,
    accepted: &[AcceptedAward],
) -> ClosedHeight {
    let at = parent.height() + 1;
    let block = context(at, !accepted.is_empty());
    let journal = parent.begin_height(terms, block).unwrap();
    journal.close_fixture(closing(accepted, producer)).unwrap()
}

/// Run one vector chain to `stop`, checking every height and checkpoint.
fn run_chain<'a>(terms: &'a SettlementParameters, case: &Value, stop: Option<u64>) -> Walk<'a> {
    let author = hash(&case["author"]);
    let producer = hash(&case["producer"]);
    let award_height = height(&case["award_height"]);
    let commit = [award_height as u8; 32];
    let dues: Vec<u64> = case["dues"]
        .as_array()
        .unwrap()
        .iter()
        .map(height)
        .collect();
    let checkpoints: BTreeMap<u64, &Value> = case["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (height(&row["height"]), row))
        .collect();
    let mut walk = Walk::new(terms);
    let last = stop.unwrap_or_else(|| height(&case["last"]));
    while walk.height < last {
        let at = walk.height + 1;
        let carries = at <= 130 || dues.contains(&at);
        if !carries {
            walk.skip();
        } else if at == award_height {
            let accepted = [award(commit, author, height(&case["gain"]))];
            let closed = walk.block(producer, &accepted);
            assert_eq!(closed.subsidy, units(&case["gross"]));
            assert_eq!(closed.fund, units(&case["fund_share"]));
            assert_eq!(closed.payouts, [units(&case["award"])]);
            let first = vesting_parts(at, units(&case["award"]), 2016, 4383).unwrap()[0];
            let lots: Vec<_> = closed
                .wallet_events
                .iter()
                .filter(|event| event.kind == WalletKind::AuthorLot)
                .map(|event| (event.id, event.account, event.amount, event.unlock))
                .collect();
            assert_eq!(
                lots,
                [(Some(commit), author, units(&case["award"]), Some(first.due))],
                "one lot event per award"
            );
            assert!(
                closed
                    .wallet_events
                    .iter()
                    .filter(|event| event.kind.immature_credit())
                    .all(|event| event.unlock == Some(at + 100)),
                "producer pay keeps its single unlock"
            );
        } else {
            let closed = walk.block(producer, &[]);
            // Installments and the pledge return are paid at height start.
            if let Some(index) = dues.iter().position(|due| *due == at) {
                let part =
                    vesting_parts(award_height, units(&case["award"]), 2016, 4383).unwrap()[index];
                let paid: Vec<_> = closed
                    .wallet_events
                    .iter()
                    .filter(|event| event.account == author && event.id == Some(commit))
                    .map(|event| (event.kind, event.amount, event.unlock))
                    .collect();
                let mut expected = vec![(WalletKind::Installment, part.amount, Some(part.due))];
                if index == 0 {
                    expected.push((WalletKind::PledgeReturn, units(&case["pledge"]), None));
                }
                assert_eq!(paid, expected, "{at}");
            }
        }
        if at == height(&case["pledge_registered"]) {
            walk.pledge(commit, author, award_height);
        }
        // Conservation: every held unit, locked or not, is counted once.
        assert_eq!(
            walk.ledger.outstanding().unwrap(),
            walk.state.supply,
            "{at}"
        );
        if let Some(row) = checkpoints.get(&at) {
            let lot = walk.ledger.author_lot(commit, 0).unwrap();
            let pledge = walk.ledger.pledge(commit).unwrap();
            assert_eq!(row["block"].as_bool().unwrap(), carries);
            assert_eq!(
                (
                    walk.state.supply,
                    walk.ledger.spendable(author).unwrap(),
                    lot.map_or(0, |lot| lot.unpaid),
                    pledge.map_or(0, |pledge| pledge.principal),
                    immature(&walk.ledger, author),
                    walk.ledger.spendable(producer).unwrap(),
                    immature(&walk.ledger, producer),
                    walk.ledger.safety_fund().unwrap(),
                ),
                (
                    units(&row["supply"]),
                    units(&row["author_spendable"]),
                    units(&row["author_unpaid"]),
                    units(&row["author_pledge"]),
                    units(&row["author_immature"]),
                    units(&row["producer_spendable"]),
                    units(&row["producer_immature"]),
                    units(&row["fund"]),
                ),
                "checkpoint {at}"
            );
        }
    }
    walk
}

#[test]
fn vector_schedules_and_founding_rows() {
    let vector = vector();
    assert_eq!(
        (
            height(&vector["review"]),
            height(&vector["step"]),
            height(&vector["steps"])
        ),
        (2016, 4383, 6)
    );
    let rows: Vec<_> = vector["money_rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["file"].as_u64().unwrap() as u8,
                row["name"].as_str().unwrap().to_owned(),
                row["value"].as_u64().unwrap() as u128,
                row["low"].as_u64().unwrap() as u128,
                row["high"].as_u64().unwrap() as u128,
                row["unit"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    // The ten vector rows are the founding table's 07 vesting and money
    // rows: each value is bound there once with low = high = value, and
    // each vector range is the one bound value (16 Founding amounts).
    let table = ParameterTable::decode_founding(&founding_table(&SafetyTerms::FOUNDING)).unwrap();
    let bounds: BTreeMap<_, _> = [
        nacre_rewards::REVIEW_BLOCKS,
        nacre_rewards::VEST_STEP,
        nacre_rewards::VEST_STEP_COUNT,
    ]
    .into_iter()
    .chain(nacre_rewards::MONEY_BOUNDS)
    .map(|bound| (bound.name, bound))
    .collect();
    assert_eq!(rows.len(), 10);
    for (file, name, value, low, high, unit) in &rows {
        let row = table.row(*file, name).unwrap();
        assert_eq!(
            (row.value, row.low, row.high, row.unit.as_str()),
            (*value, *value, *value, unit.as_str()),
            "{name}"
        );
        match bounds.get(name.as_str()) {
            Some(bound) => assert_eq!(
                (bound.default, bound.low, bound.high, bound.unit),
                (*value, *low, *high, unit.as_str()),
                "{name}"
            ),
            // The flag has no money bound; the founding table fixes it at 1.
            None => assert_eq!((*file, name.as_str(), *value), (7, "AuthorVesting", 1)),
        }
    }
    let terms = founding_terms();
    assert_eq!(terms.safety(), Some(&SafetyTerms::FOUNDING));
    assert!(parameters(&[]).safety().is_none());
    for case in vector["schedules"].as_array().unwrap() {
        let parts =
            vesting_parts(height(&case["origin"]), units(&case["amount"]), 2016, 4383).unwrap();
        let expected: Vec<_> = case["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|part| (height(&part[0]), units(&part[1])))
            .collect();
        let actual: Vec<_> = parts.iter().map(|part| (part.due, part.amount)).collect();
        assert_eq!(actual, expected);
    }
}

#[test]
fn one_award_pays_all_seven_parts_and_returns_the_pledge() {
    let vector = vector();
    let case = &vector["chains"]["author"];
    let terms = founding_terms();
    let walk = run_chain(&terms, case, None);
    let author = hash(&case["author"]);
    assert_eq!(
        walk.ledger.spendable(author).unwrap(),
        units(&case["award"]) + units(&case["pledge"])
    );
    assert_eq!(walk.ledger.author_lot([18; 32], 0).unwrap(), None);
    assert_eq!(walk.ledger.pledge([18; 32]).unwrap(), None);
    assert!(!walk.ledger.roles(author).unwrap().blocks_close());
    walk.parent();
}

#[test]
fn author_who_is_the_producer_keeps_mining_pay_on_its_own_unlock() {
    let vector = vector();
    let case = &vector["chains"]["author_is_producer"];
    let terms = founding_terms();
    let producer = hash(&case["producer"]);
    let award_height = height(&case["award_height"]);
    let walk = run_chain(&terms, case, Some(award_height));
    let credits = walk.ledger.immature_credits(producer).unwrap();
    assert_eq!(
        credits[&(award_height + 100)],
        BLOCK_PAY + units(&case["producer_cut"])
    );
    let lot = walk.ledger.author_lot([18; 32], 0).unwrap().unwrap();
    assert_eq!((lot.author, lot.amount), (producer, units(&case["award"])));
    assert!(
        credits.keys().all(|unlock| *unlock <= award_height + 100),
        "no lot part is an immature credit"
    );
    run_chain(&terms, case, None);
}

#[test]
fn reorg_across_a_due_height_and_an_undone_award() {
    let vector = vector();
    let case = &vector["chains"]["author"];
    let terms = founding_terms();
    let author = hash(&case["author"]);
    let producer = hash(&case["producer"]);
    let award = units(&case["award"]);
    let pledge = units(&case["pledge"]);
    let first = vesting_parts(height(&case["award_height"]), award, 2016, 4383).unwrap()[0];
    let walk = run_chain(&terms, case, Some(first.due - 1));
    let parent = walk.parent();
    let siblings: Vec<_> = [producer, hash(&vector["reorg"]["other_producer"])]
        .into_iter()
        .map(|who| close(&parent, &terms, who, &[]).settled)
        .collect();
    for sibling in &siblings {
        let lot = sibling.ledger().author_lot([18; 32], 0).unwrap().unwrap();
        assert_eq!(
            sibling.ledger().spendable(author).unwrap(),
            first.amount + pledge
        );
        assert_eq!((lot.unpaid, lot.next), (award - first.amount, 1));
        assert_eq!(sibling.state().supply, parent.state().supply + BLOCK_PAY);
        assert_eq!(
            sibling.ledger().outstanding().unwrap(),
            sibling.state().supply
        );
    }
    assert_ne!(siblings[0].ledger().root(), siblings[1].ledger().root());
    assert_eq!(parent.ledger().spendable(author).unwrap(), 0);
    assert_eq!(
        parent
            .ledger()
            .author_lot([18; 32], 0)
            .unwrap()
            .unwrap()
            .unpaid,
        award
    );
    // Undo the award itself: without the edit the pledge returns at b+1.
    let award_height = height(&case["award_height"]);
    let before = run_chain(&terms, case, Some(award_height - 1)).parent();
    let without = close(&before, &terms, producer, &[]).settled;
    assert_eq!(without.ledger().author_lot([18; 32], 0).unwrap(), None);
    assert_eq!(without.ledger().safety_fund().unwrap(), 0);
    let next = close(&without, &terms, producer, &[]).settled;
    assert_eq!(next.ledger().pledge([18; 32]).unwrap(), None);
    assert_eq!(next.ledger().spendable(author).unwrap(), pledge);
    assert_eq!(without.state().supply, before.state().supply + BLOCK_PAY);
}

#[test]
fn two_edits_by_one_author_are_separate_lots() {
    let vector = vector();
    let case = &vector["two_edits"];
    let terms = founding_terms();
    let author = hash(&case["author"]);
    let producer = hash(&case["producer"]);
    let mut walk = Walk::new(&terms);
    let at = height(&case["height"]);
    let gains = case["gains"].as_array().unwrap();
    while walk.height + 1 < at {
        walk.block(producer, &[]);
        if walk.height == 1 {
            for index in 0..gains.len() {
                walk.pledge([index as u8 + 1; 32], author, at);
            }
        }
    }
    let accepted: Vec<_> = gains
        .iter()
        .enumerate()
        .map(|(i, gain)| award([i as u8 + 1; 32], author, height(gain)))
        .collect();
    let closed = walk.block(producer, &accepted);
    assert_eq!(closed.subsidy, units(&case["gross"]));
    assert_eq!(closed.fund, units(&case["fund_share"]));
    let pay: Vec<_> = case["pay"].as_array().unwrap().iter().map(units).collect();
    assert_eq!(closed.payouts, pay);
    for (index, expected) in case["lots"].as_array().unwrap().iter().enumerate() {
        let lot = walk
            .ledger
            .author_lot([index as u8 + 1; 32], 0)
            .unwrap()
            .unwrap();
        let parts: Vec<_> = lot
            .parts(walk.ledger.safety_terms().unwrap())
            .unwrap()
            .iter()
            .map(|part| (part.due, part.amount))
            .collect();
        let expected: Vec<_> = expected
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (height(&row[0]), units(&row[1])))
            .collect();
        assert_eq!(parts, expected);
    }
    // Summing the awards first would round differently; lots never coalesce.
    let summed: Vec<_> = case["summed_first"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| units(&row[1]))
        .collect();
    let lot_sum: Vec<_> = (0..7)
        .map(|i| {
            (1..=2u8)
                .map(|commit| {
                    walk.ledger
                        .author_lot([commit; 32], 0)
                        .unwrap()
                        .unwrap()
                        .parts(walk.ledger.safety_terms().unwrap())
                        .unwrap()[i]
                        .amount
                })
                .sum::<u128>()
        })
        .collect();
    assert_ne!(lot_sum, summed);
    assert_eq!(lot_sum.iter().sum::<u128>(), summed.iter().sum::<u128>());
}
