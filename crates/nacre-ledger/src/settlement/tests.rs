//! Monetary examples use synthetic admitted inputs. The integration tests
//! exercise the complete signed transaction and header paths.
use super::*;
use crate::fixture_table::parameters;
use crate::{ImmatureCredit, TrainingAttempt};
use nacre_rewards::{BLOCK_PAY, PEAK, block_awards, canonical_reward_table};
const ZERO: Hash = [0; 32];
const PRODUCER: Hash = [0x77; 32];
const AUTHOR: Hash = [0x99; 32];
const HOLDER: Hash = [0x42; 32];

fn context(height: u64, improvement: bool) -> BlockContext {
    let net = Net::new(1, 0).unwrap();
    let attempt = TrainingAttempt {
        net,
        anchor: ZERO,
        start: if improvement { height - 17 } else { height },
        trial: 0,
    };
    BlockContext {
        net,
        genesis: ZERO,
        parent: ZERO,
        pool: ZERO,
        kind: if improvement {
            BlockKind::Improvement {
                attempt,
                start_root: ZERO,
            }
        } else {
            BlockKind::Ordinary(attempt)
        },
    }
}

impl HeightJournal<'_> {
    fn close_fixture(mut self, input: HeightClose<'_>) -> Result<ClosedHeight, SettlementError> {
        self.opened.extend(
            input
                .accepted
                .iter()
                .map(|a| (a.commit, a.author, a.bounty)),
        );
        self.settle(input, None)
    }
}

fn award(commit: Hash, author: Hash, gain: u64) -> AcceptedAward {
    AcceptedAward {
        commit,
        author,
        gain,
        bounty: None,
    }
}

fn closing<'a>(accepted: &'a [AcceptedAward], producer: Hash) -> HeightClose<'a> {
    HeightClose {
        accepted,
        gain: accepted.iter().map(|award| award.gain).sum(),
        model: ZERO,
        minimum: 1,
        upgrade: ZERO,
        producer,
    }
}

fn snapshot(
    height: u64,
    ledger: Ledger,
    supply: u128,
    epoch_supply: u128,
    tail: bool,
    base_rate: u128,
) -> SettledLedger {
    let state = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply,
        epoch_supply,
        tail,
        base_rate,
        upgrade: ZERO,
    };
    SettledLedger::from_state(height.max(17), height, state, ledger).unwrap()
}

fn funded(balance: u128) -> Ledger {
    let mut ledger = Ledger::new();
    if balance > 0 {
        ledger
            .insert(
                LedgerKey::Account(HOLDER),
                LedgerLeaf::Account(Box::new(Account::with_balance(balance))),
            )
            .unwrap();
    }
    ledger
}

#[test]
fn five_author_settlement_matches_python_ledger_bytes() {
    let supply = 20_000_000_000;
    let mut ledger = Ledger::new();
    let master = nacre_crypto::HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let miner = nacre_crypto::HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let mut account = Account::with_balance(supply);
    account.auth = Some(crate::AuthRule::Single(Box::new(
        master.public_key().unwrap(),
    )));
    ledger
        .insert(
            LedgerKey::Account(PRODUCER),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let params = parameters(&[]);
    let grant = [42; 32];
    ledger
        .open_mining_grant(
            PRODUCER,
            grant,
            &miner.public_key().unwrap(),
            13_000_000_000,
            params.deposit_rate,
        )
        .unwrap();
    let mut parent = snapshot(19_999, ledger, supply, 0, false, 1);
    parent.improvements = 12_958;
    let mut journal = parent.begin_height(&params, context(20_000, true)).unwrap();
    let accepted: Vec<_> = (0..5)
        .map(|i| award([i; 32], [0x77 + i; 32], 6000))
        .collect();
    journal.opened.extend(
        accepted
            .iter()
            .map(|award| (award.commit, award.author, award.bounty)),
    );
    let result = journal
        .settle(closing(&accepted, PRODUCER), Some(grant))
        .unwrap();
    assert_eq!(result.subsidy, 4_999_614_197);
    assert_eq!(result.bond, 10_049_228_394);
    assert_eq!(result.settled.state().supply, 25_024_614_197);
    assert_eq!(
        result.settled.ledger().root(),
        nacre_replay::parse_hash(
            "b70d181b08c13dd2de321bcdb1494bbcf0528e0283c0c7b3c8f3dfa680372d8d"
        )
        .unwrap()
    );
}

fn immature(ledger: &Ledger, unlock: u64, account: Hash) -> Option<u128> {
    ledger
        .get(&LedgerKey::ImmatureCredit { unlock, account })
        .unwrap()
        .map(|leaf| {
            let LedgerLeaf::ImmatureCredit(ImmatureCredit { amount }) = leaf else {
                panic!("expected immature credit")
            };
            amount
        })
}

#[test]
fn python_seven_checkpoints_through_the_journal() {
    // Worked no-burn parent states independently replayed by nacre_ref.rewards.
    // One holding stands for the aggregate prior issuance, avoiding millions
    // of unrelated historical fact leaves in this arithmetic test.
    let parents = [
        (275_000_000, 0, false),
        (36_285_474_993_600, 0, false),
        (46_975_574_993_600, 36_290_774_993_600, false),
        (234_383_270_380_057, 228_288_768_617_792, false),
        (1_706_096_466_270_848, 1_704_833_089_408_352, false),
        (1_839_672_801_175_059, 1_838_363_525_205_824, true),
        (6_025_533_984_134_246, 6_023_453_169_006_848, true),
    ];
    let openings = [
        0,
        0,
        46_975_574_993_600,
        228_288_768_617_792,
        1_706_096_466_270_848,
        1_838_363_525_205_824,
        6_023_453_169_006_848,
    ];
    let table = canonical_reward_table().unwrap();
    let params = parameters(&[]);
    for (index, ((check, (supply, opening, tail)), expected_opening)) in table
        .checks
        .as_slice()
        .iter()
        .zip(parents)
        .zip(openings)
        .enumerate()
    {
        let parent = snapshot(check.height - 1, funded(supply), supply, opening, tail, 1);
        let journal = parent
            .begin_height(&params, context(parent.height() + 1, true))
            .unwrap();
        assert_eq!(journal.subsidy(), check.reward);
        let closed = journal
            .close_fixture(closing(&[award([index as u8; 32], AUTHOR, 4295)], PRODUCER))
            .unwrap();
        assert_eq!(closed.subsidy, check.reward);
        let awards = block_awards(check.reward, 0).unwrap();
        assert_eq!(closed.payouts, [awards.authors]);
        assert_eq!(closed.settled.state().supply, check.closing_supply);
        assert_eq!(closed.settled.state().epoch_supply, expected_opening);
        assert_eq!(closed.settled.state().tail, index >= 4);
        assert_eq!(
            immature(
                closed.settled.ledger(),
                closed.settled.height() + 100,
                AUTHOR
            ),
            Some(awards.authors)
        );
        assert_eq!(
            closed.settled.ledger().holdings().unwrap(),
            check.closing_supply
        );
        assert_eq!(
            immature(
                closed.settled.ledger(),
                closed.settled.height() + 100,
                PRODUCER
            ),
            Some(awards.producer)
        );
        assert_eq!(parent.state().supply, supply);
    }
}

#[test]
fn rounding_and_permanent_facts_including_zero_shares() {
    let params = parameters(&[]);
    let id = [9; 32];
    let mut ledger = funded(1_000_000);
    ledger
        .open_bounty(
            id,
            HOLDER,
            crate::BountyTerms {
                amount: 1,
                test_commitment: ZERO,
                test_cost_units: 100,
                min_gain: 1,
                open_until: 18,
                reveal_by: 19,
            },
            64,
        )
        .unwrap();
    let first_window = snapshot(0, ledger, 1_000_000, 0, false, 1);
    let awards = [
        award([1; 32], AUTHOR, 6000),
        AcceptedAward {
            bounty: Some(id),
            ..award([2; 32], HOLDER, 18000)
        },
    ];
    let mut journal = first_window
        .begin_height(&params, context(18, true))
        .unwrap();
    journal.opened.extend(
        awards
            .iter()
            .map(|award| (award.commit, award.author, award.bounty)),
    );
    journal
        .post_bounty_tag(
            id,
            crate::BountyTag {
                height: 18,
                position: 1,
                commit: [2; 32],
                author: HOLDER,
                before: ZERO,
                after: ZERO,
                rules: ZERO,
            },
            100,
        )
        .unwrap();
    let closed = journal.settle(closing(&awards, PRODUCER), None).unwrap();
    assert_eq!(closed.payouts, [84_394, 253_183]);
    for (position, award) in awards.iter().enumerate() {
        assert_eq!(
            immature(closed.settled.ledger(), 118, award.author),
            Some(closed.payouts[position])
        );
        assert_eq!(
            closed
                .settled
                .ledger()
                .get(&LedgerKey::AcceptedCommit(award.commit))
                .unwrap(),
            Some(LedgerLeaf::AcceptedCommit(AcceptedCommit {
                height: 18,
                accepted_position: position as u64,
                author: award.author,
                gain: award.gain,
                bounty: award.bounty,
            }))
        );
    }
    assert_eq!(
        closed
            .settled
            .ledger()
            .get(&LedgerKey::BlockFact { height: 18 })
            .unwrap(),
        Some(LedgerLeaf::BlockFact(BlockFact {
            gain: 24000,
            model: ZERO
        }))
    );

    let mut journal = first_window
        .begin_height(&params, context(18, true))
        .unwrap();
    let mut awards = [1, 2, 3, 4, 5].map(|n| award([n; 32], AUTHOR, 6000));
    awards[4].bounty = Some(id);
    journal
        .opened
        .extend(awards.iter().map(|a| (a.commit, a.author, a.bounty)));
    journal
        .post_bounty_tag(
            id,
            crate::BountyTag {
                height: 18,
                position: 4,
                commit: awards[4].commit,
                author: AUTHOR,
                before: ZERO,
                after: ZERO,
                rules: ZERO,
            },
            100,
        )
        .unwrap();
    let closed = journal.settle(closing(&awards, PRODUCER), None).unwrap();
    let entry = closed.settled.ledger().bounty(id).unwrap().unwrap();
    assert_eq!(entry.tags.as_slice()[0].position, 4);

    // A small sticky-tail issue exercises the five-unit illustrative payout
    // using the real reward formula. A repeated author coalesces only after
    // the two-unit/two-unit/one-unit remainder ordering is decided.
    let supply = 5 * 5_256_000;
    let parent = snapshot(887905, funded(supply), supply, supply, true, 1);
    let awards = [
        award([3; 32], AUTHOR, 1),
        award([4; 32], HOLDER, 1),
        award([5; 32], AUTHOR, 1),
    ];
    let closed = parent
        .begin_height(&params, context(parent.height() + 1, true))
        .unwrap()
        .close_fixture(closing(&awards, PRODUCER))
        .unwrap();
    assert_eq!(closed.payouts, [2, 2, 1]);
    assert_eq!(immature(closed.settled.ledger(), 888006, AUTHOR), Some(3));
    assert_eq!(immature(closed.settled.ledger(), 888006, HOLDER), Some(2));

    let parent = snapshot(887905, funded(5_256_000), 5_256_000, 5_256_000, true, 1);
    let closed = parent
        .begin_height(&params, context(parent.height() + 1, true))
        .unwrap()
        .close_fixture(closing(&awards, PRODUCER))
        .unwrap();
    assert_eq!(closed.payouts, [1, 0, 0]);
    assert_eq!(immature(closed.settled.ledger(), 888006, HOLDER), None);
    for award in awards {
        assert!(
            closed
                .settled
                .ledger()
                .get(&LedgerKey::AcceptedCommit(award.commit))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn sticky_tail_after_burn_and_equality() {
    let params = parameters(&[]);
    let h = 12961;
    let tie = PEAK * 5_256_000;
    let parent = snapshot(h - 1, funded(tie), tie, 0, false, 1);
    let one = [award([1; 32], AUTHOR, 4295)];
    let closed = parent
        .begin_height(&params, context(parent.height() + 1, true))
        .unwrap()
        .close_fixture(closing(&one, PRODUCER))
        .unwrap();
    assert_eq!(closed.subsidy, PEAK);
    assert!(!closed.settled.state().tail);
    assert_eq!(closed.settled.state().epoch_supply, tie);

    // Epoch 434 actually activates at this independently reproduced opening.
    let h = 887905;
    let opening = 1_468_699_284_441_248;
    let parent = snapshot(
        h - 1,
        funded(opening),
        opening,
        1_468_131_747_364_736,
        false,
        1,
    );
    let mut journal = parent
        .begin_height(&params, context(parent.height() + 1, true))
        .unwrap();
    journal.burn_spendable(HOLDER, opening).unwrap();
    let closed = journal.close_fixture(closing(&one, PRODUCER)).unwrap();
    assert_eq!(closed.subsidy, 279_432_892);
    assert_eq!(closed.settled.state().supply, closed.subsidy + BLOCK_PAY);
    assert_eq!(closed.settled.state().epoch_supply, opening);
    assert!(closed.settled.state().tail);
    assert_eq!(
        closed
            .settled
            .begin_height(&params, context(closed.settled.height() + 1, true))
            .unwrap()
            .subsidy(),
        279_432_892
    );
    // At a later boundary, a burn-contracted branch with zero opening still
    // carries the sticky flag, even though its payment rounds to zero.
    let contracted = snapshot(h + 2015, Ledger::new(), 0, opening, true, 1);
    let closed = contracted
        .begin_height(&params, context(contracted.height() + 1, true))
        .unwrap()
        .close_fixture(closing(&one, PRODUCER))
        .unwrap();
    assert_eq!(closed.subsidy, 0);
    assert_eq!(closed.settled.state().epoch_supply, 0);
    assert!(closed.settled.state().tail);
    assert_eq!(
        immature(closed.settled.ledger(), h + 2016 + 100, AUTHOR),
        None
    );

    // From nacre_ref.rewards.reward at 12962 with a sticky tail and the
    // recorded epoch opening. The score lock prices that actual tail subsidy.
    let opening = 100_000_000_000_000;
    let parent = snapshot(12961, funded(opening), opening, opening, true, 1);
    let journal = parent
        .begin_height(&params, context(parent.height() + 1, true))
        .unwrap();
    assert_eq!(journal.subsidy(), 19_025_875);
    let bond = journal.score_bond(HOLDER).unwrap();
    assert_eq!(bond, 88_051_750);
    let closed = journal.close_fixture(closing(&one, HOLDER)).unwrap();
    assert_eq!(closed.settled.ledger().spendable(HOLDER).unwrap(), opening);
    assert_eq!(closed.bond, 0);
}

#[test]
fn supply_reconciliation_and_overflow_reject_without_installing() {
    let params = parameters(&[]);
    let parent = snapshot(50, funded(u128::MAX), u128::MAX, 0, false, 1);
    let mut invalid = parent.state().clone();
    invalid.supply -= 1;
    assert!(SettledLedger::from_state(50, 5, invalid, parent.ledger().clone()).is_err());
    let mut invalid = parent.state().clone();
    invalid.epoch_supply = 1;
    // The range check uses improvements even if the height is past Ramp.
    assert!(SettledLedger::from_state(20_000, 5, invalid, parent.ledger().clone()).is_err());
    let accepted = [award([88; 32], AUTHOR, 17180)];
    let journal = parent.begin_height(&params, context(51, true)).unwrap();
    assert!(journal.close_fixture(closing(&accepted, PRODUCER)).is_err());
    assert_eq!(parent.ledger().holdings().unwrap(), u128::MAX);
    assert_eq!(parent.ledger().root(), parent.state().ledger);
    assert_eq!(
        parent
            .ledger()
            .get(&LedgerKey::BlockFact { height: 51 })
            .unwrap(),
        None
    );

    let parent = snapshot(50, funded(1000), 1000, 0, false, 1);
    let mut journal = parent.begin_height(&params, context(51, false)).unwrap();
    let holder = Account::with_balance(998);
    let recipient = Account::with_balance(2);
    assert!(
        journal
            .apply_account_changes([(HOLDER, holder.clone())])
            .is_err()
    );
    assert!(
        journal
            .apply_account_changes([(HOLDER, holder.clone()), (HOLDER, holder.clone())])
            .is_err()
    );
    assert!(journal.burn_spendable(HOLDER, 1001).is_err());
    assert_eq!(journal.ledger().root(), parent.state().ledger);
    journal
        .apply_account_changes([(HOLDER, holder), (AUTHOR, recipient)])
        .unwrap();
    journal.burn_spendable(HOLDER, 2).unwrap();
    let settled = journal
        .settle(closing(&[], PRODUCER), None)
        .unwrap()
        .settled;
    assert_eq!(settled.ledger().spendable(HOLDER).unwrap(), 996);
    assert_eq!(settled.ledger().spendable(AUTHOR).unwrap(), 2);
    assert_eq!(settled.state().supply, 998 + BLOCK_PAY);
}

#[test]
fn score_return_and_award_maturity_at_the_same_height_remain_separate() {
    let params = parameters(&[]);
    let mut ledger = funded(8_000_000_000);
    let primary = nacre_crypto::HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let mining = nacre_crypto::HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let mut account = ledger.account(HOLDER).unwrap().unwrap();
    account.auth = Some(crate::AuthRule::Single(Box::new(
        primary.public_key().unwrap(),
    )));
    ledger.update_account(HOLDER, account).unwrap();
    ledger
        .open_mining_grant(
            HOLDER,
            [42; 32],
            &mining.public_key().unwrap(),
            3_000_000_000,
            params.deposit_rate,
        )
        .unwrap();
    ledger.schedule_credit(534, HOLDER, 17).unwrap();
    let mut state = snapshot(508, ledger, 8_000_000_017, 0, false, 1);
    state.improvements = 0;

    let mut j = state.begin_height(&params, context(509, true)).unwrap();
    let accepted = [award([9; 32], HOLDER, 17180)];
    j.opened.push(([9; 32], HOLDER, None));
    let keyless = j.clone().settle(closing(&accepted, HOLDER), None).unwrap();
    assert_eq!(keyless.bond, 0);
    let result = j
        .settle(closing(&accepted, HOLDER), Some([42; 32]))
        .unwrap();
    assert_eq!(result.bond, 50_771_604);
    let entry = |ledger: &Ledger| ledger.mining_grant(HOLDER).unwrap().unwrap();
    assert_eq!(entry(state.ledger()).free, 3_000_000_000);
    assert_eq!(entry(result.settled.ledger()).locked, 50_771_604);
    assert_eq!(entry(keyless.settled.ledger()), entry(state.ledger()));
    let alternative = state
        .begin_height(&params, context(509, false))
        .unwrap()
        .settle(closing(&[], HOLDER), None)
        .unwrap();
    assert_eq!(entry(alternative.settled.ledger()), entry(state.ledger()));
    assert_eq!(
        immature(result.settled.ledger(), 609, HOLDER),
        Some(25_385_802)
    );
    assert_eq!(
        immature(alternative.settled.ledger(), 609, HOLDER),
        Some(BLOCK_PAY)
    );
    let mut ledger = result.settled.ledger().clone();
    let spendable = ledger.spendable(HOLDER).unwrap();
    ledger.process_due(516).unwrap();
    assert_eq!(immature(&ledger, 534, HOLDER), Some(17));
    assert_eq!(entry(&ledger).locked, 50_771_604);
    ledger.process_due(534).unwrap();
    assert_eq!(immature(&ledger, 534, HOLDER), None);
    assert_eq!(ledger.spendable(HOLDER).unwrap(), spendable + 17);
    assert_eq!(entry(&ledger).free, 3_000_000_000);
    assert_eq!(entry(&ledger).locked, 0);
    let matured = ledger.root();
    ledger.process_due(534).unwrap();
    assert_eq!(ledger.root(), matured);
    assert_eq!(immature(result.settled.ledger(), 534, HOLDER), Some(17));
    assert_eq!(entry(result.settled.ledger()).locked, 50_771_604);
}

#[test]
fn first_two_improvements_mature_at_work_heights_even_during_empty_trials() {
    let params = parameters(&[]);
    let mut parent = SettledLedger::from_state(
        0,
        0,
        SettlementState {
            ledger: ZERO,
            minimum: 1,
            supply: 0,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        },
        Ledger::new(),
    )
    .unwrap();
    for height in 1u64..=126 {
        let success = matches!(height, 18 | 26);
        let attempt = TrainingAttempt {
            net: Net::new(1, 0).unwrap(),
            anchor: ZERO,
            start: if success { height - 17 } else { height },
            trial: 0,
        };
        let kind = if success {
            BlockKind::Improvement {
                attempt,
                start_root: ZERO,
            }
        } else {
            BlockKind::Ordinary(attempt)
        };
        let j = parent
            .begin_height(
                &params,
                BlockContext {
                    kind,
                    ..context(height, false)
                },
            )
            .unwrap();
        let accepted = [award([height as u8; 32], AUTHOR, 17180)];
        let input = closing(if success { &accepted } else { &[] }, PRODUCER);
        let closed = j.close_fixture(input).unwrap();
        assert_eq!(
            closed.subsidy,
            match height {
                18 => 385802,
                26 => 771604,
                _ => 0,
            }
        );
        parent = closed.settled;
        assert_eq!(
            parent.ledger().spendable(PRODUCER).unwrap(),
            u128::from(height.saturating_sub(100)) * BLOCK_PAY
                + if height >= 118 { 48_225 } else { 0 }
                + if height >= 126 { 96_450 } else { 0 }
        );
        assert_eq!(
            parent.ledger().spendable(AUTHOR).unwrap(),
            match height {
                1..=117 => 0,
                118..=125 => 337_577,
                _ => 1_012_731,
            }
        );
    }
    assert_eq!(parent.improvements(), 2);
    assert_eq!(parent.state().supply, 3_151_157_406);
    assert!(
        parent
            .ledger()
            .account(AUTHOR)
            .unwrap()
            .unwrap()
            .auth
            .is_none()
    );
}

#[test]
fn signed_transactions_match_python_receipts_work_events_and_roots() {
    use crate::SignedTx;
    use nacre_codec::{BoundedBytes, BoundedString, Encode, Reader, VarU64};

    let mut cases = Reader::new(include_bytes!(
        "../../tests/fixtures/transaction-parity.nbe"
    ));
    let count = VarU64::decode(&mut cases).unwrap().0;
    let mut previous = std::collections::BTreeMap::new();
    for _ in 0..count {
        let label = BoundedString::<128>::decode(&mut cases)
            .unwrap()
            .into_inner();
        let height = u64::decode(&mut cases).unwrap();
        // The parent base rate; the height derives its deposit rate from it.
        let base = u128::decode(&mut cases).unwrap();
        let exam_deposit = u128::decode(&mut cases).unwrap();
        let header_bytes = u32::decode(&mut cases).unwrap();
        let authority_bytes = u32::decode(&mut cases).unwrap();
        let reveal_bytes = u32::decode(&mut cases).unwrap();
        let terms = parameters(&[
            (8, "ExamDeposit", exam_deposit),
            (6, "HeaderBytes", u128::from(header_bytes)),
            (6, "AuthorityBytes", u128::from(authority_bytes)),
            (6, "RevealBytes", u128::from(reveal_bytes)),
        ]);
        let pool = Hash::decode(&mut cases).unwrap();
        let rules = Hash::decode(&mut cases).unwrap();
        let supply = u128::decode(&mut cases).unwrap();
        let root = Hash::decode(&mut cases).unwrap();
        let leaves = VarU64::decode(&mut cases).unwrap().0;
        let mut ledger = Ledger::new();
        for _ in 0..leaves {
            let typed = BoundedBytes::<65>::decode(&mut cases).unwrap();
            let key = LedgerKey::decode_exact(typed.as_slice()).unwrap();
            let bytes = BoundedBytes::<1_048_576>::decode(&mut cases).unwrap();
            let value = LedgerLeaf::decode_exact_for(&key, bytes.as_slice()).unwrap();
            ledger.write_object(key, value, false).unwrap();
        }
        let ledger = previous.get(&root).cloned().unwrap_or(ledger);
        let parent = SettledLedger::from_state(
            height - 1,
            0,
            SettlementState {
                ledger: root,
                minimum: 1,
                supply,
                epoch_supply: 0,
                tail: false,
                base_rate: base,
                upgrade: ZERO,
            },
            ledger,
        )
        .unwrap_or_else(|e| panic!("{label}: {e}"));
        let block = BlockContext {
            pool,
            ..context(height, false)
        };
        let mut journal = parent.begin_height(&terms, block).unwrap();
        let signed = BoundedBytes::<65_536>::decode(&mut cases).unwrap();
        let expected = Option::<BoundedBytes<4096>>::decode(&mut cases).unwrap();
        let units = u64::decode(&mut cases).unwrap();
        let burned = u128::decode(&mut cases).unwrap();
        let raw_work = u128::decode(&mut cases).unwrap();
        let root = Hash::decode(&mut cases).unwrap();
        let tx = SignedTx::read(
            &mut Reader::new(signed.as_slice()),
            terms.authority_policy(),
        );
        let Some(expected) = expected else {
            assert!(tx.is_err(), "{label}");
            assert!(journal.receipts().is_empty(), "{label}");
            assert_eq!(journal.ledger().root(), root, "{label}");
            continue;
        };
        let tx = tx.unwrap_or_else(|e| panic!("{label}: {e}"));
        let review = if matches!(tx.tags(), [25..=35]) {
            Some(
                journal
                    .clone()
                    .review_ownership(&tx)
                    .unwrap_or_else(|e| panic!("{label}: {e}")),
            )
        } else {
            None
        };
        journal
            .include_transaction(&tx.request(block.net, base))
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        let settled = match tx.tags() {
            [42 | 43] => journal.execute_mining_grant(),
            [56] => journal.execute_seal(),
            _ => journal.execute_actions_with_context(
                |proposal, _| {
                    Ok(proposal
                        .check_posting(rules, height, nacre_rules::UpgradeTerms::default())
                        .is_ok())
                },
                |bounty, _| {
                    assert!(bounty.tags.as_slice().is_empty(), "{label}");
                    Ok(Some(Vec::new()))
                },
                terms.score_budget,
            ),
        };
        settled.unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(
            journal.receipts()[0].encode_to_vec(),
            expected.as_slice(),
            "{label}"
        );
        assert_eq!(journal.billed_work, units, "{label}");
        assert_eq!(journal.burned, burned, "{label}");
        assert_eq!(raw_work, 0, "{label}");
        assert_eq!(journal.ledger().root(), root, "{label}");
        if let Some(review) = review {
            assert_eq!(review.receipt, journal.receipts()[0], "{label}");
            assert_eq!(review.burn + review.receipt.fee_burned, burned, "{label}");
            for change in review.changes {
                assert_eq!(
                    change.before,
                    journal.effective_parent().get(&change.key).unwrap(),
                    "{label}"
                );
                assert_eq!(
                    change.after,
                    journal.ledger().get(&change.key).unwrap(),
                    "{label}"
                );
            }
        }
        assert_eq!(
            journal.ledger().outstanding().unwrap() + burned,
            supply,
            "{label}"
        );
        previous.insert(root, journal.ledger().clone());
    }
    assert_eq!(cases.remaining(), 0);
}

mod claims;
mod flow;
mod money;
mod ownership;
mod provider;
mod vesting;

#[test]
fn bounty_500_keeps_frozen_terms_and_checks_zero_shares() {
    use crate::{
        AssetLimit, AuthorityAction, BountySequence, BountyTag, BountyTerms, BountyTest, Proof,
        SessionGrant, Signer, TransactionRequest, TxParticipant, TxSender,
    };
    use nacre_codec::{Encode, List, SortedSet};
    use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};

    let master = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let session = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let origin = parameters(&[]);
    // The per-byte factor is fixed; a parent rate of 31250 gives deposit rate 2.
    let contracted = origin.at_base_rate(31_250).unwrap();
    assert_ne!(origin.deposit_rate(), contracted.deposit_rate());
    let mut ledger = funded(30_000_000);
    let mut account = ledger.account(HOLDER).unwrap().unwrap();
    account.auth = Some(crate::AuthRule::Single(Box::new(
        master.public_key().unwrap(),
    )));
    ledger.update_account(HOLDER, account).unwrap();
    let parent = snapshot(499, ledger, 30_000_000, 0, false, 1);
    let file = |journal: &mut HeightJournal<'_>, nonce, action: &[u8], session_key: bool| {
        let net = Net::new(1, 0).unwrap();
        let mut core = 1u16.encode_to_vec();
        1u32.encode(&mut core);
        0u32.encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: HOLDER,
                lane: u16::from(session_key),
                nonce,
                initial: None,
            },
            signer: if session_key {
                Signer::Session { key_id: 0 }
            } else {
                Signer::Master
            },
        }
        .encode_with_caps(journal.terms.authority_policy().caps, &mut core)
        .unwrap();
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        2_000_000u64.encode(&mut core);
        journal.height().encode(&mut core);
        core.extend([0, 1]);
        core.extend_from_slice(action);
        core.push(0);
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let key = if session_key { &session } else { &master };
        let proof = Proof::new(vec![key.sign(&message).unwrap()]).unwrap();
        journal
            .include_transaction(&TransactionRequest {
                net,
                core: &core,
                sender_proof: &proof,
                payer_proof: None,
                base_rate: 1,
            })
            .unwrap()
            .id()
    };
    let grant = AuthorityAction::AddSessionKey(Box::new(SessionGrant {
        key: Box::new(session.public_key().unwrap()),
        co_key: None,
        expiry_height: 600,
        max_per_day: List::new(vec![AssetLimit {
            asset: ZERO,
            limit: 10_000_000,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![AUTHOR]).unwrap()),
        actions: 1 << 24,
        lane: 1,
        calls: SortedSet::new(Vec::new()).unwrap(),
    }));
    let test = BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let terms = BountyTerms {
        amount: 1,
        test_commitment: test.hash(),
        test_cost_units: 100,
        min_gain: 1,
        open_until: 518,
        reveal_by: 534,
    };
    let mut opened = parent.begin_height(&origin, context(500, false)).unwrap();
    file(&mut opened, 0, &grant.encode_to_vec(), false);
    opened.execute_actions().unwrap();
    assert_eq!(opened.receipts()[0].outcome, Outcome::Success);
    let mut action = vec![22];
    terms.encode(&mut action);
    let tx = file(&mut opened, 1, &action, false);
    opened.execute_actions().unwrap();
    assert_eq!(opened.receipts()[1].outcome, Outcome::Success);
    let id = nacre_state::object_id(&tx, 0, 0, 7);
    let record = opened.ledger().bounty(id).unwrap().unwrap();
    assert_eq!(record.rate, origin.deposit_rate());
    assert_eq!(record.terms, terms);
    let snapshot_at = |height, ledger: &Ledger| {
        snapshot(
            height,
            ledger.clone(),
            ledger.outstanding().unwrap(),
            0,
            false,
            1,
        )
    };

    let parent = snapshot_at(517, opened.ledger());
    let mut tagged = parent
        .begin_height(&contracted, context(518, true))
        .unwrap();
    for (position, author) in [AUTHOR, PRODUCER, HOLDER].into_iter().enumerate() {
        let commit = [position as u8; 32];
        tagged.opened.push((commit, author, Some(id)));
        let posting = tagged.post_bounty_tag(
            id,
            BountyTag {
                height: 518,
                position: position as u64,
                commit,
                author,
                before: ZERO,
                after: ZERO,
                rules: ZERO,
            },
            100,
        );
        assert_eq!(posting.is_ok(), position < 2);
    }
    let record = tagged.ledger().bounty(id).unwrap().unwrap();
    assert_eq!(record.rate, origin.deposit_rate());
    assert_eq!(
        record.deposit,
        crate::BountyRecord::deposit(origin.deposit_rate()).unwrap()
    );
    assert_eq!(record.tags.as_slice().len(), 2);

    let mut reveal = vec![23];
    id.encode(&mut reveal);
    test.encode(&mut reveal);
    for (height, expected) in [(534, Outcome::Success), (535, Outcome::Reverted(0))] {
        let parent = snapshot_at(height - 1, tagged.ledger());
        let mut journal = parent
            .begin_height(&contracted, context(height, false))
            .unwrap();
        file(&mut journal, 2, &reveal, false);
        journal
            .execute_actions_with_context(
                |_, _| unreachable!(),
                |contract, revealed| {
                    assert_eq!(contract, &record);
                    assert_eq!(revealed.hash(), terms.test_commitment);
                    Ok(Some(vec![7, 3]))
                },
                100,
            )
            .unwrap();
        assert_eq!(journal.receipts()[0].outcome, expected);
    }
    let parent = snapshot_at(534, tagged.ledger());
    let mut settled = parent
        .begin_height(&contracted, context(535, false))
        .unwrap();
    let mut action = vec![24];
    id.encode(&mut action);
    file(&mut settled, 0, &action, true);
    settled.execute_actions().unwrap();
    assert_eq!(settled.receipts()[0].outcome, Outcome::Reverted(0));
    assert_eq!(settled.ledger().bounty(id).unwrap(), Some(record));
    let mut settled = parent
        .begin_height(&contracted, context(535, false))
        .unwrap();
    file(&mut settled, 2, &action, false);
    settled.execute_actions().unwrap();
    assert_eq!(settled.receipts()[0].outcome, Outcome::Success);
    let Some(LedgerLeaf::BountyFact(fact)) =
        settled.ledger().get(&LedgerKey::BountyFact(id)).unwrap()
    else {
        panic!("missing bounty fact");
    };
    assert!(!fact.revealed);
    assert_eq!(fact.refund, 0);
    assert_eq!(
        fact.payees.as_slice(),
        &[
            crate::BountyPayee {
                account: AUTHOR,
                amount: 1
            },
            crate::BountyPayee {
                account: PRODUCER,
                amount: 0
            },
        ]
    );
}
