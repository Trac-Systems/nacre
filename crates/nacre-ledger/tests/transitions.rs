use std::collections::BTreeSet;

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_ledger::{
    Account, BlockFact, CreationCounter, DueEvent, ImmatureCredit, Ledger, LedgerKey, LedgerLeaf,
    ObjectSpace,
};
use nacre_replay::parse_hash;
use nacre_state::EMPTY_ROOT;

fn allocate(counter: &mut CreationCounter, live: &mut BTreeSet<Hash>, space: ObjectSpace) -> Hash {
    let id = counter
        .allocate_object(space, |_, id| live.contains(id))
        .unwrap();
    assert!(live.insert(id));
    id
}

fn child_call(counter: &mut CreationCounter, live: &mut BTreeSet<Hash>) -> [Hash; 2] {
    let child = allocate(counter, live, ObjectSpace::Escrow);
    // The reserved §9 digest shares the counter if a future profile enables
    // this allocation. No contract leaf is created here.
    let contract = counter
        .allocate_contract_account(|id| live.contains(id))
        .unwrap();
    assert!(live.insert(contract));
    [child, contract]
}

#[test]
fn depth_first_creation_ids_and_duplicate_checks() {
    // Independent Python H("object-id", tx || action || creation || space)
    // and H("contract-account", tx || action || creation) vectors.
    let tx = [0x12; 32];
    let mut counter = CreationCounter::new(tx, 0x1234);
    let mut live = BTreeSet::new();
    let first = allocate(&mut counter, &mut live, ObjectSpace::Lock);
    assert_eq!(counter.next_creation_index(), Some(1));
    let credit = LedgerKey::ImmatureCredit {
        unlock: 12,
        account: [3; 32],
    };
    for key in [
        LedgerKey::Account([4; 32]),
        credit,
        credit.due_key(12).unwrap(),
        LedgerKey::AcceptedCommit([3; 32]),
        LedgerKey::BlockFact { height: 1 },
    ] {
        let _ = key.state_key();
    }
    assert_eq!(counter.next_creation_index(), Some(1));
    let [nested, contract] = child_call(&mut counter, &mut live);
    let last = allocate(&mut counter, &mut live, ObjectSpace::Schedule);
    assert_eq!(counter.next_creation_index(), Some(4));
    for (actual, expected) in [
        (
            first,
            "1f29f3dcbe7c36b7da2943c9810d0ee454c1843cca82a81906176f7aa1ecf69e",
        ),
        (
            nested,
            "8d890c6d51de0cadd9f52600fcd1318604110b78704b129b84de929173717ed9",
        ),
        (
            contract,
            "833a8bf0774029d9c3348ffc268d7bb3a3ce376325f8044b11634632b6b597b6",
        ),
        (
            last,
            "3a6482f2600da522f79190c51ce5f3801a40d3e4bee60d18c087f21c65fc58c1",
        ),
    ] {
        assert_eq!(actual, parse_hash(expected).unwrap());
    }
    // A replay of this action at a live allocation cannot pass; the counter
    // remains at the failed index. After undoing the live allocation, replay
    // produces the same digest, and a new outer action restarts at zero.
    let mut replay = CreationCounter::new(tx, 0x1234);
    assert!(
        replay
            .allocate_object(ObjectSpace::Lock, |space, id| {
                assert_eq!(space, ObjectSpace::Lock);
                assert_eq!(*id, first);
                live.contains(id)
            })
            .is_err()
    );
    assert_eq!(replay.next_creation_index(), Some(0));
    live.remove(&first);
    assert_eq!(allocate(&mut replay, &mut live, ObjectSpace::Lock), first);
    assert!(
        replay
            .allocate_object(ObjectSpace::Escrow, |_, id| live.contains(id))
            .is_err()
    );
    live.remove(&nested);
    assert_eq!(
        allocate(&mut replay, &mut live, ObjectSpace::Escrow),
        nested
    );
    assert!(
        replay
            .allocate_contract_account(|id| live.contains(id))
            .is_err()
    );
    assert_eq!(replay.next_creation_index(), Some(2));
    let mut next_action = CreationCounter::new(tx, 0x1235);
    assert_eq!(next_action.next_creation_index(), Some(0));
    assert_ne!(
        allocate(&mut next_action, &mut live, ObjectSpace::Lock),
        first
    );
    for space in 0..=u8::MAX {
        assert_eq!(
            ObjectSpace::try_from(space).is_ok(),
            matches!(space, 4 | 5 | 6 | 7 | 8 | 10 | 12 | 18)
        );
    }
}

#[test]
fn permanent_fact_at_zero_gain_and_reserved_numbers() {
    let mut ledger = Ledger::new();
    let key = LedgerKey::BlockFact { height: 1 };
    let fact = LedgerLeaf::BlockFact(BlockFact {
        gain: 0,
        model: [7; 32],
    });
    ledger.insert(key, fact.clone()).unwrap();
    assert_eq!(ledger.get(&key).unwrap(), Some(fact.clone()));
    assert_eq!(ledger.holdings().unwrap(), 0);
    assert!(ledger.insert(key, fact.clone()).is_err());
    assert!(
        ledger
            .insert(LedgerKey::BlockFact { height: 0 }, fact)
            .is_err()
    );
    assert!(LedgerKey::from_parts(19, &1u64.to_le_bytes()).is_err());
}

#[test]
fn coalesced_maturity_and_checked_writes() {
    // test_economy.MonetaryVectors.test_coalesced_due_event, with Python roots.
    let account = std::array::from_fn(|i| i as u8);
    let subject = LedgerKey::ImmatureCredit {
        unlock: 105,
        account,
    };
    let due = subject.due_key(105).unwrap();
    let mut ledger = Ledger::new();
    assert!(
        ledger
            .insert(
                subject,
                LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: 11 })
            )
            .is_err()
    );
    assert!(
        ledger
            .insert(
                due,
                LedgerLeaf::Due(DueEvent::Mature {
                    amount: 11,
                    recipient: account
                })
            )
            .is_err()
    );
    assert_eq!(ledger.root(), EMPTY_ROOT);
    ledger.schedule_credit(105, account, 11).unwrap();
    assert_eq!(
        ledger.root(),
        parse_hash("6b9a1a5758c1572a6eeb377901278847d906046ce3313c931186cd2589d9de5f").unwrap()
    );
    ledger.schedule_credit(105, account, 42).unwrap();
    assert_eq!(
        ledger.root(),
        parse_hash("0294019d39af646da35130994fe8be8fc582924d09fae5a89f1048d771da8f0b").unwrap()
    );
    assert_eq!(
        ledger.get(&subject).unwrap(),
        Some(LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: 53 }))
    );
    assert_eq!(
        ledger.get(&due).unwrap(),
        Some(LedgerLeaf::Due(DueEvent::Mature {
            amount: 53,
            recipient: account
        }))
    );
    let root = ledger.root();
    assert!(ledger.schedule_credit(105, account, 0).is_err());
    assert!(ledger.schedule_credit(105, account, u128::MAX).is_err());
    assert!(
        ledger
            .update_account(account, Account::with_balance(1))
            .is_err()
    );
    assert!(
        ledger
            .insert(
                LedgerKey::Account(account),
                LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: 1 })
            )
            .is_err()
    );
    assert_eq!(ledger.root(), root);
    let key = LedgerKey::BlockFact { height: 1 };
    let leaf = LedgerLeaf::BlockFact(BlockFact {
        gain: 1,
        model: [1; 32],
    });
    ledger.insert(key, leaf.clone()).unwrap();
    let root = ledger.root();
    assert!(ledger.insert(key, leaf).is_err());
    assert_eq!(ledger.root(), root);
}

#[test]
fn sponsored_payment_account_root() {
    // SettlementProofs.setUpClass executes three sponsored transactions.
    // Reconstruct its final account leaves from the independent Python
    // balances and nonces using the fixture's public-key derivation seeds.
    let mut ledger = Ledger::new();
    for (seed, balance, expected_account, expected_value) in [
        (
            1,
            5_000_000,
            "3f1211f14ae55827275e74760aedd2cfaa0b517876fe63b162d6b8d9df774095",
            "fca4f9e9fdc39bef216cb19cf3d57e83b635ec6f93b7b8339c3ee95239ffd0d5",
        ),
        (
            3,
            3_799_967,
            "be53581b7e16d23ce823891d1d436282471f4753997554589d1e9c944ae6282b",
            "928f22caf7db8b7e6393e2882af16d023656de48c0baa5202c9bc2e8267da7a1",
        ),
    ] {
        let public = nacre_crypto::HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32])
            .unwrap()
            .public_key()
            .unwrap();
        let rule = nacre_ledger::AuthRule::Single(Box::new(public));
        let account_id = h(HashContext::Account, &rule.encode_to_vec());
        assert_eq!(account_id, parse_hash(expected_account).unwrap());
        let mut account = Account::with_balance(balance);
        account.auth = Some(rule);
        account.lanes[0] = 3;
        let key = LedgerKey::Account(account_id);
        let leaf = LedgerLeaf::Account(Box::new(account));
        assert_eq!(leaf.encoded_len(), 2211);
        assert_eq!(
            h(HashContext::StateValue, &leaf.encode_for(&key).unwrap()),
            parse_hash(expected_value).unwrap()
        );
        ledger.insert(key, leaf.clone()).unwrap();
        assert_eq!(ledger.get(&key).unwrap(), Some(leaf));
    }
    assert_eq!(
        ledger.root(),
        parse_hash("01549c6eaac24c71ac416bd0e3632dda38ca01ca069a6d7529ee7a3370d4feea").unwrap()
    );
}
