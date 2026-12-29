//! Node pre-checks of a child read the first-use deposit at the parent rate,
//! with the derivation settlement applies at height begin.

use super::*;

/// One stored leaf's first-use deposit funding: accepted exactly when the
/// spendable balance covers `rate` per byte.
fn funds(spendable: u128, rate: u128, bytes: u128) -> bool {
    spendable >= rate * bytes
}

#[test]
fn child_prechecks_and_settlement_take_one_deposit_at_the_parent_rate() {
    const BYTES: u128 = 245;
    let founding = ParameterTable::founding_tiny(nacre_rules::SafetyMoney::default()).unwrap();
    for table in [ParameterTable::private_tiny(), founding] {
        let rules = Rules::new(&table).unwrap();
        // BaseInitial is 1, so the table's own terms carry d = 1.
        assert_eq!(rules.terms.deposit_rate(), 1);
        for (base, expected) in [
            (15_625, 1),
            (15_626, 2),
            (1_000_000, 64),
            (nacre_rewards::BASE_MAX, 64_000_000),
        ] {
            // Settlement: height begin binds these terms for the whole child.
            let settlement = rules.terms.at_base_rate(base).unwrap();
            assert_eq!(
                nacre_ledger::first_use_deposit_rate(base).unwrap(),
                settlement.deposit_rate()
            );
            let precheck = rules.terms_at(base).unwrap();
            let policy = rules.policy_at(base).unwrap();
            assert_eq!(precheck.deposit_rate(), settlement.deposit_rate());
            assert_eq!(policy, settlement.authority_policy());
            assert_eq!(precheck.deposit_rate(), expected);
            assert_eq!(policy.deposit_rate, expected);
            // Settlement's score-proof check maps the proof policy to the
            // parent rate and requires its own terms.
            assert_eq!(policy.at_base_rate(base), Ok(settlement.authority_policy()));
            // Exactly the settlement deposit funds the leaf, one unit less
            // does not, for the pre-check and settlement alike.
            let deposit = expected * BYTES;
            for spendable in [deposit, deposit - 1] {
                assert_eq!(
                    funds(spendable, policy.deposit_rate, BYTES),
                    funds(spendable, settlement.deposit_rate(), BYTES),
                );
            }
            assert!(funds(deposit, policy.deposit_rate, BYTES));
            assert!(!funds(deposit - 1, policy.deposit_rate, BYTES));
            // The table terms alone would accept the short balance above
            // 15,625.
            assert_eq!(
                funds(deposit - 1, rules.terms.deposit_rate(), BYTES),
                base > 15_625,
            );
        }
    }
}
