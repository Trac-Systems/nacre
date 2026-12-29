use nacre_rewards::*;
use num_bigint::BigUint;
use proptest::prelude::*;

const TAIL_DIVISOR: u128 = 5_256_000;

fn epoch_start(epoch: u64) -> u64 {
    RAMP + 1 + epoch * EPOCH
}

fn settle(height: u64, parent: MonetaryState, burns: u128) -> (u128, MonetaryState) {
    let (subsidy, epoch_supply, tail) = reward(height, parent).unwrap();
    let supply =
        closing_supply(parent.supply, burns, block_awards(subsidy, 0).unwrap().mint).unwrap();
    (
        subsidy,
        MonetaryState {
            supply,
            epoch_supply,
            tail,
        },
    )
}

#[test]
#[ignore = "replays all 5,256,000 improvements through the reward function"]
fn reproduce_no_burn_schedule_through_year_100() {
    // Gross issuance in basis points, rounded directly from integer units.
    let years = [
        (1, 4_406_178_967, 234_387_701_559_024, None),
        (2, 3_706_167_524, 462_568_206_890_400, Some(9_735)),
        (4, 2_622_109_792, 822_824_863_439_424, Some(2_526)),
        (10, 922_440_713, 1_430_090_221_691_040, Some(505)),
        (20, 349_764_749, 1_839_673_175_939_808, Some(188)),
        (50, 577_328_555, 3_034_691_285_723_808, Some(153)),
        (100, 1_146_014_682, 6_025_535_155_148_928, Some(127)),
    ];
    let table = canonical_reward_table().unwrap();
    let mut checks = table.checks.as_slice().iter().peekable();
    let mut years = years.into_iter().peekable();
    let mut parent = MonetaryState::default();
    let mut opening_year_supply = 0;
    let mut first_tail = None;
    assert_eq!(reward(0, parent).unwrap(), (0, 0, 0));
    for height in 1..=100 * YEAR {
        parent.supply = closing_supply(parent.supply, 0, 11 * BLOCK_PAY).unwrap();
        let (subsidy, next) = settle(height, parent, 0);
        if height <= RAMP {
            assert_eq!(next.epoch_supply, 0);
            assert_eq!(next.tail, 0);
        }
        if (epoch_start(0)..epoch_start(1)).contains(&height) {
            assert_eq!(subsidy, PEAK);
            assert_eq!(next.epoch_supply, 36_290_774_993_600);
        }
        if height == epoch_start(410) {
            assert_eq!(next.epoch_supply, 1_704_833_089_408_352);
            assert_eq!(decay_rate(410).unwrap(), 326_675_031);
            assert_eq!(parent.supply / TAIL_DIVISOR, 324_359_415);
            assert_eq!(subsidy, 326_675_031);
            assert_eq!(next.tail, 0);
        }
        if height == epoch_start(411) {
            assert_eq!(height, 841_537);
            assert_eq!(next.epoch_supply, 1_706_096_466_270_848);
            assert_eq!(decay_rate(411).unwrap(), 324_508_482);
            assert_eq!(parent.supply / TAIL_DIVISOR, 324_599_784);
            assert_eq!(subsidy, 324_599_784);
            assert_eq!(next.tail, 1);
        }
        if next.tail == 1 && first_tail.is_none() {
            first_tail = Some(height);
        }
        if let Some(check) = checks.peek().filter(|check| check.height == height) {
            assert_eq!(subsidy, check.reward);
            assert_eq!(next.supply, check.closing_supply);
            checks.next();
        }
        if height % YEAR == 0 {
            let year = height / YEAR;
            if let Some((_, last_reward, closing, gross)) = years.peek().filter(|row| row.0 == year)
            {
                assert_eq!(subsidy, *last_reward, "year {year}");
                assert_eq!(next.supply, *closing, "year {year}");
                if let Some(gross) = gross {
                    let issuance = next.supply - opening_year_supply;
                    let rounded =
                        (issuance * 10_000 + opening_year_supply / 2) / opening_year_supply;
                    assert_eq!(rounded, *gross, "year {year}");
                }
                years.next();
            }
            opening_year_supply = next.supply;
        }
        parent = next;
    }
    assert_eq!(first_tail, Some(841_537));
    assert!(checks.next().is_none());
    assert!(years.next().is_none());
}

#[test]
fn burn_dependent_opening_tie_sticky_switch_and_rollback() {
    let h = epoch_start(411);
    let a = decay_rate(411).unwrap();
    let tie = a * TAIL_DIVISOR;
    let parent = MonetaryState {
        supply: tie,
        epoch_supply: u128::MAX,
        tail: 0,
    };
    // Equality leaves tail off. Even a supply change mid-epoch cannot turn it on.
    assert_eq!(reward(h, parent).unwrap(), (a, tie, 0));
    let mid_epoch = MonetaryState {
        supply: tie + TAIL_DIVISOR * 10,
        epoch_supply: tie,
        tail: 0,
    };
    assert_eq!(reward(h + 1, mid_epoch).unwrap(), (a, tie, 0));
    // The branch that opens just above the threshold activates the flag.
    let opening = tie + TAIL_DIVISOR;
    let activation_parent = MonetaryState {
        supply: opening,
        ..parent
    };
    let (subsidy, activated) = settle(h, activation_parent, opening - 5);
    assert_eq!(subsidy, a + 1);
    assert_eq!(activated.epoch_supply, opening);
    assert_eq!(activated.tail, 1);
    assert_eq!(reward(h + 1, activated).unwrap(), (a + 1, opening, 1));
    // At a later epoch boundary, burns can lower the tail payment to zero.
    let contracted = MonetaryState {
        supply: TAIL_DIVISOR - 1,
        ..activated
    };
    assert_eq!(
        reward(h + EPOCH, contracted).unwrap(),
        (0, TAIL_DIVISOR - 1, 1)
    );
    // Restore the parent from the alternative branch and recompute the flag.
    assert_eq!(reward(h, parent).unwrap(), (a, tie, 0));
    // A lower opening balance can defer the switch beyond the no-burn height.
    let lower = MonetaryState {
        supply: tie - 1,
        ..parent
    };
    assert_eq!(reward(h, lower).unwrap(), (a, tie - 1, 0));
}

#[test]
fn zero_decay_and_large_height() {
    let h = epoch_start(3357);
    let parent = MonetaryState {
        supply: TAIL_DIVISOR - 1,
        ..MonetaryState::default()
    };
    assert_eq!(reward(h, parent).unwrap(), (0, TAIL_DIVISOR - 1, 0));
    let parent = MonetaryState {
        supply: TAIL_DIVISOR,
        ..parent
    };
    assert_eq!(reward(h + EPOCH, parent).unwrap(), (1, TAIL_DIVISOR, 1));
    let parent = MonetaryState {
        tail: 1,
        supply: u128::MAX,
        epoch_supply: u128::MAX,
    };
    let (subsidy, opening, flag) = reward(u64::MAX, parent).unwrap();
    assert_eq!(subsidy, u128::MAX / TAIL_DIVISOR);
    assert_eq!(opening, u128::MAX);
    assert_eq!(flag, 1);
    assert_eq!(
        closing_supply(parent.supply, 0, subsidy),
        Err(Error::Arithmetic)
    );
    assert_eq!(closing_supply(1, 2, PEAK), Err(Error::Arithmetic));
    assert_eq!(closing_supply(u128::MAX, subsidy, subsidy), Ok(u128::MAX));
    assert_eq!(
        reward(1, MonetaryState { tail: 2, ..parent }),
        Err(Error::InvalidMonetaryState)
    );
}

#[test]
fn payout_examples_and_invalid_gains() {
    assert_eq!(split_reward(5, &[1, 1, 1], 3).unwrap(), [2, 2, 1]);
    assert_eq!(
        split_reward(
            block_awards(385_802, 11).unwrap().authors,
            &[1024, 3072],
            4096
        )
        .unwrap(),
        [84_394, 253_183]
    );
    assert_eq!(
        split_reward(
            block_awards(385_802, 11).unwrap().authors,
            &[600, 500],
            1100
        )
        .unwrap(),
        [184_133, 153_444]
    );
    assert_eq!(split_reward(0, &[1, 2], 3).unwrap(), [0, 0]);
    assert_eq!(split_reward(1, &[1, 2], 3).unwrap(), [0, 1]);
    assert_eq!(
        split_reward(u128::MAX, &[u64::MAX], u64::MAX).unwrap(),
        [u128::MAX]
    );
    let parts = split_reward(u128::MAX, &[1, u64::MAX - 1], u64::MAX).unwrap();
    assert_eq!(parts.iter().sum::<u128>(), u128::MAX);
    for (gains, total) in [
        (&[][..], 0),
        (&[0], 0),
        (&[1, 0], 1),
        (&[1, 2], 2),
        (&[u64::MAX, 1], u64::MAX),
        (&[1, 1, 1, 1, 1], 5),
    ] {
        assert_eq!(split_reward(5, gains, total), Err(Error::InvalidGain));
    }
    assert_eq!(
        split_reward_with_limit(5, &[1, 1, 1, 1, 1], 5, 5).unwrap(),
        [1; 5]
    );
    assert_eq!(
        split_reward_with_limit(17, &[1; 17], 17, 17).unwrap(),
        [1; 17]
    );
    assert!(split_reward_with_limit(17, &[1; 17], 17, 16).is_err());
}

proptest! {
    #[test]
    fn payout_matches_direct_biguint_division(pool in any::<u128>(), gains in prop::collection::vec(1u64..=u64::MAX / 16, 1..=16)) {
        let total: u64 = gains.iter().sum();
        let denominator = BigUint::from(total);
        let pool_big = BigUint::from(pool);
        let mut remainders = Vec::new();
        let mut expected = Vec::new();
        for (i, &gain) in gains.iter().enumerate() {
            let product = &pool_big * BigUint::from(gain);
            expected.push(u128::try_from(&product / &denominator).unwrap());
            remainders.push((i, product % &denominator));
        }
        let extra = (pool - expected.iter().sum::<u128>()) as usize;
        remainders.sort_by(|(i, a), (j, b)| b.cmp(a).then_with(|| i.cmp(j)));
        for (i, _) in remainders.into_iter().take(extra) {
            expected[i] += 1;
        }
        prop_assert_eq!(split_reward_with_limit(pool, &gains, total, 16).unwrap(), expected);
    }
}

#[test]
fn base_rate_and_transaction_fee() {
    assert_eq!(next_base_rate(80, 0), Ok(70));
    assert_eq!(next_base_rate(80, FEE_TARGET), Ok(80));
    assert_eq!(next_base_rate(80, FEE_LIMIT), Ok(90));
    assert_eq!(next_base_rate(1, 0), Ok(1));
    assert_eq!(next_base_rate(1, FEE_TARGET + 1), Ok(2));
    assert_eq!(next_base_rate(80, FEE_TARGET - 1), Ok(79));
    assert_eq!(next_base_rate(BASE_MAX, FEE_LIMIT), Ok(BASE_MAX));
    assert_eq!(next_base_rate(0, 0), Err(Error::InvalidBaseRate));
    assert_eq!(next_base_rate(BASE_MAX + 1, 0), Err(Error::InvalidBaseRate));
    assert_eq!(
        next_base_rate(1, FEE_LIMIT + 1),
        Err(Error::InvalidBilledWork)
    );
    let parameters = FeeParameters {
        target: 1024,
        limit: 2048,
        adjustment: 2,
        base_min: 5,
        base_initial: 10,
        base_max: 20,
    };
    assert_eq!(parameters.next_base_rate(18, 2048), Ok(20));
    assert_eq!(parameters.next_base_rate(6, 0), Ok(5));
    assert_eq!(
        parameters.next_base_rate(4, 1024),
        Err(Error::InvalidBaseRate)
    );
    assert_eq!(
        FeeParameters {
            limit: 2049,
            ..parameters
        }
        .validate(),
        Err(Error::InvalidParameters)
    );
    assert_eq!(
        FeeParameters {
            adjustment: 0,
            ..parameters
        }
        .validate(),
        Err(Error::InvalidParameters)
    );
    assert_eq!(
        transaction_fee(1, 8192, 11),
        // One ceiling per bill: ceil(1 x 8192 / 1000000) = 1.
        Ok(TransactionFee {
            burned: 1,
            tip: 11,
            total: 12
        })
    );
    assert_eq!(transaction_fee(1, 0, 0), Err(Error::InvalidBilledWork));
    assert_eq!(transaction_fee(1, 1, u128::MAX), Err(Error::Arithmetic));
}

#[test]
fn all_work_blocks_pay_and_tips_are_transfers() {
    let mut parent = MonetaryState::default();
    let mut improvements = 0;
    for height in 1..=26 {
        if matches!(height, 9 | 26) {
            improvements += 1;
            let (reward, next) = settle(improvements, parent, 0);
            assert_eq!(reward, if height == 9 { 385802 } else { 771604 });
            parent = next;
        } else {
            parent.supply = closing_supply(parent.supply, 0, BLOCK_PAY).unwrap();
        }
        if height == 9 {
            assert_eq!(parent.supply, 225_385_802);
        }
    }
    assert_eq!(parent.supply, 651_157_406);
    assert_eq!(
        block_awards(0, 11).unwrap(),
        BlockAwards {
            producer: 25_000_011,
            authors: 0,
            mint: 25_000_000
        }
    );
    assert_eq!(
        block_awards(7, 0).unwrap(),
        BlockAwards {
            producer: 25_000_000,
            authors: 7,
            mint: 25_000_007
        }
    );
    assert_eq!(
        block_awards(8, 0).unwrap(),
        BlockAwards {
            producer: 25_000_001,
            authors: 7,
            mint: 25_000_008
        }
    );
    assert_eq!(block_awards(u128::MAX, 0), Err(Error::Arithmetic));
    assert_eq!(block_awards(0, u128::MAX), Err(Error::Arithmetic));
    let fee = transaction_fee(1, 346128, 11).unwrap();
    assert_eq!((fee.burned, fee.tip, fee.total), (1, 11, 12));
}

#[test]
fn commitment_fees_bonds_and_maturity() {
    for height in [0, 1, MATURITY] {
        assert!(work_only(height, 0));
        assert_eq!(commitment_fee(height, 0, 2, true), Ok(0));
    }
    for trial in 0..FREE_TRIAL {
        assert!(!work_only(MATURITY + 1, trial));
        assert_eq!(commitment_fee(MATURITY + 1, trial, 1, false), Ok(1100));
        assert_eq!(commitment_fee(MATURITY + 1, trial, 2, true), Ok(101_200));
    }
    assert!(work_only(u64::MAX, FREE_TRIAL));
    assert_eq!(commitment_fee(u64::MAX, FREE_TRIAL, 2, true), Ok(0));
    let parameters = CommitmentParameters::default();
    assert_eq!(parameters.validate_fee(101, 2, 1, false, 1100), Ok(()));
    assert_eq!(
        parameters.validate_fee(101, 3, 1, false, 1100),
        Err(Error::InvalidCommitmentFee)
    );
    assert_eq!(parameters.validate_fee(100, 0, 1, false, 0), Ok(()));
    let changed = CommitmentParameters {
        maturity: 200,
        free_trial: 2,
        base: 2,
        per_use: 3,
        structure: 5,
    };
    assert_eq!(changed.fee(201, 1, 4, true), Ok(19));
    assert!(changed.work_only(201, 2).unwrap());
    assert!(
        CommitmentParameters {
            free_trial: 0,
            ..parameters
        }
        .validate()
        .is_err()
    );
    assert_eq!(credit_unlock_height(1, MATURITY), Ok(101));
    assert_eq!(credit_unlock_height(2, MATURITY), Ok(102));
    assert_eq!(score_unlock_height(1, 24), Ok(26));
    assert_eq!(score_unlock_height(509, 24), Ok(534));
    assert_eq!(credit_unlock_height(509, MATURITY), Ok(609));
    assert_eq!(
        credit_unlock_height(u64::MAX, MATURITY),
        Err(Error::Arithmetic)
    );
    assert_eq!(score_unlock_height(u64::MAX, 24), Err(Error::Arithmetic));
    assert_eq!(score_unlock_height(509, 6), Ok(516)); // Synthetic finality.
    assert_eq!(score_unlock_height(509, 33), Err(Error::InvalidParameters));
}

#[test]
fn required_score_bond_prices_full_exposure() {
    let parameters = BondParameters::default();
    for (subsidy, tips, required) in [
        (0, 0, 50_000_000),
        (385802, 11, 50_771_626),
        (771604, 11, 51_543_230),
        (0, 1_000_011, 52_000_022),
        (PEAK, 0, 10_050_000_000),
        (PEAK, 11, 10_050_000_022),
        (100_000_000_001, 0, 200_050_000_002),
    ] {
        assert_eq!(required_score_bond(parameters, subsidy, tips), Ok(required));
    }
    for (subsidy, tips) in [(u128::MAX, 1), (u128::MAX / 2 + 1, 0)] {
        assert_eq!(
            required_score_bond(parameters, subsidy, tips),
            Err(Error::Arithmetic)
        );
    }
    let changed = BondParameters {
        score_bond: 100_000_000_000,
        bond_factor: 16,
    };
    assert_eq!(
        required_score_bond(changed, 10_000_000_000, 0),
        Ok(160_400_000_000)
    );
    for (score_bond, bond_factor) in [(0, 2), (100_000_000_001, 2), (1, 1), (1, 17)] {
        assert_eq!(
            required_score_bond(
                BondParameters {
                    score_bond,
                    bond_factor
                },
                0,
                0
            ),
            Err(Error::InvalidParameters)
        );
    }
}

#[test]
fn reorganization_accounting_example() {
    let parent = MonetaryState {
        supply: 32_418_053_093_600,
        epoch_supply: 0,
        tail: 0,
    };
    let fee_a = commitment_fee(RAMP + 1, 0, 1, false).unwrap();
    let prefix = transaction_fee(1, 8192, 11).unwrap();
    let (_, a) = settle(RAMP + 1, parent, fee_a + prefix.burned);
    assert_eq!(a.supply, parent.supply - 1101 + PEAK + BLOCK_PAY);
    assert_eq!(a.epoch_supply, parent.supply);
    let b = MonetaryState {
        supply: closing_supply(parent.supply, prefix.burned, BLOCK_PAY).unwrap(),
        ..parent
    };
    assert_eq!(b.supply, parent.supply - 1 + BLOCK_PAY);
    assert_eq!(b.epoch_supply, 0);
    let (_, next) = settle(RAMP + 1, b, 0);
    assert_eq!(next.epoch_supply, parent.supply - 1 + BLOCK_PAY);
}

#[test]
fn successor_fee_rate_requires_valid_incoming_rate_and_one_adjustment() {
    let predecessor = FeeParameters::default();
    let successor = FeeParameters {
        base_initial: 10,
        base_min: 5,
        base_max: 20,
        target: 1024,
        limit: 2048,
        adjustment: 2,
    };
    for incoming in [4, 21] {
        assert_eq!(predecessor.validate_rate(incoming), Ok(()));
        assert_eq!(
            successor.validate_rate(incoming),
            Err(Error::InvalidBaseRate)
        );
        assert_eq!(
            successor.next_base_rate(incoming, 1024),
            Err(Error::InvalidBaseRate)
        );
        assert_eq!(
            successor.transaction_fee(incoming, 1, 0),
            Err(Error::InvalidBaseRate)
        );
    }
    for incoming in [5, 20] {
        assert_eq!(successor.validate_rate(incoming), Ok(()));
        assert_eq!(
            successor.next_base_rate(incoming, successor.target),
            Ok(incoming)
        );
        assert_eq!(successor.transaction_fee(incoming, 1, 0).unwrap().burned, 1);
    }
    // Activation checks the parent B=12. All transactions at this height
    // use 12; the full block consumes 2048 work, so the next B is 18.
    let incoming = 12;
    assert_eq!(successor.validate_rate(incoming), Ok(()));
    assert_eq!(
        successor.transaction_fee(incoming, 1024, 0).unwrap().burned,
        (12 * 1024u128).div_ceil(1_000_000)
    );
    assert_eq!(successor.next_base_rate(incoming, 2048), Ok(18));
    assert_eq!(successor.next_base_rate(18, 2048), Ok(20));
}
