use nacre_rewards::{MonetaryState, closing_supply, reward};
use nacre_rules::grants::{
    FilingContext, FilingTarget, GrantAuthorization, GrantClose, GrantError, GrantParameters,
    GrantSnapshot, ItemVerdict, MiningGrant, ScoreMode, ScoreShape, grant_setup_quote, lock_score,
    prepare_filing, score_mode,
};

const PEAK: u128 = 5_000_000_000;
const PEAK_BOND: u128 = 10_000_200_000;
const AUTH: GrantAuthorization<'static> = GrantAuthorization {
    producer: [1; 32],
    grant_id: [2; 32],
    verified_key: &[0; 1985],
};

fn grant(limit: u128) -> MiningGrant<'static> {
    MiningGrant::open(
        AUTH.producer,
        AUTH.grant_id,
        7,
        AUTH.verified_key,
        limit,
        0,
        limit,
    )
    .unwrap()
    .0
}

fn snapshot(grant: MiningGrant<'_>) -> Option<GrantSnapshot<'_>> {
    Some(GrantSnapshot {
        grant,
        owner_epoch: 7,
    })
}

fn filing(height: u64, tips: u128) -> FilingTarget<'static> {
    let params = GrantParameters::default();
    FilingTarget {
        context: FilingContext {
            height,
            net: (4, 0),
            parent: [4; 32],
        },
        authorization: AUTH,
        bond: params.required(PEAK, tips).unwrap(),
        reward: PEAK,
        tips,
    }
}

#[test]
fn keyless_boundaries_and_work_only_recovery() {
    let params = GrantParameters::default();
    let rowless = ScoreShape {
        comparisons: 0,
        within_one_unit: false,
        full_check_work: 0,
    };
    assert_eq!(
        score_mode(params, rowless, 0, false, 0, u128::MAX),
        Ok(ScoreMode::Rowless)
    );
    assert_eq!(
        score_mode(params, rowless, 0, true, 0, 0),
        Err(GrantError::ScoreMode)
    );
    assert_eq!(
        score_mode(params, rowless, PEAK_BOND, true, PEAK, 0),
        Err(GrantError::ScoreMode)
    );
    let launch = ScoreShape {
        comparisons: 1,
        within_one_unit: true,
        full_check_work: 272_179_412_334_592,
    };
    assert_eq!(
        score_mode(params, launch, 0, false, PEAK, 0),
        Ok(ScoreMode::FullCheck)
    );
    assert_eq!(
        score_mode(params, launch, PEAK_BOND, true, PEAK, 0),
        Ok(ScoreMode::Backed { amount: PEAK_BOND })
    );
    assert_eq!(
        score_mode(params, launch, PEAK_BOND - 1, true, PEAK, 0),
        Err(GrantError::ScoreMode)
    );
    assert_eq!(
        score_mode(params, launch, PEAK_BOND, false, PEAK, 0),
        Err(GrantError::ScoreMode)
    );
    for (shape, expected) in [
        (
            ScoreShape {
                full_check_work: params.unbonded_budget,
                ..launch
            },
            Ok(ScoreMode::FullCheck),
        ),
        (
            ScoreShape {
                full_check_work: params.unbonded_budget + 1,
                ..launch
            },
            Err(GrantError::ScoreMode),
        ),
        (
            ScoreShape {
                full_check_work: 2 * 164_236_235_620_352,
                ..launch
            },
            Err(GrantError::ScoreMode),
        ),
        (
            ScoreShape {
                comparisons: 2,
                ..launch
            },
            Err(GrantError::ScoreMode),
        ),
        (
            ScoreShape {
                within_one_unit: false,
                ..launch
            },
            Err(GrantError::ScoreMode),
        ),
    ] {
        assert_eq!(score_mode(params, shape, 0, false, PEAK, 0), expected);
    }
    assert_eq!(2 * 164_236_235_620_352u128, 328_472_471_240_704);
    assert_eq!(params.required(0, 0).unwrap(), 1_000_000);
    assert_eq!(
        (params.grant_return(10_081), params.award_unlock(10_081)),
        (Ok(10_106), Ok(10_181))
    );
    assert_eq!(10_081 + params.finality, 10_105);
}

#[test]
fn first_peak_and_tail_liability_arithmetic() {
    let p = GrantParameters::default();
    let (first, _, _) = reward(1, MonetaryState::default()).unwrap();
    let (second, _, _) = reward(2, MonetaryState::default()).unwrap();
    let first_total = first + p.block_pay;
    let second_total = second + p.block_pay;
    assert_eq!((first_total, second_total), (485_802, 871_604));
    assert_eq!(2 * first_total, 971_604);
    assert_eq!(p.required(first, 0).unwrap(), 1_000_000);
    assert_eq!(
        (p.block_pay + first / 8, first - first / 8),
        (148_225, 337_577)
    );
    assert_eq!(
        closing_supply(1_700_000, 0, first_total).unwrap(),
        2_185_802
    );
    assert_eq!(
        closing_supply(2_185_802, 0, second_total).unwrap(),
        3_057_406
    );
    assert_eq!(19 * p.block_pay, 1_900_000);
    assert_eq!(
        (p.award_unlock(1), p.award_unlock(18), p.award_unlock(19)),
        (Ok(101), Ok(118), Ok(119))
    );

    assert_eq!(
        (p.block_pay + PEAK, p.block_pay + PEAK / 8, PEAK - PEAK / 8),
        (5_000_100_000, 625_100_000, 4_375_000_000)
    );
    assert_eq!(p.required(PEAK, 0), Ok(PEAK_BOND));
    assert_eq!(p.split_loss(PEAK_BOND), Ok((2_500_050_000, 7_500_150_000)));
    assert_eq!(p.required(PEAK, 11), Ok(10_000_200_022));
    assert_eq!(
        p.split_loss(10_000_200_022),
        Ok((2_500_050_005, 7_500_150_017))
    );

    let sum = 60_000_000_000_000_000;
    let (tail_total, _, flag) = reward(
        5_000_000,
        MonetaryState {
            supply: sum,
            epoch_supply: sum,
            tail: 1,
        },
    )
    .unwrap();
    let (higher_tail_total, _, _) = reward(
        5_000_000,
        MonetaryState {
            supply: 2 * sum,
            epoch_supply: 2 * sum,
            tail: 1,
        },
    )
    .unwrap();
    assert_eq!(flag, 1);
    assert_eq!(
        p.required(tail_total, 0),
        Ok(2 * (tail_total + p.block_pay))
    );
    assert_eq!(
        p.required(higher_tail_total, 0),
        Ok(2 * (higher_tail_total + p.block_pay))
    );

    let supply = 100_000_000_000_000u128;
    assert_eq!(
        closing_supply(supply, 8192 + 1100, p.block_pay + PEAK).unwrap(),
        supply - 9292 + 5_000_100_000
    );
    assert_eq!(p.block_pay + PEAK / 8 + 11, 625_100_011);
    assert_eq!(
        closing_supply(supply, 8192, p.block_pay).unwrap(),
        supply - 8192 + 100_000
    );
    assert_eq!(p.block_pay + 11, 100_011);
}

#[test]
fn two_snapshots_identity_and_one_unit_short() {
    let p = GrantParameters::default();
    let mode = ScoreMode::Backed { amount: PEAK_BOND };
    let full = grant(PEAK_BOND);
    let short = MiningGrant {
        free: PEAK_BOND - 1,
        ..full
    };
    assert_eq!(
        lock_score(p, 509, snapshot(short), snapshot(full), AUTH, mode),
        Err(GrantError::Funding)
    );
    assert_eq!(
        lock_score(p, 509, snapshot(full), snapshot(short), AUTH, mode),
        Err(GrantError::Funding)
    );
    assert_eq!(
        lock_score(p, 509, None, snapshot(full), AUTH, mode),
        Err(GrantError::Grant)
    );
    assert_eq!(
        lock_score(p, 509, snapshot(full), None, AUTH, mode),
        Err(GrantError::Grant)
    );
    for auth in [
        GrantAuthorization {
            producer: [5; 32],
            ..AUTH
        },
        GrantAuthorization {
            grant_id: [5; 32],
            ..AUTH
        },
        GrantAuthorization {
            verified_key: &[4; 1985],
            ..AUTH
        },
    ] {
        assert_eq!(
            lock_score(p, 509, snapshot(full), snapshot(full), auth, mode),
            Err(GrantError::Grant)
        );
    }
    assert_eq!(
        lock_score(
            p,
            509,
            snapshot(full),
            Some(GrantSnapshot {
                grant: full,
                owner_epoch: 8
            }),
            AUTH,
            mode
        ),
        Err(GrantError::Grant)
    );
    assert_eq!(
        lock_score(
            p,
            509,
            snapshot(full),
            snapshot(MiningGrant {
                revoked: true,
                ..full
            }),
            AUTH,
            mode
        ),
        Err(GrantError::Grant)
    );
    let (locked, event) = lock_score(p, 509, snapshot(full), snapshot(full), AUTH, mode).unwrap();
    assert_eq!((locked.free, locked.locked, event.due), (0, PEAK_BOND, 534));
    assert_eq!(
        (509 + p.finality - 1, 509 + p.finality, p.award_unlock(509)),
        (532, 533, Ok(609))
    );
    assert_eq!(locked.reconcile_events([event]), Ok(()));
    assert_eq!(
        locked.reconcile_events([event, event]),
        Err(GrantError::Event)
    );
    assert_eq!(locked.return_lock(533, event), Err(GrantError::Event));
    assert_eq!(locked.return_lock(534, event), Ok(full));
    assert_eq!(full.return_lock(534, event), Err(GrantError::Event));
    let GrantClose::Revoked(revoked) = locked.revoke_or_close().unwrap() else {
        panic!("locked grant must revoke")
    };
    assert_eq!(revoked.revoke_or_close(), Err(GrantError::Grant));
    assert_eq!(
        revoked.return_lock(534, event).unwrap().revoke_or_close(),
        Ok(GrantClose::Closed {
            principal: PEAK_BOND
        })
    );
}

#[test]
fn twenty_fifth_and_twenty_sixth_continuous_lock() {
    let p = GrantParameters::default();
    let mode = ScoreMode::Backed { amount: PEAK_BOND };
    for extra in [0, PEAK_BOND - 1, PEAK_BOND] {
        let mut current = grant(25 * PEAK_BOND + extra);
        let mut events = Vec::new();
        for height in 1..=25 {
            let (after, event) =
                lock_score(p, height, snapshot(current), snapshot(current), AUTH, mode).unwrap();
            current = after;
            events.push(event);
        }
        assert_eq!((current.locked, current.free), (250_005_000_000, extra));
        assert_eq!(current.reconcile_events(events.iter().copied()), Ok(()));
        let post = current.return_lock(26, events[0]).unwrap();
        let actual = lock_score(p, 26, snapshot(current), snapshot(post), AUTH, mode);
        if extra != PEAK_BOND {
            assert_eq!(actual, Err(GrantError::Funding));
        } else {
            assert_eq!(current.limit, 260_005_200_000);
            assert_eq!(actual.unwrap().0.locked, 25 * PEAK_BOND);
        }
        assert!(
            lock_score(
                p,
                27,
                snapshot(post),
                snapshot(post.return_lock(27, events[1]).unwrap()),
                AUTH,
                mode
            )
            .is_ok()
        );
    }
}

#[test]
fn same_parent_filing_and_surviving_branch_loss_limit() {
    let p = GrantParameters::default();
    for tips in [0, 11] {
        let target = filing(509, tips);
        let full = grant(target.bond);
        let before = snapshot(full);
        let locked = lock_score(
            p,
            509,
            before,
            before,
            AUTH,
            ScoreMode::Backed {
                amount: target.bond,
            },
        )
        .unwrap()
        .0;
        assert!(matches!(
            prepare_filing(
                p,
                target.context,
                target,
                before,
                snapshot(locked),
                p.score_deposit
            ),
            Err(GrantError::Funding)
        ));
        assert!(matches!(
            prepare_filing(
                p,
                target.context,
                target,
                before,
                before,
                p.score_deposit - 1
            ),
            Err(GrantError::Funding)
        ));
        for replacement in [
            FilingContext {
                height: 510,
                ..target.context
            },
            FilingContext {
                net: (4, 1),
                ..target.context
            },
            FilingContext {
                parent: [5; 32],
                ..target.context
            },
        ] {
            assert!(matches!(
                prepare_filing(p, replacement, target, before, before, p.score_deposit),
                Err(GrantError::Filing)
            ));
        }
        assert!(matches!(
            prepare_filing(
                p,
                target.context,
                FilingTarget { bond: 0, ..target },
                before,
                before,
                p.score_deposit
            ),
            Err(GrantError::Filing)
        ));
        let prep =
            || prepare_filing(p, target.context, target, before, before, p.score_deposit).unwrap();
        let equal = prep().settle(ItemVerdict::Equal);
        assert_eq!(
            (
                equal.grant,
                equal.deposit_burn,
                equal.reporter_credit,
                equal.principal_burn
            ),
            (full, 100_000, 0, 0)
        );
        let failure = prep().settle(ItemVerdict::Mismatch);
        let (share, burn) = if tips == 0 {
            (2_500_050_000, 7_500_150_000)
        } else {
            (2_500_050_005, 7_500_150_017)
        };
        assert_eq!(
            (
                failure.reporter_credit,
                failure.principal_burn,
                failure.reporter_unlock,
                failure.deposit_return
            ),
            (share, burn, Some(609), 100_000)
        );
        assert_eq!(failure.grant.remaining_loss(), Ok(0));
        assert_eq!(full.remaining_loss(), Ok(target.bond)); // independent sibling restores this parent
    }
    let full = grant(2 * PEAK_BOND);
    assert_eq!(full.limit, 20_000_400_000);
    let mode = ScoreMode::Backed { amount: PEAK_BOND };
    let (first, return_event) =
        lock_score(p, 508, snapshot(full), snapshot(full), AUTH, mode).unwrap();
    let target = filing(509, 0);
    let failed = prepare_filing(
        p,
        target.context,
        target,
        snapshot(first),
        snapshot(first),
        p.score_deposit,
    )
    .unwrap()
    .settle(ItemVerdict::Mismatch);
    assert_eq!((failed.grant.free, failed.grant.locked), (0, PEAK_BOND));
    assert_eq!(
        lock_score(p, 509, snapshot(first), snapshot(failed.grant), AUTH, mode),
        Err(GrantError::Funding)
    );
    let returned = failed.grant.return_lock(533, return_event).unwrap();
    assert_eq!(
        (returned.free, returned.locked, returned.remaining_loss()),
        (PEAK_BOND, 0, Ok(PEAK_BOND))
    );
    let next = filing(534, 0);
    let exhausted = prepare_filing(
        p,
        next.context,
        next,
        snapshot(returned),
        snapshot(returned),
        p.score_deposit,
    )
    .unwrap()
    .settle(ItemVerdict::Mismatch);
    assert_eq!(exhausted.grant.remaining_loss(), Ok(0));
    assert_eq!(
        failed.principal_burn
            + failed.reporter_credit
            + exhausted.principal_burn
            + exhausted.reporter_credit,
        full.limit,
    );
}

#[test]
fn recapitalization_from_matured_payments() {
    let p = GrantParameters::default();
    let first_use = grant_setup_quote(false, 1000).unwrap();
    let installed = grant_setup_quote(true, 1000).unwrap();
    assert_eq!(
        (first_use.signed_bytes, first_use.units, installed.units),
        (7471, 404_096, 372_320)
    );
    assert!(installed.units <= 400_000 && 400_000 < first_use.units);
    let storage = first_use.deposit;
    let fee_reserve = first_use.units;
    let total = PEAK_BOND + storage + fee_reserve;
    assert_eq!((storage, total), (2_172_000, 10_002_776_096));
    assert_eq!(
        (PEAK_BOND.div_ceil(p.block_pay), total.div_ceil(p.block_pay)),
        (100_002, 100_028)
    );
    let last_payment = 100_028;
    let inclusion = p.award_unlock(last_payment).unwrap();
    let free_after_reserve =
        |height| u128::from(last_payment.min(height - 100)) * p.block_pay - fee_reserve;
    let open = |height| {
        MiningGrant::open(
            AUTH.producer,
            AUTH.grant_id,
            7,
            AUTH.verified_key,
            PEAK_BOND,
            storage,
            free_after_reserve(height),
        )
    };
    assert_eq!(inclusion, 100_128);
    assert_eq!(open(inclusion - 1), Err(GrantError::Funding));
    let (opened, debit) = open(inclusion).unwrap();
    assert_eq!(debit, 10_002_372_000);
    let mode = ScoreMode::Backed { amount: PEAK_BOND };
    assert_eq!(
        lock_score(p, inclusion, None, snapshot(opened), AUTH, mode),
        Err(GrantError::Grant)
    );
    assert_eq!(
        lock_score(
            p,
            inclusion + 1,
            snapshot(opened),
            snapshot(opened),
            AUTH,
            mode
        )
        .unwrap()
        .1
        .due,
        100_154
    );
}
