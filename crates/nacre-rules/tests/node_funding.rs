//! Funding checks for trusted R and pair count, exposure before mode selection,
//! the keyless one-unit route on the frozen schedule, and grant backing.
use nacre_rules::{
    admission::{AdmissionError, EditResourceUnits, ResourceCharge, check_regular_one_unit},
    capacity::{CapacityParameters, Exponents},
    grants::{
        FilingContext, FilingTarget, GrantAuthorization, GrantError, GrantEvent, GrantParameters,
        GrantSnapshot, ItemVerdict, MiningGrant, RowBand, STORED_ROWS, ScoreMode, ScoreRows,
        ScoreShape, lock_score, one_unit_slots, prepare_filing, rows_bytes, score_mode,
    },
    trials::TrainingVersion::{Active, Prepared},
};

/// Gross reward of the first improvement and the launch r=1 row count.
const FIRST: u128 = 385_802;
const WIDE: u64 = STORED_ROWS + 560;
const PEAK: u128 = 5_000_000_000;
const PEAK_BOND: u128 = 10_000_200_000;
const KEY: [u8; 1985] = [0; 1985];
const OTHER_KEY: [u8; 1985] = {
    let mut key = [0; 1985];
    key[1984] = 1;
    key
};
const AUTH: GrantAuthorization<'static> = GrantAuthorization {
    producer: [1; 32],
    grant_id: [2; 32],
    verified_key: &KEY,
};

fn grant(limit: u128) -> MiningGrant<'static> {
    MiningGrant::open(AUTH.producer, AUTH.grant_id, 7, &KEY, limit, 0, limit)
        .unwrap()
        .0
}

fn at(grant: MiningGrant<'_>, owner_epoch: u64) -> Option<GrantSnapshot<'_>> {
    Some(GrantSnapshot { grant, owner_epoch })
}

fn shape(rows: ScoreRows, item_count: u64, one_unit: bool) -> Result<ScoreShape, GrantError> {
    ScoreShape::checked(rows, Active, item_count, one_unit, 1)
}

#[test]
fn trusted_rows_bind_the_header_count_in_both_columns() {
    let one = ScoreRows::regular(WIDE, 1);
    for claimed in [WIDE - 1, WIDE, WIDE + 1] {
        assert_eq!(
            one.check_item_count(Active, claimed),
            if claimed == WIDE {
                Ok(1)
            } else {
                Err(GrantError::Shape)
            },
            "{claimed}"
        );
    }
    assert_eq!(shape(one, WIDE, true).unwrap().comparisons, 1);
    // Policy 0 and every migration keep R at the stored 1544.
    assert_eq!(one.check_item_count(Prepared, WIDE), Err(GrantError::Shape));
    let legacy = ScoreRows::regular(STORED_ROWS, 2);
    assert_eq!(legacy.check_item_count(Prepared, 3088), Ok(2));
    assert_eq!(legacy.check_item_count(Active, 3088), Ok(2));
    for rows in [STORED_ROWS - 1, 0] {
        for version in [Prepared, Active] {
            assert_eq!(
                ScoreRows::regular(rows, 1).item_count(version),
                Err(GrantError::Shape)
            );
        }
    }
    assert_eq!(ScoreRows::MIGRATION.item_count(Active), Ok(1544));
    assert_eq!(ScoreRows::MIGRATION.item_count(Prepared), Ok(1544));
    // A founding comparison has its Pool policy's width, 1552 or 1008,
    // also below the 1544 stored rows; no other narrower width.
    for rows in [1552, 1008] {
        let migration = ScoreRows {
            rows_per_comparison: rows,
            ..ScoreRows::MIGRATION
        };
        assert_eq!(migration.item_count(Active), Ok(rows));
        assert_eq!(ScoreRows::regular(rows, 3).item_count(Active), Ok(3 * rows));
    }
    for rows in [1007, 1009, 1000] {
        assert_eq!(
            ScoreRows::regular(rows, 1).item_count(Active),
            Err(GrantError::Shape)
        );
    }
    for wrong in [
        ScoreRows {
            rows_per_comparison: WIDE,
            ..ScoreRows::MIGRATION
        },
        ScoreRows {
            regular: 1,
            ..ScoreRows::MIGRATION
        },
    ] {
        assert_eq!(wrong.item_count(Active), Err(GrantError::Shape));
    }
    // The 1544-row migration cannot be passed off as one wide regular pair.
    assert_eq!(
        ScoreRows::regular(WIDE, 1).check_item_count(Active, 1544),
        Err(GrantError::Shape)
    );
    // Zero total for neither. Rows cannot appear without a comparison.
    assert_eq!(ScoreRows::NONE.check_item_count(Active, 0), Ok(0));
    assert_eq!(
        ScoreRows::NONE.check_item_count(Active, 1544),
        Err(GrantError::Shape)
    );
    assert_eq!(ScoreRows::regular(WIDE, 0).item_count(Active), Ok(0));

    // R x pairs at floor(u64::MAX / R) and one pair more, in u128.
    for rows in [STORED_ROWS, WIDE, 4_589_064, u64::MAX] {
        let last = u64::MAX / rows;
        assert_eq!(
            ScoreRows::regular(rows, last).item_count(Active),
            Ok(rows * last)
        );
        assert_eq!(
            ScoreRows::regular(rows, last + 1).item_count(Active),
            Err(GrantError::Arithmetic),
            "{rows}"
        );
    }
    assert_eq!(
        ScoreRows::regular(STORED_ROWS, u64::MAX).item_count(Prepared),
        Err(GrantError::Arithmetic)
    );
    assert_eq!(
        ScoreRows::regular(STORED_ROWS, u64::MAX).pairs(),
        Ok(u64::MAX)
    );
}

#[test]
fn no_rows_skips_liability_and_rows_check_exposure_even_at_zero() {
    let params = GrantParameters::default();
    let rowless = shape(ScoreRows::NONE, 0, false).unwrap();
    // Without rows the bond is zero, no proof and no calculation.
    for tips in [0, u128::MAX] {
        assert_eq!(
            score_mode(params, rowless, 0, false, FIRST, tips),
            Ok(ScoreMode::Rowless)
        );
    }
    for (bond, proof) in [(1, false), (0, true), (1_000_000, true)] {
        assert_eq!(
            score_mode(params, rowless, bond, proof, FIRST, 0),
            Err(GrantError::ScoreMode)
        );
    }
    // With rows the exact 07 liability is checked before the mode.
    let keyless = shape(ScoreRows::regular(WIDE, 1), WIDE, true).unwrap();
    let last_tip = u128::MAX / 2 - params.block_pay - FIRST;
    assert_eq!(params.required(FIRST, last_tip), Ok(u128::MAX - 1));
    for tips in [last_tip - 1, last_tip, last_tip + 1, u128::MAX] {
        let expected = if tips <= last_tip {
            Ok(ScoreMode::FullCheck)
        } else {
            Err(GrantError::Arithmetic)
        };
        assert_eq!(
            score_mode(params, keyless, 0, false, FIRST, tips),
            expected,
            "{tips}"
        );
        assert_eq!(
            score_mode(params, rowless, 0, false, FIRST, tips),
            Ok(ScoreMode::Rowless)
        );
    }
    // A migration has reward zero and the same order of checks.
    let migration = ScoreShape::checked(ScoreRows::MIGRATION, Active, 1544, true, 1).unwrap();
    let factor = GrantParameters {
        bond_factor: u128::MAX,
        ..params
    };
    assert_eq!(
        score_mode(factor, migration, 0, false, 0, 0),
        Err(GrantError::Arithmetic)
    );
    assert_eq!(
        score_mode(params, migration, 0, false, 0, 0),
        Ok(ScoreMode::FullCheck)
    );
    assert_eq!(
        score_mode(params, migration, 1_000_000, true, 0, 0),
        Ok(ScoreMode::Backed { amount: 1_000_000 })
    );
}

#[test]
fn keyless_route_needs_one_pair_within_one_unit_on_the_frozen_schedule() {
    let params = GrantParameters::default();
    let units = EditResourceUnits::default();
    let capacity = CapacityParameters::default();
    let unbonded = params.unbonded_budget;
    // Rank 65 is admissible at x_D=2 but fails the one-unit route.
    let wider = units.limits(
        capacity,
        Exponents {
            data: 1,
            ..Exponents::default()
        },
        unbonded,
    );
    for rank in [63, 64, 65] {
        let charge = ResourceCharge {
            rank,
            ..ResourceCharge::default()
        };
        assert!(ResourceCharge::default().combine(charge, wider).is_ok());
        let one = check_regular_one_unit(units, capacity, unbonded, charge, true);
        assert_eq!(
            one,
            if rank <= 64 {
                Ok(())
            } else {
                Err(AdmissionError::Bounds)
            }
        );
        let pair = shape(ScoreRows::regular(WIDE, 1), WIDE, one.is_ok()).unwrap();
        assert_eq!(
            score_mode(params, pair, 0, false, FIRST, 0),
            if rank <= 64 {
                Ok(ScoreMode::FullCheck)
            } else {
                Err(GrantError::ScoreMode)
            },
        );
        // A larger job needs positive backing or omission.
        assert_eq!(
            score_mode(params, pair, 1_000_000, true, FIRST, 0),
            Ok(ScoreMode::Backed { amount: 1_000_000 })
        );
    }
    assert_eq!(
        check_regular_one_unit(units, capacity, unbonded, ResourceCharge::default(), false),
        Err(AdmissionError::Bounds)
    );

    // Two keyless pairs never full-check, even within every one-unit limit.
    let two = shape(ScoreRows::regular(WIDE, 2), 2 * WIDE, true).unwrap();
    assert_eq!(two.comparisons, 2);
    assert_eq!(
        score_mode(params, two, 0, false, FIRST, 0),
        Err(GrantError::ScoreMode)
    );
    assert_eq!(
        score_mode(params, two, 1_000_000, true, FIRST, 0),
        Ok(ScoreMode::Backed { amount: 1_000_000 })
    );
    for work in [unbonded - 1, unbonded, unbonded + 1] {
        let pair =
            ScoreShape::checked(ScoreRows::regular(WIDE, 1), Active, WIDE, true, work).unwrap();
        assert_eq!(
            score_mode(params, pair, 0, false, FIRST, 0).is_ok(),
            work <= unbonded
        );
    }
}

#[test]
fn one_unit_slot_bytes_use_the_actual_frozen_schedule() {
    const REVEAL: u128 = 65_536;
    let short = |factor| RowBand { quota: 16, factor };
    // Policy 0 and zero scale: only the stored rows.
    assert_eq!(rows_bytes([]), Ok(80_248));
    assert_eq!(one_unit_slots(80_248, REVEAL), Ok(1));
    // Launch r=1: 31 short families of 16 and one retrieval family of 64.
    let launch: Vec<_> = (0..31)
        .map(|_| short(1))
        .chain([RowBand {
            quota: 64,
            factor: 1,
        }])
        .collect();
    let launch_rows = rows_bytes(launch).unwrap();
    assert_eq!(launch_rows, 677_768);
    assert_eq!(launch_rows + REVEAL + 56, 743_360);
    assert_eq!(one_unit_slots(launch_rows, REVEAL), Ok(1));
    // r=2 with every high factor 2 and retrieval held at factor 1: E=1848784.
    let raised: Vec<_> = (0..31)
        .flat_map(|_| [short(1), short(2)])
        .chain([RowBand {
            quota: 128,
            factor: 1,
        }])
        .collect();
    let raised_rows = rows_bytes(raised.iter().copied()).unwrap();
    assert_eq!(raised_rows + REVEAL + 56, 1_848_784);
    assert_eq!(one_unit_slots(raised_rows, REVEAL), Ok(0));
    let no_retrieval = rows_bytes(raised[..62].iter().copied()).unwrap();
    assert_eq!(no_retrieval + REVEAL + 56, 1_712_208);
    assert_eq!(one_unit_slots(no_retrieval, REVEAL), Ok(0));
    // The inclusive 1048576 slot, unlike the historical strict size test.
    let fit = (1 << 20) - REVEAL - 56;
    for (rows, slots) in [(fit - 1, 1), (fit, 1), (fit + 1, 0)] {
        assert_eq!(one_unit_slots(rows, REVEAL), Ok(slots), "{rows}");
    }
    assert_eq!(
        rows_bytes([RowBand {
            quota: 1,
            factor: 0
        }]),
        Err(GrantError::Shape)
    );
    assert_eq!(
        rows_bytes([RowBand {
            quota: u64::MAX,
            factor: u64::MAX,
        }]),
        Err(GrantError::Arithmetic)
    );
    assert_eq!(
        one_unit_slots(u128::MAX - 56, REVEAL),
        Err(GrantError::Arithmetic)
    );
}

#[test]
fn backing_checks_owner_epoch_grant_key_and_principal_at_p_and_after_tx() {
    let params = GrantParameters::default();
    let bond = params.required(FIRST, 0).unwrap();
    assert_eq!(bond, 1_000_000);
    let exact = grant(bond);
    let ok = |parent, post| {
        lock_score(
            params,
            10,
            parent,
            post,
            AUTH,
            ScoreMode::Backed { amount: bond },
        )
    };
    let (locked, event) = ok(at(exact, 7), at(exact, 7)).unwrap();
    assert_eq!((locked.free, locked.locked), (0, bond));
    assert_eq!(
        event,
        GrantEvent {
            due: 35,
            owner: AUTH.producer,
            grant_id: AUTH.grant_id,
            amount: bond,
        }
    );
    let short = MiningGrant {
        free: bond - 1,
        ..exact
    };
    let spare = MiningGrant {
        free: bond + 1,
        limit: bond + 1,
        ..exact
    };
    let revoked = MiningGrant {
        revoked: true,
        ..exact
    };
    let owner = MiningGrant {
        owner: [9; 32],
        ..exact
    };
    let id = MiningGrant {
        id: [9; 32],
        ..exact
    };
    let key = MiningGrant {
        key: &OTHER_KEY,
        ..exact
    };
    let limit = MiningGrant {
        limit: bond + 1,
        ..exact
    };
    // One unit short and exact, independently at P and after Tx.
    assert_eq!(ok(at(short, 7), at(exact, 7)), Err(GrantError::Funding));
    assert_eq!(ok(at(exact, 7), at(short, 7)), Err(GrantError::Funding));
    assert_eq!(ok(at(spare, 7), at(spare, 7)).unwrap().0.free, 1);
    for stale in [revoked, owner, id, key] {
        assert_eq!(ok(at(stale, 7), at(exact, 7)), Err(GrantError::Grant));
        assert_eq!(ok(at(exact, 7), at(stale, 7)), Err(GrantError::Grant));
    }
    // Owner epoch moved by a rotation in P or in this block's Tx.
    assert_eq!(ok(at(exact, 8), at(exact, 7)), Err(GrantError::Grant));
    assert_eq!(ok(at(exact, 7), at(exact, 8)), Err(GrantError::Grant));
    // The grant is created or replaced between P and post-Tx.
    assert_eq!(ok(None, at(exact, 7)), Err(GrantError::Grant));
    assert_eq!(ok(at(exact, 7), None), Err(GrantError::Grant));
    assert_eq!(ok(at(limit, 7), at(exact, 7)), Err(GrantError::Grant));
    assert_eq!(
        lock_score(
            params,
            10,
            at(exact, 7),
            at(exact, 7),
            AUTH,
            ScoreMode::FullCheck
        ),
        Err(GrantError::ScoreMode)
    );
}

#[test]
fn bond_follows_actual_tips_and_a_proven_loss_is_never_restored() {
    let params = GrantParameters::default();
    // 07 with first-improvement reward: tips 14198 reach the floor exactly.
    let bonds = [14_197, 14_198, 14_199].map(|tips| params.required(FIRST, tips).unwrap());
    assert_eq!(bonds, [1_000_000, 1_000_000, 1_000_002]);
    let pair = shape(ScoreRows::regular(WIDE, 1), WIDE, false).unwrap();
    for (tips, bond) in [(14_199, 1_000_000), (14_198, 1_000_002), (0, 1_000_002)] {
        assert_eq!(
            score_mode(params, pair, bond, true, FIRST, tips),
            Err(GrantError::ScoreMode),
            "{tips}"
        );
    }
    let one = grant(1_000_000);
    let lock = |tips: u128, g: MiningGrant<'static>| {
        let mode = score_mode(
            params,
            pair,
            params.required(FIRST, tips)?,
            true,
            FIRST,
            tips,
        )?;
        lock_score(params, 10, at(g, 7), at(g, 7), AUTH, mode)
    };
    assert_eq!(lock(14_198, one).unwrap().0.free, 0);
    assert_eq!(lock(14_199, one), Err(GrantError::Funding));

    // 07: a 20000400000 grant covers two peak locks. After one collected loss
    // and one valid return it has only 10000200000 free.
    let two = grant(2 * PEAK_BOND);
    let context = FilingContext {
        height: 50,
        net: (4, 0),
        parent: [4; 32],
    };
    let target = FilingTarget {
        context,
        authorization: AUTH,
        bond: PEAK_BOND,
        reward: PEAK,
        tips: 0,
    };
    // The restored sibling branch lacks the target's lock.
    let prepared =
        prepare_filing(params, context, target, at(two, 7), at(two, 7), 100_000).unwrap();
    let loss = prepared.settle(ItemVerdict::Mismatch);
    assert_eq!(
        (
            loss.grant.free,
            loss.reporter_credit,
            loss.principal_burn,
            loss.deposit_return
        ),
        (PEAK_BOND, 2_500_050_000, 7_500_150_000, 100_000)
    );
    assert_eq!(loss.grant.remaining_loss(), Ok(PEAK_BOND));
    let backed = ScoreMode::Backed { amount: PEAK_BOND };
    let (held, event) = lock_score(
        params,
        51,
        at(loss.grant, 7),
        at(loss.grant, 7),
        AUTH,
        backed,
    )
    .unwrap();
    assert_eq!((held.free, held.locked), (0, PEAK_BOND));
    // A second concurrent lock fails, P still shows the first.
    assert_eq!(
        lock_score(params, 52, at(held, 7), at(held, 7), AUTH, backed),
        Err(GrantError::Funding)
    );
    let returned = held.return_lock(event.due, event).unwrap();
    assert_eq!((returned.free, returned.locked), (PEAK_BOND, 0));
    assert!(lock_score(params, 77, at(returned, 7), at(returned, 7), AUTH, backed).is_ok());
    // A lost grant cannot silently downgrade a larger job to keyless.
    let larger = shape(ScoreRows::regular(WIDE, 2), 2 * WIDE, true).unwrap();
    assert_eq!(
        score_mode(params, larger, 0, false, PEAK, 0),
        Err(GrantError::ScoreMode)
    );
    // Equality on a filing burns the deposit and leaves the principal.
    let equal = prepare_filing(params, context, target, at(two, 7), at(two, 7), 100_000)
        .unwrap()
        .settle(ItemVerdict::Equal);
    assert_eq!(
        (equal.grant.free, equal.deposit_burn),
        (2 * PEAK_BOND, 100_000)
    );
    // Origin terms with wrong tips cannot be collected.
    assert_eq!(
        prepare_filing(
            params,
            context,
            FilingTarget { tips: 1, ..target },
            at(two, 7),
            at(two, 7),
            100_000
        )
        .unwrap_err(),
        GrantError::Filing
    );
}
