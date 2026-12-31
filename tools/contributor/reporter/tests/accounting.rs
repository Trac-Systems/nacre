//! Reservations against the lifetime reporting limits and the common
//! allowance under the shared durable lock.

mod common;

use std::{collections::BTreeMap, sync::Arc};

use common::*;
use nacre_reporter::{
    Error,
    accounting::{Amounts, Common, HoldState, USAGE_FILE, Usage},
    store::Lock,
};

fn pair_amounts() -> Amounts {
    Amounts {
        requests: 2,
        fees: 400_000,
        principal: PRINCIPAL,
        work: 0,
    }
}

fn limit(result: Result<impl std::fmt::Debug, Error>) -> &'static str {
    match result {
        Err(Error::Limit(why)) => why,
        other => panic!("expected a limit, got {other:?}"),
    }
}

#[test]
fn reservations_count_requests_fees_principal_and_work() {
    let setup = Setup::new("limits");
    let accounts = setup.accounts();
    let hold = accounts.reserve([1; 32], pair_amounts()).unwrap();
    assert_eq!(hold.state, HoldState::Reserved);
    // The same pair again is the same hold; a changed one is refused.
    assert_eq!(accounts.reserve([1; 32], pair_amounts()).unwrap(), hold);
    let mut changed = pair_amounts();
    changed.fees += 1;
    assert!(matches!(
        accounts.reserve([1; 32], changed),
        Err(Error::Refused(_))
    ));
    let common = setup.common();
    assert_eq!(
        (common.requests, common.fees),
        (98, 1_000_000_000 - 400_000)
    );
    assert_eq!(common.reporter_last, Some([1; 32]));

    // requests 4, principal 2 × PRINCIPAL: a second pair fits, a third not.
    accounts.reserve([2; 32], pair_amounts()).unwrap();
    assert_eq!(
        limit(accounts.reserve([3; 32], pair_amounts())),
        "reporting requests"
    );
    let charged = accounts.usage().unwrap().charged().unwrap();
    assert_eq!(charged.requests, 4);
    assert_eq!(charged.principal, 2 * PRINCIPAL);
}

/// One change to the reserved amounts and the limit it must hit.
type Case = (fn(&mut Amounts), &'static str);

#[test]
fn each_sublimit_and_the_common_allowance_bind() {
    let cases: [Case; 3] = [
        (|a| a.fees = 10_000_001, "reporting fees"),
        (|a| a.principal = 2 * PRINCIPAL + 1, "reporting principal"),
        (|a| a.work = 1_000_001, "reporting work"),
    ];
    for (change, why) in cases {
        let setup = Setup::new("sublimit");
        let mut amounts = pair_amounts();
        change(&mut amounts);
        assert_eq!(limit(setup.accounts().reserve([1; 32], amounts)), why);
        assert!(!setup.state.join(USAGE_FILE).exists());
    }

    let setup = Setup::new("common");
    let mut common = setup.common();
    common.fees = 399_999;
    setup.write_common(common);
    assert_eq!(
        limit(setup.accounts().reserve([1; 32], pair_amounts())),
        "common allowance"
    );
    std::fs::remove_file(&setup.settings.common_allowance).unwrap();
    assert_eq!(
        limit(setup.accounts().reserve([1; 32], pair_amounts())),
        "common allowance unavailable"
    );
}

#[test]
fn stop_and_unavailable_counters_disable_new_work() {
    let setup = Setup::new("stop");
    setup.stop();
    assert!(matches!(
        setup.accounts().reserve([1; 32], pair_amounts()),
        Err(Error::Stopped)
    ));

    let setup = Setup::new("counter");
    std::fs::write(setup.state.join(USAGE_FILE), b"{not json").unwrap();
    path_mode(&setup.state.join(USAGE_FILE), 0o600);
    assert_eq!(
        limit(setup.accounts().reserve([1; 32], pair_amounts())),
        "usage counter unavailable"
    );

    // A counter of another allowance ID never carries over.
    let setup = Setup::new("other-id");
    let other = Usage {
        version: 1,
        id: [0x12; 32],
        holds: Vec::new(),
    };
    nacre_reporter::store::replace_durable(
        &setup.state,
        USAGE_FILE,
        &serde_json::to_vec(&other).unwrap(),
    )
    .unwrap();
    assert_eq!(
        limit(setup.accounts().reserve([1; 32], pair_amounts())),
        "usage counter belongs to another allowance"
    );
}

#[test]
fn a_crash_during_reservation_resolves_exactly_once() {
    for applied in [false, true] {
        let setup = Setup::new("crash");
        // The usage hold was written, then the process stopped before (or
        // just after) the common debit.
        let usage = Usage {
            version: 1,
            id: setup.settings.authority.id,
            holds: vec![nacre_reporter::accounting::Hold {
                pair: [7; 32],
                state: HoldState::Reserving,
                reserved: pair_amounts(),
                actual_fees: None,
            }],
        };
        nacre_reporter::store::replace_durable(
            &setup.state,
            USAGE_FILE,
            &serde_json::to_vec(&usage).unwrap(),
        )
        .unwrap();
        let mut common = setup.common();
        if applied {
            common.requests -= 2;
            common.fees -= 400_000;
            common.reporter_last = Some([7; 32]);
        }
        setup.write_common(common.clone());

        setup.accounts().reserve([8; 32], pair_amounts()).unwrap();
        let usage = setup.accounts().usage().unwrap();
        assert_eq!(usage.hold(&[7; 32]).is_some(), applied);
        if applied {
            assert_eq!(usage.hold(&[7; 32]).unwrap().state, HoldState::Reserved);
        }
        let after = setup.common();
        assert_eq!(after.requests, common.requests - 2);
        assert_eq!(after.fees, common.fees - 400_000);
    }
}

#[test]
fn settlement_returns_unused_fees_once_and_never_restores_principal() {
    let setup = Setup::new("settle");
    let accounts = setup.accounts();
    accounts.reserve([1; 32], pair_amounts()).unwrap();
    let before = setup.common().fees;
    accounts.settle([1; 32], 150_000).unwrap();
    assert_eq!(setup.common().fees, before + 250_000);
    // Settling again with the same charge is a no-op; another is refused.
    accounts.settle([1; 32], 150_000).unwrap();
    assert_eq!(setup.common().fees, before + 250_000);
    assert!(matches!(
        accounts.settle([1; 32], 1),
        Err(Error::Uncertain(_))
    ));
    let charged = accounts.usage().unwrap().charged().unwrap();
    assert_eq!(charged.fees, 150_000);
    assert_eq!(charged.principal, PRINCIPAL);
    // The returned principal is not counted toward authorization.
    let mut big = pair_amounts();
    big.principal = PRINCIPAL + 1;
    assert_eq!(limit(accounts.reserve([2; 32], big)), "reporting principal");
}

#[test]
fn lifetime_limits_survive_a_new_common_period() {
    let setup = Setup::new("period");
    setup.accounts().reserve([1; 32], pair_amounts()).unwrap();
    setup.accounts().reserve([2; 32], pair_amounts()).unwrap();
    // The training service opens a new period with a fresh allowance.
    setup.write_common(Common {
        version: 1,
        requests: 100,
        fees: 1_000_000_000,
        work: 10_000_000,
        reporter_last: None,
        other: BTreeMap::from([("period".to_owned(), 2.into())]),
    });
    assert_eq!(
        limit(setup.accounts().reserve([3; 32], pair_amounts())),
        "reporting requests"
    );
    // Fields the service owns are preserved through a reporter write.
    let mut small = pair_amounts();
    small.requests = 0;
    small.principal = 0;
    small.fees = 0;
    small.work = 5;
    setup.accounts().reserve([4; 32], small).unwrap();
    assert_eq!(setup.common().other["period"], 2);
}

#[test]
fn concurrent_reservations_share_one_lock() {
    let setup = Arc::new(Setup::new("concurrent"));
    // The training service holds the shared lock; the reporter waits.
    let held = Lock::exclusive(&setup.settings.budget_lock).unwrap();
    assert!(
        Lock::try_exclusive(&setup.settings.budget_lock)
            .unwrap()
            .is_none()
    );
    drop(held);

    let threads: Vec<_> = (0..6u8)
        .map(|index| {
            let setup = Arc::clone(&setup);
            std::thread::spawn(move || {
                let mut amounts = pair_amounts();
                amounts.principal = PRINCIPAL / 2;
                setup.accounts().reserve([index; 32], amounts).is_ok()
            })
        })
        .collect();
    let granted = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .filter(|ok| *ok)
        .count();
    // requests 4 admit exactly two pairs, however the threads interleave.
    assert_eq!(granted, 2);
    let usage = setup.accounts().usage().unwrap();
    assert_eq!(usage.charged().unwrap().requests, 4);
    assert_eq!(setup.common().requests, 96);
}
