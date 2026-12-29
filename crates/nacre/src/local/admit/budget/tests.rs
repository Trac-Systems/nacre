use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
};

#[cfg(not(unix))]
use self::portable::{FileJournal as Journal, Fixture};
use super::*;
use crate::local::{
    admit::Effect,
    journal::{AttemptId, Budget, EffectId, Error, GrantId, Reserve},
};
#[cfg(unix)]
use crate::local::{
    admit::tests::Fixture,
    journal::Journal,
    units::{AssetId, BaseAmount},
};
use usage::{AdmissionCheck, Intent};

#[cfg(not(unix))]
#[path = "portable.rs"]
mod portable;

const GRANT: GrantId = GrantId([21; 32]);
const ACCOUNT: Hash = [22; 32];
const COMMITMENT: EffectId = EffectId([23; 32]);
const EFFECT: EffectId = EffectId([24; 32]);
const ASSET_A: Hash = [25; 32];
const ASSET_B: Hash = [26; 32];
const CURRENCY_A: Hash = [27; 32];
const CURRENCY_B: Hash = [28; 32];
const KEY: u32 = 3;

fn cost(entries: &[(Resource, u128)]) -> Cost {
    let mut cost = Cost::default();
    for &(resource, units) in entries {
        cost.set(resource, units);
    }
    cost
}

fn envelope(fee: u128) -> Ceiling {
    Ceiling {
        expiry: 19,
        cost: cost(&[
            (Resource::Requests, 16),
            (Resource::Fees, fee),
            (Resource::Spend, 12),
            (Resource::Asset(ASSET_A), 19),
            (Resource::Asset(ASSET_B), 23),
            (Resource::ProviderRequests, 4),
            (Resource::ProviderTokens, 32_768),
            (Resource::DeviceMillis, 15 * 60 * 1_000),
            (Resource::ExternalCost(CURRENCY_A), 71),
            (Resource::ExternalCost(CURRENCY_B), 37),
        ]),
    }
}

fn owner(key_id: u32) -> Owner {
    Owner {
        principal: "operator".into(),
        account: ACCOUNT,
        key_id,
        network: 7,
        fork: 42,
    }
}

fn source() -> At {
    At {
        network: 7,
        fork: 42,
        height: 8,
        block_id: [29; 32],
    }
}

#[cfg(unix)]
fn debit(fees: u128, spend: u128, a: u128, b: u128) -> Debit {
    let mut debit = Debit::default();
    debit.fees = BaseAmount::new(fees);
    debit.spend = BaseAmount::new(spend);
    for (asset, amount) in [(ASSET_A, a), (ASSET_B, b)] {
        debit.set_asset(AssetId::new(asset).unwrap().amount(amount));
    }
    debit
}

fn raw_check(upper: Cost, ceiling: Ceiling, job: u8, opening: Opening) -> AdmissionCheck {
    AdmissionCheck {
        intent: Intent {
            job: [job; 32],
            domain: source().into(),
            effect: EFFECT.0,
            operation: "work/build".into(),
            kind: Effect::Work as u8,
            checked_intent: [98; 32],
            upper,
            opening,
        },
        ceiling,
        live_grant: None,
        height: 10,
        clock: 10_000,
    }
}

fn raw_reserve(
    journal: &mut Journal,
    id: u8,
    check: AdmissionCheck,
) -> std::result::Result<Reserve, Error> {
    journal
        .metered_mut()?
        .reserve_checked(GRANT, AttemptId([id; 32]), check, || Ok(()))
}

fn provision(journal: &mut Journal, original: &Ceiling) {
    journal
        .provision_metered(GRANT, owner(KEY), original.clone())
        .unwrap();
}

fn totals(journal: &Journal) -> Cost {
    journal.metered().unwrap().resources(GRANT).unwrap().clone()
}

fn compact(journal: Journal, ended: impl Fn(GrantId, &Budget) -> bool) -> Journal {
    #[cfg(unix)]
    {
        let mut journal = journal;
        journal.compact_ended(ended).unwrap();
        journal
    }
    #[cfg(not(unix))]
    journal.compact(ended).unwrap()
}

fn every_resource() {
    let fixture = Fixture::new();
    let mut journal = Journal::open(&fixture.data).unwrap();
    let ceiling = envelope(500_000);
    let mut upper = cost(&[
        (Resource::Requests, 1),
        (Resource::Fees, 7),
        (Resource::Spend, 5),
        (Resource::Asset(ASSET_A), 11),
        (Resource::Asset(ASSET_B), 13),
        (Resource::ProviderRequests, 1),
        (Resource::DeviceMillis, 41),
        (Resource::ExternalCost(CURRENCY_A), 17),
        (Resource::ExternalCost(CURRENCY_B), 19),
    ]);
    upper.set_provider_tokens(20, 15).unwrap();
    provision(&mut journal, &ceiling);
    let control = raw_check(upper.clone(), ceiling.clone(), 1, Opening::None);
    assert_eq!(
        raw_reserve(&mut journal, 1, control).unwrap(),
        Reserve::Recorded
    );
    let measured = totals(&journal);
    assert_eq!(measured, upper);

    for resource in [
        Resource::Requests,
        Resource::Fees,
        Resource::Spend,
        Resource::Asset(ASSET_A),
        Resource::Asset(ASSET_B),
        Resource::ProviderRequests,
        Resource::ProviderTokens,
        Resource::DeviceMillis,
        Resource::ExternalCost(CURRENCY_A),
        Resource::ExternalCost(CURRENCY_B),
    ] {
        let charge = measured.get(resource);
        for neighbors in [charge - 1, charge, charge + 1] {
            let case = Fixture::new();
            let mut journal = Journal::open(&case.data).unwrap();
            provision(&mut journal, &ceiling);
            let mut cap = ceiling.clone();
            cap.cost.set(resource, neighbors);
            let result = raw_reserve(
                &mut journal,
                1,
                raw_check(upper.clone(), cap, 1, Opening::None),
            );
            if neighbors < charge {
                assert!(
                    matches!(result, Err(Error::LimitExceeded)),
                    "{resource:?} {neighbors}"
                );
                assert_eq!(totals(&journal), Cost::default());
                assert_eq!(
                    raw_reserve(
                        &mut journal,
                        1,
                        raw_check(upper.clone(), ceiling.clone(), 1, Opening::None)
                    )
                    .unwrap(),
                    Reserve::Recorded
                );
            } else {
                assert_eq!(result.unwrap(), Reserve::Recorded);
            }
            assert_eq!(totals(&journal), measured);
        }
    }

    // The large scalar is a data value in a tiny frame. Reopening must
    // preserve full width and checked accumulation must reject overflow.
    let fixture = Fixture::new();
    let mut journal = Journal::open(&fixture.data).unwrap();
    let mut cap = envelope(500_000);
    cap.cost.set(Resource::ExternalCost(CURRENCY_A), u128::MAX);
    provision(&mut journal, &cap);
    let huge = cost(&[
        (Resource::Requests, 1),
        (Resource::ExternalCost(CURRENCY_A), u128::MAX),
    ]);
    raw_reserve(
        &mut journal,
        1,
        raw_check(huge, cap.clone(), 1, Opening::None),
    )
    .unwrap();
    drop(journal);
    let mut journal = Journal::open(&fixture.data).unwrap();
    assert_eq!(
        totals(&journal).get(Resource::ExternalCost(CURRENCY_A)),
        u128::MAX
    );
    let next = cost(&[
        (Resource::Requests, 1),
        (Resource::ExternalCost(CURRENCY_A), 1),
    ]);
    assert!(matches!(
        raw_reserve(&mut journal, 2, raw_check(next, cap, 1, Opening::None)),
        Err(Error::Overflow)
    ));
    assert!(matches!(
        upper.set_provider_tokens(u64::MAX, 1),
        Err(Error::Overflow)
    ));
}

fn restart_and_reconcile() {
    let fixture = Fixture::new();
    let mut journal = Journal::open(&fixture.data).unwrap();
    let mut ceiling = envelope(500_000);
    ceiling.cost.set(Resource::Requests, 2);
    let upper = cost(&[
        (Resource::Requests, 1),
        (Resource::ProviderRequests, 1),
        (Resource::ProviderTokens, 30),
        (Resource::DeviceMillis, 80),
        (Resource::Fees, 9),
        (Resource::ExternalCost(CURRENCY_A), 13),
    ]);
    let make = |job| raw_check(upper.clone(), ceiling.clone(), job, Opening::None);
    provision(&mut journal, &ceiling);
    let before =
        journal
            .metered_mut()
            .unwrap()
            .reserve_checked(GRANT, AttemptId([1; 32]), make(1), || Err(Error::Busy));
    assert!(matches!(before, Err(Error::Busy)));
    drop(journal);
    let mut journal = Journal::open(&fixture.data).unwrap();
    assert_eq!(totals(&journal), Cost::default());
    raw_reserve(&mut journal, 1, make(1)).unwrap();
    drop(journal); // Reservation survived even though effect start did not.
    let mut journal = Journal::open(&fixture.data).unwrap();
    assert_eq!(totals(&journal), upper);
    assert_eq!(
        raw_reserve(&mut journal, 1, make(1)).unwrap(),
        Reserve::AlreadyRecorded
    );
    assert!(matches!(
        raw_reserve(&mut journal, 1, make(2)),
        Err(Error::ConflictingAttempt)
    ));
    let mut changed = make(1);
    changed.intent.checked_intent = [99; 32];
    assert!(matches!(
        raw_reserve(&mut journal, 1, changed),
        Err(Error::ConflictingAttempt)
    ));
    let mut rolled_back = make(1);
    rolled_back.clock -= 1;
    assert!(matches!(
        raw_reserve(&mut journal, 2, rolled_back),
        Err(Error::LimitExceeded)
    ));
    assert_eq!(totals(&journal).get(Resource::Requests), 1);
    raw_reserve(&mut journal, 2, make(1)).unwrap();
    journal
        .metered_mut()
        .unwrap()
        .start(GRANT, AttemptId([2; 32]), 10_001)
        .unwrap();
    drop(journal); // Timeout or uncertain send keeps its entire upper bound.
    let mut journal = Journal::open(&fixture.data).unwrap();
    assert_eq!(totals(&journal).get(Resource::ProviderTokens), 60);
    let outcome = cost(&[
        (Resource::ProviderTokens, 11),
        (Resource::DeviceMillis, 33),
        (Resource::Fees, 2),
        (Resource::ExternalCost(CURRENCY_A), 7),
    ]);
    let receipt = journal
        .metered()
        .unwrap()
        .receipt(GRANT, [1; 32], AttemptId([2; 32]), EFFECT)
        .unwrap();
    journal
        .metered_mut()
        .unwrap()
        .settle(receipt, outcome.clone())
        .unwrap();
    journal
        .metered_mut()
        .unwrap()
        .settle(receipt, outcome)
        .unwrap();
    assert!(matches!(
        journal
            .metered_mut()
            .unwrap()
            .settle(receipt, Cost::default()),
        Err(Error::ConflictingAttempt)
    ));
    assert_eq!(
        totals(&journal),
        cost(&[
            (Resource::Requests, 2),
            (Resource::ProviderRequests, 2),
            (Resource::ProviderTokens, 41),
            (Resource::DeviceMillis, 113),
            (Resource::Fees, 11),
            (Resource::ExternalCost(CURRENCY_A), 20)
        ])
    );
    provision(&mut journal, &ceiling);
    let mut wider = ceiling.clone();
    wider.cost.set(Resource::Requests, 16);
    assert!(matches!(
        journal.provision_metered(GRANT, owner(KEY), wider.clone()),
        Err(Error::ConflictingAttempt)
    ));
    let mut retry = raw_check(upper, wider, 2, Opening::None);
    retry.clock = 10_001;
    assert!(matches!(
        raw_reserve(&mut journal, 3, retry),
        Err(Error::LimitExceeded)
    ));
    let usage_file = fixture.data_path().join("journal/usage.v1");
    let end = usage_file.metadata().unwrap().len();
    drop(journal);
    let mut file = OpenOptions::new().append(true).open(&usage_file).unwrap();
    file.write_all(&[0; 11]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let journal = Journal::open(&fixture.data).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 2);
    assert_eq!(usage_file.metadata().unwrap().len(), end);
    drop(journal);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&usage_file)
        .unwrap();
    let mut last = [0];
    file.seek(SeekFrom::Start(end - 1)).unwrap();
    file.read_exact(&mut last).unwrap();
    file.seek(SeekFrom::Start(end - 1)).unwrap();
    file.write_all(&[last[0] ^ 1]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(Journal::open(&fixture.data), Err(Error::Corrupt)));
}

fn cumulative_provider_and_device() {
    for (calls, tokens, millis) in [(4_u8, 32_768, 900_000), (7, 65_536, 1_800_000)] {
        let fixture = Fixture::new();
        let mut journal = Journal::open(&fixture.data).unwrap();
        let mut caps = envelope(0);
        let count = u128::from(calls);
        caps.cost.set(Resource::ProviderRequests, count);
        caps.cost.set(Resource::ProviderTokens, tokens);
        caps.cost.set(Resource::DeviceMillis, millis);
        provision(&mut journal, &caps);
        for id in 1..=calls {
            let part = u128::from(id);
            let upper = cost(&[
                (Resource::Requests, 1),
                (Resource::ProviderRequests, 1),
                (
                    Resource::ProviderTokens,
                    tokens * part / count - tokens * (part - 1) / count,
                ),
                (
                    Resource::DeviceMillis,
                    millis * part / count - millis * (part - 1) / count,
                ),
            ]);
            raw_reserve(
                &mut journal,
                id,
                raw_check(upper, caps.clone(), 1, Opening::None),
            )
            .unwrap();
        }
        assert_eq!(
            totals(&journal),
            cost(&[
                (Resource::Requests, count),
                (Resource::ProviderRequests, count),
                (Resource::ProviderTokens, tokens),
                (Resource::DeviceMillis, millis),
            ])
        );
        for resource in [
            Resource::ProviderRequests,
            Resource::ProviderTokens,
            Resource::DeviceMillis,
        ] {
            let extra = cost(&[(Resource::Requests, 1), (resource, 1)]);
            assert!(matches!(
                raw_reserve(
                    &mut journal,
                    calls + 1,
                    raw_check(extra, caps.clone(), 2, Opening::None)
                ),
                Err(Error::LimitExceeded)
            ));
        }
    }
}

fn protected_and_compacted() {
    for (fee, requests, max_tokens, duration, through) in [
        (0, 16, 32_768, 15 * 60 * 1_000, 18),
        (500_000, 16, 32_768, 15 * 60 * 1_000, 18),
        (234, 21, 65_536, 3 * 60 * 1_000, 21),
    ] {
        let full = cost(&[
            (Resource::Requests, 2),
            (Resource::ProviderTokens, max_tokens),
            (Resource::DeviceMillis, duration),
            (Resource::ExternalCost(CURRENCY_B), 37),
        ]);
        for neighbor in [requests - 1, requests, requests + 1] {
            let fixture = Fixture::new();
            let mut journal = Journal::open(&fixture.data).unwrap();
            let mut caps = envelope(fee);
            caps.cost.set(Resource::Spend, 0);
            caps.expiry = through + 1;
            caps.cost.set(Resource::Requests, neighbor);
            caps.cost.set(Resource::ProviderTokens, max_tokens);
            caps.cost.set(Resource::DeviceMillis, duration);
            if max_tokens != 32_768 {
                caps.cost.set(Resource::ProviderRequests, 7);
            }
            provision(&mut journal, &caps);
            let ordinary = cost(&[(Resource::Requests, 1)]);
            for id in 1..requests - 2 {
                let mut check = raw_check(ordinary.clone(), caps.clone(), 1, Opening::None);
                check.clock += u64::try_from(id).unwrap();
                raw_reserve(&mut journal, u8::try_from(id).unwrap(), check).unwrap();
            }
            assert_eq!(totals(&journal).get(Resource::Requests), requests - 3);
            let mut commit = raw_check(
                cost(&[(Resource::Requests, 1), (Resource::Fees, fee)]),
                caps.clone(),
                1,
                Opening::Protect {
                    id: COMMITMENT.0,
                    through,
                    cost: full.clone(),
                },
            );
            commit.clock += 100;
            let result = raw_reserve(&mut journal, 100, commit);
            if neighbor < requests {
                assert!(matches!(result, Err(Error::LimitExceeded)));
                assert_eq!(totals(&journal).get(Resource::Fees), 0);
                continue;
            }
            assert_eq!(result.unwrap(), Reserve::Recorded);
            let before = fixture.data_path().join("journal/usage.v1");
            let old_extent = before.metadata().unwrap().len();
            journal = compact(journal, |_, _| false);
            assert_ne!(before.metadata().unwrap().len(), old_extent);
            drop(journal);
            let mut journal = Journal::open(&fixture.data).unwrap();
            assert_eq!(
                journal
                    .metered()
                    .unwrap()
                    .opening(GRANT, [1; 32], COMMITMENT)
                    .unwrap(),
                Some((through, &full))
            );
            let mut competing = raw_check(ordinary, caps.clone(), 2, Opening::None);
            competing.clock += 100;
            let result = raw_reserve(&mut journal, 101, competing);
            if neighbor == requests {
                assert!(matches!(result, Err(Error::LimitExceeded)));
            } else {
                assert_eq!(result.unwrap(), Reserve::Recorded);
            }
            let mut opening_cost = full.clone();
            opening_cost.set(Resource::Requests, 1);
            let make_open = |job, height| {
                let mut check = raw_check(
                    opening_cost.clone(),
                    caps.clone(),
                    job,
                    Opening::Use { id: COMMITMENT.0 },
                );
                check.height = height;
                check.clock += 100;
                check
            };
            assert!(matches!(
                raw_reserve(&mut journal, 102, make_open(2, through)),
                Err(Error::LimitExceeded)
            ));
            assert!(matches!(
                raw_reserve(&mut journal, 102, make_open(1, through + 1)),
                Err(Error::LimitExceeded)
            ));
            assert_eq!(
                raw_reserve(&mut journal, 102, make_open(1, through)).unwrap(),
                Reserve::Recorded
            );
            let receipt = journal
                .metered_mut()
                .unwrap()
                .start(GRANT, AttemptId([102; 32]), 10_102)
                .unwrap();
            journal
                .metered_mut()
                .unwrap()
                .settle(receipt, Cost::default())
                .unwrap();
            let mut remain = full.clone();
            remain.set(Resource::Requests, 1);
            assert_eq!(
                journal
                    .metered()
                    .unwrap()
                    .opening(GRANT, [1; 32], COMMITMENT)
                    .unwrap(),
                Some((through, &remain))
            );
            assert_eq!(
                raw_reserve(&mut journal, 103, {
                    let mut check = make_open(1, through - 1);
                    check.clock = 10_102;
                    check
                })
                .unwrap(),
                Reserve::Recorded
            );
            journal = compact(journal, |id, _| id == GRANT);
            drop(journal);
            let journal = Journal::open(&fixture.data).unwrap();
            assert_eq!(
                journal
                    .metered()
                    .unwrap()
                    .opening(GRANT, [1; 32], COMMITMENT)
                    .unwrap(),
                Some((through, &Cost::default()))
            );
        }
    }
}

fn job_and_grant_limits() {
    let request = cost(&[(Resource::Requests, 1)]);
    let hold = cost(&[(Resource::Requests, 2)]);
    let with_requests = |limit| {
        let mut caps = envelope(0);
        caps.cost.set(Resource::Requests, limit);
        caps
    };
    for reopen in [false, true] {
        for checkpoint in [false, true] {
            for job_limit in [2, 3, 4] {
                for grant_limit in [3, 4, 5] {
                    let fixture = Fixture::new();
                    let mut journal = Journal::open(&fixture.data).unwrap();
                    let grant = with_requests(grant_limit);
                    let job_a = with_requests(job_limit);
                    let job_b = with_requests(5);
                    provision(&mut journal, &grant);
                    let commit = raw_check(
                        request.clone(),
                        job_a.clone(),
                        1,
                        Opening::Protect {
                            id: COMMITMENT.0,
                            through: 18,
                            cost: hold.clone(),
                        },
                    );
                    if job_limit == 2 && reopen {
                        if checkpoint {
                            journal = compact(journal, |_, _| false);
                        }
                        drop(journal);
                        journal = Journal::open(&fixture.data).unwrap();
                    }
                    let committed = raw_reserve(&mut journal, 1, commit);
                    if job_limit == 2 {
                        assert!(matches!(committed, Err(Error::LimitExceeded)));
                        assert_eq!(totals(&journal), Cost::default());
                        continue;
                    }
                    assert_eq!(committed.unwrap(), Reserve::Recorded);
                    journal
                        .metered_mut()
                        .unwrap()
                        .start(GRANT, AttemptId([1; 32]), 10_000)
                        .unwrap();
                    let competing = raw_reserve(
                        &mut journal,
                        2,
                        raw_check(request.clone(), job_b, 2, Opening::None),
                    );
                    let spent_by_b = u128::from(grant_limit >= 4);
                    if spent_by_b == 1 {
                        assert_eq!(competing.unwrap(), Reserve::Recorded);
                    } else {
                        assert!(matches!(competing, Err(Error::LimitExceeded)));
                    }
                    if checkpoint {
                        let usage_file = fixture.data_path().join("journal/usage.v1");
                        let original_len = usage_file.metadata().unwrap().len();
                        journal = compact(journal, |_, _| false);
                        assert_ne!(usage_file.metadata().unwrap().len(), original_len);
                    }
                    if reopen {
                        drop(journal);
                        journal = Journal::open(&fixture.data).unwrap();
                    }
                    assert_eq!(totals(&journal).get(Resource::Requests), 1 + spent_by_b);
                    assert_eq!(
                        journal
                            .metered()
                            .unwrap()
                            .opening(GRANT, [1; 32], COMMITMENT)
                            .unwrap(),
                        Some((18, &hold)),
                    );

                    for id in [3, 4] {
                        let opening = |caps| {
                            let mut check = raw_check(
                                request.clone(),
                                caps,
                                1,
                                Opening::Use { id: COMMITMENT.0 },
                            );
                            check.height = 18;
                            check
                        };
                        assert_eq!(
                            raw_reserve(&mut journal, id, opening(job_a.clone())).unwrap(),
                            Reserve::Recorded,
                        );
                        let store = journal.metered_mut().unwrap();
                        let attempt = AttemptId([id; 32]);
                        let narrower = opening(with_requests(2));
                        assert!(matches!(
                            store.check_reserved(GRANT, attempt, &narrower),
                            Err(Error::LimitExceeded)
                        ));
                        store
                            .check_reserved(GRANT, attempt, &opening(job_a.clone()))
                            .unwrap();
                        let receipt = store.start(GRANT, attempt, 10_000).unwrap();
                        store.settle(receipt, Cost::default()).unwrap();
                    }
                    assert_eq!(totals(&journal).get(Resource::Requests), 3 + spent_by_b);
                    assert_eq!(
                        journal
                            .metered()
                            .unwrap()
                            .opening(GRANT, [1; 32], COMMITMENT)
                            .unwrap(),
                        Some((18, &Cost::default())),
                    );
                    // A wider live request cannot change the cap accepted for A.
                    let extra = raw_check(request.clone(), with_requests(5), 1, Opening::None);
                    let result = raw_reserve(&mut journal, 5, extra);
                    if job_limit == 4 && grant_limit == 5 {
                        assert_eq!(result.unwrap(), Reserve::Recorded);
                    } else {
                        assert!(matches!(result, Err(Error::LimitExceeded)));
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
#[path = "authority.rs"]
mod authority;

#[test]
fn pilot_budget_protected_reveal() {
    every_resource();
    restart_and_reconcile();
    cumulative_provider_and_device();
    protected_and_compacted();
    job_and_grant_limits();
    #[cfg(unix)]
    {
        authority::authority_and_effects();
        authority::opening_authority();
        authority::competing_job_authority();
    }
    #[cfg(not(unix))]
    portable::host_journal_opens();
}
