#[path = "../src/report.rs"]
mod report;

use std::{mem::size_of, num::NonZeroUsize, time::Duration};

use nacre_codec::Hash;
use nacre_host::{Budget, Capacity, Request};
use report::{
    Attempt, Counts, Custody, Decision, Efficiency, Error, Evidence, Funnel, Incidents,
    Opportunity, Outcome, Role, ScoredBlock, Shortfall, Verification, decide, scratch_bytes,
};

const CUTOFF: Duration = Duration::from_secs(480);
const BEFORE: Duration = Duration::from_nanos(480_000_000_000 - 1);
const AFTER: Duration = Duration::from_nanos(480_000_000_000 + 1);
const SLACK: usize = 1 << 20;
const BLOCKS: [ScoredBlock; 2] = [
    ScoredBlock {
        id: [31; 32],
        verification: Verification::IndependentFullMatch,
    },
    ScoredBlock {
        id: [32; 32],
        verification: Verification::IndependentFullMatch,
    },
];

#[test]
fn pilot_decision_valid_run() {
    thresholds();
    preparation_and_missing_evidence();
    retries_and_reversals();
    verification_and_custody();
    inconsistent_counts();
    budgets();
}

struct Study {
    opportunities: Vec<(Role, Vec<Attempt>)>,
    counts: Counts,
}

impl Study {
    fn new(scheduled: u64, scripted: u64, outside: u64, timely: u64) -> Self {
        let scripted_slots = 28.max(scripted);
        let opportunities = (0..scheduled)
            .map(|index| {
                let (role, completes, eligible, processed) = if index < scripted_slots {
                    (Role::Scripted, index < scripted, false, false)
                } else {
                    let outside_index = index - scripted_slots;
                    (
                        Role::Outside,
                        outside_index < outside,
                        outside_index < 20,
                        outside_index < timely,
                    )
                };
                let attempts = if completes {
                    vec![Attempt {
                        id: [1; 32],
                        eligible_timely: eligible,
                        outcome: Outcome::Compared {
                            preparation: Some(if processed { CUTOFF } else { AFTER }),
                        },
                    }]
                } else {
                    Vec::new()
                };
                (role, attempts)
            })
            .collect();
        Self {
            opportunities,
            counts: Counts {
                aggregate: funnel(scheduled, scripted + outside, 20, timely),
                scripted: funnel(scripted_slots, scripted, 0, 0),
                outside: funnel(scheduled - scripted_slots, outside, 20, timely),
            },
        }
    }

    fn frozen(&self) -> Vec<Opportunity<'_>> {
        self.opportunities
            .iter()
            .enumerate()
            .map(|(index, (role, attempts))| Opportunity {
                id: id(index + 1),
                role: *role,
                attempts,
            })
            .collect()
    }

    fn run(&self) -> Decision {
        decide(
            evidence(&self.frozen(), self.counts),
            &host(SLACK as u64),
            &mut { SLACK },
        )
        .unwrap()
    }

    fn set_processed(&mut self, value: u64) {
        self.counts.aggregate.processed_in_budget = value;
        self.counts.outside.processed_in_budget = value;
    }
}

fn id(value: usize) -> Hash {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&(value as u64).to_be_bytes());
    id
}

fn funnel(scheduled: u64, complete: u64, eligible_timely: u64, processed_in_budget: u64) -> Funnel {
    Funnel {
        scheduled,
        complete,
        eligible_timely,
        processed_in_budget,
    }
}

fn evidence<'a>(opportunities: &'a [Opportunity<'a>], counts: Counts) -> Evidence<'a> {
    Evidence {
        preparation_cutoff: CUTOFF,
        opportunities,
        counts,
        scored_blocks: Some(&BLOCKS),
        custody: Some(Custody::default()),
    }
}

fn host(bytes: u64) -> Budget {
    Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

fn check(decision: Decision, expected: &[Shortfall]) {
    assert_eq!(decision.shortfalls().collect::<Vec<_>>(), expected);
    let status = if expected.is_empty() {
        Efficiency::MayEvaluate
    } else {
        Efficiency::Inconclusive
    };
    assert_eq!(decision.efficiency(), status);
}

fn thresholds() {
    use Shortfall::*;

    for scheduled in [83, 84, 85] {
        let study = Study::new(scheduled, 18, 42, 19);
        check(
            study.run(),
            if scheduled == 84 { &[] } else { &[Scheduled] },
        );
    }
    for complete in [59, 60, 61] {
        let study = Study::new(84, 18, complete - 18, 19);
        check(study.run(), if complete >= 60 { &[] } else { &[Complete] });
    }
    for scripted in [11, 12, 13] {
        let study = Study::new(84, scripted, 60 - scripted, 19);
        check(study.run(), if scripted >= 12 { &[] } else { &[Scripted] });
    }
    for outside in [23, 24, 25] {
        // Use a synthetic role allocation to isolate this floor while keeping
        // the total at 60 complete and the schedule at 84.
        let study = Study::new(84, 60 - outside, outside, 19);
        check(study.run(), if outside >= 24 { &[] } else { &[Outside] });
    }
    for timely in [18, 19, 20] {
        let study = Study::new(84, 18, 42, timely);
        check(
            study.run(),
            if timely >= 19 {
                &[]
            } else {
                &[TimelyProcessing]
            },
        );
    }
}

fn preparation_and_missing_evidence() {
    for cutoff in [CUTOFF, Duration::from_secs(3_000)] {
        let mut study = Study::new(84, 18, 42, 19);
        for (index, (_, attempts)) in study.opportunities.iter_mut().enumerate() {
            if let Some(attempt) = attempts.first_mut() {
                let preparation = if index == 47 {
                    cutoff + Duration::from_nanos(1)
                } else {
                    cutoff
                };
                attempt.outcome = Outcome::Compared {
                    preparation: Some(preparation),
                };
            }
        }
        let tick = Duration::from_nanos(1);
        for time in [cutoff - tick, cutoff, cutoff + tick] {
            study.opportunities[46].1[0].outcome = Outcome::ProtocolRejected {
                comparison_complete: true,
                preparation: Some(time),
            };
            study.set_processed(if time > cutoff { 18 } else { 19 });
            let opportunities = study.frozen();
            let mut input = evidence(&opportunities, study.counts);
            input.preparation_cutoff = cutoff;
            let decision = decide(input, &host(SLACK as u64), &mut { SLACK }).unwrap();
            assert_eq!(decision.counts.aggregate.complete, 60);
            check(
                decision,
                if time > cutoff {
                    &[Shortfall::TimelyProcessing]
                } else {
                    &[]
                },
            );
        }
    }

    let mut study = Study::new(84, 18, 42, 19);
    study.opportunities[46].1[0].outcome = Outcome::ProtocolRejected {
        comparison_complete: false,
        preparation: Some(CUTOFF),
    };
    study.counts.aggregate.complete -= 1;
    study.counts.outside.complete -= 1;
    let decision = study.run();
    assert_eq!(decision.counts.aggregate, funnel(84, 59, 20, 19));
    check(decision, &[Shortfall::Complete]);

    let mut study = Study::new(84, 18, 42, 19);
    study.opportunities[0].1[0].outcome = Outcome::Compared { preparation: None };
    let decision = study.run();
    assert_eq!(decision.incidents.missing_preparation, 1);
    check(decision, &[Shortfall::MissingPreparation]);

    // An observed zero duration still supplies a meter.
    study.opportunities[0].1[0].outcome = Outcome::Compared {
        preparation: Some(Duration::ZERO),
    };
    for eligible in [0, 1, 2] {
        for (index, (_, attempts)) in study.opportunities.iter_mut().enumerate().skip(28) {
            if let Some(attempt) = attempts.first_mut() {
                attempt.eligible_timely = index < 28 + eligible as usize;
            }
        }
        study.set_processed(eligible);
        study.counts.aggregate.eligible_timely = eligible;
        study.counts.outside.eligible_timely = eligible;
        check(
            study.run(),
            if eligible == 0 {
                &[Shortfall::NoEligibleTimelySubmissions]
            } else {
                &[]
            },
        );
    }
}

fn retries_and_reversals() {
    let mut study = Study::new(84, 18, 42, 19);
    let compared = study.opportunities[28].1[0];
    let retries = &mut study.opportunities[28].1;
    retries.push(compared);
    for (index, outcome) in [
        Outcome::Reversed,
        Outcome::OperatorFailed,
        Outcome::Excluded,
        Outcome::ProtocolRejected {
            comparison_complete: true,
            preparation: Some(BEFORE),
        },
    ]
    .into_iter()
    .enumerate()
    {
        let attempt = Attempt {
            id: id(index + 2),
            eligible_timely: true,
            outcome,
        };
        retries.extend([attempt; 2]);
    }
    for (offset, outcome) in [Outcome::Attempted, Outcome::Registered, Outcome::Incomplete]
        .into_iter()
        .enumerate()
    {
        study.opportunities[48 + offset].1[0].eligible_timely = true;
        study.opportunities[48 + offset].1[0].outcome = outcome;
    }
    study.counts.outside.complete -= 3;
    study.counts.aggregate.complete -= 3;
    study.counts.outside.eligible_timely += 3;
    study.counts.aggregate.eligible_timely += 3;
    let decision = study.run();
    check(
        decision,
        &[Shortfall::Complete, Shortfall::TimelyProcessing],
    );
    assert_eq!(
        decision.incidents,
        Incidents {
            operator_failures: 1,
            exclusions: 2,
            missing_preparation: 0
        }
    );

    let mut study = Study::new(84, 18, 42, 19);
    let mut old = study.opportunities[46].1[0];
    old.outcome = Outcome::Reversed;
    let replacement = Attempt {
        id: [2; 32],
        outcome: Outcome::Incomplete,
        ..old
    };
    let other = Attempt {
        id: [3; 32],
        eligible_timely: false,
        outcome: Outcome::Compared {
            preparation: Some(BEFORE),
        },
    };
    study.opportunities[46].1 = vec![other, replacement, old];
    study.set_processed(18);
    let decision = study.run();
    assert_eq!(decision.counts.aggregate, funnel(84, 60, 20, 18));
    check(decision, &[Shortfall::TimelyProcessing]);

    study.opportunities[46].1.reverse();
    let mut opportunities = study.frozen();
    opportunities.reverse();
    let reordered = decide(
        evidence(&opportunities, study.counts),
        &host(SLACK as u64),
        &mut { SLACK },
    )
    .unwrap();
    assert_eq!(reordered, decision);
}

fn verification_and_custody() {
    use Shortfall::*;

    let study = Study::new(84, 18, 42, 19);
    let opportunities = study.frozen();
    let host = host(SLACK as u64);
    for verification in [
        Verification::IndependentFullMatch,
        Verification::Partial,
        Verification::SharedOperator,
        Verification::Mismatch,
        Verification::Missing,
    ] {
        let block = ScoredBlock {
            verification,
            ..BLOCKS[1]
        };
        let blocks = [block, BLOCKS[0], block];
        let mut input = evidence(&opportunities, study.counts);
        input.scored_blocks = Some(&blocks);
        let decision = decide(input, &host, &mut { SLACK }).unwrap();
        let coverage = decision.coverage.unwrap();
        assert_eq!(coverage.scored, 2);
        if verification == Verification::IndependentFullMatch {
            assert_eq!(coverage.independent_full_matches, 2);
            assert_eq!(coverage.first_unverified, None);
            check(decision, &[]);
        } else {
            assert_eq!(coverage.independent_full_matches, 1);
            assert_eq!(coverage.first_unverified, Some(block));
            check(decision, &[ScoredBlockVerification]);
        }
    }
    for unresolved in [0, 1, 2] {
        for is_leak in [false, true] {
            let mut input = evidence(&opportunities, study.counts);
            input.custody = Some(Custody {
                unresolved_disputes: if is_leak { 0 } else { unresolved },
                unresolved_leaks: if is_leak { unresolved } else { 0 },
            });
            let expected = match (unresolved, is_leak) {
                (0, _) => &[][..],
                (_, true) => &[UnresolvedLeaks],
                (_, false) => &[UnresolvedDisputes],
            };
            check(decide(input, &host, &mut { SLACK }).unwrap(), expected);
        }
    }
    let mut input = evidence(&opportunities, study.counts);
    input.scored_blocks = None;
    input.custody = None;
    check(
        decide(input, &host, &mut { SLACK }).unwrap(),
        &[MissingScoredBlockRoster, MissingCustody],
    );

    let mut input = evidence(&opportunities, study.counts);
    input.scored_blocks = Some(&[]);
    let rowless = decide(input, &host, &mut { SLACK }).unwrap();
    assert_eq!(rowless.coverage.unwrap().scored, 0);
    check(rowless, &[]);
}

fn inconsistent_counts() {
    let mut study = Study::new(84, 18, 42, 19);
    let host = host(SLACK as u64);
    let opportunities = study.frozen();
    let mut counts = study.counts;
    counts.aggregate.complete += 1;
    assert!(matches!(
        decide(evidence(&opportunities, counts), &host, &mut 0),
        Err(Error::Count {
            scope: "aggregate from roles",
            stage: "complete",
            expected: 60,
            actual: 61
        })
    ));

    counts = study.counts;
    counts.scripted.complete -= 1;
    counts.outside.complete += 1;
    assert!(matches!(
        decide(evidence(&opportunities, counts), &host, &mut { SLACK }),
        Err(Error::Count {
            scope: "scripted",
            stage: "complete",
            expected: 18,
            actual: 17
        })
    ));

    counts.scripted.complete = u64::MAX;
    counts.outside.complete = 1;
    assert!(matches!(
        decide(evidence(&opportunities, counts), &host, &mut 0),
        Err(Error::Overflow)
    ));

    let mut duplicate = study.frozen();
    duplicate[1].id = duplicate[0].id;
    let id = duplicate[0].id;
    assert!(matches!(
        decide(evidence(&duplicate, study.counts), &host, &mut { SLACK }),
        Err(Error::ConflictingIdentity { record: "opportunity", id: conflict }) if conflict == id
    ));

    let blocks = [
        BLOCKS[0],
        ScoredBlock {
            verification: Verification::Mismatch,
            ..BLOCKS[0]
        },
    ];
    let mut input = evidence(&opportunities, study.counts);
    input.scored_blocks = Some(&blocks);
    assert!(matches!(
        decide(input, &host, &mut { SLACK }),
        Err(Error::ConflictingIdentity { record: "scored block", id }) if id == BLOCKS[0].id
    ));

    let original = study.opportunities[28].1[0];
    study.opportunities[28].1.push(Attempt {
        outcome: Outcome::Reversed,
        ..original
    });
    assert!(matches!(
        decide(evidence(&study.frozen(), study.counts), &host, &mut { SLACK }),
        Err(Error::ConflictingIdentity { record: "attempt", id }) if id == original.id
    ));
}

fn budgets() {
    let mut study = Study::new(84, 18, 42, 19);
    let opportunities = study.frozen();
    let input = || evidence(&opportunities, study.counts);
    let bytes = (84 * size_of::<usize>()) as u64;
    let memory = host(bytes);
    let mut remaining = SLACK;
    let baseline = decide(input(), &memory, &mut remaining).unwrap();
    // Schedule scan, 84 indices at depth seven, 60 singleton attempts,
    // and two scored-block indices at depth one.
    let demand = 84 + 84 * 9 + 60 * 2 + 2 * 3;
    assert_eq!(SLACK - remaining, demand);
    check(baseline, &[]);
    for available in [bytes - 1, bytes, bytes + 1] {
        let result = decide(input(), &host(available), &mut { SLACK });
        if available < bytes {
            assert!(matches!(result, Err(Error::Scratch)));
        } else {
            assert_eq!(result.unwrap(), baseline);
        }
    }
    for available in [0, demand - 1, demand, demand + 1] {
        let mut work = available;
        let result = decide(input(), &memory, &mut work);
        if available < demand {
            assert!(matches!(result, Err(Error::Work)));
            // A failed charge retains the work already reached.
            assert_eq!(work, if available == 0 { 0 } else { 5 });
        } else {
            assert_eq!(result.unwrap(), baseline);
            assert_eq!(work, available - demand);
        }
    }
    let mut cumulative = 2 * demand - 1;
    assert_eq!(decide(input(), &memory, &mut cumulative).unwrap(), baseline);
    assert!(matches!(
        decide(input(), &memory, &mut cumulative),
        Err(Error::Work)
    ));
    assert_eq!(cumulative, 5);

    let lease = memory
        .try_reserve(&Request {
            fixed_bytes: 0,
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        })
        .unwrap()
        .unwrap();
    assert!(matches!(
        decide(input(), &memory, &mut { SLACK }),
        Err(Error::Workers)
    ));
    drop(lease);
    assert_eq!(decide(input(), &memory, &mut { demand }).unwrap(), baseline);
    let extra_worker = Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::new(2).unwrap(),
            available_bytes: bytes,
            byte_limit: bytes,
        })
    });
    assert_eq!(
        decide(input(), &extra_worker, &mut { demand }).unwrap(),
        baseline
    );

    assert_eq!(scratch_bytes(0).unwrap(), 0);
    assert_eq!(scratch_bytes(1).unwrap(), size_of::<usize>() as u64);
    let max = isize::MAX as usize / size_of::<usize>();
    assert_eq!(
        scratch_bytes(max - 1).unwrap(),
        ((max - 1) * size_of::<usize>()) as u64
    );
    assert_eq!(
        scratch_bytes(max).unwrap(),
        (max * size_of::<usize>()) as u64
    );
    assert!(matches!(scratch_bytes(max + 1), Err(Error::Overflow)));
    assert!(matches!(scratch_bytes(usize::MAX), Err(Error::Overflow)));

    let attempt = study.opportunities[28].1[0];
    study.opportunities[28].1.resize(1024, attempt);
    let opportunities = study.frozen();
    let input = || evidence(&opportunities, study.counts);
    assert!(matches!(
        decide(input(), &memory, &mut { SLACK }),
        Err(Error::Scratch)
    ));
    let larger = host((1024 * size_of::<usize>()) as u64);
    assert!(matches!(
        decide(input(), &larger, &mut { demand }),
        Err(Error::Work)
    ));
    assert_eq!(decide(input(), &larger, &mut { SLACK }).unwrap(), baseline);
}
