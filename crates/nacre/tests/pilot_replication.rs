#[path = "../src/analysis.rs"]
#[allow(dead_code, reason = "This test exercises private-repeat evidence")]
mod analysis;
#[path = "../src/report.rs"]
mod decision;
#[path = "../src/report/learning.rs"]
#[allow(dead_code, reason = "This test exercises private-repeat evidence")]
mod learning;
#[path = "../src/report/replication.rs"]
mod replication;

use std::num::NonZeroUsize;

use analysis::{
    Budget, Endpoint, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, Observation,
    PairedRows, RowKey, Score,
    behavior::{Behavior, BehaviorResult, Permission},
    cost::Quantity,
    effect::Ratio,
    retention::{Components, PinnedEndpoint},
    uncertainty::{
        self, Arm, Bootstrap, Comparison, Contrast, Interval, IntervalConvention, RateBasis,
    },
    with_pairs,
};
use nacre_codec::Hash;
use nacre_exam::{DRAW_ROWS, QUOTAS};
use nacre_host::{Budget as HostBudget, Capacity, Request};
use nacre_rules::ParameterTable;
use nacre_scorer::arithmetic::F;
use nacre_text::{END_OF_TEXT, OBSERVATION};
use replication::{
    Bound, Competence, Control, ControlKind, Cut, Decision, Error, Evidence, Measure, Outcome,
    Reason, Sampling, TrainingRates, Work, classify, decide, positive_rate,
};

const DAY: u64 = 86_400_000_000_000;
const SLACK: usize = 1 << 29;
const ONE: NonZeroUsize = NonZeroUsize::MIN;
const BOOTSTRAP: Bootstrap = Bootstrap {
    seed: 91_823,
    replicates: 10_000,
    interval: IntervalConvention::Percentile95,
};
const ARMS: [Hash; 3] = [[10; 32], [20; 32], [30; 32]];
const PINS: [PinnedEndpoint; 3] = [pin(1, 0), pin(2, 1008), pin(3, 2016)];
const LANDINGS: [learning::Landing; 2] = [landing(1, 1008), landing(2, 1009)];
const QUANTUM: f64 = 1.0 / 4096.0;
const APPROVED: Option<Competence> = Some(Competence {
    review: [90; 32],
    competent: true,
});

type Pairs<'a> = [Option<&'a PairedRows<Behavior<'static>>>; 6];

#[test]
fn pilot_decision_private_repeat() {
    numerical_boundaries();
    paired_threshold_and_distinct_cuts();
    competence_and_missing_inputs();
    learning_and_sampling();
    resource_boundaries();
}

fn numerical_boundaries() {
    for tick in [-1, 0, 1] {
        let q = f64::from(tick) * QUANTUM;
        assert_eq!(positive_rate([1.0, 1.0, q]), tick > 0);
        assert_eq!(
            classify(interval([q, 2.0 * QUANTUM])),
            if tick < 0 {
                Bound::Inconclusive
            } else {
                Bound::Competitive
            }
        );
        assert_eq!(
            classify(interval([-2.0 * QUANTUM, q])),
            if tick < 0 {
                Bound::TooCostly
            } else {
                Bound::Inconclusive
            }
        );
        assert_eq!(
            classify(interval([q; 2])),
            if tick < 0 {
                Bound::TooCostly
            } else {
                Bound::Competitive
            }
        );
    }
    assert_eq!(classify(interval([1.0, -1.0])), Bound::Invalid);
    assert_eq!(classify(interval([f64::NAN, 1.0])), Bound::Invalid);
    assert_eq!(classify(interval([0.0, f64::INFINITY])), Bound::Invalid);
    assert!(!positive_rate([1.0, 1.0, f64::NAN]));
    for count in [9_999, 10_000, 10_001] {
        let sampling = Sampling {
            findings: uncertainty::Findings::default(),
            planned: BOOTSTRAP.replicates,
            completed: count,
        };
        assert_eq!(sampling.complete(), count == BOOTSTRAP.replicates);
    }
    uncertainty::fixture_checks::numerical_boundaries();
}

fn interval(bounds: [f64; 2]) -> Interval {
    Interval {
        bounds,
        standard_deviation: 0.0,
    }
}

fn paired_threshold_and_distinct_cuts() {
    for (final_gain, bound) in [
        (79, Bound::TooCostly),
        (80, Bound::Competitive),
        (81, Bound::Competitive),
    ] {
        with_evidence(
            Study {
                final_gain,
                ..Study::default()
            },
            |mut evidence| {
                let report = judge(&evidence);
                assert_eq!(report.sampling.unwrap().completed, BOOTSTRAP.replicates);
                for measure in [report.elapsed, report.compute] {
                    assert!(positive_rate(measure.network_rate.unwrap()));
                    for result in measure.controls {
                        assert_eq!(result.bound, Some(bound));
                        let signs = result
                            .interval
                            .unwrap()
                            .bounds
                            .map(|value| value.partial_cmp(&0.0));
                        assert_eq!(signs, [final_gain.partial_cmp(&80); 2]);
                        if final_gain == 80 {
                            assert_eq!(result.interval.unwrap(), interval([0.0; 2]));
                            assert_eq!(result.contrast.unwrap(), [0.0; 3]);
                        }
                    }
                }
                assert_eq!(
                    report.outcome(),
                    if final_gain < 80 {
                        Outcome::TooCostly
                    } else {
                        Outcome::PrivateRepeat
                    }
                );
                assert_eq!(
                    report.reasons().count(),
                    if final_gain < 80 { 4 } else { 0 }
                );
                assert_ne!(
                    report.elapsed.controls[1].endpoint,
                    report.compute.controls[1].endpoint
                );

                if final_gain == 80 {
                    evidence
                        .reference
                        .as_mut()
                        .unwrap()
                        .compute
                        .as_mut()
                        .unwrap()
                        .amount = Some(quantity(1));
                    let ratio = Ratio {
                        numerator: i128::MAX,
                        denominator: 1,
                    };
                    evidence.training_only.network = Some(Components {
                        loss: ratio,
                        grade: ratio,
                        combined: ratio,
                    });
                    let report = judge(&evidence);
                    assert_eq!(report.training_only.network.unwrap().combined, ratio);
                    assert_eq!(report.elapsed.controls[1].bound, Some(Bound::Competitive));
                    assert_eq!(report.compute.controls[0].bound, Some(Bound::Competitive));
                    assert_eq!(report.compute.controls[1].bound, Some(Bound::TooCostly));
                    assert_eq!(
                        report.reasons().collect::<Vec<_>>(),
                        [Reason::TooCostly(
                            Measure::TotalCompute,
                            ControlKind::Reference
                        )]
                    );
                }
            },
        );
    }

    with_evidence(
        Study {
            spread_reference: true,
            ..Study::default()
        },
        |evidence| {
            let report = judge(&evidence);
            let reference = report.elapsed.controls[1];
            let interval = reference.interval.unwrap();
            assert!(interval.bounds[0] < 0.0 && interval.bounds[1] > 0.0);
            assert!(interval.standard_deviation > 0.0);
            assert_eq!(reference.bound, Some(Bound::Inconclusive));
            assert_eq!(report.elapsed.controls[0].bound, Some(Bound::Competitive));
            assert_eq!(report.compute.controls[1].bound, Some(Bound::Competitive));
            assert_eq!(
                report.reasons().collect::<Vec<_>>(),
                [Reason::InconclusiveInterval(
                    Measure::ElapsedTime,
                    ControlKind::Reference
                )]
            );
            assert_eq!(report.outcome(), Outcome::Inconclusive);
        },
    );
}

fn competence_and_missing_inputs() {
    use ControlKind::{Matched, Reference};
    use Measure::{ElapsedTime, TotalCompute};
    use Reason::*;

    with_evidence(
        Study {
            stationary_matched: true,
            ..Study::default()
        },
        |mut evidence| {
            let report = judge(&evidence);
            assert!(report.elapsed.controls[0].stationary);
            assert_eq!(report.elapsed.controls[0].rate, Some([0.0; 3]));
            assert_eq!(report.elapsed.controls[0].bound, None);
            assert_eq!(report.elapsed.controls[1].bound, Some(Bound::Competitive));
            assert_eq!(report.outcome(), Outcome::PrivateRepeat);

            let reference = evidence.reference.take();
            let report = judge(&evidence);
            assert_eq!(
                report.reasons().collect::<Vec<_>>(),
                [
                    MissingControl(Reference),
                    NoCompetentPositiveControl(ElapsedTime),
                    NoCompetentPositiveControl(TotalCompute),
                ]
            );
            assert_eq!(report.outcome(), Outcome::Inconclusive);

            evidence.reference = reference;
            evidence.reference.as_mut().unwrap().competence = Some(Competence {
                review: [0; 32],
                competent: true,
            });
            let report = judge(&evidence);
            assert_eq!(
                report.reasons().collect::<Vec<_>>(),
                [
                    UnresolvedCompetence(Reference),
                    NoCompetentPositiveControl(ElapsedTime),
                    NoCompetentPositiveControl(TotalCompute),
                ]
            );
            assert_eq!(report.outcome(), Outcome::Inconclusive);

            evidence.reference.as_mut().unwrap().competence = APPROVED.map(|mut a| {
                a.competent = false;
                a
            });
            assert!(
                judge(&evidence)
                    .reasons()
                    .any(|reason| reason == ReferenceNotCompetent)
            );
            evidence.reference = reference;
            evidence.matched = None;
            let report = judge(&evidence);
            assert!(report.elapsed.controls[1].interval.is_some());
            assert_eq!(report.elapsed.controls[1].bound, None);
            assert_eq!(
                report.reasons().collect::<Vec<_>>(),
                [MissingControl(Matched)]
            );

            evidence.reference.as_mut().unwrap().elapsed = None;
            evidence
                .reference
                .as_mut()
                .unwrap()
                .compute
                .as_mut()
                .unwrap()
                .pairs = None;
            evidence.cost_records_complete = false;
            evidence.network_compute = Some(Quantity {
                numerator: 1,
                denominator: 0,
            });
            evidence.learning.validity.counts.aggregate.complete = 59;
            let report = judge(&evidence);
            assert_eq!(
                report.reasons().collect::<Vec<_>>(),
                [
                    Validity(decision::Shortfall::Complete),
                    IncompleteCosts,
                    MissingControl(Matched),
                    IncompleteReplicates,
                    MissingNetworkRate(ElapsedTime),
                    NoCompetentPositiveControl(ElapsedTime),
                    MissingControlCut(ElapsedTime, Reference),
                    MissingNetworkDenominator(TotalCompute),
                    NoCompetentPositiveControl(TotalCompute),
                    MissingControlPair(TotalCompute, Reference),
                ]
            );
            assert_eq!(report.outcome(), Outcome::Inconclusive);
        },
    );

    with_evidence(Study::default(), |mut evidence| {
        evidence.cost_records_complete = false;
        let report = judge(&evidence);
        assert_eq!(report.reasons().collect::<Vec<_>>(), [IncompleteCosts]);
        assert_eq!(report.outcome(), Outcome::Inconclusive);
        evidence.cost_records_complete = true;

        evidence.learning.validity.counts.aggregate.complete = 59;
        let report = judge(&evidence);
        assert_eq!(
            report.reasons().collect::<Vec<_>>(),
            [Validity(decision::Shortfall::Complete)]
        );
        assert_eq!(report.outcome(), Outcome::Inconclusive);
        evidence.learning.validity = validity();

        evidence
            .reference
            .as_mut()
            .unwrap()
            .compute
            .as_mut()
            .unwrap()
            .amount = None;
        let report = judge(&evidence);
        assert_eq!(report.elapsed.controls[1].bound, Some(Bound::Competitive));
        assert_eq!(report.compute.controls[0].bound, Some(Bound::Competitive));
        assert_eq!(report.compute.controls[1].bound, None);
        assert!(
            report
                .reasons()
                .any(|reason| reason == MissingControlDenominator(TotalCompute, Reference))
        );

        evidence.reference.as_mut().unwrap().arm = ARMS[1];
        assert!(
            matches!(run(&evidence, &mut work(), &host(SLACK as u64, ONE), ONE),
            Err(Error::RepeatedArm(arm)) if arm == ARMS[1])
        );
        evidence.reference = None;
        evidence.matched.as_mut().unwrap().arm = ARMS[0];
        assert!(
            matches!(run(&evidence, &mut work(), &host(SLACK as u64, ONE), ONE),
            Err(Error::RepeatedArm(arm)) if arm == ARMS[0])
        );
    });
}

fn learning_and_sampling() {
    for gain in [-1, 0, 1] {
        with_evidence(
            Study {
                final_gain: gain,
                midpoint_gain: 0,
                ..Study::default()
            },
            |mut evidence| {
                evidence.reference.as_mut().unwrap().competence = None;
                let report = judge(&evidence);
                let reasons = report.reasons().collect::<Vec<_>>();
                assert_eq!(
                    reasons.contains(&Reason::NonpositiveNetworkRate(Measure::ElapsedTime)),
                    gain <= 0
                );
                assert_eq!(
                    reasons.contains(&Reason::NonpositiveNetworkRate(Measure::TotalCompute)),
                    gain <= 0
                );
                assert_eq!(
                    report.outcome(),
                    if gain <= 0 {
                        Outcome::StopLearningClaim
                    } else {
                        Outcome::Inconclusive
                    }
                );
                for dimension in [learning::Dimension::Loss, learning::Dimension::Grade] {
                    assert!(reasons.contains(&Reason::Retention(dimension)));
                    if gain <= 0 {
                        assert!(reasons.contains(&Reason::Learning(
                            learning::Shortfall::FinalGainAtOrBelowTwoSe(dimension)
                        )));
                    }
                }
                assert!(reasons.contains(&Reason::UnresolvedCompetence(ControlKind::Reference)));
            },
        );
    }

    with_evidence(Study::default(), |mut evidence| {
        let mut blind = evidence.learning.blind.unwrap();
        blind.run_complete = false;
        evidence.learning.blind = Some(blind);
        let report = judge(&evidence);
        assert!(
            report
                .reasons()
                .any(|reason| reason == Reason::IncompleteRun)
        );
        assert!(report.elapsed.controls[1].interval.is_some());
        assert_eq!(report.elapsed.controls[1].bound, None);
        assert_eq!(report.outcome(), Outcome::Inconclusive);

        blind.run_complete = true;
        blind.pairs[1] = None;
        evidence.learning.blind = Some(blind);
        let report = judge(&evidence);
        assert_eq!(report.sampling.unwrap().completed, 0);
        assert!(
            report
                .reasons()
                .any(|reason| reason == Reason::IncompleteReplicates)
        );
        assert_eq!(report.elapsed.controls[1].interval, None);
        assert_eq!(report.outcome(), Outcome::Inconclusive);
    });

    with_evidence(
        Study {
            sparse_kind: true,
            ..Study::default()
        },
        |evidence| {
            let report = judge(&evidence);
            let sampling = report.sampling.unwrap();
            assert_eq!(sampling.completed, BOOTSTRAP.replicates);
            assert!((1..BOOTSTRAP.replicates).contains(&sampling.findings.unstable_replicates));
            assert!(
                report
                    .reasons()
                    .any(|reason| reason == Reason::IncompleteReplicates)
            );
            assert_eq!(report.compute.controls[1].interval, None);
            assert_eq!(report.outcome(), Outcome::Inconclusive);
        },
    );
}

fn resource_boundaries() {
    use uncertainty::Resource::{Draw, Scratch, Sort, Workers};

    let (draws, sort) = with_evidence(Study::default(), |evidence| {
        let host_full = host(SLACK as u64, ONE);
        let mut measured = work();
        let expected = run(&evidence, &mut measured, &host_full, ONE).unwrap();
        let draws = SLACK - measured.rates.remaining(Draw).unwrap();
        let sort = SLACK - measured.rates.remaining(Sort).unwrap();
        assert_eq!(draws, 21 * BOOTSTRAP.replicates);
        assert!(sort > 0);
        for (resource, required) in [(Draw, draws), (Sort, sort)] {
            for allowance in [required - 1, required, required + 1] {
                let mut work = work();
                work.rates = if resource == Draw {
                    uncertainty::Work::new(allowance, SLACK)
                } else {
                    uncertainty::Work::new(SLACK, allowance)
                };
                let result = run(&evidence, &mut work, &host_full, ONE);
                if allowance < required {
                    assert!(
                        matches!(result, Err(Error::Clusters(uncertainty::Error::Exhausted(r))) if r == resource)
                    );
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
                assert!(
                    host_full
                        .try_reserve(&request(SLACK as u64))
                        .unwrap()
                        .is_some()
                );
            }
        }

        let bytes = paired_scratch(&evidence);
        for allowance in [bytes - 1, bytes, bytes + 1] {
            let local = host(allowance, ONE);
            let result = run(&evidence, &mut work(), &local, ONE);
            if allowance < bytes {
                assert!(matches!(
                    result,
                    Err(Error::Clusters(uncertainty::Error::Exhausted(Scratch)))
                ));
            } else {
                assert_eq!(result.unwrap(), expected);
            }
            assert!(local.try_reserve(&request(allowance)).unwrap().is_some());
        }
        let two = NonZeroUsize::new(2).unwrap();
        let local = host(SLACK as u64, two);
        let held = local.try_reserve(&request(0)).unwrap().unwrap();
        assert!(run(&evidence, &mut work(), &local, ONE).is_ok());
        assert!(matches!(
            run(&evidence, &mut work(), &local, two),
            Err(Error::Learning(learning::Error::Clusters(
                uncertainty::Error::Exhausted(Workers)
            )))
        ));
        drop(held);
        assert_eq!(run(&evidence, &mut work(), &local, two).unwrap(), expected);

        let mut cumulative = work();
        cumulative.rates = uncertainty::Work::new(draws * 2 - 1, sort * 2);
        assert_eq!(
            run(&evidence, &mut cumulative, &host_full, ONE).unwrap(),
            expected
        );
        assert!(matches!(
            run(&evidence, &mut cumulative, &host_full, ONE),
            Err(Error::Clusters(uncertainty::Error::Exhausted(Draw)))
        ));
        assert_eq!(cumulative.rates.remaining(Draw), Some(draws - 1));
        assert_eq!(
            run(&evidence, &mut work(), &host_full, ONE).unwrap(),
            expected
        );
        (draws, sort)
    });

    with_evidence(
        Study {
            panels: 5,
            projects: 22,
            ..Study::default()
        },
        |evidence| {
            let host = host(SLACK as u64, ONE);
            for (draws, sort, exhausted) in [(draws, SLACK, Draw), (SLACK, sort, Sort)] {
                let mut work = work();
                work.rates = uncertainty::Work::new(draws, sort);
                assert!(matches!(run(&evidence, &mut work, &host, ONE),
                Err(Error::Clusters(uncertainty::Error::Exhausted(resource))) if resource == exhausted));
            }
            assert_eq!(
                run(&evidence, &mut work(), &host, ONE).unwrap().outcome(),
                Outcome::PrivateRepeat
            );
        },
    );
}

fn paired_scratch(evidence: &Evidence<'_, '_>) -> u64 {
    let blind = evidence.learning.blind.unwrap();
    let matched = evidence.matched.unwrap();
    let reference = evidence.reference.unwrap();
    let pairs = [
        blind.pairs[1],
        matched.elapsed.unwrap().pairs,
        reference.elapsed.unwrap().pairs,
        matched.compute.unwrap().pairs,
        reference.compute.unwrap().pairs,
    ];
    let comparisons = pairs.map(|pair| {
        let pair = pair.unwrap();
        Comparison {
            arm: pair.arm,
            endpoints: pair.endpoints,
            role: if pair.arm == blind.arm {
                Arm::Network
            } else {
                Arm::Control
            },
        }
    });
    let bases = [
        RateBasis::ElapsedNs([DAY; 2]),
        RateBasis::ElapsedNs([DAY; 2]),
        RateBasis::AttemptedCompute([Some(quantity(1)); 2]),
        RateBasis::AttemptedCompute([Some(quantity(1)), Some(quantity(2))]),
    ];
    let contrasts: [_; 4] = std::array::from_fn(|i| Contrast::Rate {
        network: 0,
        control: i + 1,
        basis: bases[i],
    });
    let plan = uncertainty::Plan {
        assignment: blind.assignment,
        packs: std::slice::from_ref(blind.unused_final_pack),
        comparisons: &comparisons,
        contrasts: &contrasts,
        primary: 0,
        bootstrap: blind.bootstrap,
    };
    uncertainty::with_report(
        &plan,
        &uncertainty::Input {
            pairs: &pairs,
            run_complete: true,
        },
        &mut uncertainty::Work::new(SLACK, SLACK),
        &host(SLACK as u64, ONE),
        ONE,
        |report| report.scratch_bytes as u64,
    )
    .unwrap()
}

fn run(
    evidence: &Evidence<'_, '_>,
    work: &mut Work,
    host: &HostBudget,
    workers: NonZeroUsize,
) -> Result<Decision, Error> {
    decide(
        Evidence {
            learning: learning::Evidence {
                validity: evidence.learning.validity,
                landings: evidence.learning.landings,
                blind: evidence.learning.blind,
            },
            ..*evidence
        },
        &ParameterTable::default(),
        &mut Budget::new(0, 0, SLACK),
        work,
        host,
        workers,
    )
}

fn judge(evidence: &Evidence<'_, '_>) -> Decision {
    run(evidence, &mut work(), &host(SLACK as u64, ONE), ONE).unwrap()
}

fn work() -> Work {
    Work {
        learning: learning::Work {
            landing_steps: SLACK,
            clusters: uncertainty::Work::new(SLACK, SLACK),
        },
        rates: uncertainty::Work::new(SLACK, SLACK),
    }
}

fn host(bytes: u64, parallelism: NonZeroUsize) -> HostBudget {
    HostBudget::new(move || {
        Ok(Capacity {
            parallelism,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

fn request(bytes: u64) -> Request {
    Request {
        fixed_bytes: bytes,
        workers: ONE,
        setup_bytes: 0,
        max_buffers: 0,
        bytes_per_buffer: 0,
    }
}

#[derive(Clone, Copy)]
struct Study {
    midpoint_gain: i64,
    final_gain: i64,
    stationary_matched: bool,
    spread_reference: bool,
    sparse_kind: bool,
    panels: usize,
    projects: usize,
}

impl Default for Study {
    fn default() -> Self {
        Self {
            midpoint_gain: 50,
            final_gain: 80,
            stationary_matched: false,
            spread_reference: false,
            sparse_kind: false,
            panels: 4,
            projects: 21,
        }
    }
}

fn with_evidence<T>(study: Study, evaluate: impl FnOnce(Evidence<'_, 'static>) -> T) -> T {
    let rows: Vec<Vec<FrozenRow>> = (0..study.panels)
        .map(|p| {
            QUOTAS
                .into_iter()
                .enumerate()
                .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind, quota, ordinal)))
                .enumerate()
                .map(|(index, (kind, quota, ordinal))| FrozenRow {
                    kind: kind as u8,
                    ordinal,
                    family: id(1_000 + p * DRAW_ROWS + index),
                    project: id(if study.sparse_kind && kind == 6 {
                        0
                    } else {
                        (p * quota as usize + ordinal as usize) % study.projects
                    }),
                })
                .collect()
        })
        .collect();
    let panels: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(p, rows)| FrozenPanel {
            id: id(100 + p),
            draw: id(200 + p),
            rows,
        })
        .collect();
    let pack = FrozenPack {
        id: id(300),
        additional_panels: study.panels - 4,
        panels: &panels,
    };

    with_columns(study, &pack, [None; 6], 0, |pairs| {
        let control = |index: usize, amount: u128| {
            let [elapsed, compute] = [pairs[index].unwrap(), pairs[index + 1].unwrap()];
            Some(Control {
                arm: elapsed.arm,
                origin: elapsed.endpoints[0],
                competence: APPROVED,
                elapsed: Some(Cut {
                    endpoint: elapsed.endpoints[1],
                    pairs: Some(elapsed),
                    amount: DAY,
                }),
                compute: Some(Cut {
                    endpoint: compute.endpoints[1],
                    pairs: Some(compute),
                    amount: Some(quantity(amount)),
                }),
            })
        };
        evaluate(Evidence {
            learning: learning::Evidence {
                validity: validity(),
                landings: Some(&LANDINGS),
                blind: Some(learning::Blind {
                    arm: ARMS[0],
                    pins: PINS,
                    unused_final_pack: &pack,
                    assignment: id(999),
                    bootstrap: BOOTSTRAP,
                    pairs: [pairs[0], pairs[1]],
                    run_complete: true,
                }),
            },
            matched: control(2, 1),
            reference: control(4, 2),
            network_elapsed_ns: Some(DAY),
            network_compute: Some(quantity(1)),
            cost_records_complete: true,
            training_only: TrainingRates::default(),
        })
    })
}

fn with_columns<T>(
    study: Study,
    pack: &FrozenPack<'_>,
    checked: Pairs<'_>,
    column: usize,
    evaluate: impl FnOnce(Pairs<'_>) -> T,
) -> T {
    if column == checked.len() {
        return evaluate(checked);
    }
    let arm = ARMS[column / 2];
    let endpoints = match column {
        0 | 1 => [PINS[0].endpoint, PINS[column + 1].endpoint],
        2 | 3 if study.stationary_matched => [
            endpoint(4),
            Endpoint {
                model: endpoint(4).model,
                ..endpoint(column as u8 + 3)
            },
        ],
        2 | 3 => [endpoint(4), endpoint(column as u8 + 3)],
        4 | 5 => [endpoint(7), endpoint(column as u8 + 4)],
        _ => unreachable!(),
    };
    let frozen = FrozenComparison {
        arm,
        endpoints,
        packs: std::slice::from_ref(pack),
    };
    let mut observations = pack.panels.iter().flat_map(|panel| {
        panel.rows.iter().flat_map(move |row| {
            [0, 1].map(|i| Observation {
                key: RowKey {
                    pack: pack.id,
                    panel: panel.id,
                    draw: panel.draw,
                    kind: row.kind,
                    ordinal: row.ordinal,
                    family: row.family,
                },
                project: row.project,
                arm,
                endpoint: endpoints[i],
                score: score(study, column, row, i),
            })
        })
    });
    with_pairs(
        &frozen,
        &mut Budget::new(SLACK, SLACK, SLACK),
        || Ok(observations.next()),
        |pair, _| {
            let next = std::array::from_fn(|i| if i == column { Some(pair) } else { checked[i] });
            Ok(with_columns(study, pack, next, column + 1, evaluate))
        },
    )
    .unwrap()
}

fn score(study: Study, column: usize, row: &FrozenRow, end: usize) -> Score<Behavior<'static>> {
    let project = i64::from(row.project[0]);
    let weight = 1 + project % 3;
    let gain = match column {
        0 => study.midpoint_gain * weight,
        1 => study.final_gain * weight,
        2 | 3 if study.stationary_matched => 0,
        4 if study.spread_reference => 100 * weight + project % 3 - 1,
        5 => 200 * weight,
        _ => 100 * weight,
    } * end as i64;
    let unit = F / 4096;
    if row.kind < 7 {
        return Score::Loss {
            targets: 128,
            sum: (1024 - gain) as u64 * unit * 128,
        };
    }
    let result = if row.kind < 17 {
        BehaviorResult::Graded {
            value: (1024 + gain) as u64 * unit,
            checks: match row.kind {
                9 | 15 => &[F],
                16 => &[F, F],
                _ => &[],
            },
        }
    } else {
        BehaviorResult::Generation {
            success: F,
            history: match row.kind {
                19 => &[1, OBSERVATION],
                20 => &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION],
                _ => &[1, END_OF_TEXT],
            },
            permission: matches!(row.kind, 19 | 20 | 23).then_some(Permission::NoError),
        }
    };
    Score::Behavior(Behavior {
        result,
        layers: &[],
    })
}

fn id(value: usize) -> Hash {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&(value as u64).to_le_bytes());
    id
}

const fn endpoint(id: u8) -> Endpoint {
    Endpoint {
        checkpoint: [id; 32],
        model: [id + 30; 32],
    }
}

const fn pin(id: u8, height: u64) -> PinnedEndpoint {
    PinnedEndpoint {
        endpoint: endpoint(id),
        height,
        checked_tip: if height == 0 { 0 } else { height + 24 },
    }
}

const fn landing(id: u8, height: u64) -> learning::Landing {
    learning::Landing {
        block: [id; 32],
        height,
        checked_descendants: Some(24),
        quality: Some(learning::Quality {
            delta: 1,
            quality_pass: true,
            guards_pass: true,
        }),
    }
}

const fn quantity(numerator: u128) -> Quantity {
    Quantity {
        numerator,
        denominator: 1,
    }
}

fn validity() -> decision::Decision {
    decision::Decision {
        counts: decision::Counts {
            aggregate: decision::Funnel {
                scheduled: 84,
                complete: 60,
                eligible_timely: 20,
                processed_in_budget: 19,
            },
            scripted: decision::Funnel {
                complete: 12,
                ..Default::default()
            },
            outside: decision::Funnel {
                complete: 48,
                ..Default::default()
            },
        },
        incidents: decision::Incidents::default(),
        coverage: Some(decision::Coverage::default()),
        custody: Some(decision::Custody::default()),
    }
}
