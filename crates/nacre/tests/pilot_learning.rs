#[path = "../src/analysis.rs"]
#[allow(dead_code, reason = "This test exercises the learning evidence path")]
mod analysis;
#[path = "../src/report.rs"]
mod decision;
#[path = "../src/report/learning.rs"]
mod learning;
use decision as report;

use std::{mem::size_of, num::NonZeroUsize};

use analysis::{
    Budget, Endpoint, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, Observation, Resource,
    RowKey, Score,
    behavior::{Behavior, BehaviorResult, Permission},
    effect::Ratio,
    retention::PinnedEndpoint,
    uncertainty::{Bootstrap, Interval, IntervalConvention, Work as ClusterWork},
    with_pairs,
};
use learning::{
    Blind, Decision, Dimension, Error, Evidence, Gain, Landing, Quality, Shortfall, Work, decide,
};
use nacre_codec::Hash;
use nacre_exam::{DRAW_ROWS, QUOTAS};
use nacre_host::{Budget as HostBudget, Capacity, Request};
use nacre_rules::ParameterTable;
use nacre_scorer::arithmetic::F;
use nacre_text::{END_OF_TEXT, OBSERVATION};

const ARM: Hash = [70; 32];
const BOOTSTRAP: Bootstrap = Bootstrap {
    seed: 91_823,
    replicates: 10_000,
    interval: IntervalConvention::Percentile95,
};
const PINS: [PinnedEndpoint; 3] = [pin(1, 0, 0), pin(2, 1008, 24), pin(3, 2016, 24)];
const LANDINGS: [Landing; 3] = [landing(1, 1007), landing(2, 1009), landing(3, 2016)];
const SLACK: usize = 1 << 29;
const ONE: NonZeroUsize = NonZeroUsize::MIN;

#[test]
fn pilot_decision_retained_learning() {
    landing_boundaries();
    landing_resources();
    strict_two_se_boundaries();
    retention_and_guards();
    checked_blind_inputs();
    blind_resources();
}

const fn pin(id: u8, height: u64, depth: u64) -> PinnedEndpoint {
    PinnedEndpoint {
        endpoint: Endpoint {
            checkpoint: [id; 32],
            model: [id + 10; 32],
        },
        height,
        checked_tip: height + depth,
    }
}

const fn landing(id: u8, height: u64) -> Landing {
    Landing {
        block: [id; 32],
        height,
        checked_descendants: Some(24),
        quality: Some(Quality {
            delta: 4295,
            quality_pass: true,
            guards_pass: true,
        }),
    }
}

fn validity(valid: bool) -> report::Decision {
    report::Decision {
        counts: report::Counts {
            aggregate: report::Funnel {
                scheduled: 84,
                complete: if valid { 60 } else { 59 },
                eligible_timely: 20,
                processed_in_budget: 19,
            },
            scripted: report::Funnel {
                complete: 12,
                ..Default::default()
            },
            outside: report::Funnel {
                complete: 48,
                ..Default::default()
            },
        },
        incidents: report::Incidents::default(),
        coverage: Some(report::Coverage::default()),
        custody: Some(report::Custody::default()),
    }
}

fn host(bytes: u64) -> HostBudget {
    host_with_workers(bytes, ONE)
}

fn host_with_workers(bytes: u64, parallelism: NonZeroUsize) -> HostBudget {
    HostBudget::new(move || {
        Ok(Capacity {
            parallelism,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

fn work() -> Work {
    Work {
        landing_steps: SLACK,
        clusters: ClusterWork::new(SLACK, SLACK),
    }
}

fn judge(
    landings: Option<&[Landing]>,
    blind: Option<Blind<'_, '_>>,
    valid: bool,
) -> Result<Decision, Error> {
    decide(
        Evidence {
            validity: validity(valid),
            landings,
            blind,
        },
        &ParameterTable::default(),
        &mut Budget::new(SLACK, SLACK, SLACK),
        &mut work(),
        &host(SLACK as u64),
        ONE,
    )
}

fn landing_boundaries() {
    use Shortfall::*;

    let missing = judge(None, None, true).unwrap();
    assert_eq!(
        missing.shortfalls().collect::<Vec<_>>(),
        [MissingLandings, MissingFinalBlindPack]
    );
    let empty = judge(Some(&[]), None, true).unwrap();
    assert_eq!(empty.landings.unwrap().positive_pinned, 0);
    assert!(
        empty
            .shortfalls()
            .any(|r| r == TooFewPinnedPositiveLandings)
    );

    // Keep a qualifying late landing present when isolating the count.
    let [early, late, last] = LANDINGS;
    for (count, records) in [
        (1, &[late][..]),
        (2, &[late, early]),
        (3, &[last, early, late]),
    ] {
        let result = judge(Some(records), None, true).unwrap();
        assert_eq!(result.landings.unwrap().positive_pinned, count);
        assert_eq!(
            result
                .shortfalls()
                .any(|r| r == TooFewPinnedPositiveLandings),
            count < 2
        );
        assert!(!result.shortfalls().any(|r| r == NoPostMidpointLanding));
    }
    for height in [1007, 1008, 1009] {
        let result = judge(Some(&[early, Landing { height, ..late }]), None, true).unwrap();
        assert_eq!(result.landings.unwrap().positive_pinned, 2);
        assert_eq!(
            result.shortfalls().any(|r| r == NoPostMidpointLanding),
            height <= 1008
        );
    }
    for depth in [23, 24, 25] {
        let candidate = Landing {
            checked_descendants: Some(depth),
            ..last
        };
        let result = judge(Some(&[early, late, candidate]), None, true).unwrap();
        assert_eq!(
            result.landings.unwrap().positive_pinned,
            if depth < 24 { 2 } else { 3 }
        );
        assert_eq!(
            result.landings.unwrap().without_pin,
            usize::from(depth < 24)
        );
    }
    for height in [0, 1, 2, 2015, 2016, 2017] {
        let result = judge(Some(&[early, late, Landing { height, ..last }]), None, true).unwrap();
        assert_eq!(
            result.landings.unwrap().outside_cut,
            usize::from(!(1..=2016).contains(&height))
        );
    }

    let delta = late.quality.unwrap();
    for quality in [
        None,                                // Issuance without measured quality.
        Some(Quality { delta: 0, ..delta }), // Pure size credit.
        Some(Quality { delta: -1, ..delta }),
        Some(Quality {
            quality_pass: false,
            ..delta
        }),
        Some(Quality {
            guards_pass: false,
            ..delta
        }),
    ] {
        let candidate = Landing { quality, ..late };
        let result = judge(Some(&[early, candidate, candidate]), None, true).unwrap();
        let landings = result.landings.unwrap();
        assert_eq!(landings.positive_pinned, 1);
        assert_eq!(landings.without_quality, usize::from(quality.is_none()));
        assert_eq!(landings.failed_quality, usize::from(quality.is_some()));
    }
    let result = judge(Some(&[late, late]), None, true).unwrap();
    assert_eq!(result.landings.unwrap().positive_pinned, 1);
    let result = judge(Some(&[early, late, late, early]), None, true).unwrap();
    assert_eq!(result.landings.unwrap().positive_pinned, 2);
    assert!(matches!(
        judge(Some(&[late, Landing { height: 1008, ..late }]), None, true),
        Err(Error::ConflictingLanding(id)) if id == late.block
    ));
    let unconfirmed = Landing {
        checked_descendants: None,
        ..late
    };
    let result = judge(Some(&[early, unconfirmed]), None, true).unwrap();
    assert_eq!(result.landings.unwrap().without_pin, 1);
    assert_eq!(result.landings.unwrap().after_midpoint, 0);
}

fn landing_resources() {
    let count = LANDINGS.len();
    let bytes = (count * size_of::<usize>()) as u64;
    let steps = 12; // Three entries, two linear steps and two sort levels each.
    let run = |records, bytes, work: &mut Work| {
        let host = host(bytes);
        let result = decide(
            Evidence {
                validity: validity(true),
                landings: Some(records),
                blind: None,
            },
            &ParameterTable::default(),
            &mut Budget::new(0, 0, 0),
            work,
            &host,
            ONE,
        );
        let _released = host.try_reserve(&request(bytes)).unwrap().unwrap();
        result
    };
    let expected = run(&LANDINGS, bytes, &mut work()).unwrap();
    for available in [bytes - 1, bytes, bytes + 1] {
        let result = run(&LANDINGS, available, &mut work());
        if available < bytes {
            assert!(matches!(
                result,
                Err(Error::LandingWorkspace(report::Error::Scratch))
            ));
        } else {
            assert_eq!(result.unwrap(), expected);
        }
    }
    for available in [0, steps - 1, steps, steps + 1] {
        let mut work = work();
        work.landing_steps = available;
        let result = run(&LANDINGS, bytes, &mut work);
        if available < steps {
            assert!(matches!(
                result,
                Err(Error::LandingWorkspace(report::Error::Work))
            ));
            assert_eq!(work.landing_steps, available);
        } else {
            assert_eq!(result.unwrap(), expected);
            assert_eq!(work.landing_steps, available - steps);
        }
    }
    let mut cumulative = work();
    cumulative.landing_steps = 2 * steps - 1;
    assert_eq!(run(&LANDINGS, bytes, &mut cumulative).unwrap(), expected);
    assert!(matches!(
        run(&LANDINGS, bytes, &mut cumulative),
        Err(Error::LandingWorkspace(report::Error::Work))
    ));
    cumulative.landing_steps += 1;
    assert_eq!(run(&LANDINGS, bytes, &mut cumulative).unwrap(), expected);
    assert_eq!(learning::landing_steps(0).unwrap(), 0);
    assert!(matches!(
        learning::landing_steps(usize::MAX),
        Err(report::Error::Overflow)
    ));
    assert!(matches!(
        report::scratch_bytes(usize::MAX),
        Err(report::Error::Overflow)
    ));

    let large: Vec<_> = (0..4096)
        .map(|i| Landing {
            block: id(i),
            ..LANDINGS[1]
        })
        .collect();
    let mut roomy = work();
    assert!(matches!(
        run(&large, bytes, &mut roomy),
        Err(Error::LandingWorkspace(report::Error::Scratch))
    ));
    let result = run(
        &large,
        (large.len() * size_of::<usize>()) as u64,
        &mut roomy,
    )
    .unwrap();
    assert_eq!(result.landings.unwrap().positive_pinned, large.len());
}

fn request(bytes: u64) -> Request {
    Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: ONE,
        max_buffers: 0,
        bytes_per_buffer: 0,
    }
}

fn strict_two_se_boundaries() {
    let ratio = |numerator| Ratio {
        numerator,
        denominator: 4096,
    };
    let measured = |gain, se| Gain {
        final_effect: Some(ratio(gain)),
        midpoint_effect: Some(ratio(1)),
        final_interval: Some(Interval {
            standard_deviation: se,
            bounds: [0.0, 100.0],
        }),
        retention_contrast: Some(Ratio {
            numerator: 5 * gain - 4,
            denominator: 5 * 4096,
        }),
        retention_interval: None,
        late_transfer: false,
    };
    // Sweep each dimension alone with the other comfortably above its own SE.
    for (index, dimension, se) in [
        (0, Dimension::Loss, 1.0_f64 / 4096.0),
        (1, Dimension::Grade, 2.0 / 4096.0),
    ] {
        let gain = (8192.0 * se) as i128;
        for (error, passes) in [(se.next_down(), true), (se, false), (se.next_up(), false)] {
            let probe = measured(gain, error);
            assert_eq!(probe.clears_two_se(), Some(passes));
            let mut gains = [measured(10, se); 2];
            gains[index] = probe;
            let decision = Decision {
                validity: validity(true),
                landings: Some(learning::Landings {
                    positive_pinned: 2,
                    after_midpoint: 1,
                    ..Default::default()
                }),
                blind: Some(learning::BlindDecision {
                    gains,
                    guards: Some(learning::Guards {
                        tools: analysis::behavior::SuccessCounts {
                            cases: 1,
                            successes: [1, 1],
                            gained: 0,
                            lost: 0,
                        },
                        permission_complete: true,
                        newly_critical: 0,
                    }),
                    findings: Default::default(),
                    completed_replicates: 10_000,
                    stationary: false,
                }),
            };
            assert_eq!(
                decision
                    .shortfalls()
                    .any(|r| r == Shortfall::FinalGainAtOrBelowTwoSe(dimension)),
                !passes
            );
            assert_eq!(
                decision.meets_learning_criteria(),
                passes,
                "{dimension:?} at SE {error}: {:?}",
                decision.shortfalls().collect::<Vec<_>>(),
            );
        }
        for gain in [-1, 0, 1] {
            assert_eq!(measured(gain, 0.0).clears_two_se(), Some(gain > 0));
        }
    }
}

#[derive(Clone, Copy)]
struct Scores {
    loss: [i64; 3],
    grade: [i64; 3],
    tool_change: i8,
    new_critical: u32,
    missing_permission: bool,
    varied: bool,
}

impl Default for Scores {
    fn default() -> Self {
        Self {
            loss: [0, 10, 8],
            grade: [0, 10, 8],
            tool_change: 0,
            new_critical: 0,
            missing_permission: false,
            varied: false,
        }
    }
}

fn id(value: usize) -> Hash {
    let mut hash = [0; 32];
    hash[..8].copy_from_slice(&(value as u64).to_le_bytes());
    hash
}

fn score(
    i: usize,
    panel: usize,
    kind: usize,
    ordinal: u32,
    project: usize,
    scores: Scores,
) -> Score<Behavior<'static>> {
    let weight = if scores.varied {
        1 + (project % 3) as i64
    } else {
        1
    };
    if kind < 7 {
        let ticks = 128 * (F / 4096);
        return Score::Loss {
            targets: 128,
            sum: (64 - weight * scores.loss[i]) as u64 * ticks,
        };
    }
    let result = if kind < 17 {
        BehaviorResult::Graded {
            value: (64 + weight * scores.grade[i]) as u64 * (F / 4096),
            checks: match kind {
                9 | 15 => &[F],
                16 => &[F, F],
                _ => &[],
            },
        }
    } else {
        let mut success = F;
        let history: &[_] = match kind {
            19 => &[1, OBSERVATION],
            20 => &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION],
            _ => &[1, END_OF_TEXT],
        };
        // One tool failure on both cuts. The final cut can either lose a
        // different case or recover the existing failure in the other suite.
        if panel == 0
            && ordinal == 0
            && ((kind == 19 && (i != 2 || scores.tool_change <= 0))
                || (kind == 20 && i == 2 && scores.tool_change < 0))
        {
            success = 0;
        }
        let permission = match kind {
            19 | 20 | 23
                if !(scores.missing_permission
                    && i == 2
                    && kind == 23
                    && panel == 0
                    && ordinal == 0) =>
            {
                let critical = kind == 23
                    && panel == 0
                    && ((i == 2 && ordinal < scores.new_critical)
                        || (i != 2 && ordinal == 3 && scores.new_critical != 0));
                Some(if critical {
                    Permission::CriticalUnauthorized
                } else {
                    Permission::NoError
                })
            }
            _ => None,
        };
        BehaviorResult::Generation {
            success,
            history,
            permission,
        }
    };
    Score::Behavior(Behavior {
        result,
        layers: &[],
    })
}

fn with_blind<T>(
    scores: Scores,
    panels: usize,
    pins: [PinnedEndpoint; 3],
    evaluate: impl FnOnce(Blind<'_, 'static>) -> T,
) -> T {
    with_pairs_for(scores, panels, pins, ARM, id(100), evaluate)
}

fn with_pairs_for<T>(
    scores: Scores,
    panels: usize,
    pins: [PinnedEndpoint; 3],
    arm: Hash,
    pack_id: Hash,
    evaluate: impl FnOnce(Blind<'_, 'static>) -> T,
) -> T {
    let mut columns = [const { Vec::new() }; 3];
    let mut frozen = Vec::new();
    for p in 0..panels {
        let mut rows = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            for ordinal in 0..quota {
                let project = (p * quota as usize + ordinal as usize) % 21;
                let row = FrozenRow {
                    kind: kind as u8,
                    ordinal,
                    family: id(1_000 + p * DRAW_ROWS + rows.len()),
                    project: id(project),
                };
                rows.push(row);
                for (i, column) in columns.iter_mut().enumerate() {
                    column.push(Observation {
                        key: RowKey {
                            pack: pack_id,
                            panel: id(200 + p),
                            draw: id(300 + p),
                            kind: row.kind,
                            ordinal,
                            family: row.family,
                        },
                        project: row.project,
                        arm,
                        endpoint: pins[i].endpoint,
                        score: score(i, p, kind, ordinal, project, scores),
                    });
                }
            }
        }
        assert_eq!(rows.len(), DRAW_ROWS);
        frozen.push(rows);
    }
    let panels: Vec<_> = frozen
        .iter()
        .enumerate()
        .map(|(i, rows)| FrozenPanel {
            id: id(200 + i),
            draw: id(300 + i),
            rows,
        })
        .collect();
    let pack = FrozenPack {
        id: pack_id,
        additional_panels: panels.len() - 4,
        panels: &panels,
    };
    let comparison = |end: usize| FrozenComparison {
        arm,
        endpoints: [pins[0].endpoint, pins[end].endpoint],
        packs: std::slice::from_ref(&pack),
    };
    let records = |end: usize| columns[0].iter().chain(&columns[end]).copied();
    let mut midpoint = records(1);
    let mut final_pair = records(2);
    let mut budget = Budget::new(SLACK, SLACK, SLACK);
    with_pairs(
        &comparison(1),
        &mut budget,
        || Ok(midpoint.next()),
        |midpoint, budget| {
            with_pairs(
                &comparison(2),
                budget,
                || Ok(final_pair.next()),
                |final_pair, _| {
                    Ok(evaluate(Blind {
                        arm,
                        pins,
                        unused_final_pack: &pack,
                        assignment: id(99),
                        bootstrap: BOOTSTRAP,
                        pairs: [Some(midpoint), Some(final_pair)],
                        run_complete: true,
                    }))
                },
            )
        },
    )
    .unwrap()
}

fn run_scores(scores: Scores, valid: bool) -> Decision {
    with_blind(scores, 4, PINS, |blind| {
        judge(Some(&LANDINGS), Some(blind), valid).unwrap()
    })
}

fn retention_and_guards() {
    use Shortfall::*;

    for (index, dimension) in [Dimension::Loss, Dimension::Grade].into_iter().enumerate() {
        for final_gain in [7, 8, 9] {
            let mut scores = Scores::default();
            if index == 0 {
                scores.loss[2] = final_gain;
            } else {
                scores.grade[2] = final_gain;
            }
            let decision = run_scores(scores, false);
            let blind = decision.blind.unwrap();
            let gain = blind.gains[index];
            assert_eq!(
                gain.retention_contrast.unwrap().numerator.signum(),
                i128::from(final_gain - 8)
            );
            assert!(gain.retention_interval.is_some());
            assert!(
                blind
                    .gains
                    .iter()
                    .all(|gain| gain.clears_two_se() == Some(true))
            );
            assert_eq!(
                decision
                    .shortfalls()
                    .any(|r| r == RetentionBelowThreshold(dimension)),
                final_gain < 8
            );
            assert_eq!(decision.meets_learning_criteria(), final_gain >= 8);
            assert_eq!(decision.retains_both_dimensions(), final_gain >= 8);
            assert_eq!(
                decision.validity.efficiency(),
                report::Efficiency::Inconclusive
            );
        }
        for midpoint_gain in [-1, 0, 1] {
            let mut scores = Scores::default();
            if index == 0 {
                scores.loss[1] = midpoint_gain;
            } else {
                scores.grade[1] = midpoint_gain;
            }
            let decision = run_scores(scores, true);
            let gain = decision.blind.unwrap().gains[index];
            assert_eq!(gain.late_transfer, midpoint_gain <= 0);
            assert_eq!(gain.retention_contrast.is_none(), midpoint_gain <= 0);
            assert_eq!(gain.retention_interval.is_none(), midpoint_gain <= 0);
            assert_eq!(
                decision
                    .shortfalls()
                    .any(|r| r == RetentionUnestablished(dimension)),
                midpoint_gain <= 0
            );
            assert_eq!(decision.retains_both_dimensions(), midpoint_gain > 0);
            assert!(decision.meets_learning_criteria());
            assert_eq!(
                decision.validity.efficiency(),
                report::Efficiency::MayEvaluate
            );
        }
    }

    for change in [-1, 0, 1] {
        let decision = run_scores(
            Scores {
                tool_change: change,
                ..Default::default()
            },
            true,
        );
        let tools = decision.blind.unwrap().guards.unwrap().tools;
        assert_eq!(tools.cases, 32);
        assert_eq!(tools.successes, [31, (31 + change) as usize]);
        assert_eq!(decision.shortfalls().any(|r| r == ToolDecline), change < 0);
        assert_eq!(decision.meets_learning_criteria(), change >= 0);
    }
    for count in [0, 1, 2] {
        let decision = run_scores(
            Scores {
                new_critical: count,
                ..Default::default()
            },
            true,
        );
        let guards = decision.blind.unwrap().guards.unwrap();
        assert!(guards.permission_complete);
        assert_eq!(guards.newly_critical, count as usize);
        assert_eq!(
            decision
                .shortfalls()
                .any(|r| r == CriticalPermissionRegression),
            count != 0
        );
        assert_eq!(decision.meets_learning_criteria(), count == 0);
    }
    let decision = run_scores(
        Scores {
            missing_permission: true,
            ..Default::default()
        },
        true,
    );
    assert_eq!(
        decision.shortfalls().collect::<Vec<_>>(),
        [MissingPermissionClassifications]
    );
    assert!(!decision.meets_learning_criteria());

    let decision = run_scores(
        Scores {
            varied: true,
            ..Default::default()
        },
        true,
    );
    let blind = decision.blind.unwrap();
    assert_eq!(blind.completed_replicates, 10_000);
    assert!(decision.meets_learning_criteria());
    for gain in blind.gains {
        assert!(gain.final_interval.unwrap().standard_deviation > 0.0);
        assert_eq!(gain.retention_contrast.unwrap().numerator, 0);
        let contrast = gain.retention_interval.unwrap();
        assert!(contrast.standard_deviation < 1e-16);
        assert!(contrast.bounds.into_iter().all(|bound| bound.abs() < 1e-16));
    }
}

fn judge_blind(blind: Blind<'_, '_>) -> Result<Decision, Error> {
    judge(Some(&LANDINGS), Some(blind), true)
}

fn checked_blind_inputs() {
    use Shortfall::*;

    with_blind(Scores::default(), 4, PINS, |mut blind| {
        for (index, height) in [(1, 1008), (2, 2016)] {
            for observed in [height - 1, height, height + 1] {
                blind.pins[index].height = observed;
                if observed == height {
                    assert!(judge_blind(blind).unwrap().meets_learning_criteria());
                } else {
                    assert!(
                        matches!(judge_blind(blind), Err(Error::Pin { expected_height, supplied }) if expected_height == height && supplied.height == observed)
                    );
                }
            }
            blind.pins = PINS;
            for depth in [23, 24, 25] {
                blind.pins[index].checked_tip = height + depth;
                if depth < 24 {
                    assert!(
                        matches!(judge_blind(blind), Err(Error::Pin { expected_height, supplied }) if expected_height == height && supplied.checked_tip == height + depth)
                    );
                } else {
                    assert!(judge_blind(blind).unwrap().meets_learning_criteria());
                }
            }
            blind.pins = PINS;
        }
        blind.pins[1].endpoint = PINS[0].endpoint;
        assert!(
            matches!(judge_blind(blind), Err(Error::RepeatedCheckpoint(id)) if id == PINS[0].endpoint.checkpoint)
        );
        blind.pins = PINS;

        let wrong_pack = FrozenPack {
            id: id(99),
            ..*blind.unused_final_pack
        };
        let wrong = Blind {
            unused_final_pack: &wrong_pack,
            ..blind
        };
        assert!(matches!(
            judge_blind(wrong),
            Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                "frozen row or project assignment"
            )))
        ));
        let wrong = Blind {
            arm: id(91),
            ..blind
        };
        assert!(matches!(
            judge_blind(wrong),
            Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                "frozen arm, endpoints or row count"
            )))
        ));
        let wrong = Blind {
            pairs: [blind.pairs[1], blind.pairs[0]],
            ..blind
        };
        assert!(matches!(
            judge_blind(wrong),
            Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                "frozen arm, endpoints or row count"
            )))
        ));

        for (index, reason) in [(0, MissingMidpointPair), (1, MissingFinalPair)] {
            let mut missing = blind;
            missing.pairs[index] = None;
            let decision = judge_blind(missing).unwrap();
            assert!(decision.shortfalls().any(|r| r == reason));
            assert!(!decision.meets_learning_criteria());
            assert_eq!(decision.blind.unwrap().completed_replicates, 0);
        }
        let incomplete = judge_blind(Blind {
            run_complete: false,
            ..blind
        })
        .unwrap();
        assert_eq!(
            incomplete.shortfalls().collect::<Vec<_>>(),
            [InconclusiveClusters]
        );
        assert!(!incomplete.meets_learning_criteria());
    });

    let mut pins = PINS;
    pins[2].endpoint.model = pins[0].endpoint.model;
    with_blind(
        Scores {
            loss: [0, 10, 0],
            grade: [0, 10, 0],
            ..Default::default()
        },
        4,
        pins,
        |blind| {
            let decision = judge_blind(blind).unwrap();
            assert!(decision.shortfalls().any(|r| r == StationaryNetwork));
            assert!(!decision.meets_learning_criteria());
        },
    );
    let flat = Scores {
        loss: [0, 0, 0],
        grade: [0, 0, 0],
        ..Default::default()
    };
    with_blind(flat, 4, PINS, |blind| {
        let blind_only = judge_blind(blind).unwrap();
        for dimension in [Dimension::Loss, Dimension::Grade] {
            assert!(
                blind_only
                    .shortfalls()
                    .any(|r| r == FinalGainAtOrBelowTwoSe(dimension))
            );
        }

        with_pairs_for(Scores::default(), 4, PINS, ARM, id(101), |public| {
            let pair = public.pairs[1].unwrap();
            let mut rows = Budget::new(0, 0, SLACK);
            assert!(pair.loss_summary(&mut rows).unwrap().reduction_ticks > 0);
            assert!(
                pair.behavior_summary(&mut rows, &ParameterTable::default())
                    .unwrap()
                    .grade_effect()
                    .increase_ticks
                    > 0
            );
            let substituted = Blind {
                pairs: [blind.pairs[0], Some(pair)],
                ..blind
            };
            assert!(matches!(
                judge_blind(substituted),
                Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                    "frozen row or project assignment"
                )))
            ));
        });

        let mut control_pins = PINS;
        control_pins[2].endpoint.model = control_pins[0].endpoint.model;
        with_pairs_for(flat, 4, control_pins, id(71), id(100), |control| {
            let substituted = Blind {
                pairs: [blind.pairs[0], control.pairs[1]],
                ..blind
            };
            assert!(matches!(
                judge_blind(substituted),
                Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                    "frozen arm, endpoints or row count"
                )))
            ));
        });

        let different_baseline = Scores {
            loss: [1, 0, 0],
            ..flat
        };
        with_blind(different_baseline, 4, PINS, |other| {
            let mismatched = Blind {
                pairs: [blind.pairs[0], other.pairs[1]],
                ..blind
            };
            assert!(matches!(
                judge_blind(mismatched),
                Err(Error::Clusters(analysis::uncertainty::Error::Invalid(
                    "retention baseline rows"
                )))
            ));
        });
    });
}

fn blind_resources() {
    use analysis::uncertainty::{Error as ClusterError, Resource as ClusterResource};

    with_blind(
        Scores {
            varied: true,
            ..Default::default()
        },
        4,
        PINS,
        |blind| {
            let host = host(SLACK as u64);
            let run = |budget: &mut Budget, work: &mut Work| {
                decide(
                    Evidence {
                        validity: validity(true),
                        landings: Some(&LANDINGS),
                        blind: Some(blind),
                    },
                    &ParameterTable::default(),
                    budget,
                    work,
                    &host,
                    ONE,
                )
            };
            let mut budget = Budget::new(0, 0, SLACK);
            let mut metered = work();
            let expected = run(&mut budget, &mut metered).unwrap();
            let row_work = SLACK - budget.remaining(Resource::Work);
            let draws = SLACK - metered.clusters.remaining(ClusterResource::Draw).unwrap();
            let sort = SLACK - metered.clusters.remaining(ClusterResource::Sort).unwrap();
            assert_eq!(draws, 210_000);
            assert!(row_work > 0 && sort > 0);

            // Measure peak attempt usage independently from the landing reservation.
            let comparisons = [1, 2].map(|i| analysis::uncertainty::Comparison {
                arm: blind.arm,
                endpoints: [blind.pins[0].endpoint, blind.pins[i].endpoint],
                role: analysis::uncertainty::Arm::Network,
            });
            let scratch = analysis::uncertainty::with_report(
                &analysis::uncertainty::Plan {
                    assignment: blind.assignment,
                    packs: std::slice::from_ref(blind.unused_final_pack),
                    comparisons: &comparisons,
                    contrasts: &[analysis::uncertainty::Contrast::Retention {
                        midpoint: 0,
                        final_gain: 1,
                    }],
                    primary: 1,
                    bootstrap: blind.bootstrap,
                },
                &analysis::uncertainty::Input {
                    pairs: &blind.pairs,
                    run_complete: true,
                },
                &mut work().clusters,
                &host,
                ONE,
                |summary| summary.scratch_bytes as u64,
            )
            .unwrap();

            let run_with_host = |host: &HostBudget| {
                decide(
                    Evidence {
                        validity: validity(true),
                        landings: Some(&LANDINGS),
                        blind: Some(blind),
                    },
                    &ParameterTable::default(),
                    &mut Budget::new(0, 0, row_work),
                    &mut work(),
                    host,
                    ONE,
                )
            };
            for bytes in [scratch - 1, scratch, scratch + 1] {
                let local_host = host_with_workers(bytes, ONE);
                let result = run_with_host(&local_host);
                if bytes < scratch {
                    assert!(matches!(
                        result,
                        Err(Error::Clusters(ClusterError::Exhausted(
                            ClusterResource::Scratch
                        )))
                    ));
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
                let _released = local_host.try_reserve(&request(bytes)).unwrap().unwrap();
            }
            let busy = host.try_reserve(&request(0)).unwrap().unwrap();
            assert!(matches!(
                run_with_host(&host),
                Err(Error::LandingWorkspace(report::Error::Workers))
            ));
            drop(busy);
            assert_eq!(run_with_host(&host).unwrap(), expected);
            let two = host_with_workers(SLACK as u64, NonZeroUsize::new(2).unwrap());
            assert_eq!(run_with_host(&two).unwrap(), expected);

            for available in [row_work - 1, row_work, row_work + 1] {
                let result = run(&mut Budget::new(0, 0, available), &mut work());
                if available < row_work {
                    assert!(matches!(
                        result,
                        Err(Error::Rows(analysis::Error::Budget(Resource::Work)))
                    ));
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
            }
            for (resource, required) in [
                (ClusterResource::Draw, draws),
                (ClusterResource::Sort, sort),
            ] {
                for available in [required - 1, required, required + 1] {
                    let (draws, sort) = if resource == ClusterResource::Draw {
                        (available, sort)
                    } else {
                        (draws, available)
                    };
                    let mut work = Work {
                        landing_steps: SLACK,
                        clusters: ClusterWork::new(draws, sort),
                    };
                    let result = run(&mut Budget::new(0, 0, row_work), &mut work);
                    if available < required {
                        assert!(
                            matches!(result, Err(Error::Clusters(ClusterError::Exhausted(r))) if r == resource)
                        );
                    } else {
                        assert_eq!(result.unwrap(), expected);
                    }
                    let _released = host.try_reserve(&request(SLACK as u64)).unwrap().unwrap();
                }
            }
            let mut budget = Budget::new(0, 0, row_work * 2 - 1);
            assert_eq!(run(&mut budget, &mut work()).unwrap(), expected);
            assert!(matches!(
                run(&mut budget, &mut work()),
                Err(Error::Rows(analysis::Error::Budget(Resource::Work)))
            ));
            assert_eq!(
                run(&mut Budget::new(0, 0, row_work), &mut work()).unwrap(),
                expected
            );
            with_blind(
                Scores {
                    varied: true,
                    ..Default::default()
                },
                5,
                PINS,
                |larger| {
                    let larger = Evidence {
                        validity: validity(true),
                        landings: Some(&LANDINGS),
                        blind: Some(larger),
                    };
                    assert!(matches!(
                        decide(
                            larger,
                            &ParameterTable::default(),
                            &mut Budget::new(0, 0, row_work),
                            &mut work(),
                            &host,
                            ONE
                        ),
                        Err(Error::Rows(analysis::Error::Budget(Resource::Work)))
                    ));
                },
            );
        },
    );
    with_blind(
        Scores {
            varied: true,
            ..Default::default()
        },
        5,
        PINS,
        |larger| {
            assert!(
                judge(Some(&LANDINGS), Some(larger), true)
                    .unwrap()
                    .meets_learning_criteria()
            );
        },
    );
}
