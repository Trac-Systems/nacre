#[path = "../src/analysis.rs"]
#[allow(dead_code, reason = "This test exercises joint evaluation sampling")]
mod analysis;

use std::num::NonZeroUsize;

use analysis::behavior::{Behavior, BehaviorResult};
use analysis::cost::Quantity;
use analysis::uncertainty::{
    Arm, Bootstrap, Comparison, Contrast, Coverage, Effects, Error, Estimate,
    EvaluationUncertainty, Findings, Input, Interval, IntervalConvention, Plan, RateBasis,
    Resource, Work, fixture_checks, with_report,
};
use analysis::{
    Budget, Endpoint, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, Observation,
    PairedRows, RowKey, Score, with_pairs,
};
use nacre_codec::Hash;
use nacre_exam::{DRAW_ROWS, QUOTAS};
use nacre_host::{Budget as HostBudget, Capacity, Request};
use nacre_scorer::arithmetic::F;

const GENESIS: Endpoint = endpoint(1);
const MIDPOINT: Endpoint = endpoint(2);
const FINAL: Endpoint = endpoint(3);
const BASELINE: Endpoint = endpoint(4);
const CONTROL: Endpoint = endpoint(5);
const DAY: u64 = 86_400_000_000_000;
const COMPARISONS: [Comparison; 3] = [
    Comparison {
        arm: [101; 32],
        endpoints: [GENESIS, MIDPOINT],
        role: Arm::Network,
    },
    Comparison {
        arm: [101; 32],
        endpoints: [GENESIS, FINAL],
        role: Arm::Network,
    },
    Comparison {
        arm: [102; 32],
        endpoints: [BASELINE, CONTROL],
        role: Arm::Control,
    },
];
const CONTRASTS: [Contrast; 3] = [
    Contrast::Retention {
        midpoint: 0,
        final_gain: 1,
    },
    Contrast::Rate {
        network: 1,
        control: 2,
        basis: RateBasis::ElapsedNs([2 * DAY, DAY]),
    },
    Contrast::Rate {
        network: 1,
        control: 2,
        basis: RateBasis::AttemptedCompute([
            Some(Quantity {
                numerator: 4,
                denominator: 1,
            }),
            Some(Quantity {
                numerator: 2,
                denominator: 1,
            }),
        ]),
    },
];
const BOOTSTRAP: Bootstrap = Bootstrap {
    seed: 91_823,
    replicates: 10_000,
    interval: IntervalConvention::Percentile95,
};
const BYTES: usize = 1 << 26;
const UNITS: usize = 1 << 29;

#[test]
fn pilot_decision_joint_clusters() {
    fixture_checks::multiplicities_and_replay();
    fixture_checks::numerical_boundaries();
    frozen_layout_boundaries();
    project_power_and_related_families();
    inconclusive_inputs();
    effects_and_budgets();
    exact_ties();
}

const fn endpoint(id: u8) -> Endpoint {
    Endpoint {
        checkpoint: [id; 32],
        model: [id + 20; 32],
    }
}

fn id(value: usize) -> Hash {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&(value as u64).to_be_bytes());
    id
}

fn rows(panels: usize, project: impl Fn(usize, usize) -> usize) -> Vec<Vec<FrozenRow>> {
    (0..panels)
        .map(|p| {
            QUOTAS
                .into_iter()
                .enumerate()
                .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind, quota, ordinal)))
                .enumerate()
                .map(|(index, (kind, quota, ordinal))| FrozenRow {
                    kind: kind as u8,
                    ordinal,
                    family: id(p * DRAW_ROWS + index + 10_000),
                    project: id(project(kind, p * quota as usize + ordinal as usize)),
                })
                .collect()
        })
        .collect()
}

fn with_frozen<T>(
    rows: &[Vec<FrozenRow>],
    additional_panels: usize,
    run: impl FnOnce(&[FrozenPack<'_>]) -> T,
) -> T {
    let panels = rows
        .iter()
        .enumerate()
        .map(|(i, rows)| FrozenPanel {
            id: id(100 + i),
            draw: id(200 + i),
            rows,
        })
        .collect::<Vec<_>>();
    run(&[FrozenPack {
        id: id(99),
        additional_panels,
        panels: &panels,
    }])
}

fn plan<'a>(packs: &'a [FrozenPack<'a>]) -> Plan<'a> {
    Plan {
        assignment: [104; 32],
        packs,
        comparisons: &COMPARISONS,
        contrasts: &CONTRASTS,
        primary: 1,
        bootstrap: BOOTSTRAP,
    }
}

fn gain_quanta(row: &FrozenRow) -> u64 {
    let project = u64::from_be_bytes(row.project[..8].try_into().unwrap());
    4 + project % 3 + u64::from(row.kind % 2)
}

fn score(row: &FrozenRow, endpoint: Endpoint, scale: u64) -> Score<Behavior<'static>> {
    let gain = gain_quanta(row)
        * match endpoint {
            GENESIS | BASELINE => 0,
            MIDPOINT | CONTROL => scale,
            FINAL => 2 * scale,
            _ => unreachable!(),
        };
    if row.kind < 7 {
        Score::Loss {
            targets: 128,
            sum: 128 * (F - gain * (F / 1024)),
        }
    } else {
        let result = if row.kind < 17 {
            let checks: &[_] = match row.kind {
                9 | 15 => &[F],
                16 => &[F, F],
                _ => &[],
            };
            BehaviorResult::Graded {
                value: F / 2 + gain * (F / 1024),
                checks,
            }
        } else {
            BehaviorResult::Generation {
                success: 0,
                history: &[nacre_text::END_OF_TEXT],
                permission: None,
            }
        };
        Score::Behavior(Behavior {
            result,
            layers: &[],
        })
    }
}

fn with_column<T>(
    packs: &[FrozenPack<'_>],
    comparison: Comparison,
    score: impl Fn(&FrozenRow, Endpoint) -> Score<Behavior<'static>> + Copy,
    evaluate: impl FnOnce(&PairedRows<Behavior<'static>>) -> T,
) -> T {
    let mut observations = packs.iter().flat_map(|pack| {
        pack.panels.iter().flat_map(move |panel| {
            panel.rows.iter().flat_map(move |row| {
                comparison.endpoints.map(|endpoint| Observation {
                    key: RowKey {
                        pack: pack.id,
                        panel: panel.id,
                        draw: panel.draw,
                        kind: row.kind,
                        ordinal: row.ordinal,
                        family: row.family,
                    },
                    project: row.project,
                    arm: comparison.arm,
                    endpoint,
                    score: score(row, endpoint),
                })
            })
        })
    });
    let frozen = FrozenComparison {
        arm: comparison.arm,
        endpoints: comparison.endpoints,
        packs,
    };
    with_pairs(
        &frozen,
        &mut Budget::new(UNITS, BYTES, UNITS),
        || Ok(observations.next()),
        |pairs, _| Ok(evaluate(pairs)),
    )
    .unwrap()
}

fn with_checked<T>(
    packs: &[FrozenPack<'_>],
    scale: u64,
    evaluate: impl FnOnce(Input<'_, 'static>) -> T,
) -> T {
    with_checked_scores(packs, |row, endpoint| score(row, endpoint, scale), evaluate)
}

fn with_checked_scores<T>(
    packs: &[FrozenPack<'_>],
    score: impl Fn(&FrozenRow, Endpoint) -> Score<Behavior<'static>> + Copy,
    evaluate: impl FnOnce(Input<'_, 'static>) -> T,
) -> T {
    with_column(packs, COMPARISONS[0], score, |midpoint| {
        with_column(packs, COMPARISONS[1], score, |final_gain| {
            with_column(packs, COMPARISONS[2], score, |control| {
                evaluate(Input {
                    pairs: &[Some(midpoint), Some(final_gain), Some(control)],
                    run_complete: true,
                })
            })
        })
    })
}

#[derive(Clone, Debug, PartialEq)]
struct Snapshot {
    coverage: Coverage,
    kinds: [Coverage; QUOTAS.len()],
    findings: Findings,
    projects: Vec<Hash>,
    estimates: Vec<Estimate>,
    leave_one_out: Vec<Option<Effects>>,
    completed: usize,
}

fn snapshot(report: EvaluationUncertainty<'_>) -> Snapshot {
    assert_eq!(report.assignment, [104; 32]);
    assert_eq!(report.bootstrap, BOOTSTRAP);
    Snapshot {
        coverage: report.coverage,
        kinds: report.kinds,
        findings: report.findings,
        projects: report.projects.to_vec(),
        estimates: report.estimates.to_vec(),
        leave_one_out: report.leave_one_out.to_vec(),
        completed: report.completed_replicates,
    }
}

fn workers(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).unwrap()
}

fn host(bytes: usize, slots: usize) -> HostBudget {
    HostBudget::new(move || {
        Ok(Capacity {
            parallelism: workers(slots),
            available_bytes: bytes as u64,
            byte_limit: bytes as u64,
        })
    })
}

fn generous(plan: &Plan<'_>, input: &Input<'_, '_>) -> Snapshot {
    with_report(
        plan,
        input,
        &mut Work::new(UNITS, UNITS),
        &host(BYTES, 1),
        workers(1),
        snapshot,
    )
    .unwrap()
}

fn exact_ties() {
    let frozen = rows(4, |_, i| i % 20);
    with_frozen(&frozen, 0, |packs| {
        let mut plan = plan(packs);
        let mut contrasts = CONTRASTS;
        contrasts[1] = Contrast::Rate {
            network: 1,
            control: 2,
            basis: RateBasis::ElapsedNs([7 * DAY; 2]),
        };
        contrasts[2] = Contrast::Rate {
            network: 1,
            control: 2,
            basis: RateBasis::AttemptedCompute([
                Some(Quantity {
                    numerator: 7,
                    denominator: 1,
                }),
                Some(Quantity {
                    numerator: 7,
                    denominator: 1,
                }),
            ]),
        };
        plan.contrasts = &contrasts;
        for tick in [-1, 0, 1] {
            let score_at_tie = |row: &FrozenRow, endpoint| {
                if row.kind >= 7 {
                    return score(row, endpoint, 0);
                }
                let base = (128 * F) as i64;
                let gain = match endpoint {
                    MIDPOINT if row.kind == 0 && row.ordinal == 0 => {
                        21 + if row.family == id(10_000) { tick } else { 0 }
                    }
                    MIDPOINT if row.kind == 1 && row.ordinal == 0 => -21,
                    FINAL => base * 4 / 1024 + tick,
                    CONTROL => base * 5 / 1024,
                    _ => 0,
                };
                Score::Loss {
                    targets: 128,
                    sum: (base - gain) as u64,
                }
            };
            with_checked_scores(packs, score_at_tie, |input| {
                let report = generous(&plan, &input);
                assert!(!report.findings.inconclusive() && !report.findings.underpowered());
                assert_eq!(
                    report.estimates[3].positive_midpoint,
                    Some([tick > 0, false, tick > 0])
                );
                let assert_sign = |value: f64| {
                    assert_eq!(value.partial_cmp(&0.0), tick.partial_cmp(&0));
                    if tick == 0 {
                        assert_eq!(value.to_bits(), 0.0_f64.to_bits());
                    }
                };
                assert_sign(report.estimates[0].effect.unwrap()[0]);
                for estimate in &report.estimates[4..] {
                    for component in [0, 2] {
                        assert_sign(estimate.effect.unwrap()[component]);
                        let interval = estimate.intervals.unwrap()[component];
                        for bound in interval.bounds {
                            assert_sign(bound);
                        }
                        assert_eq!(interval.standard_deviation, 0.0);
                    }
                }
            });
        }
    });
}

fn frozen_layout_boundaries() {
    let empty = Input {
        pairs: &[None; 3],
        run_complete: false,
    };
    let full = rows(6, |_, i| i % 21);
    for (additional, accepted) in [(0, 4), (1, 5)] {
        for count in accepted - 1..=accepted + 1 {
            with_frozen(&full[..count], additional, |packs| {
                let plan = plan(packs);
                let result = with_report(
                    &plan,
                    &empty,
                    &mut Work::new(UNITS, UNITS),
                    &host(BYTES, 1),
                    workers(1),
                    snapshot,
                );
                if count == accepted {
                    assert_eq!(result.unwrap().coverage.families, count * DRAW_ROWS);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::Invalid("complete quota panel count"))
                    ));
                }
            });
        }
    }
    for last_rows in [DRAW_ROWS - 1, DRAW_ROWS, DRAW_ROWS + 1] {
        let mut edited = full[..5].to_vec();
        let last = &mut edited[4];
        let tail = *last.last().unwrap();
        last.resize(last_rows, tail);
        with_frozen(&edited, 1, |packs| {
            let result = with_report(
                &plan(packs),
                &empty,
                &mut Work::new(UNITS, UNITS),
                &host(BYTES, 1),
                workers(1),
                snapshot,
            );
            assert_eq!(result.is_ok(), last_rows == DRAW_ROWS);
        });
    }
    with_frozen(&full[..4], 0, |packs| {
        let mut plan = plan(packs);
        for replicates in [9999, 10000, 10001] {
            plan.bootstrap.replicates = replicates;
            let result = with_report(
                &plan,
                &empty,
                &mut Work::new(UNITS, UNITS),
                &host(BYTES, 1),
                workers(1),
                snapshot,
            );
            if replicates == 10000 {
                assert!(result.unwrap().findings.missing_endpoints);
            } else {
                assert!(matches!(result, Err(Error::Invalid("planned replicates"))));
            }
        }
    });
}

fn project_power_and_related_families() {
    for number in [19, 20, 21] {
        let frozen = rows(4, |kind, i| i % if kind == 16 { number } else { 21 });
        with_frozen(&frozen, 0, |packs| {
            with_checked(packs, 1, |input| {
                let report = generous(&plan(packs), &input);
                assert_eq!(report.coverage.projects, 21);
                assert_eq!(report.kinds[16].projects, number);
                assert_eq!(report.findings.too_few_projects, number < 20);
                assert_eq!(report.findings.underpowered(), number < 20);
                assert!(!report.findings.inconclusive());
            })
        });
    }
    // Same-project copies have identical outcomes within this kind. Adding a
    // copy at the expense of another project's row changes share but leaves
    // the number of independent projects unchanged.
    for copies in [79, 80, 81] {
        let frozen = rows(4, |kind, i| {
            if kind == 4 {
                if i < copies { 0 } else { 1 + (i - 79) % 20 }
            } else {
                i % 21
            }
        });
        with_frozen(&frozen, 0, |packs| {
            with_checked(packs, 1, |input| {
                let report = generous(&plan(packs), &input);
                let coverage = report.kinds[4];
                assert_eq!(coverage.projects, 21);
                assert_eq!(coverage.families, 400);
                assert_eq!(coverage.largest_families, copies);
                assert_eq!(coverage.largest_project, Some(id(0)));
                assert_eq!(coverage.largest_share(), Some(copies as f64 / 400.0));
                assert_eq!(report.findings.concentrated, copies == 81);
                assert_eq!(report.findings.underpowered(), copies == 81);
            })
        });
    }
}

fn inconclusive_inputs() {
    let missing_all = Input {
        pairs: &[None; 3],
        run_complete: false,
    };
    let empty = generous(&plan(&[]), &missing_all);
    assert_eq!(empty.coverage, Coverage::default());
    assert_eq!(empty.coverage.largest_share(), None);
    assert!(empty.findings.empty_paid_stratum && empty.findings.inconclusive());
    assert!(
        empty
            .estimates
            .iter()
            .all(|estimate| estimate.effect.is_none())
    );

    let frozen = rows(4, |kind, i| if kind == 6 { 0 } else { i % 21 });
    with_frozen(&frozen, 0, |packs| {
        with_checked(packs, 1, |input| {
            let report = generous(&plan(packs), &input);
            assert!(report.findings.unstable_replicates > 0);
            assert!(report.findings.unstable_replicates < BOOTSTRAP.replicates);
            assert!(report.findings.inconclusive());
            assert_eq!(report.completed, BOOTSTRAP.replicates);
            assert!(
                report
                    .estimates
                    .iter()
                    .all(|estimate| estimate.effect.is_some() && estimate.intervals.is_none())
            );
            assert!(report.leave_one_out[..6].iter().all(Option::is_none));
            assert!(report.leave_one_out[6..].iter().all(Option::is_some));
        })
    });

    let frozen = rows(4, |_, i| i % 21);
    with_frozen(&frozen, 0, |packs| {
        with_checked(packs, 1, |mut input| {
            let mut plan = plan(packs);
            input.run_complete = false;
            let report = generous(&plan, &input);
            assert!(report.findings.incomplete_run && report.findings.inconclusive());
            input.run_complete = true;

            let mut comparisons = COMPARISONS;
            comparisons[2].role = Arm::SparseControl;
            plan.comparisons = &comparisons;
            let report = generous(&plan, &input);
            assert!(report.findings.sparse_controls && report.findings.inconclusive());

            plan.comparisons = &COMPARISONS;
            let mut contrasts = CONTRASTS;
            contrasts[1] = Contrast::Rate {
                network: 1,
                control: 2,
                basis: RateBasis::ElapsedNs([DAY, 0]),
            };
            contrasts[2] = Contrast::Rate {
                network: 1,
                control: 2,
                basis: RateBasis::AttemptedCompute([None, None]),
            };
            plan.contrasts = &contrasts;
            let report = generous(&plan, &input);
            assert!(report.findings.undefined_rates && report.findings.inconclusive());
            assert!(
                report.estimates[4..]
                    .iter()
                    .all(|estimate| estimate.effect.is_none() && estimate.intervals.is_none())
            );

            let missing = Input {
                pairs: &[input.pairs[0], input.pairs[1], None],
                run_complete: true,
            };
            let report = generous(&plan, &missing);
            assert!(report.findings.missing_endpoints && report.findings.inconclusive());
            assert_eq!(report.completed, 0);

            let mismatched = Input {
                pairs: &[input.pairs[1], input.pairs[0], input.pairs[2]],
                run_complete: true,
            };
            assert!(matches!(
                with_report(
                    &plan,
                    &mismatched,
                    &mut Work::new(UNITS, UNITS),
                    &host(BYTES, 1),
                    workers(1),
                    snapshot
                ),
                Err(Error::Invalid("frozen arm, endpoints or row count"))
            ));
        })
    });
    with_frozen(&frozen, 0, |packs| {
        with_checked(packs, 16, |input| {
            let report = generous(&plan(packs), &input);
            assert!(report.findings.above_target_se && report.findings.underpowered());
        })
    });

    // A changed project assignment with unchanged family identities cannot
    // reuse the old checked pairs.
    let mut altered = frozen.clone();
    altered[0][0].project = id(999);
    with_frozen(&frozen, 0, |packs| {
        with_checked(packs, 1, |input| {
            with_frozen(&altered, 0, |changed| {
                assert!(matches!(
                    with_report(
                        &plan(changed),
                        &input,
                        &mut Work::new(UNITS, UNITS),
                        &host(BYTES, 1),
                        workers(1),
                        snapshot
                    ),
                    Err(Error::Invalid("frozen row or project assignment"))
                ))
            });
        })
    });
}

fn close(got: f64, expected: f64) {
    assert!((got - expected).abs() < 1e-14, "{got} != {expected}");
}

fn expected_midpoint(frozen: &[Vec<FrozenRow>], omit: Option<Hash>) -> Effects {
    let mut sums = [0u64; QUOTAS.len()];
    let mut counts = [0; QUOTAS.len()];
    for row in frozen
        .iter()
        .flatten()
        .filter(|row| Some(row.project) != omit)
    {
        sums[row.kind as usize] += gain_quanta(row);
        counts[row.kind as usize] += 1;
    }
    let mean = |range: std::ops::Range<usize>, denom| {
        range
            .map(|kind| sums[kind] as f64 * f64::from(QUOTAS[kind]) / f64::from(counts[kind]))
            .sum::<f64>()
            / denom
            / 1024.0
    };
    let loss = mean(0..7, 1000.0);
    let grade = mean(7..17, 512.0);
    [loss, grade, loss + grade / 4.0]
}

fn verify_effects(frozen: &[Vec<FrozenRow>], reference: &Snapshot) {
    let factors = [1.0, 2.0, 1.0, 1.2, 0.2, 0.1];
    let expected = expected_midpoint(frozen, None);
    for (j, (estimate, factor)) in reference.estimates.iter().zip(factors).enumerate() {
        let intervals = estimate.intervals.unwrap();
        for ((got, raw), interval) in estimate
            .effect
            .unwrap()
            .into_iter()
            .zip(expected)
            .zip(intervals)
        {
            close(got, factor * raw);
            assert!(interval.standard_deviation > 0.0);
            assert!(interval.bounds[0] < got && got < interval.bounds[1]);
        }
        let base = reference.estimates[0].intervals.unwrap();
        for (
            Interval {
                bounds,
                standard_deviation,
            },
            control,
        ) in intervals.into_iter().zip(base)
        {
            close(standard_deviation, factor * control.standard_deviation);
            close(bounds[0], factor * control.bounds[0]);
            close(bounds[1], factor * control.bounds[1]);
        }
        assert_eq!(estimate.positive_midpoint, (j == 3).then_some([true; 3]));
    }
    for (project, influence) in reference
        .projects
        .iter()
        .zip(reference.leave_one_out.as_chunks::<6>().0)
    {
        let expected = expected_midpoint(frozen, Some(*project));
        for (effect, factor) in influence.iter().zip(factors) {
            for (got, raw) in effect.unwrap().into_iter().zip(expected) {
                close(got, factor * raw);
            }
        }
    }
}

fn probe(host: &HostBudget, bytes: usize, slots: usize) -> Option<usize> {
    host.try_reserve(&Request {
        fixed_bytes: bytes as u64,
        setup_bytes: 0,
        workers: workers(slots),
        max_buffers: 0,
        bytes_per_buffer: 0,
    })
    .unwrap()
    .map(|grant| grant.workers())
}

fn free_bytes(host: &HostBudget, ceiling: usize) -> usize {
    let mut low = 0;
    let mut high = ceiling + 1;
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if probe(host, mid, 1).is_some() {
            low = mid
        } else {
            high = mid
        }
    }
    low
}

fn effects_and_budgets() {
    let frozen = rows(4, |_, i| i % 21);
    let (demand, reference) = with_frozen(&frozen, 0, |packs| {
        with_checked(packs, 1, |input| {
            let plan = plan(packs);
            let host_reference = host(BYTES, 4);
            let mut work = Work::new(UNITS, UNITS);
            let mut scratch = 0;
            let reference = with_report(
                &plan,
                &input,
                &mut work,
                &host_reference,
                workers(2),
                |report| {
                    scratch = BYTES - free_bytes(&host_reference, BYTES);
                    assert_eq!(report.scratch_bytes, scratch);
                    let full = report.estimates[0].effect.unwrap();
                    let omitted = expected_midpoint(&frozen, Some(report.projects[0]));
                    for (got, expected) in report
                        .influence(0, 0)
                        .unwrap()
                        .into_iter()
                        .zip((0..3).map(|i| omitted[i] - full[i]))
                    {
                        close(got, expected);
                    }
                    assert_eq!(report.influence(report.projects.len(), 0), None);
                    assert_eq!(report.influence(0, report.estimates.len()), None);
                    assert_eq!(probe(&host_reference, 0, 4), Some(2));
                    snapshot(report)
                },
            )
            .unwrap();
            assert_eq!(probe(&host_reference, BYTES, 4), Some(4));
            let draws = UNITS - work.remaining(Resource::Draw).unwrap();
            let sort = UNITS - work.remaining(Resource::Sort).unwrap();
            assert_eq!(draws, 21 * 10_000);
            assert_eq!(reference.completed, 10_000);
            assert_eq!(reference.findings, Findings::default());
            verify_effects(&frozen, &reference);
            let run = |budget: &mut Work, account: &HostBudget, n| {
                with_report(&plan, &input, budget, account, workers(n), snapshot)
            };
            for worker_count in [1, 3] {
                assert_eq!(
                    run(&mut Work::new(draws, sort), &host_reference, worker_count).unwrap(),
                    reference
                );
            }
            for (resource, demand) in [
                (Resource::Scratch, scratch),
                (Resource::Draw, draws),
                (Resource::Sort, sort),
                (Resource::Workers, 2),
            ] {
                for available in demand - 1..=demand + 1 {
                    let (mut draw_limit, mut sort_limit, mut bytes, mut slots) =
                        (draws, sort, scratch, 2);
                    match resource {
                        Resource::Scratch => bytes = available,
                        Resource::Draw => draw_limit = available,
                        Resource::Sort => sort_limit = available,
                        Resource::Workers => slots = available,
                    }
                    let host = host(bytes, slots);
                    let result = run(&mut Work::new(draw_limit, sort_limit), &host, 2);
                    if available < demand {
                        assert!(
                            matches!(result, Err(Error::Exhausted(which)) if which == resource),
                            "{resource:?}: {result:?}"
                        );
                    } else {
                        assert_eq!(result.unwrap(), reference);
                    }
                    assert_eq!(probe(&host, bytes, slots), Some(slots));
                }
            }
            assert!(matches!(
                run(&mut Work::new(draws, sort), &host(0, 2), 2),
                Err(Error::Exhausted(Resource::Scratch))
            ));
            let short = host(scratch, 2);
            let mut work = Work::new(draws - 1, sort);
            assert!(matches!(
                run(&mut work, &short, 2),
                Err(Error::Exhausted(Resource::Draw))
            ));
            assert_eq!(work.remaining(Resource::Draw), Some(draws - 1));
            assert!(work.remaining(Resource::Sort).unwrap() < sort);
            assert_eq!(
                run(&mut Work::new(draws, sort), &short, 2).unwrap(),
                reference
            );

            let mut twice = Work::new(draws * 2, sort * 2);
            assert_eq!(run(&mut twice, &short, 2).unwrap(), reference);
            assert_eq!(run(&mut twice, &short, 2).unwrap(), reference);
            assert_eq!(twice.remaining(Resource::Draw), Some(0));
            assert_eq!(twice.remaining(Resource::Sort), Some(0));
            assert!(matches!(
                run(&mut twice, &short, 2),
                Err(Error::Exhausted(Resource::Sort))
            ));
            ([scratch, draws, sort], reference)
        })
    });

    let expanded = rows(5, |_, i| i % 41);
    with_frozen(&expanded, 1, |packs| {
        with_checked(packs, 1, |input| {
            let plan = plan(packs);
            assert!(matches!(
                with_report(
                    &plan,
                    &input,
                    &mut Work::new(demand[1], demand[2]),
                    &host(demand[0], 2),
                    workers(2),
                    snapshot
                ),
                Err(Error::Exhausted(_))
            ));
            let larger = generous(&plan, &input);
            assert_eq!(larger.coverage.projects, 41);
            assert_eq!(larger.coverage.families, 5 * DRAW_ROWS);
            assert_eq!(larger.completed, reference.completed);
            verify_effects(&expanded, &larger);
        })
    });
}
