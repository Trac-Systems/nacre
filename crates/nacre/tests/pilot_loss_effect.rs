#[path = "../src/analysis.rs"]
mod analysis;

use std::{collections::BTreeMap, io};

use analysis::{
    Budget, Endpoint, Error, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, LossSummary,
    Observation, PairedRows, Resource, RowKey, Score, add_loss_ticks, layout, with_pairs,
};
use nacre_codec::Hash;

// Independent fixture constants. Deliberately keep these separate from the
// production weights, units, and checked row counts.
const QUOTAS: [usize; 25] = [
    300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4,
    4,
];
const UNIT: u64 = 128 * (1 << 32);
const MAX_SUM: u64 = 525 * UNIT;
const PANELS: usize = 4;
const LOSS_ROWS: usize = 1000;
const ROWS: usize = 1544;
const ARM: Hash = [7; 32];
const ENDPOINTS: [Endpoint; 2] = [
    Endpoint {
        checkpoint: [8; 32],
        model: [10; 32],
    },
    Endpoint {
        checkpoint: [9; 32],
        model: [11; 32],
    },
];

type Record = Observation<u32>;

fn id(tag: u8, value: usize) -> Hash {
    let mut hash = [tag; 32];
    hash[..8].copy_from_slice(&(value as u64).to_le_bytes());
    hash
}

struct Fixture(Vec<Vec<FrozenRow>>);

impl Fixture {
    fn new(panels: usize) -> Self {
        Self(
            (0..panels)
                .map(|panel| {
                    let mut ordinal = 0;
                    let mut rows = Vec::new();
                    for (kind, quota) in QUOTAS.into_iter().enumerate() {
                        for i in 0..quota {
                            rows.push(FrozenRow {
                                kind: kind as u8,
                                ordinal: (17 + (quota - i) * 2) as u32,
                                family: id(1, panel * ROWS + ordinal),
                                project: id(2, (panel + ordinal) % 31),
                            });
                            ordinal += 1;
                        }
                    }
                    rows
                })
                .collect(),
        )
    }

    fn panels(&self) -> Vec<FrozenPanel<'_>> {
        self.0
            .iter()
            .enumerate()
            .map(|(i, rows)| FrozenPanel {
                id: id(3, i),
                draw: id(4, i),
                rows,
            })
            .collect()
    }
}

fn generous() -> Budget {
    Budget::new(usize::MAX, usize::MAX, usize::MAX)
}

fn frozen<'a>(packs: &'a [FrozenPack<'a>]) -> FrozenComparison<'a> {
    FrozenComparison {
        arm: ARM,
        endpoints: ENDPOINTS,
        packs,
    }
}

fn run<O>(
    fixture: &Fixture,
    records: &[Record],
    budget: &mut Budget,
    evaluate: impl FnOnce(&PairedRows<u32>, &mut Budget) -> Result<O, Error>,
) -> Result<O, Error> {
    let panels = fixture.panels();
    let packs: Vec<_> = panels
        .chunks(PANELS)
        .enumerate()
        .map(|(i, panels)| FrozenPack {
            id: id(5, i),
            additional_panels: 0,
            panels,
        })
        .collect();
    let mut reader = records.iter().copied();
    with_pairs(&frozen(&packs), budget, || Ok(reader.next()), evaluate)
}

fn records(fixture: &Fixture, mut loss: impl FnMut(usize, usize, usize) -> u64) -> Vec<Record> {
    let mut result = Vec::new();
    for (panel, rows) in fixture.0.iter().enumerate() {
        for (i, row) in rows.iter().enumerate() {
            for (end, endpoint) in ENDPOINTS.into_iter().enumerate() {
                result.push(Observation {
                    key: RowKey {
                        pack: id(5, panel / PANELS),
                        panel: id(3, panel),
                        draw: id(4, panel),
                        kind: row.kind,
                        ordinal: row.ordinal,
                        family: row.family,
                    },
                    project: row.project,
                    arm: ARM,
                    endpoint,
                    score: if row.kind < 7 {
                        Score::Loss {
                            targets: 128,
                            sum: loss(panel, i, end),
                        }
                    } else {
                        Score::Behavior((i * 2 + end) as u32)
                    },
                });
            }
        }
    }
    result
}

fn summary(fixture: &Fixture, input: &[Record]) -> LossSummary {
    run(fixture, input, &mut generous(), PairedRows::loss_summary).unwrap()
}

fn refuse(fixture: &Fixture, input: &[Record]) -> Error {
    run::<()>(fixture, input, &mut generous(), |_, _| {
        panic!("rejected input reached the estimator")
    })
    .unwrap_err()
}

fn check_effects(fixture: &Fixture) {
    let families = (PANELS * LOSS_ROWS) as u128;
    let denominator = families * u128::from(UNIT);
    for (old, new) in [(UNIT, 0), (0, UNIT), (0, 0), (MAX_SUM, MAX_SUM - 1)] {
        let input = records(fixture, |_, _, end| [old, new][end]);
        let result = summary(fixture, &input);
        assert_eq!(
            result,
            LossSummary {
                old_ticks: u128::from(old) * families,
                new_ticks: u128::from(new) * families,
                reduction_ticks: (i128::from(old) - i128::from(new)) * families as i128,
                denominator,
            }
        );
        if old.abs_diff(new) == UNIT {
            assert_eq!(
                result.reduction_ticks / result.denominator as i128,
                if old > new { 1 } else { -1 }
            );
        }
    }

    let input = records(fixture, |panel, row, end| {
        u64::from((panel, row, end) == (0, 999, 0))
    });
    run(fixture, &input, &mut generous(), |pairs, budget| {
        assert_eq!(pairs.rows().len(), PANELS * ROWS);
        assert_eq!(
            pairs.rows().iter().filter(|row| row.key.kind < 7).count(),
            PANELS * LOSS_ROWS
        );
        assert_eq!(
            pairs.rows()[0].scores(),
            [Score::Loss {
                targets: 128,
                sum: 0
            }; 2]
        );
        assert_eq!(
            pairs.panel_loss_summary(0, budget)?,
            LossSummary {
                old_ticks: 1,
                new_ticks: 0,
                reduction_ticks: 1,
                denominator: 128_000u128 * (1u128 << 32),
            }
        );
        assert_eq!(pairs.panel_loss_summary(1, budget)?.reduction_ticks, 0);
        assert!(matches!(
            pairs.panel_loss_summary(4, budget),
            Err(Error::Invalid("panel position"))
        ));
        let whole = pairs.loss_summary(budget)?;
        assert_eq!(
            (
                whole.old_ticks,
                whole.new_ticks,
                whole.reduction_ticks,
                whole.denominator
            ),
            (1, 0, 1, denominator)
        );
        Ok(())
    })
    .unwrap();

    // Distinct kinds have distinct absolute levels and changes.
    let input = records(fixture, |_, row, end| {
        let mut end_of_kind = 0;
        let kind = QUOTAS
            .iter()
            .position(|quota| {
                end_of_kind += quota;
                row < end_of_kind
            })
            .unwrap() as u64;
        (2 * kind + end as u64) * UNIT
    });
    let old = [0u128, 2, 4, 6, 8, 10, 12]
        .into_iter()
        .zip([300, 200, 120, 120, 100, 100, 60])
        .map(|(level, weight)| level * weight)
        .sum::<u128>();
    let result = summary(fixture, &input);
    assert_eq!(result.old_ticks, old * u128::from(UNIT) * PANELS as u128);
    assert_eq!(result.new_ticks, result.old_ticks + denominator);
    assert_eq!(result.reduction_ticks, -(denominator as i128));
}

fn check_shuffle(fixture: &Fixture) {
    let expected = records(fixture, |panel, row, end| {
        ((panel + 1) * (row + 2 * end)) as u64
    });
    let mut input = expected.clone();
    // Permute both endpoint columns across the entire pack.
    let mut state = 173u64;
    for i in (1..input.len()).rev() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        input.swap(i, ((state >> 32) as usize) % (i + 1));
    }
    assert!(input.iter().zip(&expected).any(|(a, b)| a.key != b.key));

    let index: BTreeMap<_, _> = input
        .iter()
        .map(|record| {
            (
                (
                    record.key.pack,
                    record.key.panel,
                    record.key.draw,
                    record.key.family,
                    record.key.kind,
                    record.key.ordinal,
                    record.endpoint.checkpoint,
                    record.endpoint.model,
                ),
                (record.arm, record.project, record.score),
            )
        })
        .collect();
    assert_eq!(index.len(), expected.len());
    let mut oracle = [0u128; 2];
    run(fixture, &input, &mut generous(), |pairs, budget| {
        assert_eq!((pairs.arm, pairs.endpoints), (ARM, ENDPOINTS));
        let (committed, remainder) = expected.as_chunks::<2>();
        assert!(remainder.is_empty());
        assert_eq!(pairs.rows().len(), committed.len());
        for (actual, committed) in pairs.rows().iter().zip(committed) {
            assert_eq!(actual.key, committed[0].key);
            assert_eq!(actual.project, committed[0].project);
            for (end, &record) in committed.iter().enumerate() {
                let key = record.key;
                let (arm, project, score) = index[&(
                    key.pack,
                    key.panel,
                    key.draw,
                    key.family,
                    key.kind,
                    key.ordinal,
                    record.endpoint.checkpoint,
                    record.endpoint.model,
                )];
                assert_eq!(
                    (actual.scores()[end], pairs.arm, actual.project),
                    (score, arm, project)
                );
                if let Score::Loss { sum, .. } = score {
                    oracle[end] += u128::from(sum);
                }
            }
        }
        let result = pairs.loss_summary(budget)?;
        assert_eq!([result.old_ticks, result.new_ticks], oracle);
        assert_eq!(
            result.reduction_ticks,
            oracle[0] as i128 - oracle[1] as i128
        );
        Ok(())
    })
    .unwrap();
}

fn check_row_rejections(fixture: &Fixture, valid: &[Record]) {
    let mut changed = valid.to_vec();
    let expected = changed.len();
    let last = changed.pop().unwrap();
    assert!(matches!(refuse(fixture, &changed), Error::Count {
        field: "endpoint records", expected: want, actual
    } if want == expected && actual == expected - 1));
    changed.push(last);
    changed.push(valid[0]);
    assert!(matches!(refuse(fixture, &changed), Error::Count {
        field: "endpoint records", expected: want, actual
    } if want == expected && actual == expected + 1));
    changed.pop();

    for substitute in [
        |r: &mut Record| r.key.pack = [99; 32],
        |r: &mut Record| r.key.panel = [99; 32],
        |r: &mut Record| r.key.draw = [99; 32],
        |r: &mut Record| r.key.family = [99; 32],
        |r: &mut Record| r.key.kind = 1,
        |r: &mut Record| r.key.ordinal = 615,
        |r: &mut Record| r.project = [99; 32],
        |r: &mut Record| r.arm = [99; 32],
        |r: &mut Record| r.endpoint.checkpoint = [99; 32],
        |r: &mut Record| r.endpoint.model = [99; 32],
    ] {
        changed[1] = valid[1];
        substitute(&mut changed[1]);
        assert!(matches!(refuse(fixture, &changed), Error::Unmatched(1)));
    }
    // Even identical substitutions in both columns disagree with the draw.
    changed[1] = valid[1];
    changed[0].key.ordinal = valid[2].key.ordinal;
    changed[1].key.ordinal = valid[2].key.ordinal;
    assert!(matches!(refuse(fixture, &changed), Error::Unmatched(0)));
    changed[0] = valid[0];
    changed[1] = valid[0];
    assert!(matches!(refuse(fixture, &changed), Error::Duplicate(1)));
    changed[1] = valid[1];
    changed[2] = valid[0];
    changed[3] = valid[1];
    assert!(matches!(refuse(fixture, &changed), Error::Duplicate(2)));
    changed[2..4].copy_from_slice(&valid[2..4]);

    for endpoint in 0..2 {
        for targets in [127, 128, 129] {
            changed[endpoint].score = Score::Loss { targets, sum: 0 };
            if targets == 128 {
                summary(fixture, &changed);
            } else {
                assert!(matches!(refuse(fixture, &changed), Error::Targets(n) if n == targets));
            }
        }
        for sum in [0, 1, MAX_SUM - 1, MAX_SUM, MAX_SUM + 1] {
            changed[endpoint].score = Score::Loss { targets: 128, sum };
            if sum > MAX_SUM {
                assert!(matches!(refuse(fixture, &changed), Error::RawLoss(n) if n == sum));
            } else {
                summary(fixture, &changed);
            }
        }
        changed[endpoint] = valid[endpoint];
    }
    changed[0].score = Score::Behavior(0);
    assert!(matches!(
        refuse(fixture, &changed),
        Error::Invalid("score kind")
    ));
}

fn check_frozen_shape(fixture: &Fixture, valid: &[Record]) {
    for panels in [0, 3, 4, 5, 7, 8, 9] {
        let fixture = Fixture::new(panels);
        match panels {
            0 => assert!(matches!(
                refuse(&fixture, &[]),
                Error::Invalid("empty pack set")
            )),
            4 | 8 => {
                let inputs = records(&fixture, |_, _, _| UNIT);
                assert_eq!(
                    summary(&fixture, &inputs).denominator,
                    panels as u128 * LOSS_ROWS as u128 * u128::from(UNIT)
                );
            }
            _ => assert!(matches!(refuse(&fixture, &[]),
                Error::Count { field: "panels per pack", expected: 4, actual }
                if actual == panels % PANELS)),
        }
    }

    for count in [PANELS, PANELS + 1, PANELS + 2] {
        let fixture = Fixture::new(count);
        let panels = fixture.panels();
        let packs = [FrozenPack {
            id: id(5, 0),
            additional_panels: 1,
            panels: &panels,
        }];
        let mut input = records(&fixture, |_, _, end| if end == 0 { UNIT } else { 0 });
        input
            .iter_mut()
            .for_each(|record| record.key.pack = packs[0].id);
        let mut input = input.into_iter();
        let result = with_pairs(
            &frozen(&packs),
            &mut generous(),
            || Ok(input.next()),
            PairedRows::loss_summary,
        );
        if count == PANELS + 1 {
            let effect = result.unwrap();
            assert_eq!(effect.reduction_ticks as u128, effect.denominator);
            assert_eq!(
                effect.denominator,
                count as u128 * LOSS_ROWS as u128 * u128::from(UNIT)
            );
        } else {
            assert!(matches!(result, Err(Error::Count {
                field: "panels per pack", expected: 5, actual
            }) if actual == count));
        }
    }

    for i in [0, PANELS - 1] {
        for count in [ROWS - 1, ROWS, ROWS + 1] {
            let mut changed = Fixture(fixture.0.clone());
            let panel = &mut changed.0[i];
            panel.resize(count, panel[ROWS - 1]);
            if count == ROWS {
                summary(&changed, valid);
            } else {
                assert!(matches!(refuse(&changed, valid),
                    Error::Count { field: "rows per panel", expected: ROWS, actual } if actual == count));
            }
        }
    }

    let correct = &fixture.0[0];
    let quotas = |rows: &[FrozenRow], kinds: std::ops::Range<u8>| {
        rows.iter().filter(|row| kinds.contains(&row.kind)).count()
    };
    for (kinds, count) in (0..7).map(|k| (k..k + 1, QUOTAS[usize::from(k)])).chain([
        (0..6, 940),
        (6..7, 60),
        (0..7, 1000),
    ]) {
        for actual in [count - 1, count, count + 1] {
            let mut changed = Fixture(fixture.0.clone());
            let panel = &mut changed.0[0];
            if actual < count {
                let row = panel
                    .iter_mut()
                    .find(|row| kinds.contains(&row.kind))
                    .unwrap();
                row.kind = 7;
            } else if actual > count {
                let row = panel.iter_mut().find(|row| row.kind == 7).unwrap();
                row.kind = kinds.start;
            }
            panel.sort_by_key(|row| row.kind);
            assert_eq!(quotas(panel, kinds.clone()), actual);
            if actual == count {
                summary(&changed, valid);
            } else {
                assert!(matches!(
                    refuse(&changed, valid),
                    Error::Invalid("frozen kind quotas or order")
                ));
            }
        }
    }

    let mut changed = Fixture(fixture.0.clone());
    changed.0[0][1].ordinal = correct[0].ordinal;
    assert!(matches!(
        refuse(&changed, valid),
        Error::Invalid("duplicate ordinal within panel kind")
    ));
    changed.0[0][1] = correct[1];
    changed.0[1][0].family = correct[0].family;
    assert!(matches!(
        refuse(&changed, valid),
        Error::Invalid("duplicate family in pack")
    ));
    changed.0[1][0] = fixture.0[1][0];
    changed.0[0].swap(299, 300);
    assert!(matches!(
        refuse(&changed, valid),
        Error::Invalid("frozen kind quotas or order")
    ));

    let mut panels = fixture.panels();
    panels[1].draw = panels[0].draw;
    assert!(matches!(
        with_pairs(
            &frozen(&[FrozenPack {
                id: id(5, 0),
                additional_panels: 0,
                panels: &panels
            }]),
            &mut generous(),
            || Ok::<Option<Record>, _>(None),
            |_, _| Ok(())
        ),
        Err(Error::Invalid("duplicate draw in pack"))
    ));
    let mut panels = fixture.panels();
    panels[1].id = panels[0].id;
    assert!(matches!(
        with_pairs(
            &frozen(&[FrozenPack {
                id: id(5, 0),
                additional_panels: 0,
                panels: &panels,
            }]),
            &mut generous(),
            || Ok::<Option<Record>, _>(None),
            |_, _| Ok(())
        ),
        Err(Error::Invalid("duplicate panel in pack"))
    ));
    let panels = fixture.panels();
    assert!(matches!(
        with_pairs(
            &frozen(&[
                FrozenPack {
                    id: id(5, 0),
                    additional_panels: 0,
                    panels: &panels
                },
                FrozenPack {
                    id: id(5, 0),
                    additional_panels: 0,
                    panels: &panels
                },
            ]),
            &mut generous(),
            || Ok::<Option<Record>, _>(None),
            |_, _| Ok(())
        ),
        Err(Error::Invalid("duplicate pack"))
    ));

    // Stationary arms can repeat model IDs at distinct frozen checkpoints.
    let pack = [FrozenPack {
        id: id(5, 0),
        additional_panels: 0,
        panels: &panels,
    }];
    let mut declared = frozen(&pack);
    declared.endpoints[1].model = declared.endpoints[0].model;
    let mut input = valid.iter().copied().map(|mut record| {
        record.endpoint.model = declared.endpoints[0].model;
        record
    });
    with_pairs(
        &declared,
        &mut generous(),
        || Ok(input.next()),
        |pairs, _| {
            assert_eq!(pairs.endpoints, declared.endpoints);
            Ok(())
        },
    )
    .unwrap();
    declared.endpoints[1] = declared.endpoints[0];
    assert!(matches!(
        with_pairs(
            &declared,
            &mut generous(),
            || Ok::<Option<Record>, _>(None),
            |_, _| Ok(())
        ),
        Err(Error::Invalid("repeated checkpoint"))
    ));
}

fn measure(fixture: &Fixture, valid: &[Record]) -> ([usize; 3], LossSummary) {
    let initial = 10_000_000;
    let mut budget = Budget::new(initial, initial, initial);
    let mut memory = 0;
    let effects = run(fixture, valid, &mut budget, |pairs, budget| {
        memory = initial - budget.remaining(Resource::Memory);
        pairs.loss_summary(budget)
    })
    .unwrap();
    let reads = initial - budget.remaining(Resource::Reader);
    assert_eq!(reads, valid.len() + 1);
    assert_eq!(budget.remaining(Resource::Memory), initial);
    (
        [reads, memory, initial - budget.remaining(Resource::Work)],
        effects,
    )
}

fn check_budget(fixture: &Fixture, valid: &[Record]) {
    let (demand, expected) = measure(fixture, valid);
    let [reads, memory, work] = demand;
    for (i, resource) in [Resource::Reader, Resource::Memory, Resource::Work]
        .into_iter()
        .enumerate()
    {
        for available in [demand[i] - 1, demand[i], demand[i] + 1] {
            let mut limits = [reads + 1, memory + 1, work + 1];
            limits[i] = available;
            let mut budget = Budget::new(limits[0], limits[1], limits[2]);
            let result = run(fixture, valid, &mut budget, PairedRows::loss_summary);
            assert_eq!(budget.remaining(Resource::Memory), limits[1]);
            if available < demand[i] {
                assert!(matches!(result, Err(Error::Budget(r)) if r == resource));
                if resource == Resource::Memory {
                    assert_eq!(budget.remaining(Resource::Reader), limits[0]);
                    assert!(budget.remaining(Resource::Work) < limits[2]);
                }
            } else {
                assert_eq!(result.unwrap(), expected);
            }
        }
    }

    let mut budget = Budget::new(2 * reads, memory, 2 * work);
    for _ in 0..2 {
        assert_eq!(
            run(fixture, valid, &mut budget, PairedRows::loss_summary).unwrap(),
            expected
        );
    }
    assert_eq!(
        (
            budget.remaining(Resource::Reader),
            budget.remaining(Resource::Work)
        ),
        (0, 0)
    );
    assert!(matches!(
        run(fixture, valid, &mut budget, PairedRows::loss_summary),
        Err(Error::Budget(Resource::Work))
    ));

    let larger = Fixture::new(2 * PANELS);
    let large_input = records(&larger, |_, _, _| UNIT);
    let (large_demand, large_result) = measure(&larger, &large_input);
    assert!(
        large_demand
            .into_iter()
            .zip(demand)
            .all(|(large, small)| large > small)
    );
    assert!(matches!(
        run(
            &larger,
            &large_input,
            &mut Budget::new(reads, memory, work),
            PairedRows::loss_summary
        ),
        Err(Error::Budget(Resource::Memory))
    ));
    let [large_reads, large_memory, large_work] = large_demand;
    assert_eq!(
        run(
            &larger,
            &large_input,
            &mut Budget::new(large_reads, large_memory, large_work),
            PairedRows::loss_summary
        )
        .unwrap(),
        large_result
    );

    let panels = fixture.panels();
    let pack = [FrozenPack {
        id: id(5, 0),
        additional_panels: 0,
        panels: &panels,
    }];
    let mut budget = Budget::new(reads + 1, memory, 2 * work);
    let failed = with_pairs(
        &frozen(&pack),
        &mut budget,
        || Err::<Option<Record>, _>(io::Error::other("fixture read")),
        |_, _| panic!("failed reader reached the estimator"),
    );
    assert!(
        matches!(failed, Err::<(), _>(Error::Reader(error)) if error.to_string() == "fixture read")
    );
    assert_eq!(budget.remaining(Resource::Reader), reads);
    assert_eq!(budget.remaining(Resource::Memory), memory);
    assert_eq!(
        run(fixture, valid, &mut budget, PairedRows::loss_summary).unwrap(),
        expected
    );

    let mut unread = Budget::new(0, memory, work);
    assert!(matches!(
        with_pairs(
            &frozen(&pack),
            &mut unread,
            || -> io::Result<Option<Record>> { panic!("exhausted reader called") },
            |_, _| Ok(())
        ),
        Err(Error::Budget(Resource::Reader))
    ));
    assert_eq!(unread.remaining(Resource::Memory), memory);
}

fn check_checked_arithmetic() {
    for base in [[u128::MAX - 2, 0], [0, u128::MAX - 2]] {
        let high = usize::from(base[0] == 0);
        for amount in 1..=3 {
            let mut increment = [0; 2];
            increment[high] = amount;
            let result = add_loss_ticks(base, increment);
            if amount == 3 {
                assert!(matches!(result, Err(Error::Overflow)));
            } else {
                assert_eq!(result.unwrap()[high], u128::MAX - 2 + amount);
            }
        }
    }
    let byte_limit = isize::MAX as usize / (ROWS * size_of::<analysis::PairedRow<u32>>());
    assert!(layout::<u32>(byte_limit - 1).is_ok());
    assert!(layout::<u32>(byte_limit).is_ok());
    assert!(matches!(
        layout::<u32>(byte_limit + 1),
        Err(Error::Overflow)
    ));
    assert!(matches!(layout::<u32>(usize::MAX), Err(Error::Overflow)));
}

#[test]
fn families_are_disjoint_across_the_comparison_before_reading() {
    for copies in [0, 1, 2, 4000] {
        let mut fixture = Fixture::new(2 * PANELS);
        for i in 0..copies {
            let (panel, row) = (i / LOSS_ROWS, i % LOSS_ROWS);
            fixture.0[panel + PANELS][row] = fixture.0[panel][row];
        }
        let mut input = records(&fixture, |panel, row, side| {
            let improves = panel == 0 || (panel == PANELS && copies > 0);
            u64::from(side == 0 && row == 0 && improves) * UNIT
        });
        input.reverse();
        let mut budget = generous();
        let result = run(&fixture, &input, &mut budget, PairedRows::loss_summary);
        assert_eq!(budget.remaining(Resource::Memory), usize::MAX);
        if copies == 0 {
            let summary = result.unwrap();
            assert_eq!(summary.reduction_ticks, i128::from(UNIT));
            assert_eq!(summary.denominator, 8000 * u128::from(UNIT));
            assert_eq!(
                usize::MAX - budget.remaining(Resource::Reader),
                input.len() + 1
            );
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("duplicate family in comparison"))
            ));
            assert_eq!(budget.remaining(Resource::Reader), usize::MAX);
        }
        if copies == 1 {
            let work = usize::MAX - budget.remaining(Resource::Work);
            let (_, memory) = layout::<u32>(2 * PANELS).unwrap();
            for available in [work - 1, work, work + 1] {
                let mut budget = Budget::new(1, memory, available);
                let result = run(&fixture, &input, &mut budget, PairedRows::loss_summary);
                if available < work {
                    assert!(matches!(result, Err(Error::Budget(Resource::Work))));
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::Invalid("duplicate family in comparison"))
                    ));
                }
                assert_eq!(budget.remaining(Resource::Reader), 1);
                assert_eq!(budget.remaining(Resource::Memory), memory);
            }
        }
    }

    let mut fixture = Fixture::new(2 * PANELS);
    fixture.0[PANELS][LOSS_ROWS].family = fixture.0[0][0].family;
    let mut budget = generous();
    assert!(matches!(
        run(&fixture, &[], &mut budget, PairedRows::loss_summary),
        Err(Error::Invalid("duplicate family in comparison"))
    ));
    assert_eq!(budget.remaining(Resource::Reader), usize::MAX);
}

#[test]
fn same_model_requires_equal_raw_loss_at_distinct_checkpoints() {
    let fixture = Fixture::new(PANELS);
    let panels = fixture.panels();
    let pack = [FrozenPack {
        id: id(5, 0),
        additional_panels: 0,
        panels: &panels,
    }];
    let mut declared = frozen(&pack);
    declared.endpoints[1].model = declared.endpoints[0].model;
    for delta in [0, 1, UNIT] {
        let mut input = records(&fixture, |_, _, side| if side == 0 { delta } else { 0 });
        for record in &mut input {
            record.endpoint.model = declared.endpoints[0].model;
        }
        for reversed in [false, true] {
            if reversed {
                input.reverse();
            }
            let mut reader = input.iter().copied();
            let result = with_pairs(
                &declared,
                &mut generous(),
                || Ok(reader.next()),
                |pairs, budget| {
                    assert_eq!(pairs.endpoints, declared.endpoints);
                    pairs.loss_summary(budget)
                },
            );
            if delta == 0 {
                assert_eq!(result.unwrap().reduction_ticks, 0);
            } else {
                let first_loss_pair = if reversed { 2 * (ROWS - LOSS_ROWS) } else { 0 };
                assert!(
                    matches!(result, Err(Error::UnequalModelLoss(record)) if record == first_loss_pair + 1)
                );
            }
        }
    }
}

#[test]
fn pilot_decision_loss_pairs() {
    let fixture = Fixture::new(PANELS);
    let valid = records(&fixture, |_, _, _| 0);
    check_effects(&fixture);
    check_shuffle(&fixture);
    check_row_rejections(&fixture, &valid);
    check_frozen_shape(&fixture, &valid);
    check_budget(&fixture, &valid);
    check_checked_arithmetic();
}
