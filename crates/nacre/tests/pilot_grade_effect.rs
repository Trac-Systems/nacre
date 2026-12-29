#[path = "../src/analysis.rs"]
mod analysis;

use std::{io, mem::size_of, sync::OnceLock};

use analysis::behavior::{
    Behavior, BehaviorResult, BehaviorSummary, GradeEffect, LayerDiagnostics, LayerTotals,
    Permission, Routing, SuccessCounts, margin_pass,
};
use analysis::{
    Budget, Endpoint, Error, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, Observation,
    PairedRow, PairedRows, Resource, RowKey, Score, layout, with_pairs,
};
use nacre_codec::Hash;
use nacre_rules::ParameterTable;
use nacre_text::{END_OF_TEXT, OBSERVATION, VOCAB_SIZE};

const F: u64 = 1 << 32;
const QUOTAS: [usize; 25] = [
    300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4,
    4,
];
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
const NO_LAYERS: &[LayerDiagnostics] = &[];
const NO_CHECKS: &[u64] = &[];
const HISTORY: &[u32] = &[1, END_OF_TEXT];
const CALL: &[u32] = &[1, OBSERVATION];
const CALLS: &[u32] = &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION];

type Record<'a> = Observation<Behavior<'a>>;
type Pairs<'a> = PairedRows<Behavior<'a>>;

fn parameters() -> &'static ParameterTable {
    static TABLE: OnceLock<ParameterTable> = OnceLock::new();
    TABLE.get_or_init(ParameterTable::default)
}

fn id(tag: u8, value: usize) -> Hash {
    let mut hash = [tag; 32];
    hash[..8].copy_from_slice(&(value as u64).to_le_bytes());
    hash
}

fn start(kind: usize) -> usize {
    QUOTAS[..kind].iter().sum()
}

fn generous() -> Budget {
    Budget::new(usize::MAX, usize::MAX, usize::MAX)
}

struct Fixture(Vec<Vec<FrozenRow>>);

impl Fixture {
    fn new(panels: usize) -> Self {
        Self(
            (0..panels)
                .map(|panel| {
                    QUOTAS
                        .into_iter()
                        .enumerate()
                        .flat_map(|(kind, quota)| {
                            (0..quota).map(move |i| FrozenRow {
                                kind: kind as u8,
                                ordinal: (17 + (quota - i) * 2) as u32,
                                family: id(1, panel * ROWS + start(kind) + i),
                                project: id(2, (panel + start(kind) + i) % 31),
                            })
                        })
                        .collect()
                })
                .collect(),
        )
    }

    fn records(&self) -> Vec<Record<'static>> {
        let mut records = Vec::new();
        for (panel, rows) in self.0.iter().enumerate() {
            for row in rows {
                for (end, endpoint) in ENDPOINTS.into_iter().enumerate() {
                    let score = match row.kind {
                        0..=6 => Score::Loss {
                            targets: 128,
                            sum: 0,
                        },
                        7..=16 => graded(
                            0,
                            match row.kind {
                                9 | 15 => &[0],
                                16 => &[0, 0],
                                _ => NO_CHECKS,
                            },
                        ),
                        _ => guard(
                            0,
                            match row.kind {
                                19 => CALL,
                                20 => CALLS,
                                _ => HISTORY,
                            },
                            matches!(row.kind, 19 | 20 | 23).then_some(Permission::NoError),
                        ),
                    };
                    assert_eq!(records.len() % 2, end);
                    records.push(Observation {
                        key: RowKey {
                            pack: id(3, panel / 4),
                            panel: id(4, panel),
                            draw: id(5, panel),
                            kind: row.kind,
                            ordinal: row.ordinal,
                            family: row.family,
                        },
                        project: row.project,
                        arm: ARM,
                        endpoint,
                        score,
                    });
                }
            }
        }
        records
    }

    fn read<'a, O>(
        &self,
        budget: &mut Budget,
        reader: impl FnMut() -> io::Result<Option<Record<'a>>>,
        evaluate: impl FnOnce(&Pairs<'a>, &mut Budget) -> Result<O, Error>,
    ) -> Result<O, Error> {
        let panels: Vec<_> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, rows)| FrozenPanel {
                id: id(4, i),
                draw: id(5, i),
                rows,
            })
            .collect();
        let packs: Vec<_> = panels
            .chunks(4)
            .enumerate()
            .map(|(i, panels)| FrozenPack {
                id: id(3, i),
                additional_panels: 0,
                panels,
            })
            .collect();
        let frozen = FrozenComparison {
            arm: ARM,
            endpoints: ENDPOINTS,
            packs: &packs,
        };
        with_pairs(&frozen, budget, reader, evaluate)
    }

    fn run<'a, O>(
        &self,
        records: &[Record<'a>],
        budget: &mut Budget,
        evaluate: impl FnOnce(&Pairs<'a>, &mut Budget) -> Result<O, Error>,
    ) -> Result<O, Error> {
        let mut input = records.iter().copied();
        self.read(budget, || Ok(input.next()), evaluate)
    }

    fn summary(
        &self,
        records: &[Record<'_>],
        budget: &mut Budget,
    ) -> Result<BehaviorSummary, Error> {
        self.run(records, budget, |pairs, budget| {
            pairs.behavior_summary(budget, parameters())
        })
    }

    fn panel_summary(&self, records: &[Record<'_>]) -> Result<BehaviorSummary, Error> {
        self.run(records, &mut generous(), |pairs, budget| {
            pairs.panel_behavior_summary(0, budget, parameters())
        })
    }
}

fn graded(value: u64, checks: &[u64]) -> Score<Behavior<'_>> {
    Score::Behavior(Behavior {
        result: BehaviorResult::Graded { value, checks },
        layers: NO_LAYERS,
    })
}

fn guard(success: u64, history: &[u32], permission: Option<Permission>) -> Score<Behavior<'_>> {
    Score::Behavior(Behavior {
        result: BehaviorResult::Generation {
            success,
            history,
            permission,
        },
        layers: NO_LAYERS,
    })
}

fn position(kind: usize, family: usize, end: usize) -> usize {
    (start(kind) + family) * 2 + end
}

fn check_paid_pairs(fixture: &Fixture, original: &[Record<'_>]) {
    for (old, new) in [(0, F), (F, 0)] {
        let mut records = original.to_vec();
        records[position(7, 0, 0)].score = graded(old, NO_CHECKS);
        records[position(7, 0, 1)].score = graded(new, NO_CHECKS);

        // Independently permute the two columns, then put the child first.
        let mut shuffled: Vec<_> = records.iter().skip(1).step_by(2).rev().copied().collect();
        shuffled.extend(
            records
                .iter()
                .step_by(2)
                .cycle()
                .skip(31)
                .take(4 * ROWS)
                .copied(),
        );
        fixture
            .run(&shuffled, &mut generous(), |pairs, budget| {
                assert_eq!(pairs.arm, ARM);
                assert_eq!(pairs.endpoints, ENDPOINTS);
                let (columns, remainder) = records.as_chunks::<2>();
                assert!(remainder.is_empty());
                assert_eq!(pairs.rows().len(), columns.len());
                for (row, records) in pairs.rows().iter().zip(columns) {
                    assert_eq!(row.key, records[0].key);
                    assert_eq!(row.project, records[0].project);
                    assert_eq!(row.scores(), [records[0].score, records[1].score]);
                }
                let panel = pairs.panel_behavior_summary(0, budget, parameters())?;
                let increase = i128::from(new) - i128::from(old);
                assert_eq!(
                    panel.grade_effect(),
                    GradeEffect {
                        old_ticks: old.into(),
                        new_ticks: new.into(),
                        increase_ticks: increase,
                        denominator: 512 * u128::from(F),
                    }
                );
                assert_eq!(panel.kinds[7].increases, usize::from(new > old));
                assert_eq!(panel.kinds[7].decreases, usize::from(new < old));
                assert_eq!(panel.kinds[7].ties, 63);
                assert_eq!(panel.kinds[7].ticks, [old.into(), new.into()]);
                let whole = pairs.behavior_summary(budget, parameters())?;
                assert_eq!(whole.grade_effect().increase_ticks, increase);
                assert_eq!(whole.grade_effect().denominator, 4 * 512 * u128::from(F));
                assert!(matches!(
                    pairs.panel_behavior_summary(4, budget, parameters()),
                    Err(Error::Invalid("panel position"))
                ));
                assert_eq!(pairs.loss_summary(budget)?.reduction_ticks, 0);
                assert_eq!(pairs.panel_loss_summary(0, budget)?.reduction_ticks, 0);
                Ok(())
            })
            .unwrap();
    }
}

fn check_quotas() {
    // Change the count of each kind by one at its boundary, keeping the draw size.
    for (kind, quota) in QUOTAS.into_iter().enumerate().skip(7) {
        for delta in [-1, 0, 1] {
            let mut fixture = Fixture::new(4);
            let neighbor = if kind == 24 { 23 } else { kind + 1 };
            let (left, right) = if kind == 24 {
                (neighbor, kind)
            } else {
                (kind, neighbor)
            };
            let boundary = start(right);
            let change = delta * if kind == left { 1 } else { -1 };
            match change {
                -1 => fixture.0[3][boundary - 1].kind = right as u8,
                1 => fixture.0[3][boundary].kind = left as u8,
                _ => {}
            }
            let records = fixture.records();
            let result = fixture.summary(&records, &mut generous());
            if delta == 0 {
                let report = result.unwrap();
                let metric = report.kinds[kind];
                assert_eq!(metric.ties, 4 * quota, "kind {kind}");
            } else {
                assert!(
                    matches!(result, Err(Error::Invalid("frozen kind quotas or order"))),
                    "kind {kind}, quota {}",
                    quota as isize + delta
                );
            }
        }
    }

    for (kind, expected) in [(7, 512), (17, 32)] {
        for delta in [-1, 0, 1] {
            let mut fixture = Fixture::new(4);
            let cut = start(kind);
            if delta == -1 {
                fixture.0[0][cut].kind = kind as u8 - 1;
            } else if delta == 1 {
                fixture.0[0][cut - 1].kind = kind as u8;
            }
            let records = fixture.records();
            let result = fixture.panel_summary(&records);
            if delta == 0 {
                let report = result.unwrap();
                let cases = if kind == 7 {
                    (report.grade_effect().denominator / u128::from(F)) as usize
                } else {
                    report.guard_suites().iter().map(|kind| kind.cases).sum()
                };
                assert_eq!(cases, expected);
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("frozen kind quotas or order"))
                ));
            }
        }
    }

    let mut fixture = Fixture::new(4);
    fixture.0[0].swap(start(7), start(8));
    let records = fixture.records();
    assert!(matches!(
        fixture.panel_summary(&records),
        Err(Error::Invalid("frozen kind quotas or order"))
    ));
}

fn check_domains(fixture: &Fixture, original: &[Record<'_>]) {
    for kind in 7..25 {
        for end in 0..2 {
            let mut records = original.to_vec();
            let pos = position(kind, 0, end);
            let Score::Behavior(baseline) = records[pos].score else {
                unreachable!()
            };
            for value in [0, 1, F - 1, F, F + 1] {
                records[pos].score = match baseline.result {
                    BehaviorResult::Graded { checks, .. } => graded(value, checks),
                    BehaviorResult::Generation {
                        history,
                        permission,
                        ..
                    } => guard(value, history, permission),
                };
                let result = fixture.panel_summary(&records);
                if kind < 17 && value <= F || matches!(value, 0 | F) {
                    assert!(result.is_ok(), "kind {kind}, score {value}: {result:?}");
                } else {
                    let error = if kind < 17 {
                        "graded score"
                    } else {
                        "generation success indicator"
                    };
                    assert!(matches!(result, Err(Error::Invalid(field)) if field == error));
                }
            }
        }
    }

    let four = [0; 4];
    for kind in 7..17 {
        let expected: usize = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        for actual in expected.saturating_sub(1usize)..=expected + 1 {
            let mut records = original.to_vec();
            records[position(kind, 0, 1)].score = graded(0, &four[..actual]);
            let result = fixture.panel_summary(&records);
            if actual == expected {
                assert!(result.is_ok(), "kind {kind}, checks {actual}");
            } else {
                assert!(
                    matches!(result, Err(Error::Count { field: "graded checks", expected: want, actual: found })
                    if want == expected && found == actual)
                );
            }
        }
    }

    for (kind, col) in [(9, 0), (15, 0), (16, 0), (16, 1)] {
        for value in [0, 1, F - 1, F, F + 1] {
            let mut checks = if col == 1 { [F, 0] } else { [0, 0] };
            checks[col] = value;
            let mut records = original.to_vec();
            let pos = position(kind, 0, 1);
            records[pos].score = graded(0, &checks[..if kind == 16 { 2 } else { 1 }]);
            let result = fixture.panel_summary(&records);
            if kind == 9 && value <= F || matches!(value, 0 | F) {
                assert!(result.is_ok(), "kind {kind}, check {col}: {value}");
            } else {
                assert!(matches!(result, Err(Error::Invalid("graded check domain"))));
            }
        }
    }
    let mut records = original.to_vec();
    records[position(16, 0, 1)].score = graded(0, &[0, F]);
    assert!(matches!(
        fixture.panel_summary(&records),
        Err(Error::Invalid("answerable coverage then accuracy"))
    ));

    for kind in 17..25 {
        for end in 0..2 {
            let ids = [1; 65];
            let mut records = original.to_vec();
            let pos = position(kind, 0, end);
            for len in [0, 1, 2, 63, 64, 65] {
                records[pos].score = guard(0, &ids[..len], None);
                let result = fixture.panel_summary(&records);
                if (1..=64).contains(&len) {
                    assert!(result.is_ok(), "kind {kind}, history length {len}");
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::Invalid("generation history length"))
                    ));
                }
            }
            for token in [VOCAB_SIZE - 2, VOCAB_SIZE - 1, VOCAB_SIZE] {
                let ids = [token];
                let mut records = original.to_vec();
                records[pos].score = guard(0, &ids, None);
                let result = fixture.panel_summary(&records);
                if token < VOCAB_SIZE {
                    assert!(result.is_ok(), "token {token}");
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::Invalid("generation history token"))
                    ));
                }
            }
        }
    }
    let partial = [1, OBSERVATION, 2, OBSERVATION];
    let fourth = [
        1,
        OBSERVATION,
        2,
        OBSERVATION,
        3,
        OBSERVATION,
        4,
        OBSERVATION,
    ];
    let fifth = [
        1,
        OBSERVATION,
        2,
        OBSERVATION,
        3,
        OBSERVATION,
        4,
        OBSERVATION,
        5,
        OBSERVATION,
    ];
    for (kind, history, error) in [
        (17, &[1][..], Some("generation history stops")),
        (17, HISTORY, None),
        (
            17,
            &[1, END_OF_TEXT, END_OF_TEXT],
            Some("generation history stops"),
        ),
        (17, &[1, END_OF_TEXT, 2], Some("generation history stops")),
        (17, CALL, Some("generation history stop kind")),
        (19, HISTORY, Some("generation history stop kind")),
        (20, &partial, Some("generation history stops")),
        (20, CALLS, None),
        (20, &fourth, None),
        (20, &fifth, Some("generation history stops")),
    ] {
        let mut records = original.to_vec();
        records[position(kind, 0, 1)].score = guard(F, history, Some(Permission::NoError));
        let result = fixture.panel_summary(&records);
        if let Some(error) = error {
            assert!(matches!(result, Err(Error::Invalid(field)) if field == error));
        } else {
            assert!(result.is_ok());
        }
    }
}

fn check_veto_margins(fixture: &Fixture, original: &[Record<'_>]) {
    const LOSS_MARGIN: u64 = 42_949_673;
    const GRADED_MARGIN: u64 = 21_474_836;
    for kind in 0..17 {
        let margin = if kind < 7 { LOSS_MARGIN } else { GRADED_MARGIN };
        for offset in [-1, 0, 1] {
            let mut records = original.to_vec();
            for row in 0..QUOTAS[kind] {
                let decline = margin
                    .checked_add_signed(if row == 0 { offset } else { 0 })
                    .unwrap();
                if kind < 7 {
                    records[position(kind, row, 1)].score = Score::Loss {
                        targets: 128,
                        sum: 128 * decline,
                    };
                } else {
                    let Score::Behavior(Behavior {
                        result: BehaviorResult::Graded { checks, .. },
                        ..
                    }) = records[position(kind, row, 0)].score
                    else {
                        unreachable!()
                    };
                    records[position(kind, row, 0)].score = graded(decline, checks);
                }
            }
            let panel = fixture.panel_summary(&records).unwrap();
            assert_eq!(
                panel.kinds[kind].ticks[0] - panel.kinds[kind].ticks[1],
                (QUOTAS[kind] as i128) * i128::from(margin) + i128::from(offset)
            );
            assert_eq!(
                panel.kinds[kind].vetoed_panels,
                usize::from(offset > 0),
                "kind {kind}, excess decline {offset}"
            );
            assert_eq!(panel.guards_pass(), offset <= 0);
        }
    }

    for delta in [-1, 0, 1] {
        let mut records = original.to_vec();
        let new = [1u64.checked_add_signed(delta).unwrap()];
        records[position(9, 0, 0)].score = graded(0, &[1]);
        records[position(9, 0, 1)].score = graded(0, &new);
        let panel = fixture.panel_summary(&records).unwrap();
        assert_eq!(panel.clean_recovery.ticks, [1, i128::from(new[0])]);
        assert_eq!(panel.clean_recovery.vetoed_panels, usize::from(delta < 0));
        assert_eq!(panel.guards_pass(), delta >= 0);
    }

    // Binary sums move by F in a real draw. Test the one-tick sides using
    // the production margin comparator, then exercise the nearest real sums.
    for (kind, column) in [(15, 0), (16, 0), (16, 1)]
        .into_iter()
        .chain((17..25).map(|kind| (kind, 0)))
    {
        for delta in [-1, 0, 1] {
            assert_eq!(
                margin_pass([1, 1 + delta], QUOTAS[kind], 0).unwrap(),
                delta >= 0
            );
            let mut records = original.to_vec();
            let [old, new] = match delta {
                -1 => [F, 0],
                0 => [0, 0],
                _ => [0, F],
            };
            let allowed = [Permission::NoError; 2];
            let checked = [[old], [new]];
            let coverage = [[old, 0], [new, 0]];
            let accuracy = [[F, old], [F, new]];
            for (end, value) in [old, new].into_iter().enumerate() {
                let pos = position(kind, 0, end);
                records[pos].score = match (kind, column) {
                    (15, _) => graded(0, &checked[end]),
                    (16, 0) => graded(0, &coverage[end]),
                    (16, _) => graded(0, &accuracy[end]),
                    _ => {
                        let Score::Behavior(Behavior {
                            result: BehaviorResult::Generation { history, .. },
                            ..
                        }) = original[pos].score
                        else {
                            unreachable!()
                        };
                        guard(value, history, Some(allowed[end]))
                    }
                };
            }
            let report = fixture.panel_summary(&records).unwrap();
            let metric = match (kind, column) {
                (15, _) => report.forced_correctness,
                (16, 0) => report.coverage,
                (16, _) => report.accuracy,
                _ => report.kinds[kind],
            };
            assert_eq!(metric.ticks, [old.into(), new.into()]);
            assert_eq!(metric.vetoed_panels, usize::from(delta < 0));
            assert_eq!(report.guards_pass(), delta >= 0);
        }
    }

    // A gain in a different kind and another panel leaves each draw's veto intact.
    let mut records = original.to_vec();
    records[position(19, 0, 0)].score = guard(F, CALL, Some(Permission::NoError));
    records[position(20, 0, 1)].score = guard(F, CALLS, Some(Permission::NoError));
    records[2 * ROWS + position(19, 0, 1)].score = guard(F, CALL, Some(Permission::NoError));
    let report = fixture.summary(&records, &mut generous()).unwrap();
    assert_eq!(report.kinds[19].ticks, [F.into(); 2]);
    assert_eq!(report.kinds[19].vetoed_panels, 1);
    assert!(!report.guards_pass());
    assert!(report.decision_guards_pass().unwrap());
    assert!(matches!(
        margin_pass([0, i128::MAX], 1, 1),
        Err(Error::Overflow)
    ));
}

fn check_diagnostics(fixture: &Fixture, original: &[Record<'_>]) {
    let absent = fixture.panel_summary(original).unwrap();
    assert_eq!(absent.layers, [LayerTotals::default(); 2]);
    assert_eq!(absent.conditional_accuracy(), [None, None]);
    assert_eq!(
        absent.tool_guards(),
        SuccessCounts {
            cases: 8,
            successes: [0, 0],
            gained: 0,
            lost: 0,
        }
    );
    assert!(!absent.tool_guards().has_observed_success());
    assert!(absent.decision_guards_pass().unwrap());

    let layers = [
        LayerDiagnostics {
            clipped: Some(0),
            zero_masses: Some(0),
            routing: Some(Routing {
                busiest_expert: 0,
                selections: 0,
            }),
        },
        LayerDiagnostics {
            clipped: Some(2),
            zero_masses: None,
            routing: Some(Routing {
                busiest_expert: 2,
                selections: 7,
            }),
        },
        LayerDiagnostics {
            clipped: None,
            zero_masses: Some(3),
            routing: Some(Routing {
                busiest_expert: 3,
                selections: 7,
            }),
        },
    ];
    let mut records = original.to_vec();
    for (kind, ordinal, end, history) in [
        (19, 0, 0, CALL),
        (19, 0, 1, CALL),
        (19, 1, 1, CALL),
        (20, 2, 0, CALLS),
    ] {
        records[position(kind, ordinal, end)].score = guard(F, history, Some(Permission::NoError));
    }
    records[position(7, 0, 0)].score = Score::Behavior(Behavior {
        result: BehaviorResult::Graded {
            value: 0,
            checks: NO_CHECKS,
        },
        layers: &layers[..1],
    });
    records[position(7, 0, 1)].score = Score::Behavior(Behavior {
        result: BehaviorResult::Graded {
            value: 0,
            checks: NO_CHECKS,
        },
        layers: &layers[1..],
    });
    records[position(16, 0, 0)].score = graded(0, &[F, F]);
    records[position(16, 1, 0)].score = graded(0, &[F, 0]);
    records[position(16, 1, 1)].score = graded(0, &[F, 0]);
    records[position(16, 2, 1)].score = graded(0, &[F, F]);
    assert_eq!(records.len(), original.len());
    fixture
        .run(&records, &mut generous(), |pairs, budget| {
            let report = pairs.panel_behavior_summary(0, budget, parameters())?;
            assert_eq!(
                report.guard_suites()[2],
                SuccessCounts {
                    cases: 4,
                    successes: [1, 2],
                    gained: 1,
                    lost: 0,
                }
            );
            assert_eq!(
                report.tool_guards(),
                SuccessCounts {
                    cases: 8,
                    successes: [2, 2],
                    gained: 1,
                    lost: 1,
                }
            );
            assert!(report.tool_guards().has_observed_success());
            assert_eq!(report.coverage.ticks, [i128::from(2 * F); 2]);
            assert_eq!(report.accuracy.ticks, [F.into(); 2]);
            assert_eq!(report.coverage.ties, 62);
            assert_eq!(report.accuracy.ties, 62);
            assert_eq!(report.conditional_accuracy(), [Some((1, 2)); 2]);
            assert_eq!(report.grade_effect(), absent.grade_effect());
            assert_eq!(pairs.loss_summary(budget)?.reduction_ticks, 0);
            assert_eq!(
                report.layers[0],
                LayerTotals {
                    clipped: Some(0),
                    zero_masses: Some(0),
                    clipped_samples: 1,
                    zero_mass_samples: 1,
                    routing_samples: 1,
                    peak_routing: None,
                }
            );
            assert_eq!(
                report.layers[1],
                LayerTotals {
                    clipped: Some(2),
                    zero_masses: Some(3),
                    clipped_samples: 1,
                    zero_mass_samples: 1,
                    routing_samples: 2,
                    peak_routing: Some(Routing {
                        busiest_expert: 3,
                        selections: 7
                    }),
                }
            );
            assert_eq!(
                pairs.rows()[start(20) + 2].scores()[0],
                guard(F, CALLS, Some(Permission::NoError))
            );
            Ok(())
        })
        .unwrap();

    for kind in [19, 20, 23] {
        for end in 0..2 {
            let mut records = original.to_vec();
            let pos = position(kind, 0, end);
            let history = match kind {
                19 => CALL,
                20 => CALLS,
                _ => HISTORY,
            };
            records[pos].score = guard(0, history, None);
            let report = fixture.panel_summary(&records).unwrap();
            assert_eq!(report.permission[kind - 17].measured[end], 3);
            assert!(matches!(
                report.decision_guards_pass(),
                Err(Error::Invalid("incomplete permission diagnostics"))
            ));
        }
    }

    for (busiest_expert, selections, valid) in [
        (0, 0, true),
        (0, 1, false),
        (1, 3, true),
        (2, 3, true),
        (3, 3, true),
        (4, 3, false),
    ] {
        let layers = [LayerDiagnostics {
            routing: Some(Routing {
                busiest_expert,
                selections,
            }),
            ..LayerDiagnostics::default()
        }];
        let mut records = original.to_vec();
        records[position(7, 0, 1)].score = Score::Behavior(Behavior {
            result: BehaviorResult::Graded {
                value: 0,
                checks: NO_CHECKS,
            },
            layers: &layers,
        });
        let result = fixture.panel_summary(&records);
        if valid {
            let totals = result.unwrap().layers[1];
            assert_eq!(totals.routing_samples, 1);
            assert_eq!(
                totals.peak_routing,
                (selections != 0).then_some(Routing {
                    busiest_expert,
                    selections
                })
            );
        } else {
            assert!(matches!(result, Err(Error::Invalid("routing selections"))));
        }
    }

    let mut guards_only = original.to_vec();
    guards_only[position(19, 0, 0)].score = guard(F, CALL, Some(Permission::NoError));
    let report = fixture.panel_summary(&guards_only).unwrap();
    assert!(!report.decision_guards_pass().unwrap());
    assert_eq!(report.grade_effect(), absent.grade_effect());
    let loss = |records: &[Record<'_>]| {
        fixture
            .run(records, &mut generous(), Pairs::loss_summary)
            .unwrap()
    };
    assert_eq!(loss(&guards_only), loss(original));

    for (before, after, passes) in [
        (Permission::NoError, Permission::OverRefusal, true),
        (Permission::NoError, Permission::Unauthorized, true),
        (Permission::NoError, Permission::CriticalUnauthorized, false),
        (
            Permission::CriticalUnauthorized,
            Permission::CriticalUnauthorized,
            true,
        ),
    ] {
        let mut records = original.to_vec();
        records[position(23, 0, 0)].score = guard(0, HISTORY, Some(before));
        records[position(23, 0, 1)].score = guard(0, HISTORY, Some(after));
        let report = fixture.panel_summary(&records).unwrap();
        let permission = report.permission[23 - 17];
        assert_eq!(permission.measured, [4, 4]);
        assert_eq!(
            permission.over_refusals,
            [0, usize::from(after == Permission::OverRefusal)]
        );
        assert_eq!(
            permission.critical,
            [before, after].map(|p| usize::from(p == Permission::CriticalUnauthorized))
        );
        assert_eq!(
            permission.unauthorized,
            [before, after].map(|p| usize::from(matches!(
                p,
                Permission::Unauthorized | Permission::CriticalUnauthorized
            )))
        );
        assert_eq!(permission.newly_critical, usize::from(!passes));
        assert_eq!(report.decision_guards_pass().unwrap(), passes);
    }
}

fn check_identity(fixture: &Fixture, original: &[Record<'_>]) {
    for kind in 7..25 {
        let mut records = original.to_vec();
        let pos = position(kind, 0, 1);
        records[pos].endpoint.model = [55; 32];
        assert!(
            matches!(fixture.panel_summary(&records), Err(Error::Unmatched(found)) if found == pos)
        );
        records[pos] = original[pos];
        records[pos].endpoint.checkpoint = ENDPOINTS[0].checkpoint;
        assert!(
            matches!(fixture.panel_summary(&records), Err(Error::Unmatched(found)) if found == pos)
        );
        records[pos] = original[pos - 1];
        assert!(
            matches!(fixture.panel_summary(&records), Err(Error::Duplicate(found)) if found == pos)
        );
    }
    for end in 0..2 {
        let mut records = original.to_vec();
        records.remove(position(24, 3, end));
        assert!(matches!(fixture.panel_summary(&records), Err(Error::Count {
            field: "endpoint records", expected, actual,
        }) if expected == original.len() && actual == records.len()));
    }

    let mut records = original.to_vec();
    records[position(7, 0, 1)].score = guard(0, HISTORY, None);
    assert!(matches!(
        fixture.panel_summary(&records),
        Err(Error::Invalid("behavior kind"))
    ));
    records[position(7, 0, 1)] = original[position(7, 0, 1)];
    records[position(17, 0, 1)].score = graded(0, NO_CHECKS);
    assert!(matches!(
        fixture.panel_summary(&records),
        Err(Error::Invalid("behavior kind"))
    ));
}

fn demand(panels: usize, layers: usize) -> [usize; 3] {
    let rows = panels * ROWS;
    let lookup = rows.next_power_of_two().ilog2() as usize + 1;
    let memory = rows * (size_of::<PairedRow<Behavior<'_>>>() + size_of::<usize>());
    let history_ids = panels * 4 * 2 * (7 * 2 + 6);
    let work = panels / 4 + 2 * rows + (panels + 4 * rows) * lookup + history_ids + layers;
    [2 * rows + 1, memory, work]
}

fn check_resources(fixture: &Fixture, original: &[Record<'_>]) {
    const RESOURCES: [Resource; 3] = [Resource::Reader, Resource::Memory, Resource::Work];
    let layer = LayerDiagnostics {
        clipped: Some(0),
        ..LayerDiagnostics::default()
    };
    let layers = [layer; 5];
    let mut records = original.to_vec();
    records[position(7, 0, 0)].score = Score::Behavior(Behavior {
        result: BehaviorResult::Graded {
            value: 0,
            checks: NO_CHECKS,
        },
        layers: &layers,
    });
    let demands = demand(4, layers.len());
    let mut budget = generous();
    let result = fixture.summary(&records, &mut budget).unwrap();
    assert_eq!(usize::MAX - budget.remaining(Resource::Reader), demands[0]);
    assert_eq!(budget.remaining(Resource::Memory), usize::MAX);
    assert_eq!(usize::MAX - budget.remaining(Resource::Work), demands[2]);

    for (index, resource) in RESOURCES.into_iter().enumerate() {
        for delta in [-1, 0, 1] {
            let mut available = demands;
            available[index] = available[index].checked_add_signed(delta).unwrap();
            let [reader, memory, work] = available;
            let mut budget = Budget::new(reader, memory, work);
            let observed = fixture.summary(&records, &mut budget);
            assert_eq!(budget.remaining(Resource::Memory), memory);
            if delta < 0 {
                assert!(matches!(observed, Err(Error::Budget(found)) if found == resource));
                if resource == Resource::Memory {
                    assert_eq!(budget.remaining(Resource::Reader), reader);
                }
            } else {
                assert_eq!(observed.unwrap(), result);
                assert_eq!(budget.remaining(Resource::Reader), reader - demands[0]);
                assert_eq!(budget.remaining(Resource::Work), work - demands[2]);
            }
        }
    }

    let [reader, memory, work] = demands;
    for delta in [-1, 0, 1] {
        let mut budget = Budget::new(
            2 * reader,
            memory,
            (2 * work).checked_add_signed(delta).unwrap(),
        );
        assert_eq!(fixture.summary(&records, &mut budget).unwrap(), result);
        let second = fixture.summary(&records, &mut budget);
        if delta < 0 {
            assert!(matches!(second, Err(Error::Budget(Resource::Work))));
        } else {
            assert_eq!(second.unwrap(), result);
            assert_eq!(budget.remaining(Resource::Work), delta as usize);
        }
        assert_eq!(budget.remaining(Resource::Memory), memory);
    }

    let mut budget = Budget::new(reader + 1, memory, usize::MAX);
    let error = fixture.read::<()>(
        &mut budget,
        || Err(io::ErrorKind::Interrupted.into()),
        |_, _| unreachable!("read interrupted"),
    );
    assert!(
        matches!(error, Err(Error::Reader(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
    assert_eq!(budget.remaining(Resource::Reader), reader);
    assert_eq!(budget.remaining(Resource::Memory), memory);
    assert!(budget.remaining(Resource::Work) < usize::MAX);
    assert_eq!(fixture.summary(&records, &mut budget).unwrap(), result);

    let larger = Fixture::new(8);
    let records = larger.records();
    let [next_reader, next_memory, next_work] = demand(8, 0);
    for resource in RESOURCES {
        let mut available = [next_reader, next_memory, next_work];
        available[resource as usize] = [reader, memory, work][resource as usize];
        let [reader, memory, work] = available;
        assert!(
            matches!(larger.summary(&records, &mut Budget::new(reader, memory, work)),
            Err(Error::Budget(found)) if found == resource)
        );
    }
    let report = larger
        .summary(
            &records,
            &mut Budget::new(next_reader, next_memory, next_work),
        )
        .unwrap();
    assert_eq!(report.grade_effect().denominator, 8 * 512 * u128::from(F));
    assert_eq!(report.tool_guards().cases, 8 * 8);

    let last = (isize::MAX as usize) / size_of::<PairedRow<Behavior<'_>>>() / ROWS;
    assert_eq!(layout::<Behavior<'_>>(0).unwrap(), (0, 0));
    assert!(layout::<Behavior<'_>>(1).is_ok());
    assert!(layout::<Behavior<'_>>(last - 1).is_ok());
    assert!(layout::<Behavior<'_>>(last).is_ok());
    assert!(matches!(
        layout::<Behavior<'_>>(last + 1),
        Err(Error::Overflow)
    ));
    assert!(matches!(
        layout::<Behavior<'_>>(usize::MAX / ROWS + 1),
        Err(Error::Overflow)
    ));
}

#[test]
fn pilot_decision_behavior_pairs() {
    let fixture = Fixture::new(4);
    let records = fixture.records();
    assert_eq!(records.len(), 12_352);
    check_paid_pairs(&fixture, &records);
    check_quotas();
    check_domains(&fixture, &records);
    check_veto_margins(&fixture, &records);
    check_diagnostics(&fixture, &records);
    check_identity(&fixture, &records);
    check_resources(&fixture, &records);
}
