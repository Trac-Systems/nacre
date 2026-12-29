#[path = "../src/analysis.rs"]
#[allow(
    dead_code,
    reason = "The shared analysis also exposes per-panel summaries"
)]
mod analysis;

use std::mem::size_of;

use analysis::behavior::{Behavior, BehaviorResult, Permission};
use analysis::effect::{CheckedPolicy, PolicyPanel, Ratio, check_row_allowance};
use analysis::retention::{
    Comparisons, PanelInput, PinnedEndpoint, Report, RunInput, report, retention_contrast,
};
use analysis::{
    Budget, Endpoint, Error, FrozenPack, FrozenPanel, FrozenRow, Observation, PairedRow, Resource,
    RowKey, Score, layout,
};
use nacre_codec::Hash;
use nacre_exam::QUOTAS;
use nacre_rules::ParameterTable;
use nacre_text::{END_OF_TEXT, OBSERVATION};

const ROWS: usize = 1544;
const F: u64 = 1 << 32;
const ARM: Hash = [27; 32];
const PINS: [PinnedEndpoint; 3] = [
    PinnedEndpoint {
        endpoint: Endpoint {
            checkpoint: [1; 32],
            model: [11; 32],
        },
        height: 0,
        checked_tip: 0,
    },
    PinnedEndpoint {
        endpoint: Endpoint {
            checkpoint: [2; 32],
            model: [12; 32],
        },
        height: 1008,
        checked_tip: 1032,
    },
    PinnedEndpoint {
        endpoint: Endpoint {
            checkpoint: [3; 32],
            model: [13; 32],
        },
        height: 2016,
        checked_tip: 2040,
    },
];

const RESOURCES: [Resource; 3] = [Resource::Reader, Resource::Memory, Resource::Work];
type Record = Observation<Behavior<'static>>;

fn id(tag: u8, value: usize) -> Hash {
    let mut hash = [tag; 32];
    hash[..8].copy_from_slice(&(value as u64).to_le_bytes());
    hash
}

fn score(kind: usize, loss: i64, grade: i64) -> Score<Behavior<'static>> {
    if kind < 7 {
        return Score::Loss {
            targets: 128,
            sum: u64::try_from(20 - loss).unwrap() * 128 * F,
        };
    }
    let result = if kind < 17 {
        BehaviorResult::Graded {
            value: u64::try_from(16 + grade).unwrap() * (F / 32),
            checks: match kind {
                9 | 15 => &[0],
                16 => &[F, F],
                _ => &[],
            },
        }
    } else {
        BehaviorResult::Generation {
            success: F,
            history: match kind {
                19 => &[1, OBSERVATION],
                20 => &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION],
                _ => &[1, END_OF_TEXT],
            },
            permission: matches!(kind, 19 | 20 | 23).then_some(Permission::NoError),
        }
    };
    Score::Behavior(Behavior {
        result,
        layers: &[],
    })
}

struct Fixture {
    pack: Hash,
    rows: Vec<Vec<FrozenRow>>,
    columns: [Vec<Record>; 3],
    policies: [Vec<PolicyPanel>; 3],
}

impl Fixture {
    fn new(tag: u8, panels: usize, loss: [i64; 3], grade: [i64; 3]) -> Self {
        let pack = id(tag, 0);
        let mut fixture = Self {
            pack,
            rows: Vec::new(),
            columns: std::array::from_fn(|_| Vec::new()),
            policies: std::array::from_fn(|_| Vec::new()),
        };
        for position in 0..panels {
            let panel = id(tag, 1 + position * 2);
            let draw = id(tag, 2 + position * 2);
            let mut rows = Vec::new();
            for (kind, quota) in QUOTAS.into_iter().enumerate() {
                for ordinal in 0..quota {
                    let row = FrozenRow {
                        kind: kind as u8,
                        ordinal: ordinal * 3 + 1,
                        family: id(tag, 1 + 2 * panels + position * ROWS + rows.len()),
                        project: id(90, (ordinal as usize + position) % 31),
                    };
                    rows.push(row);
                    for i in 0..3 {
                        fixture.columns[i].push(Observation {
                            key: RowKey {
                                pack,
                                panel,
                                draw,
                                kind: row.kind,
                                ordinal: row.ordinal,
                                family: row.family,
                            },
                            project: row.project,
                            arm: ARM,
                            endpoint: PINS[i].endpoint,
                            score: score(kind, loss[i], grade[i]),
                        });
                    }
                }
            }
            assert_eq!(rows.len(), ROWS);
            fixture.rows.push(rows);
            for (i, policy) in fixture.policies.iter_mut().enumerate() {
                // Inert independently supplied policy results, including vetoed draws.
                policy.push(PolicyPanel {
                    pack,
                    panel,
                    draw,
                    delta: i as i64 - position as i64,
                    se: (i + position) as u64,
                    guards_pass: position % 2 == 0,
                    quality_pass: false,
                });
            }
        }
        fixture
    }

    fn with_input<T>(&self, evaluate: impl FnOnce(PanelInput<'_, 'static>) -> T) -> T {
        let panels: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, rows)| FrozenPanel {
                id: id(self.pack[31], 1 + i * 2),
                draw: id(self.pack[31], 2 + i * 2),
                rows,
            })
            .collect();
        let packs = [FrozenPack {
            id: self.pack,
            additional_panels: panels.len() - 4,
            panels: &panels,
        }];
        let policy = |slot: usize, old: usize, new: usize| CheckedPolicy {
            arm: ARM,
            endpoints: [PINS[old].endpoint, PINS[new].endpoint],
            panels: &self.policies[slot],
        };
        evaluate(PanelInput {
            packs: &packs,
            columns: &self.columns.each_ref().map(Vec::as_slice),
            policy: Comparisons {
                final_genesis: policy(0, 0, 2),
                midpoint_genesis: policy(1, 0, 1),
                final_midpoint: policy(2, 1, 2),
            },
        })
    }
}

fn generous() -> Budget {
    Budget::new(usize::MAX, usize::MAX, usize::MAX)
}

fn run<'a>(
    input: PanelInput<'a, '_>,
    endpoints: &[PinnedEndpoint],
    budget: &mut Budget,
    row_allowance: usize,
) -> Result<Report<'a>, Error> {
    report(
        &RunInput {
            arm: ARM,
            endpoints,
            fresh_final: input,
            repeated_midpoint: None,
            preregistered_public: None,
        },
        budget,
        row_allowance,
        &ParameterTable::default(),
    )
}

fn measure<'a>(input: PanelInput<'a, '_>) -> Report<'a> {
    run(input, &PINS, &mut generous(), usize::MAX).unwrap()
}

fn ratio_eq(actual: Ratio, numerator: i128, denominator: i128) {
    assert_ne!(actual.denominator, 0);
    assert_eq!(
        actual.numerator * denominator,
        numerator * actual.denominator as i128
    );
}

fn check_effects(loss: [i64; 3], grade: [i64; 3]) {
    let mut fixture = Fixture::new(41, 4, loss, grade);
    for column in &mut fixture.columns {
        column.reverse();
    }
    fixture.with_input(|input| {
        let observed = measure(input);
        let effects = observed.fresh_final;
        for (pair, old, new, policy) in [
            (effects.final_genesis, 0, 2, input.policy.final_genesis),
            (
                effects.midpoint_genesis,
                0,
                1,
                input.policy.midpoint_genesis,
            ),
            (effects.final_midpoint, 1, 2, input.policy.final_midpoint),
        ] {
            let dloss = i128::from(loss[new] - loss[old]);
            let dgrade = i128::from(grade[new] - grade[old]);
            assert_eq!(pair.loss.denominator, 4 * 1000 * 128 * u128::from(F));
            assert_eq!(pair.grade.denominator, 4 * 512 * u128::from(F));
            assert_eq!(
                pair.loss.old_ticks,
                (20 - loss[old]) as u128 * pair.loss.denominator
            );
            assert_eq!(
                pair.loss.new_ticks,
                (20 - loss[new]) as u128 * pair.loss.denominator
            );
            assert_eq!(
                pair.loss.reduction_ticks,
                dloss * pair.loss.denominator as i128
            );
            assert_eq!(
                pair.grade.old_ticks * 32,
                (16 + grade[old]) as u128 * pair.grade.denominator
            );
            assert_eq!(
                pair.grade.new_ticks * 32,
                (16 + grade[new]) as u128 * pair.grade.denominator
            );
            assert_eq!(
                pair.grade.increase_ticks * 32,
                dgrade * pair.grade.denominator as i128
            );
            ratio_eq(pair.combined, 128 * dloss + dgrade, 128);
            assert_eq!(pair.policy, policy);
        }

        for (retention, [initial, middle, last], denominator) in [
            (observed.retention.loss, loss.map(i128::from), 1),
            (observed.retention.grade, grade.map(i128::from), 32),
            (
                observed.retention.combined,
                std::array::from_fn(|i| i128::from(128 * loss[i] + grade[i])),
                128,
            ),
        ] {
            let midpoint = middle - initial;
            let final_gain = last - initial;
            let change = last - middle;
            assert_eq!(midpoint + change, final_gain);
            if midpoint > 0 {
                ratio_eq(
                    retention.contrast.unwrap(),
                    5 * final_gain - 4 * midpoint,
                    5 * denominator,
                );
            } else {
                assert_eq!(retention.contrast, None);
            }
            if midpoint > 0 && change < 0 {
                ratio_eq(
                    retention.lost_gain.unwrap(),
                    midpoint - final_gain.max(0),
                    denominator,
                );
            } else {
                assert_eq!(retention.lost_gain, None);
            }
            assert_eq!(retention.late_gain, midpoint <= 0 && final_gain > 0);
        }
    });
}

fn check_pins(input: PanelInput<'_, '_>) {
    let mut four = PINS.to_vec();
    four.push(PINS[2]);
    for pins in [&PINS[..2], &PINS[..], &four[..]] {
        let mut budget = generous();
        let result = run(input, pins, &mut budget, usize::MAX);
        if pins.len() == 3 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::Count {
                field: "retention endpoints", expected: 3, actual,
            }) if actual == pins.len()));
            assert_eq!(budget.remaining(Resource::Reader), usize::MAX);
        }
    }

    for slot in 1..=2 {
        for delta in [-1, 0, 1] {
            let mut pins = PINS;
            pins[slot].height = pins[slot].height.checked_add_signed(delta).unwrap();
            let result = run(input, &pins, &mut generous(), usize::MAX);
            if delta == 0 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid("retention endpoint height"))
                ));
            }

            let mut pins = PINS;
            pins[slot].checked_tip = pins[slot].checked_tip.checked_add_signed(delta).unwrap();
            let result = run(input, &pins, &mut generous(), usize::MAX);
            if delta < 0 {
                assert!(matches!(result, Err(Error::Invalid("retention pin depth"))));
            } else {
                assert!(result.is_ok());
            }
        }
        let mut pins = PINS;
        pins[slot].checked_tip = pins[slot].height - 1;
        assert!(matches!(
            run(input, &pins, &mut generous(), usize::MAX),
            Err(Error::Invalid("retention pin depth"))
        ));
    }

    let mut pins = PINS;
    pins[0].checked_tip = 1;
    assert!(matches!(
        run(input, &pins, &mut generous(), usize::MAX),
        Err(Error::Invalid("retention pin depth"))
    ));
    let mut pins = PINS;
    pins[0].height = 1;
    assert!(matches!(
        run(input, &pins, &mut generous(), usize::MAX),
        Err(Error::Invalid("retention endpoint height"))
    ));
    for (old, new) in [(0, 1), (0, 2), (1, 2)] {
        let mut pins = PINS;
        pins[new].endpoint.checkpoint = pins[old].endpoint.checkpoint;
        assert!(matches!(
            run(input, &pins, &mut generous(), usize::MAX),
            Err(Error::Invalid("repeated checkpoint"))
        ));
    }
}

fn check_pair_inputs(input: PanelInput<'_, 'static>) {
    let &[genesis, midpoint, final_column] = input.columns else {
        panic!("fixture columns")
    };
    let four = [genesis, midpoint, final_column, final_column];
    for columns in [&four[..2], &four[..3], &four[..]] {
        let result = run(
            PanelInput { columns, ..input },
            &PINS,
            &mut generous(),
            usize::MAX,
        );
        if columns.len() == 3 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::Count {
                field: "retention score columns", expected: 3, actual,
            }) if actual == columns.len()));
        }
    }

    let check = |changed: &[Record]| {
        run(
            PanelInput {
                columns: &[genesis, midpoint, changed],
                ..input
            },
            &PINS,
            &mut generous(),
            usize::MAX,
        )
        .map(|_| ())
    };
    let last = final_column.len() - 1;
    let mut changed = final_column.to_vec();
    changed.pop();
    assert!(matches!(check(&changed), Err(Error::Count {
        field: "endpoint records", expected, actual,
    }) if expected == 2 * final_column.len() && actual == expected - 1));
    changed.push(final_column[last]);
    changed.push(final_column[last]);
    assert!(matches!(check(&changed), Err(Error::Count {
        field: "endpoint records", expected, actual,
    }) if expected == 2 * final_column.len() && actual == expected + 1));
    changed.pop();

    for change in [
        |r: &mut Record| r.endpoint.checkpoint[0] ^= 1,
        |r: &mut Record| r.endpoint.model[0] ^= 1,
        |r: &mut Record| r.key.pack[0] ^= 1,
        |r: &mut Record| r.key.draw[0] ^= 1,
        |r: &mut Record| r.key.panel[0] ^= 1,
        |r: &mut Record| r.key.ordinal += 1,
        |r: &mut Record| r.key.family[0] ^= 1,
        |r: &mut Record| r.project[0] ^= 1,
        |r: &mut Record| r.arm[0] ^= 1,
    ] {
        change(&mut changed[last]);
        assert!(
            matches!(check(&changed), Err(Error::Unmatched(found)) if found == 2 * final_column.len() - 1)
        );
        changed[last] = final_column[last];
    }
    changed[last] = changed[0];
    assert!(
        matches!(check(&changed), Err(Error::Duplicate(found)) if found == 2 * final_column.len() - 1)
    );
    changed[last] = final_column[last];

    for targets in [127, 128, 129] {
        changed[0].score = Score::Loss { targets, sum: 0 };
        let observed = check(&changed);
        if targets == 128 {
            assert!(observed.is_ok());
        } else {
            assert!(matches!(observed, Err(Error::Targets(actual)) if actual == targets));
        }
    }
    for sum in [0, 1, 128 * 525 * F - 1, 128 * 525 * F, 128 * 525 * F + 1] {
        changed[0].score = Score::Loss { targets: 128, sum };
        let observed = check(&changed);
        if sum <= 128 * 525 * F {
            assert!(observed.is_ok());
        } else {
            assert!(matches!(observed, Err(Error::RawLoss(actual)) if actual == sum));
        }
    }

    changed[0] = final_column[0];
    let clean_recovery = 1000 + 64 + 48;
    for (value, checks) in [
        (F - 1, &[0][..]),
        (F, &[0][..]),
        (F + 1, &[0][..]),
        (0, &[][..]),
        (0, &[0, 0][..]),
    ] {
        changed[clean_recovery].score = Score::Behavior(Behavior {
            result: BehaviorResult::Graded { value, checks },
            layers: &[],
        });
        let result = check(&changed);
        if value > F {
            assert!(matches!(result, Err(Error::Invalid("graded score"))));
        } else if checks.len() != 1 {
            assert!(matches!(result, Err(Error::Count {
                field: "graded checks", expected: 1, actual,
            }) if actual == checks.len()));
        } else {
            assert!(result.is_ok());
        }
    }
    changed[clean_recovery] = final_column[clean_recovery];

    for (slot, good) in [
        (1512, &[1, END_OF_TEXT][..]),
        (1524, &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION][..]),
    ] {
        let Score::Behavior(behavior) = final_column[slot].score else {
            panic!("guard fixture")
        };
        let BehaviorResult::Generation { permission, .. } = behavior.result else {
            panic!("generation fixture")
        };
        for history in [&good[..0], good, &good[..good.len() - 1]] {
            changed[slot].score = Score::Behavior(Behavior {
                result: BehaviorResult::Generation {
                    success: F,
                    history,
                    permission,
                },
                ..behavior
            });
            let observed = check(&changed);
            if history == good {
                assert!(observed.is_ok());
            } else {
                assert!(matches!(
                    observed,
                    Err(Error::Invalid(
                        "generation history length" | "generation history stops"
                    ))
                ));
            }
        }
        changed[slot] = final_column[slot];
    }

    let mut policy = input.policy;
    let good = policy.final_midpoint.panels;
    let mut extra = good.to_vec();
    extra.push(good[0]);
    for panels in [&good[..3], good, &extra[..]] {
        policy.final_midpoint.panels = panels;
        let result = run(
            PanelInput { policy, ..input },
            &PINS,
            &mut generous(),
            usize::MAX,
        );
        if panels.len() == 4 {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(result, Err(Error::Count { field: "policy panels", expected: 4, actual })
                if actual == panels.len())
            );
        }
    }

    for change in [
        |p: &mut PolicyPanel| p.pack[0] ^= 1,
        |p: &mut PolicyPanel| p.panel[0] ^= 1,
        |p: &mut PolicyPanel| p.draw[0] ^= 1,
    ] {
        let mut wrong = good.to_vec();
        change(wrong.last_mut().unwrap());
        let policy = Comparisons {
            final_midpoint: CheckedPolicy {
                panels: &wrong,
                ..input.policy.final_midpoint
            },
            ..input.policy
        };
        assert!(matches!(
            run(
                PanelInput { policy, ..input },
                &PINS,
                &mut generous(),
                usize::MAX
            ),
            Err(Error::Invalid("policy pack, panel or draw coverage"))
        ));
    }

    let mut policy = input.policy;
    policy.midpoint_genesis.endpoints.swap(0, 1);
    assert!(matches!(
        run(
            PanelInput { policy, ..input },
            &PINS,
            &mut generous(),
            usize::MAX
        ),
        Err(Error::Invalid("policy arm or ordered endpoints"))
    ));

    let pack = &input.packs[0];
    let original = &pack.panels[0];
    let mut rows = original.rows.to_vec();
    rows.push(rows[0]);
    for count in [ROWS - 1, ROWS, ROWS + 1] {
        let panels = std::array::from_fn::<_, 4, _>(|i| {
            let panel = &pack.panels[i];
            FrozenPanel {
                id: panel.id,
                draw: panel.draw,
                rows: if i == 0 { &rows[..count] } else { panel.rows },
            }
        });
        let packs = [FrozenPack {
            panels: &panels,
            ..*pack
        }];
        let result = run(
            PanelInput {
                packs: &packs,
                ..input
            },
            &PINS,
            &mut generous(),
            usize::MAX,
        );
        if count == ROWS {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(result, Err(Error::Count { field: "rows per panel", expected: ROWS, actual })
                if actual == count)
            );
        }
    }
}

fn check_diagnostics() {
    fn with_diagnostics<'a>(study: &RunInput<'a, '_, '_>) -> Result<Report<'a>, Error> {
        report(study, &mut generous(), 5 * ROWS, &ParameterTable::default())
    }

    let fresh = Fixture::new(41, 4, [0, 10, 0], [0, 0, -2]);
    let repeat = Fixture::new(42, 4, [0, 3, 5], [0, 2, 5]);
    let public = Fixture::new(43, 5, [0, 1, 4], [0, 1, 2]);
    fresh.with_input(|fresh_final| repeat.with_input(|repeated_midpoint| {
        public.with_input(|preregistered_public| {
            let study = RunInput {
                arm: ARM,
                endpoints: &PINS,
                fresh_final,
                repeated_midpoint: Some(repeated_midpoint),
                preregistered_public: Some(preregistered_public),
            };
            let observed = with_diagnostics(&study).unwrap();
            let blind = measure(fresh_final);
            assert_eq!(observed.fresh_final, blind.fresh_final);
            assert_eq!(observed.retention, blind.retention);
            let repeat = observed.repeated_midpoint_diagnostic.unwrap();
            assert_eq!(repeat.final_midpoint.policy.panels[0].pack, repeated_midpoint.packs[0].id);
            ratio_eq(repeat.final_midpoint.combined, 2 * 128 + 3, 128);
            let public = observed.preregistered_public_diagnostic.unwrap();
            assert_eq!(public.effects.final_genesis.policy.panels[0].pack, preregistered_public.packs[0].id);
            assert_eq!(public.effects.final_genesis.policy.endpoints, observed.fresh_final.final_genesis.policy.endpoints);
            assert_eq!(public.effects.final_genesis.policy.panels.len(), 5);

            let Comparisons { final_genesis, midpoint_genesis, final_midpoint } = public.gaps;
            ratio_eq(final_genesis.loss.public_minus_blind, 4, 1);
            ratio_eq(final_genesis.grade.public_minus_blind, 4, 32);
            ratio_eq(final_genesis.combined.public_minus_blind, 4 * 128 + 4, 128);
            assert!(final_genesis.loss.public_win_without_blind_gain);
            assert!(final_genesis.grade.public_win_without_blind_gain);
            assert!(final_genesis.combined.public_win_without_blind_gain);
            assert!(!midpoint_genesis.loss.public_win_without_blind_gain);
            assert!(midpoint_genesis.grade.public_win_without_blind_gain);
            assert!(!midpoint_genesis.combined.public_win_without_blind_gain);
            assert!(final_midpoint.loss.public_win_without_blind_gain);
            assert!(final_midpoint.grade.public_win_without_blind_gain);
            assert!(final_midpoint.combined.public_win_without_blind_gain);

            for other in [fresh_final, repeated_midpoint] {
                assert!(matches!(with_diagnostics(&RunInput {
                    preregistered_public: Some(other),
                    ..study
                }), Err(Error::Invalid("retention panel sets share a pack"))));
            }
            assert!(matches!(with_diagnostics(&RunInput {
                repeated_midpoint: Some(fresh_final),
                ..study
            }), Err(Error::Invalid("retention panel sets share a pack"))));

            let wrong_pack = PanelInput {
                policy: Comparisons {
                    final_midpoint: repeated_midpoint.policy.final_midpoint,
                    ..fresh_final.policy
                },
                ..fresh_final
            };
            assert!(matches!(run(wrong_pack, &PINS, &mut generous(), usize::MAX),
                Err(Error::Invalid("policy pack, panel or draw coverage"))));
            let packs = [
                FrozenPack { ..fresh_final.packs[0] },
                FrozenPack { ..repeated_midpoint.packs[0] },
            ];
            for packs in [&packs[..0], &packs[..1], &packs[..]] {
                let observed = run(PanelInput { packs, ..fresh_final }, &PINS, &mut generous(), usize::MAX);
                if packs.len() == 1 {
                    assert!(observed.is_ok());
                } else {
                    assert!(matches!(observed, Err(Error::Count { field: "fresh final packs", expected: 1, actual })
                        if actual == packs.len()));
                }
            }
        });
    }));
}

fn demand(panels: usize) -> [usize; 3] {
    let rows = panels * ROWS;
    let lookup = rows.next_power_of_two().ilog2() as usize + 1;
    let coverage = 1 + panels;
    let join = 1 + rows + (panels + 4 * rows) * lookup;
    let summary = panels * (1000 + ROWS + 2 * (32 * 2 + 4 * (6 - 2)));
    [
        3 * (2 * rows + 1),
        rows * (size_of::<PairedRow<Behavior<'_>>>() + size_of::<usize>()),
        3 * (coverage + join + summary),
    ]
}

fn check_resources(input: PanelInput<'_, '_>) {
    let rows = 4 * ROWS;
    let demands = demand(4);
    let [reader, memory, work] = demands;
    let mut measured = generous();
    let expected = run(input, &PINS, &mut measured, rows).unwrap();
    assert_eq!(usize::MAX - measured.remaining(Resource::Reader), reader);
    assert_eq!(usize::MAX - measured.remaining(Resource::Work), work);
    assert_eq!(measured.remaining(Resource::Memory), usize::MAX);

    for delta in [-1, 0, 1] {
        let available = rows.checked_add_signed(delta).unwrap();
        let mut budget = generous();
        let actual = run(input, &PINS, &mut budget, available);
        if delta < 0 {
            assert!(
                matches!(actual, Err(Error::Count { field: "combined effect row allowance", expected, actual })
                if expected == rows && actual == available)
            );
            assert_eq!(budget.remaining(Resource::Reader), usize::MAX);
        } else {
            assert_eq!(actual.unwrap(), expected);
        }
    }

    for resource in RESOURCES {
        for delta in [-1, 0, 1] {
            let mut available = demands;
            available[resource as usize] = available[resource as usize]
                .checked_add_signed(delta)
                .unwrap();
            let [reader, memory, work] = available;
            let mut budget = Budget::new(reader, memory, work);
            let actual = run(input, &PINS, &mut budget, rows);
            assert_eq!(budget.remaining(Resource::Memory), memory);
            if delta < 0 {
                assert!(matches!(actual, Err(Error::Budget(found)) if found == resource));
                if resource == Resource::Memory {
                    assert_eq!(budget.remaining(Resource::Reader), reader);
                } else {
                    assert!(budget.remaining(Resource::Reader) < reader);
                }
                assert!(budget.remaining(Resource::Work) < work);
                let mut retry = Budget::new(demands[0], demands[1], demands[2]);
                assert_eq!(run(input, &PINS, &mut retry, rows).unwrap(), expected);
            } else {
                assert_eq!(actual.unwrap(), expected);
                assert_eq!(budget.remaining(Resource::Reader), reader - demands[0]);
                assert_eq!(budget.remaining(Resource::Work), work - demands[2]);
            }
        }
    }

    for resource in [Resource::Reader, Resource::Work] {
        for delta in [-1, 0, 1] {
            let mut cumulative = [2 * reader, memory, 2 * work];
            cumulative[resource as usize] = cumulative[resource as usize]
                .checked_add_signed(delta)
                .unwrap();
            let mut budget = Budget::new(cumulative[0], cumulative[1], cumulative[2]);
            assert_eq!(run(input, &PINS, &mut budget, rows).unwrap(), expected);
            let second = run(input, &PINS, &mut budget, rows);
            assert_eq!(budget.remaining(Resource::Memory), memory);
            if delta < 0 {
                assert!(matches!(second, Err(Error::Budget(found)) if found == resource));
            } else {
                assert_eq!(second.unwrap(), expected);
                assert_eq!(budget.remaining(resource), delta as usize);
            }
        }
    }
    let larger = Fixture::new(41, 5, [0, 10, 8], [0, 10, 8]);
    larger.with_input(|input| {
        let next = demand(5);
        for resource in RESOURCES {
            let mut available = next;
            available[resource as usize] = demands[resource as usize];
            let mut budget = Budget::new(available[0], available[1], available[2]);
            assert!(matches!(run(input, &PINS, &mut budget, 5 * ROWS), Err(Error::Budget(found)) if found == resource));
        }
        let mut budget = Budget::new(next[0], next[1], next[2]);
        let observed = run(input, &PINS, &mut budget, 5 * ROWS).unwrap();
        assert_eq!(observed.fresh_final.final_genesis.policy.panels.len(), 5);
        assert_eq!(budget.remaining(Resource::Reader), 0);
        assert_eq!(budget.remaining(Resource::Memory), next[1]);
        assert_eq!(budget.remaining(Resource::Work), 0);
    });
}

fn check_arithmetic_bounds() {
    let count_limit = usize::MAX / ROWS;
    for panels in [count_limit - 1, count_limit] {
        assert!(check_row_allowance(panels, usize::MAX).is_ok());
    }
    assert!(matches!(
        check_row_allowance(count_limit + 1, usize::MAX),
        Err(Error::Overflow)
    ));
    assert!(check_row_allowance(0, 0).is_ok());
    assert!(matches!(
        check_row_allowance(1, 0),
        Err(Error::Count {
            expected: ROWS,
            actual: 0,
            ..
        })
    ));

    let memory_limit = isize::MAX as usize / size_of::<PairedRow<Behavior<'_>>>() / ROWS;
    assert_eq!(layout::<Behavior<'_>>(0).unwrap(), (0, 0));
    for panels in [1, memory_limit - 1, memory_limit] {
        assert!(layout::<Behavior<'_>>(panels).is_ok());
    }
    assert!(matches!(
        layout::<Behavior<'_>>(memory_limit + 1),
        Err(Error::Overflow)
    ));

    let ratio = |numerator, denominator| Ratio {
        numerator,
        denominator,
    };
    let numerator_limit = i128::MAX / 4;
    for midpoint in [numerator_limit - 1, numerator_limit] {
        let contrast = retention_contrast(ratio(0, 1), ratio(midpoint, 1))
            .unwrap()
            .unwrap();
        assert_eq!(contrast, ratio(-4 * midpoint, 5));
    }
    assert!(matches!(
        retention_contrast(ratio(0, 1), ratio(numerator_limit + 1, 1)),
        Err(Error::Overflow)
    ));

    let denominator_limit = u128::MAX / 5;
    for denominator in [denominator_limit - 1, denominator_limit] {
        let contrast = retention_contrast(ratio(0, denominator * 5), ratio(1, denominator))
            .unwrap()
            .unwrap();
        assert_eq!(contrast, ratio(-4, denominator * 5));
    }
    assert!(matches!(
        retention_contrast(ratio(0, 1), ratio(1, denominator_limit + 1)),
        Err(Error::Overflow)
    ));
    assert!(matches!(
        retention_contrast(ratio(0, 1), ratio(0, 0)),
        Err(Error::Invalid("effect denominator"))
    ));
    assert!(matches!(
        retention_contrast(ratio(0, 0), ratio(1, 1)),
        Err(Error::Invalid("effect denominator"))
    ));
}

#[test]
fn pilot_decision_fresh_retention() {
    for final_gain in [7, 8, 9] {
        check_effects([0, 10, final_gain], [0, 10, final_gain]);
    }
    for midpoint in [-1, 0, 1] {
        check_effects([0, midpoint, 2], [0, midpoint, 2]);
    }
    for (loss, grade) in [
        ([0, 10, -2], [0, 2, 5]),
        ([0, 2, 5], [0, 10, -2]),
        ([0, 2, 2], [0, 10, 10]),
        ([0, 0, 0], [0, 0, 0]),
    ] {
        check_effects(loss, grade);
    }
    Fixture::new(41, 4, [0, 10, 8], [0, 10, 8]).with_input(|input| {
        check_pins(input);
        check_pair_inputs(input);
        check_resources(input);
    });
    check_diagnostics();
    check_arithmetic_bounds();
}
