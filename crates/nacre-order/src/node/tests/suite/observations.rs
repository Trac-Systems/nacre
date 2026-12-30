mod observations {
    use std::{collections::BTreeMap, path::PathBuf, sync::OnceLock};

    use nacre_codec::{List, SortedSet, exam::QUOTAS};
    use nacre_exam::{Check, Guard};
    use nacre_model::{Config, Weights};
    use nacre_rules::{
        ParameterTable,
        capacity::{
            CapacityParameters, Delivery, DeliveryEdit, DeliveryFootprint, Exponents,
            ParentDelivery, useful_delivery_footprints,
        },
        outcome::{Band, CheckedHeight, Difficulty, Observation, Plan, Price, Registry, Schedule},
    };
    use nacre_scorer::{F, Mode, Sequence, weights::QuantizedWeights};
    use nacre_store::Manifest;
    use nacre_text::{END_OF_TEXT, THINK_CLOSE, Tokenizer};

    use crate::{
        BlockVersion, ComparisonShape,
        node::{
            Failure, Rules,
            capacity::MemoryAllowance,
            policy1::{
                observations,
                row::{ItemRows, ItemWriter, RowLayout},
                stats::Accumulator,
            },
            delivery::{coefficient_count, regular_positions},
            scoring::Job,
        },
        outcome_settlement::ComparisonBinding,
    };

    const SEED: [u8; 32] = [0; 32];
    const ORDINALS: [u32; nacre_exam::DRAW_ROWS] = [0; nacre_exam::DRAW_ROWS];
    const BASE: u128 = 404_352;
    const COEFFICIENTS: u128 = 197_897_824;

    fn tokenizer() -> &'static Tokenizer {
        static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
        TOKENIZER.get_or_init(|| {
            let path = PathBuf::from(
                std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer directory"),
            );
            Tokenizer::load(path).unwrap()
        })
    }

    fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
        let mut families = Registry::launch().families().to_vec();
        for family in &mut families {
            family.enabled = enabled(family.id);
        }
        Registry::new(families).unwrap()
    }

    fn jobs() -> Vec<Job> {
        (0..nacre_exam::DRAW_ROWS)
            .map(|position| {
                if position < nacre_exam::DRAW_ROWS - 32 {
                    Job::Loss(Sequence {
                        ids: Vec::new(),
                        first: 0,
                    })
                } else {
                    Job::Generation(
                        Guard {
                            prompt: List::new(nacre_text::GUARD_SUFFIX.to_vec()).unwrap(),
                            minimum: 1,
                            check: Check::Exact(
                                SortedSet::new(vec![List::new(vec![0]).unwrap()]).unwrap(),
                            ),
                        },
                        Box::new([Mode::Greedy; 4]),
                    )
                }
            })
            .collect()
    }

    fn passing_history(schedule: &Schedule, band: Band, position: u64) -> Vec<u32> {
        let key = schedule.job(SEED, position).unwrap();
        let factor = u32::from(band.factor());
        let answer = match band.family().id {
            0 => {
                let operand = |i| {
                    let draw = key.pick(0, i, 199_999_998).unwrap();
                    i64::from(draw) - 99_999_999 + i64::from(draw >= 99_999_999)
                };
                let total: i64 = (0..4 * factor)
                    .map(|i| operand(2 * i) * operand(2 * i + 1))
                    .sum();
                total.to_string()
            }
            3 => {
                let target = key.pick(2, 0, u64::from(64 * factor)).unwrap();
                let mut swaps = BTreeMap::new();
                let mut id = 0;
                for i in 0..=target {
                    let j = i + key.pick(0, i, u64::from(9_000_000 - i)).unwrap();
                    id = swaps.remove(&j).unwrap_or(j);
                    if j != i {
                        let displaced = swaps.remove(&i).unwrap_or(i);
                        swaps.insert(j, displaced);
                    }
                }
                let value = 1_000_000 + key.pick(1, target, 9_000_000).unwrap();
                format!(r#"{{"id":{},"value":{value}}}"#, id + 1_000_000)
            }
            _ => unreachable!("fixture only spells short arithmetic and retrieval answers"),
        };
        std::iter::once(THINK_CLOSE)
            .chain(answer.bytes().map(|byte| u32::from(byte - b'!')))
            .chain([END_OF_TEXT])
            .collect()
    }

    fn rows(
        layout: RowLayout<'_>,
        shape: ComparisonShape,
        generated: impl Fn(u64, u64, usize) -> (u64, Vec<u32>),
    ) -> Vec<u8> {
        let stored_kinds: Vec<_> = (0..25)
            .zip(QUOTAS)
            .flat_map(|(kind, count)| std::iter::repeat_n(kind, count as usize))
            .collect();
        let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
        for flat in 0..shape.item_count() {
            let (comparison, position) = shape.locate(flat).unwrap();
            let kind = stored_kinds.get(position as usize).copied().unwrap_or(25);
            let checks: &[u64] = match kind {
                9 | 15 => &[0],
                16 => &[0, 0],
                _ => &[],
            };
            let results = [0, 1].map(|side| match kind {
                0..=16 => (0, Vec::new()),
                17..=24 => (F, vec![0, END_OF_TEXT]),
                _ => generated(comparison, position, side),
            });
            writer
                .push(
                    results.each_ref().map(|(value, _)| (*value, checks)),
                    results.each_ref().map(|(_, ids)| ids.as_slice()),
                )
                .unwrap();
        }
        writer.finish().unwrap()
    }

    fn observe(
        layout: RowLayout<'_>,
        shape: ComparisonShape,
        wire: &[u8],
        jobs: &[Job],
    ) -> crate::node::Result<Vec<Observation>> {
        observations::verify_panel(
            layout,
            SEED,
            Some(tokenizer()),
            MemoryAllowance::new(Some(u128::MAX)),
            wire,
            shape,
            jobs,
        )
    }

    #[test]
    fn first_baseline_keeps_failures_and_the_frozen_tested_level() {
        let registry = roster(|id| matches!(id, 0 | 3));
        let mut levels = vec![0; 32];
        levels[0] = 1;
        levels[3] = 2;
        levels[4] = 7; // A disabled family keeps its level and makes no probes.
        let schedule = Plan::new(&registry, 4, levels)
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
        let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
        let jobs = jobs();
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        for passes in [11, 12, 13] {
            let wire = rows(layout, shape, |comparison, position, side| {
                let band = schedule.bands()[schedule
                    .bands()
                    .partition_point(|band| band.first() <= position)
                    - 1];
                let ordinal = position - band.first();
                let pass = ordinal < passes - 2
                    || (14..=16).contains(&ordinal)
                    || band.level() == 0
                    || (comparison == 2 && side == 1 && ordinal < 16);
                if pass {
                    (F, passing_history(&schedule, band, position))
                } else {
                    (0, vec![END_OF_TEXT])
                }
            });
            let expected = [0, 3].map(|id| Observation {
                id,
                level: if id == 0 { 1 } else { 2 },
                first_jobs: std::array::from_fn(|i| (i as u64) < passes - 2 || i >= 14),
            });
            let checked = observe(layout, shape, &wire, &jobs).unwrap();
            assert_eq!(checked, expected);

            let mut first = Accumulator::new(Some(&schedule), 1);
            for row in ItemRows::new(&wire, shape.item_count(), shape, Some(layout))
                .unwrap()
                .take(schedule.rows() as usize)
            {
                let row = row.unwrap();
                let checks = row.scores.map(|score| score.checks().collect::<Vec<_>>());
                first
                    .push_row(
                        row.comparison,
                        row.position,
                        row.kind,
                        row.ordinal,
                        std::array::from_fn(|i| (row.scores[i].value, checks[i].as_slice())),
                    )
                    .unwrap();
            }
            let stats = first
                .finish(
                    ComparisonBinding {
                        draw: [1; 32],
                        before: [2; 32],
                        after: [3; 32],
                    },
                    &rules.order,
                    |_| {},
                )
                .unwrap();
            assert!(stats.guards_pass);
            assert_eq!((stats.quality, stats.se), (0, 0));
            let gain = u64::try_from(stats.threshold).unwrap();
            let cells = rules.order.value(4, "CellsPerTick");
            let before = 1 + u128::from(gain) * cells;
            let credit = nacre_edit::prune_credit(before, 1, cells).unwrap();
            assert_eq!(
                nacre_edit::credited_gain(stats.quality, before, 1, credit.credit, 0).unwrap(),
                gain
            );

            let mut current_levels = vec![0; 32];
            current_levels[3] = 2;
            let plan = Plan::new(&registry, 4, current_levels).unwrap();
            let prices = Price::new(
                &Config::nacre(),
                20_000_000_000_000,
                65_536,
                CapacityParameters::default().score_unit,
                7,
            )
            .unwrap();
            for heights in [95, 96, 97] {
                let history: Vec<_> = (1..=720)
                    .map(|height| {
                        // The records reaching the threshold in both windows
                        // come from the checked, credited D=0 comparison.
                        let regular_baseline = if height >= 433 && (height - 433) % 144 < heights {
                            checked.clone()
                        } else {
                            Vec::new()
                        };
                        CheckedHeight {
                            height,
                            regular_baseline,
                        }
                    })
                    .collect();
                let mut state = Difficulty::new(plan.clone(), 1);
                for end in [144usize, 288, 432, 576, 720] {
                    let window = &history[end.saturating_sub(288)..end];
                    state = state
                        .update(&registry, end as u64 + 24, window, &prices)
                        .unwrap();
                }
                assert_eq!(state.plan().levels()[0], 0, "old level");
                assert_eq!(
                    state.plan().levels()[3],
                    2 + u8::from(heights >= 96 && passes >= 12)
                );
            }
        }
    }

    #[test]
    fn every_enabled_family_is_recorded_even_with_sixteen_failures() {
        let jobs = jobs();
        for disabled in [None, Some(0), Some(1)] {
            let enabled = |id| disabled != Some(id % 2);
            let registry = roster(enabled);
            let level = u8::from(disabled.is_some());
            let schedule = Plan::new(&registry, 1 << level, vec![level; 32])
                .unwrap()
                .schedule(&registry)
                .unwrap();
            let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
            let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
            let wire = rows(layout, shape, |_, _, _| (0, vec![END_OF_TEXT]));
            let expected = (0..32)
                .filter(|&id| enabled(id))
                .map(|id| Observation {
                    id,
                    level,
                    first_jobs: [false; 16],
                })
                .collect::<Vec<_>>();
            assert_eq!(observe(layout, shape, &wire, &jobs).unwrap(), expected);
            if disabled.is_none() {
                let forged = rows(layout, shape, |comparison, position, side| {
                    let false_pass =
                        comparison == 2 && position + 1 == schedule.rows() && side == 1;
                    (if false_pass { F } else { 0 }, vec![END_OF_TEXT])
                });
                assert!(matches!(
                    observe(layout, shape, &forged, &jobs),
                    Err(Failure::Invalid("generated verdict"))
                ));
                assert!(observe(layout, shape, &wire[..wire.len() - 1], &jobs).is_err());
                assert_eq!(observe(layout, shape, &wire, &jobs).unwrap(), expected);
            }
        }
    }

    #[test]
    fn idle_zero_scale_and_migration_have_empty_records() {
        let registry = roster(|id| id == 3);
        let schedule = Plan::new(&registry, 0, vec![7; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
        let jobs = jobs();
        for shape in [
            ComparisonShape::ordinary(),
            ComparisonShape::migration(),
            ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap(),
        ] {
            let raw = rows(layout, shape, |_, _, _| panic!("generated idle job"));
            assert!(observe(layout, shape, &raw, &jobs).unwrap().is_empty());
        }
    }

    fn delivered(qualities: &[i128], coefficients: &[u128], positions: u128) -> Delivery {
        useful_delivery_footprints(
            true,
            positions,
            coefficients,
            qualities.iter().map(|&quality| DeliveryEdit {
                quality,
                destinations: std::iter::empty::<
                    Result<DeliveryFootprint<'static>, nacre_codec::Error>,
                >(),
            }),
        )
        .unwrap()
    }

    #[test]
    fn retrieval_positions_and_live_points_match_both_examples() {
        let capacity = CapacityParameters::default();
        let parent = ParentDelivery {
            panel: 1_007_113_458_991_104,
            service: 20_000_000_000_000,
            coefficients: COEFFICIENTS,
            test: 0,
            job: 0,
        };
        for (retrieval, scale, level, exponent, positions, points, base_points) in [
            (true, 4, 2, 7, 5_647_232, 364_579_364, 26_104_540),
            (false, 2, 1, 5, BASE, 104_418_161, 104_418_161),
        ] {
            let registry = roster(|id| retrieval || id != 3);
            let schedule = Plan::new(&registry, scale, vec![level; 32])
                .unwrap()
                .schedule(&registry)
                .unwrap();
            let live = Exponents {
                score: exponent,
                ..Default::default()
            };
            for (schedule, positions, points) in [
                (Some(&schedule), positions, points),
                (None, BASE, base_points),
            ] {
                let actual = regular_positions(BASE, schedule).unwrap();
                assert_eq!(actual, positions);
                let work = delivered(&[1; 6], &[COEFFICIENTS; 7], actual);
                assert_eq!(work.score_work, 7 * COEFFICIENTS * positions);
                assert_eq!(
                    capacity.points(parent, work, live).unwrap(),
                    [points, 0, 0, 0]
                );
            }
        }
    }

    #[test]
    fn retrieval_work_applies_the_endpoint_masks_and_excludes_credit_only_edits() {
        let registry = roster(|id| id == 3);
        let schedule = Plan::new(&registry, 1, vec![0; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let added = 64 * 8192;
        let positions = regular_positions(BASE, Some(&schedule)).unwrap();
        assert_eq!(positions, BASE + added);
        assert!(regular_positions(u128::MAX - added - 1, Some(&schedule)).is_ok());
        assert_eq!(
            regular_positions(u128::MAX - added, Some(&schedule)).unwrap(),
            u128::MAX
        );
        assert!(regular_positions(u128::MAX - added + 1, Some(&schedule)).is_err());

        let config = Config::nacre_tiny();
        let mut model = Weights::zero(config.clone()).unwrap();
        model.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
        model.tensor_mut("norm.weight").unwrap()[0] = 1.0;
        model.tensor_mut("lm_head.weight").unwrap()[..3].fill(1.0);

        let count = |model: &Weights| {
            let weights = QuantizedWeights::new(model).unwrap();
            let manifest = Manifest::build(config.clone(), |spec, _, chunk| {
                Ok(weights.blocks(&spec.name).unwrap()[chunk].key().digest)
            })
            .unwrap();
            coefficient_count(&manifest, &weights).unwrap()
        };
        let active = count(&model);
        assert_eq!(active, 4);
        model.tensor_mut("norm.weight").unwrap()[0] = 0.0;
        let masked = count(&model);
        assert_eq!(masked, 0);
        let coefficients = [masked, active, active, active];
        let work = delivered(&[1, 1, 0], &coefficients, positions);
        assert_eq!(work.score_work, 2 * active * positions);
        assert_eq!(work.draw_positions, positions);
        assert_eq!(
            delivered(&[0], &[active; 2], positions),
            Delivery::default()
        );
        let split = delivered(&[1, 0, 1], &coefficients, positions);
        assert_eq!(split.score_work, 3 * active * positions);
    }
}
