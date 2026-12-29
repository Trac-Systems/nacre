use nacre_codec::{
    Decode, Encode, HashContext, List,
    exam::{DRAW_ROWS, DrawReceipt, QUOTAS, Row},
    h,
};
use nacre_model::{AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward};
use nacre_rules::{
    PoolCommitments,
    outcome::{
        CheckedHeight, Difficulty, ExamBridge, Family, FamilyClass, FamilyNotImplemented,
        GenerationKey, OutcomeDraw, PairedBand, PanelCost, Plan, Price, Registry, check, generate,
        score_outcomes,
    },
};

fn enabled(ids: impl IntoIterator<Item = u64>) -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for id in ids {
        families[id as usize].enabled = true;
    }
    Registry::new(families).unwrap()
}

fn base_draw() -> DrawReceipt {
    let mut rows = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let mut family = [1; 32];
            family[..8].copy_from_slice(&(rows.len() as u64).to_le_bytes());
            let mut problem = family;
            problem[31] = 2;
            rows.push(Row {
                kind: kind as u8,
                i,
                family,
                problem,
                start: 0,
            });
        }
    }
    DrawReceipt {
        seed: [2; 32],
        pool: [3; 32],
        rows: List::new(rows).unwrap(),
    }
}

#[test]
fn draw_bound_leaves_room_for_the_smallest_pool_prefix() {
    let mut families = enabled([0]).families().to_vec();
    families.extend((32..87_354).map(|id| Family {
        id,
        generator: 1,
        class: FamilyClass::Short,
        enabled: false,
    }));
    let registry = Registry::new(families.clone()).unwrap();
    let draw = OutcomeDraw {
        base: base_draw(),
        plan: Plan::initial(&registry),
    };
    assert_eq!(draw.encode_to_vec().len(), 200_143);
    assert!(OutcomeDraw::possible_wire_length(200_143));
    assert!(!OutcomeDraw::possible_wire_length(200_144));
    families.push(Family {
        id: 87_354,
        ..families[32]
    });
    assert!(Registry::new(families).is_err());
}

#[test]
fn exact_codecs_with_authenticated_registry_and_plan() {
    let launch = Registry::launch();
    for (id, family) in launch.families().iter().enumerate() {
        assert_eq!(family.id, id as u64);
        assert_eq!(family.generator, 1);
        assert_eq!(
            family.class,
            if id == 3 {
                FamilyClass::Retrieval
            } else {
                FamilyClass::Short
            }
        );
        assert!(!family.enabled);
    }
    assert_eq!(launch.families().len(), 32);
    assert!(launch.encode_extension().is_err());
    let registry = enabled(0..32);
    let extension = registry.encode_extension().unwrap();
    assert_eq!(extension.len(), 403);
    assert_eq!(
        &extension[2..18],
        &[1, 0, 2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 64, 0, 126, 0]
    );
    assert_eq!(
        Registry::decode_extension(&extension, &registry).unwrap(),
        registry
    );
    for length in 0..extension.len() {
        assert!(Registry::decode_extension(&extension[..length], &registry).is_err());
    }
    for (offset, value) in [(0, 3), (2, 2), (18, 33), (19, 32), (31, 0), (30, 2)] {
        let mut bad = extension.clone();
        bad[offset] = value;
        assert!(Registry::decode_extension(&bad, &registry).is_err());
    }
    let mut extra = extension.clone();
    extra.push(0);
    assert!(Registry::decode_extension(&extra, &registry).is_err());

    let pool = include_bytes!("fixtures/pool.nbe");
    let suites = include_bytes!("fixtures/suites.nbe");
    let mut wide = pool.to_vec();
    wide[0] = 3;
    wide[3] = 1;
    wide.extend_from_slice(&extension);
    let commitments = PoolCommitments::from_policy1_raw(&wide, suites, &registry).unwrap();
    assert_eq!(commitments.pool(), h(HashContext::ExamPool, &wide));
    assert_eq!(commitments.guards(), h(HashContext::ExamSuites, suites));
    assert_eq!(commitments.policy(), 1);
    assert!(PoolCommitments::from_raw(&wide, suites).is_err());
    wide.push(0);
    assert!(PoolCommitments::from_policy1_raw(&wide, suites, &registry).is_err());

    let plan = Plan::new(&registry, 8192, vec![7; 32]).unwrap();
    let raw = plan.encode_to_vec();
    assert_eq!(raw.len(), 39);
    assert_eq!(Plan::decode_exact(&raw, &registry).unwrap(), plan);
    for length in 0..raw.len() {
        assert!(Plan::decode_exact(&raw[..length], &registry).is_err());
    }
    for offset in 7..39 {
        for level in 8..=u8::MAX {
            let mut bad = raw.clone();
            bad[offset] = level;
            assert!(Plan::decode_exact(&bad, &registry).is_err());
        }
    }
    let mut extra = raw.clone();
    extra.push(0);
    assert!(Plan::decode_exact(&extra, &registry).is_err());
    assert!(Plan::new(&registry, 3, vec![0; 32]).is_err());
    assert!(Plan::new(&registry, 1, vec![7; 32]).is_err());
    assert!(Plan::new(&registry, 16_384, vec![0; 32]).is_err());
    assert!(Plan::new(&launch, 1, vec![0; 32]).is_err());

    let base = base_draw();
    let draw = OutcomeDraw {
        base: base.clone(),
        plan,
    };
    let wire = draw.encode_to_vec();
    assert_eq!(wire.len(), 112_819);
    assert_eq!(OutcomeDraw::decode_exact(&wire, &registry).unwrap(), draw);
    // Truncations within the fixed-size row region fail the checked preflight.
    for length in 0..wire.len() {
        assert!(OutcomeDraw::decode_exact(&wire[..length], &registry).is_err());
    }
    let mut repeated = wire.clone();
    let first = 66 + 39 + 2;
    let second = first + 73;
    repeated.copy_within(first + 5..first + 37, second + 5);
    assert!(OutcomeDraw::decode_exact(&repeated, &registry).is_err());
    repeated = wire.clone();
    repeated.copy_within(first + 37..first + 69, second + 37);
    assert!(OutcomeDraw::decode_exact(&repeated, &registry).is_err());
    repeated = wire.clone();
    repeated[second + 1] = 0;
    assert!(OutcomeDraw::decode_exact(&repeated, &registry).is_err());
    let mut bad = wire;
    bad.push(0);
    assert!(OutcomeDraw::decode_exact(&bad, &registry).is_err());
    assert!(
        draw.verify(&base, draw_plan(&registry, 0, 0).plan())
            .is_err()
    );
    let mut other_view = draw.clone();
    other_view.base.seed[0] ^= 1;
    assert_ne!(other_view.hash(), draw.hash());
    assert!(other_view.verify(&base, &draw.plan).is_err());

    let bridge = ExamBridge {
        prior: [1; 32],
        pool: commitments.pool(),
        evidence: [2; 32],
    };
    let mut raw_bridge = bridge.encode_to_vec();
    assert_eq!(raw_bridge.len(), 100);
    assert_eq!(ExamBridge::decode_exact(&raw_bridge).unwrap(), bridge);
    raw_bridge[99] = 2;
    assert!(ExamBridge::decode_exact(&raw_bridge).is_err());
}

#[test]
fn draw_decode_checks_absolute_start_bounds() {
    let registry = enabled(0..32);
    let mut draw = OutcomeDraw {
        base: base_draw(),
        plan: Plan::initial(&registry),
    }
    .encode_to_vec();
    let first_start = 66 + Plan::wire_bytes(&registry) + 2 + 69;
    for (kind, maximum) in [(0, 2_097_152u32 - 160), (6, 2_097_152 - 2048), (7, 0)] {
        let row: u32 = QUOTAS[..kind].iter().sum();
        let start = first_start + row as usize * 73;
        draw[start..start + 4].copy_from_slice(&maximum.to_le_bytes());
        assert!(
            OutcomeDraw::decode_exact(&draw, &registry).is_ok(),
            "kind {kind}"
        );
        for invalid in [maximum + 1, u32::MAX] {
            draw[start..start + 4].copy_from_slice(&invalid.to_le_bytes());
            assert!(
                OutcomeDraw::decode_exact(&draw, &registry).is_err(),
                "kind {kind}, start {invalid}"
            );
        }
        draw[start..start + 4].fill(0);
    }
}

#[test]
fn first_enablement_requires_initial_roster() {
    let launch = Registry::launch();
    let active = enabled([0, 3]);
    launch.check_successor(&active, true).unwrap();
    let mut families = active.families().to_vec();
    families.push(Family {
        id: 32,
        generator: 1,
        class: FamilyClass::Short,
        enabled: false,
    });
    let expanded = Registry::new(families.clone()).unwrap();
    families.pop();
    families[3].generator = 2;
    let versioned = Registry::new(families.clone()).unwrap();
    families[3].class = FamilyClass::Short;
    let reclassified = Registry::new(families).unwrap();
    let successors = [&expanded, &versioned, &reclassified];
    assert_eq!(
        successors.map(|next| launch.check_successor(next, true).is_ok()),
        [false; 3]
    );
    for next in successors {
        active.check_successor(next, true).unwrap();
    }
}

#[test]
fn weights_stable_ids_and_registry_upgrade() {
    let registry = enabled(0..32);
    let off = enabled((0..32).filter(|&id| id != 3));
    assert_eq!(registry.weight(3).unwrap(), (1, 512));
    assert_eq!(off.weight(3).unwrap(), (0, 1));
    assert_eq!(off.weight(2).unwrap(), (1, 496));
    assert!(registry.weight(32).is_err());
    assert!(registry.check_successor(&off, false).is_err());
    let plan = Plan::new(&registry, 8, vec![2; 32]).unwrap();
    assert_eq!(plan.successor(&registry, &registry, false).unwrap(), plan);
    let cut = plan.successor(&registry, &off, true).unwrap();
    assert_eq!(cut.scale(), 0);
    assert_eq!(cut.levels(), plan.levels());
    assert_eq!(cut.successor(&off, &registry, true).unwrap().levels()[3], 2);

    let mut families = off.families().to_vec();
    families[2].class = FamilyClass::Retrieval;
    let other = Registry::new(families.clone()).unwrap();
    assert!(off.check_successor(&other, true).is_err());
    families[2].generator += 1;
    // Cross the LEB128 count boundary, and keep new IDs in numeric order.
    families.extend((32..129).map(|id| Family {
        id,
        generator: 1,
        class: FamilyClass::Short,
        enabled: false,
    }));
    let expanded = Registry::new(families.clone()).unwrap();
    assert_eq!(&expanded.encode_extension().unwrap()[18..20], &[129, 1]);
    assert!(expanded.check_successor(&off, true).is_err());
    let mut downgraded = expanded.families().to_vec();
    downgraded[2].generator = 1;
    assert!(
        expanded
            .check_successor(&Registry::new(downgraded).unwrap(), true)
            .is_err()
    );
    let carried = cut.successor(&off, &expanded, true).unwrap();
    assert_eq!(carried.levels()[..32], [2; 32]);
    assert_eq!(carried.levels()[32..], [0; 97]);
    families[127].id = 126;
    assert!(Registry::new(families).is_err());
}

#[test]
fn bands_bounds_and_indexed_domain() {
    let registry = enabled(0..32);
    let plan = Plan::new(&registry, 8192, vec![7; 32]).unwrap();
    let schedule = plan.schedule(&registry).unwrap();
    assert_eq!(schedule.rows(), 4_589_064);
    assert_eq!(schedule.score_bytes(), 41_303_438);
    assert_eq!(schedule.bands().len(), 64);
    let retrieval = schedule.bands()[7];
    assert_eq!(
        (retrieval.family().id, retrieval.level(), retrieval.quota()),
        (3, 7, 262_144)
    );
    assert_eq!(
        (
            retrieval.input_ids(),
            retrieval.output_ids(),
            retrieval.decoded_bytes()
        ),
        (1_032_192, 16_128, 1_032_192)
    );
    let key = schedule.job([0; 32], retrieval.first() + 42).unwrap();
    assert_eq!(
        key,
        GenerationKey {
            generator: 1,
            seed: [0; 32],
            family: 3,
            level: 7,
            ordinal: 42
        }
    );
    let preimage = [
        1u16.to_le_bytes().as_slice(),
        &[0; 32],
        &3u64.to_le_bytes(),
        &[7],
        &42u32.to_le_bytes(),
        &[5],
        &7u32.to_le_bytes(),
    ]
    .concat();
    let expected = h(HashContext::ExamGenerate, &preimage);
    assert_eq!(key.word(5, 7).unwrap(), expected);
    assert_ne!(key.word(5, 8).unwrap(), expected);
    assert_ne!(key.word(6, 7).unwrap(), expected);
    for changed in [
        GenerationKey {
            generator: 2,
            ..key
        },
        GenerationKey {
            seed: [1; 32],
            ..key
        },
        GenerationKey { family: 2, ..key },
        GenerationKey { level: 6, ..key },
        GenerationKey { ordinal: 41, ..key },
    ] {
        assert_ne!(changed.word(5, 7).unwrap(), expected);
    }
    assert_eq!(key.pick(5, 7, 1).unwrap(), 0);
    let pick = u32::from_le_bytes(expected[4..8].try_into().unwrap());
    assert_ne!(pick, 0);
    assert_eq!(key.pick(5, 7, 1 << 32).unwrap(), pick);
    assert!(key.pick(5, 7, 0).is_err());
    assert!(schedule.job([0; 32], DRAW_ROWS as u64 - 1).is_err());
    assert!(schedule.job([0; 32], schedule.rows()).is_err());
    for family in registry.families() {
        let key = GenerationKey {
            family: family.id,
            generator: family.generator,
            ..key
        };
        let error = FamilyNotImplemented {
            id: family.id,
            generator: family.generator,
        };
        assert_eq!(generate(key), Err(error));
        assert_eq!(check(key, &[]), Err(error));
    }
}

fn draw_plan(registry: &Registry, scale: u32, level: u8) -> Difficulty {
    Difficulty::new(
        Plan::new(registry, scale, vec![level; registry.families().len()]).unwrap(),
        1,
    )
}

#[test]
fn endpoint_rounding_se_and_veto_examples() {
    let registry = enabled(0..32);
    for (r, level, family, w, l, gain, se, minimum) in [
        (1, 0, 0, 1, 0, 524_288, 524_288, 4_198_599),
        (1, 0, 0, 12, 0, 6_291_456, 937_875, 7_507_295),
        (1, 0, 0, 13, 0, 6_815_744, 845_389, 6_767_407),
        (4, 0, 0, 32, 0, 4_194_304, 528_433, 4_231_759),
        (4, 0, 0, 33, 0, 4_325_376, 528_175, 4_229_695),
        (1, 0, 3, 32, 0, 4_194_304, 528_433, 4_231_759),
        (1, 0, 3, 33, 0, 4_325_376, 528_175, 4_229_695),
        (128, 5, 0, 51, 8, 352_256, 43_830, 354_935),
        (128, 5, 0, 51, 7, 360_448, 43_412, 351_591),
    ] {
        let mut levels = vec![0; 32];
        levels[family] = level;
        let schedule = Plan::new(&registry, r, levels)
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let mut counts = vec![PairedBand::default(); schedule.bands().len()];
        for (c, band) in counts.iter_mut().zip(schedule.bands()) {
            if band.family().id == family as u64 {
                c.wins = w;
                c.losses = l;
            }
        }
        let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
        assert_eq!((result.gain(), result.standard_error), (gain, se));
        assert!(result.guards_pass);
        assert_eq!(8 * se + 4295, minimum);
    }
    let schedule = draw_plan(&registry, 1, 0)
        .plan()
        .schedule(&registry)
        .unwrap();
    let counts: Vec<_> = schedule
        .bands()
        .iter()
        .map(|b| PairedBand {
            wins: if b.family().id == 3 { 8 } else { 2 },
            ..PairedBand::default()
        })
        .collect();
    let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
    assert_eq!(
        (
            result.gain(),
            result.standard_error,
            8 * result.standard_error + 4295
        ),
        (33_554_432, 4_003_553, 32_032_719)
    );

    for r in [1, 2, 4] {
        for selected in [
            enabled([0]),
            enabled(0..32),
            enabled((0..32).filter(|&id| id != 3)),
        ] {
            let levels = vec![0; 32];
            let schedule = Plan::new(&selected, r, levels)
                .unwrap()
                .schedule(&selected)
                .unwrap();
            let counts: Vec<_> = schedule
                .bands()
                .iter()
                .map(|band| PairedBand {
                    wins: band.quota() / 4,
                    ..PairedBand::default()
                })
                .collect();
            assert_eq!(
                score_outcomes(&schedule, [0; 2], 0, &counts)
                    .unwrap()
                    .gain(),
                1 << 26
            );
        }
    }
    // Both short bands have 64 jobs at r=8. A win in the higher band
    // cannot offset a veto in the lower band of the same family.
    let schedule = draw_plan(&registry, 8, 2)
        .plan()
        .schedule(&registry)
        .unwrap();
    let mut counts = vec![PairedBand::default(); schedule.bands().len()];
    counts[0].losses = 1;
    assert!(
        score_outcomes(&schedule, [0; 2], 0, &counts)
            .unwrap()
            .guards_pass
    );
    counts[0].losses = 2;
    counts[1].wins = 3;
    assert!(
        !score_outcomes(&schedule, [0; 2], 0, &counts)
            .unwrap()
            .guards_pass
    );
    let zero = draw_plan(&registry, 0, 0)
        .plan()
        .schedule(&registry)
        .unwrap();
    let first = score_outcomes(&zero, [-3_072_000, -1_024_000], 0, &[]).unwrap();
    let second = score_outcomes(&zero, [-1_024_000, 3_072_000], 0, &[]).unwrap();
    assert_eq!((first.before, first.after, second.after), (-2, 0, 2));
    assert_eq!(first.gain() + second.gain(), 4);
}

#[test]
fn standard_error_must_fit_u64_after_rounding_up() {
    let registry = enabled([0]);
    let schedule = Plan::initial(&registry).schedule(&registry).unwrap();
    let limit = u128::from(u64::MAX).pow(2);
    assert_eq!(
        score_outcomes(&schedule, [0; 2], limit, &[])
            .unwrap()
            .standard_error,
        u128::from(u64::MAX)
    );
    assert!(score_outcomes(&schedule, [0; 2], limit + 1, &[]).is_err());
}

#[test]
fn paired_counts_and_prior_variance_enter_the_same_endpoints() {
    let registry = enabled([0]);
    let schedule = draw_plan(&registry, 1, 0)
        .plan()
        .schedule(&registry)
        .unwrap();
    let unit = 1u128 << 24;
    let valid = PairedBand {
        wins: 1,
        losses: 0,
        both_pass: 3,
    };
    let result = score_outcomes(&schedule, [0; 2], 2 * unit + 1, &[valid]).unwrap();
    assert_eq!([result.before, result.after], [3 << 24, 4 << 24]);
    assert_eq!(result.standard_error, unit + 1);
    let excessive = PairedBand {
        both_pass: 16,
        ..valid
    };
    assert!(score_outcomes(&schedule, [0; 2], 0, &[excessive]).is_err());

    let registry = enabled([0, 1, 2]);
    let schedule = draw_plan(&registry, 1, 0)
        .plan()
        .schedule(&registry)
        .unwrap();
    let both = PairedBand {
        both_pass: 1,
        ..PairedBand::default()
    };
    let counts = [both, PairedBand::default(), PairedBand::default()];
    let result = score_outcomes(&schedule, [512_000; 2], 0, &counts).unwrap();
    assert_eq!([result.before, result.after], [5_592_406; 2]);
}

#[test]
fn direct_generation_key_rejects_level_eight() {
    let key = GenerationKey {
        generator: 1,
        seed: [0; 32],
        family: 0,
        level: 8,
        ordinal: 0,
    };
    assert!(key.word(0, 0).is_err());
    assert!(key.pick(0, 0, 100).is_err());
    assert!(GenerationKey { level: 7, ..key }.pick(0, 0, 100).is_ok());
}

#[test]
fn first_activation_starts_every_family_at_level_zero() {
    let launch = Registry::launch();
    let active = enabled([0]);
    let inactive = Plan::new(&launch, 0, vec![7; 32]).unwrap();
    assert_eq!(
        inactive.successor(&launch, &active, true).unwrap(),
        Plan::initial(&active),
    );
}

#[test]
fn delivery_window_is_applied_once_per_branch() {
    let launch = Registry::launch();
    let active = enabled(0..32);
    let config = Config::nacre();
    let price = Price::new(
        &config,
        config.service_work().unwrap(),
        65_536,
        720_000_000_000_000,
        10,
    )
    .unwrap();
    let prepared = draw_plan(&launch, 0, 0);
    let initial = prepared.successor(&launch, &active, true, 10_081).unwrap();
    let updated = initial.update(&active, 10_104, &[], &price).unwrap();
    assert_eq!(updated.plan().scale(), 1);
    let history: Vec<_> = (10_081..=10_368)
        .map(|height| CheckedHeight {
            height,
            regular_baseline: Vec::new(),
        })
        .collect();
    assert!(updated.update(&active, 10_392, &history, &price).is_err());
    let next = updated.update(&active, 10_248, &[], &price).unwrap();
    assert_eq!(
        next.update(&active, 10_392, &history, &price)
            .unwrap()
            .plan()
            .scale(),
        4
    );
    let smaller = enabled([0]);
    assert!(updated.successor(&active, &smaller, true, 10_249).is_err());
    let between = updated.successor(&active, &smaller, true, 10_220).unwrap();
    assert!(between.update(&smaller, 10_392, &[], &price).is_err());
    assert_eq!(
        between
            .update(&smaller, 10_248, &[], &price)
            .unwrap()
            .plan()
            .scale(),
        1
    );
    let on_due = updated.successor(&active, &smaller, true, 10_248).unwrap();
    assert!(on_due.update(&smaller, 10_248, &[], &price).is_err());
    assert_eq!(
        on_due
            .update(&smaller, 10_392, &[], &price)
            .unwrap()
            .plan()
            .scale(),
        1
    );
    assert!(updated.update(&active, 10_104, &[], &price).is_err());
    assert!(updated.update(&active, 9_960, &[], &price).is_err());
    assert_eq!(
        initial.update(&active, 10_104, &[], &price).unwrap(),
        updated
    );
    let same_rules = updated.successor(&active, &active, false, 10_104).unwrap();
    assert!(same_rules.update(&active, 10_104, &[], &price).is_err());
    let switched = prepared.successor(&launch, &active, true, 10_104).unwrap();
    assert!(switched.update(&active, 10_104, &[], &price).is_err());
}

#[test]
fn withholding_and_one_way_level_steps() {
    let registry = enabled(0..32);
    for (level, gain, required) in [(0, 3_145_728, 2_887_223), (1, 1_572_864, 2_050_911)] {
        let mut levels = vec![0; 32];
        levels[0] = level;
        let schedule = Plan::new(&registry, 8, levels)
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let mut counts = vec![PairedBand::default(); schedule.bands().len()];
        counts[0].wins = if level == 0 { 48 } else { 24 };
        let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
        assert_eq!(
            (result.gain(), 8 * result.standard_error + 4295),
            (gain, required)
        );
    }

    use nacre_rules::outcome::Observation;
    let config = Config::nacre();
    let price = |exponent| {
        Price::new(
            &config,
            config.service_work().unwrap(),
            65_536,
            720_000_000_000_000,
            exponent,
        )
        .unwrap()
    };
    let observations = |first: u64, supplied: [usize; 3], level| {
        (0..288usize)
            .map(|offset| CheckedHeight {
                height: first + offset as u64,
                regular_baseline: (0..3)
                    .filter_map(|id| {
                        let successes = if id == 0 { 11 } else { 12 };
                        let limit = if offset < 144 && id == 1 {
                            96
                        } else {
                            supplied[id]
                        };
                        (offset % 144 >= 144 - limit).then_some(Observation {
                            id: id as u64,
                            level,
                            first_jobs: std::array::from_fn(|i| i < successes),
                        })
                    })
                    .collect(),
            })
            .collect::<Vec<_>>()
    };
    let initial = draw_plan(&registry, 0, 0);
    let active = initial.update(&registry, 168, &[], &price(1)).unwrap();
    assert_eq!(active.plan().scale(), 0);
    let active = active
        .update(&registry, 312, &observations(1, [0; 3], 0), &price(2))
        .unwrap();
    assert_eq!(active.plan().scale(), 0);
    let active = active
        .update(&registry, 456, &observations(145, [0; 3], 0), &price(3))
        .unwrap();
    assert_eq!(active.plan().scale(), 1);
    let active = active
        .update(&registry, 600, &observations(289, [0; 3], 0), &price(3))
        .unwrap();
    assert_eq!(active.plan().scale(), 1);
    let history = observations(433, [96, 95, 96], 0);
    assert!(active.update(&registry, 743, &history, &price(5)).is_err());
    assert!(
        active
            .update(&registry, 744, &history[1..], &price(5))
            .is_err()
    );
    let stepped = active.update(&registry, 744, &history, &price(5)).unwrap();
    assert_eq!(&stepped.plan().levels()[..4], &[0, 0, 1, 0]);
    assert_eq!(stepped.plan().scale(), 2);
    assert_eq!(active.plan().levels()[2], 0);
    let mut missing_first = history.clone();
    let first_qualifying = missing_first[..144]
        .iter_mut()
        .find(|row| row.regular_baseline.iter().any(|entry| entry.id == 2))
        .unwrap();
    assert!((474..=576).contains(&first_qualifying.height));
    first_qualifying
        .regular_baseline
        .retain(|entry| entry.id != 2);
    assert_eq!(
        active
            .update(&registry, 744, &missing_first, &price(5))
            .unwrap()
            .plan()
            .levels()[2],
        0
    );
    let missed = active.update(&registry, 744, &history, &price(3)).unwrap();
    assert_eq!((missed.plan().scale(), missed.plan().levels()[2]), (1, 0));

    let old_starts = observations(577, [144, 144, 144], 0);
    let cut = stepped
        .update(&registry, 888, &old_starts, &price(0))
        .unwrap();
    assert_eq!(cut.plan().scale(), 0);
    assert_eq!(cut.plan().levels(), stepped.plan().levels());
    let mut rolled = old_starts[144..].to_vec();
    rolled.extend((865..=1008).map(|height| CheckedHeight {
        height,
        regular_baseline: Vec::new(),
    }));
    let resumed = cut.update(&registry, 1032, &rolled, &price(5)).unwrap();
    assert_eq!(resumed.plan().scale(), 2);
    assert_eq!(resumed.plan().levels()[2], 1);
    assert_eq!(registry.weight(2).unwrap(), (1, 512));

    let changed = enabled((0..32).filter(|&id| id != 3));
    let next = stepped.successor(&registry, &changed, true, 744).unwrap();
    assert_eq!(
        next.update(&changed, 888, &[], &price(5))
            .unwrap()
            .plan()
            .levels(),
        next.plan().levels()
    );
}

fn large_layout() -> Config {
    let mut config = Config::nacre();
    (config.h, config.n) = (4096, 45);
    config.layers = (0..config.n)
        .map(|index| {
            let mut layer = config.initial_layer(index);
            layer.shape = match layer.attention {
                AttentionKind::Linear => AttentionShape::Linear { b: 64, c: 128 },
                AttentionKind::Sparse => AttentionShape::Sparse {
                    a: 64,
                    u: 256,
                    w: 256,
                    q: 1536,
                    k: 512,
                    j: 32,
                    i: 128,
                },
            };
            layer.feed_forward = if index < config.z {
                FeedForward::Dense { width: 12288 }
            } else {
                FeedForward::Moe {
                    width: 2048,
                    slots: (0..288)
                        .map(|id| ExpertSlot { id, enabled: true })
                        .collect(),
                }
            };
            layer
        })
        .collect();
    config.mtp = config.layers[3].clone();
    config
}

#[test]
fn packing_and_retrieval_delivery_examples() {
    let registry = enabled(0..32);
    let launch = Config::nacre();
    let large = large_layout();
    for (config, r, exponent, level, rows, work, bytes, slots) in [
        (&launch, 0, 0, 0, 1544, 131_437_182_843_904, 145_840, 1),
        (&launch, 1, 3, 0, 2104, 1_282_446_778_629_120, 743_360, 3),
        (&launch, 2, 4, 0, 2664, 2_433_456_374_414_336, 1_340_880, 3),
        (&launch, 2, 5, 1, 2664, 3_610_961_153_686_528, 1_914_320, 5),
        (&launch, 4, 7, 2, 3784, 11_919_893_527_919_616, 5_976_560, 6),
        (
            &launch,
            8,
            10,
            3,
            6024,
            43_019_998_952_946_688,
            20_982_320,
            16,
        ),
        (
            &launch,
            32,
            15,
            5,
            19_464,
            661_903_366_334_970_880,
            303_692_720,
            34,
        ),
        (
            &launch,
            8192,
            34,
            7,
            4_589_064,
            773_921_170_243_569_843_200,
            298_496_309_680,
            15_981,
        ),
        (&large, 1, 9, 0, 2104, 107_503_534_384_910_080, 743_360, 2),
        (
            &large,
            2,
            11,
            1,
            2664,
            294_376_662_773_796_608,
            1_914_320,
            4,
        ),
    ] {
        let service = config.service_work().unwrap();
        let price_at =
            |exponent| Price::new(config, service, 65_536, 720_000_000_000_000, exponent).unwrap();
        let price = price_at(exponent);
        let schedule = draw_plan(&registry, r, level)
            .plan()
            .schedule(&registry)
            .unwrap();
        let panel = price.panel(&schedule).unwrap();
        assert_eq!(
            (
                schedule.rows(),
                panel.work,
                panel.comparison_bytes,
                price.slots(panel).unwrap()
            ),
            (rows, work, bytes, slots)
        );
        let prior_scale = if r == 2 && level > 0 { 0 } else { r / 2 };
        let prior = draw_plan(&registry, prior_scale, level);
        let scale_at = |price| {
            prior
                .update(&registry, 168, &[], price)
                .unwrap()
                .plan()
                .scale()
        };
        assert_eq!(scale_at(&price), r);
        if exponent > 0 {
            assert!(scale_at(&price_at(exponent - 1)) < r);
        }
    }
    let price = Price::new(&launch, 0, 65_536, 720_000_000_000_000, 5).unwrap();
    let mut levels = vec![1; 32];
    levels[3] = 0;
    let schedule = Plan::new(&registry, 2, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let panel = price.panel(&schedule).unwrap();
    assert_eq!(
        (
            panel.work,
            panel.comparison_bytes,
            price.slots(panel).unwrap()
        ),
        (3_375_497_683_467_264, 1_848_784, 5)
    );
    let off = enabled((0..32).filter(|&id| id != 3));
    let schedule = draw_plan(&off, 2, 1).plan().schedule(&off).unwrap();
    let panel = price.panel(&schedule).unwrap();
    assert_eq!(
        (
            schedule.rows(),
            panel.work,
            panel.comparison_bytes,
            schedule.retrieval_positions()
        ),
        (2536, 2_912_993_241_005_056, 1_712_208, 0)
    );
    let schedule = draw_plan(&registry, 4, 2)
        .plan()
        .schedule(&registry)
        .unwrap();
    assert_eq!(schedule.retrieval_positions(), 5_242_880);
    let large_budget = Price::new(&launch, 0, 65_536, 1, 1 << 40).unwrap();
    let panel = PanelCost {
        work: u128::MAX,
        comparison_bytes: u128::MAX,
    };
    assert_eq!(large_budget.slots(panel).unwrap(), u64::MAX);
    for (positions, exp, observed, equivalent) in [
        (404_352, 7, 26_104_540, 87_522),
        (5_647_232, 7, 364_579_364, 1_222_348),
        (404_352, 5, 104_418_161, 350_089),
    ] {
        let points = 7 * positions * 197_897_824u128 * (1 << 32) / (720_000_000_000_000u128 << exp);
        assert_eq!(points, observed);
        assert_eq!((144 * points * 100_000 + (1 << 31)) / (1 << 32), equivalent);
    }
}

#[test]
fn cyclic_steps_skip_an_expensive_family_and_keep_the_next_fitting_step() {
    use nacre_rules::{capacity::POSITION_COST, outcome::Observation};

    let registry = enabled([0, 1, 3]);
    let initial = draw_plan(&registry, 1, 0);
    let config = Config::nacre();
    let service = config.service_work().unwrap();
    let aggregate = 720_000_000_000_000;
    let quote = Price::new(&config, service, 65_536, aggregate, 5).unwrap();
    let mut levels = vec![0; 32];
    levels[0] = 1;
    let schedule = Plan::new(&registry, 2, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let reserve = 4 * quote.panel(&schedule).unwrap().work + POSITION_COST + service;
    let unit = reserve.div_ceil(32);
    let exact_service = service + 32 * unit - reserve;
    let limits = Price::new(&config, exact_service, 65_536, unit, 5).unwrap();
    let short = Price::new(&config, exact_service + 1, 65_536, unit, 5).unwrap();

    let history = |first| {
        (first..first + 288)
            .map(|height| CheckedHeight {
                height,
                regular_baseline: [0, 1, 3]
                    .map(|id| Observation {
                        id,
                        level: 0,
                        first_jobs: [true; 16],
                    })
                    .to_vec(),
            })
            .collect::<Vec<_>>()
    };

    let hold = Price::new(&config, 0, 0, u128::MAX, 1).unwrap();
    let idle = |first| {
        (first..first + 288)
            .map(|height| CheckedHeight {
                height,
                regular_baseline: Vec::new(),
            })
            .collect::<Vec<_>>()
    };
    let mut initial = initial.update(&registry, 168, &[], &hold).unwrap();
    for (height, first) in [(312, 1), (456, 145), (600, 289)] {
        initial = initial
            .update(&registry, height, &idle(first), &hold)
            .unwrap();
    }
    assert_eq!(initial.plan().scale(), 1);
    // At t=720 start with retrieval, then try the short families in ID order.
    let first = initial
        .update(&registry, 744, &history(433), &limits)
        .unwrap();
    assert_eq!(&first.plan().levels()[..4], &[1, 0, 0, 0]);
    assert_eq!(first.plan().scale(), 2);
    // At t=1008 start with the other short family.
    let rotated = initial
        .update(&registry, 744, &idle(433), &hold)
        .unwrap()
        .update(&registry, 888, &idle(577), &hold)
        .unwrap()
        .update(&registry, 1032, &history(721), &limits)
        .unwrap();
    assert_eq!(&rotated.plan().levels()[..4], &[0, 1, 0, 0]);
    assert_eq!(rotated.plan().scale(), 2);
    let one_short = initial
        .update(&registry, 744, &history(433), &short)
        .unwrap();
    assert_eq!(one_short.plan().levels(), initial.plan().levels());
}

#[test]
fn observations_are_unique_and_levels_saturate_at_seven() {
    use nacre_rules::outcome::Observation;

    let registry = enabled([0]);
    let initial = draw_plan(&registry, 2, 7);
    let config = Config::nacre();
    let price = Price::new(&config, 0, 65_536, 720_000_000_000_000, 10).unwrap();
    let observation = Observation {
        id: 0,
        level: 7,
        first_jobs: [true; 16],
    };
    let mut history: Vec<_> = (1..=288)
        .map(|height| CheckedHeight {
            height,
            regular_baseline: vec![observation],
        })
        .collect();
    let initial = initial.update(&registry, 168, &[], &price).unwrap();
    let next = initial.update(&registry, 312, &history, &price).unwrap();
    assert_eq!(next.plan().levels()[0], 7);
    history[0].regular_baseline.push(observation);
    assert!(initial.update(&registry, 312, &history, &price).is_err());
}

#[test]
fn comparison_bytes_limit_scale_and_slots() {
    let registry = enabled([0]);
    let initial = draw_plan(&registry, 0, 0);
    let config = Config::nacre();
    let price = |reveal| Price::new(&config, 0, reveal, 1 << 100, 1).unwrap();
    let reveal = 1_048_576 - (80_248 + 56) - 16 * (43 + 1024);
    assert_eq!(
        initial
            .update(&registry, 168, &[], &price(reveal))
            .unwrap()
            .plan()
            .scale(),
        1
    );
    assert_eq!(
        initial
            .update(&registry, 168, &[], &price(reveal + 1))
            .unwrap()
            .plan()
            .scale(),
        0
    );
    let panel = PanelCost {
        work: 1,
        comparison_bytes: 1_048_577,
    };
    assert_eq!(price(reveal).slots(panel).unwrap(), 1);
}
