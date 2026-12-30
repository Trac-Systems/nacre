use nacre_rules::capacity::{
    CapacityController, CapacityParameters, Delivery, DeliveryEdit, DeliveryOperation,
    DeliveryValues, DeliveryWord, Exponents, FULL_POINTS, Maxima, POSITION_COST, PanelPrice,
    ParentDelivery, ScaledLimit, ScoreEnvelope, check_after_decay, forward_reserve,
    routed_coefficients, score_envelope, useful_delivery, work_charge,
};

fn plain(service: u128) -> Maxima {
    Maxima { service, job: 0 }
}

const PARAMS: CapacityParameters = CapacityParameters {
    window: 144,
    finality: 24,
    up: 8,
    down: 4,
    score_unit: 720_000_000_000_000,
    payload_unit: 1 << 32,
    position_unit: 32_768,
    registrations: 4,
    operations: 65_536,
    product_unit: 1 << 32,
    registration_bytes: 16 << 20,
    body_base: 32 << 20,
    header_bytes: 65_536,
};
const LAUNCH_PANEL: u128 = 131_437_182_843_904;
const PARENT: ParentDelivery = ParentDelivery {
    panel: LAUNCH_PANEL,
    service: 16_339_945_549_728,
    coefficients: 197_897_824,
    test: 0,
    job: 0,
};
const PANEL_10B: u128 = 2_510_962_469_018_880;
const PANEL_320B: u128 = 15_088_062_602_465_024;

#[test]
fn delivery_window_boundaries_and_undo_168() {
    assert_eq!(PARAMS, CapacityParameters::default());
    let mut controller = CapacityController::new(PARAMS).unwrap();
    for h in 1..168 {
        let delivery = if h <= 8 {
            Delivery {
                bytes: PARAMS.payload_unit,
                ..Delivery::default()
            }
        } else {
            Delivery::default()
        };
        let _ = controller.check_height(PARENT, h, delivery).unwrap();
    }
    let previous = controller.clone();
    assert_eq!(controller.exponents(), Exponents::default());
    let undo = controller
        .check_height(PARENT, 168, Delivery::default())
        .unwrap();
    assert_eq!(
        controller.exponents(),
        Exponents {
            data: 1,
            ..Exponents::default()
        }
    );
    assert_eq!(
        nacre_rules::trials::TrialParameters::default()
            .opening(169)
            .unwrap()
            .landing,
        186
    );
    controller.undo(undo).unwrap();
    assert_eq!(controller, previous);
    let _ = controller
        .check_height(PARENT, 168, Delivery::default())
        .unwrap();
    for h in 169..=312 {
        let _ = controller
            .check_height(PARENT, h, Delivery::default())
            .unwrap();
    }
    assert_eq!(controller.exponents(), Exponents::default());
}

#[test]
fn independent_thresholds_and_pre_sum_rounding() {
    for (n, points, expected) in [
        (8, FULL_POINTS, 1),
        (16, FULL_POINTS / 2, 1),
        (7, FULL_POINTS, 0),
        (4, FULL_POINTS, 0),
    ] {
        let mut controller = CapacityController::new(PARAMS).unwrap();
        for h in 1..=168 {
            let _ = controller
                .check_height(
                    PARENT,
                    h,
                    Delivery {
                        bytes: if h <= n { u128::from(points) } else { 0 },
                        ..Delivery::default()
                    },
                )
                .unwrap();
        }
        assert_eq!(controller.exponents().data, expected);
    }
    for (fourth, expected) in [
        (2 * u128::from(FULL_POINTS), 1),
        (2 * u128::from(FULL_POINTS - 1), 0),
    ] {
        let mut controller = CapacityController::new(PARAMS).unwrap();
        for h in 1..=312 {
            let bytes = match h {
                1..=8 => u128::from(FULL_POINTS),
                169..=171 => 2 * u128::from(FULL_POINTS),
                172 => fourth,
                _ => 0,
            };
            let _ = controller
                .check_height(
                    PARENT,
                    h,
                    Delivery {
                        bytes,
                        ..Delivery::default()
                    },
                )
                .unwrap();
        }
        assert_eq!(controller.exponents().data, expected);
    }
    let thirds = CapacityParameters {
        payload_unit: 3,
        ..PARAMS
    };
    assert_eq!(
        thirds
            .points(
                PARENT,
                Delivery {
                    bytes: 1,
                    ..Delivery::default()
                },
                Exponents::default()
            )
            .unwrap()[1],
        1_431_655_765
    );
    assert_eq!(3 * 1_431_655_765, FULL_POINTS - 1);
    assert_eq!(
        PARAMS
            .points(
                PARENT,
                Delivery {
                    bytes: u128::MAX,
                    positions: u128::MAX,
                    ..Delivery::default()
                },
                Exponents::default()
            )
            .unwrap(),
        [0, FULL_POINTS, FULL_POINTS, 0]
    );
    assert_eq!(
        PARAMS
            .points(
                PARENT,
                Delivery {
                    bytes: u128::MAX,
                    ..Delivery::default()
                },
                Exponents {
                    data: u64::MAX,
                    ..Exponents::default()
                }
            )
            .unwrap(),
        [0; 4]
    );
    assert!(ScaledLimit::new(1, u64::MAX).allows(u128::MAX));
    let warmup_windows = 9;
    let empty_windows = 9;
    let mut controller = CapacityController::new(PARAMS).unwrap();
    for height in 1..=(warmup_windows + empty_windows) * 144 + 24 {
        let bytes = if height <= warmup_windows * 144 {
            u128::MAX
        } else {
            0
        };
        let _ = controller
            .check_height(
                PARENT,
                height,
                Delivery {
                    bytes,
                    ..Delivery::default()
                },
            )
            .unwrap();
        if height == warmup_windows * 144 + 24 {
            assert_eq!(controller.exponents().data, 9);
        }
    }
    assert_eq!(controller.exponents().data, 0);
    assert_eq!(empty_windows * 144 + 24, 1320);
}

#[test]
fn useful_two_launch_endpoints_and_old_start() {
    let count = 197_898_336 - 512;
    let draw = 273_280 + 131_072;
    let word = DeliveryWord {
        tensor: "repair",
        chunk: 0,
        active_main: true,
        decoded: (0, 1),
        effective: (0, 1),
    };
    let one = [word];
    let edits = [DeliveryEdit {
        quality: 18_000,
        destinations: [DeliveryOperation {
            values: DeliveryValues::Replace {
                values: one.len() as u128,
            },
            words: &one[..],
        }],
    }];
    let observed = useful_delivery(true, draw, &[count; 2], edits).unwrap();
    assert_eq!(
        observed,
        Delivery {
            score_work: 160_040_761_860_096,
            bytes: 4,
            positions: 1,
            registrations: 1,
            productive_destinations: 1,
            productive_bytes: 4,
            draw_positions: draw,
        }
    );
    let points = PARAMS
        .points(PARENT, observed, Exponents::default())
        .unwrap();
    assert_eq!(points, [954_680_330, 4, 131_072, 1_073_741_824]);
    assert_eq!(
        u128::from(8 * FULL_POINTS).div_ceil(u128::from(points[0])),
        36
    );
    assert_eq!(
        u128::from(4 * FULL_POINTS).div_ceil(u128::from(points[0])),
        18
    );
    assert_eq!(
        PARAMS
            .points(
                PARENT,
                observed,
                Exponents {
                    positions: 1,
                    ..Exponents::default()
                }
            )
            .unwrap(),
        [points[0], 4, 65_536, points[3]]
    );
    assert_eq!(
        PARAMS
            .points(
                PARENT,
                Delivery {
                    productive_destinations: 1,
                    ..Delivery::default()
                },
                Exponents::default()
            )
            .unwrap()[3],
        65_536
    );

    let a = Exponents {
        score: 5,
        registration: 4,
        data: 3,
        positions: 1,
    };
    let b = Exponents {
        score: 4,
        registration: 2,
        data: 0,
        positions: 5,
    };
    let effective = a.landing(b);
    assert_eq!(
        effective,
        Exponents {
            score: 4,
            data: 0,
            positions: 1,
            registration: 2
        }
    );
    assert_eq!(b.landing(a), effective);
    for live in [a, b] {
        assert_eq!(
            score_envelope(PARAMS.score_unit, live, effective, PANEL_10B, 0, 0)
                .unwrap()
                .slots,
            3
        );
    }
    assert_eq!(PARAMS.points(PARENT, observed, a).unwrap()[0], 29_833_760);
    assert_eq!(PARAMS.points(PARENT, observed, b).unwrap()[0], 59_667_520);
    let old_groups = PARAMS.wire_limits(effective, [a.registration, b.registration]);
    assert_eq!(old_groups.body, 368 << 20);
}

#[test]
fn noop_padding_final_group_and_deduplication() {
    let word = |active_main, decoded, effective| DeliveryWord {
        tensor: "weight",
        chunk: 7,
        active_main,
        decoded,
        effective,
    };
    let real_words = [word(true, (0, 50), (0, 1))];
    let padding = [
        word(true, (0, 0), (0, 0)), // unchanged Replace, zero-factor add, unchanged Copy, signed zero
        word(true, (1, 2), (0, 0)), // sub-quantum and first word erased in final requantization
        word(true, (5, 5), (1, 2)), // unwritten scale neighbor
        word(false, (0, 100), (0, 1)), // disabled, bypass or draft
    ];
    let repair = DeliveryEdit {
        quality: 1,
        destinations: [DeliveryOperation {
            values: DeliveryValues::Replace {
                values: real_words.len() as u128,
            },
            words: &real_words[..],
        }],
    };
    let padded = DeliveryEdit {
        quality: 1,
        destinations: [
            DeliveryOperation {
                values: DeliveryValues::Replace {
                    values: real_words.len() as u128,
                },
                words: &real_words[..],
            },
            DeliveryOperation {
                values: DeliveryValues::Replace {
                    values: padding.len() as u128,
                },
                words: &padding[..],
            },
        ],
    };
    let plain = useful_delivery(true, 4, &[10, 11], [repair]).unwrap();
    assert_eq!(
        useful_delivery(true, 4, &[10, 11], [padded]).unwrap(),
        plain
    );
    assert_eq!(
        useful_delivery(false, 4, &[10, 11], [repair]).unwrap(),
        Delivery::default()
    );
    assert_eq!(
        useful_delivery(
            true,
            4,
            &[10, 11],
            [DeliveryEdit {
                quality: 0,
                ..repair
            }]
        )
        .unwrap(),
        Delivery::default()
    );
    assert_eq!(
        useful_delivery(
            true,
            4,
            &[],
            std::iter::empty::<DeliveryEdit<[DeliveryOperation<&[DeliveryWord<'_>]>; 1]>>()
        )
        .unwrap(),
        Delivery::default()
    );

    let second = [word(true, (0, 1), (0, 1))];
    let second_edit = DeliveryEdit {
        quality: 1,
        destinations: [DeliveryOperation {
            values: DeliveryValues::Replace {
                values: second.len() as u128,
            },
            words: &second[..],
        }],
    };
    let pooled = useful_delivery(
        true,
        4,
        &[10, 11],
        [DeliveryEdit {
            quality: 2,
            destinations: [
                DeliveryOperation {
                    values: DeliveryValues::Replace {
                        values: real_words.len() as u128,
                    },
                    words: &real_words[..],
                },
                DeliveryOperation {
                    values: DeliveryValues::Replace {
                        values: second.len() as u128,
                    },
                    words: &second[..],
                },
            ],
        }],
    )
    .unwrap();
    let split = useful_delivery(true, 4, &[10, 12, 11], [repair, second_edit]).unwrap();
    assert_eq!(
        pooled,
        Delivery {
            score_work: 84,
            bytes: 8,
            positions: 1,
            registrations: 1,
            productive_destinations: 1,
            productive_bytes: 8,
            draw_positions: 4,
        }
    );
    assert_eq!(
        split,
        Delivery {
            score_work: 132,
            registrations: 2,
            ..pooled
        }
    );
    assert_eq!(
        routed_coefficients(vec![9, 8, 7, 6, 5, 4, 3, 2, 1, 100], 10, 20).unwrap(),
        66
    );

    for x in [1u128, 2, 512] {
        let rank = 64 * x;
        let (m, n) = (98_304, 512);
        assert_eq!(m * n, 50_331_648);
        assert_eq!(m * n / 65_536, 768);
        assert_eq!(rank * m * n, 3_221_225_472 * x);
        assert_eq!(4 * (rank * (m + n) + 1), 25_296_896 * x + 4);
    }
}

#[test]
fn packing_score_and_forward_equality() {
    assert_eq!(
        nacre_model::Config::nacre().worst_panel_work().unwrap(),
        LAUNCH_PANEL
    );
    for (e, panel, positions, slots, expected_work, base) in [
        (
            0,
            LAUNCH_PANEL,
            8666,
            1,
            272_179_412_334_592,
            720_000_000_000_000,
        ),
        (
            5,
            PANEL_10B,
            153_498,
            8,
            22_763_479_443_670_272,
            23_040_000_000_000_000,
        ),
        (
            9,
            PANEL_320B,
            4_894_921,
            23,
            367_369_383_862_036_480,
            368_640_000_000_000_000,
        ),
        (
            13,
            PANEL_320B,
            4_894_921,
            389,
            5_889_600_296_364_235_264,
            5_898_240_000_000_000_000,
        ),
    ] {
        let exponents = Exponents {
            score: e,
            data: e,
            positions: e,
            registration: e,
        };
        let envelope =
            score_envelope(PARAMS.score_unit, exponents, exponents, panel, 0, 0).unwrap();
        assert_eq!((envelope.slots, envelope.live), (slots, base));
        assert_eq!(
            work_charge(&vec![panel; slots as usize + 1], positions).unwrap(),
            expected_work
        );
    }
    assert_eq!(
        work_charge(&[LAUNCH_PANEL; 5], 4096).unwrap(),
        661_583_960_730_624
    );

    let (p, s) = (1u128..=32767).fold((0, 0), |(p, s), length| {
        (p + length / 4, s + 4 * (length / 4).min(512) + length % 4)
    });
    assert_eq!((p, s), (134_201_344, 65_056_768));
    let service = 5_255_972_160_524_288 + 32767 * 16_897_805_118 + 11 * (4176 * p + 33792 * s);
    assert_eq!(service, 5_840_009_595_110_594);
    let reserve = forward_reserve(PANEL_320B, 0, service).unwrap();
    assert_eq!(reserve, 36_016_135_873_782_466);
    let one =
        check_after_decay(PARAMS, PanelPrice::plain(PANEL_320B), plain(service), 12, 4).unwrap();
    assert_eq!(
        one,
        ScoreEnvelope {
            live: reserve,
            landing: reserve,
            slots: 1,
            standalone: 0,
        }
    );
    one.check_forward(PanelPrice::plain(PANEL_320B), service, 0)
        .unwrap();
    assert!(
        ScoreEnvelope {
            landing: reserve - 1,
            ..one
        }
        .check_forward(PanelPrice::plain(PANEL_320B), service, 0)
        .is_err()
    );
    let dense = work_charge(&[PANEL_320B; 2], 4_894_921).unwrap();
    assert_eq!(dense, 35_432_006_607_805_952);
    one.check_work(dense, reserve - dense).unwrap();
    assert!(one.check_work(dense, reserve - dense + 1).is_err());
    assert!(
        check_after_decay(PARAMS, PanelPrice::plain(PANEL_320B), plain(service), 12, 3).is_err()
    );
    assert!(
        check_after_decay(
            CapacityParameters {
                payload_unit: 75,
                ..PARAMS
            },
            PanelPrice::plain(PANEL_320B),
            plain(service),
            12,
            4
        )
        .is_err()
    );

    let growth_positions = 8666 + 4_894_921 + 47;
    assert_eq!(growth_positions, 4_903_634);
    assert_eq!(
        work_charge(&[LAUNCH_PANEL, PANEL_320B], growth_positions).unwrap(),
        20_484_736_700_697_344
    );
    assert_eq!(1_073_741_824u128 << 8, 274_877_906_944);
    assert!(!(ScaledLimit::new(1 << 30, 8)).allows(320_759_404_382));
    assert!(ScaledLimit::new(1 << 30, 9).allows(320_759_404_382));
    assert!(
        PARAMS
            .chunk_limits(Exponents {
                positions: 7,
                ..Exponents::default()
            })
            .positions
            < 4_894_921
    );
    assert!(
        PARAMS
            .chunk_limits(Exponents {
                positions: 8,
                ..Exponents::default()
            })
            .positions
            >= 4_894_921
    );
    assert_eq!(POSITION_COST, 1_073_741_824);
}

#[test]
fn dense_delivery_and_body_ceilings() {
    for (e, words, fields, expected) in [
        (1, 549_913_472 - 27_350_304, 8666 - 431, [33, 17, 64, 32]),
        (
            9,
            320_759_404_382 - 7_432_592_416,
            4_894_921 - 113_423,
            [15, 8, 29, 15],
        ),
        (
            10,
            320_759_404_382 - 7_432_592_416,
            4_894_921 - 113_423,
            [29, 15, 57, 29],
        ),
    ] {
        let pts = PARAMS
            .points(
                PARENT,
                Delivery {
                    bytes: 4 * words,
                    positions: fields,
                    ..Delivery::default()
                },
                Exponents {
                    data: e,
                    positions: e,
                    ..Exponents::default()
                },
            )
            .unwrap();
        let heights = |threshold: u64, index: usize| (threshold * FULL_POINTS).div_ceil(pts[index]);
        assert_eq!(
            [heights(8, 1), heights(4, 1), heights(8, 2), heights(4, 2)],
            expected
        );
    }
    for (e, entries, body_mib, payload_gib, rows, registration_points) in [
        (0, 8, 65, 4, 1544, 154_618_822_656),
        (6, 512, 2144, 256, 98_816, 2_415_919_104),
        (12, 32_768, 135_200, 16_384, 6_324_224, 37_748_736),
        (13, 65_536, 270_368, 32_768, 12_648_448, 18_874_368),
    ] {
        let exponents = Exponents {
            score: e,
            data: e,
            positions: e,
            registration: e,
        };
        let wire = PARAMS.wire_limits(exponents, [e, e]);
        let k = 1 << e;
        assert_eq!(
            (8 * k, wire.body >> 20, wire.payload >> 30, 1544 * k),
            (entries, body_mib, payload_gib, rows)
        );
        assert_eq!(
            144 * PARAMS
                .points(
                    PARENT,
                    Delivery {
                        registrations: 1,
                        productive_destinations: 1,
                        ..Delivery::default()
                    },
                    exponents
                )
                .unwrap()[3],
            registration_points
        );
    }
    let large = Exponents {
        score: 12,
        ..Exponents::default()
    };
    assert_eq!(
        score_envelope(PARAMS.score_unit, large, large, PANEL_320B, 0, 0)
            .unwrap()
            .slots,
        194
    );
    let huge = Exponents {
        score: u64::MAX,
        ..Exponents::default()
    };
    assert_eq!(
        score_envelope(PARAMS.score_unit, huge, huge, PANEL_320B, 0, 0)
            .unwrap()
            .slots,
        u64::MAX
    );
}

#[test]
fn separate_resource_caps_and_historical_service() {
    use nacre_rules::{admission::EditResourceUnits, capacity::historical_service};

    let units = EditResourceUnits::default();
    let effective = Exponents {
        score: 4,
        data: 2,
        positions: 3,
        registration: 1,
    };
    let limits = units.limits(PARAMS, effective, 999);
    assert_eq!(
        (
            limits.cells,
            limits.source_cells,
            limits.structural_cells,
            limits.rank
        ),
        (1 << 32, 1 << 32, 1 << 33, 256)
    );
    assert_eq!(
        (limits.operations, limits.uses, limits.declaration_bytes),
        (131_072, 262_144, 16 << 20)
    );
    assert_eq!(
        (limits.payload_bytes, limits.values, limits.products),
        (1 << 34, 1 << 32, 1 << 34)
    );
    assert_eq!(
        (limits.positions, limits.chunk_bytes, limits.work),
        (262_144, 1 << 37, 999)
    );
    let huge = units.limits(
        PARAMS,
        Exponents {
            data: 96,
            ..Exponents::default()
        },
        0,
    );
    assert_eq!((huge.payload_bytes, huge.values), (u128::MAX, 1 << 126));
    assert_eq!(historical_service(0, &[17]), Ok(17));
    assert_eq!(historical_service(3, &[11, 5, 6, 19, 1000]), Ok(19));
    assert!(historical_service(15, &[11; 15]).is_err());
    let mut prices = [3; 17];
    prices[15] = 17;
    prices[16] = 29;
    assert_eq!(historical_service(50, &prices), Ok(17));
    let envelope = score_envelope(
        PARAMS.score_unit,
        effective,
        effective,
        LAUNCH_PANEL,
        17,
        100_000_000_000_000_000,
    )
    .unwrap();
    assert_eq!(
        (envelope.live, envelope.slots),
        (100_000_000_000_000_000, 16)
    );
}

#[test]
fn chaining_package_sample_and_failure_arithmetic() {
    let strata = [940u128, 60, 512, 32];
    let jobs = strata.map(|n| n.div_ceil(32).clamp(1, n));
    assert_eq!(strata.into_iter().sum::<u128>(), 1544);
    assert_eq!(jobs, [30, 2, 16, 1]);
    let costs = [
        33_728_728_320,
        440_682_823_680,
        54_022_883_328,
        1_811_370_734_080,
    ];
    let pair = 2
        * (500 * 607_627_264
            + jobs
                .into_iter()
                .zip(costs)
                .map(|(n, cost)| n * cost)
                .sum::<u128>());
    assert_eq!((pair, 4 * pair), (9_745_555_992_576, 38_982_223_970_304));

    let body = [2u64, 1, 101802, 1, 1, 1, 32989, 3667, 2, 70984]
        .into_iter()
        .sum::<u64>();
    let package = body + 2_199_737_025;
    assert_eq!(
        (body, package, package.div_ceil(1 << 20)),
        (209_450, 2_199_946_475, 2099)
    );
    assert_eq!(
        (package + 591, package + 3997),
        (2_199_947_066, 2_199_950_472)
    );
    assert_eq!(16 * 1_050_680 + 4_194_304, 21_005_184);
    assert_eq!(2 + 2 + 32 * 1024, 32_772);
    assert_eq!(2 + 1 + 32 * 4, 131);

    for (k, attempts, burns, private_handoffs) in [
        (1, 133, 146_300, 144),
        (64, 8449, 9_293_900, 9216),
        (4096, 540_673, 594_740_300, 589_824),
    ] {
        let all_attempts = 1 + (16 * 8 + 4) * k;
        assert_eq!(
            (all_attempts, all_attempts * 1100, 144 * k),
            (attempts, burns, private_handoffs)
        );
    }
    assert_eq!((2101 * (1u128 << 30) / 4295), 525_246_000); // panel range alone
    assert_eq!(
        (2101 * (1u128 << 30) + 549_913_472 / 1281) / 4295,
        525_246_100
    );
    assert_eq!(4 * 321_309_317_854u128, 1_285_237_271_416);
    assert_eq!(22_290 + 63_105, 85_395);
}

#[test]
fn four_resource_threshold_independence() {
    let mut controller = CapacityController::new(PARAMS).unwrap();
    for height in 1..=456 {
        let delivery = match height {
            1..=8 => Delivery {
                score_work: PARAMS.score_unit,
                bytes: PARAMS.payload_unit,
                positions: PARAMS.position_unit,
                registrations: PARAMS.registrations,
                productive_destinations: 0,
                ..Delivery::default()
            },
            169..=176 => Delivery {
                score_work: 2 * PARAMS.score_unit,
                positions: PARAMS.position_unit,
                ..Delivery::default()
            },
            313..=320 => Delivery {
                bytes: PARAMS.payload_unit,
                registrations: PARAMS.registrations,
                ..Delivery::default()
            },
            _ => Delivery::default(),
        };
        let _ = controller.check_height(PARENT, height, delivery).unwrap();
        let wanted = match height {
            168 => Exponents {
                score: 1,
                data: 1,
                positions: 1,
                registration: 1,
            },
            312 => Exponents {
                score: 2,
                data: 0,
                positions: 1,
                registration: 0,
            },
            456 => Exponents {
                score: 1,
                data: 1,
                positions: 0,
                registration: 1,
            },
            _ => continue,
        };
        assert_eq!(controller.exponents(), wanted);
    }
}
