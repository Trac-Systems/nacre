//! Deterministic policy-1 prices by layout: worst, actual, sample and
//! single-job charges, slot packing, the scale search and the protected
//! floors. Expected amounts are the pinned literals of
//! reference/traces-node/prices/prices.json and the 03/06 examples, which the
//! Python reference (Y/node_price.py, Y/outcome.py) reproduces independently.

use nacre_model::{AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward, GrowthAxis};
use nacre_rules::{
    capacity::{
        Exponents, POSITION_COST, ScoreEnvelope, ServiceWindow, historical_service_window,
        score_envelope, slot_limit, work_charge,
    },
    outcome::{
        FACTORS, FactorTotals, Family, FamilyClass, LayoutPrice, PanelCost, Plan, Price, Registry,
        STORED_STRATA, SampleRate, Schedule,
    },
};
use nacre_scorer::cost::{OUTCOME_BUILD, OUTCOME_CHECK, WorkCost, WorkItem, packed_bytes};

const UNIT: u128 = 720_000_000_000_000;
const MIB: u128 = 1_048_576;
const REVEAL: u128 = 65_536;
const BASE_PRICE: u128 = 131_437_182_843_904;
const SERVICE: u128 = 16_339_945_549_728;

fn score(score: u64) -> Exponents {
    Exponents {
        score,
        ..Exponents::default()
    }
}

fn exponents(score: u64, data: u64, positions: u64, registration: u64) -> Exponents {
    Exponents {
        score,
        data,
        positions,
        registration,
    }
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

fn layout(name: &str) -> Config {
    match name {
        "tiny" => Config::nacre_tiny(),
        "launch" => Config::nacre(),
        "wider_residual" => Config::nacre()
            .grown(None, GrowthAxis::Residual, 768)
            .unwrap(),
        "large" => large_layout(),
        _ => unreachable!(),
    }
}

fn roster(mode: &str) -> Registry {
    let families = Registry::launch()
        .families()
        .iter()
        .map(|&family| Family {
            enabled: mode != "retrieval off" || family.id != 3,
            ..family
        })
        .collect();
    Registry::new(families).unwrap()
}

fn enabled(ids: impl IntoIterator<Item = u64>) -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for id in ids {
        families[id as usize].enabled = true;
    }
    Registry::new(families).unwrap()
}

fn levels_for(factor: u16, mode: &str) -> Vec<u8> {
    let level = FACTORS.iter().position(|&f| f == factor).unwrap() as u8;
    (0..32)
        .map(|id| if mode == "mixed" && id == 3 { 0 } else { level })
        .collect()
}

fn schedule_for(scale: u32, factor: u16, mode: &str) -> Schedule {
    let registry = roster(mode);
    Plan::new(&registry, scale, levels_for(factor, mode))
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn layout_price(config: &Config, schedule: &Schedule, effective: Exponents) -> LayoutPrice {
    LayoutPrice::new(config, schedule, REVEAL, UNIT, effective).unwrap()
}

// layout, roster, r, k_S, rows, high factor, Pᵣ, Eᵣ, slots (06:1879–1890).
type MatrixRow = (
    &'static str,
    &'static str,
    u32,
    u128,
    u64,
    u16,
    u128,
    u128,
    u64,
);
const MATRIX: [MatrixRow; 12] = [
    (
        "launch",
        "all",
        0,
        1,
        1544,
        1,
        131_437_182_843_904,
        145_840,
        1,
    ),
    (
        "launch",
        "all",
        1,
        8,
        2104,
        1,
        1_282_446_778_629_120,
        743_360,
        3,
    ),
    (
        "launch",
        "all",
        2,
        16,
        2664,
        1,
        2_433_456_374_414_336,
        1_340_880,
        3,
    ),
    (
        "launch",
        "all",
        2,
        32,
        2664,
        2,
        3_610_961_153_686_528,
        1_914_320,
        5,
    ),
    (
        "launch",
        "all",
        4,
        128,
        3784,
        4,
        11_919_893_527_919_616,
        5_976_560,
        6,
    ),
    (
        "launch",
        "all",
        8,
        1024,
        6024,
        8,
        43_019_998_952_946_688,
        20_982_320,
        16,
    ),
    (
        "launch",
        "all",
        32,
        32_768,
        19_464,
        32,
        661_903_366_334_970_880,
        303_692_720,
        34,
    ),
    (
        "launch",
        "all",
        8192,
        17_179_869_184,
        4_589_064,
        126,
        773_921_170_243_569_843_200,
        298_496_309_680,
        15_981,
    ),
    (
        "large",
        "all",
        1,
        512,
        2104,
        1,
        107_503_534_384_910_080,
        743_360,
        2,
    ),
    (
        "large",
        "all",
        2,
        2048,
        2664,
        2,
        294_376_662_773_796_608,
        1_914_320,
        4,
    ),
    (
        "launch",
        "mixed",
        2,
        32,
        2664,
        2,
        3_375_497_683_467_264,
        1_848_784,
        5,
    ),
    (
        "launch",
        "retrieval off",
        2,
        32,
        2536,
        2,
        2_912_993_241_005_056,
        1_712_208,
        6,
    ),
];

#[test]
fn packing_matrix_slots_scale_and_floors_at_p0() {
    for (name, mode, r, k, rows, factor, work, bytes, slots) in MATRIX {
        let config = layout(name);
        let schedule = schedule_for(r, factor, mode);
        let cap = score(k.ilog2().into());
        let service = config.service_work().unwrap();
        let quote = layout_price(&config, &schedule, cap);
        let limits = quote.limits(cap, service, 0).unwrap();
        let context = format!("{name} {mode} r={r} k={k}");
        assert_eq!(schedule.rows(), rows, "{context}");
        assert_eq!(
            schedule
                .bands()
                .iter()
                .map(|band| band.factor())
                .max()
                .unwrap_or(1),
            factor,
            "{context}"
        );
        assert_eq!(
            quote.worst(),
            PanelCost {
                work,
                comparison_bytes: bytes
            },
            "{context}"
        );
        assert_eq!(limits.slots, slots, "{context}");
        assert_eq!(quote.small(), config.worst_panel_work().unwrap());
        assert_eq!(quote.increment(), work - quote.small());
        // Only slots use the schedule. Keep and both ceilings stay at P₀.
        let legacy = score_envelope(UNIT, cap, cap, quote.small(), service, 0).unwrap();
        assert_eq!(
            (limits.live, limits.landing),
            (legacy.live, legacy.landing),
            "{context}"
        );
        if r > 0 {
            let registry = roster(mode);
            let totals = FactorTotals::new(&registry, &levels_for(factor, mode)).unwrap();
            let price_at = |e| Price::new(&config, service, REVEAL, UNIT, e).unwrap();
            assert_eq!(price_at(cap.score).scale(&totals, r / 2), r, "{context}");
            if mode == "all" {
                assert!(
                    price_at(cap.score - 1).scale(&totals, r / 2) < r,
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn slot_boundaries_with_signed_subtraction_and_zero_byte_slots() {
    let launch = Config::nacre();
    let price = |exponent| Price::new(&launch, SERVICE, REVEAL, UNIT, exponent).unwrap();
    let at = |exponent, work, comparison_bytes| {
        price(exponent)
            .slots(PanelCost {
                work,
                comparison_bytes,
            })
            .unwrap()
    };
    // 8U divided by the reserve gives 2 below 1440000000000001, then 1.
    assert_eq!(
        [
            1_439_999_999_999_999,
            1_440_000_000_000_000,
            1_440_000_000_000_001
        ]
        .map(|work| at(3, work, 743_360)),
        [3, 3, 2]
    );
    assert_eq!(
        [1_048_575, 1_048_576, 1_048_577].map(|bytes| at(0, BASE_PRICE, bytes)),
        [1, 1, 0]
    );
    // A work quotient of zero still leaves one slot, max(1, 0 − 1).
    assert_eq!(at(0, 1_282_446_778_629_120, 743_360), 1);
    assert_eq!(at(0, 3_610_961_153_686_528, 1_914_320), 0);
    for (quotient, expected) in [(0, 1), (1, 1), (2, 1), (3, 2), (4, 3)] {
        let work = UNIT.checked_div(quotient).unwrap_or(UNIT + 1);
        assert_eq!(slot_limit(UNIT, 63, work << 63, None), Ok(expected));
        assert_eq!(
            slot_limit(UNIT, 63, work << 63, Some(1)),
            Ok(expected),
            "quotient {quotient}"
        );
    }
    for reserve in [1, 2, u128::MAX - 1, u128::MAX] {
        assert!(matches!(at(0, reserve, 145_840), 0 | 1));
        assert!(matches!(at(0, BASE_PRICE, reserve), 0 | 1));
    }
    for panel in [(0, 145_840), (BASE_PRICE, 0)] {
        assert!(
            price(0)
                .slots(PanelCost {
                    work: panel.0,
                    comparison_bytes: panel.1
                })
                .is_err()
        );
    }
    assert!(slot_limit(0, 0, 1, None).is_err());
    // Live cut on an unchanged frozen start: Plan 4 with every level at 2.
    let registry = roster("all");
    let schedule = Plan::new(&registry, 4, vec![2; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    for (exponent, slots) in [(0, 0), (1, 0), (2, 0), (3, 1), (4, 1), (6, 2), (7, 6)] {
        let terms = price(exponent);
        let panel = terms.panel(&schedule).unwrap();
        assert_eq!(
            (panel.work, panel.comparison_bytes),
            (11_919_893_527_919_616, 5_976_560)
        );
        assert_eq!(terms.slots(panel), Ok(slots), "exponent {exponent}");
    }
}

#[test]
fn huge_exponents_saturate_without_shifting_limits() {
    let launch = Config::nacre();
    let service = launch.service_work().unwrap();
    let schedule = schedule_for(8192, 126, "all");
    for exponent in [
        63,
        64,
        65,
        95,
        96,
        97,
        127,
        128,
        129,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let cap = score(exponent);
        let quote = layout_price(&launch, &schedule, cap);
        let limits = quote.limits(cap, service, 0).unwrap();
        let power = 1u128.checked_shl(exponent.min(128) as u32).unwrap_or(0);
        let base = if power == 0 {
            u128::MAX
        } else {
            UNIT.saturating_mul(power)
        };
        assert_eq!((limits.live, limits.landing), (base, base), "{exponent}");
        // Both terms exceed u64 from about e = 85, so the slots saturate.
        let worst = quote.worst();
        let expected = if exponent <= 65 {
            let x = 1u128 << exponent;
            (UNIT * x / worst.work - 1)
                .min(MIB * x / worst.comparison_bytes)
                .min(x) as u64
        } else {
            u64::MAX
        };
        assert_eq!(limits.slots, expected, "{exponent}");
        // Work quotient 2^e less one, capped at u64::MAX.
        assert_eq!(
            slot_limit(u128::MAX, exponent, u128::MAX, Some(1)),
            Ok(if exponent >= 64 {
                u64::MAX
            } else {
                (1u64 << exponent) - 1
            })
        );
    }
    // floor(2^(20+e) / (2^128 − 1)) without materializing 2^(20+e).
    for (exponent, slots) in [
        (63, 0),
        (107, 0),
        (108, 1),
        (109, 2),
        (128, 1 << 20),
        (129, 1 << 21),
        (171, 1 << 63),
        (172, u64::MAX),
        (u64::MAX, u64::MAX),
    ] {
        assert_eq!(
            slot_limit(u128::MAX, exponent, 1, Some(u128::MAX)),
            Ok(slots),
            "exponent {exponent}"
        );
    }
    let large = score(u64::MAX);
    assert_eq!(
        layout_price(&launch, &schedule, large)
            .limits(large, service, 0)
            .unwrap(),
        ScoreEnvelope {
            live: u128::MAX,
            landing: u128::MAX,
            slots: u64::MAX,
            standalone: 0,
        }
    );
    // The landing exponent may never exceed the live one.
    assert!(
        layout_price(&launch, &schedule, score(5))
            .limits(score(4), service, 0)
            .is_err()
    );
    let terms = Price::new(&launch, SERVICE, REVEAL, UNIT, u64::MAX).unwrap();
    let registry = enabled([0]);
    let one = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    for exponent in [u64::MAX - 1, u64::MAX] {
        let terms = Price::new(&launch, SERVICE, REVEAL, UNIT, exponent).unwrap();
        assert_eq!(terms.slots(terms.panel(&one).unwrap()), Ok(u64::MAX));
    }
    assert_eq!(
        terms.panel(&one).unwrap(),
        PanelCost {
            work: 161_106_775_571_456,
            comparison_bytes: 162_912
        }
    );
    assert!(Price::new(&launch, SERVICE, REVEAL, 0, 0).is_err());
    for unit in [1, 2, u128::MAX - 1, u128::MAX] {
        assert!(Price::new(&launch, SERVICE, REVEAL, unit, 0).is_ok());
    }
}

#[test]
fn launch_and_maximum_allowances_by_band() {
    let launch = Config::nacre();
    for (r, factor, jobs, input_ids, output_ids, factor_sum, build) in [
        (1, 1, [496, 64], 778_240, 71_680, 560, 75_161_927_680u128),
        (
            8192,
            126,
            [4_063_232, 524_288],
            404_834_222_080,
            37_287_362_560,
            291_307_520,
            39_098_633_483_714_560,
        ),
    ] {
        let schedule = schedule_for(r, factor, "all");
        let by_class = [FamilyClass::Short, FamilyClass::Retrieval].map(|class| {
            schedule
                .bands()
                .iter()
                .filter(|band| band.family().class == class)
                .map(|band| u64::from(band.quota()))
                .sum::<u64>()
        });
        let sum = |f: &dyn Fn(nacre_rules::outcome::Band) -> u128| -> u128 {
            schedule.bands().iter().map(|&band| f(band)).sum()
        };
        assert_eq!(by_class, jobs);
        assert_eq!(
            sum(&|b| u128::from(b.quota()) * u128::from(b.factor())),
            factor_sum
        );
        assert_eq!(
            sum(&|b| u128::from(b.quota()) * b.input_ids() as u128),
            input_ids
        );
        assert_eq!(
            sum(&|b| u128::from(b.quota()) * b.output_ids() as u128),
            output_ids
        );
        assert_eq!(
            (factor_sum * OUTCOME_BUILD, factor_sum * OUTCOME_CHECK),
            (build, build)
        );
    }
    // r=1: two worst passes plus 8666 positions, and four-pass headroom.
    let first = layout_price(&launch, &schedule_for(1, 1, "all"), score(3));
    let panel = first.worst().work;
    assert_eq!(
        work_charge(&[panel, panel], 8666),
        Ok(2_574_198_603_905_024)
    );
    assert_eq!(8 * UNIT - 4 * panel, 630_212_885_483_520);
    assert_eq!(
        first.worst().comparison_bytes - REVEAL - 56,
        677_768,
        "dense row envelope"
    );
    assert_eq!(first.increment(), 1_151_009_595_785_216);
    // r=8192 at level 7: halves by factor, byte and work slots at k=2^34.
    let schedule = schedule_for(8192, 126, "all");
    let low_high = [1, 126].map(|factor| {
        schedule
            .bands()
            .iter()
            .filter(|band| band.factor() == factor)
            .map(|band| u64::from(band.quota()))
            .sum::<u64>()
    });
    assert_eq!(low_high, [2_293_760, 2_293_760]);
    assert_eq!(schedule.score_bytes(), 41_303_438);
    let upper = layout_price(&launch, &schedule, score(34));
    let worst = upper.worst();
    assert_eq!(worst.comparison_bytes - REVEAL - 56, 298_496_244_088);
    assert_eq!(64_120 + 49 * (schedule.rows() - 1544), 224_852_600);
    assert_eq!(MIB * (1 << 34) / worst.comparison_bytes, 60_350);
    assert_eq!(UNIT * (1 << 34) / worst.work - 1, 15_981);
    assert_eq!(
        upper
            .limits(score(34), launch.service_work().unwrap(), 0)
            .unwrap()
            .slots,
        15_981
    );
    let long = schedule
        .bands()
        .iter()
        .find(|band| band.family().class == FamilyClass::Retrieval && band.level() == 7)
        .copied()
        .unwrap();
    assert_eq!(
        (long.input_ids(), long.output_ids(), long.decoded_bytes()),
        (1_032_192, 16_128, 1_032_192)
    );
    assert!(long.input_ids() + long.output_ids() < 1_048_576);
    assert_eq!(43 + 8 * long.output_ids(), 129_067);
}

// The 05 small draw as stored jobs: loss windows, graded prefixes, guards.
fn stored(graded: &[usize]) -> impl Iterator<Item = WorkItem> + '_ {
    std::iter::repeat_n(WorkItem::Loss { length: 160 }, 940)
        .chain(std::iter::repeat_n(WorkItem::Loss { length: 2048 }, 60))
        .chain(graded.iter().map(|&length| WorkItem::Choice { length }))
        .chain(std::iter::repeat_n(
            WorkItem::Generation {
                input_allowance: 256,
                output_allowance: 64,
            },
            28,
        ))
        .chain(std::iter::repeat_n(
            WorkItem::Generation {
                input_allowance: 8192,
                output_allowance: 64,
            },
            4,
        ))
}

#[test]
fn actual_stored_prefixes_and_three_regular_endpoints() {
    let graded = [256, 200, 17];
    let schedule = schedule_for(1, 1, "all");
    let (live, start) = (score(4), score(3));
    let effective = live.landing(start);
    let before = Config::nacre();
    let after = layout("wider_residual");
    let quotes =
        [&before, &after, &before].map(|config| layout_price(config, &schedule, effective));
    let mut prices = [0; 3];
    for ((quote, config), price) in quotes
        .iter()
        .zip([&before, &after, &before])
        .zip(&mut prices)
    {
        let cost = WorkCost::new(config).unwrap();
        let actual: u128 = graded.iter().map(|&n| cost.prefix(n).unwrap()).sum();
        *price = quote.actual(graded).unwrap();
        assert_eq!(
            *price,
            quote.worst().work - 512 * cost.prefix(256).unwrap() + actual
        );
        // The packed 512×256 graded draw is the worst panel itself.
        assert_eq!(quote.actual([256; 512]).unwrap(), quote.worst().work);
        // Pricing the stored jobs item by item, as the policy-0 node does,
        // gives the same charge for the 05 loss windows and guard maxima.
        assert_eq!(quote.actual_items(stored(&graded)), Ok(*price));
        assert_eq!(
            quote.actual_items(stored(&[256; 512])),
            Ok(quote.worst().work)
        );
    }
    assert_eq!(prices[0], prices[2]);
    assert_ne!(prices[0], prices[1]);
    assert!(quotes[0].actual([256, 0]).is_err());
    let limits = quotes[0]
        .limits(live, before.service_work().unwrap(), 0)
        .unwrap();
    assert_eq!(
        (limits.slots, limits.landing, limits.live),
        (3, 8 * UNIT, 16 * UNIT)
    );
    // Regular work charges n+1 = 3 endpoints on their own layouts plus two
    // changed positions, within budget(x_S, P) and ScoreBudget separately.
    let regular = work_charge(&prices, 2).unwrap();
    assert_eq!(regular, prices.iter().sum::<u128>() + 2 * POSITION_COST);
    for (ceiling, auxiliary) in [
        (limits.landing, 0),
        (limits.live, limits.live - limits.landing),
    ] {
        for value in [ceiling - 1, ceiling, ceiling + 1] {
            let result = if auxiliary == 0 {
                limits.check_work(value, 0)
            } else {
                limits.check_work(limits.landing, value - limits.landing)
            };
            assert_eq!(
                result.is_ok(),
                value <= ceiling,
                "{value} against {ceiling}"
            );
        }
    }
}

#[test]
fn zero_slots_frozen_registration_exponents_and_promised_floor() {
    let launch = Config::nacre();
    let schedule = schedule_for(2, 2, "all");
    let service = launch.service_work().unwrap();
    let start = exponents(5, 2, 3, 4);
    let cut = exponents(0, 1, 4, 1);
    let promise = UNIT + 1;
    let anchor = layout_price(&launch, &schedule, start);
    let landed = layout_price(&launch, &schedule, cut.landing(start));
    assert_eq!(anchor.limits(start, service, 0).unwrap().slots, 5);
    let limits = landed.limits(cut, service, promise).unwrap();
    assert_eq!(
        (limits.slots, limits.landing, limits.live),
        (0, promise, promise)
    );
    let grown = exponents(6, 3, 5, 5);
    let restored = layout_price(&launch, &schedule, grown.landing(start));
    assert_eq!(restored.limits(grown, service, 0).unwrap().slots, 5);
    // At zero scale only the byte term binds: one slot up to 1048576 bytes.
    for size in [MIB - 1, MIB, MIB + 1] {
        let reveal = size - 80_248 - 56;
        let zero = LayoutPrice::new(
            &launch,
            &schedule_for(0, 1, "all"),
            reveal,
            UNIT,
            Exponents::default(),
        )
        .unwrap();
        assert_eq!(zero.worst().comparison_bytes, size);
        assert_eq!(zero.increment(), 0);
        assert_eq!(
            zero.limits(Exponents::default(), service, 0).unwrap().slots,
            u64::from(size <= MIB)
        );
    }
    // A comparison length beyond u64 cannot be framed at all.
    let reveal = u128::from(u64::MAX) - 80_248 - 56;
    for (reveal, fits) in [(reveal, true), (reveal + 1, false)] {
        let quote = LayoutPrice::new(
            &launch,
            &schedule_for(0, 1, "all"),
            reveal,
            UNIT,
            Exponents::default(),
        );
        assert_eq!(quote.is_ok(), fits);
    }
}

#[test]
fn private_samples_and_single_jobs_charge_one_load() {
    // layout, r, level, positions, stored pair, generated pair, total pair.
    for (name, r, level, positions, old, extra, total) in [
        (
            "launch",
            1,
            0,
            82,
            9_745_555_992_576u128,
            15_728_783_763_456,
            25_474_339_756_032,
        ),
        (
            "launch",
            2,
            1,
            115,
            9_745_555_992_576,
            47_418_053_818_368,
            57_163_609_810_944,
        ),
        (
            "large",
            1,
            0,
            82,
            1_094_192_613_478_384,
            1_261_575_987_534_336,
            2_355_768_601_012_720,
        ),
    ] {
        let config = layout(name);
        let quote = layout_price(&config, &schedule_for(r, FACTORS[level], "all"), score(0));
        let rate = SampleRate::POLICY_1;
        assert_eq!(quote.sample_positions(rate), Ok(positions), "{name} r={r}");
        let sample = quote.sample(rate, 500).unwrap();
        assert_eq!(2 * sample, total, "{name} r={r}");
        let cost = WorkCost::new(&config).unwrap();
        let stored = cost
            .check_endpoint([30, 2, 16, 1], packed_bytes(&config).unwrap(), 500)
            .unwrap();
        assert_eq!((2 * stored, 2 * (sample - stored)), (old, extra));
        // At 320B the first scale needs more than an ordinary check budget.
        assert_eq!(name == "large", 2 * sample > 1_120_000_000_000_000);
    }
    assert_eq!(
        STORED_STRATA.map(|z| SampleRate::POLICY_1.quota(z).unwrap()),
        [30, 2, 16, 1]
    );
    for (size, quota) in [(0, 0), (1, 1), (31, 1), (32, 1), (33, 2), (64, 2), (65, 3)] {
        assert_eq!(SampleRate::POLICY_1.quota(size), Ok(quota));
    }
    let full = SampleRate {
        numerator: 1,
        denominator: 1,
        minimum: 1,
    };
    assert_eq!(full.quota(u64::MAX), Ok(u64::MAX));
    for bad in [(1, 0), (2, 1)] {
        let rate = SampleRate {
            numerator: bad.0,
            denominator: bad.1,
            minimum: 1,
        };
        assert!(rate.quota(32).is_err());
    }

    // input_ids, factor, A without load, dispute pair, causal without load.
    for (name, n, factor, job, pair, causal) in [
        (
            "launch",
            512,
            1,
            1_854_349_545_472u128,
            21_731_268_091_904u128,
            135_894_823_936u128,
        ),
        (
            "launch",
            8192,
            1,
            3_613_315_956_736,
            25_249_200_914_432,
            1_825_826_169_856,
        ),
        (
            "launch",
            1024,
            2,
            3_753_626_378_240,
            25_529_821_757_440,
            273_686_915_072,
        ),
        (
            "launch",
            16384,
            2,
            7_292_432_678_912,
            32_607_434_358_784,
            3_680_170_330_112,
        ),
        (
            "launch",
            1_032_192,
            126,
            902_657_020_788_736,
            1_823_336_610_578_432,
            383_831_454_201_856,
        ),
        (
            "large",
            512,
            1,
            148_938_653_762_560,
            10_809_821_628_573_696,
            10_893_453_849_856,
        ),
        (
            "large",
            8192,
            1,
            289_717_179_940_864,
            11_091_378_680_930_304,
            146_545_462_210_816,
        ),
        (
            "large",
            1_032_192,
            126,
            54_904_003_782_180_864,
            120_319_951_885_410_304,
            24_822_497_044_962_816,
        ),
    ] {
        let config = layout(name);
        let scale = if factor == 1 { 1 } else { 2 };
        let schedule = schedule_for(scale, factor, "all");
        let band = schedule
            .bands()
            .iter()
            .find(|band| band.factor() == factor && band.input_ids() == n)
            .copied()
            .unwrap();
        let quote = layout_price(&config, &schedule, score(0));
        let (production, local) = quote.single_job(band, 500).unwrap();
        let cost = WorkCost::new(&config).unwrap();
        let cold = cost
            .cold(config.layout_stats().unwrap().encoded_bytes)
            .unwrap();
        let packed = packed_bytes(&config).unwrap();
        assert_eq!(
            (production - cold, 2 * production, local - 500 * packed),
            (job, pair, causal),
            "{name} n={n} h={factor}"
        );
        if (name, n, factor) == ("launch", 8192, 1) {
            assert_eq!(2 * local, 4_259_279_603_712);
        }
        assert_eq!(
            Price::new(&config, 0, REVEAL, UNIT, 0)
                .unwrap()
                .job(band.family().class, band.level()),
            Some(job)
        );
    }
    let price = Price::new(&Config::nacre(), 0, REVEAL, UNIT, 0).unwrap();
    assert_eq!(price.job(FamilyClass::Short, 8), None);
}

#[test]
fn scale_search_checks_the_u64_comparison_stream() {
    let launch = Config::nacre();
    // Two fitting retrieval roster sizes at level 7 and the first oversized
    // one. 8193 times the comparison bytes crosses u64::MAX at 66001.
    let terms = Price::new(&launch, SERVICE, REVEAL, UNIT, 100).unwrap();
    for (families, desired, size, stream) in [
        (
            65_999u64,
            8192,
            2_251_479_807_834_544u128,
            18_446_374_065_588_418_992u128,
        ),
        (
            66_000,
            8192,
            2_251_513_921_681_840,
            18_446_653_560_339_315_120,
        ),
        (
            66_001,
            4096,
            2_251_548_035_529_136,
            18_446_933_055_090_211_248,
        ),
    ] {
        let jobs = u128::from(families) * 64 * 8192 / 2;
        let bytes = 80_248 + REVEAL + 56 + jobs * (43 + 1024) + jobs * (43 + 1024 * 126);
        assert_eq!((bytes, 8193 * bytes), (size, stream));
        let counts = FactorTotals::from_counts([[0; 8], [families, 0, 0, 0, 0, 0, 0, families]]);
        assert_eq!(terms.scale(&counts, 8192), desired, "{families} families");
    }
    // Exact byte neighbors of u64::MAX with two or three comparisons.
    let registry = enabled([0]);
    let counts = FactorTotals::new(&registry, &[0; 32]).unwrap();
    for (stream, scale, chosen) in [
        (u128::from(u64::MAX) - 1, 1u32, 1),
        (u128::from(u64::MAX), 2, 2),
        (u128::from(u64::MAX) + 1, 1, 0),
    ] {
        let schedule = Plan::new(&registry, scale, vec![0; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let y = u128::from(scale);
        let reveal = stream / (y + 1) - 80_248 - 56 - (43 + 1024) * 16 * y;
        let terms = Price::new(&launch, SERVICE, reveal, UNIT, 64).unwrap();
        let size = terms.panel(&schedule).unwrap().comparison_bytes;
        assert_eq!((y + 1) * size, stream);
        assert_eq!(terms.scale(&counts, scale / 2), chosen, "stream {stream}");
    }
    // Widened row counts: the two-comparison item total crosses u64 here,
    // and the byte envelope already exceeds it, so nothing fits.
    let wide = Price::new(&launch, SERVICE, REVEAL, UNIT, 127).unwrap();
    let limit = 576_460_752_303_423_391u64;
    for (families, total) in [
        (limit - 1, 18_446_744_073_709_551_568u128),
        (limit, 18_446_744_073_709_551_600),
        (limit + 1, 18_446_744_073_709_551_632),
    ] {
        assert_eq!(2 * (1544 + 16 * u128::from(families)), total);
        let counts = FactorTotals::from_counts([[2 * families, 0, 0, 0, 0, 0, 0, 0], [0; 8]]);
        assert_eq!(wide.scale(&counts, 0), 0);
    }
}

#[test]
fn scale_reserves_each_resource_and_saturates() {
    let launch = Config::nacre();
    let low = enabled([0]);
    let counts = FactorTotals::new(&low, &[0; 32]).unwrap();
    let price = |service, reveal, unit, exponent| {
        Price::new(&launch, service, reveal, unit, exponent).unwrap()
    };
    for (exponent, expected) in [(0, 0), (1, 1), (2, 1)] {
        assert_eq!(
            price(SERVICE, REVEAL, UNIT, exponent).scale(&counts, 0),
            expected
        );
    }
    let schedule = Plan::new(&low, 1, vec![0; 32])
        .unwrap()
        .schedule(&low)
        .unwrap();
    let panel = price(SERVICE, REVEAL, UNIT, 0)
        .panel(&schedule)
        .unwrap()
        .work;
    assert_eq!(panel, 161_106_775_571_456);
    for (service, chosen) in [
        (956_678_599_543_807, 1),
        (956_678_599_543_808, 1),
        (956_678_599_543_809, 0),
    ] {
        assert_eq!(
            3 * panel + POSITION_COST + service,
            2 * UNIT + service - 956_678_599_543_808
        );
        assert_eq!(price(service, REVEAL, UNIT, 1).scale(&counts, 0), chosen);
    }
    for (reveal, chosen) in [(951_199, 1), (951_200, 1), (951_201, 0)] {
        assert_eq!(price(SERVICE, reveal, UNIT, 1).scale(&counts, 0), chosen);
    }
    for unit in [u128::MAX - 1, u128::MAX] {
        assert_eq!(
            price(SERVICE, REVEAL, unit, u64::MAX).scale(&counts, 8192),
            8192
        );
    }
    // The (y+2) work reserve at the u128 edge with a maximal unit.
    for (service, chosen) in [
        (340_282_366_920_938_463_463_374_124_110_367_755_262, 1),
        (340_282_366_920_938_463_463_374_124_110_367_755_263, 1),
        (340_282_366_920_938_463_463_374_124_110_367_755_264, 0),
    ] {
        assert_eq!(
            price(service, REVEAL, u128::MAX, 1).scale(&counts, 0),
            chosen
        );
    }
    // 56 short families: the scheduled envelope is exactly 1048576 at 12240.
    let mut families: Vec<_> = roster("retrieval off").families().to_vec();
    families.extend((32..57).map(|id| Family {
        id,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    }));
    let registry = Registry::new(families).unwrap();
    let counts = FactorTotals::new(&registry, &[0; 57]).unwrap();
    let schedule = Plan::new(&registry, 1, vec![0; 57])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    assert_eq!(schedule.rows(), 2440);
    for (reveal, size, chosen) in [
        (12_239, 1_048_575, 1),
        (12_240, 1_048_576, 1),
        (12_241, 1_048_577, 0),
    ] {
        let terms = price(SERVICE, reveal, 100_000_000_000_000_000, 1);
        assert_eq!(
            terms.panel(&schedule).unwrap(),
            PanelCost {
                work: 1_792_934_375_586_816,
                comparison_bytes: size
            }
        );
        assert_eq!(terms.scale(&counts, 0), chosen);
    }
    for (exponent, chosen) in [(0, 0), (1, 1), (2, 1)] {
        let terms = price(SERVICE, 12_240, 100_000_000_000_000_000, exponent);
        assert_eq!(terms.scale(&counts, 0), chosen);
    }
    // Prior scales double up to OutcomeMaxScale.
    for (prior, expected) in [(2048, 4096), (4096, 8192), (8192, 8192)] {
        let price = price(SERVICE, REVEAL, UNIT, 63);
        assert_eq!(
            price.scale(&FactorTotals::new(&low, &[0; 32]).unwrap(), prior),
            expected
        );
    }
    // A positive level requires y ≥ 2 even when the prior scale was 0.
    let mut levels = vec![0; 32];
    levels[0] = 1;
    let raised = FactorTotals::new(&low, &levels).unwrap();
    assert_eq!(raised.counts()[0][..2], [1, 1]);
    assert_eq!(price(SERVICE, REVEAL, UNIT, 34).scale(&raised, 0), 2);
    assert!(FactorTotals::new(&low, &[0; 31]).is_err());
    let mut levels = vec![0; 32];
    levels[0] = 8;
    assert!(FactorTotals::new(&low, &levels).is_err());
}

#[test]
fn historical_service_exact_window_and_pending() {
    let launch = Config::nacre().service_work().unwrap();
    let large = large_layout().service_work().unwrap();
    assert_eq!((launch, large), (SERVICE, 5_840_009_595_110_594));
    for count in [15u64, 16, 17] {
        let prices = std::iter::repeat_n(Some(launch), count as usize - 1).chain([Some(large)]);
        assert_eq!(
            historical_service_window(count - 1, prices),
            Ok(ServiceWindow::Price(if count <= 16 {
                large
            } else {
                launch
            }))
        );
    }
    let exact: Vec<_> = std::iter::repeat_n(Some(launch), 15)
        .chain([Some(large)])
        .collect();
    assert!(historical_service_window(15, exact[..15].iter().copied()).is_err());
    let mut missing = exact.clone();
    missing[8] = None;
    assert_eq!(
        historical_service_window(15, missing),
        Ok(ServiceWindow::Pending)
    );
    // A missing height older than the window is never read.
    let mut old = exact.clone();
    old.push(None);
    assert_eq!(
        historical_service_window(15, old),
        Ok(ServiceWindow::Price(large))
    );
    assert_eq!(
        historical_service_window(0, [Some(7)]),
        Ok(ServiceWindow::Price(7))
    );
    assert_eq!(
        historical_service_window(u64::MAX, exact),
        Ok(ServiceWindow::Price(large))
    );
}
