//! Policy-1 sizing on synthetic schedules and measured retained I/O.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    sync::OnceLock,
};

use nacre_codec::{
    Decode, Encode, HashContext, ListProof, Reader, VarU64, h, h_reader, merkle_root_iter,
};
use nacre_exam::QUOTAS;
use nacre_ledger::CompactFiling;
use nacre_model::{AttentionShape, Config, ExpertSlot, FeedForward, GrowthAxis};
use nacre_rules::{
    ParameterTable,
    capacity::{
        CapacityParameters, Delivery, Exponents, Maxima, POSITION_COST, PanelPrice, ParentDelivery,
        check_after_decay, forward_reserve, score_envelope, work_charge,
    },
    outcome::{Difficulty, FACTORS, FamilyClass, PanelCost, Plan, Price, Registry, Schedule},
};
use nacre_scorer::cost::{WorkCost, WorkItem, packed_bytes};
use serde::Deserialize;

use super::Temp;
use crate::node::archive;

const MIB: u64 = 1 << 20;
const SCORE_UNIT: u128 = 720_000_000_000_000;
const REVEAL_BYTES: u128 = 65_536;
const BUILD: u128 = 134_217_728;
const CHECK_BUDGET: u128 = 1_120_000_000_000_000;
const VECTORS: &str = include_str!("../../../../../../reference/traces-node/prices/prices.json");

#[derive(Debug, Deserialize)]
struct MatrixRow(String, String, u32, u64, u64, u16, u128, u128, u64);

#[derive(Deserialize)]
struct Endpoint(String, usize, u16, u128, u128, u128);

#[derive(Deserialize)]
struct Sample(String, u32, u8, u64, u128, u128, u128);

#[derive(Deserialize)]
struct Vectors {
    matrix: Vec<MatrixRow>,
    layouts: BTreeMap<String, [u128; 7]>,
    prefixes: BTreeMap<String, Vec<(usize, u128)>>,
    endpoints: Vec<Endpoint>,
    samples: Vec<Sample>,
    launch_first: BTreeMap<String, u64>,
    upper: BTreeMap<String, u64>,
    compact_filing: BTreeMap<String, u64>,
    useful_delivery: DeliveryVectors,
    partial_comparison: Vec<(u32, u8, u64, u64, bool)>,
    partial_attempt_bytes: u64,
    retained_digest: String,
}

#[derive(Deserialize)]
struct DeliveryVectors {
    coefficients: u128,
    stored_positions: u128,
    with_retrieval: u128,
    endpoints: u128,
    points_at_128: [u64; 2],
    points_without_retrieval_at_32: u64,
}

fn vectors() -> &'static Vectors {
    static DATA: OnceLock<Vectors> = OnceLock::new();
    DATA.get_or_init(|| serde_json::from_str(VECTORS).expect("decode private sample vectors"))
}

pub(super) fn config(name: &str) -> Config {
    match name {
        "tiny" => Config::nacre_tiny(),
        "launch" => Config::nacre(),
        "wider_residual" => Config::nacre()
            .grown(None, GrowthAxis::Residual, 768)
            .unwrap(),
        "large" => {
            let mut cfg = Config::nacre();
            cfg.h = 4096;
            cfg.n = 45;
            cfg.layers = (0..cfg.n).map(|i| cfg.initial_layer(i)).collect();
            cfg.mtp.h = cfg.h;
            for block in cfg.layers.iter_mut().chain([&mut cfg.mtp]) {
                block.shape = match block.shape {
                    AttentionShape::Linear { .. } => AttentionShape::Linear { b: 64, c: 128 },
                    AttentionShape::Sparse { .. } => AttentionShape::Sparse {
                        a: 64,
                        u: 256,
                        w: 256,
                        q: 1536,
                        k: 512,
                        j: 32,
                        i: 128,
                    },
                };
                match &mut block.feed_forward {
                    FeedForward::Dense { width } => *width = 12288,
                    FeedForward::Moe { width, slots } => {
                        *width = 2048;
                        *slots = (0..288)
                            .map(|id| ExpertSlot { id, enabled: true })
                            .collect();
                    }
                }
            }
            cfg
        }
        _ => panic!("unknown layout {name}"),
    }
}

fn schedule(scale: u32, level: u8, mode: &str) -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = mode != "retrieval off" || family.class != FamilyClass::Retrieval;
    }
    let levels = families
        .iter()
        .map(|family| {
            if mode == "mixed" && family.class == FamilyClass::Retrieval {
                0
            } else {
                level
            }
        })
        .collect();
    let registry = Registry::new(families).unwrap();
    Plan::new(&registry, scale, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn price(cfg: &Config, multiplier: u64) -> Price {
    assert!(multiplier.is_power_of_two());
    Price::new(
        cfg,
        cfg.service_work().unwrap(),
        REVEAL_BYTES,
        SCORE_UNIT,
        u64::from(multiplier.ilog2()),
    )
    .unwrap()
}

// The active node row framer is a separate implementation card. This test
// oracle prices the enclosing span before touching any row or allocating it.
fn row_bounds(schedule: &Schedule) -> (u128, u128) {
    let min = 64_120 + 49 * u128::from(schedule.rows() - 1544);
    let max = schedule.bands().iter().fold(80_248, |sum, band| {
        sum + u128::from(band.quota()) * (43 + 8 * band.output_ids() as u128)
    });
    (min, max)
}

#[test]
fn exact_prefix_sums_and_context_limit() {
    for (name, expected) in &vectors().layouts {
        let cfg = config(name);
        let cost = WorkCost::new(&cfg).unwrap();
        let ([base, pool, attention], stats) = cfg.work_position_terms().unwrap();
        assert_eq!(
            [
                base,
                pool,
                attention,
                cost.cold(stats.encoded_bytes).unwrap(),
                packed_bytes(&cfg).unwrap(),
                cfg.worst_panel_work().unwrap(),
                cfg.service_work().unwrap()
            ],
            *expected,
            "{name}"
        );
        for &(n, total) in &vectors().prefixes[name] {
            assert_eq!(cost.prefix(n).unwrap(), total, "{name} J({n})");
            if n <= 2053 {
                let [base, pool, attention, ..] = *expected;
                let direct: u128 = (1..=n as u128)
                    .map(|l| {
                        let p = l / 4;
                        base + pool * p + attention * (4 * p.min(512) + l % 4)
                    })
                    .sum();
                assert_eq!(direct, total, "{name} serial J({n})");
            }
        }
    }
    let cfg = Config::nacre();
    let cost = WorkCost::new(&cfg).unwrap();
    assert_eq!(cost.position(2051).unwrap(), 219_931_488);
    assert_eq!(cost.position(2052).unwrap(), 219_919_552);
    assert!(cost.position(0).is_err());
    assert_eq!(cost.prefix(0).unwrap(), 0);
    for (n, g, allowed) in [
        (0, 1, false),
        (1, 0, false),
        (1, 1, true),
        (cfg.t - 2, 1, true),
        (cfg.t - 1, 1, true),
        (cfg.t, 1, false),
        (usize::MAX, 1, false),
    ] {
        assert_eq!(
            cost.item(WorkItem::Generation {
                input_allowance: n,
                output_allowance: g
            })
            .is_ok(),
            allowed
        );
    }
}

#[test]
fn capacity_matrix_and_slot_boundaries() {
    for row in &vectors().matrix {
        let MatrixRow(name, mode, r, k, rows, factor, work, bytes, slots) = row;
        let level = FACTORS.iter().position(|f| f == factor).unwrap() as u8;
        let scheduled = schedule(*r, level, mode);
        assert_eq!(scheduled.rows(), *rows, "{row:?}");
        assert_eq!(
            scheduled
                .bands()
                .iter()
                .map(|b| b.factor())
                .max()
                .unwrap_or(1),
            *factor
        );
        let price = price(&config(name), *k);
        let panel = price.panel(&scheduled).unwrap();
        assert_eq!(
            panel,
            PanelCost {
                work: *work,
                comparison_bytes: *bytes
            },
            "{row:?}"
        );
        assert_eq!(row_bounds(&scheduled).1 + REVEAL_BYTES + 56, *bytes);
        assert_eq!(price.slots(panel).unwrap(), *slots, "{row:?}");
    }
    let launch = Config::nacre();
    let one = price(&launch, 1);
    for (byte_limit, expected) in [(MIB - 1, 1), (MIB, 1), (MIB + 1, 0)] {
        let panel = PanelCost {
            work: 131_437_182_843_904,
            comparison_bytes: byte_limit.into(),
        };
        assert_eq!(one.slots(panel).unwrap(), expected);
    }
    let short = Registry::launch().families()[0];
    let families = (0..56)
        .map(|id| nacre_rules::outcome::Family {
            id,
            enabled: true,
            ..short
        })
        .collect();
    let equality = Registry::new(families).unwrap();
    let equality = Plan::new(&equality, 1, vec![0; 56])
        .unwrap()
        .schedule(&equality)
        .unwrap();
    for (reveal, slots) in [(12_239, 1), (12_240, 1), (12_241, 0)] {
        let price = Price::new(
            &launch,
            launch.service_work().unwrap(),
            reveal,
            SCORE_UNIT,
            0,
        )
        .unwrap();
        let panel = price.panel(&equality).unwrap();
        assert_eq!(panel.comparison_bytes, 1_036_280 + reveal + 56);
        assert_eq!(price.slots(panel).unwrap(), slots);
    }
    let eight = price(&launch, 8);
    for (work, expected) in [
        (2 * SCORE_UNIT - 1, 3),
        (2 * SCORE_UNIT, 3),
        (2 * SCORE_UNIT + 1, 2),
    ] {
        assert_eq!(
            eight
                .slots(PanelCost {
                    work,
                    comparison_bytes: 743_360
                })
                .unwrap(),
            expected
        );
    }
    let large = config("large");
    let k = Exponents {
        score: 9,
        ..Exponents::default()
    };
    let small = score_envelope(
        SCORE_UNIT,
        k,
        k,
        large.worst_panel_work().unwrap(),
        large.service_work().unwrap(),
        0,
    )
    .unwrap();
    assert_eq!(small.slots, 23);
    assert_eq!(
        price(&large, 512)
            .slots(price(&large, 512).panel(&schedule(1, 0, "all")).unwrap())
            .unwrap(),
        2
    );
}

#[test]
fn endpoints_samples_and_partial_route() {
    for Endpoint(name, n, factor, work, dispute, local) in &vectors().endpoints {
        let cfg = config(name);
        let cost = WorkCost::new(&cfg).unwrap();
        let g = 128 * usize::from(*factor);
        let item = WorkItem::Generation {
            input_allowance: *n,
            output_allowance: g,
        };
        let extra = 2 * BUILD * u128::from(*factor);
        assert_eq!(cost.item(item).unwrap() + extra, *work);
        assert_eq!(
            2 * (work
                + cost
                    .cold(cfg.layout_stats().unwrap().encoded_bytes)
                    .unwrap()),
            *dispute
        );
        assert_eq!(cost.check_cost([item], 0, 500).unwrap() + extra, *local);
    }
    for Sample(name, r, level, count, stored, generated, total) in &vectors().samples {
        let cfg = config(name);
        let cost = WorkCost::new(&cfg).unwrap();
        let schedule = schedule(*r, *level, "all");
        let stored_cost = cost
            .check_endpoint([30, 2, 16, 1], packed_bytes(&cfg).unwrap(), 500)
            .unwrap();
        let (positions, added) =
            schedule
                .bands()
                .iter()
                .fold((49, 0), |(positions, added), band| {
                    let quota = u64::from(band.quota().div_ceil(32));
                    let job = cost.prefix(band.input_ids() + band.output_ids()).unwrap()
                        + 2 * BUILD * u128::from(band.factor());
                    (positions + quota, added + u128::from(quota) * job)
                });
        assert_eq!(
            (
                positions,
                2 * stored_cost,
                2 * added,
                2 * (stored_cost + added)
            ),
            (*count, *stored, *generated, *total),
            "{name}, scale {r}"
        );
        assert_eq!(*total > CHECK_BUDGET, name == "large");
    }
    let cfg = Config::nacre();
    let work = WorkCost::new(&cfg).unwrap();
    let retrieval = WorkItem::Generation {
        input_allowance: 8192,
        output_allowance: 128,
    };
    let pair = 2
        * (work
            .check_cost([retrieval], packed_bytes(&cfg).unwrap(), 500)
            .unwrap()
            + 2 * BUILD);
    assert_eq!(
        pair,
        u128::from(vectors().launch_first["retrieval_check_pair"])
    );
    for &(scale, level, count, expected, fits) in &vectors().partial_comparison {
        let scheduled = schedule(scale, level, "all");
        let r = scheduled.rows();
        assert_eq!(count % r, 0);
        let depth = u64::BITS - (count - 1).leading_zeros();
        let bytes = 147 * u128::from(r.div_ceil(31))
            + row_bounds(&scheduled).1
            + u128::from(r) * (53 + 32 * u128::from(depth));
        assert_eq!(bytes, u128::from(expected));
        assert_eq!(bytes <= 4 * u128::from(MIB), fits);
    }
}

#[test]
fn launch_and_maximum_counters() {
    let launch = Config::nacre();
    let first = &vectors().launch_first;
    let initial = schedule(1, 0, "all");
    let mut counts = BTreeMap::new();
    for band in initial.bands() {
        *counts.entry(band.family().id == 3).or_insert(0_u64) += u64::from(band.quota());
    }
    assert_eq!(counts[&false], first["short_jobs"]);
    assert_eq!(counts[&true], first["retrieval_jobs"]);
    let upper = &vectors().upper;
    let maximum = schedule(8192, 7, "all");
    for (scheduled, expected) in [(&initial, first), (&maximum, upper)] {
        let mut jobs = BTreeMap::new();
        let (mut factors, mut input, mut output) = (0, 0, 0);
        for band in scheduled.bands() {
            let n = u64::from(band.quota());
            *jobs.entry(band.factor()).or_insert(0_u64) += n;
            factors += n * u64::from(band.factor());
            input += n * band.input_ids() as u64;
            output += n * band.output_ids() as u64;
        }
        assert_eq!(input, expected["input_ids"]);
        assert_eq!(output, expected["output_ids"]);
        assert_eq!(
            u128::from(factors) * BUILD,
            u128::from(expected["build_work"])
        );
        assert_eq!(
            u128::from(factors) * BUILD,
            u128::from(expected["check_work"])
        );
        if scheduled.rows() == maximum.rows() {
            assert_eq!(
                jobs,
                BTreeMap::from([(1, upper["low_jobs"]), (126, upper["high_jobs"])])
            );
            assert_eq!(jobs.values().sum::<u64>(), upper["jobs"]);
            assert_eq!(factors, upper["factor_sum"]);
        }
    }
    assert_eq!(
        row_bounds(&maximum),
        (u128::from(upper["row_min"]), u128::from(upper["row_max"]))
    );
    let long = maximum
        .bands()
        .iter()
        .find(|b| b.family().id == 3 && b.factor() == 126)
        .unwrap();
    assert_eq!(long.input_ids() as u64, upper["long_input"]);
    assert_eq!(long.output_ids() as u64, upper["long_output"]);
    assert_eq!(long.decoded_bytes() as u64, upper["long_decoded_bytes"]);
    assert_eq!(
        (long.input_ids() + long.output_ids()) as u64,
        upper["long_context"]
    );
    assert_eq!((43 + 8 * long.output_ids()) as u64, upper["long_row_bytes"]);
    let k = 1_u64 << 34;
    let priced = price(&launch, k);
    let panel = priced.panel(&maximum).unwrap();
    assert_eq!(
        u128::from(k) * u128::from(MIB) / panel.comparison_bytes,
        u128::from(upper["byte_slots"])
    );
    assert_eq!(priced.slots(panel).unwrap(), upper["work_slots"]);
    let panel = price(&launch, 8).panel(&initial).unwrap().work;
    assert_eq!(
        work_charge(&[panel; 2], first["positions"].into()).unwrap(),
        u128::from(first["regular_work"])
    );
    assert_eq!(
        SCORE_UNIT * 8 - 4 * panel,
        u128::from(first["four_pass_headroom"])
    );
    let row_bytes = row_bounds(&initial).1 as u64;
    assert_eq!(row_bytes, first["row_bytes"]);
    let body = [
        2,
        1,
        101_802,
        1,
        1,
        1,
        32_989,
        3667,
        VarU64(initial.rows()).encode_to_vec().len() as u64,
        row_bytes,
    ]
    .into_iter()
    .sum::<u64>();
    assert_eq!(body, first["body_bytes"]);
    let package = body + 2_199_737_025;
    assert_eq!(package, first["package_bytes"]);
    assert_eq!(package.div_ceil(MIB), first["parts"]);
}

#[test]
fn scale_limits_forward_reserve_and_delivery_points() {
    let cfg = Config::nacre();
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|family| {
                let mut family = *family;
                family.enabled = true;
                family
            })
            .collect(),
    )
    .unwrap();
    let state = Difficulty::new(Plan::initial(&registry), 0);
    let scheduled = schedule(1, 0, "all");
    let panel = price(&cfg, 8).panel(&scheduled).unwrap();
    let service = cfg.service_work().unwrap();
    let required = 3 * panel.work + POSITION_COST + service;
    let exponent = 3;
    for budget in [
        required.div_ceil(8) - 1,
        required.div_ceil(8),
        required.div_ceil(8) + 1,
    ] {
        let price = Price::new(&cfg, service, REVEAL_BYTES, budget, exponent).unwrap();
        let planned = state.update(&registry, 168, &[], &price).unwrap();
        assert_eq!(planned.plan().scale(), u32::from(8 * budget >= required));
    }
    let limit = 8 * u128::from(MIB) / 2 - row_bounds(&scheduled).1 - 56;
    for reveal in [limit - 1, limit, limit + 1] {
        let price = Price::new(&cfg, service, reveal, SCORE_UNIT, exponent).unwrap();
        assert_eq!(
            state
                .update(&registry, 168, &[], &price)
                .unwrap()
                .plan()
                .scale(),
            u32::from(reveal <= limit)
        );
    }
    let parent = Exponents {
        score: 4,
        ..Exponents::default()
    };
    let effective = parent.landing(Exponents {
        score: 3,
        ..Exponents::default()
    });
    let params = CapacityParameters::from_table(&ParameterTable::default());
    let base_panel = cfg.worst_panel_work().unwrap();
    let envelope = score_envelope(SCORE_UNIT, parent, effective, base_panel, service, 0).unwrap();
    for limit in [envelope.landing, envelope.live] {
        for delta in [-1, 0, 1] {
            let work = limit.checked_add_signed(delta).unwrap();
            let result = if limit == envelope.landing {
                envelope.check_work(work, 0)
            } else {
                envelope.check_work(0, work)
            };
            assert_eq!(result.is_ok(), delta <= 0);
        }
    }
    let reserve = forward_reserve(panel.work, service, service - 1).unwrap();
    for delta in [-1, 0, 1] {
        let ceiling = nacre_rules::capacity::ScoreEnvelope {
            landing: reserve.checked_add_signed(delta).unwrap(),
            ..envelope
        };
        assert_eq!(
            ceiling
                .check_forward(PanelPrice::plain(panel.work), service, service - 1)
                .is_ok(),
            delta >= 0
        );
    }
    let large = config("large");
    let base_large = large.worst_panel_work().unwrap();
    let decay = check_after_decay(
        params,
        PanelPrice::plain(base_large),
        Maxima {
            service: large.service_work().unwrap(),
            job: 0,
        },
        12,
        4,
    )
    .unwrap();
    assert_eq!(
        decay.landing,
        forward_reserve(base_large, large.service_work().unwrap(), 0).unwrap()
    );
    assert!(
        decay
            .check_forward(
                PanelPrice::plain(price(&large, 512).panel(&scheduled).unwrap().work),
                large.service_work().unwrap(),
                0
            )
            .is_err()
    );

    let v = &vectors().useful_delivery;
    let delivery_parent = ParentDelivery {
        panel: base_panel,
        service,
        coefficients: v.coefficients,
        test: 0,
        job: 0,
    };
    let retrieval = schedule(4, 2, "all").retrieval_positions();
    assert_eq!(v.stored_positions + retrieval, v.with_retrieval);
    for (positions, points) in [v.stored_positions, v.with_retrieval]
        .into_iter()
        .zip(v.points_at_128)
    {
        let delivery = Delivery {
            score_work: positions * v.coefficients * v.endpoints,
            ..Delivery::default()
        };
        assert_eq!(
            params
                .points(
                    delivery_parent,
                    delivery,
                    Exponents {
                        score: 7,
                        ..Exponents::default()
                    }
                )
                .unwrap()[0],
            points
        );
    }
    assert_eq!(schedule(2, 1, "retrieval off").retrieval_positions(), 0);
    let delivery = Delivery {
        score_work: v.stored_positions * v.coefficients * v.endpoints,
        ..Delivery::default()
    };
    assert_eq!(
        params
            .points(
                delivery_parent,
                delivery,
                Exponents {
                    score: 5,
                    ..Exponents::default()
                }
            )
            .unwrap()[0],
        v.points_without_retrieval_at_32
    );
}

#[derive(Default)]
struct ReadMeter {
    calls: u64,
    total: u64,
    largest: usize,
}

struct Measured<R>(R, ReadMeter);

impl<R: Read> Read for Measured<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(buffer)?;
        self.1.calls += u64::from(count != 0);
        self.1.total += count as u64;
        self.1.largest = self.1.largest.max(count);
        Ok(count)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SpanError {
    Count,
    Prefix,
    Width,
}

// Model the framing preflight over a logical file with only the count
// physically present. The node decoder owns the authenticated range.
fn logical_span(
    source: &mut impl Read,
    length: u64,
    header_count: u64,
    pairs: u64,
    schedule: &Schedule,
) -> Result<u128, SpanError> {
    let total = schedule.rows().checked_mul(pairs).ok_or(SpanError::Count)?;
    if total != header_count {
        return Err(SpanError::Count);
    }
    let mut prefix = [0; 10];
    let mut prefix_length = 0;
    for byte in &mut prefix {
        source
            .read_exact(std::slice::from_mut(byte))
            .map_err(|_| SpanError::Prefix)?;
        prefix_length += 1;
        if *byte < 128 {
            break;
        }
    }
    let mut cursor = Reader::new(&prefix[..prefix_length]);
    if VarU64::decode(&mut cursor)
        .map_err(|_| SpanError::Prefix)?
        .0
        != total
    {
        return Err(SpanError::Count);
    }
    let (min, max) = row_bounds(schedule);
    let bytes = u128::from(length)
        .checked_sub(prefix_length as u128)
        .ok_or(SpanError::Width)?;
    if !(min * u128::from(pairs)..=max * u128::from(pairs)).contains(&bytes) {
        return Err(SpanError::Width);
    }
    Ok(bytes)
}

#[test]
fn logical_row_stream_checks_limits_before_reading_rows() {
    let schedule = schedule(8192, 7, "all");
    let rows = schedule.rows();
    let prefix = VarU64(rows).encode_to_vec();
    let (lower, upper) = row_bounds(&schedule);
    for (width, allowed) in [
        (lower - 1, false),
        (lower, true),
        (lower + 1, true),
        (upper - 1, true),
        (upper, true),
        (upper + 1, false),
    ] {
        let mut source = Measured(prefix.as_slice(), ReadMeter::default());
        assert_eq!(
            logical_span(&mut source, 4 + width as u64, rows, 1, &schedule),
            if allowed {
                Ok(width)
            } else {
                Err(SpanError::Width)
            }
        );
        assert_eq!(
            (source.1.calls, source.1.total, source.1.largest),
            (4, 4, 1)
        );
    }
    for count in [rows - 1, rows, rows + 1] {
        let declared = VarU64(count).encode_to_vec();
        let mut source = Measured(declared.as_slice(), ReadMeter::default());
        assert_eq!(
            logical_span(&mut source, lower as u64 + 4, rows, 1, &schedule).is_ok(),
            count == rows
        );
        assert_eq!(source.1.total, 4);
        let mut source = Measured(prefix.as_slice(), ReadMeter::default());
        assert_eq!(
            logical_span(&mut source, lower as u64 + 4, count, 1, &schedule).is_ok(),
            count == rows
        );
        assert_eq!(source.1.total, if count == rows { 4 } else { 0 });
    }
    for mut bytes in [&[0x80, 0x00][..], &[0x80; 10], &prefix[..3]] {
        assert_eq!(
            logical_span(&mut bytes, lower as u64 + 4, rows, 1, &schedule),
            Err(SpanError::Prefix)
        );
    }
    let max_pairs = u64::MAX / rows;
    for pairs in [max_pairs - 1, max_pairs, max_pairs + 1] {
        let count = rows.checked_mul(pairs);
        assert_eq!(count.is_some(), pairs <= max_pairs);
        let total = count.unwrap_or(u64::MAX);
        let prefix = VarU64(total).encode_to_vec();
        let mut source = Measured(prefix.as_slice(), ReadMeter::default());
        let status = logical_span(&mut source, u64::MAX, total, pairs, &schedule);
        if count.is_some() {
            assert!(lower * u128::from(pairs) > u128::from(u64::MAX));
            assert_eq!(status, Err(SpanError::Width));
            assert_eq!(source.1.total, 10);
        } else {
            assert_eq!(status, Err(SpanError::Count));
            assert_eq!(source.1.calls, 0);
        }
    }
    let last = (u64::MAX - 10) / lower as u64;
    for pairs in [last - 1, last, last + 1] {
        let total = rows * pairs;
        let prefix = VarU64(total).encode_to_vec();
        let mut source = Measured(prefix.as_slice(), ReadMeter::default());
        let result = logical_span(&mut source, u64::MAX, total, pairs, &schedule);
        assert_eq!(result.is_ok(), pairs <= last);
        assert_eq!(source.1.total as usize, prefix.len());
    }
}

fn write_row(
    target: &mut impl Write,
    row: &mut Vec<u8>,
    position: u64,
    kind: u8,
    ordinal: u32,
    history: usize,
) -> io::Result<()> {
    row.clear();
    1u64.encode(row);
    position.encode(row);
    kind.encode(row);
    ordinal.encode(row);
    let checks = match kind {
        9 | 15 => 1u8,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        0u64.encode(row);
        checks.encode(row);
        row.resize(row.len() + 8 * checks as usize, 0);
    }
    if kind >= 17 {
        for _ in 0..2 {
            VarU64(history as u64).encode(row);
            row.resize(row.len() + 4 * history, 0);
        }
    }
    target.write_all(row)
}

#[test]
fn measured_retained_read_uses_bounded_buffers() {
    let dir = Temp::new();
    archive::private_dir(&dir.0).unwrap();
    let path = dir.0.join("comparison");
    let schedule = schedule(1, 0, "all");
    let mut file = File::create(&path).unwrap();
    let prefix = VarU64(schedule.rows()).encode_to_vec();
    file.write_all(&prefix).unwrap();
    let mut position = 0;
    let mut row = Vec::with_capacity(1067);
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for ordinal in 0..quota {
            write_row(&mut file, &mut row, position, kind as u8, ordinal, 64).unwrap();
            position += 1;
        }
    }
    for band in schedule.bands() {
        assert_eq!(band.first(), position);
        for ordinal in 0..band.quota() {
            write_row(
                &mut file,
                &mut row,
                position,
                25,
                ordinal,
                band.output_ids(),
            )
            .unwrap();
            position += 1;
        }
    }
    assert_eq!(position, schedule.rows());
    assert_eq!(row.capacity(), 1067);
    drop(row);
    file.sync_all().unwrap();
    let metadata = file.metadata().unwrap();
    let expected_length = vectors().launch_first["row_bytes"] + prefix.len() as u64;
    assert_eq!(metadata.len(), expected_length);
    drop(file);

    // Keep a second reader open while hashing the full file through the
    // production archive opener and codec reader. The meter is outside both.
    let mut pin = archive::open_read(&path).unwrap();
    let mut source = Measured(archive::open_read(&path).unwrap(), ReadMeter::default());
    let (digest, length) = h_reader(HashContext::BlockBody, &mut source).unwrap();
    assert_eq!(length, expected_length);
    assert_eq!(
        digest,
        nacre_replay::parse_hash(&vectors().retained_digest).unwrap()
    );
    let mut pinned_prefix = [0; 2];
    pin.read_exact(&mut pinned_prefix).unwrap();
    assert_eq!(pinned_prefix.as_slice(), prefix);
    assert_eq!(source.1.total, length);
    assert!(source.1.largest <= 65_536);
    assert!(source.1.calls > 1);
    assert!(source.1.largest as u64 <= length);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let allocated = metadata.blocks() * 512;
        assert!(allocated >= length);
        println!("retained file: logical={length}, allocated={allocated}");
    }
    println!(
        "retained stream: bytes={}, positive reads={}, largest={}, overlapping readers=2",
        source.1.total, source.1.calls, source.1.largest
    );
}

#[test]
fn compact_filing_path_and_proof_envelopes() {
    let fixture = &vectors().compact_filing;
    let count = fixture["rows"];
    let result = |i: u64| h(HashContext::ExamResult, &i.to_le_bytes());
    let leaf = result(0);
    let root = merkle_root_iter((0..count).map(result));
    // The first leaf's siblings are consecutive subtrees to its right.
    let siblings: Vec<_> = (0..fixture["siblings"])
        .map(|level| {
            let first = 1u64 << level;
            merkle_root_iter((first..count.min(first * 2)).map(result))
        })
        .collect();
    let proof = ListProof::new(fixture["index"], count, siblings).unwrap();
    assert!(proof.verify(&leaf, &root, 0, count, count));
    assert!(!proof.verify(&leaf, &root, 0, count + 1, count + 1));
    assert!(!proof.verify(&leaf, &root, 1, count, count));
    assert!(!proof.verify(&leaf, &root, 0, count, count - 1));
    let mut bytes = 1u16.encode_to_vec();
    [1u8; 32].encode(&mut bytes);
    leaf.encode(&mut bytes);
    proof.encode(&mut bytes);
    assert_eq!(bytes.len() as u64, fixture["filing_bytes"]);
    let filing = CompactFiling::decode_exact(&bytes).unwrap();
    assert_eq!(filing.result, leaf);
    assert_eq!(
        ListProof::decode(&mut Reader::new(filing.path)).unwrap(),
        proof
    );
    for depth in [63, 64, 65] {
        let mut framing = bytes[..66].to_vec();
        1u16.encode(&mut framing);
        0u64.encode(&mut framing);
        u64::MAX.encode(&mut framing);
        VarU64(depth).encode(&mut framing);
        framing.resize(85 + 32 * depth as usize, 0);
        assert_eq!(CompactFiling::decode_exact(&framing).is_ok(), depth <= 64);
    }
    let maximum = vectors().upper["long_row_bytes"];
    assert!(maximum > REVEAL_BYTES as u64);
    let mut large_row = Vec::with_capacity(maximum as usize);
    write_row(&mut io::sink(), &mut large_row, 1671, 25, 63, 16_128).unwrap();
    assert_eq!(large_row.len() as u64, maximum);
    assert_eq!(34 + maximum + 19 + 32 * 64, 131_168);
    assert_eq!(147 + 31 * 131_168, 4_066_355);
    assert_eq!(16 * 1_050_680 + 4 * MIB, vectors().partial_attempt_bytes);
}
