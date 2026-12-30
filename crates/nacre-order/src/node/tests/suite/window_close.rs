//! The policy-1 window close through the node's outcome clock.
//!
//! The clock is fed exactly as replay feeds it: one checked record per
//! surviving height after the four ordinary updates, then a due Plan update
//! priced on the installed terms with the updated score exponent. The
//! timing, rotation and boundary expectations come from the independent outcome
//! vectors, which the Python reference reproduces. Starts freeze through
//! the frozen trial on the clock's terms at A. Records are complete for the
//! roster: one observation per enabled family, failures included.

use std::{collections::BTreeMap, ops::RangeInclusive, sync::OnceLock};

use nacre_codec::Network;
use nacre_model::{Config, Profile};
use nacre_rules::{
    Formats, GenesisBundle, GenesisDocuments, PoolCommitments, RuleSet,
    capacity::{CapacityController, CapacityParameters, Delivery, Exponents, ParentDelivery},
    outcome::{CheckedHeight, Difficulty, Family, FamilyClass, Observation, Plan, Price, Registry},
};
use serde::Deserialize;

use super::super::*;
use crate::{
    node::policy1::{
        close::{Installed, Measurement, OutcomeClock},
        trial::{Anchor, FrozenTrial, derived_jobs},
    },
    parameters::profile::HistoricalDefinitions,
};

const POOL: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");
const NT1: u32 = u32::from_le_bytes(*b"NT1\0");
const WINDOW: u64 = 144;
const LAG: u64 = 24;
const SCORE_UNIT: u128 = 720_000_000_000_000;
const REVEAL_BYTES: u128 = 65_536;
const PARENT: ParentDelivery = ParentDelivery {
    panel: 131_437_182_843_904,
    service: 16_339_945_549_728,
    coefficients: 197_897_824,
    test: 0,
    job: 0,
};

#[derive(Deserialize)]
struct PassRow(u64, usize, u64, u64, u64, u64, usize, usize);
#[derive(Deserialize)]
struct WindowRow(
    u64,
    Option<u64>,
    u64,
    u64,
    u64,
    u32,
    u32,
    Vec<usize>,
    u64,
    u128,
    u128,
);
#[derive(Deserialize)]
struct StartRow(u64, u64, u64, u64, u64, u64, u64, u32, u64, Vec<usize>);

#[derive(Deserialize)]
struct Shadow {
    last_height: u64,
    full_score_heights: Vec<[u64; 2]>,
    score_raw: u128,
    baseline_spans: Vec<[u64; 2]>,
    credit_only: Vec<u64>,
    recovery_observations: [u64; 2],
    recovery_tested_levels: Vec<usize>,
    matrix: Vec<PassRow>,
    windows: Vec<WindowRow>,
    starts: Vec<StartRow>,
}

#[derive(Deserialize)]
struct Vectors {
    test_only: bool,
    shadow: Shadow,
    boundary_switches: Vec<(String, [u32; 3])>,
    rotation: Vec<(u128, Option<usize>, Option<usize>)>,
}

fn vectors() -> &'static Vectors {
    static DATA: OnceLock<Vectors> = OnceLock::new();
    DATA.get_or_init(|| {
        let data: Vectors = serde_json::from_str(include_str!(
            "../../../../../../reference/traces-node/clock/clock.json"
        ))
        .expect("read outcome vectors");
        assert!(data.test_only);
        data
    })
}

fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: enabled(family.id),
                ..family
            })
            .collect(),
    )
    .unwrap()
}

fn levels(raised: &[usize]) -> Vec<u8> {
    (0..32).map(|id| u8::from(raised.contains(&id))).collect()
}

/// Resolve isolated active rules for a small roster using test pins.
/// The definition files carry the measurement.
struct Active {
    order: OrderParameters,
    table: ParameterTable,
    documents: (RuleSet, Formats),
    registry: Registry,
}

impl Active {
    fn new(registry: &Registry) -> Self {
        static BASE: OnceLock<(RuleSet, Formats)> = OnceLock::new();
        let (prepared, formats) = BASE.get_or_init(|| {
            let documents = GenesisDocuments::pinned().unwrap();
            let bundle = GenesisBundle::build(
                Network::from_id(NT1).unwrap(),
                1_800_000_000_000,
                Profile::NacreTiny,
                &documents,
                &ParameterTable::private_tiny(),
                PoolCommitments::from_raw(POOL, SUITES).unwrap(),
            )
            .unwrap();
            (bundle.rules, documents.formats().clone())
        });
        let table = ParameterTable::active()
            .with_values(&[
                (6, "InitialWork", 8),
                (6, "WorkMin", 1),
                (6, "Segments", 4),
                (6, "Steps", 32),
                (6, "StampBits", 8),
                (6, "FreeBits", 1),
            ])
            .unwrap();
        let mut raw = POOL.to_vec();
        raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
        raw.extend(registry.encode_extension().unwrap());
        let pool = PoolCommitments::from_policy1_raw(&raw, SUITES, registry).unwrap();
        let mut next = prepared.clone();
        next.predecessor = prepared.hash();
        next.parameters = table.hash();
        next.pool = pool.pool();
        let order = OrderParameters::from_verified_rules(HistoricalDefinitions {
            installed: next.hash(),
            rules: &next,
            formats,
            prepared_pin: formats.hash(),
            table: &table,
            pool,
        })
        .unwrap();
        Self {
            order,
            table,
            documents: (next, formats.clone()),
            registry: registry.clone(),
        }
    }

    fn installed(&self) -> Installed<'_> {
        Installed {
            table: &self.table,
            documents: Some(&self.documents),
            registry: Some(&self.registry),
        }
    }

    fn measurement(&self) -> Measurement {
        Measurement::new(&self.table, Some(&self.documents), &self.registry).unwrap()
    }

    /// The anchor A at `height` with the clock's installed terms there.
    fn anchor<'a>(&'a self, clock: &'a OutcomeClock, height: u64, k: Exponents) -> Anchor<'a> {
        let (registry, plan) = clock.terms().unwrap();
        let mut id = [0xb0; 32];
        id[..8].copy_from_slice(&height.to_le_bytes());
        Anchor {
            net: (NT1, 0),
            id,
            height,
            last_reset: 0,
            last_transition: 0,
            rules: self.documents.0.hash(),
            order: &self.order,
            table: &self.table,
            pool: self.documents.0.pool,
            registry,
            plan,
            capacity: k,
        }
    }
}

fn observation(id: u64, level: u8, passes: usize) -> Observation {
    Observation {
        id,
        level,
        first_jobs: std::array::from_fn(|i| i < passes),
    }
}

/// A complete record: every enabled family, `passes(id)` successes at the
/// level `level(id)`.
fn complete(
    registry: &Registry,
    level: impl Fn(u64) -> u8,
    passes: impl Fn(u64) -> usize,
) -> Vec<Observation> {
    registry
        .families()
        .iter()
        .filter(|family| family.enabled)
        .map(|family| observation(family.id, level(family.id), passes(family.id)))
        .collect()
}

fn price_with(config: &Config, service: u128, unit: u128, exponent: u64) -> Price {
    Price::new(config, service, REVEAL_BYTES, unit, exponent).unwrap()
}

fn price(exponent: u64) -> Price {
    price_with(&Config::nacre(), PARENT.service, SCORE_UNIT, exponent)
}

/// Terms on which exactly `scale` fits on this registry and Plan levels, as
/// Derive them with the held-scale outcome formula.
fn holding(registry: &Registry, scale: u32, raised: &[usize]) -> Price {
    let plan = Plan::new(registry, scale, levels(raised)).unwrap();
    let cost = price(0).panel(&plan.schedule(registry).unwrap()).unwrap();
    let scale = u128::from(scale);
    let byte_units = ((scale + 1) * cost.comparison_bytes).div_ceil(1 << 20);
    let multiplier = byte_units.max(scale + 1).next_power_of_two();
    let reserve = (scale + 2) * cost.work + (1 << 30) + PARENT.service;
    price_with(
        &Config::nacre(),
        PARENT.service,
        reserve.div_ceil(multiplier),
        u64::from(multiplier.ilog2()),
    )
}

/// Feed `heights` in order. `record` gives each height's evidence and
/// `price` the terms of a due close at that height.
fn feed(
    mut clock: OutcomeClock,
    heights: RangeInclusive<u64>,
    record: impl Fn(u64) -> Vec<Observation>,
    price: impl Fn(u64) -> Price,
) -> OutcomeClock {
    for height in heights {
        clock = clock
            .check_height(height, Some(record(height)), || Ok(price(height)))
            .unwrap_or_else(|error| panic!("height {height}: {error}"));
    }
    clock
}

fn idle(_: u64) -> Vec<Observation> {
    Vec::new()
}

fn plan_of(clock: &OutcomeClock) -> (u32, Vec<u8>) {
    let (_, plan) = clock.terms().unwrap();
    (plan.scale(), plan.levels().to_vec())
}

fn invalid(result: Result<OutcomeClock>) -> &'static str {
    match result {
        Err(Failure::Invalid(reason)) => reason,
        Err(other) => panic!("unexpected {other:?}"),
        Ok(_) => panic!("accepted"),
    }
}

/// The shadow inputs: a checked record and a delivery per height.
fn shadow_inputs(registry: &Registry) -> Vec<(Vec<Observation>, Delivery)> {
    let shadow = &vectors().shadow;
    let within = |[first, last]: [u64; 2], height| (first..=last).contains(&height);
    (1..=shadow.last_height)
        .map(|height| {
            let mut baseline = Vec::new();
            let mut work = 0;
            if shadow.baseline_spans.iter().any(|&s| within(s, height)) {
                let mut passes = [0; 32];
                for &PassRow(id, count, lo, hi, lo2, hi2, _, _) in &shadow.matrix {
                    if within([lo, hi], height) || within([lo2, hi2], height) {
                        passes[id as usize] = count;
                    }
                }
                if (722..=744).contains(&height) {
                    passes[7] = 16;
                }
                baseline = complete(registry, |_| 0, |id| passes[id as usize]);
                work = u128::from(!shadow.credit_only.contains(&height));
            }
            if within(shadow.recovery_observations, height) {
                let tested = levels(&shadow.recovery_tested_levels);
                baseline = complete(registry, |id| tested[id as usize], |_| 0);
            }
            if shadow.full_score_heights.iter().any(|&s| within(s, height)) {
                work = shadow.score_raw;
            }
            (
                baseline,
                Delivery {
                    score_work: work,
                    ..Delivery::default()
                },
            )
        })
        .collect()
}

#[test]
fn shadow_clock_matches_v4_windows_and_freezes_every_start() {
    let registry = roster(|_| true);
    let active = Active::new(&registry);
    let shadow = &vectors().shadow;
    let jobs = derived_jobs();
    let mut capacity = CapacityController::new(CapacityParameters::default()).unwrap();
    let mut clock = OutcomeClock::default()
        .install(1, active.installed())
        .unwrap();
    assert_eq!(plan_of(&clock), (0, vec![0; 32]));
    let starts: BTreeMap<u64, &StartRow> = shadow.starts.iter().map(|row| (row.1, row)).collect();
    let mut states = vec![(capacity.exponents(), clock.clone())];
    let mut frozen = Vec::new();
    for (height, (record, delivery)) in (1..).zip(shadow_inputs(&registry)) {
        // Ordinary updates first, then the record and a due Plan update.
        let _undo = capacity.check_height(PARENT, height, delivery).unwrap();
        let k = capacity.exponents();
        clock = clock
            .check_height(height, Some(record), || Ok(price(k.score)))
            .unwrap();
        let (first, last) = clock.recorded().unwrap();
        assert_eq!(last, height);
        assert!(last - first < 2 * WINDOW + LAG, "retained {first}..{last}");
        if let Some(row) = starts.get(&height) {
            let trial = FrozenTrial::open(&active.anchor(&clock, height, k), false)
                .unwrap()
                .unwrap();
            frozen.push((*row, trial));
        }
        states.push((k, clock.clone()));
    }
    for &WindowRow(close, first, second, end, exp, prior, scale, ref raised, rows, work, bytes) in
        &shadow.windows
    {
        assert_eq!((close, second), (end + LAG, end + 1 - WINDOW));
        let (k, state) = &states[close as usize];
        assert_eq!(k.score, exp, "close {close}");
        let (before, _) = states[close as usize - 1].1.recorded().unwrap();
        assert!(
            before <= first.unwrap_or(second),
            "close {close} retained from {before}"
        );
        assert_eq!(plan_of(&states[close as usize - 1].1).0, prior);
        assert_eq!(plan_of(state), (scale, levels(raised)), "close {close}");
        assert_eq!(state.difficulty().unwrap().last_update(), Some(close));
        let (registry, plan) = state.terms().unwrap();
        let schedule = plan.schedule(registry).unwrap();
        let cost = price(exp).panel(&schedule).unwrap();
        assert_eq!(
            (schedule.rows(), cost.work, cost.comparison_bytes),
            (rows, work, bytes)
        );
        // Nothing changes on the following height.
        assert_eq!(plan_of(&states[close as usize + 1].1), plan_of(state));
    }
    // The records hold exactly the per-window counts the vectors list.
    let inputs = shadow_inputs(&registry);
    for &PassRow(id, passes, .., first_count, second_count) in &shadow.matrix {
        let count = |span: RangeInclusive<u64>| {
            span.filter(|&h| {
                inputs[h as usize - 1].0.iter().any(|o| {
                    o.id == id && o.first_jobs.iter().filter(|&&pass| pass).count() == passes
                })
            })
            .count()
        };
        assert_eq!(
            (count(433..=576), count(577..=720)),
            (first_count, second_count)
        );
    }
    // Each start froze the Plan on its own anchor. The later updates,
    // including the raise at 744 and the cut at 1032, never reached it.
    assert_eq!(frozen.len(), shadow.starts.len());
    for (row, trial) in &frozen {
        let StartRow(a, anchor, j, c, s, f, b, scale, exp, ref raised) = **row;
        let heights = trial.heights();
        assert_eq!(
            (heights.start, heights.close, heights.draw_input),
            (a, c, s)
        );
        assert_eq!((heights.first_use, heights.landing), (f, b));
        assert_eq!(trial.context().trial, j);
        assert_eq!(trial.capacity().score, exp, "start {a}");
        assert_eq!(
            trial.plan(),
            &Plan::new(&registry, scale, levels(raised)).unwrap(),
            "start {a} on {anchor}"
        );
    }
    // Start 744 keeps the old level, start 745 uses the raised one.
    let at = |a| frozen.iter().find(|(row, _)| row.0 == a).unwrap();
    assert_eq!(at(744).1.plan().levels()[1], 0);
    assert_eq!(at(745).1.plan().levels()[1], 1);
    assert_eq!(derived_jobs(), jobs, "a close derived a generated job");
}

/// An active roster whose clock reaches 743 at scale 2, all levels zero.
fn at_743(registry: &Registry, record: impl Fn(u64) -> Vec<Observation>) -> OutcomeClock {
    let hold = holding(registry, 2, &[]);
    let clock = OutcomeClock::default()
        .install(1, Active::new(registry).installed())
        .unwrap();
    let clock = feed(clock, 1..=743, record, |_| hold.clone());
    assert_eq!(plan_of(&clock), (2, levels(&[])));
    clock
}

#[test]
fn each_window_needs_96_qualifying_heights_at_the_current_level() {
    let registry = roster(|id| id == 0);
    let [first, second] = [433..=576, 577..=720];
    for (a, b, passes, raised) in [
        (96, 96, 12, true),
        (95, 96, 12, false),
        (96, 95, 12, false),
        (97, 96, 12, true),
        (96, 97, 12, true),
        (144, 144, 11, false),
    ] {
        // The last qualifying height of each window is a credited D = 0
        // landing's checked baseline (Q3). It is a record like any other.
        let record = |height: u64| {
            let qualifying = if first.contains(&height) {
                height - first.start() < a
            } else if second.contains(&height) {
                height - second.start() < b
            } else {
                return Vec::new();
            };
            complete(
                &registry,
                |_| 0,
                |_| if qualifying { passes } else { 16 - passes - 1 },
            )
        };
        let clock = at_743(&registry, record);
        let next = clock
            .check_height(744, Some(Vec::new()), || Ok(price(5)))
            .unwrap();
        assert_eq!(
            plan_of(&next).1[0],
            u8::from(raised),
            "windows {a}/{b}, {passes} passes"
        );
    }
    // A wrong level never qualifies, even with full passes.
    let wrong = at_743(&registry, |height| {
        if (433..=720).contains(&height) {
            complete(&registry, |_| 1, |_| 16)
        } else {
            Vec::new()
        }
    });
    let next = wrong
        .check_height(744, Some(Vec::new()), || Ok(price(5)))
        .unwrap();
    assert_eq!(plan_of(&next).1[0], 0);
}

#[test]
fn rotation_competes_for_capacity_and_cuts_keep_levels() {
    let mixed = roster(|id| [0, 1, 3].contains(&id));
    let hold = holding(&mixed, 1, &[]);
    let start = OutcomeClock::default()
        .install(1, Active::new(&mixed).installed())
        .unwrap();
    let passing = |span: RangeInclusive<u64>| {
        let mixed = &mixed;
        move |height| {
            if span.contains(&height) {
                complete(mixed, |_| 0, |_| 12)
            } else {
                Vec::new()
            }
        }
    };
    for &(service, first_id, second_id) in &vectors().rotation {
        let terms = price_with(&Config::nacre(), service, 93_386_710_045_437, 5);
        // (720 div 144) mod 3 = 2 visits family 3 first, then 0 and 1.
        let raised = feed(start.clone(), 1..=744, passing(433..=720), |h| {
            if h == 744 {
                terms.clone()
            } else {
                hold.clone()
            }
        });
        let expected = Plan::new(&mixed, 2, levels(first_id.as_slice())).unwrap();
        assert_eq!(raised.terms().unwrap().1, &expected, "744, {service}");
        // (1008 div 144) mod 3 = 1 visits family 1 first.
        let later = feed(start.clone(), 1..=1032, passing(721..=1008), |h| {
            if h == 1032 {
                terms.clone()
            } else {
                hold.clone()
            }
        });
        let expected = Plan::new(&mixed, 2, levels(second_id.as_slice())).unwrap();
        assert_eq!(later.terms().unwrap().1, &expected, "1032, {service}");
    }
    // A cut sets r = 0 at once and keeps every earned level. Recovery
    // prices the scale again without demoting anything.
    let raised = feed(start, 1..=744, passing(433..=720), |h| {
        if h == 744 { price(34) } else { hold.clone() }
    });
    let earned = plan_of(&raised).1;
    assert!(earned.iter().any(|&level| level > 0));
    let cut = feed(raised, 745..=888, idle, |_| price(0));
    assert_eq!(plan_of(&cut), (0, earned.clone()));
    let recovered = feed(cut, 889..=1032, idle, |_| price(34));
    assert_eq!(plan_of(&recovered), (2, earned));
}

#[test]
fn membership_only_change_keeps_the_plan_and_the_evidence() {
    let registry = roster(|id| id == 0);
    let active = Active::new(&registry);
    let record = |height: u64| {
        if (433..=720).contains(&height) {
            complete(&registry, |_| 0, |_| 12)
        } else {
            Vec::new()
        }
    };
    let clock = at_743(&registry, record);
    let before = at_743(&registry, record);
    // A new base Pool, Suites, spec document and reward table on the same
    // registry and measurement. Fee, capacity and delivery rows also differ.
    let mut documents = active.documents.clone();
    documents.0.pool = [0x91; 32];
    documents.0.guards = [0x92; 32];
    documents.0.spec_hash = [0x93; 32];
    documents.0.reward_table = [0x94; 32];
    let table = active
        .table
        .with_values(&[
            (6, "SamplePairs", 5),
            (6, "Floor", 4_296),
            // The byte limit in 06 only prices work, as in Python.
            (6, "RevealBytes", 65_537),
        ])
        .unwrap();
    documents.0.parameters = table.hash();
    let membership = Installed {
        table: &table,
        documents: Some(&documents),
        registry: Some(&registry),
    };
    assert_eq!(
        Measurement::new(&table, Some(&documents), &registry).unwrap(),
        active.measurement()
    );
    // Rebuild to 600 and change membership mid-window at 601.
    let mut changed = OutcomeClock::default()
        .install(1, active.installed())
        .unwrap();
    let hold = holding(&registry, 2, &[]);
    changed = feed(changed, 1..=600, record, |_| hold.clone());
    let recorded = changed.recorded().unwrap();
    changed = changed.install(601, membership).unwrap();
    assert_eq!(changed.recorded(), Some(recorded));
    assert_eq!(plan_of(&changed), (2, levels(&[])));
    changed = feed(changed, 601..=743, record, |_| hold.clone());
    assert_eq!(changed.recorded(), clock.recorded());
    let raised = changed
        .check_height(744, Some(Vec::new()), || Ok(price(5)))
        .unwrap();
    let reference = before
        .check_height(744, Some(Vec::new()), || Ok(price(5)))
        .unwrap();
    assert_eq!(plan_of(&raised).1, levels(&[0]));
    assert_eq!(plan_of(&raised), plan_of(&reference));
}

#[test]
fn skipped_repeated_and_missing_heights() {
    let registry = roster(|id| id == 0);
    let active = Active::new(&registry);
    let clock = OutcomeClock::default()
        .install(1, active.installed())
        .unwrap();
    let clock = feed(clock, 1..=10, idle, |_| price(5));
    let next = |height| clock.check_height(height, Some(Vec::new()), || Ok(price(5)));
    assert_eq!(invalid(next(12)), "outcome height sequence");
    assert_eq!(invalid(next(10)), "outcome height sequence");
    assert_eq!(
        invalid(clock.install(12, active.installed())),
        "outcome transition sequence"
    );
    // Clean retry: the same inputs on the same parent give the same child,
    // and the parent's records are untouched.
    let recorded = clock.recorded();
    assert_eq!(plan_of(&next(11).unwrap()), plan_of(&next(11).unwrap()));
    assert_eq!(next(11).unwrap().recorded(), Some((1, 11)));
    assert_eq!(clock.recorded(), recorded);
    // Incomplete evidence: a missing, a duplicated or an extra family.
    let two = roster(|id| id < 2);
    let pair = OutcomeClock::test_state(
        Active::new(&two).measurement(),
        Difficulty::new(Plan::initial(&two), 1),
        10,
    );
    for record in [
        vec![observation(0, 0, 16)],
        vec![observation(0, 0, 16), observation(0, 0, 16)],
        vec![observation(1, 0, 16), observation(0, 0, 16)],
        vec![
            observation(0, 0, 16),
            observation(1, 0, 16),
            observation(2, 0, 16),
        ],
    ] {
        assert_eq!(
            invalid(pair.check_height(11, Some(record), || Ok(price(5)))),
            "incomplete outcome evidence"
        );
    }
    assert_eq!(
        invalid(pair.check_height(
            11,
            Some(vec![observation(0, 8, 16), observation(1, 0, 16)]),
            || Ok(price(5))
        )),
        "outcome observation level"
    );
    // A landing whose evidence is not available locally stops; it is never
    // recorded as idle.
    assert!(matches!(
        pair.check_height(11, None, || Ok(price(5))),
        Err(Failure::Unsupported)
    ));
    // A state whose 168 boundary was never processed cannot reach 744.
    let behind = OutcomeClock::test_state(
        active.measurement(),
        Difficulty::new(Plan::initial(&registry), 1),
        743,
    );
    assert_eq!(
        invalid(behind.check_height(744, Some(Vec::new()), || Ok(price(5)))),
        "skipped outcome boundary"
    );
    // Missing records inside comparable windows wait at the close.
    let mut state = Difficulty::new(Plan::initial(&registry), 1);
    for close in [168, 312, 456, 600] {
        let end = close - LAG;
        let rows: Vec<_> = (end.saturating_sub(287).max(1)..=end)
            .map(|height| CheckedHeight {
                height,
                regular_baseline: Vec::new(),
            })
            .collect();
        let rows = if end >= 2 * WINDOW { &rows[..] } else { &[] };
        state = state.update(&registry, close, rows, &price(5)).unwrap();
    }
    let gap = OutcomeClock::test_state(active.measurement(), state, 743);
    let mut priced = false;
    assert!(matches!(
        gap.check_height(744, Some(Vec::new()), || {
            priced = true;
            Ok(price(5))
        }),
        Err(Failure::Pending)
    ));
    assert!(priced);
    // Off a boundary the price is never requested.
    let quiet = feed(clock.clone(), 11..=11, idle, |_| {
        panic!("priced off a boundary")
    });
    assert_eq!(quiet.recorded(), Some((1, 11)));
}

#[test]
fn boundary_transitions_at_x_minus_one_x_and_x_plus_one() {
    let all = roster(|_| true);
    let changed = roster(|id| id == 1);
    let active = Active::new(&all);
    let next_rules = Active::new(&changed);
    let record = |height: u64| {
        if (433..=720).contains(&height) {
            complete(&all, |_| 0, |id| if id == 0 { 12 } else { 0 })
        } else {
            Vec::new()
        }
    };
    let hold = holding(&all, 2, &[]);
    let through_742 = feed(
        OutcomeClock::default()
            .install(1, active.installed())
            .unwrap(),
        1..=742,
        record,
        |_| hold.clone(),
    );
    let large = price_vectors::config("large");
    let large_terms = price_with(&large, large.service_work().unwrap(), SCORE_UNIT, 5);
    // Membership-only terms: another base Pool on the same measurement.
    let mut membership = active.documents.clone();
    membership.0.pool = [0x91; 32];
    for (event, after) in &vectors().boundary_switches {
        let enable = event == "enablement";
        let registry_change = event == "changed registry";
        let reset = enable || registry_change;
        let migration = event == "successful migration to larger layout";
        // Unsuccessful outcomes, including a lost migration, install the
        // predecessor terms. A successful migration changes only the layout.
        let installed = || match event.as_str() {
            "changed registry" => next_rules.installed(),
            "membership only" => Installed {
                documents: Some(&membership),
                ..active.installed()
            },
            _ => active.installed(),
        };
        for (height, scale) in (743..=745).zip(after) {
            let mut clock = if enable {
                OutcomeClock::default()
            } else {
                through_742.clone()
            };
            for h in 743..=745 {
                if h == height {
                    clock = clock.install(h, installed()).unwrap();
                }
                let terms = if migration && height <= h {
                    large_terms.clone()
                } else {
                    price(5)
                };
                clock = clock
                    .check_height(h, Some(Vec::new()), || Ok(terms))
                    .unwrap();
                if h == 744 && height == 744 && reset {
                    // The prescribed Plan holds through X and consumes it.
                    let state = clock.difficulty().unwrap();
                    assert_eq!(state.plan_since(), 744);
                    assert_ne!(state.last_update(), Some(744));
                    assert_eq!(state.next_update(), Some(888));
                }
            }
            let raised = if reset {
                registry_change && height == 745
            } else {
                !migration || height == 745
            };
            let (registry, plan) = clock.terms().unwrap();
            assert_eq!(
                (plan.scale(), plan.levels()),
                (*scale, levels(if raised { &[0] } else { &[] }).as_slice()),
                "{event} at {height}"
            );
            assert_eq!(registry, if registry_change { &changed } else { &all });
            let update = clock.difficulty().unwrap().last_update();
            // Before enablement there is no clock to update at 744.
            let processed = if enable {
                height == 743
            } else {
                !(registry_change && height == 744)
            };
            assert_eq!(update == Some(744), processed, "{event} at {height}");
        }
    }
}

#[test]
fn new_semantics_reset_and_measurement_breaks() {
    let registry = roster(|id| [0, 3].contains(&id));
    let active = Active::new(&registry);
    let record = |height: u64| {
        if height >= 433 {
            complete(&registry, |_| 0, |_| 12)
        } else {
            Vec::new()
        }
    };
    // New semantics inside the lag: family 3's generator moves to version 2
    // at 730. Levels stay by ID, the scale and all evidence reset, and the
    // due close at 744 still prices the new registry without a raise.
    let base = at_743(&registry, record);
    let mut families = registry.families().to_vec();
    families[3].generator = 2;
    let versioned = Registry::new(families).unwrap();
    let mut clock = OutcomeClock::default()
        .install(1, active.installed())
        .unwrap();
    let hold = holding(&registry, 2, &[]);
    clock = feed(clock, 1..=729, record, |_| hold.clone());
    clock = clock
        .install(730, Active::new(&versioned).installed())
        .unwrap();
    assert_eq!(clock.recorded(), Some((730, 729)));
    assert_eq!(plan_of(&clock), (0, levels(&[])));
    let record_v2 =
        |height: u64| complete(&versioned, |_| 0, |_| if height >= 730 { 12 } else { 0 });
    clock = feed(clock, 730..=744, record_v2, |_| price(5));
    assert_eq!(plan_of(&clock), (1, levels(&[])));
    assert_eq!(clock.difficulty().unwrap().comparable_since(), 730);
    // Two clean windows from 730 first fit at t = 1152.
    for (close, raised) in [(888, false), (1032, false), (1176, true)] {
        clock = feed(clock, close - 143..=close, record_v2, |_| price(10));
        assert_eq!(plan_of(&clock).1[0], u8::from(raised), "close {close}");
    }
    let reference = base
        .check_height(744, Some(Vec::new()), || Ok(price(5)))
        .unwrap();
    assert_eq!(plan_of(&reference).1[..4], [1, 0, 0, 1]);

    // A measurement change on an unchanged registry breaks comparability
    // without a reset: a margin, the tokenizer, the scorer or a measured
    // format. The Plan and the update clock stay, the scale is still priced.
    let mut documents = active.documents.clone();
    let margin = active.table.with_values(&[(5, "StrictMargin", 1)]).unwrap();
    documents.0.parameters = margin.hash();
    let mut tokenizer = active.documents.clone();
    tokenizer.0.tokenizer = [0x7e; 32];
    let mut scorer = active.documents.clone();
    scorer.0.scorer = [0x7f; 32];
    let without = at_743(&registry, idle)
        .check_height(744, Some(Vec::new()), || Ok(price(5)))
        .unwrap();
    assert_eq!(plan_of(&without).1, levels(&[]));
    assert!(plan_of(&without).0 > 0);
    let breaks = [
        (&margin, &documents),
        (&active.table, &tokenizer),
        (&active.table, &scorer),
    ];
    for (table, documents) in breaks {
        let terms = Installed {
            table,
            documents: Some(documents),
            registry: Some(&registry),
        };
        assert_ne!(
            Measurement::new(table, Some(documents), &registry).unwrap(),
            active.measurement()
        );
        let held = at_743(&registry, record);
        let broken = held.install(744, terms).unwrap();
        assert_eq!(plan_of(&broken), plan_of(&held));
        assert_eq!(broken.difficulty().unwrap().next_update(), Some(744));
        assert_eq!(broken.recorded(), Some((744, 743)));
        let priced = broken
            .check_height(744, Some(Vec::new()), || Ok(price(5)))
            .unwrap();
        // The same close as on a branch without any evidence.
        assert_eq!(plan_of(&priced), plan_of(&without));
        assert_eq!(priced.difficulty().unwrap().last_update(), Some(744));
    }
    // A policy downgrade is refused; a policy-0 clock stays inactive.
    assert_eq!(
        invalid(base.install(
            744,
            Installed {
                registry: None,
                ..active.installed()
            }
        )),
        "outcome policy downgrade"
    );
    let inactive = OutcomeClock::default();
    let still = inactive
        .install(
            5,
            Installed {
                registry: None,
                ..active.installed()
            },
        )
        .unwrap();
    assert!(!still.is_active());
    assert!(
        !still
            .check_height(6, Some(Vec::new()), || panic!("priced on policy 0"))
            .unwrap()
            .is_active()
    );
    // First enablement takes exactly the launch roster with flags set.
    let mut extra = registry.families().to_vec();
    extra.push(Family {
        id: 32,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    });
    let grown = Registry::new(extra).unwrap();
    assert!(
        OutcomeClock::default()
            .install(5, Active::new(&grown).installed())
            .is_err()
    );
}

#[test]
fn outcome_clock_keeps_its_plan_after_the_final_update() {
    use crate::node::policy1::recovery::{Extent, Retention, check_rebuilt};

    const LAST: u64 = 18_446_744_073_709_551_480;
    let registry = roster(|id| id == 0);
    let active = Active::new(&registry);
    let clock = OutcomeClock::test_state(
        active.measurement(),
        Difficulty::new(Plan::new(&registry, 0, levels(&[0])).unwrap(), LAST - 1),
        LAST - 1,
    )
    .check_height(LAST, Some(vec![]), || Ok(price(5)))
    .unwrap();
    assert_eq!(clock.difficulty().unwrap().last_update(), Some(LAST));
    assert_eq!(clock.difficulty().unwrap().next_update(), None);

    let next = clock
        .check_height(LAST + 1, Some(vec![]), || panic!("no representable update"))
        .unwrap();
    assert_eq!(next.terms(), clock.terms());
    assert_eq!(next.recorded(), Some((LAST, LAST + 1)));
    check_rebuilt(&next, LAST + 1).unwrap();
    let retention = Retention::from_table(&active.table).unwrap();
    assert!(Extent::new(LAST + 1, retention, &next, []).is_ok());
    let trial = FrozenTrial::open(&active.anchor(&next, LAST + 1, Exponents::default()), false)
        .unwrap()
        .unwrap();
    assert_eq!(trial.plan(), next.terms().unwrap().1);
    let tail = feed(next, LAST + 2..=u64::MAX, idle, |_| {
        panic!("no representable update")
    });
    assert_eq!(tail.terms(), clock.terms());
    assert_eq!(tail.recorded(), Some((LAST, u64::MAX)));
    check_rebuilt(&tail, u64::MAX).unwrap();
}

#[test]
fn disabled_families_carry_their_levels() {
    let registry = roster(|id| [0, 1, 3].contains(&id));
    let mut prior = levels(&[1]);
    prior[0] = 7;
    prior[3] = 6;
    let clock = OutcomeClock::test_state(
        Active::new(&registry).measurement(),
        Difficulty::new(Plan::new(&registry, 2, prior.clone()).unwrap(), 744),
        744,
    );
    // Disable 0, reversion 1, append 32: levels by ID, new IDs at zero.
    let mut families = registry.families().to_vec();
    families[0].enabled = false;
    families[1].generator = 2;
    families.push(Family {
        id: 32,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    });
    let successor = Registry::new(families.clone()).unwrap();
    let clock = clock
        .install(745, Active::new(&successor).installed())
        .unwrap();
    let mut carried = prior.clone();
    carried.push(0);
    assert_eq!(plan_of(&clock), (0, carried.clone()));
    let clock = feed(clock, 745..=888, idle, |_| price(10));
    let (scale, kept) = plan_of(&clock);
    assert!(scale > 0);
    assert_eq!(kept, carried);
    let bands = clock.terms().unwrap().1.schedule(&successor).unwrap();
    assert!(bands.bands().iter().all(|band| band.family().id != 0));
    // Re-enabling 0 later resumes its earned level 7 in its upper band.
    families[0].enabled = true;
    let back = Registry::new(families).unwrap();
    let clock = clock.install(889, Active::new(&back).installed()).unwrap();
    let clock = feed(clock, 889..=1032, idle, |_| price(10));
    let (registry, plan) = clock.terms().unwrap();
    assert_eq!(plan.levels(), carried.as_slice());
    let schedule = plan.schedule(registry).unwrap();
    assert!(
        schedule
            .bands()
            .iter()
            .any(|band| band.family().id == 0 && band.level() == 7)
    );
}

#[test]
fn replay_records_each_height_and_closes_on_installed_terms() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.node();
    let registry = roster(|id| id == 0);
    let measurement = Active::new(&registry).measurement();
    let genesis = parent_id(&node);
    let start =
        OutcomeClock::test_state(measurement, Difficulty::new(Plan::initial(&registry), 1), 0);
    let state = Arc::make_mut(&mut node.nodes.get_mut(&genesis).unwrap().state);
    state.upgrades.set_test_outcome(start);
    node.published.tip = Arc::clone(&node.nodes[&genesis].state);
    let before = advance(&mut node, genesis, 167, 1);
    let parent = Arc::clone(&node.nodes[&before].state);
    let clock = parent.upgrades.outcome();
    assert_eq!(clock.recorded(), Some((1, 167)));
    assert_eq!(plan_of(clock), (0, vec![0; 32]));
    let child = node
        .stage(ordinary(&node, before, 1, &[]).unwrap())
        .unwrap();
    let child = Arc::clone(&node.nodes[&child].state);
    assert_eq!(child.ledger.height(), 168);
    // The parent's records and Plan are untouched by the child.
    assert_eq!(parent.upgrades.outcome().recorded(), Some((1, 167)));
    assert_eq!(plan_of(parent.upgrades.outcome()), (0, vec![0; 32]));
    // The close at 168 used 168's layout, rules, service and k_S.
    let manifest = node
        .env
        .store
        .read_manifest(child.release.point.model)
        .unwrap();
    let terms = Price::new(
        manifest.config(),
        child.parent_delivery.service,
        child.rules.table.value(6, "RevealBytes").unwrap(),
        child.rules.order.capacity().score_unit,
        child.capacity.exponents().score,
    )
    .unwrap();
    let expected = parent
        .upgrades
        .outcome()
        .difficulty()
        .unwrap()
        .update(&registry, 168, &[], &terms)
        .unwrap();
    let closed = child.upgrades.outcome();
    assert_eq!(closed.difficulty(), Some(&expected));
    assert_eq!(closed.difficulty().unwrap().last_update(), Some(168));
    assert_eq!(closed.recorded(), Some((1, 168)));
}
