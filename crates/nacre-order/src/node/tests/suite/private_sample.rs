//! B/S private sample (03:678–711,748–757, 06:1054–1091,1142–1168).
//! Pricing reads endpoint layouts and the frozen schedule only. q prices the
//! costliest pairs, the draw is uniform over every comparison with separate
//! sparse draws per stratum and checked flat indices, and a mandatory pair
//! beyond CheckBudget needs a reservation or waits. The Python reference
//! (`Y/node_samples.py`) selects the same rows from the same bounded draws
//! and accepts the same reloaded plans (`private_sample_python.json`).

use std::cell::Cell;
use std::collections::BTreeMap;

use nacre_model::Profile;
use nacre_model::{AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward, GrowthAxis};
use nacre_rules::outcome::{Family, FamilyClass, LayoutPrice, Plan, Registry};
use serde::Deserialize;

use super::*;
use crate::BlockVersion;
use crate::node::items::CheckPricing;

const BUDGET: u128 = 1_120_000_000_000_000;
const UNIT: u128 = 720_000_000_000_000;
// 06:1162–1168 and 03:707–711 at CheckLoad 500.
const LAUNCH_STORED_PAIR: u128 = 9_745_555_992_576;
const LAUNCH_R1_PAIR: u128 = 25_474_339_756_032;
const LAUNCH_R2_PAIR: u128 = 57_163_609_810_944;
const LARGE_R1_PAIR: u128 = 2_355_768_601_012_720;

// ---- Fixtures --------------------------------------------------------------

fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
    let families = Registry::launch()
        .families()
        .iter()
        .map(|&family| Family {
            enabled: enabled(family.id),
            ..family
        })
        .collect();
    Registry::new(families).unwrap()
}

fn planned(registry: &Registry, scale: u32, levels: Vec<u8>) -> Schedule {
    Plan::new(registry, scale, levels)
        .unwrap()
        .schedule(registry)
        .unwrap()
}

/// All 32 launch families enabled at one level.
fn schedule(scale: u32, level: u8) -> Schedule {
    planned(&roster(|_| true), scale, vec![level; 32])
}

fn empty() -> Schedule {
    let registry = Registry::launch();
    Plan::initial(&registry).schedule(&registry).unwrap()
}

fn terms() -> PriceTerms {
    PriceTerms::from_table(&ParameterTable::active()).unwrap()
}

fn budget() -> SampleBudget {
    SampleBudget::from_table(&ParameterTable::active()).unwrap()
}

fn budget_with(check_budget: u128, pairs: u64) -> SampleBudget {
    SampleBudget {
        check_budget,
        pairs,
        rate: SampleRate::POLICY_1,
    }
}

fn plenty() -> MemoryAllowance {
    MemoryAllowance::new(Some(u128::MAX))
}

fn regular(schedule: &Schedule, comparisons: u64) -> Rows {
    Rows::new(ComparisonShape::regular(BlockVersion::Active, Some(schedule), comparisons).unwrap())
        .unwrap()
}

/// Bounded draws from a fixed list; `None` once it is exhausted.
fn scripted(values: &[u64]) -> impl FnMut(u64) -> Option<u64> + '_ {
    let mut values = values.iter().copied();
    move |_| values.next()
}

fn forbidden(_: u64) -> Option<u64> {
    panic!("entropy before admission")
}

/// The Python fixture's bounded stream (private_sample_python.json "stream").
fn lcg(seed: u64) -> impl FnMut(u64) -> Option<u64> {
    let mut state = seed;
    move |bound| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        Some((state >> 11) % bound)
    }
}

fn indices(plan: CheckPlan) -> Vec<u64> {
    match plan {
        CheckPlan::Sample(indices) => indices,
        CheckPlan::All => panic!("expected a sample"),
    }
}

fn pending<T>(result: Result<T>) {
    match result {
        Err(Failure::Pending) => {}
        Err(error) => panic!("expected a wait, got {error:?}"),
        Ok(_) => panic!("expected a wait, got a value"),
    }
}

fn invalid<T>(result: Result<T>, stage: &str) {
    match result {
        Err(Failure::Invalid(reason)) if reason == stage => {}
        Err(error) => panic!("expected {stage}, got {error:?}"),
        Ok(_) => panic!("expected {stage}, got a value"),
    }
}

#[derive(Deserialize)]
struct Python {
    cases: Vec<PythonCase>,
    reload: PythonReload,
}

#[derive(Deserialize)]
struct PythonCase {
    name: String,
    count: u64,
    pairs: u64,
    seed: u64,
    rows: u64,
    per_pair: u64,
    indices: Vec<u64>,
}

#[derive(Deserialize)]
struct PythonReload {
    count: u64,
    pairs: u64,
    plans: BTreeMap<String, PythonPlan>,
}

#[derive(Deserialize)]
struct PythonPlan {
    indices: Vec<u64>,
    valid: bool,
}

fn python() -> Python {
    serde_json::from_str(include_str!("private_sample_python.json")).unwrap()
}

// The 320B layout of 06:1879–1890, as in the rules pricing tests.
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

fn layout_sample(config: &Config, schedule: &Schedule) -> u128 {
    LayoutPrice::new(config, schedule, 65_536, UNIT, Exponents::default())
        .unwrap()
        .sample(SampleRate::POLICY_1, 500)
        .unwrap()
}

// ---- Strata ----------------------------------------------------------------

#[test]
fn strata_give_49_82_115_with_separate_band_draws() {
    let stored = Strata::stored(SampleRate::POLICY_1).unwrap();
    let triples = |strata: &Strata| {
        strata
            .strata()
            .iter()
            .map(|s| (s.first, s.size, s.take))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (stored.rows(), stored.per_pair(), stored.quotas()),
        (1544, 49, [30, 2, 16, 1])
    );
    assert_eq!(
        triples(&stored),
        [(0, 940, 30), (940, 60, 2), (1000, 512, 16), (1512, 32, 1)]
    );
    // Answer credit is disabled at genesis: the empty schedule is the stored
    // panel, as for a measured migration.
    assert_eq!(
        Strata::scheduled(SampleRate::POLICY_1, &empty()).unwrap(),
        stored
    );

    // scale, level, rows, positions; each band (id, e) draws max(1, ceil(z/32)).
    let launch = Manifest::genesis(Profile::Nacre).unwrap();
    for (scale, level, rows, per_pair) in [
        (1, 0, 2104, 82),
        (2, 0, 2664, 84),
        (2, 1, 2664, 115),
        (4, 0, 3784, 119),
        (8192, 0, 4_589_064, 49 + 31 * 4096 + 16_384),
    ] {
        let schedule = schedule(scale, level);
        let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
        assert_eq!((strata.rows(), strata.per_pair()), (rows, per_pair));
        assert_eq!(strata.quotas(), [30, 2, 16, 1]);
        // Node and rules pricing count the same positions per sampled endpoint.
        let price = ScheduledPrice::new(terms(), &launch, &schedule, Exponents::default()).unwrap();
        assert_eq!(price.sample_positions(), Ok(per_pair));
        for (stratum, band) in strata.strata()[4..].iter().zip(schedule.bands()) {
            let z = u64::from(band.quota());
            assert_eq!((stratum.first, stratum.size), (band.first(), z));
            assert_eq!(stratum.take, z.div_ceil(32).max(1), "z = {z}");
        }
        assert_eq!(strata.strata().len(), 4 + schedule.bands().len());
    }
    // z = 16, 32 and 64 explicitly: short at r=1, short at r=2, retrieval at r=1.
    let takes = |schedule: &Schedule| {
        Strata::scheduled(SampleRate::POLICY_1, schedule)
            .unwrap()
            .strata()[4..]
            .iter()
            .map(|s| (s.size, s.take))
            .collect::<Vec<_>>()
    };
    let only = |id: u64| roster(move |family| family == id);
    assert_eq!(takes(&planned(&only(0), 1, vec![0; 32])), [(16, 1)]);
    assert_eq!(takes(&planned(&only(0), 2, vec![0; 32])), [(32, 1)]);
    assert_eq!(takes(&planned(&only(3), 1, vec![0; 32])), [(64, 2)]);

    // Raised bands draw separately, never pooled: family 0 at level 1 and the
    // retrieval family at level 2 split into (e=0, e=d) bands of their own.
    let mut levels = vec![0; 32];
    (levels[0], levels[3]) = (1, 2);
    let mixed = planned(&roster(|_| true), 2, levels);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &mixed).unwrap();
    assert_eq!(strata.per_pair(), 49 + (1 + 1) + 2 + (2 + 2) + 28);
    assert_eq!(
        triples(&strata)[4..10],
        [
            (1544, 16, 1),
            (1560, 16, 1),
            (1576, 32, 1),
            (1608, 32, 1),
            (1640, 64, 2),
            (1704, 64, 2)
        ]
    );
    // Disabled families have no band, even with a positive level.
    let mut levels = vec![1; 32];
    levels[5] = 0;
    let partial = planned(&roster(|id| id == 3 || id == 5), 2, levels);
    assert_eq!(
        triples(&Strata::scheduled(SampleRate::POLICY_1, &partial).unwrap())[4..],
        [(1544, 64, 2), (1608, 64, 2), (1672, 32, 1)]
    );
}

#[test]
fn sample_rate_bounds_and_the_fixed_policy_one_fraction() {
    let rate = |numerator, denominator, minimum| SampleRate {
        numerator,
        denominator,
        minimum,
    };
    // Each field at both ends of its range, ±1 (Python base_quotas bounds).
    for (field, values) in [
        ("numerator", [0, 1, 2, 1023, 1024, 1025]),
        ("denominator", [0, 1, 2, 1023, 1024, 1025]),
        ("minimum", [0, 1, 2, 31, 32, 33]),
    ] {
        for value in values {
            let r = match field {
                "numerator" => rate(value, 1024, 1),
                "denominator" => rate(1, value, 1),
                _ => rate(1, 1024, value),
            };
            let legal = match field {
                "minimum" => (1..=32).contains(&value),
                _ => (1..=1024).contains(&value),
            };
            let result = Strata::stored(r);
            assert_eq!(result.is_ok(), legal, "{field} = {value}");
            if let Ok(strata) = result {
                let expected = STORED_STRATA.map(|z| {
                    (z * r.numerator)
                        .div_ceil(r.denominator)
                        .max(r.minimum)
                        .min(z)
                });
                assert_eq!(strata.quotas(), expected, "{field} = {value}");
            } else {
                invalid(result, "sample bounds");
            }
        }
    }
    for (numerator, legal) in [(31, true), (32, true), (33, false)] {
        assert_eq!(Strata::stored(rate(numerator, 32, 1)).is_ok(), legal);
    }
    assert_eq!(
        Strata::stored(rate(1, 1024, 32)).unwrap().quotas(),
        [32, 32, 32, 32]
    );
    // Policy 1 fixes 1/32 with minimum 1 for every band.
    let first = schedule(1, 0);
    for other in [
        rate(2, 32, 1),
        rate(1, 31, 1),
        rate(1, 32, 2),
        rate(2, 64, 1),
    ] {
        invalid(Strata::scheduled(other, &first), "policy 1 sample fraction");
    }
    // Table terms: SamplePairs is ranged 1..=64 and fractions as above.
    let table = OrderParameters::default();
    assert_eq!(
        SampleBudget::from_parameters(&table).unwrap(),
        budget_with(BUDGET, 4)
    );
    assert_eq!(budget(), budget_with(BUDGET, 4));
    for (pairs, legal) in [
        (0, false),
        (1, true),
        (2, true),
        (63, true),
        (64, true),
        (65, false),
    ] {
        let changed = table.with_values(&[(6, "SamplePairs", pairs)]);
        assert_eq!(changed.is_ok(), legal, "SamplePairs = {pairs}");
        if let Ok(changed) = changed {
            assert_eq!(
                SampleBudget::from_parameters(&changed).unwrap().pairs,
                pairs as u64
            );
        }
    }
    let wide = |file: u8, name: &str| match name {
        "SamplePairs" => Some(u128::from(u64::MAX) + 1),
        _ => ParameterTable::active().value(file, name),
    };
    invalid(SampleBudget::from_values(wide), "sample budget bounds");
    let missing = |file: u8, name: &str| {
        (name != "CheckBudget")
            .then(|| ParameterTable::active().value(file, name))
            .flatten()
    };
    invalid(SampleBudget::from_values(missing), "sample terms");
}

// ---- Bounded draws -----------------------------------------------------------

#[test]
fn sparse_partial_fisher_yates_matches_the_dense_oracle() {
    // The dense deck is also the policy-0 draw this card replaces, so the
    // same bounded draws pick the same subset as before.
    let mut subsets = BTreeMap::new();
    for a in 0..5 {
        for b in 0..4 {
            for c in 0..3 {
                let mut deck: Vec<u64> = (0..5).collect();
                for (i, j) in [a, b, c].into_iter().enumerate() {
                    deck.swap(i, i + j as usize);
                }
                let mut expected = deck[..3].to_vec();
                expected.sort_unstable();
                let drawn = sparse_draw(3, 5, &mut scripted(&[a, b, c]))
                    .unwrap()
                    .unwrap();
                assert_eq!(drawn, expected, "{a} {b} {c}");
                *subsets.entry(drawn).or_insert(0) += 1;
            }
        }
    }
    // Every 3-subset of 5 appears exactly 60 / 10 times: uniform.
    assert_eq!(subsets.len(), 10);
    assert!(subsets.values().all(|&count| count == 6));

    // A chain of swaps through the sparse map: [4, 3] picks {4, 0}.
    assert_eq!(
        sparse_draw(2, 5, &mut scripted(&[4, 3])).unwrap(),
        Some(vec![0, 4])
    );
    // Out-of-range or missing bounded output is a randomness failure.
    for output in [0, 4, 5, 6, u64::MAX] {
        assert_eq!(
            sparse_draw(1, 5, &mut |_| Some(output)).unwrap(),
            (output < 5).then(|| vec![output])
        );
    }
    assert_eq!(sparse_draw(3, 5, &mut scripted(&[1])).unwrap(), None);
    // Selecting everything needs no entropy; more than everything is refused.
    for (take, size) in [(0, 0), (0, 1), (1, 1), (32, 32)] {
        assert_eq!(
            sparse_draw(take, size, &mut forbidden).unwrap(),
            Some((0..take).collect())
        );
    }
    invalid(sparse_draw(2, 1, &mut forbidden), "sample size");
    // A population near 2^64 keeps memory proportional to the sample.
    assert_eq!(
        sparse_draw(2, u64::MAX, &mut scripted(&[u64::MAX - 1, 0])).unwrap(),
        Some(vec![1, u64::MAX - 1])
    );
}

#[test]
fn rejection_sampling_with_controlled_entropy_and_error() {
    // Words below 2^64 mod bound are rejected; the threshold itself is the
    // lowest accepted word. Powers of two never reject.
    for bound in [3u64, 5, 6, 7, 1544, (1 << 63) + 1, u64::MAX - 1, u64::MAX] {
        let threshold = ((1u128 << 64) % u128::from(bound)) as u64;
        assert!(threshold > 0, "{bound}");
        let mut words = [threshold - 1, threshold].into_iter();
        let used = Cell::new(0);
        let mut word = || {
            used.set(used.get() + 1);
            words.next()
        };
        assert_eq!(uniform_index(bound, &mut word), Some(threshold % bound));
        assert_eq!(used.get(), 2, "{bound}");
        assert_eq!(
            uniform_index(bound, &mut || Some(u64::MAX)),
            Some(u64::MAX % bound)
        );
        // An entropy failure after a rejection gives no value at all.
        let mut failing = [Some(threshold - 1), None].into_iter().flatten();
        assert_eq!(uniform_index(bound, &mut || failing.next()), None);
    }
    for bound in [1u64, 2, 32, 1 << 63] {
        assert_eq!(uniform_index(bound, &mut || Some(0)), Some(0));
    }
    assert_eq!(uniform_index(0, &mut || panic!("empty range")), None);

    // Through a whole draw: one rejected word before every accepted word
    // changes nothing but the consumption. Each population's bound is known
    // to the controlled source, which first offers threshold − 1.
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let rows = regular(&schedule, 3);
    let expected = draw(rows, &strata, 2, &mut lcg(3), plenty())
        .unwrap()
        .unwrap();
    let mut accepted = lcg(3);
    let (words, rejected) = (Cell::new(0u64), Cell::new(0u64));
    let mut controlled = |bound: u64| {
        let threshold = ((1u128 << 64) % u128::from(bound)) as u64;
        let value = accepted(bound)?;
        let mut offered = 0;
        uniform_index(bound, &mut || {
            offered += 1;
            words.set(words.get() + 1);
            match (offered, threshold) {
                (1, 1..) => {
                    rejected.set(rejected.get() + 1);
                    Some(threshold - 1)
                }
                // The lowest accepted word congruent to `value`.
                _ => {
                    let (t, b) = (u128::from(threshold), u128::from(bound));
                    Some((t + (u128::from(value) + b - t) % b) as u64)
                }
            }
        })
    };
    let plan = draw(rows, &strata, 2, &mut controlled, plenty())
        .unwrap()
        .unwrap();
    assert_eq!(plan, expected);
    assert!(rejected.get() > 0);
    assert_eq!(words.get(), plan.len() as u64 + 2 + rejected.get());

    // A failure partway through the strata gives no partial plan: the
    // candidate checks all rows instead (06:1085).
    let prices = [LAUNCH_R1_PAIR; 3];
    let candidate = Candidate {
        rows,
        strata: &strata,
        prices: &prices,
        production: 0,
        bond: 1,
        auxiliary: 0,
        budget: budget(),
    };
    let mut cut = lcg(3);
    let calls = Cell::new(0);
    let mut failing = |bound| {
        calls.set(calls.get() + 1);
        (calls.get() < 40).then(|| cut(bound)).flatten()
    };
    assert!(matches!(
        candidate.choose(Check::Sample, LocalCheck::NONE, &mut failing, plenty()),
        Ok(CheckPlan::All)
    ));
    assert_eq!(calls.get(), 40);
    // The private source: fresh OS words, always in range.
    assert_eq!(private_below(1), Some(0));
    assert_eq!(private_below(0), None);
    assert!((0..256).all(|_| private_below(7).is_some_and(|value| value < 7)));
    let fresh = candidate
        .choose(
            Check::Sample,
            LocalCheck::NONE,
            &mut private_below,
            plenty(),
        )
        .map(indices)
        .unwrap();
    assert_eq!(candidate.verify(&fresh).unwrap().len(), 3);
}

// ---- Pricing q -----------------------------------------------------------------

#[test]
fn q_prices_the_costliest_pairs_at_every_boundary() {
    let prices = [3, 11, 5, 7];
    for (need, q) in [(11u128, 1u64), (18, 2), (23, 3), (26, 4)] {
        for delta in [-1i128, 0, 1] {
            let check_budget = (20 + need as i128 + delta) as u128;
            let selection = Selection::price(&prices, budget_with(check_budget, 4), 20).unwrap();
            if (q, delta) == (1, -1) {
                assert_eq!(
                    selection,
                    Selection {
                        q: 0,
                        pairs: 1,
                        reserved: 11,
                        excess: Some(Excess {
                            pair: 11,
                            auxiliary: 20
                        }),
                    }
                );
                pending(selection.admit(LocalCheck::NONE));
                continue;
            }
            let q = q - u64::from(delta < 0);
            let reserved = [11, 7, 5, 3][..q as usize].iter().sum::<u128>();
            assert_eq!(
                selection,
                Selection {
                    q,
                    pairs: q,
                    reserved,
                    excess: None
                },
                "{need} {delta}"
            );
            selection.admit(LocalCheck::NONE).unwrap();
        }
    }
    // Input order is irrelevant: always the costliest.
    let shuffled = Selection::price(&[7, 3, 11, 5], budget_with(38, 4), 20).unwrap();
    assert_eq!((shuffled.q, shuffled.reserved), (2, 18));
    // q ≤ min(N, SamplePairs), and SamplePairs stays within 1..=64.
    for limit in [1, 2, 63, 64] {
        let selection = Selection::price(&[1; 66], budget_with(100, limit), 0).unwrap();
        assert_eq!(
            (selection.q, selection.reserved),
            (limit, u128::from(limit))
        );
    }
    for limit in [0, 65] {
        invalid(
            Selection::price(&[1; 66], budget_with(100, limit), 0),
            "sample budget bounds",
        );
    }
    assert_eq!(
        Selection::price(&[1; 3], budget_with(100, 4), 0).unwrap().q,
        3
    );
    // Auxiliary work alone at the budget, with no comparison.
    for (check_budget, fits) in [(9, false), (10, true), (11, true)] {
        let selection = Selection::price(&[], budget_with(check_budget, 4), 10).unwrap();
        assert_eq!(selection.pairs, 0);
        assert_eq!(selection.excess.is_none(), fits, "{check_budget}");
        assert_eq!(selection.admit(LocalCheck::NONE).is_ok(), fits);
        selection.admit(LocalCheck(Some(10))).unwrap();
    }
    // Unsigned extremes.
    for large in [u128::MAX - 1, u128::MAX] {
        let selection = Selection::price(&[large, 2], budget_with(u128::MAX, 4), 0).unwrap();
        assert_eq!((selection.q, selection.reserved), (1, large));
    }
}

#[test]
fn uneven_layouts_price_the_costliest_pairs_and_draw_from_all() {
    // Node adapter: endpoint sample prices from checked manifests.
    let launch = Manifest::genesis(Profile::Nacre).unwrap();
    for (schedule, pair) in [
        (empty(), LAUNCH_STORED_PAIR),
        (schedule(1, 0), LAUNCH_R1_PAIR),
        (schedule(2, 1), LAUNCH_R2_PAIR),
    ] {
        let endpoints = endpoint_prices(terms(), [&launch, &launch, &launch], &schedule).unwrap();
        assert_eq!(pair_prices(&endpoints).unwrap(), [pair, pair]);
    }
    // Uneven layouts on the first scale: launch, a wider residual and 320B.
    let first = schedule(1, 0);
    let wider = Config::nacre()
        .grown(None, GrowthAxis::Residual, 768)
        .unwrap();
    let (l, w, g) = (
        layout_sample(&Config::nacre(), &first),
        layout_sample(&wider, &first),
        layout_sample(&large_layout(), &first),
    );
    assert_eq!((2 * l, 2 * g), (LAUNCH_R1_PAIR, LARGE_R1_PAIR));
    assert!(l < w && w < g);
    // A shared endpoint is priced on both of its comparisons (one packed
    // load each), so an adjacent double hit is never discounted.
    let pairs = pair_prices(&[l, w, w, l, l]).unwrap();
    assert_eq!(pairs, [l + w, 2 * w, w + l, 2 * l]);
    assert_eq!(pairs[0] + pairs[1], l + 3 * w);
    // q covers the two costliest pairs, not the two cheapest.
    let auxiliary = 1_000;
    let two = auxiliary + 2 * w + (l + w);
    for (check_budget, q) in [(two - 1, 1), (two, 2), (two + 1, 2), (two + l + w - 1, 2)] {
        let selection = Selection::price(&pairs, budget_with(check_budget, 4), auxiliary).unwrap();
        assert_eq!(selection.q, q, "{check_budget}");
        let costliest = [2 * w, l + w, w + l, 2 * l];
        assert_eq!(
            selection.reserved,
            costliest[..q as usize].iter().sum::<u128>()
        );
    }
    assert_eq!(
        Selection::price(&pairs, budget_with(two + l + w, 4), auxiliary)
            .unwrap()
            .q,
        3
    );
    // Overflowing pair sums are refused, not wrapped.
    invalid(pair_prices(&[u128::MAX, 1]), "sample work overflow");
    assert_eq!(pair_prices(&[u128::MAX - 1, 1]).unwrap(), [u128::MAX]);
    assert_eq!(pair_prices(&[5]).unwrap(), Vec::<u128>::new());

    // The draw is uniform over all four comparisons, the cheapest included:
    // each 2-subset of 4 for exactly two of the 12 bounded sequences.
    let mut chosen = BTreeMap::new();
    for a in 0..4 {
        for b in 0..3 {
            let pair = sparse_draw(2, 4, &mut scripted(&[a, b])).unwrap().unwrap();
            *chosen.entry(pair).or_insert(0) += 1;
        }
    }
    assert_eq!(chosen.len(), 6);
    assert!(chosen.values().all(|&count| count == 2));
    assert!(chosen.contains_key(&vec![2, 3]));
}

#[test]
fn a_mandatory_pair_beyond_check_budget_needs_a_reservation_or_waits() {
    let budget = budget();
    assert_eq!(budget.check_budget, BUDGET);
    // The 320B first pair alone exceeds the ordinary budget (06:1166–1168).
    let alone = Selection::price(&[LARGE_R1_PAIR], budget, 0).unwrap();
    assert_eq!(
        alone,
        Selection {
            q: 0,
            pairs: 1,
            reserved: LARGE_R1_PAIR,
            excess: Some(Excess {
                pair: LARGE_R1_PAIR,
                auxiliary: 0
            }),
        }
    );
    for (local, held) in [
        (None, false),
        (Some(0), false),
        (Some(BUDGET), false),
        (Some(LARGE_R1_PAIR - 1), false),
        (Some(LARGE_R1_PAIR), true),
        (Some(LARGE_R1_PAIR + 1), true),
    ] {
        assert_eq!(alone.admit(LocalCheck(local)).is_ok(), held, "{local:?}");
    }
    // Several such pairs: still one mandatory pair, at the costliest price.
    let several = Selection::price(&[LARGE_R1_PAIR, LARGE_R1_PAIR + 5, 3], budget, 0).unwrap();
    assert_eq!((several.pairs, several.reserved), (1, LARGE_R1_PAIR + 5));
    // Auxiliary-only overflow: cheap pairs, the auxiliary jobs leave no room.
    for (auxiliary, q) in [
        (BUDGET - 4 * LAUNCH_R1_PAIR, 4),
        (BUDGET - LAUNCH_R1_PAIR, 1),
        (BUDGET - LAUNCH_R1_PAIR + 1, 0),
        (BUDGET, 0),
        (BUDGET + 1, 0),
    ] {
        let selection = Selection::price(&[LAUNCH_R1_PAIR; 4], budget, auxiliary).unwrap();
        assert_eq!(selection.q, q);
        assert_eq!(selection.pairs, q.max(1));
        assert_eq!(selection.excess.is_some(), q == 0);
        if let Some(excess) = selection.excess {
            assert_eq!(excess.units(), Some(LAUNCH_R1_PAIR + auxiliary));
            assert!(
                selection
                    .admit(LocalCheck(Some(LAUNCH_R1_PAIR + auxiliary - 1)))
                    .is_err()
            );
            selection
                .admit(LocalCheck(Some(LAUNCH_R1_PAIR + auxiliary)))
                .unwrap();
        }
    }
    // An unrepresentable requirement is compared exactly and never held.
    let huge = Selection::price(&[u128::MAX], budget, 1).unwrap();
    assert_eq!(huge.excess.unwrap().units(), None);
    pending(huge.admit(LocalCheck(Some(u128::MAX))));

    // Through the candidate: waiting draws nothing, and retrying is identical.
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let prices = [LARGE_R1_PAIR; 3];
    let candidate = Candidate {
        rows: regular(&schedule, 3),
        strata: &strata,
        prices: &prices,
        production: 0,
        bond: 1,
        auxiliary: 7,
        budget,
    };
    for local in [None, Some(LARGE_R1_PAIR + 6)] {
        for _ in 0..2 {
            pending(candidate.choose(Check::Sample, LocalCheck(local), &mut forbidden, plenty()));
        }
    }
    let held = LocalCheck(Some(LARGE_R1_PAIR + 7));
    let plan = indices(
        candidate
            .choose(Check::Sample, held, &mut lcg(5), plenty())
            .unwrap(),
    );
    assert_eq!(plan.len(), 82);
    // Reload after a capacity change: the recorded single pair stays a valid
    // journal entry, but checking it waits until the reservation returns.
    // Nothing is redrawn.
    assert_eq!(candidate.verify(&plan).unwrap().len(), 1);
    let selection = candidate.selection(Check::Sample).unwrap().unwrap();
    pending(selection.admit(LocalCheck(Some(LARGE_R1_PAIR + 6))));
    selection.admit(held).unwrap();
    // A plan with more than the mandatory pair is not this candidate's.
    let two = indices(
        Candidate {
            prices: &[1; 3],
            ..candidate
        }
        .choose(Check::Sample, LocalCheck::NONE, &mut lcg(5), plenty())
        .unwrap(),
    );
    assert_eq!(two.len(), 3 * 82);
    invalid(candidate.verify(&two), "sample plan count");
}

// ---- Draws, flat indices and reload -------------------------------------------

#[test]
fn draws_use_checked_flat_indices_on_every_shape() {
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let rows = regular(&schedule, 3);
    assert_eq!((rows.rows(), rows.comparisons()), (2104, 3));
    // All-zero bounded draws: pairs 0 and 1, each stratum's first positions.
    let plan = draw(rows, &strata, 2, &mut |_| Some(0), plenty())
        .unwrap()
        .unwrap();
    let expected: Vec<u64> = (0..2u64)
        .flat_map(|pair| {
            strata
                .strata()
                .iter()
                .flat_map(move |s| (0..s.take).map(move |k| 2104 * pair + s.first + k))
        })
        .collect();
    assert_eq!(plan, expected);
    assert_eq!(verify(rows, &strata, 2, &plan).unwrap(), [0, 1]);
    // index = R × (comparison + m − 1) + position at the first and last leaf.
    assert_eq!(rows.index(0, 0).unwrap(), 0);
    assert_eq!(rows.index(2, 2103).unwrap(), 3 * 2104 - 1);
    assert_eq!(rows.locate(3 * 2104 - 1).unwrap(), (2, 2103));
    assert!(rows.index(3, 0).is_err());
    assert!(rows.index(2, 2104).is_err());
    assert!(rows.index(u64::MAX, 0).is_err());
    assert!(rows.locate(3 * 2104).is_err());
    // Draw only 1..=N pairs.
    for pairs in [0, 4] {
        invalid(
            draw(rows, &strata, pairs, &mut forbidden, plenty()),
            "sample pair count",
        );
    }
    // A shape of another width is not this schedule's.
    invalid(
        draw(
            regular(&schedule, 3),
            &Strata::stored(SampleRate::POLICY_1).unwrap(),
            1,
            &mut forbidden,
            plenty(),
        ),
        "sample strata rows",
    );
    assert!(Rows::new(ComparisonShape::ordinary()).is_err());

    // A measured migration is comparison 0: the index is the position.
    let migration = Rows::new(ComparisonShape::migration()).unwrap();
    assert_eq!((migration.rows(), migration.comparisons()), (1544, 1));
    assert_eq!(migration.index(0, 1543).unwrap(), 1543);
    assert_eq!(migration.locate(0).unwrap(), (0, 0));
    assert!(migration.index(1, 0).is_err());

    // floor(u64::MAX / 1544) comparisons fit u64, one more does not. The
    // pair draw over them stays sparse and the last leaf is still checked.
    let n = u64::MAX / 1544;
    assert!(ComparisonShape::regular(BlockVersion::Prepared, None, n + 1).is_err());
    let rows =
        Rows::new(ComparisonShape::regular(BlockVersion::Prepared, None, n).unwrap()).unwrap();
    let stored = Strata::stored(SampleRate::POLICY_1).unwrap();
    let plan = draw(rows, &stored, 2, &mut |bound| Some(bound - 1), plenty())
        .unwrap()
        .unwrap();
    assert_eq!(plan.len(), 98);
    assert_eq!(*plan.last().unwrap(), n * 1544 - 1);
    assert_eq!(verify(rows, &stored, 2, &plan).unwrap(), [0, n - 1]);
    assert_eq!(rows.locate(n * 1544 - 1).unwrap(), (n - 1, 1543));
}

#[test]
fn reload_rejects_counts_order_and_strata_like_python() {
    let fixture = python();
    let reload = &fixture.reload;
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let rows = regular(&schedule, reload.pairs);
    for (name, plan) in &reload.plans {
        let result = verify(rows, &strata, reload.count, &plan.indices);
        assert_eq!(result.is_ok(), plan.valid, "{name}: {result:?}");
        let stage = match name.as_str() {
            "valid" | "last-band-end" => continue,
            "drop-last" | "extra" => "sample plan count",
            "duplicate-replaces-member" | "unsorted" | "same-comparison-twice" => {
                "sample plan order"
            }
            "moved-across-stratum" => "sample stratum count",
            "out-of-range" => "sample plan index",
            other => panic!("unexpected case {other}"),
        };
        invalid(result, stage);
    }
    let valid = &reload.plans["valid"].indices;
    let base = valid[0] / 2104 * 2104;
    assert_eq!(
        verify(rows, &strata, 2, valid).unwrap(),
        [valid[0] / 2104, valid[82] / 2104]
    );
    // A different q or band layout makes the same bytes unusable.
    for pairs in [0, 1, 3] {
        invalid(verify(rows, &strata, pairs, valid), "sample plan count");
    }
    invalid(
        verify(
            rows,
            &Strata::scheduled(SampleRate::POLICY_1, &schedule_raised()).unwrap(),
            2,
            valid,
        ),
        "sample strata rows",
    );
    // Every stratum boundary of the valid plan, crossed by one, at equal count.
    for (k, stratum) in strata.strata().iter().enumerate().skip(1) {
        let offset = strata.strata()[..k].iter().map(|s| s.take).sum::<u64>() as usize;
        let mut crossed = valid.clone();
        // Pull this stratum's first choice of pair 0 back across its start.
        crossed[offset] = base + stratum.first - 1;
        if crossed[offset] > crossed[offset - 1] {
            invalid(verify(rows, &strata, 2, &crossed), "sample stratum count");
        } else {
            invalid(verify(rows, &strata, 2, &crossed), "sample plan order");
        }
    }
}

fn schedule_raised() -> Schedule {
    schedule(2, 1)
}

#[test]
fn python_draws_the_same_rows_from_the_same_bounded_draws() {
    let fixture = python();
    assert_eq!(fixture.cases.len(), 4);
    for case in &fixture.cases {
        let (strata, shape) = match case.name.as_str() {
            "stored" => (
                Strata::stored(SampleRate::POLICY_1).unwrap(),
                ComparisonShape::regular(BlockVersion::Prepared, None, case.pairs).unwrap(),
            ),
            "launch-r1" | "raised-r2" => {
                let schedule = if case.name == "launch-r1" {
                    schedule(1, 0)
                } else {
                    schedule_raised()
                };
                (
                    Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap(),
                    ComparisonShape::regular(BlockVersion::Active, Some(&schedule), case.pairs)
                        .unwrap(),
                )
            }
            "migration" => (
                Strata::scheduled(SampleRate::POLICY_1, &empty()).unwrap(),
                ComparisonShape::migration(),
            ),
            other => panic!("unexpected case {other}"),
        };
        assert_eq!(
            (strata.rows(), strata.per_pair()),
            (case.rows, case.per_pair)
        );
        let rows = Rows::new(shape).unwrap();
        let plan = draw(rows, &strata, case.count, &mut lcg(case.seed), plenty())
            .unwrap()
            .unwrap();
        assert_eq!(plan, case.indices, "{}", case.name);
        assert_eq!(
            verify(rows, &strata, case.count, &plan).unwrap().len() as u64,
            case.count
        );
    }
}

// ---- Migration, full mode, memory and the policy-0 panel -------------------

#[test]
fn a_measured_migration_samples_the_stored_panel_at_comparison_zero() {
    let launch = Manifest::genesis(Profile::Nacre).unwrap();
    let prices =
        pair_prices(&endpoint_prices(terms(), [&launch, &launch], &empty()).unwrap()).unwrap();
    assert_eq!(prices, [LAUNCH_STORED_PAIR]);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &empty()).unwrap();
    let candidate = Candidate {
        rows: Rows::new(ComparisonShape::migration()).unwrap(),
        strata: &strata,
        prices: &prices,
        production: 0,
        bond: 5,
        auxiliary: 0,
        budget: budget(),
    };
    let selection = candidate.selection(Check::Sample).unwrap().unwrap();
    assert_eq!(
        (selection.q, selection.pairs, selection.reserved),
        (1, 1, LAUNCH_STORED_PAIR)
    );
    // Seed 17 is the Python migration vector. The single comparison needs
    // no pair entropy; every index is its position.
    let plan = indices(
        candidate
            .choose(Check::Sample, LocalCheck::NONE, &mut lcg(17), plenty())
            .unwrap(),
    );
    let python = python();
    let case = python.cases.iter().find(|c| c.name == "migration").unwrap();
    assert_eq!(plan, case.indices);
    assert!(plan.iter().all(|&index| index < 1544));
    assert_eq!(candidate.verify(&plan).unwrap(), [0]);
    let shifted: Vec<u64> = plan.iter().map(|index| index + 1544).collect();
    invalid(candidate.verify(&shifted), "sample plan index");
    // The same checks apply to a failed measurement: nothing depends on
    // the outcome. The policy-0 migration panel samples identically.
    let tiny = Manifest::genesis(Profile::NacreTiny).unwrap();
    let pricing = CheckPricing::new(
        &[tiny.clone(), tiny],
        ComparisonShape::migration(),
        &OrderParameters::default(),
        0,
    )
    .unwrap();
    assert_eq!(pricing.sampled_pairs(&plan).unwrap(), [0]);
}

#[test]
fn full_mode_and_zero_bond_check_every_row_without_entropy() {
    // Zero bond counts the full production instead (06:1071): 70 + 19.
    for delta in [-1i128, 0, 1] {
        let selection = Selection::full(70, 1, budget_with((89 + delta) as u128, 4), 19);
        assert_eq!((selection.pairs, selection.reserved), (1, 70));
        assert_eq!(selection.excess.is_none(), delta >= 0);
        assert_eq!(selection.admit(LocalCheck::NONE).is_ok(), delta >= 0);
        selection.admit(LocalCheck(Some(89))).unwrap();
    }
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let prices = [LAUNCH_R1_PAIR];
    let zero = Candidate {
        rows: regular(&schedule, 1),
        strata: &strata,
        prices: &prices,
        production: 70,
        bond: 0,
        auxiliary: 19,
        budget: budget_with(88, 4),
    };
    pending(zero.choose(Check::Sample, LocalCheck::NONE, &mut forbidden, plenty()));
    for local in [Some(89), Some(90)] {
        assert!(matches!(
            zero.choose(Check::Sample, LocalCheck(local), &mut forbidden, plenty()),
            Ok(CheckPlan::All)
        ));
    }
    let fits = Candidate {
        budget: budget_with(89, 4),
        ..zero
    };
    assert!(matches!(
        fits.choose(Check::Sample, LocalCheck::NONE, &mut forbidden, plenty()),
        Ok(CheckPlan::All)
    ));
    invalid(fits.verify(&[0]), "unbonded sample plan");
    // `--check all` is never priced or drawn, even beyond the budget.
    let bonded = Candidate {
        bond: 1,
        auxiliary: BUDGET + 1,
        ..zero
    };
    assert_eq!(bonded.selection(Check::All).unwrap(), None);
    assert!(matches!(
        bonded.choose(Check::All, LocalCheck::NONE, &mut forbidden, plenty()),
        Ok(CheckPlan::All)
    ));
    pending(bonded.choose(Check::Sample, LocalCheck::NONE, &mut forbidden, plenty()));
    // A randomness failure checks all rows.
    let ordinary = Candidate {
        auxiliary: 0,
        budget: budget(),
        ..bonded
    };
    assert!(matches!(
        ordinary.choose(Check::Sample, LocalCheck::NONE, &mut |_| None, plenty()),
        Ok(CheckPlan::All)
    ));
    // Prices must match the comparisons.
    invalid(
        Candidate {
            prices: &[1, 2],
            ..ordinary
        }
        .selection(Check::Sample),
        "sample pair prices",
    );
}

#[test]
fn the_draw_reserves_its_indices_before_any_entropy() {
    let schedule = schedule(1, 0);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let rows = regular(&schedule, 3);
    let bytes = draw_memory(2, &strata).unwrap();
    // 2 × 82 indices, the largest population (30 short-loss choices) and
    // the allocated stratum slots and the fixed slack.
    assert_eq!(
        bytes,
        2 * 82 * 8
            + 30 * DRAW_ENTRY_BYTES
            + strata.strata.capacity() as u128 * size_of::<Stratum>() as u128
            + DRAW_FIXED_BYTES
    );
    for (available, enough) in [(None, false), (Some(bytes - 1), false), (Some(bytes), true)] {
        let calls = Cell::new(0);
        let mut counting = |bound| {
            calls.set(calls.get() + 1);
            Some(bound - 1)
        };
        let result = draw(
            rows,
            &strata,
            2,
            &mut counting,
            MemoryAllowance::new(available),
        );
        if enough {
            assert_eq!(result.unwrap().unwrap().len(), 164);
        } else {
            assert!(
                matches!(result, Err(Failure::CapacityPending(_))),
                "{available:?}"
            );
            assert_eq!(calls.get(), 0);
        }
    }
    // A concurrently pinned reader's bytes count against the same allowance.
    let pinned = MemoryAllowance::new(Some(bytes)).reserve(1).unwrap();
    assert!(matches!(
        draw(rows, &strata, 2, &mut forbidden, pinned),
        Err(Failure::CapacityPending(_))
    ));
    // At r=8192 one pair draws 16384 of one band: about 2 MiB, never 8R.
    let top = schedule_at(8192);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &top).unwrap();
    assert_eq!(
        draw_memory(1, &strata).unwrap(),
        u128::from(strata.per_pair()) * 8
            + 16_384 * DRAW_ENTRY_BYTES
            + strata.strata.capacity() as u128 * size_of::<Stratum>() as u128
            + DRAW_FIXED_BYTES
    );
}

#[test]
fn private_sample_allocation_waits_without_drawing() {
    // Exceed Vec's byte limit while keeping the element count representable.
    let count = (isize::MAX as u64) / size_of::<u64>() as u64 + 1;
    pending(sparse_draw(count, count + 1, &mut forbidden));
}

#[test]
fn sparse_draw_charges_the_live_stratum_allocation() {
    let registry = Registry::new(
        (0..600)
            .map(|id| Family {
                id,
                generator: 1,
                class: if id == 3 {
                    FamilyClass::Retrieval
                } else {
                    FamilyClass::Short
                },
                enabled: true,
            })
            .collect(),
    )
    .unwrap();
    let schedule = planned(&registry, 1, vec![0; 600]);
    let strata = Strata::scheduled(SampleRate::POLICY_1, &schedule).unwrap();
    let rows = regular(&schedule, 1);
    assert_eq!((strata.strata().len(), strata.per_pair()), (604, 650));
    let bytes = u128::from(strata.per_pair()) * INDEX_BYTES
        + strata.strata.capacity() as u128 * size_of::<Stratum>() as u128
        + u128::from(strata.largest_take()) * DRAW_ENTRY_BYTES
        + DRAW_FIXED_BYTES;
    assert!(matches!(
        draw(
            rows,
            &strata,
            1,
            &mut forbidden,
            MemoryAllowance::new(Some(bytes - 1))
        ),
        Err(Failure::CapacityPending(_))
    ));
    let indices = draw(
        rows,
        &strata,
        1,
        &mut |_| Some(0),
        MemoryAllowance::new(Some(bytes)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(indices.len(), 650);
    assert!(
        indices.into_iter().eq(strata
            .strata()
            .iter()
            .flat_map(|stratum| stratum.first..stratum.first + stratum.take))
    );
}

fn schedule_at(scale: u32) -> Schedule {
    schedule(scale, 0)
}

#[test]
fn policy_zero_panels_share_the_sampler_and_wait_without_a_reservation() {
    let launch = Manifest::genesis(Profile::Nacre).unwrap();
    let models = vec![launch; 4];
    let shape = ComparisonShape::regular(BlockVersion::Prepared, None, 3).unwrap();
    let table = OrderParameters::default();
    let pricing = CheckPricing::new(&models, shape, &table, 0).unwrap();
    assert_eq!(pricing.quotas, [30, 2, 16, 1]);
    assert_eq!(pricing.pair_prices, [LAUNCH_STORED_PAIR; 3]);
    assert_eq!((pricing.q, pricing.reserved), (3, 3 * LAUNCH_STORED_PAIR));
    // Two of three pairs fit: Python's stored vector for seed 7.
    let auxiliary = BUDGET - 2 * LAUNCH_STORED_PAIR;
    let two = CheckPricing::new(&models, shape, &table, auxiliary).unwrap();
    assert_eq!(two.q, 2);
    let plan = indices(two.draw(LocalCheck::NONE, &mut lcg(7)).unwrap());
    let python = python();
    let case = python.cases.iter().find(|c| c.name == "stored").unwrap();
    assert_eq!(plan, case.indices);
    let expected: Vec<usize> = [case.indices[0], case.indices[49]]
        .map(|index| (index / 1544) as usize)
        .to_vec();
    assert_eq!(two.sampled_pairs(&plan).unwrap(), expected);
    // q = 0: the mandatory pair waits without entropy, then draws under a
    // reservation, and its journal entry has exactly one pair.
    let short = CheckPricing::new(&models, shape, &table, BUDGET - LAUNCH_STORED_PAIR + 1).unwrap();
    assert_eq!((short.q, short.reserved), (0, LAUNCH_STORED_PAIR));
    for _ in 0..2 {
        pending(short.draw(LocalCheck::NONE, &mut forbidden));
    }
    let need = BUDGET + 1;
    pending(short.draw(LocalCheck(Some(need - 1)), &mut forbidden));
    let one = indices(short.draw(LocalCheck(Some(need)), &mut lcg(9)).unwrap());
    assert_eq!(one.len(), 49);
    assert_eq!(short.sampled_pairs(&one).unwrap().len(), 1);
    pending(short.admit(LocalCheck::NONE));
    // Before, this recorded pair would have been forced silently; a plan
    // with two pairs is not this candidate's.
    invalid(short.sampled_pairs(&plan), "sample plan count");
    // A randomness failure checks all rows.
    assert!(matches!(
        two.draw(LocalCheck::NONE, &mut |_| None),
        Ok(CheckPlan::All)
    ));
    // SamplePairs bounds q; the comparison count must match the models.
    let single = table.with_values(&[(6, "SamplePairs", 1)]).unwrap();
    assert_eq!(CheckPricing::new(&models, shape, &single, 0).unwrap().q, 1);
    invalid(
        CheckPricing::new(&models[..3], shape, &table, 0).map(|p| p.q),
        "sample pair prices",
    );
}
