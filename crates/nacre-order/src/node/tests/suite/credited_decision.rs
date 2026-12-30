//! B/S credited decision (04:423–499, 05:1580–1594,1699–1703,
//! 06:808–842,921–939). The edit is applied and priced on the actual
//! preceding accepted record before any quality is known; one decision then
//! reads the measured statistics and that price. Every vector is checked
//! against the policy-0 arithmetic oracle, the policy-1 credited prefix and the Python reference
//! (`credited_decision_python.json`, from `admit_edit`/`prune_gain`).
use serde::Deserialize;

use nacre_codec::{Error, Hash, List};
use nacre_edit::{
    EditPrice, GrowthRate, REPAIR_GROWTH, UNPAID_GROWTH, credited_gain, prune_credit,
};
use nacre_exam::QUOTAS;
use nacre_model::{Block, Config};
use nacre_rules::ParameterTable;
use nacre_store::{Manifest, StructuralChange, transition};

use crate::node::Failure;
use crate::node::body::{Item, Score};
use crate::node::items::{self, F, pair};
use crate::node::policy1::admit::{
    Credited, Measured, Priced, Record, Refusal, admit_landing, decide,
};
use crate::outcome_settlement::{Claim, ComparisonBinding, CreditedPrefix, PairedStatistics};
use crate::{OrderParameters, improvement_target};

const T: u128 = 1281;
const FLOOR: u128 = 4295;
const AFTER: Hash = [2; 32];
const PYTHON: &str = include_str!("credited_decision_python.json");

fn rules() -> OrderParameters {
    OrderParameters::default()
}

fn rules_with_tick(tick: u128) -> OrderParameters {
    if tick == T {
        return rules();
    }
    OrderParameters::from_table(
        &ParameterTable::private_tiny()
            .with_values(&[(4, "CellsPerTick", tick)])
            .unwrap(),
    )
    .unwrap()
}

fn measured(quality: i64, se: u64, guards_pass: bool) -> Measured {
    let threshold = FLOOR + 8 * u128::from(se);
    Measured {
        quality,
        se,
        threshold,
        guards_pass,
        quality_pass: i128::from(quality) >= threshold as i128,
    }
}

fn price(size: u128, minimum: u128, after: u128) -> EditPrice {
    EditPrice::new(size, minimum, after, T, GrowthRate::default()).unwrap()
}

fn claim(quality: i64, credit: u64, gain: u64) -> Claim {
    Claim {
        after: AFTER,
        quality,
        credit,
        gain,
    }
}

/// The policy-1 projection the credited prefix and the landing join read.
fn statistics(binding: ComparisonBinding, m: Measured) -> PairedStatistics {
    PairedStatistics {
        binding,
        loss: [0; 2],
        graded: [0; 2],
        base: [0; 2],
        weight_divisor: 1,
        weighted_successes: [0; 2],
        variance: 0,
        endpoints: [0, m.quality],
        quality: m.quality,
        se: m.se,
        threshold: m.threshold,
        guards_pass: m.guards_pass,
        quality_pass: m.quality_pass,
    }
}

fn binding(before: u8, after: u8) -> ComparisonBinding {
    ComparisonBinding {
        draw: [9; 32],
        before: [before; 32],
        after: [after; 32],
    }
}

/// Policy-0 arithmetic oracle per pair: credit,
/// credited gain, qualifying gain and the minimum it carries on.
type Oracle = (u64, Option<u64>, Option<u64>, u128);

fn b11(
    m: Measured,
    sizes: [u128; 2],
    minimum: u128,
    cells_per_tick: u128,
) -> Result<Oracle, nacre_edit::Error> {
    let params = rules();
    let (quality, guards_pass) = (m.quality, m.guards_pass);
    let credit = prune_credit(minimum, sizes[1], cells_per_tick)?;
    let charge = GrowthRate::default().charge(sizes[0], sizes[1])?;
    let required = params.value(6, "Floor") + params.value(6, "ZScore") * u128::from(m.se);
    let credited = if guards_pass
        && quality >= 0
        && (quality != 0 || (sizes[1] < sizes[0] && credit.credit > 0))
    {
        match credited_gain(quality, sizes[0], sizes[1], credit.credit, charge) {
            Err(nacre_edit::Error::Invalid(UNPAID_GROWTH)) => None,
            gain => Some(gain?),
        }
    } else {
        None
    };
    let qualifying_gain = credited.filter(|&gain| u128::from(gain) >= required);
    let next = if qualifying_gain.is_some() {
        credit.minimum
    } else {
        minimum
    };
    Ok((credit.credit, credited, qualifying_gain, next))
}

// ---- Real policy-0 rows -----------------------------------------------------

fn rows(comparison: u64, values: &dyn Fn(usize, u32) -> (u64, u64)) -> Vec<Item> {
    let mut rows = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let checks = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        for ordinal in 0..quota {
            let (before, after) = values(kind, ordinal);
            let score = |value| Score {
                value,
                checks: List::new(vec![0; checks]).unwrap(),
            };
            rows.push(Item {
                comparison,
                position: rows.len() as u16,
                kind: kind as u8,
                ordinal,
                baseline: score(before),
                child: score(after),
                histories: None,
            });
        }
    }
    rows
}

/// Every loss row before and after, in ticks: D = before − after, se = 0.
fn const_loss(comparison: u64, before: u64, after: u64) -> Vec<Item> {
    rows(comparison, &|kind, _| {
        if kind < 7 {
            (128 * before, 128 * after)
        } else {
            (0, 0)
        }
    })
}

/// D = 4300 with se = 2 (two +1 singletons), so quality_pass is false.
fn quality_4300_se_2(comparison: u64) -> Vec<Item> {
    rows(comparison, &|kind, i| {
        if kind < 7 {
            (128 * 4301, 128 * (1 - u64::from(kind < 2 && i == 0)))
        } else {
            (0, 0)
        }
    })
}

/// D = 4295, se = 0, with one generation guard failure.
fn vetoed(comparison: u64) -> Vec<Item> {
    rows(comparison, &|kind, i| match (kind, i) {
        (0..=6, _) => (128 * 4295, 0),
        (24, 0) => (F, 0),
        _ => (0, 0),
    })
}

fn measure(rows: &[Item]) -> Measured {
    Measured::policy0(&items::paired_statistics(rows, &rules()).unwrap(), &rules()).unwrap()
}

fn evaluate(
    rows: &[Item],
    sizes: &[u128],
    minimum: u128,
    demand: u64,
) -> (Vec<pair::PairDecision>, Option<pair::AcceptedGain>) {
    pair::evaluate(rows, sizes, minimum, &rules(), demand).unwrap()
}

fn invalid(result: crate::node::Result<u64>) -> &'static str {
    match result {
        Err(Failure::Invalid(stage)) => stage,
        other => panic!("expected an invalid stage, got {other:?}"),
    }
}

/// Real allocated sizes: tiny and tiny with one more MTP expert slot.
fn manifests() -> [Manifest; 2] {
    let tiny = Config::nacre_tiny();
    let grown = transition(&tiny, StructuralChange::Allocate(Block::Mtp, u32::MAX)).unwrap();
    [tiny, grown].map(|config| Manifest::zero(config).unwrap())
}

// ---- Tests ------------------------------------------------------------------

#[derive(Deserialize)]
struct Python {
    floor: u128,
    z_score: u128,
    cases: Vec<Case>,
    walk: Vec<[u128; 4]>,
    /// (S, S', K) for 1000 seeded pairs below 2^75.
    charges: Vec<(u128, u128, u64)>,
}

#[derive(Deserialize)]
struct Case {
    record: [u128; 3],
    tick: u128,
    quality: i64,
    se: u64,
    guards: bool,
    claim: (i64, u64, u64),
    claim_after_matches: bool,
    python: Outcome,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Ok((u64, u128)),
    Error(String),
}

/// Rust stage names that differ from the Python reference's.
fn python_stage(stage: &str) -> &str {
    match stage {
        "gain width" => "gross gain",
        other => other,
    }
}

/// Rust and the Python reference give the same 04 growth charge K for 1000
/// seeded (S, S') pairs below the 2^75 manifest bound, through the shared
/// price and the activated rules of the order crate.
#[test]
fn python_reference_growth_charge_on_random_sizes() {
    let python: Python = serde_json::from_str(PYTHON).unwrap();
    let rate = rules().growth();
    assert_eq!(rate, GrowthRate::default());
    assert_eq!(python.charges.len(), 1000);
    let (mut grown, mut above) = (0, 0);
    for &(size, after, charge) in &python.charges {
        assert!(size < 1 << 75 && after < 1 << 75);
        assert_eq!(rate.charge(size, after).unwrap(), charge, "{size} {after}");
        let price = EditPrice::new(size, size.min(after), after, T, rate).unwrap();
        assert_eq!(price.charge, charge);
        assert_eq!(charge > 0, after > size);
        grown += usize::from(after > size);
        above += usize::from(after > size && size > rate.cells);
    }
    assert!(grown > 400 && above > 100, "{grown} {above}");
}

#[test]
fn python_reference_b11_and_v2_prefix_agree_on_every_vector() {
    let python: Python = serde_json::from_str(PYTHON).unwrap();
    let defaults = rules();
    assert_eq!(
        (python.floor, python.z_score),
        (defaults.value(6, "Floor"), defaults.value(6, "ZScore"))
    );
    let (mut accepted, mut refused) = (0, 0);
    for case in &python.cases {
        let [size, minimum, after] = case.record;
        let params = rules_with_tick(case.tick);
        let m = measured(case.quality, case.se, case.guards);
        let (quality, credit, gain) = case.claim;
        let listed = Claim {
            after: if case.claim_after_matches {
                AFTER
            } else {
                [3; 32]
            },
            quality,
            credit,
            gain,
        };
        let mut prefix = Credited::new(size, minimum, &params).unwrap();
        let original = prefix.clone();
        let rust = match prefix.price(after) {
            Err(nacre_edit::Error::Limit("prune credit")) => Outcome::Error("prune credit".into()),
            Err(error) => panic!("price {error:?}"),
            Ok(price) => match prefix.admit(m, price, listed, AFTER) {
                Ok(gain) => Outcome::Ok((gain, prefix.record().minimum)),
                Err(stage) => {
                    assert_eq!(prefix, original, "a refused claim changes nothing");
                    Outcome::Error(python_stage(stage).into())
                }
            },
        };
        assert_eq!(rust, case.python, "{:?}", case.record);

        // The credited policy-1 prefix reaches the same verdict on the same input.
        if case.claim_after_matches {
            let mut v2 = CreditedPrefix::new([9; 32], [1; 32], size, minimum);
            let v2 = v2.admit(statistics(binding(1, 2), m), listed, after, &params);
            match (&v2, &rust) {
                (Ok(()), Outcome::Ok(_)) => {}
                (Err(Error::InvalidValue(stage)), Outcome::Error(python)) => {
                    assert_eq!(python_stage(stage), python, "{:?}", case.record)
                }
                other => panic!("credited prefix disagrees on {:?}: {other:?}", case.record),
            }
        }

        // The arithmetic oracle and the credited decision agree on every vector.
        // Both match Python's verdict for the valid claim (measured D, priced C, D + C).
        let Ok(price) = EditPrice::new(size, minimum, after, case.tick, GrowthRate::default())
        else {
            continue;
        };
        let decision = decide(m, price.into());
        let honest = (case.quality, price.credit.credit) == (quality, credit)
            && decision.credited.is_none_or(|g| g == gain)
            && case.claim_after_matches;
        match b11(m, [size, after], minimum, case.tick) {
            Err(nacre_edit::Error::Limit("credited gain")) => {
                assert_eq!(decision.refusal, Some(Refusal::GainWidth))
            }
            Err(error) => panic!("arithmetic oracle: {error:?}"),
            Ok((c, credited, qualifying, next)) => {
                assert_eq!(c, price.credit.credit);
                assert_eq!(
                    (credited, qualifying),
                    (decision.credited, decision.gain()),
                    "{:?} D={} se={}",
                    case.record,
                    case.quality,
                    case.se
                );
                let installed = decision.gain().map_or(minimum, |_| price.next().1);
                assert_eq!(next, installed);
            }
        }
        if honest {
            assert_eq!(
                decision.gain().is_some(),
                matches!(case.python, Outcome::Ok(_)),
                "{:?} D={} se={} guards={}",
                case.record,
                case.quality,
                case.se,
                case.guards
            );
            if decision.gain().is_some() {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
    }
    assert!(accepted > 200 && refused > 800, "{accepted} {refused}");

    // The 04 walk 100→120→100→97→120→97, in CellsPerTick units, at D = 4301.
    let mut prefix = Credited::new(100 * T, 100 * T, &defaults).unwrap();
    for &[after, credit, gain, low] in &python.walk {
        let price = prefix.price(after).unwrap();
        assert_eq!(u128::from(price.credit.credit), credit);
        assert_eq!(
            prefix.admit(
                measured(4301, 0, true),
                price,
                claim(4301, price.credit.credit, gain as u64),
                AFTER
            ),
            Ok(gain as u64)
        );
        assert_eq!(
            prefix.record(),
            Record {
                size: after,
                minimum: low
            }
        );
    }
}

#[test]
fn policy0_oracle_is_kept_on_real_rows() {
    let minimum = 50_000 * T;
    let panels = [
        const_loss(1, 4295, 0),
        const_loss(1, 4294, 0),
        const_loss(1, 0, 0),
        const_loss(1, 0, 1),
        const_loss(1, 4310, 0),
        quality_4300_se_2(1),
        vetoed(1),
    ];
    let children = [
        minimum,
        minimum + 7 * T,
        minimum - 1,
        minimum - T + 1,
        minimum - T,
        minimum - 10 * T,
        minimum - 11 * T,
        minimum - 12 * T,
        minimum - 4295 * T,
        minimum - 4311 * T,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for panel in &panels {
        let m = measure(panel);
        for &child in &children {
            for start in [minimum, minimum - 5 * T] {
                let size = minimum;
                let (credit, credited, qualifying, next) = b11(m, [size, child], start, T).unwrap();
                let (decisions, accepted) = evaluate(panel, &[size, child], start, 1);
                assert_eq!(
                    decisions,
                    [pair::PairDecision {
                        quality: m.quality,
                        se: m.se,
                        guards_pass: m.guards_pass,
                        quality_pass: m.quality_pass,
                        credit,
                        qualifying_gain: qualifying,
                    }]
                );
                assert_eq!(
                    accepted,
                    qualifying.map(|gain| pair::AcceptedGain {
                        gain,
                        minimum: next
                    })
                );
                let decision = decide(m, price(size, start, child).into());
                assert_eq!((decision.credited, decision.gain()), (credited, qualifying));
                seen.insert((decision.refusal, m.quality_pass));
            }
        }
    }
    // Every refusal, and an admission with and without quality_pass.
    for want in [
        (Some(Refusal::Guard), true),
        (Some(Refusal::NegativeGain), false),
        (Some(Refusal::NoGain), false),
        (Some(Refusal::BelowRequiredGain), false),
        (None, true),
        (None, false),
    ] {
        assert!(seen.contains(&want), "{want:?} in {seen:?}");
    }

    // Two pairs: the second is priced on the record the first left. The
    // first grows by 128100 cells and pays K = 128100 / 5124 = 25.
    let record = minimum - 11 * T;
    for (first, aggregate, passes) in [(12_869, 17_180, true), (12_868, 17_179, false)] {
        let mut panel = const_loss(1, first + 25 + 4301, 4301);
        panel.extend(quality_4300_se_2(2));
        let sizes = [minimum, minimum + 100 * T, record];
        let (decisions, accepted) = evaluate(&panel, &sizes, minimum, 17_180);
        assert_eq!(
            decisions
                .iter()
                .map(|d| d.qualifying_gain)
                .collect::<Vec<_>>(),
            [Some(first), Some(4311)]
        );
        assert_eq!(
            accepted,
            passes.then_some(pair::AcceptedGain {
                gain: aggregate,
                minimum: record,
            })
        );
    }
}

#[test]
fn strict_shrink_both_zero_credit_cases_and_negative_quality() {
    let zero = measure(&const_loss(1, 0, 0));
    assert_eq!((zero.quality, zero.se, zero.guards_pass), (0, 0, true));
    let m = 10_000 * T;
    // D = 0: equal size, growth, a shrink above the record low, a new low
    // that rounds to zero (785 cells at tiny, 1280) and a strict new low.
    for (size, low, after, credit, refusal) in [
        (m, m, m, 0, Some(Refusal::NoGain)),
        (m, m, m + T, 0, Some(Refusal::NoGain)),
        (m + 5 * T, m, m + T, 0, Some(Refusal::NoGain)),
        (m, m, m - 785, 0, Some(Refusal::NoGain)),
        (m, m, m - 1280, 0, Some(Refusal::NoGain)),
        (m, m, m - T, 1, Some(Refusal::BelowRequiredGain)),
        (m, m, m - 4294 * T, 4294, Some(Refusal::BelowRequiredGain)),
        (m, m, m - 4295 * T, 4295, None),
        (m, m, m - 4296 * T, 4296, None),
    ] {
        let p = price(size, low, after);
        assert_eq!(p.credit.credit, credit);
        let decision = decide(zero, p.into());
        assert_eq!(decision.refusal, refusal, "{size} {low} {after}");
        let stage = decision.check(0, credit, credit);
        match refusal {
            None => assert_eq!(stage, Ok(credit)),
            Some(Refusal::NoGain) => assert_eq!(stage, Err("quality gain")),
            Some(_) => assert_eq!(stage, Err("quality")),
        }
        // The arithmetic oracle and the row-based comparison agree.
        let (decisions, accepted) = evaluate(&const_loss(1, 0, 0), &[size, after], low, 1);
        assert_eq!(decisions[0].qualifying_gain, decision.gain());
        assert_eq!(accepted.is_some(), refusal.is_none());
    }
    // Shrink, positive C and enough G are independent checks: a price with
    // credit but no strict reduction is refused even with C ≥ the floor.
    for (size, after) in [(m, m), (m, m + 1)] {
        let decision = decide(
            zero,
            Priced {
                size,
                candidate_size: after,
                credit: 5000,
                charge: 0,
            },
        );
        assert_eq!(decision.refusal, Some(Refusal::NoGain));
    }
    let shrink = |credit| Priced {
        size: m,
        candidate_size: m - 1,
        credit,
        charge: 0,
    };
    assert_eq!(decide(zero, shrink(0)).refusal, Some(Refusal::NoGain));
    assert_eq!(decide(zero, shrink(4295)).gain(), Some(4295));

    // D < 0 is refused whatever C covers, before any gain is formed.
    let negative = measure(&const_loss(1, 0, 1));
    assert_eq!(negative.quality, -1);
    let ample = price(m, m, m - 5_508_615);
    assert_eq!(ample.credit.credit, 4300);
    let decision = decide(negative, ample.into());
    assert_eq!(
        (decision.refusal, decision.credited),
        (Some(Refusal::NegativeGain), None)
    );
    assert_eq!(decision.check(-1, 4300, 4299), Err("quality gain"));
    assert_eq!(decision.check(0, 4300, 4300), Err("quality"));
    let (decisions, accepted) = evaluate(&const_loss(1, 0, 1), &[m, m - 5_508_615], m, 1);
    assert_eq!((decisions[0].credit, accepted), (4300, None));
    // A guard veto binds even with ample credit and quality_pass.
    let veto = measure(&vetoed(1));
    assert!(veto.quality_pass && !veto.guards_pass);
    assert_eq!(decide(veto, ample.into()).refusal, Some(Refusal::Guard));
    assert_eq!(
        decide(veto, ample.into()).check(4295, 4300, 8595),
        Err("quality")
    );
}

#[test]
fn quality_only_failure_is_saved_by_credit_with_exact_gain() {
    let rows = quality_4300_se_2(1);
    let m = measure(&rows);
    assert_eq!(
        (m.quality, m.se, m.threshold, m.guards_pass, m.quality_pass),
        (4300, 2, 4311, true, false)
    );
    let size = 50_000 * T;
    for (credit, refusal) in [
        (10, Some(Refusal::BelowRequiredGain)),
        (11, None),
        (12, None),
    ] {
        let p = price(size, size, size - credit * T);
        let decision = decide(m, p.into());
        let g = 4300 + credit as u64;
        assert_eq!((decision.credited, decision.refusal), (Some(g), refusal));
        // C adds to the mean only: se and threshold are unchanged.
        assert_eq!(
            (decision.measured.se, decision.measured.threshold),
            (2, 4311)
        );
        let exact = decision.check(4300, credit as u64, g);
        if refusal.is_some() {
            assert_eq!(exact, Err("quality"));
            continue;
        }
        assert_eq!(exact, Ok(g));
        for (quality, c, gain, stage) in [
            (4299, credit as u64, g, "quality"),
            (4301, credit as u64, g, "quality"),
            (4300, credit as u64 - 1, g, "gain and credit"),
            (4300, credit as u64 + 1, g, "gain and credit"),
            (4300, credit as u64, g - 1, "gain and credit"),
            (4300, credit as u64, g + 1, "gain and credit"),
        ] {
            assert_eq!(decision.check(quality, c, gain), Err(stage));
        }
    }
    // D alone at the same se: 4310/4311/4312.
    for (quality, admitted) in [(4310, false), (4311, true), (4312, true)] {
        let decision = decide(measured(quality, 2, true), price(size, size, size).into());
        assert_eq!(decision.gain().is_some(), admitted);
    }
    // Exact u64 width of G = D + C.
    for (credit, refusal) in [
        (1u64 << 63, None),
        ((1 << 63) + 1, Some(Refusal::GainWidth)),
    ] {
        let decision = decide(
            measured(i64::MAX, 0, true),
            Priced {
                size: 2,
                candidate_size: 1,
                credit,
                charge: 0,
            },
        );
        assert_eq!(decision.refusal, refusal);
        let stage = decision.check(i64::MAX, credit, u64::MAX);
        assert_eq!(stage, refusal.map_or(Ok(u64::MAX), |_| Err("gain width")));
    }

    // The validator reads S and S′ from real manifests and the claim the
    // application priced: equal, grown and released tiny models.
    let [tiny, grown] = manifests();
    assert!(grown.stats().parameters > tiny.stats().parameters);
    // Releasing the allocated slot again is a strict reduction.
    let released = &tiny;
    let params = rules();
    let validate =
        |rows: &[Item], models: [&Manifest; 2], claim| items::paired(rows, models, claim, &params);
    assert_eq!(
        validate(&rows, [&tiny, &tiny], (4300, 11, 4311)).unwrap(),
        4311
    );
    // Growth below GrowthCells pays K = ceil(added / 5124) out of D + C.
    let charge = GrowthRate::default()
        .charge(tiny.stats().parameters, grown.stats().parameters)
        .unwrap();
    assert_eq!(charge, 1);
    assert_eq!(
        validate(&rows, [&tiny, &grown], (4300, 12, 4311)).unwrap(),
        4311
    );
    assert_eq!(
        invalid(validate(&rows, [&tiny, &grown], (4300, 12, 4312))),
        "gain and credit"
    );
    assert_eq!(
        invalid(validate(&rows, [&tiny, &tiny], (4300, 10, 4310))),
        "quality"
    );
    assert_eq!(
        invalid(validate(&rows, [&tiny, &tiny], (4301, 11, 4312))),
        "quality"
    );
    assert_eq!(
        invalid(validate(&rows, [&tiny, &tiny], (4300, 11, 4312))),
        "gain and credit"
    );
    let zero = const_loss(1, 0, 0);
    assert_eq!(
        validate(&zero, [&grown, released], (0, 4295, 4295)).unwrap(),
        4295
    );
    for models in [[&tiny, &tiny], [&tiny, &grown]] {
        assert_eq!(
            invalid(validate(&zero, models, (0, 4295, 4295))),
            "quality gain"
        );
    }
    assert_eq!(
        invalid(validate(&zero, [&grown, released], (0, 0, 0))),
        "quality gain"
    );
    assert_eq!(
        invalid(validate(&vetoed(1), [&tiny, &tiny], (4295, 0, 4295))),
        "quality"
    );
    // A standalone repair claims D with zero credit and gain. It may not
    // grow whatever D is, and a record-shrinking repair lands on the zero
    // claim although the release would earn C as an ordinary edit.
    let repair = |rows: &[Item], models: [&Manifest; 2], claim| {
        items::paired_repair(rows, models, claim, &params)
    };
    for (rows, quality) in [(&zero, 0), (&rows, 4300)] {
        assert!(matches!(
            repair(rows, [&tiny, &grown], (quality, 0, 0)),
            Err(Failure::Invalid(REPAIR_GROWTH))
        ));
    }
    repair(&zero, [&grown, released], (0, 0, 0)).unwrap();
    assert!(repair(&zero, [&grown, released], (0, 4295, 0)).is_err());
    assert!(repair(&zero, [&tiny, &tiny], (0, 0, 0)).is_err());
}

/// A growth edit that adds +10% at launch size on a small real gain made
/// elsewhere is refused with its own reason; the same growth with enough
/// gain lands and is paid D − K. Quality and credit stay D and C.
#[test]
fn growth_pays_its_charge_out_of_the_gain() {
    let launch = 549_913_472;
    let params = rules();
    let prefix = Credited::new(launch, launch, &params).unwrap();
    let p = prefix.price(launch + 54_991_347).unwrap();
    assert_eq!((p.charge, p.credit.credit), (10_733, 0));
    for quality in [4296, 10_733] {
        let small = prefix
            .clone()
            .decide(measured(quality, 0, true), p)
            .unwrap();
        assert_eq!(
            (small.refusal, small.credited),
            (Some(Refusal::UnpaidGrowth), None)
        );
        assert_eq!(small.check(quality, 0, 0), Err(UNPAID_GROWTH));
    }
    // One tick over K is a positive G, still below the floor.
    let under = prefix.clone().decide(measured(10_734, 0, true), p).unwrap();
    assert_eq!(
        (under.refusal, under.credited),
        (Some(Refusal::BelowRequiredGain), Some(1))
    );
    let mut landed = prefix.clone();
    let paid = landed.decide(measured(15_028, 0, true), p).unwrap();
    assert_eq!((paid.refusal, paid.gain()), (None, Some(4295)));
    assert_eq!(paid.check(15_028, 0, 4295), Ok(4295));
    assert_eq!(paid.check(15_028, 0, 15_028), Err("gain and credit"));
    assert_eq!(landed.gain().unwrap(), 4295);
    // One launch expert costs 154 ticks.
    let expert = prefix.price(launch + 786_945).unwrap();
    assert_eq!(expert.charge, 154);
    let decision = prefix
        .clone()
        .decide(measured(4449, 0, true), expert)
        .unwrap();
    assert_eq!(decision.gain(), Some(4295));
}

#[test]
fn low_water_mark_holds_across_growth() {
    let params = rules();
    let start = 100 * T;
    // The landing starts on P's record: 0 < minimum ≤ size, on both paths.
    for (minimum, valid) in [
        (0, false),
        (1, true),
        (start - 1, true),
        (start, true),
        (start + 1, false),
    ] {
        let prefix = Credited::new(start, minimum, &params);
        assert_eq!(prefix.err(), (!valid).then_some("prefix minimum"));
        let b11 = pair::evaluate(&const_loss(1, 4295, 0), &[start; 2], minimum, &params, 1);
        assert_eq!(
            matches!(b11, Err(Failure::Invalid("prefix minimum"))),
            !valid
        );
    }
    let mut prefix = Credited::new(start, start, &params).unwrap();
    // D = 4301 pays the larger growth charge, K = 6 for 29463 cells.
    let quality = measured(4301, 0, true);
    for (after, credit, charge, low) in [
        (120, 0, 5, 100),
        (100, 0, 0, 100),
        (97, 3, 0, 97),
        (120, 0, 6, 97),
        (97, 0, 0, 97),
    ] {
        let p = prefix.price(after * T).unwrap();
        assert_eq!((p.credit.credit, p.charge), (credit, charge));
        let decision = prefix.decide(quality, p).unwrap();
        assert_eq!(decision.gain(), Some(4301 + credit - charge));
        assert_eq!(
            prefix.record(),
            Record {
                size: after * T,
                minimum: low * T
            }
        );
    }
    // ΣC never exceeds the fall in the minimum; both growths pay K.
    assert_eq!(prefix.gain().unwrap(), 5 * 4301 + 3 - 5 - 6);
    // At D = 4295 the first growth is below the floor: 4295 - 5 = 4290.
    let mut short = Credited::new(start, start, &params).unwrap();
    let p = short.price(120 * T).unwrap();
    let decision = short.decide(measured(4295, 0, true), p).unwrap();
    assert_eq!(
        (decision.refusal, decision.credited),
        (Some(Refusal::BelowRequiredGain), Some(4290))
    );
    // A small gain that does not cover K is refused with its own reason.
    let p = short.price(start + 25 * 5124).unwrap();
    assert_eq!(p.charge, 25);
    for quality in [1, 25] {
        let decision = short.decide(measured(quality, 0, true), p).unwrap();
        assert_eq!(decision.refusal, Some(Refusal::UnpaidGrowth));
        assert_eq!(
            decision.check(quality, 0, 0),
            Err(UNPAID_GROWTH),
            "D={quality}"
        );
    }
    // Going to 97 directly from 120 earns the same three.
    assert_eq!(price(120 * T, 100 * T, 97 * T).credit.credit, 3);
    // A quality win just below the low installs it even though C rounds to
    // zero, and no remainder carries into the next edit.
    let mut prefix = Credited::new(start, start, &params).unwrap();
    let p = prefix.price(start - 1).unwrap();
    assert_eq!(prefix.decide(quality, p).unwrap().gain(), Some(4301));
    assert_eq!(prefix.record().minimum, start - 1);
    assert_eq!(prefix.price(97 * T).unwrap().credit.credit, 2);
    // Launch: 786945 cells give 614 ticks with remainder 411; seven give 4300.
    let launch = 549_913_472;
    let one = price(launch, launch, launch - 786_945);
    assert_eq!((one.credit.credit, one.credit.saved_cells % T), (614, 411));
    assert_eq!(
        price(launch, launch, launch - 5_508_615).credit.credit,
        4300
    );

    // The same walk through the arithmetic oracle's comparison path, one pair per edit.
    let sizes: Vec<_> = [100, 120, 100, 97, 120, 97].map(|s| s * T).to_vec();
    let mut panel = Vec::new();
    for comparison in 1..=5 {
        panel.extend(const_loss(comparison, 4301, 0));
    }
    let (decisions, accepted) = evaluate(&panel, &sizes, start, 1);
    assert_eq!(
        decisions
            .iter()
            .map(|d| (d.credit, d.qualifying_gain))
            .collect::<Vec<_>>(),
        [
            (0, Some(4296)),
            (0, Some(4301)),
            (3, Some(4304)),
            (0, Some(4295)),
            (0, Some(4301))
        ]
    );
    assert_eq!(
        accepted,
        Some(pair::AcceptedGain {
            gain: 5 * 4301 + 3 - 5 - 6,
            minimum: 97 * T
        })
    );
}

#[test]
fn provisional_omission_and_the_actual_preceding_record() {
    let params = rules();
    let m = 100 * T;
    let mut prefix = Credited::new(m, m, &params).unwrap();
    // A candidate that would set a new low is refused on D < 0 and omitted:
    // the record and the sum stay where they were.
    let omitted = prefix.price(90 * T).unwrap();
    assert_eq!(omitted.credit.credit, 10);
    let decision = prefix.decide(measured(-1, 0, true), omitted).unwrap();
    assert_eq!(decision.refusal, Some(Refusal::NegativeGain));
    assert_eq!(
        (prefix.record(), prefix.gain()),
        (
            Record {
                size: m,
                minimum: m
            },
            Ok(0)
        )
    );
    // The next candidate is priced on the same record, not the omitted low.
    let next = prefix.price(95 * T).unwrap();
    assert_eq!(next.credit.credit, 5);
    assert_eq!(
        prefix.decide(measured(4295, 0, true), next).unwrap().gain(),
        Some(4300)
    );
    // A price from before an admitted edit is stale.
    assert_eq!(
        prefix.decide(measured(4295, 0, true), omitted),
        Err("prefix record")
    );
    let third = prefix.price(90 * T).unwrap();
    assert_eq!(third.credit.credit, 5);
    assert_eq!(
        prefix
            .decide(measured(4295, 0, true), third)
            .unwrap()
            .gain(),
        Some(4300)
    );
    assert_eq!(
        prefix.finish(8600, 8600),
        Ok(Record {
            size: 90 * T,
            minimum: 90 * T
        })
    );

    // A validator's listed failure invalidates; nothing changes and an
    // identical retry repeats the same stage before the right claim lands.
    let mut prefix = Credited::new(m, m, &params).unwrap();
    let p = prefix.price(90 * T).unwrap();
    for _ in 0..2 {
        let before = prefix.clone();
        assert_eq!(
            prefix.admit(measured(4300, 2, true), p, claim(4300, 10, 4311), AFTER),
            Err("gain and credit")
        );
        assert_eq!(
            prefix.admit(measured(4300, 2, true), p, claim(4300, 10, 4310), [7; 32]),
            Err("prefix model")
        );
        assert_eq!(prefix, before);
    }
    assert_eq!(
        prefix.admit(measured(4301, 2, true), p, claim(4301, 10, 4311), AFTER),
        Ok(4311)
    );

    // The first refused pair ends the comparison. The producer omits it
    // and rescoring the survivor against M[0] admits it.
    let mut panel = const_loss(1, 0, 1);
    panel.extend(const_loss(2, 4295, 0));
    let (decisions, accepted) = evaluate(&panel, &[m, 90 * T, 95 * T], m, 1);
    assert_eq!((decisions.len(), accepted), (1, None));
    let (decisions, accepted) = evaluate(&const_loss(1, 4295, 0), &[m, 95 * T], m, 1);
    assert_eq!(decisions[0].credit, 5);
    assert_eq!(
        accepted,
        Some(pair::AcceptedGain {
            gain: 4300,
            minimum: 95 * T
        })
    );
}

#[test]
fn live_aggregate_demand() {
    let params = rules();
    let size = 100 * T;
    let land = |gains: &[u64], demand: u64, header: u64| {
        let mut prefix = Credited::new(size, size, &params).unwrap();
        for &gain in gains {
            let p = prefix.price(size).unwrap();
            let quality = i64::try_from(gain).unwrap();
            prefix
                .admit(
                    measured(quality, 0, true),
                    p,
                    claim(quality, 0, gain),
                    AFTER,
                )
                .unwrap();
        }
        prefix.finish(demand, header)
    };
    let record = Ok(Record {
        size,
        minimum: size,
    });
    for (second, outcome) in [(8589, Err("demand")), (8590, record), (8591, record)] {
        assert_eq!(land(&[8590, second], 17_180, 8590 + second), outcome);
    }
    assert_eq!(land(&[8590, 8590], 17_180, 17_181), Err("header gain"));
    assert_eq!(land(&[], 17_180, 0), Err("header gain"));
    assert_eq!(land(&[8590, 8590], 0, 17_180), Err("demand"));
    // ΣG wider than u64: G = u64::MAX then 4296, at CellsPerTick 1.
    let exact = rules_with_tick(1);
    let top = 1u128 << 66;
    let mut prefix = Credited::new(top, top, &exact).unwrap();
    for (after, quality, gain) in [
        (top - (1 << 63), i64::MAX, u64::MAX),
        (top - (1 << 63) - 1, 4295, 4296),
    ] {
        let p = prefix.price(after).unwrap();
        let credit = p.credit.credit;
        assert_eq!(
            prefix.admit(
                measured(quality, 0, true),
                p,
                claim(quality, credit, gain),
                AFTER
            ),
            Ok(gain)
        );
    }
    assert_eq!(prefix.gain(), Err("prefix gain width"));
    assert_eq!(prefix.finish(1, u64::MAX), Err("prefix gain width"));
    // The arithmetic oracle's sum tests the same live demand.
    let mut panel = const_loss(1, 8590, 0);
    panel.extend(const_loss(2, 8590, 0));
    for (demand, accepted) in [(17_179, true), (17_180, true), (17_181, false)] {
        let (_, gain) = evaluate(&panel, &[size; 3], size, demand);
        assert_eq!(gain.is_some(), accepted);
    }
    // Demand is P's: drought retries d = (P.height − r(P)) div TrialBlocks
    // at h = 18, 36, 54, 72, and an intervening win removes the discount.
    let trial = params.get("TrialBlocks");
    assert_eq!(trial, 18);
    for (height, demand) in [(18, 17_180), (36, 8590), (54, 4295), (72, 4295)] {
        let live = improvement_target(&params, &[0], 17_180, (height - 1) / trial).unwrap();
        assert_eq!(live, demand);
        let gain = 8590;
        assert_eq!(
            land(&[gain], live, gain).is_ok(),
            gain >= demand,
            "h={height}"
        );
    }
    // A at 36 would halve twice; a win at 40 before P = 53 resets the
    // drought, so the live demand is the last target again.
    let stale = improvement_target(&params, &[0], 17_180, 36 / trial).unwrap();
    let live = improvement_target(&params, &[0, 40], 17_180, (53 - 40) / trial).unwrap();
    assert_eq!((stale, live), (4295, 17_180));
    assert_eq!(land(&[8590], stale, 8590), record);
    assert_eq!(land(&[8590], live, 8590), Err("demand"));
}

#[test]
fn policy1_landing_joins_prices_statistics_and_claims() {
    let params = rules();
    let m = 100 * T;
    let start = Record {
        size: m,
        minimum: m,
    };
    // The application prices each edit on the record the previous one left.
    let mut application = Credited::new(m, m, &params).unwrap();
    let first = application.price(97 * T).unwrap();
    application
        .decide(measured(4295, 0, true), first)
        .unwrap()
        .gain()
        .unwrap();
    let second = application.price(120 * T).unwrap();
    let prices = [first, second];
    let stats = [
        statistics(binding(1, 2), measured(4295, 0, true)),
        statistics(binding(2, 3), measured(4300, 2, true)),
    ];
    let claims = [
        Claim {
            after: [2; 32],
            ..claim(4295, 3, 4298)
        },
        Claim {
            after: [3; 32],
            ..claim(4300, 0, 4294)
        },
    ];
    let targets = (4298 + 4294, 4298 + 4294);
    // The second edit grows by 29463 cells and earns no credit, so its
    // G = D - K = 4300 - 6 fails the floor alone; D + C is the wrong claim.
    assert_eq!(second.charge, 6);
    assert_eq!(
        admit_landing(start, &prices, &stats, &claims, &params, targets),
        Err("quality")
    );
    let unpriced = [
        claims[0],
        Claim {
            after: [3; 32],
            ..claim(4300, 0, 4300)
        },
    ];
    assert_eq!(
        admit_landing(start, &prices, &stats, &unpriced, &params, targets),
        Err("gain and credit")
    );
    let stats = [stats[0], statistics(binding(2, 3), measured(4317, 2, true))];
    let claims = [
        claims[0],
        Claim {
            after: [3; 32],
            ..claim(4317, 0, 4311)
        },
    ];
    let targets = (17_180, 4298 + 4311);
    assert_eq!(
        admit_landing(start, &prices, &stats, &claims, &params, targets),
        Err("demand")
    );
    let targets = (8609, 8609);
    assert_eq!(
        admit_landing(start, &prices, &stats, &claims, &params, targets),
        Ok((
            8609,
            Record {
                size: 120 * T,
                minimum: 97 * T
            }
        ))
    );
    // A second price computed on P's record instead of the first edit's.
    let stale = [first, price(m, m, 120 * T)];
    assert_eq!(
        admit_landing(start, &stale, &stats, &claims, &params, targets),
        Err("prefix record")
    );
    let broken = [stats[0], statistics(binding(4, 3), measured(4317, 2, true))];
    assert_eq!(
        admit_landing(start, &prices, &broken, &claims, &params, targets),
        Err("prefix model")
    );
    let wrong_after = [
        claims[0],
        Claim {
            after: [4; 32],
            ..claims[1]
        },
    ];
    assert_eq!(
        admit_landing(start, &prices, &stats, &wrong_after, &params, targets),
        Err("prefix model")
    );
    assert_eq!(
        admit_landing(start, &prices[..1], &stats, &claims, &params, targets),
        Err("regular prefix count")
    );
    assert_eq!(
        admit_landing(start, &[], &[], &[], &params, targets),
        Err("regular prefix count")
    );
}

/// A real policy-0 landing on the tiny fixture: the application prices the
/// edit and checks only the claimed model and credit; the claimed quality
/// and gain are decided after the rows are scored. Each refused relisting
/// leaves the node able to stage the honest block.
#[test]
fn real_landing_prices_at_application_and_decides_after_scoring() {
    use crate::BlockHeader;
    use crate::node::BlockInput;
    use nacre_codec::{Decode, Encode, HashContext, h, merkle_root};

    let _work = crate::work::test_work();
    let dir = super::super::Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut node = super::super::tiny_genesis::node(&dir, &table);
    let genesis = node.tip().release;
    let model = node.env.store.read_manifest(genesis.point.model).unwrap();
    let author = super::super::key();
    let edit = super::super::tiny_genesis::model_edit(&model, 0, 1.0, false);
    let (registered, trained) = super::super::tiny_genesis::register_for(
        &mut node,
        genesis.block_id,
        &author,
        &edit,
        None,
        None,
    );
    let parent = super::super::advance(&mut node, registered, 17, 1);
    let minimum = node.nodes[&parent].state.ledger.state().minimum;
    let honest = super::super::tiny_genesis::score_block(
        &node, parent, &trained, &author, [0x81; 32], None, false,
    );
    let header = BlockHeader::decode_exact(&honest.header).unwrap();
    let (quality, credit, gain, after) = {
        let body = super::super::tiny_genesis::score_body(&node, &header, &honest);
        let edit = &body.improvement.as_ref().unwrap().edits[0];
        (edit.quality, edit.credit, edit.gain, edit.after)
    };
    // A same-size Replace earns no credit: G = D.
    assert_eq!((credit, gain), (0, u64::try_from(quality).unwrap()));
    let fields = |quality: i64, credit: u64, gain: u64| {
        let mut bytes = Vec::new();
        quality.encode(&mut bytes);
        credit.encode(&mut bytes);
        gain.encode(&mut bytes);
        after.encode(&mut bytes);
        bytes
    };
    let listed = fields(quality, credit, gain);
    let found: Vec<_> = honest
        .body
        .windows(listed.len())
        .enumerate()
        .filter(|(_, window)| *window == listed.as_slice())
        .map(|(at, _)| at)
        .collect();
    let [at] = found[..] else {
        panic!("claim position {found:?}");
    };
    let raw = honest.payloads.values().next().unwrap().clone();
    let key = node.prefix(parent).unwrap().next_work_key().unwrap();
    let relist = |quality: i64, credit: u64, gain: u64| -> BlockInput {
        let mut input = honest.clone();
        input.body[at..at + listed.len()].copy_from_slice(&fields(quality, credit, gain));
        let mut header = header.clone();
        header.gain = gain;
        header.body_id = h(HashContext::BlockBody, &input.body);
        header.part_root = merkle_root(&[&[input.body.as_slice(), raw.as_slice()].concat()]);
        input.header = crate::work::mine_for_test(header, &key).encode_to_vec();
        input
    };
    for (quality, credit, gain, stage) in [
        // This case passes application and fails the credited decision.
        (quality, credit, gain + 1, "gain and credit"),
        (quality + 1, credit, gain + 1, "quality"),
        (quality, credit + 1, gain + 1, "accepted edit"),
    ] {
        let result = node.stage(relist(quality, credit, gain));
        assert!(
            matches!(result, Err(Failure::Invalid(actual)) if actual == stage),
            "{stage}: {result:?}"
        );
    }
    let landed = node.stage(honest).unwrap();
    let state = &node.nodes[&landed].state;
    assert_eq!(state.release.point.model, after);
    assert_eq!(state.ledger.state().minimum, minimum);
}

/// The policy-1 producer claims through the same credited decision. For every vector
/// its claim is the decision's D, C and G with the price's next low, a
/// refused comparison yields no claim, and a G or C that does not fit a u64
/// fails as in the arithmetic oracle. The valid claim reaches Python's verdict.
#[test]
fn producer_claims_through_the_one_decision() {
    let python: Python = serde_json::from_str(PYTHON).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for case in &python.cases {
        let [size, minimum, after] = case.record;
        let params = rules_with_tick(case.tick);
        let m = measured(case.quality, case.se, case.guards);
        let produced = pair::active_claim(
            &statistics(binding(1, 2), m),
            [size, after],
            minimum,
            &params,
            |_| {},
        );
        let price = match EditPrice::new(size, minimum, after, case.tick, GrowthRate::default()) {
            Ok(price) => price,
            Err(nacre_edit::Error::Limit("prune credit")) => {
                assert!(
                    matches!(
                        produced,
                        Err(Failure::Edit(nacre_edit::Error::Limit("prune credit")))
                    ),
                    "{:?}: {produced:?}",
                    case.record
                );
                assert_eq!(case.python, Outcome::Error("prune credit".into()));
                seen.insert("prune credit");
                continue;
            }
            Err(error) => panic!("price {error:?}"),
        };
        let decision = decide(m, price.into());
        if decision.refusal != Some(Refusal::GainWidth) {
            assert_eq!(Refusal::reported(m, decision.credited), decision.refusal);
        }
        let claimed = match (decision.refusal, produced) {
            (
                Some(Refusal::GainWidth),
                Err(Failure::Edit(nacre_edit::Error::Limit("credited gain"))),
            ) => {
                seen.insert("gain width");
                None
            }
            (Some(_), Ok(None)) => {
                seen.insert("refused");
                None
            }
            (None, Ok(Some((claim, low)))) => {
                assert_eq!(
                    claim,
                    Claim {
                        after: AFTER,
                        quality: m.quality,
                        credit: price.credit.credit,
                        gain: decision.credited.unwrap(),
                    }
                );
                assert_eq!(low, price.next().1);
                seen.insert("claimed");
                Some((claim.gain, low))
            }
            other => panic!("{:?} D={} se={}: {other:?}", case.record, m.quality, m.se),
        };
        let (quality, credit, gain) = case.claim;
        let honest = case.claim_after_matches
            && (case.quality, price.credit.credit) == (quality, credit)
            && decision.credited.is_none_or(|g| g == gain);
        if honest {
            match &case.python {
                Outcome::Ok(admitted) => assert_eq!(claimed, Some(*admitted), "{:?}", case.record),
                Outcome::Error(_) => assert_eq!(claimed, None, "{:?}", case.record),
            }
        }
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["claimed", "gain width", "prune credit", "refused"]
    );
}

/// Work results, release-status and check-trial show values the credited
/// decision reads or produces. They report the decision's refusal before
/// the block
/// demand. Real policy-0 rows reach every refusal, with and without enough
/// demand.
#[test]
fn explanation_is_the_decisions_own_values_and_order() {
    use crate::node::items::pair::{AcceptedPairs, Comparison};
    use crate::node::{At, LandingDecision, LandingRefusal};

    let minimum = 50_000 * T;
    let panels = [
        const_loss(1, 4295, 0),
        const_loss(1, 4294, 0),
        const_loss(1, 0, 0),
        const_loss(1, 0, 1),
        const_loss(1, 4310, 0),
        quality_4300_se_2(1),
        vetoed(1),
    ];
    let children = [
        minimum,
        minimum + 7 * T,
        minimum - T,
        minimum - 11 * T,
        minimum - 4295 * T,
    ];
    let parent = At {
        network: 0,
        fork: 0,
        height: 7,
        block_id: [5; 32],
    };
    let mut seen = std::collections::BTreeSet::new();
    for panel in &panels {
        let m = measure(panel);
        for &child in &children {
            for start in [minimum, minimum - 5 * T] {
                let p = price(minimum, start, child);
                let decision = decide(m, p.into());
                assert_eq!(Refusal::reported(m, decision.credited), decision.refusal);
                for demand in [1, decision.credited.map_or(1, |gain| gain + 1)] {
                    let (decisions, details, accepted) =
                        pair::evaluate_detailed(panel, &[minimum, child], start, &rules(), demand)
                            .unwrap();
                    let comparison = Comparison {
                        decisions,
                        details,
                        draw: [9; 32],
                        demand,
                        accepted: accepted.map(|gain| AcceptedPairs {
                            rows: Vec::new(),
                            ids: Vec::new(),
                            root: [0; 32],
                            gain: gain.gain,
                            minimum: gain.minimum,
                        }),
                    };
                    let why = LandingDecision::new([7; 32], parent, [[1; 32], AFTER], &comparison);
                    assert_eq!(why.measured(), m);
                    assert_eq!(
                        (why.credit, why.credited_gain, why.demand),
                        (p.credit.credit, decision.credited, demand)
                    );
                    assert_eq!((why.floor, why.z_score), (FLOOR, 8));
                    assert_eq!(
                        why.required_gain,
                        why.floor + why.z_score * u128::from(why.standard_error)
                    );
                    assert_eq!(
                        why.accepted_gain,
                        decision.gain().filter(|&gain| gain >= demand)
                    );
                    assert_eq!(why.failed_guards().next().is_none(), m.guards_pass);
                    let expected = match decision.refusal {
                        Some(Refusal::Guard) => Some(LandingRefusal::Guard),
                        Some(Refusal::NegativeGain) => Some(LandingRefusal::NegativeGain),
                        Some(Refusal::NoGain) => Some(LandingRefusal::NoGain),
                        Some(Refusal::UnpaidGrowth) => Some(LandingRefusal::UnpaidGrowth),
                        Some(Refusal::BelowRequiredGain) => Some(LandingRefusal::BelowRequiredGain),
                        Some(Refusal::GainWidth) => unreachable!("no G at this size"),
                        None if decision.gain() < Some(demand) => Some(LandingRefusal::BelowDemand),
                        None => None,
                    };
                    assert_eq!(
                        why.refusal(),
                        expected,
                        "D={} se={} S'={child} low={start} demand={demand}",
                        m.quality,
                        m.se
                    );
                    seen.insert(why.refusal().map(LandingRefusal::label));
                }
            }
        }
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [
            None,
            Some("below-demand"),
            Some("below-required-gain"),
            Some("guard"),
            Some("negative-gain"),
            Some("no-gain"),
        ]
    );
}
