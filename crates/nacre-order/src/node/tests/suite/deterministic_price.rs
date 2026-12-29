//! Node prices bind table terms and checked manifests to the rules
//! arithmetic. The node adapter must reproduce the prices in the
//! version-3 reference vectors.

use nacre_model::{Config, FeedForward, Profile};
use nacre_rules::{
    capacity::{forward_reserve, score_envelope, work_charge},
    outcome::{Family, Plan, Registry},
};
use nacre_store::{BudgetLimits, ChargePlan};

use super::*;

const UNIT: u128 = 720_000_000_000_000;

fn score(score: u64) -> Exponents {
    Exponents {
        score,
        ..Exponents::default()
    }
}

fn all_enabled() -> Registry {
    let families = Registry::launch()
        .families()
        .iter()
        .map(|&family| Family {
            enabled: true,
            ..family
        })
        .collect();
    Registry::new(families).unwrap()
}

fn schedule(registry: &Registry, scale: u32, level: u8) -> Schedule {
    Plan::new(registry, scale, vec![level; registry.families().len()])
        .unwrap()
        .schedule(registry)
        .unwrap()
}

#[test]
fn migration_forward_prices_match_the_frozen_policy_one_schedule() {
    let old = Manifest::genesis(Profile::NacreTiny).unwrap();
    let mut config = old.config().clone();
    let FeedForward::Moe { width, .. } = &mut config.layers[config.z].feed_forward else {
        panic!("expected the first MoE block");
    };
    *width = 333_344;
    let candidate = Manifest::zero(config).unwrap();
    let table = ParameterTable::private_tiny();
    let limits = crate::OrderParameters::from_table(&table)
        .unwrap()
        .capacity()
        .chunk_limits(Exponents::default());
    let charge = ChargePlan::preflight_migration(
        &old,
        &candidate,
        BudgetLimits {
            positions: limits.positions,
            bytes: limits.bytes,
        },
    )
    .unwrap()
    .charge();
    assert_eq!(
        (charge.positions().unwrap(), charge.bytes),
        (3199, 832_066_560)
    );

    let job = work_charge(
        &[
            old.config().worst_panel_work().unwrap(),
            candidate.config().worst_panel_work().unwrap(),
        ],
        charge.positions().unwrap(),
    )
    .unwrap();
    assert_eq!(job, 104_513_417_297_664);

    let terms = PriceTerms::from_table(&table).unwrap();
    let registry = all_enabled();
    let old_service = old.config().service_work().unwrap();
    let new_service = candidate.config().service_work().unwrap();
    for (scale, expected) in [(0, 300_485_756_003_542), (1, 1_983_085_886_498_006)] {
        let price =
            ScheduledPrice::new(terms, &candidate, &schedule(&registry, scale, 0), score(1))
                .unwrap();
        let forward = job + forward_reserve(price.worst(), old_service, new_service).unwrap();
        assert_eq!(forward, expected);
        assert_eq!(forward <= 2 * UNIT, scale == 0);
    }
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
fn prepared_and_active_tables_share_the_price_terms() {
    let expected = PriceTerms {
        score_unit: UNIT,
        reveal_bytes: 65_536,
        check_load: 500,
        sample: SampleRate::POLICY_1,
    };
    for table in [
        ParameterTable::default(),
        ParameterTable::active(),
        ParameterTable::private_tiny(),
    ] {
        assert_eq!(PriceTerms::from_table(&table), Ok(expected));
    }
    // RevealBytes is the only ranged price input. ScoreUnit is fixed.
    for reveal_bytes in [16_384, 262_144] {
        let custom = ParameterTable::default()
            .with_values(&[(6, "RevealBytes", reveal_bytes)])
            .unwrap();
        assert_eq!(
            PriceTerms::from_table(&custom),
            Ok(PriceTerms {
                reveal_bytes,
                ..expected
            })
        );
    }
    for (name, value) in [("RevealBytes", 16_383), ("ScoreUnit", UNIT + 1)] {
        assert!(
            ParameterTable::default()
                .with_values(&[(6, name, value)])
                .is_err()
        );
    }
    // A table without the outcome rows (the original 160-row profile) has
    // no policy-1 price. A changed fixed charge must reprice explicitly.
    let table = &ParameterTable::default();
    let without = |missing: &'static str| {
        move |file: u8, name: &str| (name != missing).then(|| table.value(file, name)).flatten()
    };
    for missing in ["OutcomeBuild", "OutcomeCheck", "RevealBytes", "SampleMin"] {
        assert_eq!(PriceTerms::from_values(without(missing)), Err(NO_TERMS));
    }
    for (name, fixed) in [
        ("OutcomeBuild", OUTCOME_BUILD),
        ("OutcomeCheck", OUTCOME_CHECK),
        ("OutcomeJobs", 16),
        ("OutcomeLongJobs", 64),
        ("OutcomeMaxScale", 8192),
    ] {
        for value in [fixed - 1, fixed, fixed + 1] {
            let lookup = |file: u8, key: &str| {
                if (file, key) == (5, name) {
                    Some(value)
                } else {
                    table.value(file, key)
                }
            };
            assert_eq!(
                PriceTerms::from_values(lookup).is_ok(),
                value == fixed,
                "{name} = {value}"
            );
        }
    }
    let wide = |file: u8, key: &str| {
        if key == "SampleDenominator" {
            Some(u128::from(u64::MAX) + 1)
        } else {
            table.value(file, key)
        }
    };
    assert!(PriceTerms::from_values(wide).is_err());
}

#[test]
fn launch_manifest_prices_by_layout() {
    let terms = PriceTerms::from_table(&ParameterTable::default()).unwrap();
    let manifest = Manifest::genesis(Profile::Nacre).unwrap();
    let config = manifest.config();
    assert_eq!(
        manifest.stats().encoded_bytes,
        config.layout_stats().unwrap().encoded_bytes
    );
    let registry = all_enabled();
    let first = schedule(&registry, 1, 0);
    let price = ScheduledPrice::new(terms, &manifest, &first, score(3)).unwrap();
    assert_eq!(
        (price.small(), price.worst(), price.comparison_bytes()),
        (131_437_182_843_904, 1_282_446_778_629_120, 743_360)
    );
    let service = config.service_work().unwrap();
    let limits = price.limits(score(4), service, 0).unwrap();
    let legacy = score_envelope(UNIT, score(4), score(3), price.small(), service, 0).unwrap();
    assert_eq!(
        (limits.slots, limits.landing, limits.live),
        (3, 8 * UNIT, 16 * UNIT)
    );
    assert_eq!((limits.landing, limits.live), (legacy.landing, legacy.live));
    // The canonical small draw at the packed graded maximum is Pᵣ itself.
    assert_eq!(price.actual(stored(&[256; 512])), Ok(price.worst()));
    let graded = [256, 200, 17];
    let cost = nacre_scorer::cost::WorkCost::new(config).unwrap();
    let saved: u128 = 512 * cost.prefix(256).unwrap()
        - graded
            .iter()
            .map(|&n| cost.prefix(n).unwrap())
            .sum::<u128>();
    assert_eq!(price.actual(stored(&graded)), Ok(price.worst() - saved));
    // Private sample of one endpoint and one generated retrieval job.
    assert_eq!(price.sample_positions(), Ok(82));
    assert_eq!(
        price.sample().map(|units| 2 * units),
        Ok(25_474_339_756_032)
    );
    let retrieval = first
        .bands()
        .iter()
        .copied()
        .find(|band| band.family().class == FamilyClass::Retrieval)
        .unwrap();
    let (production, local) = price.single_job(retrieval).unwrap();
    assert_eq!(2 * production, 25_249_200_914_432);
    assert_eq!(2 * local, 4_259_279_603_712);
    // The landing exponent bounds slots and never exceeds the live one.
    assert!(price.limits(score(2), service, 0).is_err());
}

#[test]
fn genesis_roster_prices_exactly_the_policy_zero_panel() {
    // Answer credit is disabled at genesis: no enabled family, zero scale.
    let terms = PriceTerms::from_table(&ParameterTable::default()).unwrap();
    let registry = Registry::launch();
    let empty = Plan::initial(&registry).schedule(&registry).unwrap();
    assert!(empty.bands().is_empty());
    for profile in [Profile::NacreTiny, Profile::Nacre] {
        let manifest = Manifest::genesis(profile).unwrap();
        let config: &Config = manifest.config();
        let service = config.service_work().unwrap();
        for exponent in [0, 1, 3, 10, 34, 64, 127, u64::MAX] {
            let price = ScheduledPrice::new(terms, &manifest, &empty, score(exponent)).unwrap();
            assert_eq!(price.worst(), price.small());
            assert_eq!(price.small(), config.worst_panel_work().unwrap());
            assert_eq!(price.comparison_bytes(), 80_248 + 65_536 + 56);
            let limits = price.limits(score(exponent), service, 0).unwrap();
            let legacy = score_envelope(
                UNIT,
                score(exponent),
                score(exponent),
                price.small(),
                service,
                0,
            )
            .unwrap();
            assert_eq!(limits, legacy, "{profile:?} at 2^{exponent}");
            assert_eq!(price.sample_positions(), Ok(49));
        }
    }
}
