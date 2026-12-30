//! Every path prices a candidate's scoring work with one endpoint price:
//! registration preflight, landing, slots, the zero-bond check, migration
//! posting and the post-decay helper (16 Capacity, 06 Forward capacity).
//! Layouts are the production founding layout with the stated dense widths.

use crate::node::{
    Failure, Rules, items,
    policy1::{
        bill::{BlockBill, PanelWork},
        transition::MigrationPreflight,
    },
    regular::{self, Window},
};
use nacre_edit::{Change, Declaration, LayerRef, TrialContext};
use nacre_model::{Config, FeedForward, Profile};
use nacre_rules::{
    ParameterTable, SafetyMoney,
    capacity::{
        CapacityParameters, Exponents, Maxima, MigrationWork, POSITION_COST, PanelPrice,
        ParentDelivery, SafetyPrice, ScoreEnvelope, check_safety_after_decay, slot_limit,
    },
    grants::{ScoreMode, ScoreShape, score_mode},
};
use nacre_store::{BudgetLimits, ChargePlan, Manifest};

/// 10^12 work units, the review's T.
const T: u128 = 1_000_000_000_000;

fn table() -> ParameterTable {
    ParameterTable::founding(SafetyMoney::default()).unwrap()
}

fn rules() -> Rules {
    let rules = Rules::new(&table()).unwrap();
    assert!(rules.terms.safety().is_some());
    rules
}

fn dense(widths: &[(usize, usize)]) -> Config {
    let mut config = Manifest::genesis(Profile::Nacre).unwrap().config().clone();
    for &(layer, new) in widths {
        let FeedForward::Dense { width } = &mut config.layers[layer].feed_forward else {
            panic!("dense layer");
        };
        *width = new;
    }
    config
}

fn price(config: &Config) -> PanelPrice {
    items::panel_price(config, true).unwrap()
}

/// The delivery price of P as the snapshot records it.
fn delivery(config: &Config) -> ParentDelivery {
    let price = price(config);
    ParentDelivery {
        panel: price.panel,
        service: config.service_work().unwrap(),
        coefficients: 0,
        test: price.test,
        job: price.single,
    }
}

fn score(score: u64) -> Exponents {
    Exponents {
        score,
        ..Exponents::default()
    }
}

/// Rounded to 0.001T as in the review.
fn milli(work: u128) -> u128 {
    (work + T / 2000) / (T / 1000)
}

/// The pre-fix forward price on stored panels alone.
fn stored_forward(x: &Config, historical: u128) -> u128 {
    2 * x.worst_panel_work().unwrap() + POSITION_COST + historical.max(x.service_work().unwrap())
}

/// The pre-fix landing forward price, omitting 4A.
fn landing_without_tests(x: &Config, historical: u128) -> u128 {
    2 * price(x).panel + POSITION_COST + historical.max(x.service_work().unwrap())
}

fn trial_context(manifest: &Manifest) -> TrialContext {
    let anchor = nacre_store::Release::new(
        u32::from_le_bytes(*b"NCR\0"),
        0,
        [2; 32],
        nacre_store::Point {
            height: 0,
            model: manifest.model_hash(),
        },
    )
    .unwrap();
    TrialContext {
        anchor,
        rules: [3; 32],
        start: 1,
        trial: 0,
        first_inclusion: 2,
        last_inclusion: 2,
    }
}

/// The resulting layout of widening dense layer 0 at registration.
fn registered_layout(rules: &Rules, envelope: ScoreEnvelope, width: u32) -> Config {
    let manifest = Manifest::genesis(Profile::Nacre).unwrap();
    let declaration = Declaration {
        rebase: false,
        layout_version: 0,
        changes: vec![Change::Widen {
            layer: LayerRef::Main(0),
            new_intermediate: width,
        }],
        uses: Vec::new(),
    };
    let mut limits = rules.scaled_limits(Exponents::default());
    limits.score_budget = envelope.live;
    limits.historical_job_work = manifest.config().service_work().unwrap();
    declaration
        .growing_layout(&manifest, trial_context(&manifest), &limits)
        .unwrap()
        .expect("growing declaration")
}

fn forward_refused<T>(result: crate::node::Result<T>) -> bool {
    matches!(
        result,
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "forward capacity"
        )))
    )
}

#[test]
fn registration_refuses_dense_widening_to_221184() {
    let rules = rules();
    let genesis = dense(&[]);
    let anchor = delivery(&genesis);
    let v = anchor.service;
    let envelope = Window::registration_envelope(&rules, anchor, score(0), 0).unwrap();
    assert_eq!(envelope.live, 720 * T);
    let x = registered_layout(&rules, envelope, 221_184);
    assert_eq!(x, dense(&[(0, 221_184)]));
    // Stored panels alone fit, and the pre-fix landing sum did not.
    assert_eq!(milli(stored_forward(&x, v)), 695_084);
    assert_eq!(milli(landing_without_tests(&x, v)), 733_324);
    // The full forward price with 8A per panel and the 4A test reserve.
    assert_eq!(
        milli(price(&x).forward(v, x.service_work().unwrap()).unwrap()),
        742_884
    );
    assert!(forward_refused(regular::check_growing_prefix(
        &rules,
        envelope,
        &x,
        envelope.maxima(v)
    )));
}

#[test]
fn landing_refuses_dense_widening_to_212992() {
    let rules = rules();
    let parent = delivery(&dense(&[]));
    let v = parent.service;
    let unit = rules.order.capacity().score_unit;
    let landing = parent.envelope(unit, score(0), score(0), v, 0).unwrap();
    assert_eq!(landing.landing, 720 * T);
    let x = dense(&[(0, 212_992)]);
    assert_eq!(milli(stored_forward(&x, v)), 679_574);
    assert_eq!(milli(landing_without_tests(&x, v)), 716_937);
    assert_eq!(
        milli(price(&x).forward(v, x.service_work().unwrap()).unwrap()),
        726_278
    );
    assert!(forward_refused(regular::check_growing_prefix(
        &rules,
        landing,
        &x,
        landing.maxima(v)
    )));
    // keep(P) and the recovery boundary carry the parent's 4A too.
    let keep = parent.price().forward(v, 0).unwrap();
    assert_eq!(keep, 2 * parent.panel + 4 * parent.test + POSITION_COST + v);
    let base_at_boundary = keep + parent.panel;
    let terms = CapacityParameters {
        score_unit: base_at_boundary,
        ..rules.order.capacity()
    }
    .score_delivery_terms(score(0), parent)
    .unwrap();
    assert!(!terms.recovery);
    let terms = CapacityParameters {
        score_unit: base_at_boundary - 1,
        ..rules.order.capacity()
    }
    .score_delivery_terms(score(0), parent)
    .unwrap();
    assert!(terms.recovery);
}

#[test]
fn score_multiplier_two_allows_one_slot_at_dense_348160() {
    let rules = rules();
    let unit = rules.order.capacity().score_unit;
    let parent = delivery(&dense(&[(0, 348_160)]));
    assert_eq!(milli(parent.panel), 472_401);
    assert_eq!(milli(parent.price().reserve().unwrap()), 485_356);
    // 1440T over p alone gave two slots after subtracting one.
    assert_eq!(slot_limit(unit, 1, parent.panel, None), Ok(2));
    let envelope = parent
        .envelope(unit, score(1), score(1), parent.service, 0)
        .unwrap();
    assert_eq!(envelope.slots, 1);
}

#[test]
fn zero_bond_counts_the_uncovered_test_at_41_positions() {
    let rules = rules();
    let x = dense(&[(0, 139_264), (1, 1552)]);
    let test = price(&x).test;
    assert_eq!(milli(test), 1842);
    // Actual panels and 41 positions at 299.304T, as in the review.
    let panels = 299_304_000_000_000 - 41 * POSITION_COST;
    let regular = PanelWork::new(&[panels / 2, panels - panels / 2], 41).unwrap();
    let envelope = ScoreEnvelope {
        live: 720 * T,
        landing: 720 * T,
        slots: 1,
        standalone: 0,
    };
    let mut bill = BlockBill::new(envelope, regular, PanelWork::default()).unwrap();
    bill.charge_tests(test).unwrap();
    let work = bill.comparison_work(regular.total()).unwrap();
    // 299.304T + 1.842T, above UnbondedBudget.
    assert_eq!(milli(work), 301_146);
    let mode = |full_check_work| {
        score_mode(
            rules.terms.mining,
            ScoreShape {
                comparisons: 1,
                within_one_unit: true,
                full_check_work,
            },
            0,
            false,
            0,
            0,
        )
    };
    assert_eq!(mode(regular.total()), Ok(ScoreMode::FullCheck));
    assert!(mode(work).is_err());
}

#[test]
fn migration_to_dense_22528_is_refused_at_posting() {
    let old = Manifest::genesis(Profile::Nacre).unwrap();
    let candidate = Manifest::zero(dense(&[(0, 22_528)])).unwrap();
    let budget = BudgetLimits {
        positions: 32_768,
        bytes: 17_179_869_184,
    };
    let charge = ChargePlan::preflight_migration(&old, &candidate, budget)
        .unwrap()
        .charge();
    assert_eq!(charge.positions().unwrap(), 529);
    let preflight = MigrationPreflight {
        charge,
        one_unit: table().value(6, "UnbondedBudget").unwrap(),
        forward_room: 720 * T,
    };
    assert_eq!(preflight.one_unit, 300 * T);
    let (old, candidate) = (price(old.config()), price(candidate.config()));
    let worst = old.panel + candidate.panel;
    assert_eq!(milli(worst + 529 * POSITION_COST), 298_392);
    let posting = MigrationWork::posting_priced(old, candidate, 529).unwrap();
    assert_eq!(milli(posting.total().unwrap()), 302_640);
    assert!(matches!(
        preflight.check(posting),
        Err(Failure::Invalid("one-unit migration work"))
    ));
    // Measured with no uncovered test the same panels fit.
    let measured = MigrationWork::measured([old.panel, candidate.panel], candidate, 0, 529);
    assert!(preflight.check(measured.unwrap()).is_ok());
}

#[test]
fn post_decay_helper_passes_dense_22528() {
    let table = table();
    let genesis = SafetyPrice::of(&dense(&[]), 0).unwrap();
    let x = SafetyPrice::of(&dense(&[(0, 22_528)]), 0).unwrap();
    let maxima = Maxima::genesis(&genesis).unwrap();
    let forward = x
        .price()
        .unwrap()
        .forward(maxima.service, x.service)
        .unwrap();
    assert_eq!(milli(forward), 340_201);
    let minimal = 2 * x.panel + 4 * x.job + POSITION_COST;
    assert_eq!(milli(minimal), 322_276);
    assert!(minimal > table.value(6, "UnbondedBudget").unwrap());
    let manifest = Manifest::zero(dense(&[(0, 22_528)])).unwrap();
    let envelope = check_safety_after_decay(
        CapacityParameters::from_table(&table),
        table.value(6, "RevealBytes").unwrap(),
        &x,
        maxima,
        nacre_rules::capacity::shortest_editable_field(&manifest).unwrap(),
        table.value(4, "TextBytes").unwrap(),
    )
    .unwrap();
    assert_eq!(envelope.slots, 1);
    assert!(forward <= envelope.landing);
}

#[test]
fn registration_and_landing_price_a_candidate_identically() {
    let rules = rules();
    let unit = rules.order.capacity().score_unit;
    let parent = delivery(&dense(&[]));
    let v = parent.service;
    // A = P at registration, and a landing on the same parent with k(A)=k(P).
    let registration = Window::registration_envelope(&rules, parent, score(0), 0).unwrap();
    let landing = parent
        .envelope(unit, score(0), score(0).landing(score(0)), v, 0)
        .unwrap();
    assert_eq!(registration, landing);
    for width in [22_528, 139_264, 208_896, 212_992, 221_184] {
        let x = registered_layout(&rules, registration, width);
        assert_eq!(x, dense(&[(0, width as usize)]));
        let at_registration =
            regular::check_growing_prefix(&rules, registration, &x, registration.maxima(v));
        let at_landing = regular::check_growing_prefix(&rules, landing, &x, landing.maxima(v));
        assert_eq!(at_registration.is_ok(), at_landing.is_ok());
        // The rules' founding helper prices the same candidate identically.
        let founding = SafetyPrice::of(&x, 0).unwrap();
        let forward = price(&x).forward(v, x.service_work().unwrap()).unwrap();
        assert_eq!(founding.price().unwrap(), price(&x));
        assert_eq!(forward <= 720 * T, at_registration.is_ok(), "{width}");
    }
}

/// The review's three backed edits from the launch layout: widen dense 0 to
/// 1,275,488, release MTP slots 31 through 8, then widen dense 1 to 1,920.
fn three_prefixes() -> [Config; 3] {
    let first = dense(&[(0, 1_275_488)]);
    let mut second = first.clone();
    let FeedForward::Moe { slots, .. } = &mut second.mtp.feed_forward else {
        panic!("MoE MTP layer");
    };
    let allocated = slots.len();
    slots.retain(|slot| !(8..=31).contains(&slot.id));
    assert_eq!(allocated - slots.len(), 24);
    let mut third = second.clone();
    let FeedForward::Dense { width } = &mut third.layers[1].feed_forward else {
        panic!("dense layer");
    };
    *width = 1_920;
    [first, second, third]
}

fn service(config: &Config) -> u128 {
    config.service_work().unwrap()
}

#[test]
fn landing_retains_an_earlier_larger_service_maximum() {
    let rules = rules();
    let parent = delivery(&dense(&[]));
    let v = parent.service;
    let unit = rules.order.capacity().score_unit;
    // Score multiplier 4.
    let landing = parent.envelope(unit, score(2), score(2), v, 0).unwrap();
    assert_eq!(landing.landing, 2_880 * T);
    let [first, second, third] = three_prefixes();
    assert_eq!(
        milli(price(&first).forward(v, service(&first)).unwrap()),
        2_879_996
    );
    assert_eq!(milli(service(&first)), 112_522);
    assert_eq!(milli(service(&third)), 112_242);
    assert_eq!(
        milli(price(&third).forward(v, service(&third)).unwrap()),
        2_879_846
    );
    // Each prefix alone fits on the parent's maxima.
    for x in [&first, &second, &third] {
        regular::check_growing_prefix(&rules, landing, x, landing.maxima(v)).unwrap();
    }
    // Carried across the landing, the first prefix's larger service price
    // stays in V' and the third prefix no longer fits.
    let mut reached = landing.maxima(v);
    for x in [&first, &second] {
        reached = regular::check_growing_prefix(&rules, landing, x, reached).unwrap();
    }
    assert_eq!(reached.service, service(&first));
    assert_eq!(
        milli(price(&third).forward(reached.service, 0).unwrap()),
        2_880_126
    );
    assert!(forward_refused(regular::check_growing_prefix(
        &rules, landing, &third, reached
    )));
}

#[test]
fn snapshot_keeps_the_endpoint_that_reached_b() {
    use crate::node::capacity::maxima::Source;
    let [first, second, _] = three_prefixes();
    let genesis = Manifest::genesis(Profile::Nacre).unwrap();
    let parent = Source {
        height: 0,
        model: genesis.model_hash(),
        value: price(genesis.config()).single,
    };
    // Stop after the second edit: child 1 reaches B, the installed child is lower.
    let child = Manifest::zero(first).unwrap();
    let installed = Manifest::zero(second).unwrap();
    assert_eq!(milli(price(child.config()).single), 50_513);
    assert_eq!(milli(price(installed.config()).single), 50_203);
    let reached = crate::node::replay::standalone_source(parent, 7, [&child, &installed]).unwrap();
    assert_eq!(
        reached,
        Source {
            height: 7,
            model: child.model_hash(),
            value: price(child.config()).single,
        }
    );
    // The parent's source is a separate value: rolling back to the parent
    // snapshot restores it. A tie keeps the earlier source.
    assert_eq!(
        crate::node::replay::standalone_source(parent, 7, []).unwrap(),
        parent
    );
    assert_eq!(
        crate::node::replay::standalone_source(reached, 8, [&child]).unwrap(),
        reached
    );
}

#[test]
fn a_promised_bounty_does_not_reduce_the_landing_ceiling() {
    let rules = rules();
    let parent = delivery(&dense(&[]));
    let v = parent.service;
    let unit = rules.order.capacity().score_unit;
    // A 72T unrevealed bounty through landing, never executed.
    let promised = 72 * T;
    let landing = parent
        .envelope(unit, score(0), score(0), v, promised)
        .unwrap();
    assert_eq!((landing.live, landing.landing), (720 * T, 720 * T));
    let limits = regular::landing_limits(&rules, v, score(0), landing);
    assert_eq!(limits.score_budget, 720 * T);
    assert_eq!(limits.historical_job_work, v);
    let x = dense(&[(0, 208_896)]);
    // The pre-fix local cap refused even the stored calculation.
    assert_eq!(landing.live - promised, 648 * T);
    assert_eq!(milli(stored_forward(&x, v)), 671_819);
    // The full forward sum fits the unreduced ceiling.
    assert_eq!(milli(price(&x).forward(v, service(&x)).unwrap()), 717_975);
    regular::check_growing_prefix(&rules, landing, &x, landing.maxima(v)).unwrap();
}

#[test]
fn an_uncovered_child_test_counts_before_the_private_draw() {
    use crate::{
        ComparisonShape,
        node::{items::CheckPricing, policy1::sample::LocalCheck},
    };
    let rules = rules();
    // One backed policy 3 pair at dense 0 width 27,500,000 on both sides.
    let x = dense(&[(0, 27_500_000)]);
    let test = price(&x).test;
    let models = [
        Manifest::zero(x.clone()).unwrap(),
        Manifest::zero(x).unwrap(),
    ];
    let shape = ComparisonShape::safety_rows(1008, false, 1).unwrap();
    let mandatory = CheckPricing::new(&models, shape, &rules.order, 0).unwrap();
    assert_eq!(milli(mandatory.fixed + mandatory.reserved), 1_106_919);
    mandatory.admit(LocalCheck::NONE).unwrap();
    // The landing charges one uncovered child test, executed by every
    // validator, so it is mandatory check work before the draw.
    let envelope = ScoreEnvelope {
        live: 128 * 720 * T,
        landing: 128 * 720 * T,
        slots: 1,
        standalone: 0,
    };
    let mut bill = BlockBill::new(envelope, PanelWork::default(), PanelWork::default()).unwrap();
    bill.charge_tests(test).unwrap();
    assert_eq!(bill.statement().auxiliary_check_work, test);
    let with_test = CheckPricing::new(
        &models,
        shape,
        &rules.order,
        bill.statement().auxiliary_check_work,
    )
    .unwrap();
    assert_eq!(milli(with_test.fixed + with_test.reserved), 1_291_658);
    assert!(with_test.fixed + with_test.reserved > 1_120 * T);
    // Without an extra reservation the validator waits before drawing.
    assert!(matches!(
        with_test.admit(LocalCheck::NONE),
        Err(Failure::Pending)
    ));
    with_test
        .admit(LocalCheck(Some(with_test.fixed + with_test.reserved)))
        .unwrap();
}

#[test]
fn an_unaffordable_permanent_test_is_refused_before_it_runs() {
    let rules = rules();
    let x = dense(&[]);
    let test = price(&x).test;
    // The 41-position zero-bond comparison at 299.304T.
    let panels = 299_304_000_000_000 - 41 * POSITION_COST;
    let regular = PanelWork::new(&[panels / 2, panels - panels / 2], 41).unwrap();
    let envelope = ScoreEnvelope {
        live: 720 * T,
        landing: 720 * T,
        slots: 1,
        standalone: 0,
    };
    let bill = BlockBill::new(envelope, regular, PanelWork::default()).unwrap();
    let unbonded = rules.terms.mining.unbonded_budget;
    assert_eq!(unbonded, 300 * T);
    // The price and count are known before execution: one uncovered test
    // puts the zero-bond bill above UnbondedBudget.
    let known = bill.comparison_work(regular.total()).unwrap() + test;
    assert!(known > unbonded, "{}", milli(known));
    assert!(!bill.affords_tests(test, regular.total(), Some(unbonded)));
    assert!(bill.affords_tests(0, regular.total(), Some(unbonded)));
    // With backing only the regular and total budgets apply.
    assert!(bill.affords_tests(test, regular.total(), None));
    assert!(!bill.affords_tests(720 * T, regular.total(), None));
}
