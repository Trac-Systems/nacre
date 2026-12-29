//! A policy-1 sample reload checks its quotas without allocating.

use super::super::input_allocations::measure_heap;
use crate::node::policy1::journal::{Choices, PairChoice, SampleShape};
use crate::{BlockVersion, ComparisonShape};
use nacre_rules::outcome::{Plan, Registry, SampleRate};

fn all_enabled() -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    Registry::new(families).unwrap()
}

/// The first `quota` positions of every stratum, in order.
fn leading(shape: &SampleShape) -> Vec<u64> {
    shape
        .strata()
        .iter()
        .flat_map(|stratum| stratum.first..stratum.first + stratum.quota)
        .collect()
}

/// A reload checks each stratum's quota with one running
/// counter, so the q=1 scale-1 check allocates nothing beyond the admitted
/// raw record and decoded choices. A quota mismatch is reported only after
/// the whole scan passed its structural checks.
#[test]
fn sample_reload_quota_check_allocates_nothing() {
    // r=1 with all 32 families: R = 2104 rows and 82 positions (06:1161).
    let registry = all_enabled();
    let schedule = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let items = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    let shape = SampleShape::new(items, Some(&schedule), SampleRate::POLICY_1, 1).unwrap();
    assert_eq!(shape.rows_per_comparison(), 2104);
    assert_eq!((shape.positions(), shape.strata().len()), (82, 4 + 32));
    let check = |positions: &[u64]| {
        shape.check(&Choices::new(vec![PairChoice {
            pair: 0,
            positions: positions.to_vec(),
        }]))
    };
    let positions = leading(&shape);
    let choices = Choices::new(vec![PairChoice {
        pair: 0,
        positions: positions.clone(),
    }]);
    let (checked, usage) = measure_heap(|| shape.check(&choices));
    assert_eq!(checked, Ok(()));
    assert_eq!(
        usage.peak, 0,
        "quota validation allocated {} bytes",
        usage.peak
    );

    // Move the choice of the second band into the first band: order and
    // total stay valid, two quotas do not. Both bands are inner strata, so
    // the mismatch is seen at a boundary before the scan ends.
    let strata = shape.strata();
    let band = strata[4];
    assert_eq!(band.quota, 1);
    assert!(band.first + 1 < strata[5].first);
    let j = positions
        .iter()
        .position(|&p| p == strata[5].first)
        .unwrap();
    let mut moved = positions.clone();
    moved[j] = band.first + 1;
    assert_eq!(moved[j - 1], band.first);
    assert_eq!(check(&moved), Err("sample band count"));
    // A later structural fault still wins over the earlier quota mismatch.
    let last = moved.len() - 1;
    for (value, error) in [
        (2104, "sample position"),
        (moved[last - 1], "duplicate sample position"),
        (moved[last - 1] - 1, "sample position order"),
    ] {
        let mut faulty = moved.clone();
        faulty[last] = value;
        assert_eq!(check(&faulty), Err(error), "last position {value}");
    }
    // A missing trailing stratum is a quota mismatch too.
    let mut short = positions.clone();
    short[last] = short[last - 1] + 1;
    assert!(short[last] < strata[strata.len() - 1].first);
    assert_eq!(check(&short), Err("sample band count"));
}
