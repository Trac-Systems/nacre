#[path = "../src/analysis.rs"]
#[allow(dead_code, reason = "This test exercises the shared cost analysis")]
mod analysis;

use std::{io, mem::size_of};

use analysis::cost::{
    Checkpoint, ComputeRates, Currency, Cut, DevicePrice, DeviceTotals, HostPrice, Invoice, Meter,
    Observed, Outcome, Prices, Quantity, Receipt, Spend, Stage, Totals, layout, match_cut, rate,
    with_report,
};
use analysis::effect::Ratio;
use analysis::retention::Components;
use analysis::{Budget, Endpoint, Error, Resource};
use nacre_codec::Hash;

const SECOND: u128 = 1_000_000_000;
const HOUR: u128 = 3600 * SECOND;
const MONEY: Currency = Currency {
    id: [7; 32],
    quanta_per_unit: 100,
};
const A: Hash = [1; 32];
const B: Hash = [2; 32];
const DEVICES: [DevicePrice; 2] = [
    DevicePrice {
        class: A,
        device_hour: Some(3),
        host: HostPrice::Bundled,
    },
    DevicePrice {
        class: B,
        device_hour: Some(4),
        host: HostPrice::Separate(Some(2)),
    },
];
const PRICES: Prices<'_> = Prices {
    currency: MONEY,
    reference_gpu_hour: Some(3),
    cpu_core_hour: Some(1),
    devices: &DEVICES,
};
const EFFECTS: Components<Ratio> = Components {
    loss: signed(-9, 8),
    grade: signed(1, 2),
    combined: signed(-1, 1),
};
const STAGES: [Stage; 11] = [
    Stage::Contributor,
    Stage::Verification,
    Stage::Submission,
    Stage::Mining,
    Stage::Delay,
    Stage::Rebuild,
    Stage::Recovery,
    Stage::Preparation,
    Stage::Storage,
    Stage::Network,
    Stage::Audit,
];
const OUTCOMES: [Outcome; 6] = [
    Outcome::Completed,
    Outcome::Idle,
    Outcome::Failed,
    Outcome::Rejected,
    Outcome::Withheld,
    Outcome::Orphan,
];

#[test]
fn pilot_decision_attempted_cost() {
    reconcile_and_reprice();
    currency_and_meter_boundaries();
    undefined_rates_and_overflow();
    priced_cut_boundaries();
    ledger_allowances();
}

const fn signed(numerator: i128, denominator: u128) -> Ratio {
    Ratio {
        numerator,
        denominator,
    }
}

fn quantity(numerator: u128, denominator: u128) -> Quantity {
    Quantity {
        numerator,
        denominator,
    }
}

fn invoice(quanta: u128) -> Option<Invoice> {
    Some(Invoice {
        currency: MONEY,
        quanta,
    })
}

fn receipt(id: usize, stage: Stage, outcome: Outcome, meter: Meter) -> Receipt {
    let mut hash = [42; 32];
    hash[..size_of::<usize>()].copy_from_slice(&id.to_le_bytes());
    Receipt {
        id: hash,
        stage,
        outcome,
        meter,
        energy_millijoules: Some(0),
        chain_fees_base_units: 0,
    }
}

fn cpu(core_ns: u128) -> Meter {
    Meter::Cpu { core_ns }
}

fn device(class: Hash, assigned_device_ns: u128, host_core_ns: u128) -> Meter {
    Meter::Device {
        class,
        assigned_device_ns,
        host_core_ns,
    }
}

fn fixture() -> [Receipt; 16] {
    use Outcome::{Completed, Failed, Idle, Orphan, Rejected, Withheld};
    use Stage::{
        Audit, Contributor, Delay, Mining, Network, Preparation, Rebuild, Recovery, Storage,
        Submission, Verification,
    };
    let mut records = [
        receipt(1, Contributor, Completed, device(A, HOUR, 4 * HOUR)),
        receipt(2, Contributor, Idle, device(A, HOUR / 2, 0)),
        receipt(3, Contributor, Failed, cpu(HOUR / 2)),
        receipt(
            4,
            Contributor,
            Withheld,
            Meter::Provider {
                calls: 2,
                tokens: 17,
                device_ns: None,
                charge: invoice(1),
            },
        ),
        receipt(5, Verification, Rejected, device(B, HOUR / 4, HOUR / 2)),
        receipt(6, Verification, Completed, cpu(HOUR)),
        receipt(7, Submission, Orphan, cpu(HOUR)),
        receipt(8, Mining, Completed, cpu(2 * HOUR)),
        receipt(9, Delay, Idle, cpu(HOUR)),
        receipt(10, Rebuild, Completed, cpu(HOUR)),
        receipt(11, Recovery, Failed, cpu(2 * HOUR)),
        receipt(
            12,
            Preparation,
            Completed,
            Meter::Expense { charge: invoice(2) },
        ),
        receipt(
            13,
            Storage,
            Completed,
            Meter::Expense { charge: invoice(3) },
        ),
        receipt(
            14,
            Network,
            Completed,
            Meter::Expense { charge: invoice(4) },
        ),
        receipt(15, Audit, Completed, Meter::Expense { charge: invoice(5) }),
        receipt(16, Audit, Completed, device(B, HOUR / 4, 0)),
    ];
    records[0].energy_millijoules = Some(3_600_000_000);
    records[3].energy_millijoules = None;
    records[6].chain_fees_base_units = 70;
    records
}

#[derive(Debug, Eq, PartialEq)]
struct Snapshot {
    stages: [Totals; STAGES.len()],
    outcomes: [Totals; OUTCOMES.len()],
    all_in: Totals,
    experiment: Totals,
    devices: Vec<DeviceTotals>,
    contributor: Spend,
    compute: Spend,
    full: Spend,
    contributor_rates: ComputeRates,
    all_in_rates: ComputeRates,
}

fn ample() -> Budget {
    Budget::new(usize::MAX, usize::MAX, usize::MAX)
}

fn snapshot(
    prices: Prices<'_>,
    records: &[Receipt],
    budget: &mut Budget,
) -> Result<Snapshot, Error> {
    let mut records_iter = records.iter().copied();
    with_report(
        prices,
        records.len(),
        budget,
        || Ok(records_iter.next()),
        |report, _| {
            let contributor = report.stage(Stage::Contributor);
            let rates = report.rates(EFFECTS)?;
            Ok(Snapshot {
                stages: STAGES.map(|stage| report.stage(stage)),
                outcomes: OUTCOMES.map(|outcome| report.outcome(outcome)),
                all_in: report.all_in,
                experiment: report.experiment,
                devices: report.devices.to_vec(),
                contributor: report.spend(contributor),
                compute: report.spend(report.all_in),
                full: report.spend(report.experiment),
                contributor_rates: rates.contributor,
                all_in_rates: rates.all_in,
            })
        },
    )
}

fn reconcile_and_reprice() {
    let mut records = fixture();
    let result = snapshot(PRICES, &records, &mut ample()).unwrap();
    assert_eq!(
        result.stages.map(|stage| stage.cost.known),
        [6, 3, 1, 2, 1, 1, 2, 2, 3, 4, 6].map(|quanta| quanta * HOUR)
    );
    assert_eq!(
        result.outcomes.map(|outcome| outcome.cost.known),
        [44, 5, 5, 4, 2, 2].map(|half_quanta| half_quanta * HOUR / 2)
    );
    assert_eq!(
        result.outcomes.map(|outcome| outcome.receipts),
        [9, 2, 2, 1, 1, 1]
    );
    assert_eq!(result.all_in.receipts, 11);
    assert_eq!(result.experiment.receipts, 16);
    assert_eq!(result.contributor.quanta(), Some(quantity(6, 1)));
    assert_eq!(result.compute.quanta(), Some(quantity(16, 1)));
    assert_eq!(result.full.quanta(), Some(quantity(31, 1)));
    assert_eq!(result.full.currency, MONEY);
    assert_eq!(result.contributor_rates.equivalents, Some(quantity(2, 1)));
    assert_eq!(
        result.contributor_rates.rates,
        Some(Components {
            loss: signed(-9, 16),
            grade: signed(1, 4),
            combined: signed(-1, 2),
        })
    );
    assert_eq!(result.all_in_rates.equivalents, Some(quantity(16, 3)));
    assert_eq!(
        result.all_in_rates.rates,
        Some(Components {
            loss: signed(-27, 128),
            grade: signed(3, 32),
            combined: signed(-3, 16),
        })
    );
    assert_eq!(result.stages[0].cpu_core_hours(), quantity(9, 2));
    assert_eq!(result.all_in.cpu_core_hours(), quantity(13, 1));
    assert_eq!(result.all_in.known_energy_kwh(), quantity(1, 1));
    assert_eq!(result.experiment.energy_millijoules.missing, 1);
    assert_eq!(
        (result.all_in.provider_calls, result.all_in.provider_tokens),
        (2, 17)
    );
    assert_eq!(
        result.all_in.provider_device_ns,
        Observed {
            known: 0,
            missing: 1
        }
    );
    assert_eq!(result.all_in.chain_fees_base_units, 70);
    assert_eq!(result.all_in.provider_quanta.complete(), Some(1));
    assert_eq!(
        result.devices,
        [
            DeviceTotals {
                class: A,
                contributor_ns: 3 * HOUR / 2,
                all_in_ns: 3 * HOUR / 2,
                experiment_ns: 3 * HOUR / 2,
                idle_ns: HOUR / 2
            },
            DeviceTotals {
                class: B,
                contributor_ns: 0,
                all_in_ns: HOUR / 4,
                experiment_ns: HOUR / 2,
                idle_ns: 0
            },
        ]
    );
    assert_eq!(
        DeviceTotals::hours(result.devices[1].all_in_ns),
        quantity(1, 4)
    );

    records.reverse();
    assert_eq!(snapshot(PRICES, &records, &mut ample()).unwrap(), result);
    let alternative = Prices {
        reference_gpu_hour: Some(4),
        devices: &[
            DevicePrice {
                device_hour: Some(6),
                ..DEVICES[0]
            },
            DEVICES[1],
        ],
        ..PRICES
    };
    let sensitivity = snapshot(alternative, &records, &mut ample()).unwrap();
    assert_eq!(sensitivity.devices, result.devices);
    assert_eq!(sensitivity.all_in.cpu_core_ns, result.all_in.cpu_core_ns);
    assert_eq!(sensitivity.full.quanta(), Some(quantity(71, 2)));
    assert_eq!(
        sensitivity.contributor_rates.equivalents,
        Some(quantity(21, 8))
    );
    assert_eq!(sensitivity.all_in_rates.equivalents, Some(quantity(41, 8)));
    assert_eq!(
        sensitivity.contributor_rates.rates.unwrap().combined,
        signed(-8, 21)
    );
    assert_eq!(
        sensitivity.all_in_rates.rates.unwrap().combined,
        signed(-8, 41)
    );

    // Apply the same expense stages to a control arm with independently
    // identified meters and a smaller compute bill.
    for record in &mut records {
        record.id[31] = 77;
        if record.stage == Stage::Mining {
            record.meter = cpu(HOUR);
        }
    }
    let control = snapshot(PRICES, &records, &mut ample()).unwrap();
    assert_eq!(control.compute.quanta(), Some(quantity(15, 1)));
    assert_eq!(control.full.quanta(), Some(quantity(30, 1)));
    assert_eq!(control.stages[7..], result.stages[7..]);
}

fn currency_and_meter_boundaries() {
    let run = |prices: Prices<'_>, meter| {
        snapshot(
            prices,
            &[receipt(1, Stage::Contributor, Outcome::Completed, meter)],
            &mut ample(),
        )
    };
    for reference in [None, Some(0), Some(1)] {
        let result = run(
            Prices {
                reference_gpu_hour: reference,
                ..PRICES
            },
            cpu(1),
        );
        assert_eq!(result.is_ok(), reference == Some(1));
    }
    for price in [None, Some(0), Some(1)] {
        let result = run(
            Prices {
                cpu_core_hour: price,
                ..PRICES
            },
            cpu(HOUR),
        );
        assert_eq!(
            result.map(|snapshot| snapshot.compute.quanta()).ok(),
            price.map(|price| Some(quantity(price, 1)))
        );
        let devices = [
            DevicePrice {
                device_hour: price,
                ..DEVICES[0]
            },
            DEVICES[1],
        ];
        let result = run(
            Prices {
                devices: &devices,
                ..PRICES
            },
            device(A, HOUR, HOUR),
        );
        assert_eq!(
            result.map(|snapshot| snapshot.compute.quanta()).ok(),
            price.map(|price| Some(quantity(price, 1)))
        );
        let devices = [
            DEVICES[0],
            DevicePrice {
                host: HostPrice::Separate(price),
                ..DEVICES[1]
            },
        ];
        let result = run(
            Prices {
                devices: &devices,
                ..PRICES
            },
            device(B, 0, HOUR),
        );
        assert_eq!(
            result.map(|snapshot| snapshot.compute.quanta()).ok(),
            price.map(|price| Some(quantity(price, 1)))
        );
    }
    assert!(matches!(
        run(PRICES, device([3; 32], 0, 0)),
        Err(Error::Invalid("unpriced device class"))
    ));
    for devices in [[DEVICES[0], DEVICES[0]], [DEVICES[1], DEVICES[0]]] {
        assert!(matches!(
            run(
                Prices {
                    devices: &devices,
                    ..PRICES
                },
                cpu(0)
            ),
            Err(Error::Invalid("cost price class order"))
        ));
    }

    let provider = |currency, quanta| Meter::Provider {
        calls: 0,
        tokens: 0,
        device_ns: Some(0),
        charge: Some(Invoice { currency, quanta }),
    };
    for quantum in [99, 100, 101] {
        let result = run(
            PRICES,
            provider(
                Currency {
                    quanta_per_unit: quantum,
                    ..MONEY
                },
                1,
            ),
        );
        assert_eq!(result.is_ok(), quantum == 100);
    }
    assert!(matches!(
        run(
            PRICES,
            provider(
                Currency {
                    id: [8; 32],
                    ..MONEY
                },
                1
            )
        ),
        Err(Error::Invalid("cost invoice currency or quantum"))
    ));
    for currency in [
        Currency {
            id: [0; 32],
            ..MONEY
        },
        Currency {
            quanta_per_unit: 0,
            ..MONEY
        },
    ] {
        assert!(matches!(
            run(Prices { currency, ..PRICES }, cpu(0)),
            Err(Error::Invalid("cost currency or quantum"))
        ));
    }
    assert!(matches!(
        run(PRICES, Meter::Expense { charge: invoice(1) }),
        Err(Error::Invalid("expense in compute stage"))
    ));
    for quanta in [0, 1, 2] {
        let result = run(PRICES, provider(MONEY, quanta)).unwrap();
        assert_eq!(result.compute.quanta(), Some(quantity(quanta, 1)));
        assert_eq!(result.all_in.provider_device_ns.complete(), Some(0));
    }
    for seconds in [3599, 3600, 3601] {
        let point = run(PRICES, cpu(seconds * SECOND)).unwrap();
        assert_eq!(
            point.compute.quanta(),
            Some(if seconds == 3600 {
                quantity(1, 1)
            } else {
                quantity(seconds, 3600)
            })
        );
        assert_eq!(
            point.all_in.cpu_core_hours(),
            point.compute.quanta().unwrap()
        );
    }
    for (offset, even, odd) in [(-1, 0, 1), (0, 0, 2), (1, 1, 2)] {
        let half = (HOUR / 2).checked_add_signed(offset).unwrap();
        assert_eq!(
            run(PRICES, cpu(half))
                .unwrap()
                .compute
                .rounded_quanta()
                .unwrap(),
            Some(even)
        );
        assert_eq!(
            run(PRICES, cpu(HOUR + half))
                .unwrap()
                .compute
                .rounded_quanta()
                .unwrap(),
            Some(odd)
        );
    }
    let devices = DEVICES.map(|price| DevicePrice {
        device_hour: Some(1),
        ..price
    });
    let prices = Prices {
        devices: &devices,
        ..PRICES
    };
    let first = receipt(
        1,
        Stage::Contributor,
        Outcome::Completed,
        device(A, HOUR / 2, HOUR),
    );
    let second = receipt(
        2,
        Stage::Contributor,
        Outcome::Completed,
        device(B, HOUR / 2, 0),
    );
    for item in [first, second] {
        assert_eq!(
            snapshot(prices, &[item], &mut ample())
                .unwrap()
                .compute
                .rounded_quanta()
                .unwrap(),
            Some(0)
        );
    }
    let combined = snapshot(prices, &[first, second], &mut ample()).unwrap();
    assert_eq!(combined.compute.quanta(), Some(quantity(1, 1)));
    assert_eq!(combined.compute.rounded_quanta().unwrap(), Some(1));
    assert_eq!(combined.all_in.cpu_core_hours(), quantity(1, 1));
}

fn undefined_rates_and_overflow() {
    let mut records = fixture();
    let empty = snapshot(PRICES, &[], &mut ample()).unwrap();
    assert_eq!(empty.compute.quanta(), Some(quantity(0, 1)));
    assert_eq!(empty.all_in_rates.equivalents, Some(quantity(0, 1)));
    assert_eq!(empty.all_in_rates.rates, None);
    records[3].meter = Meter::Provider {
        calls: 2,
        tokens: 17,
        device_ns: None,
        charge: None,
    };
    let missing = snapshot(PRICES, &records, &mut ample()).unwrap();
    assert_eq!(
        missing.contributor_rates,
        ComputeRates {
            equivalents: None,
            rates: None
        }
    );
    assert_eq!(missing.all_in_rates, missing.contributor_rates);
    assert_eq!(
        missing.all_in.cost,
        Observed {
            known: 15 * HOUR,
            missing: 1
        }
    );
    assert_eq!(missing.all_in.chain_fees_base_units, 70);
    assert_eq!(
        missing.all_in.provider_quanta,
        Observed {
            known: 0,
            missing: 1
        }
    );

    records[3] = receipt(
        4,
        Stage::Audit,
        Outcome::Completed,
        Meter::Expense { charge: None },
    );
    let incomplete_audit = snapshot(PRICES, &records, &mut ample()).unwrap();
    assert_eq!(incomplete_audit.full.quanta(), None);
    assert_eq!(incomplete_audit.compute.quanta(), Some(quantity(15, 1)));

    let positive_spend = Spend::from_quanta(MONEY, Some(3)).unwrap();
    for numerator in [-1, 0, 1, i128::MIN, i128::MAX] {
        let effect = signed(numerator, 1);
        let rates = rate(
            positive_spend,
            3,
            Components {
                loss: effect,
                grade: effect,
                combined: effect,
            },
        )
        .unwrap();
        assert_eq!(rates.rates.unwrap().combined, effect);
    }
    for denominator in [0, 1, 2] {
        let result = rate(
            positive_spend,
            3,
            Components {
                loss: signed(1, denominator),
                ..EFFECTS
            },
        );
        assert_eq!(result.is_ok(), denominator != 0);
    }
    assert!(matches!(
        rate(positive_spend, 0, EFFECTS),
        Err(Error::Invalid("reference GPU-hour price"))
    ));
    let spend = Spend::from_quanta(MONEY, Some(1)).unwrap();
    assert!(matches!(
        rate(
            spend,
            2,
            Components {
                loss: signed(i128::MAX, 1),
                ..EFFECTS
            }
        ),
        Err(Error::Overflow)
    ));
    assert!(matches!(
        rate(
            Spend::from_quanta(MONEY, Some(2)).unwrap(),
            1,
            Components {
                loss: signed(1, u128::MAX),
                ..EFFECTS
            }
        ),
        Err(Error::Overflow)
    ));

    let limit = u128::MAX / HOUR;
    for quanta in [limit - 1, limit, limit + 1] {
        assert_eq!(
            Spend::from_quanta(MONEY, Some(quanta)).is_ok(),
            quanta <= limit
        );
    }
    let priced = Prices {
        cpu_core_hour: Some(2),
        ..PRICES
    };
    let cost_only = |prices, records: &[Receipt]| {
        let mut records_iter = records.iter().copied();
        with_report(
            prices,
            records.len(),
            &mut ample(),
            || Ok(records_iter.next()),
            |report, _| Ok(report.all_in.cost),
        )
    };
    let first = receipt(1, Stage::Contributor, Outcome::Completed, cpu(0));
    for ns in [u128::MAX / 2 - 1, u128::MAX / 2, u128::MAX / 2 + 1] {
        let input = Receipt {
            meter: cpu(ns),
            ..first
        };
        assert_eq!(cost_only(priced, &[input]).is_ok(), ns <= u128::MAX / 2);
    }
    let first = Receipt {
        meter: cpu(u128::MAX - 1),
        ..first
    };
    for ns in [0, 1, 2] {
        let second = receipt(2, Stage::Recovery, Outcome::Failed, cpu(ns));
        assert_eq!(cost_only(PRICES, &[first, second]).is_ok(), ns <= 1);
    }
}

fn priced_cut_boundaries() {
    let point = |ordinal, time, quanta| Checkpoint {
        ordinal,
        endpoint: Endpoint {
            checkpoint: [ordinal as u8; 32],
            model: [57; 32],
        },
        elapsed_ns: time,
        spend: Spend::from_quanta(MONEY, quanta).unwrap(),
    };
    let allowance = Spend::from_quanta(MONEY, Some(100)).unwrap();
    let cut =
        |points: &[Checkpoint], allowance, gap| match_cut(points, allowance, gap, &mut ample());
    let p = |quanta| point(1, 7, Some(quanta));
    for spend in [97, 98, 99, 100, 101] {
        let actual = cut(&[p(spend)], allowance, 200).unwrap();
        assert_eq!(
            actual,
            match spend {
                97 => Cut::BelowSpendFloor {
                    last: p(spend),
                    floor: p(98).spend
                },
                101 => Cut::NoEligibleCheckpoint,
                _ => Cut::Matched(p(spend)),
            }
        );
    }
    for (quanta, expected_match) in [(98, false), (100, true)] {
        assert_eq!(
            matches!(cut(&[p(quanta)], allowance, 0).unwrap(), Cut::Matched(_)),
            expected_match
        );
    }
    assert!(matches!(
        cut(&[p(98)], allowance, 199),
        Ok(Cut::BelowSpendFloor { .. })
    ));
    assert_eq!(cut(&[p(98)], allowance, 200).unwrap(), Cut::Matched(p(98)));
    assert!(matches!(
        cut(&[p(98)], allowance, 201),
        Err(Error::Invalid("cost cut tolerance"))
    ));

    let raw = |ns| {
        snapshot(
            PRICES,
            &[receipt(1, Stage::Contributor, Outcome::Completed, cpu(ns))],
            &mut ample(),
        )
        .unwrap()
        .compute
    };
    for boundary in [98, 100] {
        for offset in [-1, 0, 1] {
            let at = (boundary * HOUR).checked_add_signed(offset).unwrap();
            let checkpoint = Checkpoint {
                spend: raw(at),
                ..p(boundary)
            };
            assert_eq!(checkpoint.spend.rounded_quanta().unwrap(), Some(boundary));
            let result = cut(&[checkpoint], allowance, 200).unwrap();
            match (boundary, offset) {
                (98, -1) => assert!(matches!(result, Cut::BelowSpendFloor { .. })),
                (100, 1) => assert_eq!(result, Cut::NoEligibleCheckpoint),
                _ => assert_eq!(result, Cut::Matched(checkpoint)),
            }
        }
    }

    let first = p(98);
    let tied = point(2, 7, Some(98));
    let over = point(3, 10, Some(101));
    assert_eq!(cut(&[], allowance, 200).unwrap(), Cut::NoEligibleCheckpoint);
    assert_eq!(cut(&[first], allowance, 200).unwrap(), Cut::Matched(first));
    assert_eq!(
        cut(&[first, tied], allowance, 200).unwrap(),
        Cut::Matched(tied)
    );
    assert_eq!(
        cut(&[first, tied, over], allowance, 200).unwrap(),
        Cut::Matched(tied)
    );
    assert!(matches!(
        cut(&[tied, first], allowance, 200),
        Err(Error::Invalid("cost checkpoint order"))
    ));
    assert!(matches!(
        cut(&[first, first], allowance, 200),
        Err(Error::Invalid("cost checkpoint order"))
    ));
    assert!(matches!(
        cut(&[first, point(2, 6, Some(100))], allowance, 200),
        Err(Error::Invalid("cost checkpoint order"))
    ));
    assert!(matches!(
        cut(&[first, point(2, 8, Some(97))], allowance, 200),
        Err(Error::Invalid("inconsistent cumulative cost"))
    ));
    let missing = point(4, 11, None);
    assert_eq!(
        cut(&[first, missing], allowance, 200).unwrap(),
        Cut::MissingSpend
    );
    assert_eq!(
        cut(&[first, over, missing], allowance, 200).unwrap(),
        Cut::Matched(first)
    );
    assert_eq!(
        cut(&[first], missing.spend, 200).unwrap(),
        Cut::MissingSpend
    );
    let other = Checkpoint {
        spend: Spend::from_quanta(
            Currency {
                quanta_per_unit: 10,
                ..MONEY
            },
            Some(98),
        )
        .unwrap(),
        ..first
    };
    assert!(matches!(
        cut(&[other], allowance, 200),
        Err(Error::Invalid("cost cut currency or quantum"))
    ));
    assert_eq!(cut(&[p(0)], p(0).spend, 200).unwrap(), Cut::Matched(p(0)));
    assert_eq!(
        cut(&[p(1)], p(0).spend, 200).unwrap(),
        Cut::NoEligibleCheckpoint
    );

    let ledger = snapshot(PRICES, &fixture(), &mut ample()).unwrap();
    let checkpoints = [
        p(5),
        point(2, 8, Some(6)),
        point(3, 9, Some(16)),
        point(4, 10, Some(17)),
    ];
    for (spend, index) in [(ledger.contributor, 1), (ledger.compute, 2)] {
        assert_eq!(
            cut(&checkpoints, spend, 200).unwrap(),
            Cut::Matched(checkpoints[index])
        );
    }

    let points = [first, tied, over];
    let expected = cut(&points, allowance, 200).unwrap();
    for available in [2, 3, 4] {
        for resource in [Resource::Reader, Resource::Work] {
            let mut limits = [3, 0, 3];
            limits[resource as usize] = available;
            let mut budget = Budget::new(limits[0], limits[1], limits[2]);
            let result = match_cut(&points, allowance, 200, &mut budget);
            if available == 2 {
                assert!(matches!(result, Err(Error::Budget(actual)) if actual == resource));
            } else {
                assert_eq!(result.unwrap(), expected);
            }
        }
    }
}

fn ledger_allowances() {
    let records = fixture();
    let reads = records.len() + 1;
    let memory = records.len() * size_of::<Receipt>() + DEVICES.len() * size_of::<DeviceTotals>();
    // Two price checks, a 16-row sort at depth five plus traversal, 16
    // receipts, and four binary searches on the two classes.
    let work = 2 + 16 * 6 + 16 + 4 * 3;
    let mut measured = Budget::new(reads, memory, work);
    let expected = snapshot(PRICES, &records, &mut measured).unwrap();
    assert_eq!(measured.remaining(Resource::Reader), 0);
    assert_eq!(measured.remaining(Resource::Memory), memory);
    assert_eq!(measured.remaining(Resource::Work), 0);
    let resources = [Resource::Reader, Resource::Memory, Resource::Work];
    for resource in resources {
        for offset in [-1, 0, 1] {
            let mut capacity = [reads, memory, work];
            capacity[resource as usize] = capacity[resource as usize]
                .checked_add_signed(offset)
                .unwrap();
            let mut budget = Budget::new(capacity[0], capacity[1], capacity[2]);
            let result = snapshot(PRICES, &records, &mut budget);
            if offset < 0 {
                assert!(matches!(result, Err(Error::Budget(actual)) if actual == resource));
            } else {
                assert_eq!(result.unwrap(), expected);
            }
            assert_eq!(budget.remaining(Resource::Memory), capacity[1]);
        }
    }

    let mut budget = Budget::new(2 * reads, memory, 3 * work);
    for _ in 0..2 {
        assert_eq!(snapshot(PRICES, &records, &mut budget).unwrap(), expected);
    }
    assert!(matches!(
        snapshot(PRICES, &records, &mut budget),
        Err(Error::Budget(Resource::Reader))
    ));
    assert_eq!(budget.remaining(Resource::Memory), memory);
    assert_eq!(budget.remaining(Resource::Work), work - DEVICES.len());
    assert_eq!(
        snapshot(PRICES, &records, &mut Budget::new(reads, memory, work)).unwrap(),
        expected
    );

    let mut duplicate = records;
    duplicate[1] = duplicate[0];
    assert!(matches!(
        snapshot(PRICES, &duplicate, &mut ample()),
        Err(Error::Invalid("duplicate cost receipt"))
    ));
    duplicate[1] = records[1];
    duplicate[1].id = duplicate[0].id;
    assert!(matches!(
        snapshot(PRICES, &duplicate, &mut ample()),
        Err(Error::Invalid("duplicate cost receipt"))
    ));
    duplicate[1] = Receipt {
        id: duplicate[0].id,
        meter: cpu(HOUR),
        ..duplicate[1]
    };
    assert!(matches!(
        snapshot(PRICES, &duplicate, &mut ample()),
        Err(Error::Invalid("duplicate cost receipt"))
    ));
    duplicate[1].id = [0; 32];
    assert!(matches!(
        snapshot(PRICES, &duplicate, &mut ample()),
        Err(Error::Invalid("missing cost receipt identity"))
    ));

    for expected in [0, 1, 2] {
        let mut source = [records[0]].into_iter();
        let mut allowance = ample();
        let result = with_report(
            PRICES,
            expected,
            &mut allowance,
            || Ok(source.next()),
            |report, budget| {
                assert_eq!(report.experiment.receipts, 1);
                assert_eq!(
                    budget.remaining(Resource::Memory),
                    usize::MAX - layout(1, 2).unwrap()
                );
                Ok(())
            },
        );
        if expected == 1 {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(Error::Count { expected: n, actual: 1, .. }) if n == expected)
            );
        }
        assert_eq!(allowance.remaining(Resource::Memory), usize::MAX);
    }
    let mut allowance = ample();
    let result = with_report(
        PRICES,
        1,
        &mut allowance,
        || Err(io::Error::other("meter read")),
        |_, _| Ok(()),
    );
    assert!(matches!(result, Err(Error::Reader(error)) if error.to_string() == "meter read"));
    assert_eq!(allowance.remaining(Resource::Reader), usize::MAX - 1);
    assert_eq!(allowance.remaining(Resource::Memory), usize::MAX);
    let mut source = records.into_iter();
    let result = with_report(
        PRICES,
        records.len(),
        &mut allowance,
        || Ok(source.next()),
        |_, _| Err::<(), _>(Error::Invalid("consumer")),
    );
    assert!(matches!(result, Err(Error::Invalid("consumer"))));
    assert_eq!(allowance.remaining(Resource::Memory), usize::MAX);

    for (width, is_receipt) in [
        (size_of::<Receipt>(), true),
        (size_of::<DeviceTotals>(), false),
    ] {
        let limit = isize::MAX as usize / width;
        for count in [limit - 1, limit, limit + 1] {
            let result = if is_receipt {
                layout(count, 0)
            } else {
                layout(0, count)
            };
            assert_eq!(result.is_ok(), count <= limit);
        }
    }
    assert!(matches!(layout(usize::MAX, 0), Err(Error::Overflow)));
    let larger: Vec<_> = (1..=513)
        .map(|id| {
            receipt(
                id,
                Stage::Contributor,
                Outcome::Failed,
                device(A, SECOND, 0),
            )
        })
        .collect();
    let mut small = Budget::new(reads, memory, work);
    assert!(matches!(
        snapshot(PRICES, &larger, &mut small),
        Err(Error::Budget(Resource::Memory))
    ));
    assert_eq!(small.remaining(Resource::Reader), reads);
    let mut larger_budget = Budget::new(514, layout(513, 2).unwrap(), 2 + 513 * (11 + 1 + 3));
    let report = snapshot(PRICES, &larger, &mut larger_budget).unwrap();
    assert_eq!(report.all_in.receipts, 513);
    assert_eq!(report.devices[0].all_in_ns, 513 * SECOND);
    assert_eq!(report.compute.quanta(), Some(quantity(171, 400)));
}
