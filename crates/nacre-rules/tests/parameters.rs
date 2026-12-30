use std::collections::BTreeMap;

use nacre_codec::{BoundedString, Decode, Encode, HashContext, VarU64, h};
use nacre_rules::{PARAMETER_DEFINITIONS, ParameterRow, ParameterTable};

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_rows(rows: &[ParameterRow]) -> Vec<u8> {
    let mut wire = vec![1, 0];
    VarU64(rows.len() as u64).encode(&mut wire);
    for row in rows {
        row.encode(&mut wire);
    }
    wire
}

#[test]
fn full_default_and_private_inventory_matches_independent_reference() {
    let table = ParameterTable::default();
    let expected = include_str!("fixtures/default-parameters.hex");
    let bytes = table.encode_to_vec();
    assert_eq!(bytes, hex(expected));
    assert_eq!(bytes.len(), 12_084);
    assert_eq!(&bytes[..4], &[1, 0, 0xb0, 1]);
    assert_eq!(
        table.hash().as_slice(),
        hex("33dd59090255bfe5347f25c37812912783b439712d70837ab92cfad835ed3b03")
    );
    assert_eq!(ParameterTable::decode_exact(&bytes).unwrap(), table);
    assert_eq!(PARAMETER_DEFINITIONS.len(), 176);
    assert_eq!(table.rows().len(), 176);

    let mut lines = expected.lines();
    assert_eq!(hex(lines.next().unwrap()), &bytes[..4]);
    let mut counts = BTreeMap::new();
    for row in table.rows() {
        assert_eq!(row.encode_to_vec(), hex(lines.next().unwrap()));
        *counts.entry(row.file).or_insert(0) += 1;
    }
    assert!(lines.next().is_none());
    assert_eq!(
        counts,
        BTreeMap::from([
            (4, 20),
            (5, 18),
            (6, 56),
            (7, 29),
            (8, 29),
            (9, 3),
            (10, 11),
            (14, 10)
        ])
    );

    let mut unordered = table.rows().to_vec();
    unordered.reverse();
    assert_eq!(ParameterTable::new(unordered).unwrap(), table);

    let private = ParameterTable::private_tiny();
    let expected_private = include_bytes!("fixtures/private-parameters.nbe");
    assert_eq!(private.encode_to_vec(), expected_private);
    assert_eq!(
        private.hash().as_slice(),
        hex("4127c1db83e2135c6b1744f766061f4a497fd09b4eaef9fc98107f8b17f03fe7")
    );
    assert_eq!(
        ParameterTable::decode_exact(expected_private).unwrap(),
        private
    );
    let changed = table
        .rows()
        .iter()
        .zip(private.rows())
        .filter(|(a, b)| a != b)
        .map(|(a, b)| {
            assert_eq!(
                (&a.low, &a.high, &a.name, &a.unit, a.file),
                (&b.low, &b.high, &b.name, &b.unit, b.file)
            );
            (b.name.as_str(), b.value)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        changed,
        BTreeMap::from([
            ("InitialWork", 8),
            ("WorkMin", 1),
            ("Segments", 4),
            ("Steps", 32),
            ("StampBits", 8),
            ("FreeBits", 1)
        ])
    );
    assert_eq!(table.value(8, "TxUnits"), Some(8_000_000));
    assert_eq!(table.value(8, "StakeDelayMax"), Some(52_560));
    assert_eq!(table.value(10, "lock_in_threshold"), Some(90));
    assert_eq!(table.value(14, "dispute_window"), Some(16));
    assert_eq!(table.value(5, "ZScore"), None);
}

#[test]
fn python_subtable_diagnostics_use_complete_nbe_order() {
    // These are reference diagnostics only. A partial table is rejected by
    // the network's complete ParameterTable decoder.
    let table = ParameterTable::default();
    for (file, length, digest) in [
        (
            4,
            1352,
            "e28b0cb9d31aa04a30a98727e750bceff2fcd0b5570a6b6baaafe5061cfe8ca6",
        ),
        (
            5,
            1300,
            "87fdb41378eec9ed0dd3d5d264f13ce942d713eed6588d165a35238693ab5fa6",
        ),
        (
            6,
            3771,
            "6ff4967f5b83321aa5b6fd8c6fe6075b4c6082f9425bac0fbba2b57fc0e3f906",
        ),
        (
            7,
            1954,
            "a7a577207d6acb7d2dc372e1d2b5bcc02aa95b142e6dd8ba024845b8ffa339f5",
        ),
        (
            8,
            2016,
            "48b275b8fb7218b288796eb7d62072cf708fce99cddacf0d0c9575f585bb36e0",
        ),
    ] {
        let rows: Vec<_> = table
            .rows()
            .iter()
            .filter(|row| row.file == file)
            .cloned()
            .collect();
        let wire = encode_rows(&rows);
        assert_eq!(wire.len(), length);
        assert_eq!(h(HashContext::Parameters, &wire).as_slice(), hex(digest));
        assert!(ParameterTable::decode_exact(&wire).is_err());
    }
    let partial = table
        .rows()
        .iter()
        .filter(|row| row.file < 8)
        .cloned()
        .collect::<Vec<_>>();
    let wire = encode_rows(&partial);
    assert_eq!(wire.len(), 8368);
    assert_eq!(&wire[..3], &[1, 0, 0x7b]);
    assert_eq!(
        h(HashContext::Parameters, &wire).as_slice(),
        hex("3c124195c8180783f3fc3bace3b93d84d48436350450199bb8840184d29c3b95")
    );
    assert!(ParameterTable::decode_exact(&wire).is_err());
}

#[test]
fn reject_wrong_inventory_and_noncanonical_wire() {
    let table = ParameterTable::default();
    let mut rows = table.rows().to_vec();
    rows.pop();
    assert!(ParameterTable::new(rows).is_err());

    let mut rows = table.rows().to_vec();
    // Duplicate an existing variable row with a different value while
    // retaining the required count and canonical sort.
    let mut duplicate = table.row(6, "Steps").unwrap().clone();
    duplicate.value -= 1;
    rows[0] = duplicate;
    rows.sort_by_cached_key(Encode::encode_to_vec);
    assert!(ParameterTable::new(rows.clone()).is_err());
    assert!(ParameterTable::decode_exact(&encode_rows(&rows)).is_err());

    for invalid in ["Floor", "foo", "A B", "", "Äxes"] {
        let mut rows = table.rows().to_vec();
        rows[0].name = BoundedString::new(invalid.to_owned()).unwrap();
        assert!(ParameterTable::new(rows).is_err());
    }
    let mut rows = table.rows().to_vec();
    rows[0].file = 0;
    assert!(ParameterTable::new(rows).is_err());
    let mut rows = table.rows().to_vec();
    rows[0].unit = BoundedString::new("bytes".to_owned()).unwrap();
    assert!(ParameterTable::new(rows).is_err());
    let mut rows = table.rows().to_vec();
    rows[0].high += 1;
    assert!(ParameterTable::new(rows).is_err());
    assert!(table.with_values(&[(8, "TxUnits", 8_000_001)]).is_err());
    assert!(table.with_values(&[(8, "StakeDelayMax", 52_561)]).is_err());
    assert!(table.with_values(&[(6, "Floor", 0)]).is_err());
    assert!(table.with_values(&[(6, "floor", 4295)]).is_err());
    assert!(
        table
            .with_values(&[(6, "Steps", 1), (6, "Steps", 2)])
            .is_err()
    );

    let mut rows = table.rows().to_vec();
    rows.swap(0, 1);
    assert!(ParameterTable::decode_exact(&encode_rows(&rows)).is_err());
    let mut wire = table.encode_to_vec();
    wire[0] = 2;
    assert!(ParameterTable::decode_exact(&wire).is_err());
    wire[0] = 1;
    wire[3] = 0x81;
    wire.insert(4, 0); // overlong 176
    assert!(ParameterTable::decode_exact(&wire).is_err());
    let mut wire = table.encode_to_vec();
    wire.push(0);
    assert!(ParameterTable::decode_exact(&wire).is_err());
    wire.truncate(wire.len() - 2);
    assert!(ParameterTable::decode_exact(&wire).is_err());
    assert!(ParameterTable::decode_exact(&[1, 0, 0x81, 0x40]).is_err()); // 8193 rows
}

#[test]
fn check_joint_constraints_and_atomic_overrides() {
    let table = ParameterTable::default();
    for changes in [
        &[(6, "InitialWork", 8)][..],
        &[
            (6, "InitialWork", 4_294_967_297),
            (6, "WorkMax", 4_294_967_296),
        ],
        &[(6, "Median", 10)],
        &[(6, "Version", 1)],
        &[(6, "BlockDrift", 14_399_999)],
        &[(6, "BlockMillis", 599_999)],
        &[(6, "WorkMemory", 10)],
        &[(6, "ImprovementBlocks", 7)],
        &[(6, "ImprovementBlocks", 19)],
        &[(6, "TrialBlocks", 7)],
        &[(6, "K", 13)],
        &[(6, "RegisterBlocks", 13)],
        &[(6, "RegisterBlocks", 1)],
        &[(4, "TextBytes", 3)],
        &[(5, "ExamDelay", 3)],
        &[(8, "ExamPosts", 5)],
        &[(8, "ExamPostBytes", 65_537)],
        &[(8, "ExamDeposit", 0)],
        &[(6, "Registrations", 1)],
        &[(6, "Winners", 2)],
        &[(6, "Floor", 17_181)],
        &[(6, "TargetMax", 17_179)],
        &[(6, "TrialBlocks", 77)],
        &[(6, "SampleNumerator", 33)],
        &[(6, "TrialBlocks", 90), (6, "Finality", 11)],
        &[(7, "Maturity", 6)],
        &[(6, "Finality", 12), (7, "Maturity", 12)],
        &[(6, "Retain", 99)],
        &[(6, "MessageLimit", 1_048_645)],
        &[(7, "BaseMin", 2)],
        &[(7, "BaseInitial", 2), (7, "BaseMax", 1)],
        &[(7, "FeeLimit", 16_777_215)],
        &[(7, "ReporterNumerator", 4)],
        &[(7, "ReporterDenominator", 2)],
        &[(7, "ScoreBond", 3)],
    ] {
        assert!(table.with_values(changes).is_err(), "{changes:?}");
        // Bypass the checked constructor to exercise the network decoder too.
        let mut rows = table.rows().to_vec();
        for &(file, name, value) in changes {
            let row = rows
                .iter_mut()
                .find(|row| row.file == file && row.name.as_str() == name)
                .unwrap();
            row.value = value;
        }
        rows.sort_by_cached_key(Encode::encode_to_vec);
        assert!(
            ParameterTable::decode_exact(&encode_rows(&rows)).is_err(),
            "{changes:?}"
        );
    }
    assert!(
        table
            .with_values(&[
                (6, "TrialBlocks", 77),
                (6, "Retain", 101),
                (7, "Maturity", 25)
            ])
            .is_ok()
    );
    let updated = table
        .with_values(&[
            (6, "SampleNumerator", 32),
            (6, "TrialBlocks", 76),
            (6, "MessageLimit", 1_048_646),
            (6, "Median", 31),
            (7, "ScoreBond", 4),
            (7, "BaseInitial", 5),
            (7, "BaseMin", 5),
            (7, "BaseMax", 5),
            (7, "FeeTarget", 1024),
            (7, "FeeLimit", 2048),
        ])
        .unwrap();
    assert_ne!(updated.hash(), table.hash());
    assert_eq!(
        ParameterTable::decode_exact(&updated.encode_to_vec()).unwrap(),
        updated
    );
    assert_eq!(table.value(7, "BaseInitial"), Some(1));
}

#[test]
fn retired_rows_are_unknown_even_as_overrides() {
    let table = ParameterTable::default();
    for (file, names) in [
        (5, &["ExamLife"][..]),
        (
            6,
            &[
                "TickHeaderBytes",
                "TickBodyBytes",
                "TickDrift",
                "TickMillis",
                "TickWindow",
                "TickWork",
                "TrialTicks",
                "RegisterTicks",
                "Notices",
                "Micros",
                "MicroBytes",
                "MicroTx",
                "Evidence",
            ],
        ),
        (7, &["CurrentTip", "TipDenominator", "LeaderBond"]),
        (8, &["MicroUnits"]),
    ] {
        for &name in names {
            assert!(table.row(file, name).is_none());
            assert!(table.with_values(&[(file, name, 1)]).is_err());
        }
    }
}

#[test]
fn tight_trial_and_minimum_improvement_fit() {
    let table = ParameterTable::default()
        .with_values(&[
            (6, "InitialWork", 65_536),
            (6, "K", 3),
            (6, "TrialBlocks", 9),
            (6, "RevealBytes", 16_384),
            (6, "AuthorityBytes", 8192),
            (6, "KeyBytes", 2048),
            (6, "SigBytes", 4096),
            (4, "TextBytes", 4),
        ])
        .unwrap();
    for segments in [1, 127, 128, 1024] {
        let changed = table.with_values(&[(6, "Segments", segments)]).unwrap();
        assert_eq!(
            ParameterTable::decode_exact(&changed.encode_to_vec()).unwrap(),
            changed
        );
    }
}

#[test]
fn prepared_and_active_profiles_match_the_python_wire() {
    let prepared = ParameterTable::default();
    let active = ParameterTable::active();
    assert!(!prepared.outcome_enabled());
    assert!(active.outcome_enabled());
    let wire = active.encode_to_vec();
    assert_eq!(wire, hex(include_str!("fixtures/active-parameters.hex")));
    assert_eq!(wire.len(), 12_084);
    assert_eq!(&wire[..4], &[1, 0, 0xb0, 1]);
    assert_eq!(
        active.hash().as_slice(),
        hex("4ad87ad255af24f9ef1bb55f8370c1ba345b7f4291f2df8a5ea7a89f23740cca")
    );
    assert_eq!(ParameterTable::decode_exact(&wire).unwrap(), active);
    assert_eq!(
        prepared
            .rows()
            .iter()
            .zip(active.rows())
            .filter(|(a, b)| a != b)
            .map(|(_, b)| (b.file, b.name.as_str(), b.value, b.low, b.high))
            .collect::<Vec<_>>(),
        [(5, "OutcomeEnabled", 1, 0, 1), (6, "Version", 7, 7, 7)],
    );
    let tiny_active = active
        .with_values(&[
            (6, "InitialWork", 8),
            (6, "WorkMin", 1),
            (6, "Segments", 4),
            (6, "Steps", 32),
            (6, "StampBits", 8),
            (6, "FreeBits", 1),
        ])
        .unwrap();
    assert_eq!(
        tiny_active.hash().as_slice(),
        hex("6a2041e864898f042a2bce058e609390cb236baebeda5caffb8eae53c19708d0")
    );
    assert!(prepared.with_values(&[(5, "OutcomeEnabled", 1)]).is_err());
    assert!(active.with_values(&[(5, "OutcomeEnabled", 0)]).is_err());
    assert!(active.with_values(&[(6, "SampleDenominator", 16)]).is_err());
}

#[test]
fn flag_version_and_sample_settings_are_joint_wire_constraints() {
    let prepared = ParameterTable::default();
    for version in 5..=8 {
        for flag in 0..=2 {
            let mut rows = prepared.rows().to_vec();
            for row in &mut rows {
                match (row.file, row.name.as_str()) {
                    (5, "OutcomeEnabled") => row.value = flag,
                    (6, "Version") => (row.value, row.low, row.high) = (version, version, version),
                    _ => {}
                }
            }
            assert_eq!(
                ParameterTable::decode_exact(&encode_rows(&rows)).is_ok(),
                matches!((version, flag), (6, 0) | (7, 1)),
                "version {version}, flag {flag}"
            );
        }
    }

    let active = ParameterTable::active();
    for (field, value) in [
        ("SampleNumerator", 1),
        ("SampleDenominator", 32),
        ("SampleMin", 1),
    ] {
        for candidate in [value - 1, value, value + 1] {
            let mut rows = active.rows().to_vec();
            rows.iter_mut()
                .find(|row| row.file == 6 && row.name.as_str() == field)
                .unwrap()
                .value = candidate;
            assert_eq!(
                ParameterTable::decode_exact(&encode_rows(&rows)).is_ok(),
                candidate == value,
                "{field}={candidate}"
            );
        }
    }
}

#[test]
fn first_enablement_keeps_all_unrelated_values() {
    let prepared = ParameterTable::default();
    let active = ParameterTable::active();
    for value in [65_535, 65_536, 65_537] {
        let next = active.with_values(&[(6, "HeaderBytes", value)]).unwrap();
        assert_eq!(
            prepared.check_outcome_enablement(&next).is_ok(),
            value == prepared.value(6, "HeaderBytes").unwrap()
        );
    }
    assert!(
        ParameterTable::private_tiny()
            .check_outcome_enablement(&active)
            .is_err()
    );
    assert!(active.check_outcome_enablement(&prepared).is_err());
    assert!(active.check_outcome_enablement(&active).is_err());
}

/// Every table shape the three selectors accept: legacy 160 rows, plain
/// 176 rows (prepared, active or tiny) and founding 193 rows (production or
/// tiny). AuthorVesting and the money rows exist only in the founding table,
/// so no plain or legacy table carries any of them.
#[test]
fn each_selector_takes_exactly_its_table_shapes() {
    use nacre_rules::{FOUNDING_ADDITIONS, MONEY_RANGES, SafetyMoney};
    let row = |file, name: &str, (value, low, high), unit: &str| ParameterRow {
        file,
        name: BoundedString::new(name.to_owned()).unwrap(),
        value,
        low,
        high,
        unit: BoundedString::new(unit.to_owned()).unwrap(),
    };
    let sorted = |mut rows: Vec<ParameterRow>| {
        rows.sort_by_cached_key(Encode::encode_to_vec);
        encode_rows(&rows)
    };
    let prepared = ParameterTable::default();
    let legacy_rows: Vec<_> = prepared
        .rows()
        .iter()
        .filter(|row| {
            !(row.file == 5 && row.name.as_str().starts_with("Outcome")
                || row.file == 4 && row.name.as_str().starts_with("Growth"))
        })
        .map(|current| {
            // Legacy bytes keep the periodic work row.
            if (current.file, current.name.as_str()) == (6, "WorkMemory") {
                row(6, "WorkWindow", (120, 32, 2016), "blocks")
            } else {
                current.clone()
            }
        })
        .collect();
    let founding = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let tiny_founding = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    let vesting = row(7, "AuthorVesting", (1, 0, 1), "flag");
    let with = |base: &[ParameterRow], extra: &[ParameterRow]| {
        sorted(base.iter().chain(extra).cloned().collect())
    };
    // The 07 money and vesting rows on the plain table at version 6.
    let money_rows: Vec<_> = MONEY_RANGES
        .iter()
        .map(|def| row(def.file, def.name, (def.value, def.low, def.high), def.unit))
        .chain([vesting.clone()])
        .chain(
            FOUNDING_ADDITIONS[2..5]
                .iter()
                .map(|def| row(def.file, def.name, (def.value, def.low, def.high), def.unit)),
        )
        .collect();
    let additions: Vec<_> = FOUNDING_ADDITIONS
        .iter()
        .map(|def| row(def.file, def.name, (def.value, def.low, def.high), def.unit))
        .collect();
    let founding_vesting = founding
        .rows()
        .iter()
        .find(|row| row.name.as_str() == "AuthorVesting")
        .unwrap()
        .clone();
    let without_vesting: Vec<_> = founding
        .rows()
        .iter()
        .filter(|row| row.name.as_str() != "AuthorVesting")
        .cloned()
        .collect();
    // (case, bytes, accepted by legacy, plain, founding, rows)
    let cases: Vec<(&str, Vec<u8>, [bool; 3], usize)> = vec![
        (
            "legacy",
            sorted(legacy_rows.clone()),
            [true, false, false],
            160,
        ),
        (
            "prepared",
            prepared.encode_to_vec(),
            [false, true, false],
            176,
        ),
        (
            "active",
            ParameterTable::active().encode_to_vec(),
            [false, true, false],
            176,
        ),
        (
            "tiny",
            ParameterTable::private_tiny().encode_to_vec(),
            [false, true, false],
            176,
        ),
        (
            "founding",
            founding.encode_to_vec(),
            [false, false, true],
            193,
        ),
        (
            "tiny founding",
            tiny_founding.encode_to_vec(),
            [false, false, true],
            193,
        ),
        (
            "plain with AuthorVesting",
            with(prepared.rows(), std::slice::from_ref(&vesting)),
            [false; 3],
            177,
        ),
        (
            "plain with fixed AuthorVesting",
            with(prepared.rows(), std::slice::from_ref(&founding_vesting)),
            [false; 3],
            177,
        ),
        (
            "active with AuthorVesting",
            with(
                ParameterTable::active().rows(),
                std::slice::from_ref(&vesting),
            ),
            [false; 3],
            177,
        ),
        (
            "tiny with AuthorVesting",
            with(
                ParameterTable::private_tiny().rows(),
                std::slice::from_ref(&vesting),
            ),
            [false; 3],
            177,
        ),
        (
            "legacy with AuthorVesting",
            with(&legacy_rows, std::slice::from_ref(&vesting)),
            [false; 3],
            161,
        ),
        (
            "plain with the money rows",
            with(prepared.rows(), &money_rows),
            [false; 3],
            186,
        ),
        (
            "plain with every founding row",
            with(prepared.rows(), &additions),
            [false; 3],
            193,
        ),
        (
            "founding without AuthorVesting",
            sorted(without_vesting.clone()),
            [false; 3],
            192,
        ),
        (
            "founding with ranged AuthorVesting",
            with(&without_vesting, std::slice::from_ref(&vesting)),
            [false; 3],
            193,
        ),
    ];
    for (case, bytes, accepted, rows) in cases {
        let decoded = [
            ParameterTable::decode_legacy(&bytes),
            ParameterTable::decode_exact(&bytes),
            ParameterTable::decode_founding(&bytes),
        ];
        assert_eq!(decoded.each_ref().map(Result::is_ok), accepted, "{case}");
        let count = VarU64::decode(&mut nacre_codec::Reader::new(&bytes[2..]))
            .unwrap()
            .0;
        assert_eq!(count, rows as u64, "{case}");
        for table in decoded.into_iter().flatten() {
            assert_eq!(table.encode_to_vec(), bytes, "{case}");
            assert_eq!(table.is_founding(), accepted[2], "{case}");
            assert_eq!(table.founding_terms().is_some(), accepted[2], "{case}");
        }
    }
    // The plain and legacy tables keep their exact sizes and prefixes.
    assert_eq!(sorted(legacy_rows).len(), 10_911);
    assert_eq!(prepared.encode_to_vec().len(), 12_084);
    assert_eq!(&founding.encode_to_vec()[..4], &[1, 0, 0xc1, 1]);
    assert!(
        PARAMETER_DEFINITIONS
            .iter()
            .all(|def| def.name != "AuthorVesting")
    );
    let terms = founding.founding_terms().unwrap();
    assert_eq!(
        terms.safety(),
        nacre_rewards::SafetyTerms::FOUNDING,
        "the settlement terms are read from the founding table"
    );
    // An outcome enablement still changes only its two rows.
    assert!(
        prepared
            .check_outcome_enablement(&ParameterTable::active())
            .is_ok()
    );
    assert!(founding.check_outcome_enablement(&founding).is_err());
}

/// The founding money and vesting rows take their names, values, ranges
/// and units from the one set of bounds the money code uses, as 16 states:
/// each money row is bound to one value with low = high = value.
#[test]
fn founding_rows_use_the_money_bounds() {
    use nacre_rules::{FOUNDING_ADDITIONS, MONEY_RANGES};
    let spec = [
        ("SafetyFundBps", "basis-points", 100, 100, 100),
        ("SafetyFinderBps", "basis-points", 2_500, 2_500, 2_500),
        ("FinderMinimum", "units", 1_000_000, 1_000_000, 1_000_000),
        ("RepairPayment", "units", 2_000_000, 2_000_000, 2_000_000),
        ("AuthorPledge", "units", 4_000_000, 4_000_000, 4_000_000),
        (
            "ReporterPrincipal",
            "units",
            1_000_000,
            1_000_000,
            1_000_000,
        ),
    ];
    for ((range, bound), (name, unit, value, low, high)) in MONEY_RANGES
        .iter()
        .zip(nacre_rewards::MONEY_BOUNDS)
        .zip(spec)
    {
        assert_eq!(
            (range.file, range.name, range.unit),
            (7, bound.name, bound.unit)
        );
        assert_eq!(
            (range.value, range.low, range.high),
            (bound.default, bound.low, bound.high)
        );
        assert_eq!(
            (range.name, range.unit, range.value, range.low, range.high),
            (name, unit, value, low, high)
        );
        let fixed = FOUNDING_ADDITIONS
            .iter()
            .find(|def| (def.file, def.name) == (7, name))
            .unwrap();
        assert_eq!(
            (fixed.value, fixed.low, fixed.high, fixed.unit),
            (value, value, value, unit)
        );
    }
    let fixed: Vec<_> = FOUNDING_ADDITIONS
        .iter()
        .filter(|def| !MONEY_RANGES.iter().any(|money| money.name == def.name))
        .map(|def| (def.file, def.name, def.value, def.low, def.high, def.unit))
        .collect();
    assert_eq!(
        fixed,
        [
            (6, "CoveragePage", 4, 4, 4, "entries"),
            (7, "AuthorVesting", 1, 1, 1, "flag"),
            (7, "ReviewBlocks", 2_016, 2_016, 2_016, "blocks"),
            (7, "VestStep", 4_383, 4_383, 4_383, "blocks"),
            (7, "VestSteps", 6, 6, 6, "entries"),
            (8, "SafetyCommits", 4, 4, 4, "transactions"),
            (8, "SafetyOpens", 1, 1, 1, "transactions"),
            (8, "SafetyLifetime", 32, 32, 32, "blocks"),
            (10, "UpgradeBootstrap", 52_560, 52_560, 52_560, "blocks"),
            (10, "UpgradeStreak", 3, 3, 3, "windows"),
            (14, "StableMax", 4_032, 4_032, 4_032, "blocks"),
        ]
    );
    let founding = ParameterTable::founding(nacre_rules::SafetyMoney::default()).unwrap();
    assert_eq!(
        founding.upgrade_terms(),
        nacre_rules::UpgradeTerms::FOUNDING
    );
    assert_eq!(
        ParameterTable::private_tiny().upgrade_terms(),
        nacre_rules::UpgradeTerms::default()
    );
    // The tiny founding profile serves test networks without either period.
    let tiny = ParameterTable::founding_tiny(nacre_rules::SafetyMoney::default()).unwrap();
    assert_eq!(tiny.upgrade_terms(), nacre_rules::UpgradeTerms::default());
    assert!(tiny.check_founding_profile(true).is_ok());
    assert!(tiny.check_founding_profile(false).is_err());
    assert!(founding.check_founding_profile(true).is_err());
    let decoded = ParameterTable::decode_founding(&tiny.encode_to_vec()).unwrap();
    assert_eq!(decoded, tiny);
    // Any other upgrade value is refused by the founding schema.
    let mut rows = founding.rows().to_vec();
    let streak = rows
        .iter_mut()
        .find(|row| row.name.as_str() == "UpgradeStreak")
        .unwrap();
    (streak.value, streak.low, streak.high) = (2, 2, 2);
    let mut odd = vec![1, 0];
    VarU64(rows.len() as u64).encode(&mut odd);
    for row in &rows {
        row.encode(&mut odd);
    }
    assert_eq!(
        ParameterTable::decode_founding(&odd),
        Err(nacre_codec::Error::InvalidValue("founding upgrade row"))
    );
    for (bound, name) in [
        (nacre_rewards::REVIEW_BLOCKS, "ReviewBlocks"),
        (nacre_rewards::VEST_STEP, "VestStep"),
        (nacre_rewards::VEST_STEP_COUNT, "VestSteps"),
    ] {
        let def = FOUNDING_ADDITIONS
            .iter()
            .find(|def| def.name == name)
            .unwrap();
        assert_eq!(
            (bound.name, bound.default, bound.low, bound.high, bound.unit),
            (def.name, def.value, def.low, def.high, def.unit)
        );
    }
}
