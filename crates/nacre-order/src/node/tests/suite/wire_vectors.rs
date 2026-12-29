//! Wire conformance through the node's readers.
use super::*;
use crate::{
    HEADER_PREFIX_BYTES,
    node::body::{BodyBounds, PackageStream},
    proofs::Settlement,
};
use nacre_codec::{
    ListProof,
    exam::{DrawReceipt, QUOTAS},
    merkle_root, merkle_root_iter,
};
use nacre_rules::{
    PoolCommitments,
    capacity::WireLimits,
    outcome::{Family, FamilyClass, OutcomeDraw, Plan, Registry},
    trials::RevealCore,
};

const F: u64 = 1 << 32;
const PART: usize = 1_048_576;
const STORED: u64 = 1544;
const SEED: Hash = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const VECTORS: &str =
    include_str!("../../../../../../reference/traces-node/wire/reader-vectors.txt");

fn bytes(name: &str) -> Vec<u8> {
    let raw = VECTORS
        .lines()
        .find_map(|line| {
            let (key, hex) = line.split_once(' ').unwrap();
            (key == name).then_some(hex)
        })
        .unwrap_or_else(|| panic!("missing vector {name}"));
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

fn pin(value: u64) -> Hash {
    let mut raw = [0; 32];
    raw[..8].copy_from_slice(&value.to_le_bytes());
    raw
}

fn count(value: u64) -> Vec<u8> {
    let width = ((64 - value.leading_zeros()).max(1)).div_ceil(7);
    (0..width)
        .map(|i| ((value >> (7 * i)) as u8 & 127) | (u8::from(i + 1 < width) << 7))
        .collect()
}

fn rules() -> Rules {
    Rules::new(&ParameterTable::private_tiny()).unwrap()
}

fn header6() -> BlockHeader {
    BlockHeader::decode_exact(&bytes("header6")).unwrap()
}

fn legacy_row(position: u16, kind: u8, ordinal: u32) -> Vec<u8> {
    let mut raw = 0u64.to_le_bytes().to_vec();
    raw.extend(position.to_le_bytes());
    raw.push(kind);
    raw.extend(ordinal.to_le_bytes());
    let checks = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        raw.extend(0u64.to_le_bytes());
        raw.push(checks);
        raw.extend(std::iter::repeat_n(0, usize::from(checks) * 8));
    }
    if kind >= 17 {
        for _ in 0..2 {
            raw.extend([1, 0, 0, 0, 0]);
        }
    }
    raw
}

fn registry(size: u64, enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        (0..size)
            .map(|id| Family {
                id,
                generator: 1,
                class: if id == 3 {
                    FamilyClass::Retrieval
                } else {
                    FamilyClass::Short
                },
                enabled: enabled(id),
            })
            .collect(),
    )
    .unwrap()
}

fn extension(registry: &Registry) -> Vec<u8> {
    let mut raw = vec![2, 0, 1, 0, 2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 64, 0, 126, 0];
    raw.extend(count(registry.families().len() as u64));
    for f in registry.families() {
        raw.extend(f.id.to_le_bytes());
        raw.extend(f.generator.to_le_bytes());
        raw.extend([u8::from(f.id == 3), u8::from(f.enabled)]);
    }
    raw
}

#[test]
fn parameter_table_pins_and_counts() {
    let prepared = ParameterTable::default();
    let tiny = ParameterTable::private_tiny();
    let active = ParameterTable::active();
    let settings = [
        "InitialWork",
        "WorkMin",
        "Segments",
        "Steps",
        "StampBits",
        "FreeBits",
    ];
    let overrides = settings.map(|name| (6, name, tiny.value(6, name).unwrap()));
    let active_tiny = active.with_values(&overrides).unwrap();
    for (name, table) in [
        ("prepared_default", &prepared),
        ("prepared_tiny", &tiny),
        ("active_default", &active),
        ("active_tiny", &active_tiny),
    ] {
        let raw = table.encode_to_vec();
        assert_eq!(&raw[..4], &[1, 0, 174, 1], "{name}");
        assert_eq!(raw.len(), 11_934, "{name}");
        assert_eq!(table.hash().as_slice(), bytes(name), "{name}");
        assert_eq!(ParameterTable::decode_exact(&raw).unwrap(), *table);
        for entries in [173, 175] {
            let mut changed = raw.clone();
            changed[2] = entries;
            assert!(ParameterTable::decode_exact(&changed).is_err());
        }
    }
    for (old, next) in [(&prepared, &active), (&tiny, &active_tiny)] {
        old.check_outcome_enablement(next).unwrap();
    }
}

#[test]
fn roster_extensions_at_leb_edges_and_pool_maximum() {
    let suites = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");
    let prefix = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
    for entries in [
        32, 126, 127, 128, 129, 16382, 16383, 16384, 16385, 87353, 87354,
    ] {
        let roster = registry(entries, |_| true);
        let expected = extension(&roster);
        assert_eq!(roster.encode_extension().unwrap(), expected);
        assert_eq!(
            Registry::decode_extension(&expected, &roster).unwrap(),
            roster
        );
        if entries == 32 {
            assert_eq!(expected.len(), 403);
        }
        let plan = Plan::new(&roster, 8192, vec![0; entries as usize]).unwrap();
        assert_eq!(
            plan.encode_to_vec().len(),
            6 + count(entries).len() + entries as usize
        );
        let schedule = plan.schedule(&roster).unwrap();
        assert_eq!(schedule.rows(), STORED + (16 * entries + 48) * 8192);
        if entries == 87354 {
            assert_eq!(112780 + Plan::wire_bytes(&roster), 200143);
            assert_eq!(schedule.rows(), 11_450_058_248);
            let final_job = schedule.job(SEED, schedule.rows() - 1).unwrap();
            assert_eq!((final_job.family, final_job.ordinal), (87353, 131071));
        }
    }
    // A fully framed 304-byte synthetic prefix leaves the exact count bound.
    assert_eq!(prefix.len(), 304);
    let mut raw = prefix.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    let roster = registry(87354, |_| true);
    raw.extend(extension(&roster));
    assert_eq!(raw.len(), 1_048_573);
    assert!(PoolCommitments::from_policy1_raw(&raw, suites, &roster).is_ok());
    raw.extend([0; 3]);
    assert!(PoolCommitments::from_policy1_raw(&raw, suites, &roster).is_err());
    raw.push(0);
    assert!(PoolCommitments::from_policy1_raw(&raw, suites, &roster).is_err());
    assert!(
        Registry::new(
            (0..87355)
                .map(|id| Family {
                    id,
                    generator: 1,
                    class: FamilyClass::Short,
                    enabled: true,
                })
                .collect()
        )
        .is_err()
    );

    let roster = registry(32, |id| id != 3);
    let expected = extension(&roster);
    for f in roster.families() {
        assert_eq!(
            roster.weight(f.id).unwrap(),
            if f.enabled { (1, 496) } else { (0, 1) }
        );
        let start = 19 + f.id as usize * 12;
        for offset in [0, 8, 10, 11] {
            let mut changed = expected.clone();
            changed[start + offset] ^= 1;
            assert!(Registry::decode_extension(&changed, &roster).is_err());
        }
    }
    for offset in [0, 2, 4, 6, 8, 10, 12, 14, 16, 18] {
        let mut changed = expected.clone();
        changed[offset] ^= 1;
        assert!(Registry::decode_extension(&changed, &roster).is_err());
    }
}

#[test]
fn draw_receipts_and_frozen_band_boundaries() {
    let roster = registry(32, |_| true);
    let mut stored = vec![0x88, 0x0c];
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let id = (kind as u64) << 32 | u64::from(i);
            stored.push(kind as u8);
            stored.extend(i.to_le_bytes());
            stored.extend(pin(id));
            stored.extend(pin(id + 1));
            stored.extend([0; 4]);
        }
    }
    let base_prefix = [SEED, pin(3)].concat();
    let raw = [&[1, 0][..], &base_prefix, &stored].concat();
    let base = DrawReceipt::decode_exact(&raw).unwrap();
    assert_eq!(base.encode_to_vec(), raw);
    let mut preceding_draw = None;
    for (scale, rows, score_bytes) in [
        (0u32, 1544, 15756),
        (1, 2104, 20796),
        (2, 2664, 25836),
        (8192, 4589064, 41303438),
    ] {
        let explicit_plan = [&[2, 0][..], &scale.to_le_bytes(), &[32], &[0; 32]].concat();
        let raw = [&[2, 0][..], &base_prefix, &explicit_plan, &stored].concat();
        let active = OutcomeDraw::decode_exact(&raw, &roster).unwrap();
        assert_eq!(raw.len(), 112819);
        assert_eq!(active.encode_to_vec(), raw);
        assert_eq!(active.plan.encode_to_vec(), explicit_plan);
        active
            .verify(&base, &Plan::new(&roster, scale, vec![0; 32]).unwrap())
            .unwrap();
        let schedule = active.plan.schedule(&roster).unwrap();
        assert_eq!(
            (schedule.rows(), schedule.score_bytes()),
            (rows, score_bytes)
        );
        assert!(schedule.job(SEED, 1543).is_err());
        assert_eq!(schedule.job(SEED, 1544).is_ok(), scale != 0);
        assert!(schedule.job(SEED, rows).is_err());
        assert_ne!(preceding_draw, Some(active.hash()));
        preceding_draw = Some(active.hash());

        for offset in [0, 66, 105, 107, 108] {
            let mut altered = raw.clone();
            altered[offset] ^= 1;
            assert!(
                OutcomeDraw::decode_exact(&altered, &roster).is_err(),
                "offset {offset}"
            );
        }
        for offset in [2, 34] {
            let mut altered = raw.clone();
            altered[offset] ^= 1;
            let rebound = OutcomeDraw::decode_exact(&altered, &roster).unwrap();
            assert_eq!(rebound.hash(), h(HashContext::ExamItems, &altered));
            assert_ne!(rebound.hash(), active.hash());
            assert!(rebound.verify(&base, &active.plan).is_err());
        }
    }
    let one = registry(32, |id| id == 0);
    let mut levels = vec![0; 32];
    levels[3] = 7;
    let held = Plan::new(&one, 1, levels.clone())
        .unwrap()
        .schedule(&one)
        .unwrap();
    assert_eq!(held.rows(), 1560);
    assert_eq!(held.bands().len(), 1);
    assert!(Plan::new(&roster, 1, levels.clone()).is_err());
    assert!(Plan::new(&registry(32, |_| false), 1, vec![0; 32]).is_err());
    assert_eq!(
        Plan::new(&roster, 0, levels.clone()).unwrap().levels(),
        levels
    );
    levels[0] = 2;
    let mixed = Plan::new(&roster, 2, levels)
        .unwrap()
        .schedule(&roster)
        .unwrap();
    let spans: Vec<_> = mixed
        .bands()
        .iter()
        .take(6)
        .map(|band| (band.family().id, band.level(), band.first(), band.quota()))
        .collect();
    assert_eq!(
        spans,
        [
            (0, 0, 1544, 16),
            (0, 2, 1560, 16),
            (1, 0, 1576, 32),
            (2, 0, 1608, 32),
            (3, 0, 1640, 64),
            (3, 7, 1704, 64),
        ]
    );
}

#[test]
fn generated_coordinates_and_words_match_independent_recipe() {
    let roster = registry(32, |_| true);
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = 0;
    for seed in [[0; 32], [255; 32], SEED] {
        for level in 0..=7 {
            let scale = if level == 0 { 1 } else { 2 };
            let schedule = Plan::new(&roster, scale, vec![level; 32])
                .unwrap()
                .schedule(&roster)
                .unwrap();
            assert_eq!(
                schedule.rows() - STORED,
                if level == 0 { 560 } else { 1120 }
            );
            let mut first = STORED;
            let mut expected = Vec::new();
            let levels = [0, level];
            let bands = &levels[..if level == 0 { 1 } else { 2 }];
            for id in 0..32u64 {
                let quota = if id == 3 { 64u32 } else { 16 };
                for &e in bands {
                    expected.push((id, e, first, quota));
                    first += u64::from(quota);
                }
            }
            for (id, e, first, quota) in expected.into_iter().rev() {
                let end = schedule.job(seed, first + u64::from(quota) - 1).unwrap();
                assert_eq!(end.ordinal, quota - 1);
                for i in 0..quota {
                    let key = schedule.job(seed, first + u64::from(i)).unwrap();
                    assert_eq!(
                        (key.generator, key.seed, key.family, key.level, key.ordinal),
                        (1, seed, id, e, i)
                    );
                    let stream = (i % 5) as u8;
                    let raw = [
                        &[1, 0][..],
                        &seed,
                        &id.to_le_bytes(),
                        &[e],
                        &i.to_le_bytes(),
                        &[stream],
                        &[0; 4],
                    ]
                    .concat();
                    let word = h(HashContext::ExamGenerate, &raw);
                    assert_eq!(key.word(stream, 0).unwrap(), word);
                    assert_eq!(
                        key.pick(stream, 0, 1 << 32).unwrap(),
                        u32::from_le_bytes(word[4..8].try_into().unwrap())
                    );
                    seen.insert((id, e));
                    checked += 1;
                }
            }
        }
    }
    assert_eq!((checked, seen.len()), (25200, 256));
}

#[test]
fn raw_header_prefix_body_and_legacy_version_gates() {
    let rules = rules();
    let limits = rules.order.capacity().wire_limits(Exponents::default(), []);
    let starts = BTreeMap::new();
    let good = bytes("empty6");
    let header = header6();
    assert_eq!(HEADER_PREFIX_BYTES, 574);
    assert_eq!(header.encoded_len(), 591);
    assert_eq!(header.encode_to_vec(), bytes("header6"));
    assert_eq!(header.id(), h(HashContext::BlockHeader, &bytes("header6")));
    assert_eq!(
        Body::read(&good, &header, &rules, &starts, limits, 0)
            .unwrap()
            .items
            .len(),
        0
    );

    let active = bytes("header7");
    assert_eq!(&active[..2], &[7, 0]);
    assert_eq!(active.len(), 591);
    assert_eq!(
        BlockHeader::decode_with(&active, &rules.order),
        Err(Error::UnsupportedVersion {
            expected: 6,
            actual: 7
        })
    );
    let mut cross_column = header.clone();
    let other_body = bytes("empty7");
    cross_column.body_id = h(HashContext::BlockBody, &other_body);
    cross_column.part_root = h(HashContext::MerkleLeaf, &other_body);
    assert!(matches!(
        Body::read(&other_body, &cross_column, &rules, &starts, limits, 0),
        Err(Failure::Encoding(Error::UnsupportedVersion {
            expected: 6,
            actual: 7
        }))
    ));
    assert!(matches!(
        Body::read(&other_body, &header, &rules, &starts, limits, 0),
        Err(Failure::Pending)
    ));
    assert!(Body::read(&good, &header, &rules, &starts, limits, 0).is_ok());

    let mut backed = bytes("header6");
    backed[558] = 1;
    backed[574] = 1;
    backed[422..430].copy_from_slice(&STORED.to_le_bytes());
    backed.splice(575..575, [0; 3406]);
    assert_eq!(backed.len(), 3997);
    let parsed = BlockHeader::decode_with(&backed, &rules.order).unwrap();
    assert_eq!(parsed.encode_to_vec(), backed);
    assert_eq!(parsed.bond, 1);
    assert_eq!(parsed.item_count, STORED);
    for length in [3996, 3998] {
        let mut wrong = backed.clone();
        wrong.resize(length, 0);
        assert!(BlockHeader::decode_with(&wrong, &rules.order).is_err());
    }
    backed[607] = 1;
    assert_eq!(
        BlockHeader::decode_with(&backed, &rules.order),
        Err(Error::InvalidValue("mining proof or bond"))
    );
}

#[test]
fn canonical_counts_and_impossible_legacy_body_sizes() {
    let mut values = vec![0, 1, 2, u64::MAX - 1, u64::MAX];
    for shift in (7..64).step_by(7) {
        let edge = 1 << shift;
        values.extend(edge - 1..=edge + 1);
    }
    for value in values {
        let raw = count(value);
        assert_eq!(VarU64(value).encode_to_vec(), raw);
        assert_eq!(VarU64::decode_exact(&raw).unwrap().0, value);
        assert!(matches!(
            VarU64::decode_exact(&raw[..raw.len() - 1]),
            Err(Error::UnexpectedEof { .. })
        ));
        let mut padded = raw;
        *padded.last_mut().unwrap() |= 128;
        padded.push(0);
        let reason = if padded.len() > 10 {
            Error::VarintOverflow
        } else {
            Error::NonMinimalVarint
        };
        assert_eq!(VarU64::decode_exact(&padded), Err(reason));
    }
    let rules = rules();
    let limits = rules.order.capacity().wire_limits(Exponents::default(), []);
    let starts = BTreeMap::new();
    let mut header = header6();
    for advertised in [1, STORED - 1, STORED, STORED + 1, u64::MAX] {
        header.item_count = advertised;
        let error = if advertised == STORED {
            "missing migration transition"
        } else {
            "migration row count"
        };
        assert!(matches!(
            Body::read(&bytes("empty6"), &header, &rules, &starts, limits, 0),
            Err(Failure::Invalid(reason)) if reason == error
        ));
    }
    header.item_count = 0;
    for advertised in [1, 127, 128, 16383, 16384, 1 << 63, u64::MAX] {
        let raw = [&bytes("empty6")[..6], &count(advertised)].concat();
        header.body_id = h(HashContext::BlockBody, &raw);
        header.part_root = h(HashContext::MerkleLeaf, &raw);
        header.package_bytes = raw.len() as u64;
        assert!(matches!(
            Body::read(&raw, &header, &rules, &starts, limits, 0),
            Err(Failure::Invalid("body count"))
        ));
    }
}

#[test]
fn legacy_panel_order_and_history_framing_with_rebound_commitments() {
    let rules = rules();
    let limits = rules.order.capacity().wire_limits(Exponents::default(), []);
    let starts = BTreeMap::new();
    let bounds = || BodyBounds {
        live: limits,
        landing: None,
        max_edits: 0,
        migration: true,
    };
    let mut header = header6();
    header.item_count = STORED;
    let mut prefix = vec![6, 0, 0, 0, 1];
    prefix.extend(pin(10));
    prefix.push(0);
    let mut rows = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for ordinal in 0..quota {
            rows.push(legacy_row(rows.len() as u16, kind as u8, ordinal));
        }
    }
    assert_eq!(rows.iter().map(Vec::len).sum::<usize>(), 54_856);
    let raw = |rows: &[Vec<u8>], n, header: &mut BlockHeader| {
        let mut raw = prefix.clone();
        raw.extend(count(n));
        raw.extend(rows.iter().flatten());
        header.body_id = h(HashContext::BlockBody, &raw);
        header.package_bytes = raw.len() as u64;
        header.part_root = h(HashContext::MerkleLeaf, &raw);
        let context = [&[2, 0][..], &pin(0x50), &pin(0x80), &pin(0x81)].concat();
        header.item_root = merkle_root_iter(
            rows.iter()
                .map(|row| h(HashContext::ExamResult, &[context.as_slice(), row].concat())),
        );
        raw
    };
    let clean = raw(&rows, STORED, &mut header);
    let original = header.clone();
    let body = Body::read_with_bounds(&clean, &header, &rules, &starts, bounds()).unwrap();
    assert_eq!(body.items.len() as u64, STORED);
    for (position, item) in body.items.iter().enumerate() {
        assert_eq!(item.encode_to_vec(), rows[position]);
        assert_eq!(item.position as usize, position);
        assert_eq!(item.comparison, 0);
    }
    for n in [STORED - 1, STORED + 1, u64::MAX] {
        let modified = raw(&rows, n, &mut header);
        assert!(matches!(
            Body::read_with_bounds(&modified, &header, &rules, &starts, bounds()),
            Err(Failure::Invalid("body count" | "item count/length"))
        ));
    }
    rows.swap(0, 1);
    let modified = raw(&rows, STORED, &mut header);
    assert!(matches!(
        Body::read_with_bounds(&modified, &header, &rules, &starts, bounds()),
        Err(Failure::Invalid("item order or check count"))
    ));
    rows.swap(0, 1);
    for (position, offset, replacement) in [(0, 10, 25), (1543, 33, 0)] {
        let original = std::mem::replace(&mut rows[position][offset], replacement);
        let modified = raw(&rows, STORED, &mut header);
        assert!(matches!(
            Body::read_with_bounds(&modified, &header, &rules, &starts, bounds()),
            Err(Failure::Encoding(Error::InvalidValue(
                "item kind" | "generated history domain"
            )))
        ));
        rows[position][offset] = original;
    }
    rows[0].splice(10..10, [0; 6]);
    let wide_in_legacy = raw(&rows, STORED, &mut header);
    assert!(matches!(
        Body::read_with_bounds(&wide_in_legacy, &header, &rules, &starts, bounds()),
        Err(Failure::Invalid("item order or check count"))
    ));
    assert!(Body::read_with_bounds(&clean, &original, &rules, &starts, bounds()).is_ok());

    let narrow = bytes("narrow");
    let item = body::Item::decode_exact(&narrow).unwrap();
    assert_eq!(item.encode_to_vec(), narrow);
    assert_eq!(
        (item.comparison, item.position, item.kind, item.ordinal),
        (1, 1543, 24, 4)
    );
    assert_eq!((item.baseline.value, item.child.value), (0, F));
    assert_eq!(
        item.digest_models(pin(0x50), pin(0x80), pin(0x81))
            .as_slice(),
        bytes("result2")
    );

    let wide = [&narrow[..10], &[0; 6], &narrow[10..]].concat();
    let high = [
        1u64.to_le_bytes().as_slice(),
        &65536u64.to_le_bytes(),
        &[25],
        &63992u32.to_le_bytes(),
        &F.to_le_bytes(),
        &[0],
        &[0; 9],
        &[1, 0, 0, 0, 0, 1],
        &154_879u32.to_le_bytes(),
    ]
    .concat();
    for (name, commitment, raw) in [("wide", "result3", wide), ("high", "result_high", high)] {
        assert_eq!(bytes(name), raw);
        let prefix = [&[3, 0][..], &pin(0x50), &pin(0x80), &pin(0x81)].concat();
        assert_eq!(
            h(HashContext::ExamResult, &[prefix, raw.clone()].concat()).as_slice(),
            bytes(commitment)
        );
        assert!(body::Item::decode_exact(&raw).is_err());
    }
    for side in 0..2 {
        for tokens in [0, 1, 63, 64, 65] {
            let mut raw = narrow[..33].to_vec();
            for current in 0..2 {
                let n = if side == current { tokens } else { 1 };
                raw.extend(count(n));
                for _ in 0..n {
                    raw.extend(154_879u32.to_le_bytes());
                }
            }
            assert_eq!(
                body::Item::decode_exact(&raw).is_ok(),
                (1..=64).contains(&tokens)
            );
        }
        let mut raw = narrow.clone();
        let token = if side == 0 { 34 } else { 39 };
        raw[token..token + 4].copy_from_slice(&154_880u32.to_le_bytes());
        assert_eq!(
            body::Item::decode_exact(&raw),
            Err(Error::InvalidValue("generated history domain"))
        );
    }
}

fn leaf_root(items: &[impl AsRef<[u8]>]) -> Hash {
    if items.is_empty() {
        return h(HashContext::MerkleEmpty, &[]);
    }
    let mut level: Vec<_> = items
        .iter()
        .map(|item| h(HashContext::MerkleLeaf, item.as_ref()))
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                if let [left, right] = pair {
                    h(HashContext::MerkleNode, &[left.as_slice(), right].concat())
                } else {
                    pair[0]
                }
            })
            .collect();
    }
    level[0]
}

#[test]
fn raw_roots_and_promoted_tail_paths() {
    let tx: Vec<_> = (0..3)
        .map(|i| h(HashContext::Tx, &[&[1, 0][..], &pin(i)].concat()))
        .collect();
    let witnesses: Vec<_> = (1..4)
        .map(|i| h(HashContext::TxWitness, &[&[1, 0][..], &pin(i)].concat()))
        .collect();
    let registrations: Vec<_> = (2..5)
        .map(|i| h(HashContext::Commit, &[&[6, 0][..], &pin(i)].concat()))
        .collect();
    let receipts: Vec<_> = tx
        .iter()
        .map(|id| {
            [
                &[1, 0][..],
                id,
                &[0; 2],
                &100u64.to_le_bytes(),
                &200u128.to_le_bytes(),
                &7u128.to_le_bytes(),
                &[0],
            ]
            .concat()
        })
        .collect();
    let item_ids = ["result2", "result3", "result_high"].map(bytes);
    let collections = [
        (
            "tx_root",
            tx.iter().map(|id| id.as_slice()).collect::<Vec<_>>(),
        ),
        (
            "witness_root",
            witnesses.iter().map(|id| id.as_slice()).collect(),
        ),
        (
            "registration_root",
            registrations.iter().map(|id| id.as_slice()).collect(),
        ),
        ("receipt_root", receipts.iter().map(Vec::as_slice).collect()),
        ("item_root", item_ids.iter().map(Vec::as_slice).collect()),
    ];
    for (key, items) in collections {
        let root = merkle_root(&items);
        assert_eq!(root.as_slice(), bytes(key), "{key}");
        let proof = ListProof::build(&items, 2).unwrap();
        assert_eq!(proof.siblings(), &[leaf_root(&items[..2])]);
        let raw = [
            &[1, 0][..],
            &2u64.to_le_bytes(),
            &3u64.to_le_bytes(),
            &[1],
            &leaf_root(&items[..2]),
        ]
        .concat();
        assert_eq!(proof.encode_to_vec(), raw);
        assert!(
            ListProof::decode_exact(&raw)
                .unwrap()
                .verify(items[2], &root, 2, 3, 3)
        );
        assert!(!proof.verify(items[0], &root, 2, 3, 3));
        assert!(!proof.verify(items[2], &root, 2, 3, 2));
    }
    assert_eq!(merkle_root(&[] as &[Hash]).as_slice(), bytes("empty_root"));
    for shift in 1..=8 {
        for n in (1u64 << shift) - 1..=(1u64 << shift) + 1 {
            let items: Vec<_> = (0..n).map(pin).collect();
            let root = leaf_root(&items);
            assert_eq!(merkle_root_iter(&items), root);
            for index in [0, n / 2, n - 1] {
                assert!(ListProof::build(&items, index).unwrap().verify(
                    &items[index as usize],
                    &root,
                    index,
                    n,
                    n
                ));
            }
        }
    }
}

#[test]
fn package_parts_across_repeated_payloads_and_short_tail() {
    let body = bytes("empty6");
    let a = vec![b'a'; (PART - body.len() + 3) / 2];
    let b = *b"b";
    let open = |raw: &[u8]| RevealCore {
        context: nacre_rules::trials::TrainingContext {
            net: (4, 0),
            anchor: pin(1),
            start: 1,
            trial: 0,
        },
        commit: pin(2),
        author: pin(3),
        draw: pin(4),
        salt: pin(5),
        payload: h(HashContext::EditPayload, raw),
        length: raw.len() as u64,
        signals: 0,
    };
    let a_open = open(&a);
    let b_open = open(&b);
    let openings = [a_open, a_open, b_open];
    let limits = WireLimits {
        body: body.len() as u128,
        payload: 2 * a.len() as u128 + 1,
        block: (591 + PART + 4) as u128,
    };
    let mut lookups = 0;
    let get = |id: &Hash| {
        lookups += 1;
        if id == &a_open.payload {
            Some(a.as_slice())
        } else if id == &b_open.payload {
            Some(b.as_slice())
        } else {
            None
        }
    };
    let expected = [body.as_slice(), &a, &a, &b].concat();
    let root = leaf_root(&expected.chunks(PART).collect::<Vec<_>>());
    assert_eq!(root.as_slice(), bytes("part_root"));
    let stream = PackageStream::new(
        &body,
        openings.iter(),
        get,
        limits,
        591,
        Some((PART + 4) as u64),
    )
    .unwrap();
    assert_eq!(lookups, 2);
    let mut sink = Vec::new();
    let summary = stream.write_to(&mut sink, Some(root)).unwrap();
    assert_eq!(
        (summary.bytes, summary.parts, summary.root),
        ((PART + 4) as u64, 2, root)
    );
    assert_eq!(sink, expected);
    assert_eq!(&sink[PART..], b"aaab");
    for length in [PART + 3, PART + 5] {
        assert!(matches!(
            PackageStream::new(
                &body,
                openings.iter(),
                |_| panic!("lookup before package length"),
                limits,
                591,
                Some(length as u64)
            ),
            Err(Failure::Invalid("package length"))
        ));
    }
    assert!(matches!(
        PackageStream::new(
            &body,
            openings.iter(),
            |_| panic!("lookup before package limit"),
            WireLimits {
                payload: limits.payload - 1,
                ..limits
            },
            591,
            None
        ),
        Err(Failure::Invalid("detached payload limit"))
    ));
}

#[test]
fn settlement_legacy_proof_versions_with_authenticated_block_id() {
    let mut fixture = Reader::new(include_bytes!(
        "../../../../../../reference/py/tests/fixtures/node-settlement-proofs.nbe"
    ));
    assert_eq!(u16::decode(&mut fixture).unwrap(), 1);
    assert_eq!(VarU64::decode(&mut fixture).unwrap().0, 3);
    let index = u64::decode(&mut fixture).unwrap();
    let header = BlockHeader::decode_exact(conformance::blob(&mut fixture)).unwrap();
    let signed = conformance::blob(&mut fixture);
    let n = VarU64::decode(&mut fixture).unwrap().0;
    let ids = (0..n)
        .map(|_| Hash::decode(&mut fixture).unwrap())
        .collect::<Vec<_>>();
    let n = VarU64::decode(&mut fixture).unwrap().0;
    let witnesses = (0..n)
        .map(|_| Hash::decode(&mut fixture).unwrap())
        .collect::<Vec<_>>();
    let n = VarU64::decode(&mut fixture).unwrap().0;
    let mut receipts = (0..n)
        .map(|_| conformance::blob(&mut fixture).to_vec())
        .collect::<Vec<_>>();
    let tx = conformance::blob(&mut fixture);
    let full = conformance::blob(&mut fixture);
    let paths = Settlement::new(&header).unwrap();
    let position = index as usize;
    let id = ids[position];
    assert_eq!(paths.verify_tx(tx, id, index).unwrap().wire, signed);
    assert_eq!(&tx[2..34], &header.id());
    assert_eq!(header.receipt_root, merkle_root(&receipts));
    assert_eq!(
        paths.verify_receipt(full, id, index),
        Err(Error::InvalidValue("receipt fee"))
    );

    let mut receipt = Receipt::decode_exact(&receipts[position]).unwrap();
    receipt.fee_burned = nacre_rewards::base_fee(1, receipt.units).unwrap();
    receipts[position] = receipt.encode_to_vec();
    let header = BlockHeader {
        receipt_root: merkle_root(&receipts),
        ..header
    };
    let verify = Settlement::new(&header).unwrap();
    let (tx, full) = verify
        .build_settled(signed, &ids, &witnesses, &receipts, index)
        .unwrap();
    assert_eq!(&tx[2..34], &header.id());
    assert_eq!(verify.verify_tx(&tx, id, index).unwrap().wire, signed);
    assert_eq!(verify.verify_receipt(&full, id, index), Ok(receipt));
    for version in [1, 3] {
        let expected = Error::UnsupportedVersion {
            expected: 2,
            actual: version,
        };
        let mut wrong = full.to_vec();
        wrong[..2].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            verify.verify_receipt(&wrong, id, index),
            Err(expected.clone())
        );
        let mut wrong = full.to_vec();
        wrong[2..4].copy_from_slice(&version.to_le_bytes());
        assert_eq!(verify.verify_receipt(&wrong, id, index), Err(expected));
    }
}

#[test]
fn logical_lists_cross_the_signed_host_offset() {
    // All leaves in this logical stream equal one real result ID. Perfect
    // subtrees can be evaluated once per height without materializing rows.
    let item = bytes("result3");
    let join = |left: Hash, right: Hash| h(HashContext::MerkleNode, &[left, right].concat());
    let mut powers = [h(HashContext::MerkleLeaf, &item); 64];
    for i in 1..powers.len() {
        powers[i] = join(powers[i - 1], powers[i - 1]);
    }
    let uniform_root = |count: u64| {
        powers
            .iter()
            .copied()
            .enumerate()
            .fold(None, |root, (level, subtree)| {
                if count & (1 << level) == 0 {
                    root
                } else {
                    Some(root.map_or(subtree, |right| join(subtree, right)))
                }
            })
            .unwrap()
    };
    for rows in [1544, 2104, 2664, 4_589_064, 11_450_058_248] {
        let pairs = u64::MAX / rows;
        assert!(rows.checked_mul(pairs - 1).is_some());
        assert_eq!(rows.checked_mul(pairs + 1), None);
        let count = rows.checked_mul(pairs).unwrap();
        let root = uniform_root(count);
        for comparison in [0, pairs / 2, pairs - 1] {
            for position in [0, rows - 1] {
                let index = comparison * rows + position;
                let siblings = (0..64)
                    .filter_map(|level| {
                        let width = 1u128 << level;
                        let first = ((u128::from(index) / width) ^ 1) * width;
                        (first < u128::from(count)).then(|| {
                            let subtree_count = (u128::from(count) - first).min(width) as u64;
                            uniform_root(subtree_count)
                        })
                    })
                    .collect();
                let proof = ListProof::new(index, count, siblings).unwrap();
                let decoded = ListProof::decode_exact(&proof.encode_to_vec()).unwrap();
                assert!(decoded.verify(&item, &root, index, count, u64::MAX));
                assert!(!decoded.verify(&item, &root, index, count - 1, u64::MAX));
            }
        }
        assert!(count - 1 > i64::MAX as u64);
    }
}

#[test]
fn legacy_rows_bind_the_selected_ordinal_and_both_score_domains() {
    let origin = tiny_genesis::genesis(&ParameterTable::private_tiny()).genesis;
    let catalog = nacre_exam::Catalog::stage_fixture(
        nacre_exam::CatalogPins {
            pool: origin.pool,
            suites: origin.guards,
            tokenizer: origin.tokenizer,
        },
        origin.network,
        origin.zero_model,
        &mut Source,
    )
    .unwrap();
    let draw = catalog.draw(SEED).unwrap();
    let mut swapped_ordinal = false;
    for (position, selected) in draw.items().iter().enumerate() {
        let kind = selected.row.kind;
        let raw = legacy_row(position as u16, kind, selected.ordinal);
        let mut row = body::Item::decode_exact(&raw).unwrap();
        row.validate(&draw, 0, position).unwrap();
        if selected.ordinal != selected.row.i {
            swapped_ordinal = true;
            row.ordinal = selected.row.i;
            assert!(matches!(
                row.validate(&draw, 0, position),
                Err(Failure::Invalid("draw row"))
            ));
        }
    }
    assert!(swapped_ordinal);

    let mut position = 0;
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let raw = legacy_row(position as u16, kind as u8, draw.items()[position].ordinal);
        let maximum = if kind <= 6 { 128 * 525 * F } else { F };
        for side in 0..2 {
            for value in [0, 1, maximum - 1, maximum, maximum + 1] {
                let mut row = body::Item::decode_exact(&raw).unwrap();
                (if side == 0 {
                    &mut row.baseline
                } else {
                    &mut row.child
                })
                .value = value;
                let legal = value <= maximum && (kind < 17 || matches!(value, 0 | F));
                assert_eq!(
                    row.validate(&draw, 0, position).is_ok(),
                    legal,
                    "kind {kind}, side {side}, value {value}"
                );
            }
            let checks = match kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            for index in 0..checks {
                for check in [0, 1, F - 1, F, F + 1] {
                    let mut row = body::Item::decode_exact(&raw).unwrap();
                    let score = if side == 0 {
                        &mut row.baseline
                    } else {
                        &mut row.child
                    };
                    let mut supplied = vec![0; checks];
                    supplied[index] = check;
                    score.checks = nacre_codec::List::new(supplied).unwrap();
                    let legal = check <= F && (kind == 9 || matches!(check, 0 | F));
                    assert_eq!(
                        row.validate(&draw, 0, position).is_ok(),
                        legal,
                        "kind {kind}, side {side}, check {index}, value {check}"
                    );
                }
            }
        }
        position += quota as usize;
    }
}
