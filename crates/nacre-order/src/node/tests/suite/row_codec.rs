use std::io;

use nacre_codec::{Encode, HashContext, List, h};
use nacre_rules::{
    ParameterTable,
    outcome::{Plan, Registry},
};

use super::*;
use crate::{
    BlockHeader,
    node::{SettlementParameters, parity_section},
};

const LOSS_MAX: u64 = 128 * 525 * F;
const V: u32 = nacre_text::VOCAB_SIZE;
const ORDINALS: [u32; STORED as usize] = [4; STORED as usize];

fn schedule(scale: u32, level: u8) -> Schedule {
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .copied()
            .map(|mut family| {
                family.enabled = true;
                family
            })
            .collect(),
    )
    .unwrap();
    Plan::new(&registry, scale, vec![level; registry.families().len()])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    include_str!("../../../../../../reference/traces-node/wire/reader-vectors.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn position_of(kind: u8) -> u64 {
    QUOTAS[..usize::from(kind)]
        .iter()
        .map(|&q| u64::from(q))
        .sum()
}

fn frame(
    version: BlockVersion,
    (comparison, position, kind, ordinal): (u64, u64, u8, u32),
    scores: [(u64, &[u64]); 2],
    ids: [&[u32]; 2],
) -> Vec<u8> {
    let mut raw = comparison.to_le_bytes().to_vec();
    let width = if version == BlockVersion::Prepared {
        2
    } else {
        8
    };
    raw.extend(&position.to_le_bytes()[..width]);
    kind.encode(&mut raw);
    ordinal.encode(&mut raw);
    for (value, checks) in scores {
        value.encode(&mut raw);
        VarU64(checks.len() as u64).encode(&mut raw);
        for check in checks {
            check.encode(&mut raw);
        }
    }
    for history in ids {
        if kind >= 17 || !history.is_empty() {
            VarU64(history.len() as u64).encode(&mut raw);
            for token in history {
                token.encode(&mut raw);
            }
        }
    }
    raw
}

#[test]
fn shared_wire_vectors_and_positions_across_u16() {
    let launch = schedule(1, 0);
    let large = schedule(8192, 0);
    let narrow = RowLayout::new(BlockVersion::Prepared, None, &ORDINALS).unwrap();
    let wide = RowLayout::new(BlockVersion::Active, Some(&launch), &ORDINALS).unwrap();
    let high = RowLayout::new(BlockVersion::Active, Some(&large), &ORDINALS).unwrap();
    for (name, layout, position, expected) in [
        ("narrow", narrow, 1543, (24, 4)),
        ("wide", wide, 1543, (24, 4)),
        ("high", high, 65536, (25, 63992)),
    ] {
        let wire = fixture(name);
        let item = layout.read_exact_row(&wire, 1, position).unwrap();
        assert_eq!((item.kind, item.ordinal), expected);
        let ids = item
            .histories
            .map(|history| history.tokens().collect::<Vec<_>>());
        let mut encoded = Vec::new();
        layout
            .write_row(
                &mut encoded,
                1,
                position,
                item.scores.map(|score| (score.value, &[][..])),
                ids.each_ref().map(Vec::as_slice),
            )
            .unwrap();
        assert_eq!(encoded, wire);
        assert!(matches!(
            layout.read_exact_row(&[wire.as_slice(), &[0]].concat(), 1, position),
            Err(Error::TrailingBytes(1))
        ));
    }
    for position in 65535..=65537 {
        let mut wire = Vec::new();
        high.write_row(&mut wire, 1, position, [(0, &[]); 2], [&[0]; 2])
            .unwrap();
        let row = high.read_exact_row(&wire, 1, position).unwrap();
        assert_eq!(row.position, position);
        assert_eq!(
            u64::from_le_bytes(wire[8..16].try_into().unwrap()),
            position
        );
        assert!(narrow.read_exact_row(&wire, 1, position).is_err());
    }
    assert!(matches!(
        high.read_exact_row(&fixture("narrow"), 1, 1543),
        Err(Error::InvalidValue("item position"))
    ));
    assert!(RowLayout::new(BlockVersion::Active, None, &ORDINALS).is_err());
    assert!(RowLayout::new(BlockVersion::Prepared, Some(&launch), &ORDINALS).is_err());
    for length in [1543, 1545] {
        assert!(RowLayout::new(BlockVersion::Prepared, None, &vec![0; length]).is_err());
    }
}

#[test]
fn every_kind_and_both_score_domains() {
    let schedule = schedule(1, 0);
    for (version, schedule) in [
        (BlockVersion::Prepared, None),
        (BlockVersion::Active, Some(&schedule)),
    ] {
        let layout = RowLayout::new(version, schedule, &ORDINALS).unwrap();
        let last = if schedule.is_some() { 25 } else { 24 };
        for kind in 0..=last {
            let position = position_of(kind);
            let ordinal = if kind == 25 { 0 } else { 4 };
            let checks: &[u64] = match kind {
                9 => &[F - 1],
                15 => &[F],
                16 => &[F, 0],
                _ => &[],
            };
            let max = if kind < 7 { LOSS_MAX } else { F };
            let history: &[u32] = if kind >= 17 { &[V - 1] } else { &[] };
            let wire = frame(
                version,
                (1, position, kind, ordinal),
                [(max, checks); 2],
                [history; 2],
            );
            let item = layout.read_exact_row(&wire, 1, position).unwrap();
            assert_eq!(item.raw, wire);
            assert_eq!(item.kind, kind);
            assert_eq!(item.ordinal, ordinal);
            assert_eq!(item.scores[0].checks().collect::<Vec<_>>(), checks);
            assert_eq!(item.histories[1].tokens().collect::<Vec<_>>(), history);

            for side in 0..2 {
                let verify = |value, trial_checks: Vec<u64>, expected| {
                    let mut scores = [(max, checks), (max, checks)];
                    scores[side] = (value, &trial_checks);
                    let raw = frame(version, (1, position, kind, ordinal), scores, [history; 2]);
                    let decoded = layout.read_exact_row(&raw, 1, position);
                    let mut out = Vec::new();
                    let encoded = layout.write_row(&mut out, 1, position, scores, [history; 2]);
                    if let Some(reason) = expected {
                        assert_eq!(decoded.unwrap_err(), Error::InvalidValue(reason));
                        assert!(
                            matches!(encoded, Err(Failure::Encoding(Error::InvalidValue(stage))) if stage == reason)
                        );
                        assert!(out.is_empty());
                    } else {
                        decoded.unwrap();
                        encoded.unwrap();
                        assert_eq!(out, raw);
                    }
                };
                for value in [0, 1, max - 1, max, max + 1, u64::MAX] {
                    let valid = if kind >= 17 {
                        matches!(value, 0 | F)
                    } else {
                        value <= max
                    };
                    verify(
                        value,
                        checks.to_vec(),
                        (!valid).then_some("item score value"),
                    );
                }
                for n in checks.len().saturating_sub(1)..=checks.len() + 1 {
                    verify(
                        max,
                        vec![0; n],
                        (n != checks.len()).then_some("item check count"),
                    );
                }
                for index in 0..checks.len() {
                    for value in [0, 1, F - 1, F, F + 1] {
                        let mut changed = checks.to_vec();
                        changed[index] = value;
                        let valid = value <= F && (kind == 9 || matches!(value, 0 | F));
                        verify(max, changed, (!valid).then_some("item diagnostic value"));
                    }
                }
            }
        }
    }
}

#[test]
fn exact_history_width_caps_tokens_and_varints_on_both_sides() {
    let schedule = schedule(2, 7);
    let narrow = RowLayout::new(BlockVersion::Prepared, None, &ORDINALS).unwrap();
    let wide = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let guard = position_of(17);
    for (layout, (position, kind, ordinal), cap) in [
        (narrow, (guard, 17, 4), 64),
        (wide, (guard, 17, 4), 64),
        (wide, (STORED, 25, 0), 128),
        (wide, (STORED + 16, 25, 0), 128 * 126),
    ] {
        let header_score_bytes = if layout.version == BlockVersion::Prepared {
            33
        } else {
            39
        };
        for side in 0..2 {
            for length in [0, 1, 2, 63, 64, 65, 127, 128, 129, cap - 1, cap, cap + 1] {
                let history = vec![V - 1; length];
                let mut ids = [&[0][..]; 2];
                ids[side] = &history;
                let raw = frame(
                    layout.version,
                    (1, position, kind, ordinal),
                    [(0, &[]); 2],
                    ids,
                );
                let mut out = Vec::new();
                let result = layout.write_row(&mut out, 1, position, [(0, &[]); 2], ids);
                let decoded = layout.read_exact_row(&raw, 1, position);
                if (1..=cap).contains(&length) {
                    result.unwrap();
                    assert_eq!(out, raw);
                    assert_eq!(decoded.unwrap().histories[side].tokens().len(), length);
                    assert!(matches!(
                        layout.read_exact_row(&raw[..raw.len() - 1], 1, position),
                        Err(Error::UnexpectedEof { .. })
                    ));
                } else {
                    assert!(out.is_empty());
                    assert!(result.is_err());
                    assert_eq!(
                        decoded.unwrap_err(),
                        Error::InvalidValue("item history count")
                    );
                }
            }
            for token in [0, V - 2, V - 1, V, V + 1, u32::MAX] {
                let mut ids = [[0]; 2];
                ids[side] = [token];
                let raw = frame(
                    layout.version,
                    (1, position, kind, ordinal),
                    [(0, &[]); 2],
                    ids.each_ref().map(|ids| ids.as_slice()),
                );
                let decoded = layout.read_exact_row(&raw, 1, position);
                if token < V {
                    assert_eq!(
                        decoded.unwrap().histories[side].tokens().next(),
                        Some(token)
                    );
                } else {
                    assert_eq!(decoded.unwrap_err(), Error::InvalidValue("item history ID"));
                }
            }
            let raw = frame(
                layout.version,
                (1, position, kind, ordinal),
                [(0, &[]); 2],
                [&[0]; 2],
            );
            let offset = header_score_bytes + side * 5;
            for (count, error) in [
                (vec![0x81, 0], Error::NonMinimalVarint),
                (vec![0xff; 10], Error::VarintOverflow),
            ] {
                let changed = [&raw[..offset], &count, &raw[offset + 1..]].concat();
                assert_eq!(
                    layout.read_exact_row(&changed, 1, position).unwrap_err(),
                    error
                );
            }
        }
    }

    let pos = STORED + 16;
    let ids = vec![0; 128 * 126];
    let mut row = Vec::new();
    wide.write_row(&mut row, 1, pos, [(0, &[]); 2], [&ids; 2])
        .unwrap();
    assert_eq!(row.len(), 129_067);
    assert_eq!(
        wide.read_exact_row(&row, 1, pos).unwrap().histories[1]
            .tokens()
            .len(),
        ids.len()
    );

    for side in 0..2 {
        let mut raw = frame(BlockVersion::Active, (1, 0, 0, 4), [(0, &[]); 2], [&[]; 2]);
        raw.splice(29 + side * 9..30 + side * 9, [0x80, 0]);
        assert_eq!(
            wide.read_exact_row(&raw, 1, 0).unwrap_err(),
            Error::NonMinimalVarint
        );
        let mut ids = [&[][..]; 2];
        ids[side] = &[0];
        let mut out = Vec::new();
        assert!(wide.write_row(&mut out, 1, 0, [(0, &[]); 2], ids).is_err());
        assert!(out.is_empty());
    }
}

fn panel(shape: ComparisonShape, layout: RowLayout<'_>, maximum: bool) -> Vec<u8> {
    let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
    let ids = vec![0; 128 * 126];
    for index in 0..shape.item_count() {
        let (_, position) = shape.locate(index).unwrap();
        let (kind, _, cap) = layout.recipe(position).unwrap();
        let length = if maximum { cap } else { usize::from(cap != 0) };
        let checks = &([0; 2])[..check_count(kind)];
        writer.push([(0, checks); 2], [&ids[..length]; 2]).unwrap();
    }
    writer.finish().unwrap()
}

#[test]
fn stream_counts_spans_order_and_local_band_overflow() {
    let schedule = schedule(2, 2);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
    let count = shape.item_count();
    let minimal = panel(shape, layout, false);
    let maximal = panel(shape, layout, true);
    let count_bytes = VarU64(count).encode_to_vec().len();
    let bounds = layout.pair_bounds();
    assert_eq!((minimal.len() - count_bytes) as u128, bounds.0 * 2);
    assert_eq!((maximal.len() - count_bytes) as u128, bounds.1 * 2);
    for wire in [&minimal, &maximal] {
        let mut offset = count_bytes;
        for (index, row) in ItemRows::new(wire, count, shape, Some(layout))
            .unwrap()
            .enumerate()
        {
            let row = row.unwrap();
            assert_eq!(
                (row.comparison, row.position),
                shape.locate(index as u64).unwrap()
            );
            assert_eq!(row.raw.as_ptr(), wire[offset..].as_ptr());
            offset += row.raw.len();
        }
        assert_eq!(offset, wire.len());
    }
    for wrong in [0, count - 1, count + 1, u64::MAX] {
        assert!(matches!(
            ItemRows::new(&minimal, wrong, shape, Some(layout)),
            Err(COUNT)
        ));
        let raw = [
            VarU64(wrong).encode_to_vec().as_slice(),
            &minimal[count_bytes..],
        ]
        .concat();
        assert!(matches!(
            ItemRows::new(&raw, count, shape, Some(layout)),
            Err(COUNT)
        ));
    }
    let mut padded = minimal.clone();
    padded[count_bytes - 1] |= 128;
    padded.insert(count_bytes, 0);
    assert!(matches!(
        ItemRows::new(&padded, count, shape, Some(layout)),
        Err(Error::NonMinimalVarint)
    ));
    assert!(matches!(
        ItemRows::new(&[0xff; 10], count, shape, Some(layout)),
        Err(Error::VarintOverflow)
    ));
    assert!(matches!(
        ItemRows::new(&minimal[..minimal.len() - 1], count, shape, Some(layout)),
        Err(SPAN)
    ));
    let too_large = [&maximal[..], &[0]].concat();
    assert!(matches!(
        ItemRows::new(&too_large, count, shape, Some(layout)),
        Err(SPAN)
    ));
    let extra = [&minimal[..], &[0]].concat();
    let result = ItemRows::new(&extra, count, shape, Some(layout))
        .unwrap()
        .try_for_each(|row| row.map(drop));
    assert_eq!(result, Err(Error::TrailingBytes(1)));

    for (field, changed, error) in [
        (0, 0, "item comparison"),
        (8, 1, "item position"),
        (16, 25, "item draw row"),
        (17, 0, "item draw row"),
    ] {
        let mut wrong = minimal.clone();
        wrong[count_bytes + field] = changed;
        let mut rows = ItemRows::new(&wrong, count, shape, Some(layout)).unwrap();
        assert_eq!(
            rows.next().unwrap().unwrap_err(),
            Error::InvalidValue(error)
        );
        assert!(rows.next().is_none());
    }
    let mut swapped = minimal.clone();
    swapped[count_bytes..count_bytes + 78].rotate_left(39);
    let mut rows = ItemRows::new(&swapped, count, shape, Some(layout)).unwrap();
    assert_eq!(
        rows.next().unwrap().unwrap_err(),
        Error::InvalidValue("item position")
    );

    let first_outcome = count_bytes + 64_120;
    for side in 0..2 {
        let ids = vec![0; 129];
        let mut histories = [&[0][..]; 2];
        histories[side] = &ids;
        let bad = frame(
            BlockVersion::Active,
            (1, STORED, 25, 0),
            [(0, &[]); 2],
            histories,
        );
        let mut raw = minimal.clone();
        raw.splice(first_outcome..first_outcome + 49, bad);
        let mut rows = ItemRows::new(&raw, count, shape, Some(layout)).unwrap();
        assert_eq!(
            rows.nth(STORED as usize).unwrap().unwrap_err(),
            Error::InvalidValue("item history count")
        );
    }
    let largest = u64::MAX / schedule.rows();
    let huge = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), largest).unwrap();
    assert!(matches!(
        ItemRows::new(
            &VarU64(huge.item_count()).encode_to_vec(),
            huge.item_count(),
            huge,
            Some(layout)
        ),
        Err(SPAN)
    ));
    assert!(ComparisonShape::regular(BlockVersion::Active, Some(&schedule), largest + 1).is_err());
    assert!(matches!(
        ItemRows::new(&[0, 0], 0, ComparisonShape::ordinary(), None),
        Err(SPAN)
    ));
    assert!(
        ItemRows::new(&[0], 0, ComparisonShape::ordinary(), None)
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn body_context_checks_both_versions_and_executed_comparison_zero() {
    let zero = schedule(0, 0);
    assert!(matches!(
        Rules::new(&ParameterTable::active()),
        Err(Failure::Encoding(Error::InvalidValue(
            "no approved answer credit activation"
        )))
    ));
    let mut active = Rules::new(&ParameterTable::private_tiny()).unwrap();
    active.terms =
        SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec())
            .unwrap();
    let prepared = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let limits = prepared
        .order
        .capacity()
        .wire_limits(Default::default(), []);
    let starts = BTreeMap::new();
    for (version, rules, schedule, min, max) in [
        (BlockVersion::Prepared, &prepared, None, 54_856, 70_984),
        (BlockVersion::Active, &active, Some(&zero), 64_120, 80_248),
    ] {
        let layout = RowLayout::new(version, schedule, &ORDINALS).unwrap();
        assert_eq!(layout.pair_bounds(), (min, max));
        let shape = ComparisonShape::migration();
        let items = panel(shape, layout, false);
        assert_eq!(items.len() as u128, min + 2);
        assert_eq!(panel(shape, layout, true).len() as u128, max + 2);

        let mut raw = (version as u16).to_le_bytes().to_vec();
        raw.extend([0, 0, 1]);
        raw.extend([7; 32]);
        raw.push(0);
        let item_offset = raw.len();
        raw.extend(items);
        let mut head = BlockHeader::decode_exact(&fixture("header6")).unwrap();
        head.item_count = STORED;
        head.gain = 0;
        head.package_bytes = raw.len() as u64;
        head.body_id = h(HashContext::BlockBody, &raw);
        let bounds = |migration| BodyBounds {
            live: limits,
            landing: None,
            max_edits: 0,
            migration,
        };
        let head = HeaderEnvelope::new(version, head);
        let parsed = ContextualBody::read(&raw, &head, rules, &starts, bounds(true)).unwrap();
        assert_eq!(parsed.item_bytes.as_ptr(), raw[item_offset..].as_ptr());
        let mut rows = parsed.rows(Some(layout)).unwrap();
        assert_eq!(rows.next().unwrap().unwrap().comparison, 0);
        assert_eq!(rows.last().unwrap().unwrap().position, STORED - 1);
        assert!(matches!(
            ContextualBody::read(&raw, &head, rules, &starts, bounds(false))
                .unwrap()
                .rows(Some(layout)),
            Err(COUNT)
        ));
        raw[item_offset] ^= 1;
        assert!(matches!(
            ContextualBody::read(&raw, &head, rules, &starts, bounds(true)),
            Err(Failure::Pending)
        ));

        // A scheduled switch with no executed migration has a transition
        // record and an empty counted row field in the selected version.
        raw.truncate(item_offset);
        raw.push(0);
        let mut fields = head.fields().clone();
        fields.item_count = 0;
        fields.package_bytes = raw.len() as u64;
        fields.body_id = h(HashContext::BlockBody, &raw);
        let head = HeaderEnvelope::new(version, fields);
        let body = ContextualBody::read(&raw, &head, rules, &starts, bounds(false)).unwrap();
        assert_eq!(body.prefix.transition, Some([7; 32]));
        assert!(body.rows(None).unwrap().next().is_none());
    }

    let mut head = BlockHeader::decode_exact(&fixture("header6")).unwrap();
    let raw = fixture("empty7");
    head.package_bytes = raw.len() as u64;
    head.body_id = h(HashContext::BlockBody, &raw);
    let head = HeaderEnvelope::new(BlockVersion::Active, head);
    let bounds = || BodyBounds {
        live: limits,
        landing: None,
        max_edits: 0,
        migration: false,
    };
    let parsed = ContextualBody::read(&raw, &head, &active, &starts, bounds()).unwrap();
    assert!(parsed.rows(None).unwrap().next().is_none());
    assert!(matches!(
        ContextualBody::read(&raw, &head, &prepared, &starts, bounds()),
        Err(Failure::Invalid("body rule version"))
    ));
}

#[test]
fn active_regular_opening_selects_rows_from_accepted_and_frozen_schedule() {
    fn blob<'a>(fixture: &mut Reader<'a>) -> &'a [u8] {
        let size = VarU64::decode(fixture).unwrap().0;
        fixture.take(size as usize).unwrap()
    }
    let mut fixture = parity_section(2);
    let mut header = BlockHeader::decode_exact(blob(&mut fixture)).unwrap();
    <[u8; 32]>::decode(&mut fixture).unwrap();
    List::<u64, 1544>::decode(&mut fixture).unwrap();
    let prefix = blob(&mut fixture);
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let limits = rules.order.capacity().wire_limits(Default::default(), []);
    let bounds = || BodyBounds {
        live: limits,
        landing: Some(limits),
        max_edits: 1,
        migration: false,
    };
    let starts = BTreeMap::new();
    let (prepared, r, detached) = BodyPrefix::read(
        prefix,
        &header,
        &rules,
        &starts,
        &bounds(),
        BlockVersion::Prepared,
    )
    .unwrap();
    let opening = prepared.improvement.unwrap().edits[0].core;
    let opening_offset = opening.as_ptr() as usize - prefix.as_ptr() as usize;
    let mut raw = prefix[..prefix.len() - r.remaining()].to_vec();
    raw[0] = 7;
    raw[opening_offset] = 7;

    let launch = schedule(1, 0);
    let version = BlockVersion::Active;
    let layout = RowLayout::new(version, Some(&launch), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(version, Some(&launch), 1).unwrap();
    raw.extend(panel(shape, layout, false));
    header.gain = 0;
    header.item_count = shape.item_count();
    header.body_id = h(HashContext::BlockBody, &raw);
    header.package_bytes = raw.len() as u64 + detached as u64;
    let mut active = rules;
    active.terms =
        SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec())
            .unwrap();

    let envelope = HeaderEnvelope::new(version, header.clone());
    let body = ContextualBody::read(&raw, &envelope, &active, &starts, bounds()).unwrap();
    let improvement = body.prefix.improvement.as_ref().unwrap();
    assert_eq!(improvement.edits[0].core[0], 7);
    assert_eq!(body.prefix.registrations.len(), 0);
    assert_eq!(body.prefix.txs.len(), 0);
    let last = body.rows(Some(layout)).unwrap().last().unwrap().unwrap();
    assert_eq!((last.comparison, last.position), (1, launch.rows() - 1));
    assert!(body.rows(None).is_err());
    let zero = schedule(0, 0);
    let wrong = RowLayout::new(version, Some(&zero), &ORDINALS).unwrap();
    assert!(matches!(body.rows(Some(wrong)), Err(COUNT)));

    // The selected decode path returns the same
    // checked prefix and borrowed row range for the active row consumers.
    use crate::node::policy1::transition::{DecodePath, DecodedBody};
    let path = DecodePath {
        active: crate::ActiveRules {
            fork: header.fork,
            rules: header.rules,
            parameters: active.order.clone(),
            pool: header.pool,
            guards: header.guards,
        },
        rules: std::sync::Arc::new(active),
        migration: false,
    };
    let DecodedBody::Contextual(decoded) = path
        .decode_body(&raw, &envelope, &starts, bounds())
        .unwrap()
    else {
        panic!("expected the contextual active landing");
    };
    assert_eq!(decoded.item_bytes, body.item_bytes);
    assert_eq!(
        decoded.prefix.improvement.as_ref().unwrap().edits[0].core[0],
        7
    );
    let rows = decoded
        .rows(Some(layout))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len() as u64, shape.item_count());
    assert!(matches!(
        path.read_body(&raw, &envelope, &starts, bounds()),
        Err(Failure::Unsupported)
    ));

    raw[opening_offset] = 6;
    header.body_id = h(HashContext::BlockBody, &raw);
    let envelope = HeaderEnvelope::new(version, header);
    assert!(matches!(
        ContextualBody::read(&raw, &envelope, &path.rules, &starts, bounds()),
        Err(Failure::Encoding(Error::UnsupportedVersion {
            expected: 7,
            actual: 6
        }))
    ));
}

#[test]
fn counted_writer_requires_complete_output_and_disallows_retry_after_io_error() {
    let layout = RowLayout::new(BlockVersion::Prepared, None, &ORDINALS).unwrap();
    let migration = ComparisonShape::migration();
    let mut empty = ItemWriter::new(Vec::new(), ComparisonShape::ordinary(), None).unwrap();
    assert!(empty.push([(0, &[]); 2], [&[]; 2]).is_err());
    assert_eq!(empty.finish().unwrap(), [0]);
    assert!(
        ItemWriter::new(Vec::new(), migration, Some(layout))
            .unwrap()
            .finish()
            .is_err()
    );

    struct ShortSink(usize);
    impl Write for ShortSink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let len = data.len().min(self.0);
            self.0 -= len;
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = ItemWriter::new(ShortSink(5), migration, Some(layout)).unwrap();
    assert!(matches!(
        writer.push([(0, &[]); 2], [&[]; 2]),
        Err(Failure::Io(_))
    ));
    assert!(matches!(
        writer.push([(0, &[]); 2], [&[]; 2]),
        Err(Failure::Encoding(BINDING))
    ));
    assert!(writer.finish().is_err());

    let mut writer = ItemWriter::new(io::sink(), migration, Some(layout)).unwrap();
    for kind in 0..25 {
        let checks = &([0; 2])[..check_count(kind)];
        let ids = &([0])[..usize::from(kind >= 17)];
        for _ in 0..QUOTAS[usize::from(kind)] {
            writer.push([(0, checks); 2], [ids; 2]).unwrap();
        }
    }
    assert!(writer.push([(0, &[]); 2], [&[]; 2]).is_err());
    writer.finish().unwrap();
}
