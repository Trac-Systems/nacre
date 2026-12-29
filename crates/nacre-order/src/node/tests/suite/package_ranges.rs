mod package_ranges {
    use super::super::*;
    use crate::{
        BlockVersion, HeaderEnvelope,
        node::{
            body::{BodyBounds, BodyPrefix},
            policy1::row::RowLayout,
            package::contextual_ranges,
        },
    };
    use nacre_codec::{List, VarU64, exam::QUOTAS, merkle_root_iter};
    use nacre_rules::{
        capacity::WireLimits,
        outcome::{Plan, Registry, Schedule},
        trials::{RevealCore, TrainingVersion},
    };

    const PART: usize = 1 << 20;
    const ORDINALS: [u32; 1544] = [4; 1544];

    fn rules() -> Rules {
        let mut rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        rules.terms =
            SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec())
                .unwrap();
        rules
    }

    fn bounds() -> BodyBounds {
        let live = WireLimits {
            body: 4 * PART as u128,
            payload: 4 * PART as u128,
            block: 9 * PART as u128,
        };
        BodyBounds {
            live,
            landing: Some(live),
            max_edits: 2,
            migration: false,
        }
    }

    fn blob<'a>(reader: &mut Reader<'a>) -> &'a [u8] {
        let length = VarU64::decode(reader).unwrap().0;
        reader.take(length as usize).unwrap()
    }

    fn rebound(mut header: BlockHeader, body: &[u8], detached: &[u8]) -> HeaderEnvelope {
        header.body_id = h(HashContext::BlockBody, body);
        header.package_bytes = (body.len() + detached.len()) as u64;
        let package = [body, detached].concat();
        header.part_root = merkle_root_iter(package.chunks(PART));
        HeaderEnvelope::new(BlockVersion::Active, header)
    }

    fn schedule() -> Schedule {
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
        Plan::new(&registry, 1, vec![0; registry.families().len()])
            .unwrap()
            .schedule(&registry)
            .unwrap()
    }

    struct Landing {
        header: BlockHeader,
        prefix: Vec<u8>,
        opening_offsets: [usize; 2],
        rows: Vec<u8>,
    }

    impl Landing {
        // Reuse the historical authority framing. Scores and reveal claims are
        // synthetic here so each malformed range can be committed independently.
        fn new(rules: &Rules, schedule: &Schedule, max_history: bool) -> Self {
            let mut fixture = parity_section(2);
            let mut header = BlockHeader::decode_exact(blob(&mut fixture)).unwrap();
            Hash::decode(&mut fixture).unwrap();
            List::<u64, 1544>::decode(&mut fixture).unwrap();
            let original = blob(&mut fixture);
            let (prefix, items, _) = BodyPrefix::read(
                original,
                &header,
                rules,
                &BTreeMap::new(),
                &bounds(),
                BlockVersion::Prepared,
            )
            .unwrap();
            let improvement = prefix.improvement.unwrap();
            let edit = &improvement.edits[0];
            let opening_at = edit.core.as_ptr() as usize - original.as_ptr() as usize;
            let accepted_end = original.len() - items.remaining();
            let authority_and_claims = &original[opening_at + edit.core.len()..accepted_end];
            let mut prefix = original[..opening_at - 1].to_vec();
            prefix[0] = 7;
            prefix.push(2);
            let opening_offsets = std::array::from_fn(|_| {
                let offset = prefix.len();
                prefix.extend(edit.opening.wire_for(TrainingVersion::Active));
                prefix.extend(authority_and_claims);
                offset
            });
            let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ORDINALS).unwrap();
            let mut rows = Vec::new();
            for comparison in 1..=2 {
                let mut position = 0;
                for (kind, quota) in QUOTAS.into_iter().enumerate() {
                    let checks: &[u64] = match kind {
                        9 | 15 => &[0],
                        16 => &[0, 0],
                        _ => &[],
                    };
                    let tokens: &[u32] = if kind < 17 {
                        &[]
                    } else if max_history {
                        &[0; 64]
                    } else {
                        &[0]
                    };
                    for _ in 0..quota {
                        layout
                            .write_row(
                                &mut rows,
                                comparison,
                                position,
                                [(0, checks); 2],
                                [tokens; 2],
                            )
                            .unwrap();
                        position += 1;
                    }
                }
                let tokens: &[u32] = if max_history { &[0; 128] } else { &[0] };
                for position in position..schedule.rows() {
                    layout
                        .write_row(&mut rows, comparison, position, [(0, &[]); 2], [tokens; 2])
                        .unwrap();
                }
            }
            // Framing and migration selection must use the actual Accepted count.
            header.gain = 0;
            header.item_count = 2 * schedule.rows();
            Self {
                header,
                prefix,
                opening_offsets,
                rows,
            }
        }

        fn frame(&self, count: u64, rows: &[u8], id: Hash, length: u64) -> Vec<u8> {
            let mut body = self.prefix.clone();
            for offset in self.opening_offsets {
                let mut reader = Reader::new(&body[offset..]);
                let mut opening =
                    RevealCore::decode_for(&mut reader, TrainingVersion::Active).unwrap();
                opening.payload = id;
                opening.length = length;
                body[offset..offset + RevealCore::BYTES]
                    .copy_from_slice(&opening.wire_for(TrainingVersion::Active));
            }
            VarU64(count).encode(&mut body);
            body.extend_from_slice(rows);
            body
        }
    }

    #[test]
    fn counts_and_spans_fail_before_detached_demand() {
        use nacre_codec::Error;

        let rules = rules();
        let schedule = schedule();
        let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
        let min = Landing::new(&rules, &schedule, false);
        let max = Landing::new(&rules, &schedule, true);
        let (min_bytes, max_bytes) = layout.pair_bounds();
        assert_eq!(min.rows.len() as u128, 2 * min_bytes);
        assert_eq!(max.rows.len() as u128, 2 * max_bytes);
        let expected = min.header.item_count;
        let reads = std::cell::Cell::new(0);
        let check = |claimed: u64, listed: u64, rows: &[u8]| {
            let mut fields = min.header.clone();
            fields.item_count = claimed;
            let raw = min.frame(listed, rows, [1; 32], 1);
            let head = rebound(fields, &raw, b"xx");
            contextual_ranges(
                &raw,
                &head,
                &rules,
                &BTreeMap::new(),
                bounds(),
                Some(layout),
                |_| {
                    reads.set(reads.get() + 1);
                    None
                },
            )
            .map(|_| ())
        };

        for (header, listed) in [
            (u64::MAX, u64::MAX),
            (expected - 1, expected),
            (expected + 1, expected),
            (expected, expected - 1),
            (expected, expected + 1),
            (expected, u64::MAX),
        ] {
            assert!(matches!(
                check(header, listed, &[]),
                Err(Failure::Encoding(Error::InvalidValue(
                    "comparison row count"
                )))
            ));
        }
        assert!(matches!(
            check(expected, expected, &min.rows[..min.rows.len() - 1]),
            Err(Failure::Encoding(Error::InvalidValue("item row span")))
        ));
        assert!(matches!(
            check(expected, expected, &[max.rows.as_slice(), &[0]].concat()),
            Err(Failure::Encoding(Error::InvalidValue("item row span")))
        ));

        // The extra history token puts this truncated row above the minimum
        // span. Its missing final byte must be caught by the row reader itself.
        let mut truncated = min.rows.clone();
        let tail = truncated.len() - 5;
        truncated[tail] = 2;
        truncated.extend([0; 3]);
        assert!(matches!(
            check(expected, expected, &truncated),
            Err(Failure::Encoding(Error::UnexpectedEof { .. }))
        ));
        assert_eq!(reads.get(), 0);
        for rows in [&min.rows, &max.rows] {
            assert!(matches!(
                check(expected, expected, rows),
                Err(Failure::Pending)
            ));
        }
        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn authenticated_occurrences_reread_exactly_across_joins() {
        let rules = rules();
        let schedule = schedule();
        let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
        let landing = Landing::new(&rules, &schedule, false);
        let count = landing.header.item_count;
        let body_len = landing.frame(count, &landing.rows, [0; 32], 0).len();
        let payload: Vec<u8> = (0..PART - body_len + 11).map(|i| (i % 251) as u8).collect();
        let id = h(HashContext::EditPayload, &payload);
        let detached = [&payload[..], &payload].concat();
        let raw = landing.frame(count, &landing.rows, id, payload.len() as u64);
        let head = rebound(landing.header.clone(), &raw, &detached);
        let starts = BTreeMap::new();
        let mut wrong_body = raw.clone();
        wrong_body[0] ^= 1;
        assert!(matches!(
            contextual_ranges(
                &wrong_body,
                &head,
                &rules,
                &starts,
                bounds(),
                Some(layout),
                |_| { panic!("detached lookup before authentication") }
            ),
            Err(Failure::Pending)
        ));
        let mut wrong_payload = payload.clone();
        wrong_payload[0] ^= 1;
        assert!(matches!(
            contextual_ranges(&raw, &head, &rules, &starts, bounds(), Some(layout), |_| {
                Some(&wrong_payload)
            }),
            Err(Failure::Pending)
        ));

        let reads = std::cell::Cell::new(0);
        let lookup = |requested: &Hash| {
            assert_eq!(requested, &id);
            reads.set(reads.get() + 1);
            Some(payload.as_slice())
        };
        for bytes in [
            head.fields().package_bytes - 1,
            head.fields().package_bytes + 1,
        ] {
            let mut fields = head.fields().clone();
            fields.package_bytes = bytes;
            let bad_length = HeaderEnvelope::new(BlockVersion::Active, fields);
            assert!(matches!(
                contextual_ranges(
                    &raw,
                    &bad_length,
                    &rules,
                    &starts,
                    bounds(),
                    Some(layout),
                    lookup
                ),
                Err(Failure::Invalid("package length"))
            ));
        }
        let check =
            |limits| contextual_ranges(&raw, &head, &rules, &starts, limits, Some(layout), lookup);
        let mut short = bounds();
        short.landing.as_mut().unwrap().payload = detached.len() as u128 - 1;
        assert!(matches!(
            check(short),
            Err(Failure::Invalid("landing package bytes"))
        ));
        assert_eq!(reads.get(), 0);
        let mut exact = bounds();
        exact.landing.as_mut().unwrap().payload = detached.len() as u128;
        let ranges = check(exact).unwrap();
        assert_eq!(reads.get(), 1);
        let expected = [&raw[..], &detached].concat();
        assert_eq!(ranges.len(), expected.len() as u64);
        assert_eq!(ranges.segments().count(), 3);
        for (part, bytes) in expected.chunks(PART).enumerate() {
            let mut reread = vec![0; bytes.len()];
            ranges
                .read_exact_at((part * PART) as u64, &mut reread)
                .unwrap();
            assert_eq!(reread, bytes);
        }
        for offset in [raw.len() - 1, PART - 1, raw.len() + payload.len() - 1] {
            let mut reread = [0; 3];
            ranges.read_exact_at(offset as u64, &mut reread).unwrap();
            assert_eq!(reread, expected[offset..offset + 3]);
        }
        let mut tail = [0xff; 1];
        ranges.read_exact_at(ranges.len() - 1, &mut tail).unwrap();
        assert_eq!(tail[0], *expected.last().unwrap());
        for offset in [ranges.len(), ranges.len() + 1, u64::MAX] {
            assert!(matches!(
                ranges.read_exact_at(offset, &mut tail),
                Err(Failure::Invalid("package range"))
            ));
            assert_eq!(tail[0], *expected.last().unwrap());
        }
        ranges.read_exact_at(ranges.len(), &mut []).unwrap();
        assert_eq!(reads.get(), 1);

        for length in [payload.len() - 1, payload.len() + 1] {
            let false_opening = landing.frame(count, &landing.rows, id, length as u64);
            let sized = rebound(landing.header.clone(), &false_opening, &vec![0; 2 * length]);
            assert!(matches!(
                contextual_ranges(
                    &false_opening,
                    &sized,
                    &rules,
                    &starts,
                    bounds(),
                    Some(layout),
                    |_| Some(payload.as_slice())
                ),
                Err(Failure::Invalid("signed payload length"))
            ));
        }

        let mut fields = head.fields().clone();
        fields.part_root[0] ^= 1;
        let bad_root = HeaderEnvelope::new(BlockVersion::Active, fields);
        assert!(matches!(
            contextual_ranges(
                &raw,
                &bad_root,
                &rules,
                &starts,
                bounds(),
                Some(layout),
                lookup
            ),
            Err(Failure::Invalid("package parts root"))
        ));
    }
}
