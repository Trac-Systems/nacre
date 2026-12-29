mod pages {
    use std::{cell::Cell, io::Read};

    use nacre_codec::{
        Decode, Encode, Hash, HashContext, Hasher, ListProof, Reader, VarU64, exam::QUOTAS, h,
    };
    use nacre_p2p::{
        Find, Inv, Net,
        gossip::transport_hasher,
        sample::{
            ActiveComparisonContext, ComparisonContext, ComparisonPages, SINGLE_ROW_KEY,
            SampleHeader, verify_active_page, verify_comparison,
        },
    };
    use nacre_rules::outcome::{Plan, Registry, Schedule};
    use serde_json::Value;

    use super::super::Temp;
    use crate::node::{
        Failure,
        policy1::{
            page,
            row::{ItemRows, RowLayout},
        },
    };
    use crate::{BlockVersion, ComparisonShape, HeaderEnvelope, OrderParameters};

    const ROWS: u64 = 2104;
    const PREFIX: usize = 147;
    const DISPUTE_PREFIX: usize = 34;

    fn hex(value: &Value) -> Vec<u8> {
        let wire = value.as_str().unwrap();
        (0..wire.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wire[i..i + 2], 16).unwrap())
            .collect()
    }

    fn inv(net: Net, wire: &[u8]) -> Inv {
        let mut digest = transport_hasher(72).unwrap();
        digest.update(wire);
        Inv {
            net,
            kind: 72,
            id: digest.finalize(),
            length: wire.len() as u64,
        }
    }

    #[derive(Default)]
    struct Reads {
        calls: Cell<u64>,
        bytes: Cell<usize>,
        peak: Cell<usize>,
    }

    struct Metered<'a, R> {
        wire: R,
        reads: &'a Reads,
    }

    impl<R: Read> Read for Metered<'_, R> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let bytes = self.wire.read(out)?;
            self.reads.calls.set(self.reads.calls.get() + 1);
            self.reads.bytes.set(self.reads.bytes.get() + bytes);
            self.reads.peak.set(self.reads.peak.get().max(bytes));
            Ok(bytes)
        }
    }

    struct Fixture {
        vectors: Value,
        body: Vec<u8>,
        first_row: usize,
        header: HeaderEnvelope,
        draw: Hash,
        models: [Hash; 2],
        schedule: Schedule,
        ordinals: Vec<u32>,
        stored: Vec<(u8, u32)>,
    }

    impl Fixture {
        fn open() -> Self {
            let vectors: Value = serde_json::from_str(include_str!(
                "../../../../../../reference/traces-node/forks/forks.json"
            ))
            .unwrap();
            let block = &vectors["blocks"]["thinking"];
            let header = HeaderEnvelope::decode_bounded(
                &hex(&block["header"]),
                &OrderParameters::private_tiny(),
            )
            .unwrap();
            let mut reader = Reader::new(include_bytes!(
                "../../../../../../reference/traces-node/forks/honest-body.zre"
            ));
            let mut body = Vec::new();
            while reader.remaining() != 0 {
                let literals = VarU64::decode(&mut reader).unwrap().0 as usize;
                body.extend_from_slice(reader.take(literals).unwrap());
                let zeros = VarU64::decode(&mut reader).unwrap().0 as usize;
                body.resize(body.len() + zeros, 0);
            }
            // This Python sibling differs only within its last row.
            let fault = hex(&block["faults"][0]["row"]);
            let last = body.len() - fault.len();
            body[last..].copy_from_slice(&fault);
            assert_eq!(h(HashContext::BlockBody, &body), header.fields().body_id);

            let context = &vectors["context"];
            let draw = hex(&context["draw"]).try_into().unwrap();
            let models = ["before", "after"].map(|name| hex(&context[name]).try_into().unwrap());
            let ordinals: Vec<_> = hex(&context["ordinals"])
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_le_bytes)
                .collect();
            let stored = QUOTAS
                .into_iter()
                .enumerate()
                .flat_map(|(kind, count)| std::iter::repeat_n(kind as u8, count as usize))
                .zip(ordinals.iter().copied())
                .collect();
            let mut families = Registry::launch().families().to_vec();
            for family in &mut families {
                family.enabled = true;
            }
            let registry = Registry::new(families).unwrap();
            let schedule = Plan::new(&registry, 1, vec![0; 32])
                .unwrap()
                .schedule(&registry)
                .unwrap();
            assert_eq!(schedule.rows(), ROWS);
            let first_row = block["items_offset"].as_u64().unwrap() as usize;
            Self {
                vectors,
                body,
                first_row,
                header,
                draw,
                models,
                schedule,
                ordinals,
                stored,
            }
        }

        fn wire(&self) -> &[u8] {
            &self.body[self.first_row..]
        }

        fn sample(&self) -> SampleHeader {
            let h = self.header.fields();
            SampleHeader {
                net: Net {
                    network: h.network,
                    fork: h.fork,
                },
                block: self.header.id(),
                package_bytes: h.package_bytes,
                part_root: h.part_root,
                item_count: h.item_count,
                item_root: h.item_root,
            }
        }

        fn context(&self) -> ActiveComparisonContext<'_> {
            ActiveComparisonContext {
                block: self.header.id(),
                draw: self.draw,
                schedule: &self.schedule,
                stored: &self.stored,
                endpoints: &self.models,
                migration: false,
            }
        }

        fn shape(&self) -> ComparisonShape {
            ComparisonShape::regular(BlockVersion::Active, Some(&self.schedule), 1).unwrap()
        }

        fn layout(&self) -> RowLayout<'_> {
            RowLayout::new(BlockVersion::Active, Some(&self.schedule), &self.ordinals).unwrap()
        }

        fn get(&self, query: Find, limit: usize, reads: &Reads) -> crate::node::Result<Vec<u8>> {
            page::encode(
                query,
                self.header.fields(),
                page::Source {
                    wire: Metered {
                        wire: self.wire(),
                        reads,
                    },
                    length: self.wire().len() as u64,
                    shape: self.shape(),
                    layout: self.layout(),
                    draw: self.draw,
                    models: &self.models,
                    package: page::RetainedPackage::exact(self.header.fields().package_bytes),
                },
                limit,
            )
        }
    }

    fn find(block: Hash, index: u64, key: Hash) -> Find {
        Find {
            request: index + 1,
            kind: 72,
            anchor: block,
            index,
            key,
        }
    }

    #[test]
    fn retained_rows_reassemble_in_68_pages_with_exact_python_paths() {
        let fixture = Fixture::open();
        let header = fixture.sample();
        let context = fixture.context();
        let mut sequence = ComparisonPages::new(header, &context, 0).unwrap();
        let reads = Reads::default();
        let dir = Temp::new();
        let mut node = dir.current_node();
        let input = crate::node::BlockInput {
            header: fixture.header.encode_to_vec(),
            body: fixture.body.clone(),
            payloads: Default::default(),
        };
        let registered = crate::node::archive::RegistrationSummary::checked(
            fixture.header.fields().height,
            header.block,
            &[],
        );
        let record = node
            .archive
            .block(
                &input,
                None,
                registered,
                &fixture.models,
                node.env.capacity_source.as_ref(),
                || Ok(()),
            )
            .unwrap();
        let pages = crate::node::archive::with_body_stream(
            node.archive.directory(),
            &header.block,
            record,
            |body| {
                let prefix = std::io::copy(
                    &mut (&mut *body).take(fixture.first_row as u64),
                    &mut std::io::sink(),
                )?;
                assert_eq!(prefix, fixture.first_row as u64);
                page::encode_batch(
                    find(header.block, 0, [0; 32]),
                    fixture.header.fields(),
                    page::Source {
                        wire: Metered {
                            wire: body,
                            reads: &reads,
                        },
                        length: fixture.wire().len() as u64,
                        shape: fixture.shape(),
                        layout: fixture.layout(),
                        draw: fixture.draw,
                        models: &fixture.models,
                        package: page::RetainedPackage::exact(
                            fixture.header.fields().package_bytes,
                        ),
                    },
                )
            },
        )
        .unwrap()
        .unwrap();
        let mut sent = 0;
        let mut exact_rows = ItemRows::new(
            fixture.wire(),
            ROWS,
            fixture.shape(),
            Some(fixture.layout()),
        )
        .unwrap();
        let mut lengths = Vec::new();
        let expected = fixture.vectors["exchanges"]["pages"].as_array().unwrap();
        assert_eq!(pages.len(), expected.len());
        for (wire, record) in pages.iter().zip(expected) {
            let first = sequence.next_index().unwrap();
            let query = find(header.block, first, [0; 32]);
            let ad = inv(header.net, wire);
            assert_eq!(Some(first), record["index"].as_u64());
            assert_eq!(ad.id.as_slice(), hex(&record["inv"]));
            assert_eq!(Some(ad.length), record["length"].as_u64());
            let verified = sequence.accept(query, ad, wire).unwrap();
            let mut encoded = Reader::new(&wire[PREFIX..]);
            for row in &verified {
                let expected = exact_rows.next().unwrap().unwrap();
                assert_eq!(row.kind, expected.kind);
                let raw = encoded.take(DISPUTE_PREFIX + expected.raw.len()).unwrap();
                assert_eq!(&raw[DISPUTE_PREFIX..], expected.raw);
                let path = ListProof::decode(&mut encoded).unwrap();
                assert_eq!((path.index(), path.count()), (expected.position, ROWS));
            }
            assert_eq!(encoded.remaining(), 0);
            lengths.push(verified.len());
            sent += wire.len();
        }
        assert_eq!(lengths, [vec![31; 67], vec![27]].concat());
        assert_eq!(sequence.next_index(), None);
        assert!(exact_rows.next().is_none());
        assert_eq!(reads.bytes.get(), fixture.wire().len());
        assert!(reads.peak.get() <= 2 * page::MAX_ROW);
        println!(
            "scans=1 record bytes={} item bytes={} item reads={} largest item read={} wire bytes={sent}",
            record.bytes,
            reads.bytes.get(),
            reads.calls.get(),
            reads.peak.get()
        );
    }

    #[test]
    fn active_selectors_and_later_reply_failures_preserve_first_gap() {
        let fixture = Fixture::open();
        let header = fixture.sample();
        let context = fixture.context();
        let mut sequence = ComparisonPages::new(header, &context, 0).unwrap();
        let reads = Reads::default();
        let get = |index, key| {
            let query = find(header.block, index, key);
            let wire = fixture.get(query, usize::MAX, &reads).unwrap();
            (query, inv(header.net, &wire), wire)
        };
        let (first, ad, wire) = get(0, [0; 32]);
        assert_eq!(sequence.accept(first, ad, &wire).unwrap().len(), 31);
        let (gap, ad_gap, skipped) = get(62, [0; 32]);
        assert!(sequence.accept(gap, ad_gap, &skipped).is_err());
        assert!(sequence.accept(first, ad, &wire).is_err());
        let (next, good, original) = get(31, [0; 32]);
        for offset in [34, 66, 98, 130, 138] {
            let mut wrong = original.clone();
            wrong[offset] ^= 1;
            assert!(
                sequence
                    .accept(next, inv(header.net, &wrong), &wrong)
                    .is_err()
            );
        }
        for count in [30, 32] {
            let mut wrong = original.clone();
            wrong[PREFIX - 1] = count;
            assert!(
                sequence
                    .accept(next, inv(header.net, &wrong), &wrong)
                    .is_err()
            );
        }
        let mut rows = ItemRows::new(
            fixture.wire(),
            ROWS,
            fixture.shape(),
            Some(fixture.layout()),
        )
        .unwrap();
        let first_row = rows.nth(31).unwrap().unwrap();
        let mut next_record =
            Reader::new(&original[PREFIX + DISPUTE_PREFIX + first_row.raw.len()..]);
        ListProof::decode(&mut next_record).unwrap();
        let second = original.len() - next_record.remaining();
        let mut duplicated = original.clone();
        let (part, region) = duplicated.split_at_mut(second);
        region[..second - PREFIX].copy_from_slice(&part[PREFIX..]);
        assert!(
            sequence
                .accept(next, inv(header.net, &duplicated), &duplicated)
                .is_err()
        );
        assert_eq!(sequence.next_index(), Some(31));
        assert_eq!(sequence.accept(next, good, &original).unwrap().len(), 31);

        for (index, count) in [(2072, 31), (2073, 31), (2074, 30), (2103, 1)] {
            let (query, ad, wire) = get(index, [0; 32]);
            assert_eq!(
                verify_active_page(&header, query, ad, &wire, Some(&context))
                    .unwrap()
                    .len(),
                count
            );
        }
        for index in [0, 1543, 1544, ROWS - 1] {
            let (query, ad, wire) = get(index, SINGLE_ROW_KEY);
            for context in [Some(&context), None] {
                assert_eq!(
                    verify_active_page(&header, query, ad, &wire, context)
                        .unwrap()
                        .len(),
                    1
                );
            }
            let legacy = ComparisonContext {
                draw: fixture.draw,
                before: fixture.models[0],
                after: fixture.models[1],
                migration: false,
                entries: &fixture.stored,
            };
            assert!(
                verify_comparison(
                    &header,
                    find(header.block, index / ROWS, [0; 32]),
                    ad,
                    &wire,
                    &legacy
                )
                .is_err()
            );
            assert!(
                verify_active_page(
                    &header,
                    Find {
                        key: [2; 32],
                        ..query
                    },
                    ad,
                    &wire,
                    Some(&context)
                )
                .is_err()
            );
            for limit in [wire.len() - 1, wire.len(), wire.len() + 1] {
                assert_eq!(
                    fixture.get(query, limit, &reads).is_ok(),
                    limit >= wire.len()
                );
            }
        }
        let before = reads.bytes.get();
        for query in [
            find(header.block, ROWS, [0; 32]),
            Find {
                index: u64::MAX,
                ..first
            },
            find(header.block, 0, [2; 32]),
        ] {
            assert!(fixture.get(query, usize::MAX, &reads).is_err());
        }
        assert_eq!(before, reads.bytes.get());
    }

    #[test]
    fn migration_page_binds_comparison_zero_and_promoted_tail() {
        let fixture = Fixture::open();
        let mut header = fixture.header.fields().clone();
        let registry = Registry::launch();
        let schedule = Plan::initial(&registry).schedule(&registry).unwrap();
        let shape = ComparisonShape::migration();
        let count = shape.item_count();
        let mut wire = VarU64(count).encode_to_vec();
        let draw = [42; 32];
        let mut prefix = Hasher::new(HashContext::ExamResult);
        prefix.update(&3u16.to_le_bytes());
        prefix.update(&draw);
        for id in fixture.models {
            prefix.update(&id);
        }
        let source = ItemRows::new(
            fixture.wire(),
            ROWS,
            fixture.shape(),
            Some(fixture.layout()),
        )
        .unwrap();
        let mut ids = Vec::new();
        for row in source.take(count as usize) {
            let row = row.unwrap();
            let start = wire.len();
            0u64.encode(&mut wire);
            wire.extend_from_slice(&row.raw[8..]);
            let mut result = prefix.clone();
            result.update(&wire[start..]);
            ids.push(result.finalize());
        }
        header.item_count = count;
        header.item_root = nacre_codec::merkle_root_iter(ids);
        let block = HeaderEnvelope::new(BlockVersion::Active, header.clone()).id();
        let sample = SampleHeader {
            block,
            item_count: count,
            item_root: header.item_root,
            ..fixture.sample()
        };
        let context = ActiveComparisonContext {
            block,
            draw,
            schedule: &schedule,
            migration: true,
            ..fixture.context()
        };
        let query = find(block, count - 2, [0; 32]);
        let layout =
            RowLayout::new(BlockVersion::Active, Some(&schedule), &fixture.ordinals).unwrap();
        let encode = |root: &crate::BlockHeader| {
            page::encode(
                query,
                root,
                page::Source {
                    wire: wire.as_slice(),
                    length: wire.len() as u64,
                    shape,
                    layout,
                    draw,
                    models: &fixture.models,
                    package: page::RetainedPackage::exact(root.package_bytes),
                },
                usize::MAX,
            )
        };
        let page = encode(&header).unwrap();
        assert_eq!(
            u64::from_le_bytes(
                page[PREFIX + DISPUTE_PREFIX..PREFIX + DISPUTE_PREFIX + 8]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        let ad = inv(sample.net, &page);
        assert_eq!(
            verify_active_page(&sample, query, ad, &page, Some(&context))
                .unwrap()
                .len(),
            2
        );
        let regular = ActiveComparisonContext {
            migration: false,
            ..context
        };
        assert!(verify_active_page(&sample, query, ad, &page, Some(&regular)).is_err());
        header.item_root[0] ^= 1;
        assert!(matches!(
            encode(&header),
            Err(Failure::Invalid("retained item root"))
        ));
    }

    #[test]
    fn prepared_offsets_and_active_indices_select_distinct_ranges() {
        let fixture = Fixture::open();
        let old_rows = ItemRows::new(
            fixture.wire(),
            ROWS,
            fixture.shape(),
            Some(fixture.layout()),
        )
        .unwrap()
        .take(1544)
        .map(|row| row.unwrap().raw)
        .collect::<Vec<_>>();
        let [before, after] = fixture.models;
        let migration_model = [7; 32];
        let mut prepared = Vec::new();
        let mut ids = Vec::new();
        for comparison in [1u64, 2] {
            let mut prefix = Hasher::new(HashContext::ExamResult);
            prefix.update(&2u16.to_le_bytes());
            prefix.update(&fixture.draw);
            if comparison == 1 {
                prefix.update(&before);
                prefix.update(&after);
            } else {
                prefix.update(&after);
                prefix.update(&migration_model);
            }
            for (position, row) in old_rows.iter().enumerate() {
                let mut narrow = comparison.encode_to_vec();
                (position as u16).encode(&mut narrow);
                narrow.extend_from_slice(&row[16..]);
                let mut id = prefix.clone();
                id.update(&narrow);
                ids.push(id.finalize());
                if comparison == 2 {
                    prepared.push(narrow);
                }
            }
        }
        let mut header = fixture.sample();
        header.item_count = ids.len() as u64;
        header.item_root = nacre_codec::merkle_root_iter(ids.iter());
        let mut legacy = 1u16.encode_to_vec();
        for hash in [header.block, fixture.draw, after, migration_model] {
            hash.encode(&mut legacy);
        }
        VarU64(1544).encode(&mut legacy);
        for (position, row) in prepared.into_iter().enumerate() {
            2u16.encode(&mut legacy);
            header.block.encode(&mut legacy);
            legacy.extend(row);
            ListProof::build(&ids, 1544 + position as u64)
                .unwrap()
                .encode(&mut legacy);
        }
        let context = ComparisonContext {
            draw: fixture.draw,
            before: after,
            after: migration_model,
            migration: false,
            entries: &fixture.stored,
        };
        let ad = inv(header.net, &legacy);
        for offset in [0, 1, 2, 1544] {
            assert_eq!(
                verify_comparison(
                    &header,
                    find(header.block, offset, [0; 32]),
                    ad,
                    &legacy,
                    &context
                )
                .is_ok(),
                offset == 1
            );
        }
        assert!(
            verify_comparison(
                &header,
                find(header.block, 1, SINGLE_ROW_KEY),
                ad,
                &legacy,
                &context,
            )
            .is_err()
        );
        let query = find(fixture.header.id(), 1, [0; 32]);
        let active = fixture.get(query, usize::MAX, &Reads::default()).unwrap();
        assert!(
            verify_active_page(
                &fixture.sample(),
                query,
                inv(fixture.sample().net, &active),
                &active,
                Some(&fixture.context()),
            )
            .is_ok()
        );
    }
}
