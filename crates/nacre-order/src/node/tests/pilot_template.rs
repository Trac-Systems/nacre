use super::*;
use crate::{HEADER_PREFIX_BYTES, Rejection};

fn finish_work(input: &BlockInput, key: &Hash) -> (BlockInput, BlockHeader) {
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let header = crate::work::mine_for_test(header, key);
    let input = BlockInput {
        header: header.encode_to_vec(),
        body: input.body.clone(),
        payloads: input.payloads.clone(),
    };
    nacre_rules::verify_work_bytes(key, &input.header, header.work).unwrap();
    (input, header)
}

#[test]
fn pilot_template_read_published_with_other_staged_tips() {
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = node.tip().release.block_id;
    let first = node
        .stage(payment(&node, genesis, [1; 32], &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let ancestor = node.read(Select::Head).unwrap().snapshot();
    let head = node
        .stage(payment(&node, first, [1; 32], &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let published = node.read(Select::Head).unwrap().snapshot();
    let expected = node
        .read_on(ancestor, Select::Head)
        .unwrap()
        .inputs()
        .unwrap()
        .header
        .clone();
    for other in 0..=12 {
        if other > 0 {
            let sibling = payment(&node, genesis, [other + 1; 32], &[]).unwrap();
            node.stage(sibling).unwrap();
        }
        if [0, 1, 4, 8, 12].contains(&other) {
            assert_eq!(node.cursors.len(), usize::from(other) + 1);
            CURSOR_VISITS.set(0);
            let current = node.read(Select::Head).unwrap();
            assert_eq!(current.snapshot(), published);
            assert_eq!(current.at().block_id, head);
            let pinned = node.read_on(ancestor, Select::At(ancestor.head)).unwrap();
            assert_eq!(pinned.snapshot(), ancestor);
            assert_eq!(pinned.inputs().unwrap().header, expected);
            assert!(matches!(
                node.read_on(ancestor, Select::Height(2)),
                Err(Failure::NotFound)
            ));
            assert_eq!(CURSOR_VISITS.get(), 0);
        }
    }
}

#[test]
fn pilot_template_empty_follower() {
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let bundle = tiny_genesis::genesis(&table);
    let open = |dir: &Temp, splits| {
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, splits).unwrap()
    };
    let builder_dir = Temp::new();
    let builder = open(&builder_dir, vec![]);
    let pin = builder.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let payout = [0x73; 32];
    let order = pin.order;
    let median = order.median_at(parent.head.height).unwrap();
    let latest = median + order.active().parameters.get("BlockDrift");
    let time = median + 600_000;
    let before = builder.tip();
    let checkpoint = builder.checkpoint();
    let journal_entries = std::fs::read_dir(builder_dir.0.join("chain"))
        .unwrap()
        .count();

    for rejected_time in [median, latest + 1] {
        assert!(matches!(
            builder.prepare_empty_block(parent, payout, rejected_time),
            Err(Failure::Encoding(Error::InvalidValue("block median time")))
        ));
    }
    let (at_limit, _, _) = builder.prepare_empty_block(parent, payout, latest).unwrap();
    assert_eq!(
        BlockHeader::decode_exact(&at_limit.header).unwrap().time_ms,
        latest
    );

    let (template, bound_parent, work_key) =
        builder.prepare_empty_block(parent, payout, time).unwrap();
    assert_eq!(bound_parent, parent);
    assert_eq!(work_key, order.next_work_key().unwrap());
    assert_eq!(work_key, parent.head.block_id);
    assert_eq!(template.header.len(), 591);
    assert_eq!(template.body, [6, 0, 0, 0, 0, 0, 0]);
    assert!(template.payloads.is_empty());
    let header = BlockHeader::decode_exact(&template.header).unwrap();
    assert_eq!(header.time_ms, time);
    assert_eq!(header.producer, payout);
    assert_eq!(header.work, 1);
    assert_eq!(header.nonce, 0);
    assert_eq!(header.bond, 0);
    assert!(header.score_auth.is_none());
    assert_eq!((header.tx_count, header.item_count, header.gain), (0, 0, 0));
    let empty = h(HashContext::MerkleEmpty, &[]);
    assert_eq!(
        [
            header.tx_root,
            header.witness_root,
            header.receipt_root,
            header.item_root
        ],
        [empty; 4]
    );
    assert_eq!(
        header.part_root,
        nacre_codec::merkle_root(&[&template.body])
    );
    assert_eq!(header.package_bytes, 7);
    assert_eq!(header.encoded_len() as u64 + header.package_bytes, 598);

    let fixture = payment(&builder, parent.head.block_id, payout, &[]).unwrap();
    assert_eq!(
        template.header[..HEADER_PREFIX_BYTES],
        fixture.header[..HEADER_PREFIX_BYTES]
    );
    assert_eq!(template.body, fixture.body);
    assert!(Arc::ptr_eq(&before, &builder.tip()));
    assert_eq!(builder.checkpoint(), checkpoint);
    assert_eq!(builder.nodes.len(), 1);
    assert_eq!(builder.cursors.len(), 1);
    assert_eq!(builder.cursors[&parent.head.block_id].chainwork(), 0);
    assert!(builder.inputs.is_empty());
    assert_eq!(
        std::fs::read_dir(builder_dir.0.join("chain"))
            .unwrap()
            .count(),
        journal_entries
    );

    let split_dir = Temp::new();
    let proposal = [1; 32];
    let mut split_wire = vec![1, 0];
    parent.head.network.encode(&mut split_wire);
    parent.head.fork.encode(&mut split_wire);
    1u64.encode(&mut split_wire);
    proposal.encode(&mut split_wire);
    0u32.encode(&mut split_wire);
    let split = open(
        &split_dir,
        vec![Rejection {
            activation: 1,
            parent: parent.head.block_id,
            proposal,
            artifact: None,
            digest: h(HashContext::ForkId, &split_wire),
        }],
    );
    assert!(matches!(
        split.prepare_empty_block(parent, payout, time),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        split.prepare_empty_block(split.read(Select::Head).unwrap().snapshot(), payout, time),
        Err(Failure::Invalid("scheduled transition"))
    ));

    let (mined, solved) = finish_work(&template, &work_key);
    let first_dir = Temp::new();
    let follower_dir = Temp::new();
    let mut first = open(&first_dir, vec![]);
    let mut follower = open(&follower_dir, vec![]);
    let id = first.stage(mined.clone()).unwrap();
    assert_eq!(id, solved.id());
    let (before_follow, _, _) = first.prepare_empty_block(parent, payout, time).unwrap();
    assert_eq!(before_follow.header, template.header);
    assert_eq!(before_follow.body, template.body);
    first.follow([]).unwrap();
    assert!(matches!(
        first.prepare_empty_block(parent, payout, time),
        Err(Failure::WrongBranch)
    ));

    let mut changed = solved.clone();
    changed.state[0] ^= 1;
    let wrong = {
        let mut copy = mined.clone();
        copy.header = changed.encode_to_vec();
        copy
    };
    let (wrong, wrong_header) = finish_work(&wrong, &work_key);
    assert_ne!(wrong_header.id(), id);
    assert_ne!(wrong_header.state, solved.state);
    assert!(matches!(
        follower.stage(wrong),
        Err(Failure::Invalid("header commitments"))
    ));
    follower.follow([]).unwrap();
    assert_eq!(follower.read(Select::Head).unwrap().snapshot(), parent);
    assert_eq!(follower.checkpoint(), checkpoint);

    assert_eq!(follower.stage(mined.clone()).unwrap(), id);
    follower.follow([]).unwrap();
    drop(follower);
    let follower = open(&follower_dir, vec![]);
    let first_tip = first.tip();
    let follower_tip = follower.tip();
    assert_eq!(follower_tip.release, first_tip.release);
    assert_eq!(follower_tip.release.block_id, id);
    assert_eq!(follower_tip.chainwork, first_tip.chainwork);
    assert_eq!(follower_tip.chainwork, u128::from(solved.work));
    assert_eq!(
        follower_tip.ledger.ledger().root(),
        first_tip.ledger.ledger().root()
    );
    assert_eq!(
        follower_tip.ledger.state().hash(),
        first_tip.ledger.state().hash()
    );
    assert_eq!(follower_tip.ledger.state().hash(), solved.state);
    assert_eq!(follower_tip.release.point.model, solved.model);
    assert_eq!(
        follower_tip.ledger.state().minimum,
        before.ledger.state().minimum
    );
    assert_eq!(follower_tip.budget.checked_package_parts, 1);
    assert_eq!(
        follower_tip.budget.checked_package_parts,
        first_tip.budget.checked_package_parts
    );
    assert_eq!(follower.checkpoint(), first.checkpoint());
    let follower_pin = follower.read(Select::Head).unwrap();
    assert_eq!(
        follower_pin.header(),
        first.read(Select::Head).unwrap().header()
    );
    assert_eq!(follower_pin.header(), Some(&solved));
    let inputs = follower_pin.inputs().unwrap();
    assert_eq!(inputs.header, mined.header);
    assert_eq!(inputs.body, mined.body);
    assert!(inputs.payloads.is_empty());
}

#[test]
fn pilot_template_registration_queue() {
    use nacre_codec::VarU64;
    use std::fs;

    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let bundle = tiny_genesis::genesis(&table);
    let open =
        |dir: &Temp| Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let builder_dir = Temp::new();
    let follower_dir = Temp::new();
    let mut builder = open(&builder_dir);
    let mut follower = open(&follower_dir);
    let origin = builder.read(Select::Head).unwrap().snapshot();
    let time = bundle.genesis.time_ms + 600_000;
    let payout = [0x73; 32];
    let (main, branch) = {
        let branches = [payout, [0x74; 32]].map(|producer| {
            let (input, _, key) = builder.prepare_empty_block(origin, producer, time).unwrap();
            finish_work(&input, &key)
        });
        let [first, second] = branches;
        if first.1.id() > second.1.id() {
            (first, second)
        } else {
            (second, first)
        }
    };
    let main_id = builder.stage(main.0.clone()).unwrap();
    builder.follow([]).unwrap();
    let head = builder.read(Select::Head).unwrap().snapshot();
    let before = builder.tip();
    let checkpoint = builder.checkpoint();
    let manifest = builder
        .env
        .store
        .read_manifest(before.release.point.model)
        .unwrap();
    let edit = tiny_genesis::model_edit(&manifest, 0, 0.25, false);
    let a = tiny_genesis::mining_key();
    let b = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
    let c = HybridSecretKey::from_seeds(&[12; 32], &[13; 32]).unwrap();
    let sign =
        |anchor, key| tiny_genesis::signed_training(&builder, anchor, key, &edit, None, None);
    let early = sign(origin.head.block_id, &a);
    let early_other = sign(origin.head.block_id, &c);
    let late = sign(main_id, &a);
    let late_other = sign(main_id, &b);
    let order = builder.prefix(main_id).unwrap();
    let starts: BTreeMap<_, _> = order
        .registrations()
        .unwrap()
        .into_iter()
        .map(|(_, start)| (start.heights.start, start))
        .collect();
    assert_eq!(starts.keys().copied().collect::<Vec<_>>(), [1, 2]);
    let rules = &before.rules;
    // Replace the proof with a canonically framed proof for another author.
    let mut bad = body::Registration::read(&mut Reader::new(&early.signed), rules, &starts)
        .unwrap()
        .core
        .to_vec();
    let other =
        body::Registration::read(&mut Reader::new(&late_other.signed), rules, &starts).unwrap();
    VarU64(other.authority.len() as u64).encode(&mut bad);
    bad.extend_from_slice(other.authority);
    bad.push(0);
    let bad_id = h(HashContext::Commit, &bad);
    let (opening, proof) = early.reveal_proof([9; 32], &a);
    assert_eq!(opening.commit, h(HashContext::Commit, &early.signed));
    assert_eq!(opening.payload, h(HashContext::EditPayload, &early.raw));
    assert_eq!(opening.length, early.raw.len() as u64);
    assert_eq!(opening.draw, [9; 32]);
    assert!(proof.initial.is_some());

    let candidates = [
        late_other.signed.as_slice(),
        early.signed.as_slice(),
        bad.as_slice(),
        early_other.signed.as_slice(),
        late.signed.as_slice(),
        early.signed.as_slice(),
    ];
    let mut sorted = candidates.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    check_registration_queue_limits(rules, &starts, candidates);

    let mut trailing = early.signed.clone();
    trailing.push(0);
    let prepare = |signed: &[&[u8]]| {
        builder.prepare_registration_block(head, payout, time + 600_000, signed.iter().copied())
    };
    assert!(matches!(
        prepare(&[&trailing]),
        Err(Failure::Invalid("registration trailing bytes"))
    ));
    let manifest_path = builder.env.store.manifest_path(manifest.model_hash());
    let withheld = manifest_path.with_extension("withheld");
    fs::rename(&manifest_path, &withheld).unwrap();
    let pending = prepare(&candidates);
    fs::rename(&withheld, &manifest_path).unwrap();
    assert!(matches!(pending, Err(Failure::Pending)));

    let (template, bound, work_key, selected) = prepare(&candidates).unwrap();
    let (retry, _, retry_key, retry_ids) = prepare(&sorted).unwrap();
    assert_eq!(bound, head);
    assert_eq!(retry_key, work_key);
    assert_eq!(retry_ids, selected);
    assert_eq!(retry.header, template.header);
    assert_eq!(retry.body, template.body);
    assert!(Arc::ptr_eq(&before, &builder.tip()));
    assert_eq!(builder.checkpoint(), checkpoint);
    for &record in &sorted {
        let id = h(HashContext::Commit, record);
        assert!(before.live_registrations.get(&id).is_none());
    }

    let header = BlockHeader::decode_exact(&template.header).unwrap();
    let bounds = |live| body::BodyBounds {
        live,
        landing: None,
        max_edits: 0,
        migration: false,
    };
    let decode = |input: &BlockInput| {
        let body = Body::read_with_bounds(
            &input.body,
            &header,
            rules,
            &starts,
            bounds(order.ordinary_wire_limits().unwrap()),
        )
        .unwrap();
        assert!(body.txs.is_empty());
        assert!(body.transition.is_none());
        assert!(body.improvement.is_none());
        assert!(body.items.is_empty());
        assert!(input.payloads.is_empty());
        assert!(
            body.registrations
                .iter()
                .map(|record| record.raw)
                .eq(sorted.iter().copied())
        );
    };
    decode(&template);
    let same_author_winner = early.signed.as_slice().min(&late.signed);
    let mut winners = [same_author_winner, &early_other.signed, &late_other.signed]
        .map(|wire| h(HashContext::Commit, wire));
    winners.sort_unstable();
    assert_eq!(selected, winners);

    // Both branches use the same work key. The replacement still invalidates
    // the old parent pin and the commitments anchored at its height 1.
    let branch_dir = Temp::new();
    let mut branch_builder = open(&branch_dir);
    assert_eq!(branch_builder.stage(main.0.clone()).unwrap(), main_id);
    branch_builder.follow([]).unwrap();
    let old_head = branch_builder.read(Select::Head).unwrap().snapshot();
    assert_eq!(old_head, head);
    assert_eq!(branch_builder.stage(branch.0).unwrap(), branch.1.id());
    branch_builder.follow([]).unwrap();
    let replacement = branch_builder.read(Select::Head).unwrap().snapshot();
    assert_eq!(replacement.head.block_id, branch.1.id());
    assert_ne!(replacement.revision, head.revision);
    assert!(matches!(
        branch_builder.prepare_registration_block(
            old_head,
            payout,
            time + 600_000,
            sorted.iter().copied()
        ),
        Err(Failure::WrongBranch)
    ));
    let (replacement_input, _, replacement_key, replacement_ids) = branch_builder
        .prepare_registration_block(replacement, payout, time + 600_000, sorted.iter().copied())
        .unwrap();
    assert_eq!(replacement_key, work_key);
    let replacement_header = BlockHeader::decode_exact(&replacement_input.header).unwrap();
    let replacement_body =
        tiny_genesis::score_body(&branch_builder, &replacement_header, &replacement_input);
    assert!(replacement_body.registrations.iter().map(|r| r.raw).eq(
        sorted.iter().copied().filter(|wire| {
            nacre_rules::trials::decode_context(&mut Reader::new(wire))
                .unwrap()
                .start
                == 1
        })
    ));
    assert_eq!(replacement_ids.len(), 2);
    assert!(
        replacement_body
            .registrations
            .iter()
            .all(|r| r.parsed.context.anchor == origin.head.block_id)
    );

    // The follower reads independent exact owner copies of both heights.
    let copies = Temp::new();
    archive::private_dir(&copies.0).unwrap();
    let (mined, solved) = finish_work(&template, &work_key);
    for (input, header) in [(&main.0, &main.1), (&mined, &solved)] {
        let header_path = copies.0.join("header");
        let body_path = copies.0.join("body");
        let pin = follower.read(Select::Head).unwrap();
        let parent = &pin.entry.state;
        let starts = pin
            .order
            .registrations()
            .unwrap()
            .into_iter()
            .map(|(_, start)| (start.heights.start, start))
            .collect();
        fs::write(&header_path, &input.header).unwrap();
        let read = || {
            package::read(
                header.id(),
                &parent.rules,
                &starts,
                bounds(pin.order.ordinary_wire_limits().unwrap()),
                |object| match object {
                    package::Object::Header(id) if id == header.id() => {
                        fs::File::open(&header_path)
                    }
                    package::Object::Body(id) if id == header.body_id => fs::File::open(&body_path),
                    _ => panic!("unexpected object {object:?}"),
                },
            )
        };
        assert!(matches!(read(), Err(Failure::Pending)));
        fs::write(&body_path, &input.body).unwrap();
        let received = read().unwrap();
        assert_eq!(received.header, input.header);
        assert_eq!(received.body, input.body);
        if header.height == 2 {
            decode(&received);
        }
        assert_eq!(follower.stage(received.clone()).unwrap(), header.id());
        assert_eq!(follower.stage(received).unwrap(), header.id());
        follower.follow([]).unwrap();
        fs::remove_file(body_path).unwrap();
    }
    assert_eq!(builder.stage(mined).unwrap(), solved.id());
    builder.follow([]).unwrap();
    let compare = |follower: &Coordinator<Source, Fixture>| {
        let actual = follower.tip();
        let expected = builder.tip();
        assert_eq!(actual.release, expected.release);
        assert_eq!(actual.release.block_id, solved.id());
        assert_eq!(actual.registered, expected.registered);
        assert_eq!(
            actual.registered.iter().map(|r| r.id).collect::<Vec<_>>(),
            selected
        );
        assert_eq!(actual.live_registrations, expected.live_registrations);
        assert!(actual.live_registrations.get(&bad_id).is_none());
        let before_enrollment = follower.read(Select::Height(1)).unwrap();
        let checked = follower.read(Select::Height(2)).unwrap();
        for wire in &sorted {
            let id = h(HashContext::Commit, wire);
            let registration = actual.live_registrations.get(&id);
            assert_eq!(registration.is_some(), selected.contains(&id));
            assert!(matches!(
                parent_status::with_oracle(&before_enrollment, id),
                Err(Failure::NotFound)
            ));
            let status = parent_status::with_oracle(&checked, id);
            if let Some(record) = registration {
                assert_eq!(status.unwrap().registration, *record);
                assert_eq!(record.fee, 0);
                assert_eq!(record.height, 2);
                assert!(matches!(record.start, 1 | 2));
                assert_eq!(actual.ledger.ledger().account(record.payer).unwrap(), None);
            } else {
                assert!(matches!(status, Err(Failure::NotFound)));
            }
        }
        assert_eq!(
            actual.ledger.ledger().root(),
            expected.ledger.ledger().root()
        );
        assert_eq!(actual.ledger.state().hash(), solved.state);
        assert_eq!(
            actual.ledger.state().supply,
            before.ledger.state().supply + rules.terms.mining.block_pay
        );
        assert!(actual.receipts.is_empty());
        assert_eq!(follower.checkpoint(), builder.checkpoint());
    };
    compare(&follower);
    drop(follower);
    let follower = open(&follower_dir);
    compare(&follower);
    let parent = follower.read(Select::Head).unwrap().snapshot();
    let (expired, _, _, successes) = follower
        .prepare_registration_block(parent, payout, time + 1_200_000, sorted.iter().copied())
        .unwrap();
    let expired_header = BlockHeader::decode_exact(&expired.header).unwrap();
    let remaining = tiny_genesis::score_body(&follower, &expired_header, &expired).registrations;
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().all(|r| r.parsed.context.start == 2));
    assert!(successes.is_empty());
    assert!(
        selected
            .iter()
            .all(|id| follower.tip().live_registrations.get(id).is_some())
    );
}

fn check_registration_queue_limits(
    rules: &Rules,
    starts: &BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
    candidates: [&[u8]; 6],
) {
    use super::producer::queue::RegistrationQueue;

    let bytes = vec![0; (64 << 20) + 1];
    let mut intake = RegistrationQueue::new(1024, 64 << 20);
    let at_cap = &bytes[..bytes.len() - 1];
    assert!(intake.insert(at_cap).unwrap());
    assert!(!intake.insert(at_cap).unwrap());
    for record in [&bytes[..1], &bytes] {
        assert!(matches!(
            intake.insert(record),
            Err(Failure::StagingCapacity("registration queue bytes"))
        ));
    }
    let words: Vec<_> = (0u16..=1024).map(u16::to_le_bytes).collect();
    let mut intake = RegistrationQueue::new(1024, 64 << 20);
    for word in &words[..1024] {
        assert!(intake.insert(word).unwrap());
    }
    assert!(!intake.insert(&words[0]).unwrap());
    assert!(matches!(
        intake.insert(&words[1024]),
        Err(Failure::StagingCapacity("registration queue entries"))
    ));

    let mut queue = RegistrationQueue::new(usize::MAX, usize::MAX);
    for signed in candidates {
        queue.insert(signed).unwrap();
    }
    let mut narrow = Rules::new(&rules.table).unwrap();
    narrow.registrations.registrations = 1;
    let selected = queue.select(&narrow, 2, starts).unwrap();
    assert_eq!(selected.len(), 2);
    assert_ne!(
        selected[0].parsed.context.start,
        selected[1].parsed.context.start
    );
    for record in selected {
        assert_eq!(
            record.raw,
            candidates
                .into_iter()
                .filter(|wire| {
                    let context =
                        nacre_rules::trials::decode_context(&mut Reader::new(wire)).unwrap();
                    context.start == record.parsed.context.start
                })
                .min()
                .unwrap()
        );
    }

    let mut single = RegistrationQueue::new(usize::MAX, usize::MAX);
    let wire = candidates[1];
    single.insert(wire).unwrap();
    let len = wire.len() as u128;
    narrow.registrations.record_bytes = len;
    narrow.registrations.group_bytes = len + 1;
    assert_eq!(single.select(&narrow, 2, starts).unwrap()[0].raw, wire);
    narrow.registrations.group_bytes -= 1;
    assert!(single.select(&narrow, 2, starts).unwrap().is_empty());
    narrow.registrations.group_bytes += 1;
    narrow.registrations.record_bytes -= 1;
    assert!(matches!(
        single.select(&narrow, 2, starts),
        Err(Failure::Invalid("registration record bytes"))
    ));
    let mut scaled = starts.clone();
    scaled.get_mut(&1).unwrap().frozen.registration += 1;
    assert_eq!(single.select(&narrow, 2, &scaled).unwrap()[0].raw, wire);
    let mut replaced = starts.clone();
    replaced.get_mut(&1).unwrap().context.anchor[0] ^= 1;
    assert!(single.select(&narrow, 2, &replaced).unwrap().is_empty());
}

#[test]
fn pilot_template_measured_intake_checks_empty_and_stale_requests() {
    use super::producer::queue::TEST_MEMORY;

    let table = ParameterTable::private_tiny();
    let dir = Temp::new();
    let node = tiny_genesis::node(&dir, &table);
    let head = node.read(Select::Head).unwrap().snapshot();
    let time = tiny_genesis::genesis(&table).genesis.time_ms + 600_000;
    let payout = [1; 32];
    let proof = intake_proof();
    let payloads = BTreeMap::new();
    let mut stale = head;
    stale.revision += 1;

    TEST_MEMORY.set(Some(None));
    assert!(
        node.prepare_registration_block(head, payout, time, [])
            .is_ok()
    );
    assert!(
        node.prepare_scored_block(head, payout, time, &proof, &[], &payloads)
            .unwrap()
            .is_none()
    );
    assert!(node.prepare_empty_block(head, payout, time).is_ok());

    let mut consumed = 0;
    let records = [b"x".as_slice()].into_iter().inspect(|_| consumed += 1);
    assert!(matches!(
        node.prepare_registration_block(stale, payout, time, records),
        Err(Failure::WrongBranch)
    ));
    assert_eq!(consumed, 0);
    assert!(matches!(
        node.prepare_scored_block(stale, payout, time, &proof, &[b"x"], &payloads),
        Err(Failure::WrongBranch)
    ));

    for count in [1, 1_024, 20_000] {
        let mut consumed = 0;
        let records = std::iter::repeat_n(b"x".as_slice(), count).inspect(|_| consumed += 1);
        assert!(
            matches!(node.prepare_registration_block(head, payout, time, records), Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound)
        );
        assert_eq!(consumed, 1);
    }
    assert!(
        node.prepare_registration_block_with_budget(head, payout, time, [], 0, 0)
            .is_ok()
    );
    let payloads = BTreeMap::from([([1; 32], vec![0])]);
    assert!(
        node.prepare_scored_block_with_budget(
            head,
            payout,
            time,
            &proof,
            &[],
            &payloads,
            1,
            0,
            1,
            0,
            0
        )
        .unwrap()
        .is_none()
    );
    TEST_MEMORY.set(None);
}

#[test]
fn pilot_template_scored_intake_checks_computed_limits() {
    use super::producer::{queue::TEST_MEMORY, scored::ScoredBudget};

    let table = ParameterTable::private_tiny();
    let dir = Temp::new();
    let node = tiny_genesis::node(&dir, &table);
    let head = node.read(Select::Head).unwrap().snapshot();
    let time = tiny_genesis::genesis(&table).genesis.time_ms + 600_000;
    let payout = [1; 32];
    let proof = intake_proof();
    let measured = |signed: &[&[u8]], payloads: &_| {
        node.prepare_scored_block(head, payout, time, &proof, signed, payloads)
    };
    let explicit = |entries, bytes, payloads: &_| {
        node.prepare_scored_block_with_budget(
            head,
            payout,
            time,
            &proof,
            &[],
            payloads,
            entries,
            0,
            bytes,
            0,
            0,
        )
    };
    let empty_payloads = |count| {
        (0u64..count)
            .map(|index| {
                let mut key = [0; 32];
                key[..8].copy_from_slice(&index.to_le_bytes());
                (key, Vec::new())
            })
            .collect::<BTreeMap<_, _>>()
    };

    TEST_MEMORY.set(Some(Some(0)));
    for count in [0, 1, 2, 65_536] {
        let payloads = empty_payloads(count);
        for result in [measured(&[], &payloads), explicit(0, 0, &payloads)] {
            if count == 0 {
                assert!(result.unwrap().is_none());
            } else {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("detached reveal entries"))
                ));
            }
        }
    }

    TEST_MEMORY.set(Some(Some(65_536)));
    let budget = ScoredBudget::measured().unwrap();
    assert_eq!(budget.signed_bytes, 4_096);
    assert_eq!(budget.detached_bytes, 65_536);
    for count in [budget.entries - 1, budget.entries, budget.entries + 1] {
        let payloads = empty_payloads(count as u64);
        for result in [
            measured(&[], &payloads),
            explicit(budget.entries, 0, &payloads),
        ] {
            if count <= budget.entries {
                assert!(result.unwrap().is_none());
            } else {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("detached reveal entries"))
                ));
            }
        }
    }

    TEST_MEMORY.set(Some(Some(262_144)));
    let budget = ScoredBudget::measured().unwrap();
    for count in [budget.entries - 1, budget.entries, budget.entries + 1] {
        let signed = vec![b"".as_slice(); count];
        let result = measured(&signed, &BTreeMap::new());
        eprintln!(
            "measured signed entries {count}/{} result {:?}",
            budget.entries,
            result.as_ref().err()
        );
        if count <= budget.entries {
            assert!(matches!(result, Err(Failure::Invalid("no landing"))));
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("signed reveal intake"))
            ));
        }
    }

    TEST_MEMORY.set(Some(Some(65_536)));
    for bytes in [4_095, 4_096, 4_097] {
        let signed = vec![0; bytes];
        let result = measured(&[&signed], &BTreeMap::new());
        if bytes <= 4_096 {
            assert!(matches!(result, Err(Failure::Invalid("no landing"))));
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("signed reveal intake"))
            ));
        }
    }
    for bytes in [65_535, 65_536, 65_537] {
        let payloads = BTreeMap::from([([1; 32], vec![0; bytes])]);
        for result in [measured(&[], &payloads), explicit(1, 65_536, &payloads)] {
            if bytes <= 65_536 {
                assert!(result.unwrap().is_none());
            } else {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("detached reveal bytes"))
                ));
            }
        }
    }
    TEST_MEMORY.set(None);
}

fn intake_proof() -> crate::TrialProof {
    let mut wire = vec![1, 0, 1];
    wire.extend([0; 32]);
    crate::TrialProof {
        anchor: [0; 32],
        start: 0,
        trial: 0,
        draw_height: 0,
        draw_block: [0; 32],
        seed: [0; 32],
        delay: crate::DelayProof::decode_exact(&wire).unwrap(),
    }
}

#[test]
fn pilot_template_scored_omission_follower() {
    scored_fixture(false, false);
}

#[test]
fn pilot_template_scored_same_height_seeded_order() {
    scored_fixture(true, false);
}

#[derive(Clone)]
struct PreviewSource(Source);

impl CatalogSource for PreviewSource {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.0.fetch(key, max)
    }
}

fn scored_fixture(same_height: bool, transactions: bool) {
    scored_fixture_with_fee_limit(same_height, transactions, None);
}

fn scored_fixture_with_fee_limit(
    same_height: bool,
    transactions: bool,
    fee_case: Option<FeeLimitCase>,
) {
    use super::producer::scored::{ScoredBudget, ScoredRequest};
    use super::producer::transactions::{Omission, TransactionBudget};
    use crate::log::HISTORY_CLONES;
    use nacre_codec::merkle_root;
    use nacre_rules::grants::ScoreMode;
    use std::fs;

    // The transaction run carries transfers from the funded fixture account.
    let _funds = transactions.then(|| fixture_funds(TRANSFER_FUNDS));
    let mut table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1), (6, "InitialTarget", 800_000_000)])
        .unwrap();
    if let Some(case) = fee_case {
        table = case.parameters(&table);
    }
    let bundle = tiny_genesis::genesis(&table);
    // The supplied tokenizer directory, as in every other tokenizer test; the
    // repository-relative copy remains the default.
    let tokenizer_dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        std::path::PathBuf::from,
    );
    let tokenizer =
        Arc::new(Tokenizer::load(&tokenizer_dir).expect("load the pinned tokenizer bundle"));
    let open = |dir: &Temp| {
        let genesis = &bundle.genesis;
        Coordinator::open_staged(
            &dir.0,
            genesis,
            &table,
            None,
            PreviewSource(Source),
            Some(tokenizer.clone()),
            upgrade::fixture_catalog,
            |recording| {
                Catalog::stage_fixture(
                    pins(genesis),
                    genesis.network,
                    genesis.zero_model,
                    recording,
                )
            },
            vec![],
            ArchiveAccess::Write(Check::Sample),
        )
        .unwrap()
    };
    let builder_dir = Temp::new();
    let mut builder = open(&builder_dir);
    let copies = Temp::new();
    archive::private_dir(&copies.0).unwrap();
    let payout = [0x73; 32];
    let genesis = builder.read(Select::Head).unwrap().snapshot();
    let manifest = builder.model().unwrap().manifest().clone();
    let secrets = [[0x38, 0x39], [0x40, 0x41]]
        .map(|[a, b]| HybridSecretKey::from_seeds(&[a; 32], &[b; 32]).unwrap());
    let [weak_edit, strong_edit] =
        [0.5, 1.0].map(|value| tiny_genesis::model_edit(&manifest, 0, value, false));
    let cases = [&weak_edit, &strong_edit]
        .into_iter()
        .zip(&secrets)
        .map(|(edit, secret)| {
            tiny_genesis::signed_training(
                &builder,
                genesis.head.block_id,
                secret,
                edit,
                Some(manifest.model_hash()),
                None,
            )
        })
        .collect::<Vec<_>>();
    let mut ids = Vec::new();
    for height in 1..=17 {
        let pin = builder.read(Select::Head).unwrap();
        let time = pin.order.median_at(height - 1).unwrap() + 600_000;
        let records = if same_height {
            if height == 1 { &cases[..] } else { &[] }
        } else {
            let offset = (height as usize - 1).min(cases.len());
            &cases[offset..(offset + 1).min(cases.len())]
        };
        let (template, _, key, registered) = builder
            .prepare_registration_block(
                pin.snapshot(),
                payout,
                time,
                records.iter().map(|case| case.signed.as_slice()),
            )
            .unwrap();
        assert_eq!(
            registered.into_iter().collect::<BTreeSet<_>>(),
            records.iter().map(|case| case.opening.commit).collect(),
        );
        let (input, header) =
            if same_height && height > 1 && pin.order.trial_at(1).unwrap().heights.s == height {
                let (_, terms) = pin.order.start_trial_at(1, height - 1).unwrap();
                let core_ids = [0, 1].map(|i| {
                    pin.entry
                        .state
                        .live_registrations
                        .get(&cases[i].opening.commit)
                        .unwrap()
                        .core_id
                });
                // Fixture signatures can vary between runs. Choose a valid draw
                // block whose seed reverses the order of the two commitment cores.
                (0..64)
                    .find_map(|offset| {
                        let (input, _, key) = builder
                            .prepare_empty_block(pin.snapshot(), payout, time + offset)
                            .unwrap();
                        let (input, header) = finish_work(&input, &key);
                        let draw = crate::DrawInput {
                            network: header.network,
                            fork: header.fork,
                            s: height,
                            block_id: header.id(),
                        };
                        let (_, seed) =
                            crate::DelayProof::generate(&draw, &pin.entry.state.rules.order)
                                .unwrap();
                        let [left, right] = core_ids.map(|id| {
                            nacre_rules::trials::registration_order(terms.context, seed.hash(), id)
                        });
                        ((left < right) != (core_ids[0] < core_ids[1])).then_some((input, header))
                    })
                    .expect("fixture seed reverses commitment-core order")
            } else {
                finish_work(&template, &key)
            };
        assert_eq!(header.height, height);
        retain_scored_copy(&copies, &header, &input);
        assert_eq!(builder.stage(input).unwrap(), header.id());
        if same_height && [1, 8, 16].contains(&height) {
            HISTORY_CLONES.set(0);
            let at = builder.read(Select::Head).unwrap().snapshot();
            let (empty, _, empty_key) = builder.prepare_empty_block(at, payout, time).unwrap();
            let empty = BlockHeader::decode_exact(&empty.header).unwrap();
            assert_eq!((empty.height, empty.parent), (height, at.head.block_id));
            assert_eq!(empty_key, key);
            let (retry, bound, retry_key, _) = builder
                .prepare_registration_block(
                    at,
                    payout,
                    time,
                    records.iter().map(|case| case.signed.as_slice()),
                )
                .unwrap();
            assert_eq!(HISTORY_CLONES.get(), 0);
            assert_eq!(bound, at);
            assert_eq!(at.head.height, height - 1);
            assert_eq!(retry_key, key);
            assert_eq!(retry.header, template.header);
            assert_eq!(retry.body, template.body);
            eprintln!(
                "staged={height} published={} history clones=0",
                at.head.height
            );
        }
        builder.follow([]).unwrap();
        if height == 1 && fee_case.is_some() {
            fund_first_use_sender(&mut builder);
        }
        ids.push(header.id());
    }

    if same_height {
        let pin = builder.read(Select::Head).unwrap();
        let time = pin.order.median_at(17).unwrap() + 600_000;
        let (template, _, key) = builder
            .prepare_empty_block(pin.snapshot(), payout, time)
            .unwrap();
        builder.stage(finish_work(&template, &key).0).unwrap();
    }

    let pin = builder.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let order = pin.order;
    let prior = &pin.entry.state;
    assert_eq!(parent.head.height, 17);
    let (trial, terms) = order.landing().unwrap().unwrap();
    let eligible = prior
        .windows
        .keys()
        .copied()
        .filter(|&start| order.trial_at(start).unwrap().heights.can_improve(18))
        .collect::<Vec<_>>();
    assert!(prior.windows.len() > 1);
    assert_eq!(eligible, [1]);
    assert_eq!(terms.context.start, 1);
    let draw_input = order.draw_input_at(1).unwrap();
    assert_eq!(order.id_at(trial.heights.s), Some(draw_input.block_id));
    let (delay, seed) = crate::DelayProof::generate(&draw_input, &prior.rules.order).unwrap();
    assert_eq!(delay.verify(&draw_input, &prior.rules.order).unwrap(), seed);
    let proof = crate::TrialProof {
        anchor: trial.anchor,
        start: 1,
        trial: trial.heights.j,
        draw_height: draw_input.s,
        draw_block: draw_input.block_id,
        seed: seed.hash(),
        delay,
    };
    assert_eq!(order.verify_trial(&proof).unwrap(), seed);
    // Registration height is the leading sort key. Placing the two records
    // in successive heights keeps the omission fixture independent of the
    // signatures and of the draw they eventually contribute to.
    for (index, case) in cases.iter().enumerate() {
        let entry = prior.live_registrations.get(&case.opening.commit).unwrap();
        let enrollment = if same_height { 1 } else { index as u64 + 1 };
        assert_eq!((entry.start, entry.height), (1, enrollment));
    }
    let view = prior.trial_exams[&1].view(exam_trial(trial)).unwrap();
    let draw = view.draw(seed.hash()).unwrap();
    let signed = |index: usize, secret: usize, draw| {
        let (opening, authority) = cases[index].reveal_proof(draw, &secrets[secret]);
        let mut bytes = opening.wire();
        bytes.extend(
            authority
                .to_nbe(prior.rules.terms.authority_policy().caps)
                .unwrap(),
        );
        bytes
    };
    let [weak, strong] = [signed(0, 0, draw.hash()), signed(1, 1, draw.hash())];
    let payloads = cases
        .iter()
        .map(|case| (case.opening.payload, case.raw.clone()))
        .collect::<BTreeMap<_, _>>();
    let time = order.median_at(17).unwrap() + 600_000;
    let build = |parent,
                 trial: &crate::TrialProof,
                 signed: &[&[u8]],
                 payloads: &BTreeMap<Hash, Vec<u8>>| {
        builder.prepare_scored_block(parent, payout, time, trial, signed, payloads)
    };
    let selected = &[strong.as_slice()];
    if let Some(case) = fee_case {
        check_fee_limit_template(case, payout, 1544, |txs| {
            let template = builder
                .prepare_scored_transaction_block(
                    parent, payout, time, &proof, selected, &payloads, txs, None,
                )
                .unwrap_or_else(|error| panic!("scored FeeLimit {}: {error:?}", case.limit))
                .expect("scored landing fits");
            (
                template.input,
                template.parent,
                template.work_key,
                template.transactions,
            )
        });
        return;
    }
    if same_height {
        let entries = cases
            .iter()
            .map(|case| prior.live_registrations.get(&case.opening.commit).unwrap())
            .collect::<Vec<_>>();
        let rank = |i: usize| {
            nacre_rules::trials::registration_order(terms.context, proof.seed, entries[i].core_id)
        };
        let first = usize::from(rank(0) > rank(1));
        let core_first = usize::from(entries[0].core_id > entries[1].core_id);
        let signed_first = usize::from(cases[0].opening.commit > cases[1].opening.commit);
        assert_ne!(first, core_first);
        let wires = [weak.as_slice(), strong.as_slice()];
        let mut attempts = Vec::new();
        HISTORY_CLONES.set(0);
        let (template, bound, key) = builder
            .prepare_scored_with(
                ScoredRequest {
                    parent,
                    producer: payout,
                    time_ms: time,
                    trial: &proof,
                    signed: &[wires[1 - first], wires[first]],
                    payloads: &payloads,
                    transactions: &[],
                },
                ScoredBudget {
                    attempts: 2,
                    ..ScoredBudget::measured().unwrap()
                },
                |commit, _, _| attempts.push(usize::from(commit == cases[1].opening.commit)),
            )
            .unwrap()
            .unwrap();
        assert_eq!(HISTORY_CLONES.get(), 0);
        assert_eq!(attempts[0], first);
        assert_eq!(bound, parent);
        assert_eq!(
            BlockHeader::decode_exact(&template.header).unwrap().height,
            18
        );
        let follower_dir = Temp::new();
        let mut follower = open(&follower_dir);
        for (i, id) in ids.into_iter().enumerate() {
            let input =
                read_scored_copy(&follower, &copies.0.join((i + 1).to_string()), id).unwrap();
            assert_eq!(follower.stage(input).unwrap(), id);
            follower.follow([]).unwrap();
        }
        let (fresh, fresh_parent, fresh_key) = follower
            .prepare_scored_block(parent, payout, time, &proof, &wires, &payloads)
            .unwrap()
            .unwrap();
        assert_eq!((bound, key), (fresh_parent, fresh_key));
        assert_eq!(template.header, fresh.header);
        assert_eq!(template.body, fresh.body);
        assert_eq!(template.payloads, fresh.payloads);
        let unlock = 18 + prior.rules.terms.commitment.maturity;
        let payees = [payout, cases[0].opening.author, cases[1].opening.author];
        let (mined, solved) = finish_work(&template, &key);
        retain_scored_copy(&copies, &solved, &mined);
        assert_eq!(builder.stage(mined).unwrap(), solved.id());
        assert_eq!(builder.read(Select::Head).unwrap().snapshot(), parent);
        let staged = &builder.nodes[&solved.id()].state;
        assert_eq!(staged.ledger.state().hash(), solved.state);
        let received = read_scored_copy(&follower, &copies.0.join("18"), solved.id()).unwrap();
        assert_eq!(follower.stage(received).unwrap(), solved.id());
        follower.follow([]).unwrap();
        let replayed = scored_tip(&follower, payees, unlock);
        assert_eq!(replayed.header, solved);
        assert_eq!(replayed.state, solved.state);
        assert_eq!(replayed.ledger, staged.ledger.ledger().root());
        assert_eq!(replayed.minimum, staged.ledger.state().minimum);
        assert_eq!(replayed.manifest.model_hash(), staged.release.point.model);
        drop(follower);
        let follower = open(&follower_dir);
        assert_eq!(scored_tip(&follower, payees, unlock), replayed);
        eprintln!(
            "same height: seeded first={first} core-ID first={core_first} signed-ID first={signed_first}\nreverse input first={}, attempted={attempts:?}, history clones=0\nfresh builder matched key, header, {} body bytes, payloads",
            1 - first,
            fresh.body.len(),
        );
        return;
    }
    let budgeted =
        |budget: ScoredBudget, trial: &crate::TrialProof, signed: &[&[u8]], payloads: &_| {
            builder.prepare_scored_block_with_budget(
                parent,
                payout,
                time,
                trial,
                signed,
                payloads,
                budget.entries,
                budget.signed_bytes,
                budget.detached_bytes,
                budget.attempts,
                budget.scratch_bytes,
            )
        };
    let missing = BTreeMap::new();
    let intake = ScoredBudget {
        entries: 1_024,
        ..ScoredBudget::measured().unwrap()
    };
    let mut wrong_seed = proof.clone();
    wrong_seed.seed[0] ^= 1;
    for count in [1_023, 1_024, 1_025] {
        let repeated = vec![strong.as_slice(); count];
        let result = budgeted(intake, &proof, &repeated, &missing);
        eprintln!("repeats={count} error={:?}", result.as_ref().err());
        if count <= 1_024 {
            assert!(matches!(result, Err(Failure::Pending)));
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("signed reveal intake"))
            ));
            let result = budgeted(intake, &wrong_seed, &repeated, &payloads);
            eprintln!("1025 + wrong seed: {:?}", result.as_ref().err());
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("signed reveal intake"))
            ));
            assert!(matches!(
                budgeted(
                    ScoredBudget {
                        entries: count,
                        ..ScoredBudget::measured().unwrap()
                    },
                    &proof,
                    &repeated,
                    &missing,
                ),
                Err(Failure::Pending)
            ));
        }
    }
    let repeats = [strong.as_slice(); 2];
    let signed_bytes = 2 * strong.len();
    let detached_bytes = payloads.values().map(|raw| raw.len() as u128).sum::<u128>();
    for offset in [-1, 0, 1] {
        let signed_limit = signed_bytes.checked_add_signed(offset).unwrap();
        let detached_limit = detached_bytes.checked_add_signed(offset as i128).unwrap();
        let signed_result = budgeted(
            ScoredBudget {
                signed_bytes: signed_limit,
                ..ScoredBudget::measured().unwrap()
            },
            &wrong_seed,
            &repeats,
            &missing,
        );
        let detached_result = budgeted(
            ScoredBudget {
                detached_bytes: detached_limit,
                ..ScoredBudget::measured().unwrap()
            },
            &wrong_seed,
            &repeats,
            &payloads,
        );
        eprintln!(
            "signed limit={signed_limit}: {:?}; detached limit={detached_limit}: {:?}",
            signed_result.as_ref().err(),
            detached_result.as_ref().err()
        );
        if offset < 0 {
            assert!(matches!(
                signed_result,
                Err(Failure::StagingCapacity("signed reveal intake"))
            ));
            assert!(matches!(
                detached_result,
                Err(Failure::StagingCapacity("detached reveal bytes"))
            ));
        } else {
            assert!(matches!(
                signed_result,
                Err(Failure::Encoding(Error::InvalidValue("wrong seed")))
            ));
            assert!(matches!(
                detached_result,
                Err(Failure::Encoding(Error::InvalidValue("wrong seed")))
            ));
        }
    }
    let wrong_signed = signed(1, 0, draw.hash());
    let stats = manifest.stats();
    let scratch_bytes = 2 * stats.encoded_bytes
        + stats.parameters * 4
        + nacre_store::distinct_chunk_bytes(&manifest).unwrap();
    for limit in [scratch_bytes - 1, scratch_bytes, scratch_bytes + 1] {
        let result = budgeted(
            ScoredBudget {
                scratch_bytes: limit,
                ..ScoredBudget::measured().unwrap()
            },
            &proof,
            &[wrong_signed.as_slice()],
            &payloads,
        );
        eprintln!("scratch limit={limit}: {:?}", result.as_ref().err());
        if limit < scratch_bytes {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("scored model scratch"))
            ));
        } else {
            assert!(matches!(
                result,
                Err(Failure::Encoding(Error::InvalidValue("initial account ID")))
            ));
        }
    }
    for attempts in 0..=2 {
        let result = budgeted(
            ScoredBudget {
                attempts,
                ..ScoredBudget::measured().unwrap()
            },
            &proof,
            &[&weak],
            &payloads,
        );
        eprintln!(
            "scoring attempts limit={attempts}: {:?}",
            result.as_ref().err()
        );
        if attempts == 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("scoring attempts"))
            ));
        } else {
            assert!(result.unwrap().is_none());
        }
    }
    assert!(matches!(
        build(genesis, &proof, selected, &payloads),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        build(parent, &proof, selected, &BTreeMap::new()),
        Err(Failure::Pending)
    ));
    let mut other = proof.clone();
    other.draw_block[0] ^= 1;
    assert!(matches!(
        build(parent, &other, selected, &payloads),
        Err(Failure::Encoding(Error::InvalidValue("wrong draw block")))
    ));
    assert!(matches!(
        build(parent, &proof, &[&signed(1, 1, [0x4f; 32])], &payloads),
        Err(Failure::Invalid("reveal draw"))
    ));
    assert!(build(parent, &proof, &[], &payloads).unwrap().is_none());
    let (empty, _, _) = builder.prepare_empty_block(parent, payout, time).unwrap();
    assert_eq!(empty.body, [6, 0, 0, 0, 0, 0, 0]);
    let empty_header = BlockHeader::decode_exact(&empty.header).unwrap();
    assert_eq!((empty_header.gain, empty_header.item_count), (0, 0));
    assert_eq!(empty_header.model, manifest.model_hash());

    let wrong_authority = build(parent, &proof, &[&signed(1, 0, draw.hash())], &payloads);
    assert!(
        matches!(
            wrong_authority,
            Err(Failure::Encoding(Error::InvalidValue("initial account ID")))
        ),
        "wrong-authority result {:?}",
        wrong_authority.as_ref().err()
    );
    let preview = |signed: &[&[u8]], attempts: &mut Vec<ObservedComparison>| {
        builder
            .prepare_scored_with(
                ScoredRequest {
                    parent,
                    producer: payout,
                    time_ms: time,
                    trial: &proof,
                    signed,
                    payloads: &payloads,
                    transactions: &[],
                },
                ScoredBudget::measured().unwrap(),
                |commit, models, result| {
                    attempts.push(ObservedComparison::new(commit, models, result))
                },
            )
            .unwrap()
    };
    let mut attempts = Vec::new();
    let prepared = preview(&[&strong, &weak, &weak], &mut attempts);
    let demand = order.demand().unwrap();
    assert_eq!(attempts.len(), 2, "demand {demand}, attempts {attempts:?}");
    let [first, survivor] = attempts.as_slice() else {
        unreachable!()
    };
    assert_eq!(first.commit, cases[0].opening.commit);
    assert_eq!(survivor.commit, cases[1].opening.commit);
    assert_eq!(
        [first.models[0], survivor.models[0]],
        [manifest.model_hash(); 2]
    );
    assert_ne!(first.models[1], survivor.models[1]);
    assert!(
        first.gain.unwrap() < demand,
        "demand {demand}, attempts {attempts:?}"
    );
    assert_eq!(first.accepted_root, None);
    assert!(survivor.gain.unwrap() >= demand);
    assert!(matches!(
        builder.env.store.read_manifest(first.models[1]),
        Err(nacre_store::Error::Unavailable(_))
    ));
    assert!(matches!(
        builder.env.store.read_manifest(survivor.models[1]),
        Err(nacre_store::Error::Unavailable(_))
    ));
    assert_eq!(builder.read(Select::Head).unwrap().snapshot(), parent);
    let (template, bound, key) = prepared.expect("survivor met demand");
    let mut clean_attempt = Vec::new();
    let (clean, clean_parent, clean_key) = preview(selected, &mut clean_attempt).unwrap();
    assert_eq!(clean_attempt.as_slice(), std::slice::from_ref(survivor));
    assert_eq!((bound, key), (clean_parent, clean_key));
    assert_eq!(bound, parent);
    assert_eq!(key, order.next_work_key().unwrap());
    assert_eq!(template.header, clean.header);
    assert_eq!(template.body, clean.body);
    assert_eq!(template.payloads, clean.payloads);
    assert_eq!(
        template.payloads,
        BTreeMap::from([(cases[1].opening.payload, cases[1].raw.clone())])
    );

    let header = BlockHeader::decode_exact(&template.header).unwrap();
    let bounds = scored_bounds(order);
    let body =
        Body::read_with_bounds(&template.body, &header, &prior.rules, &bounds.0, bounds.1).unwrap();
    assert!(body.registrations.is_empty() && body.txs.is_empty() && body.transition.is_none());

    // The same single landing followed by supplied transactions.
    let carried = transactions.then(|| {
        let valid = transfer_at(net(), 80, 0, CREATING_TRANSFER);
        let revert = transfer_at(net(), 80, 1, TRANSFER_FUNDS * 2);
        let gap = transfer_at(net(), 80, 9, CREATING_TRANSFER);
        let expired = transfer_at(net(), 17, 2, CREATING_TRANSFER);
        let garbage = vec![1, 0, 7];
        let supplied: Vec<&[u8]> = vec![&garbage, &revert, &gap, &valid, &expired, &valid];
        let carry = |txs: &[&[u8]]| {
            builder
                .prepare_scored_transaction_block(
                    parent,
                    payout,
                    time,
                    &proof,
                    &[&strong, &weak, &weak],
                    &payloads,
                    txs,
                    None,
                )
                .unwrap()
                .expect("survivor met demand with transactions")
        };
        let carried = carry(&supplied);
        let tx_id = |raw: &[u8]| {
            SignedTx::read(&mut Reader::new(raw), prior.rules.terms.authority_policy())
                .unwrap()
                .sibling_frame(net(), 18)
                .unwrap()
                .id
        };
        assert_eq!(
            carried.transactions.omitted,
            [
                (0, Omission::Framing),
                (2, Omission::Inclusion),
                (4, Omission::Framing),
            ]
        );
        assert_eq!(
            carried.transactions.included,
            [tx_id(&valid), tx_id(&revert)]
        );
        assert_eq!(
            carried
                .transactions
                .receipts
                .iter()
                .map(|r| r.outcome)
                .collect::<Vec<_>>(),
            [
                nacre_ledger::Outcome::Success,
                nacre_ledger::Outcome::Reverted(0)
            ]
        );
        assert_eq!((carried.parent, carried.work_key), (bound, key));
        // Transaction intake at N - 1 / N / N + 1 records and bytes, after the
        // five scored limits.
        let entries = supplied.len();
        let bytes: usize = supplied.iter().map(|raw| raw.len()).sum();
        let limited = |scored: ScoredBudget, entries, bytes| {
            builder.prepare_scored_transaction_block(
                parent,
                payout,
                time,
                &proof,
                &[&strong, &weak, &weak],
                &payloads,
                &supplied,
                Some((scored, TransactionBudget { entries, bytes })),
            )
        };
        let measured = ScoredBudget::measured().unwrap();
        for (entries, bytes, resource) in [
            (entries - 1, bytes, "transaction queue entries"),
            (entries, bytes - 1, "transaction queue bytes"),
        ] {
            assert!(matches!(
                limited(measured, entries, bytes),
                Err(Failure::StagingCapacity(r)) if r == resource
            ));
        }
        assert!(matches!(
            limited(
                ScoredBudget {
                    entries: 2,
                    ..measured
                },
                0,
                0
            ),
            Err(Failure::StagingCapacity("signed reveal intake"))
        ));
        for (entries, bytes) in [(entries, bytes), (entries + 1, bytes + 1)] {
            let template = limited(measured, entries, bytes).unwrap().unwrap();
            assert_eq!(template.input.header, carried.input.header);
            assert_eq!(template.input.body, carried.input.body);
        }
        let survivors = carry(&[&revert, &valid]);
        assert!(survivors.transactions.omitted.is_empty());
        assert_eq!(survivors.input.header, carried.input.header);
        assert_eq!(survivors.input.body, carried.input.body);
        assert_eq!(survivors.input.payloads, carried.input.payloads);
        assert_eq!(
            survivors.transactions.receipts,
            carried.transactions.receipts
        );
        let unladen = carry(&[]);
        assert_eq!(unladen.input.header, template.header);
        assert_eq!(unladen.input.body, template.body);
        assert_eq!(unladen.transactions, Default::default());
        let carried_header = BlockHeader::decode_exact(&carried.input.header).unwrap();
        let carried_bounds = scored_bounds(order);
        let carried_body = Body::read_with_bounds(
            &carried.input.body,
            &carried_header,
            &prior.rules,
            &carried_bounds.0,
            carried_bounds.1,
        )
        .unwrap();
        assert_eq!(carried_body.txs.len(), 2);
        // Improvement and all 1,544 rows, both columns and histories, are byte
        // identical after the transaction list.
        let listed = 1 + valid.len() + revert.len();
        assert_eq!(carried.input.body[..3], template.body[..3]);
        assert_eq!(carried.input.body[3 + listed..], template.body[4..]);
        assert_eq!(carried_body.items.len(), 1544);
        assert_eq!(
            (
                carried_header.tx_count,
                carried_header.item_count,
                carried_header.gain,
                carried_header.model,
                carried_header.item_root,
                carried_header.last_target,
                carried_header.improvements,
            ),
            (
                2,
                header.item_count,
                header.gain,
                header.model,
                header.item_root,
                header.last_target,
                header.improvements,
            )
        );
        assert_eq!(
            carried_header.tx_root,
            merkle_root(&carried.transactions.included)
        );
        assert_ne!(carried_header.state, header.state);
        assert_eq!(
            carried_header.package_bytes,
            (carried.input.body.len() + cases[1].raw.len()) as u64
        );
        eprintln!(
            "scored with transactions: included {:?} omitted {:?} units {}, body {} bytes vs {}",
            carried
                .transactions
                .receipts
                .iter()
                .map(|r| r.outcome)
                .collect::<Vec<_>>(),
            carried.transactions.omitted,
            carried.transactions.units,
            carried.input.body.len(),
            template.body.len(),
        );

        // Zero, one and a second improvement with the same transactions. The
        // edit slots come from the parent's score envelope, derived as the
        // builder and replay derive it.
        let capacity = prior.rules.order.capacity();
        let live = prior.capacity.exponents();
        let envelope = nacre_rules::capacity::score_envelope(
            capacity.score_unit,
            live,
            live.landing(terms.frozen),
            prior.parent_delivery.panel,
            prior.parent_delivery.service,
            prior.ledger.ledger().promised_bounty_work(18).unwrap(),
        )
        .unwrap();
        assert_eq!(envelope.slots, 1);
        // Slots - 1: the rowless builder carries the same list with no landing.
        let zero = builder
            .prepare_transaction_block(
                parent,
                payout,
                time,
                [],
                [valid.as_slice(), revert.as_slice()],
            )
            .unwrap();
        let zero_header = BlockHeader::decode_exact(&zero.input.header).unwrap();
        assert_eq!(zero.transactions.included, carried.transactions.included);
        assert_eq!(zero.transactions.receipts, carried.transactions.receipts);
        assert_eq!(
            (
                zero_header.tx_count,
                zero_header.tx_root,
                zero_header.gain,
                zero_header.item_count,
                zero_header.improvements,
                carried_header.improvements,
            ),
            (2, carried_header.tx_root, 0, 0, 0, 1)
        );
        assert_eq!(
            zero.input.body,
            [&carried.input.body[..3 + listed], &[0, 0, 0][..]].concat()
        );
        // Slots + 1: the landed edit followed by the weak reveal with its own
        // comparison fields, under the root of both commitments, and a
        // second 1,544-row pair. The landed rows stand in for that pair.
        let edit_wire = |signed: &[u8], quality: i64, credit: u64, gain: u64, after: Hash| {
            let mut wire = signed.to_vec();
            quality.encode(&mut wire);
            credit.encode(&mut wire);
            gain.encode(&mut wire);
            after.encode(&mut wire);
            wire
        };
        let landed = &carried_body.improvement.as_ref().unwrap().edits[0];
        let one = edit_wire(
            &strong,
            landed.quality,
            landed.credit,
            landed.gain,
            landed.after,
        );
        let second = edit_wire(
            &weak,
            first.quality,
            first.credit,
            first.gain.unwrap(),
            first.models[1],
        );
        let at = carried
            .input
            .body
            .windows(one.len())
            .position(|window| window == one.as_slice())
            .unwrap();
        assert_eq!(
            carried.input.body[at - 33..at],
            [&merkle_root(&[cases[1].opening.commit])[..], &[1]].concat()
        );
        let rows_at = at + one.len();
        let pair = crate::wire::ROWS_PER_COMPARISON;
        let mut rows = VarU64(pair).encode_to_vec();
        for item in &carried_body.items {
            item.encode(&mut rows);
        }
        assert_eq!(rows, carried.input.body[rows_at..]);
        let (again_starts, again_bounds) = scored_bounds(order);
        let mut again = Body::read_with_bounds(
            &carried.input.body,
            &carried_header,
            &prior.rules,
            &again_starts,
            again_bounds,
        )
        .unwrap();
        let mut rows = VarU64(2 * pair).encode_to_vec();
        rows.extend_from_slice(&carried.input.body[rows_at + VarU64(pair).encode_to_vec().len()..]);
        for item in &mut again.items {
            item.comparison = 2;
            item.encode(&mut rows);
        }
        let both = [cases[1].opening.commit, cases[0].opening.commit];
        let two = [
            &carried.input.body[..at - 33],
            &nacre_rules::admission::registration_root(&both).unwrap()[..],
            &[2],
            &one,
            &second,
            &rows,
        ]
        .concat();
        let mut two_header = carried_header.clone();
        two_header.item_count = 2 * pair;
        two_header.body_id = h(HashContext::BlockBody, &two);
        let package = [&two[..], &cases[1].raw, &cases[0].raw].concat();
        two_header.package_bytes = package.len() as u64;
        two_header.part_root = merkle_root(&[&package]);
        for (max_edits, decoded) in [(envelope.slots, false), (envelope.slots + 1, true)] {
            let (starts, bounds) = scored_bounds(order);
            let read = Body::read_with_bounds(
                &two,
                &two_header,
                &prior.rules,
                &starts,
                body::BodyBounds {
                    max_edits,
                    ..bounds
                },
            );
            if decoded {
                let read = read.unwrap();
                let edits = &read.improvement.as_ref().unwrap().edits;
                assert_eq!(
                    edits.iter().map(|e| e.opening.commit).collect::<Vec<_>>(),
                    both
                );
                assert_eq!(read.txs.len(), 2);
                assert_eq!(read.items.len() as u64, 2 * pair);
            } else {
                assert!(
                    matches!(read, Err(Failure::Invalid("body count"))),
                    "max edits {max_edits}: {:?}",
                    read.err()
                );
            }
        }
        // The builder writes one edit and one comparison per landing. Its
        // replay check refuses the second improvement before any scoring.
        let refused = builder.env.check_scored_template(
            &ServiceBranch {
                order,
                nodes: &builder.nodes,
                lookback: None,
                provisional: None,
            },
            prior,
            &BlockInput {
                header: two_header.encode_to_vec(),
                body: two,
                payloads: payloads.clone(),
            },
            &mut *builder.source.reader().unwrap(),
        );
        assert!(
            matches!(refused, Err(Failure::Invalid("scored template shape"))),
            "second improvement: {:?}",
            refused.err()
        );
        println!(
            "improvements with transactions: zero ordinary {} body bytes, one landing {} body bytes, second improvement {} rows refused as scored template shape, body count at slots {}",
            zero.input.body.len(),
            carried.input.body.len(),
            2 * pair,
            envelope.slots,
        );
        (carried, [valid, revert], envelope)
    });
    let improvement = body.improvement.as_ref().unwrap();
    let edit = &improvement.edits[0];
    assert_eq!(improvement.edits.len(), 1);
    assert_eq!(improvement.trial, proof);
    assert_eq!(improvement.view, view.view().hash());
    assert_eq!(improvement.draw, draw.hash());
    assert_eq!(improvement.root, merkle_root(&[cases[1].opening.commit]));
    assert_eq!(edit.opening.commit, cases[1].opening.commit);
    assert_eq!(edit.quality, survivor.quality);
    assert_eq!(edit.credit, survivor.credit);
    assert_eq!(edit.credit, 0);
    assert_eq!(edit.gain, survivor.gain.unwrap());
    assert_eq!(edit.after, survivor.models[1]);
    assert_eq!(header.model, edit.after);
    assert_eq!(header.last_target, demand);
    assert_eq!(header.item_root, survivor.accepted_root.unwrap());
    assert_eq!(
        (
            header.height,
            header.tx_count,
            header.item_count,
            header.bond,
            header.nonce
        ),
        (18, 0, 1544, 0, 0)
    );
    assert!(header.score_auth.is_none());
    assert_eq!(header.improvements, 1);
    assert_eq!(
        header.package_bytes,
        (template.body.len() + cases[1].raw.len()) as u64
    );
    let package_bytes = [&template.body[..], &cases[1].raw].concat();
    assert!(package_bytes.len() < 1_048_576);
    assert_eq!(header.part_root, merkle_root(&[&package_bytes]));
    assert_eq!(header.body_id, h(HashContext::BlockBody, &template.body));
    assert_eq!(
        items::statistics(&body.items, &prior.rules.order).unwrap(),
        (
            i128::from(survivor.quality),
            u128::from(survivor.se),
            true,
            true
        )
    );
    let author = edit.opening.author;
    let omitted = cases[0].opening.author;
    let minimum = prior.ledger.state().minimum;
    let unlock = 18 + prior.rules.terms.commitment.maturity;
    let subsidy = prior.ledger.next_improvement_subsidy().unwrap();
    let cut = subsidy / table.value(7, "ProducerDivisor").unwrap();
    let credits = [
        Some(prior.rules.terms.mining.block_pay + cut),
        Some(subsidy - cut),
        None,
    ];
    check_speculative_baseline(
        &builder,
        &proof,
        [&weak_edit, &strong_edit],
        &body,
        [first.models[1], survivor.models[1]],
    );
    let (mined, solved) = finish_work(&template, &key);
    retain_scored_copy(&copies, &solved, &mined);
    assert_eq!(builder.stage(mined).unwrap(), solved.id());
    builder.follow([]).unwrap();
    // The landing's charged score work, all of it regular work.
    let landing_work = builder.tip().score_work;
    assert!(landing_work > 0);
    let earlier = ids.clone();
    ids.push(solved.id());
    let expected = scored_tip(&builder, [payout, author, omitted], unlock);
    assert_eq!(expected.state, solved.state);
    assert_eq!(expected.minimum, minimum);
    assert_eq!(Some(expected.minimum), survivor.minimum);
    assert_eq!(expected.mode, ScoreMode::FullCheck);
    assert_eq!(expected.credits, credits);
    assert_eq!(expected.parts, 1);
    assert_eq!(expected.delivery.positions, 3);
    assert_eq!(expected.delivery.productive_destinations, 3);
    assert_eq!(expected.operations.len(), 3);
    assert!(expected.receipts.is_empty());
    assert_eq!(expected.header.tx_root, h(HashContext::MerkleEmpty, &[]));
    assert_eq!(expected.header.tx_root, expected.header.witness_root);
    assert_eq!(expected.header.tx_root, expected.header.receipt_root);
    assert_eq!(expected.manifest.model_hash(), solved.model);
    assert_eq!(expected.starts, (2..=18).collect::<Vec<_>>());
    assert_eq!(expected.chainwork, 18);
    assert_eq!(expected.checkpoint, (0, genesis.head.block_id));
    drop(builder);

    let follower_dir = Temp::new();
    let mut follower = open(&follower_dir);
    for (index, id) in ids.into_iter().enumerate() {
        let height = index as u64 + 1;
        let dir = copies.0.join(height.to_string());
        let received = if height == 18 {
            let before = follower.read(Select::Head).unwrap().snapshot();
            assert_eq!(before.head.height, 17);
            let withheld = copies.0.join("withheld");
            fs::rename(dir.join("payload"), &withheld).unwrap();
            assert!(matches!(
                read_scored_copy(&follower, &dir, id),
                Err(Failure::Pending)
            ));
            follower.follow([]).unwrap();
            assert_eq!(follower.read(Select::Head).unwrap().snapshot(), before);
            assert!(matches!(
                follower.env.store.read_manifest(solved.model),
                Err(nacre_store::Error::Unavailable(_))
            ));
            fs::rename(&withheld, dir.join("payload")).unwrap();
            read_scored_copy(&follower, &dir, id).unwrap()
        } else {
            read_scored_copy(&follower, &dir, id).unwrap()
        };
        assert_eq!(follower.stage(received).unwrap(), id);
        follower.follow([]).unwrap();
    }
    let payees = [payout, author, omitted];
    assert_eq!(scored_tip(&follower, payees, unlock), expected);
    drop(follower);
    let follower = open(&follower_dir);
    assert_eq!(scored_tip(&follower, payees, unlock), expected);
    drop(follower);

    // An independent follower replays the transaction-bearing landing.
    if let Some((carried, [valid, revert], envelope)) = carried {
        use super::producer::scored::TEST_LANDING_SCORE;
        use nacre_rules::capacity::ScoreEnvelope;

        let carried_dir = Temp::new();
        let mut carrier = open(&carried_dir);
        for (index, id) in earlier.into_iter().enumerate() {
            let dir = copies.0.join((index + 1).to_string());
            assert_eq!(
                carrier
                    .stage(read_scored_copy(&carrier, &dir, id).unwrap())
                    .unwrap(),
                id
            );
            carrier.follow([]).unwrap();
        }
        // The landing score budget at W - 1 / W / W + 1 with transactions,
        // where W is the landing's charged score work. The carrier builds
        // the same template on its own copy of the published parent.
        let at = carrier.read(Select::Head).unwrap().snapshot();
        assert_eq!(at.head.block_id, carried.parent.head.block_id);
        let rebuild = |limit: u128| {
            TEST_LANDING_SCORE.set(Some(limit));
            let result = carrier.prepare_scored_transaction_block(
                at,
                payout,
                time,
                &proof,
                &[&strong],
                &payloads,
                &[&revert, &valid],
                None,
            );
            TEST_LANDING_SCORE.set(None);
            result
        };
        let short = rebuild(landing_work - 1);
        assert!(
            matches!(short, Err(Failure::Invalid("registration or admission"))),
            "landing score {}: {:?}",
            landing_work - 1,
            short.as_ref().err()
        );
        for limit in [landing_work, landing_work + 1] {
            let rebuilt = rebuild(limit).unwrap().unwrap();
            assert_eq!(rebuilt.input.header, carried.input.header);
            assert_eq!(rebuilt.input.body, carried.input.body);
            assert_eq!(rebuilt.input.payloads, carried.input.payloads);
            assert_eq!(rebuilt.transactions.receipts, carried.transactions.receipts);
        }
        println!(
            "landing score budget: {} refused, {landing_work} and {} built the transaction template",
            landing_work - 1,
            landing_work + 1,
        );
        let (carried_mined, carried_solved) = finish_work(&carried.input, &carried.work_key);
        assert_eq!(carrier.stage(carried_mined).unwrap(), carried_solved.id());
        carrier.follow([]).unwrap();
        let carried_tip = |node: &Coordinator<_, _>| {
            let tip = node.tip();
            (
                tip.release,
                tip.ledger.state().hash(),
                tip.receipts.clone(),
                tip.score_work,
                tip.ledger
                    .ledger()
                    .account(RECIPIENT)
                    .unwrap()
                    .map(|a| a.balance),
            )
        };
        let staged = carried_tip(&carrier);
        assert_eq!(staged.0.block_id, carried_solved.id());
        assert_eq!(staged.0.point.model, expected.manifest.model_hash());
        assert_eq!(staged.1, carried_solved.state);
        assert_eq!(staged.2, carried.transactions.receipts);
        assert_eq!(staged.4, Some(CREATING_TRANSFER));
        // Plain transfers add no score work. The consensus landing and live
        // score budgets at W - 1 / W / W + 1 around the replayed charge.
        assert_eq!(staged.3, landing_work);
        let auxiliary = staged.3 - landing_work;
        for offset in [-1i128, 0, 1] {
            let limit = landing_work.checked_add_signed(offset).unwrap();
            let checks = [
                ScoreEnvelope {
                    landing: limit,
                    ..envelope
                },
                ScoreEnvelope {
                    live: limit + auxiliary,
                    ..envelope
                },
            ]
            .map(|bound| bound.check_work(landing_work, auxiliary));
            for check in checks {
                if offset < 0 {
                    assert!(matches!(check, Err(Error::InvalidValue("score budget"))));
                } else {
                    check.unwrap();
                }
            }
        }
        envelope.check_work(landing_work, auxiliary).unwrap();
        println!(
            "consensus score budget at landing and live: {} refused, {landing_work} and {} pass; derived landing {} live {}",
            landing_work - 1,
            landing_work + 1,
            envelope.landing,
            envelope.live,
        );
        drop(carrier);
        let carrier = open(&carried_dir);
        assert_eq!(carried_tip(&carrier), staged);
    }
    eprintln!(
        "demand {demand}, omitted D={} SE={} G={}, survivor D={} SE={} credit={} G={}, package bytes {}, credits {:?}",
        first.quality,
        first.se,
        first.gain.unwrap(),
        survivor.quality,
        survivor.se,
        survivor.credit,
        survivor.gain.unwrap(),
        header.package_bytes,
        expected.credits,
    );
}

#[derive(Debug, PartialEq, Eq)]
struct ObservedComparison {
    commit: Hash,
    models: [Hash; 2],
    quality: i64,
    se: u64,
    guards_pass: bool,
    quality_pass: bool,
    credit: u64,
    gain: Option<u64>,
    accepted_root: Option<Hash>,
    minimum: Option<u128>,
}

impl ObservedComparison {
    fn new(commit: Hash, models: [Hash; 2], result: &items::pair::Comparison) -> Self {
        assert_eq!(result.decisions.len(), 1);
        let decision = &result.decisions[0];
        Self {
            commit,
            models,
            quality: decision.quality,
            se: decision.se,
            guards_pass: decision.guards_pass,
            quality_pass: decision.quality_pass,
            credit: decision.credit,
            gain: decision.qualifying_gain,
            accepted_root: result.accepted.as_ref().map(|accepted| accepted.root),
            minimum: result.accepted.as_ref().map(|accepted| accepted.minimum),
        }
    }
}

fn retain_scored_copy(copies: &Temp, header: &BlockHeader, input: &BlockInput) {
    use std::fs;
    let dir = copies.0.join(header.height.to_string());
    archive::private_dir(&dir).unwrap();
    fs::write(dir.join("header"), &input.header).unwrap();
    fs::write(dir.join("body"), &input.body).unwrap();
    if let Some(payload) = input.payloads.values().next() {
        assert_eq!(input.payloads.len(), 1);
        fs::write(dir.join("payload"), payload).unwrap();
    }
}

type ScoredBounds = (
    BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
    body::BodyBounds,
);

fn scored_bounds(order: &BlockHistory) -> ScoredBounds {
    let registrations: BTreeMap<_, _> = order
        .registrations()
        .unwrap()
        .into_iter()
        .map(|(_, start)| (start.heights.start, start))
        .collect();
    let live = order.live_capacity();
    let limits = |effective| {
        order.active().parameters.capacity().wire_limits(
            effective,
            registrations
                .values()
                .map(|start| start.frozen.registration),
        )
    };
    let bounds = body::BodyBounds {
        live: limits(live),
        landing: order
            .landing()
            .unwrap()
            .map(|(_, start)| limits(live.landing(start.frozen))),
        max_edits: 1,
        migration: false,
    };
    (registrations, bounds)
}

fn read_scored_copy(
    follower: &Coordinator<impl CatalogSource, Fixture>,
    dir: &Path,
    id: Hash,
) -> Result<BlockInput> {
    use std::fs;
    let pin = follower.read(Select::Head)?;
    let (starts, bounds) = scored_bounds(pin.order);
    package::read(
        id,
        &pin.entry.state.rules,
        &starts,
        bounds,
        |object| match object {
            package::Object::Header(owner) if owner == id => fs::File::open(dir.join("header")),
            package::Object::Body(_) => fs::File::open(dir.join("body")),
            package::Object::Payload(_) => fs::File::open(dir.join("payload")),
            _ => panic!("unexpected owner {object:?}"),
        },
    )
}

#[derive(Debug, PartialEq, Eq)]
struct ScoredTip {
    header: BlockHeader,
    chainwork: u128,
    state: Hash,
    ledger: Hash,
    minimum: u128,
    manifest: Manifest,
    starts: Vec<u64>,
    delivery: Delivery,
    operations: Vec<OperationDelivery>,
    mode: nacre_rules::grants::ScoreMode,
    credits: [Option<u128>; 3],
    receipts: Vec<Vec<u8>>,
    parts: u64,
    checkpoint: (u64, Hash),
}

fn scored_tip(
    node: &Coordinator<impl CatalogSource, Fixture>,
    payees: [Hash; 3],
    unlock: u64,
) -> ScoredTip {
    let pin = node.read(Select::Head).unwrap();
    let state = &pin.entry.state;
    let header = pin.header().unwrap();
    assert_eq!(header.id(), pin.at().block_id);
    let budget = node.budget_status(None).unwrap();
    let checks = budget.checks.unwrap();
    assert_eq!(checks.checked_pairs, Some(1));
    assert_eq!(checks.checked_rows, Some(1544));
    assert_eq!(checks.local_work, Some(state.score_work));
    assert_eq!(state.budget.total_work(), state.score_work);
    assert!(
        state
            .ledger
            .ledger()
            .mining_grant(header.producer)
            .unwrap()
            .is_none()
    );
    ScoredTip {
        header: header.clone(),
        chainwork: state.chainwork,
        state: state.ledger.state().hash(),
        ledger: state.ledger.ledger().root(),
        minimum: state.ledger.state().minimum,
        manifest: node.model().unwrap().manifest().clone(),
        starts: state.windows.keys().copied().collect(),
        delivery: state.delivery,
        operations: state.operation_delivery.to_vec(),
        mode: budget.mode,
        credits: payees.map(|account| {
            match state
                .ledger
                .ledger()
                .get(&LedgerKey::ImmatureCredit { account, unlock })
                .unwrap()
            {
                Some(LedgerLeaf::ImmatureCredit(credit)) => Some(credit.amount),
                None => None,
                other => panic!("unexpected credit {other:?}"),
            }
        }),
        receipts: state.receipts.iter().map(Encode::encode_to_vec).collect(),
        parts: state.budget.checked_package_parts,
        checkpoint: node.checkpoint(),
    }
}

fn check_speculative_baseline(
    builder: &Coordinator<impl CatalogSource, Fixture>,
    proof: &crate::TrialProof,
    edits: [&nacre_edit::EditPayload; 2],
    body: &Body<'_>,
    after: [Hash; 2],
) {
    use nacre_codec::{List, merkle_root};
    use nacre_edit::{AdmissionLocks, Prefix, TrialContext};
    use nacre_exam::DRAW_ROWS;
    use scoring::{DrawJobs, Endpoint};

    let pin = builder.read(Select::Head).unwrap();
    let parent = &pin.entry.state;
    let order = pin.order;
    let (trial, terms) = order.landing().unwrap().unwrap();
    let base = builder.model().unwrap();
    let context = TrialContext {
        anchor: builder.nodes[&proof.anchor].state.release,
        rules: order.active().rules,
        start: proof.start,
        trial: proof.trial,
        first_inclusion: trial.heights.b,
        last_inclusion: trial.heights.b,
    };
    let anchor = builder.env.store.pin(&context.anchor, |_| Ok(())).unwrap();
    let limits = Window::opening_limits(&parent.rules, terms, parent).unwrap();
    let checked = edits.map(|edit| {
        edit.declaration(anchor.release().point.height, &limits)
            .unwrap()
            .check(&anchor, context, &limits)
            .unwrap()
    });
    assert!(checked[0].conflicts(&checked[1]));
    let scratch = Temp::new();
    let store = Store::open(&scratch.0).unwrap();
    let ends = std::array::from_fn::<_, 2, _>(|index| {
        let prefix = Prefix::from_live_parent(
            &anchor,
            &base,
            context,
            limits,
            parent.ledger.state().minimum,
            false,
            Vec::new(),
        )
        .unwrap();
        let admitted = AdmissionLocks::new(context, limits)
            .unwrap()
            .admit(checked[index].clone())
            .unwrap()
            .unwrap();
        let candidate = prefix.apply(&admitted, edits[index]).unwrap();
        for (&id, bytes) in candidate.fields() {
            assert_eq!(store.put_field(bytes).unwrap(), id);
        }
        assert_eq!(
            store.put_manifest(candidate.manifest()).unwrap(),
            after[index]
        );
        let mut release = parent.release;
        release.point.model = after[index];
        store.pin(&release, |_| Ok(())).unwrap()
    });
    let pins = [&base, &ends[0], &ends[1]];
    let models = pins.map(|pin| pin.manifest().clone());
    let view = parent.trial_exams[&1].view(exam_trial(trial)).unwrap();
    let jobs = DrawJobs::load(view, view.draw(proof.seed).unwrap(), &mut Source).unwrap();
    let tokenizer = builder.env.tokenizer.as_deref();
    let [base_column, weak_column, strong_column] =
        pins.map(|pin| jobs.score(pin, tokenizer).unwrap());
    // These are comparison-helper inputs only. The declared edits compete
    // for the same lock, and the zero-bond block contains a single comparison.
    let columns = [base_column, weak_column, strong_column];
    let two = items::pair::compare(&jobs, &models, &columns, parent, order, tokenizer).unwrap();
    let prefixed = two
        .accepted
        .as_ref()
        .unwrap_or_else(|| panic!("speculative decisions {:?}", two.decisions));
    assert_eq!(prefixed.rows.len(), 2 * DRAW_ROWS);
    let [base_column, stale_column, strong_column] = columns;
    let selected_models = [models[0].clone(), models[2].clone()];
    let stale = [stale_column, strong_column];
    assert!(matches!(
        items::pair::compare(&jobs, &selected_models, &stale, parent, order, tokenizer),
        Err(Failure::Invalid("score column binding"))
    ));
    let [_, strong_column] = stale;
    let one = items::pair::compare(
        &jobs,
        &selected_models,
        &[base_column, strong_column],
        parent,
        order,
        tokenizer,
    )
    .unwrap();
    let rebuilt = one.accepted.unwrap();
    let trial = body.improvement.as_ref().unwrap();
    assert_eq!(rebuilt.rows.len(), DRAW_ROWS);
    assert_eq!(rebuilt.gain, trial.edits[0].gain);
    assert_ne!(two.decisions[1].quality, one.decisions[0].quality);
    assert_ne!(two.decisions[1].se, one.decisions[0].se);
    assert_ne!(prefixed.rows[DRAW_ROWS].baseline, rebuilt.rows[0].baseline);
    // Compare IDs at the same ordinal to isolate the endpoint change.
    let speculative_ids = prefixed.rows[DRAW_ROWS..]
        .iter()
        .map(|row| {
            let mut row = body::Item::decode_exact(&row.encode_to_vec()).unwrap();
            row.comparison = 1;
            row.digest(trial.draw, &models[1], &models[2])
        })
        .collect::<Vec<_>>();
    for (prior, rebuilt) in speculative_ids.iter().zip(&rebuilt.ids) {
        assert_ne!(prior, rebuilt);
    }
    assert_ne!(merkle_root(&speculative_ids), rebuilt.root);
    assert_eq!(rebuilt.root, merkle_root(&rebuilt.ids));
    for (pos, row) in rebuilt.rows.iter().enumerate() {
        assert_eq!(
            row.encode_to_vec(),
            body.items[pos].encode_to_vec(),
            "rebuilt row {pos}"
        );
    }

    let position = DRAW_ROWS - 32;
    let mut altered = body::Item::decode_exact(&rebuilt.rows[position].encode_to_vec()).unwrap();
    let job = &jobs.jobs()[position];
    let endpoints = [
        Endpoint::load(base.store(), &models[0]).unwrap(),
        Endpoint::load(&store, &models[2]).unwrap(),
    ];
    assert!(!altered.compare(job, &endpoints, tokenizer).unwrap());
    let history = &mut altered.histories.as_mut().unwrap()[0];
    let mut tokens = history.as_slice().to_vec();
    tokens[0] = if tokens[0] == 0 { 1 } else { 0 };
    *history = List::new(tokens).unwrap();
    job.validate_histories(&altered, models[0].config().v, tokenizer)
        .unwrap();
    assert!(altered.compare(job, &endpoints, tokenizer).unwrap());
}

const TRANSFER_FUNDS: u128 = 250_000_000;
const TRANSFER_UNIT_LIMIT: u64 = 1_500_000;
const RECIPIENT: Hash = [0x52; 32];
/// The smallest NACRE transfer that may create its recipient account.
const CREATING_TRANSFER: u128 = 200_000;

#[derive(Clone, Copy)]
struct FeeLimitCase {
    limit: u128,
    included_units: &'static [u64],
}

impl FeeLimitCase {
    fn parameters(self, table: &ParameterTable) -> ParameterTable {
        table
            .with_values(&[
                (7, "FeeTarget", self.limit / 2),
                (7, "FeeLimit", self.limit),
            ])
            .unwrap()
    }
}

const FIRST_TRANSFER_LIMIT: FeeLimitCase = FeeLimitCase {
    limit: 160_000,
    included_units: &[],
};

// FeeLimit must be twice FeeTarget, so these are the adjacent legal limits.
const PREFIX_LIMITS: [FeeLimitCase; 3] = [
    FeeLimitCase {
        limit: 1_469_822,
        included_units: &[1_250_800],
    },
    FeeLimitCase {
        limit: 1_469_824,
        included_units: &[1_250_800, 219_024],
    },
    FeeLimitCase {
        limit: 1_469_826,
        included_units: &[1_250_800, 219_024],
    },
];

fn first_use_sender() -> (Hash, AuthRule) {
    let rule = AuthRule::Single(Box::new(key().public_key().unwrap()));
    (h(HashContext::Account, &rule.encode_to_vec()), rule)
}

/// Seed an uninitialized account in the private height-one checkpoint.
fn fund_first_use_sender<S: CatalogSource>(builder: &mut Coordinator<S, Fixture>) {
    let (sender, _) = first_use_sender();
    fund_fee_limit_sender(builder, sender, None);
}

fn fund_fee_limit_sender<S: CatalogSource>(
    builder: &mut Coordinator<S, Fixture>,
    sender: Hash,
    rule: Option<AuthRule>,
) {
    let head = builder.tip();
    assert_eq!(head.ledger.height(), 1);
    let mut ledger = head.ledger.ledger().clone();
    let mut state = head.ledger.state().clone();
    let mut account = Account::with_balance(TRANSFER_FUNDS);
    account.auth = rule;
    ledger
        .insert(
            LedgerKey::Account(sender),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    state.ledger = ledger.root();
    state.supply += TRANSFER_FUNDS;
    let entry = builder.nodes.get_mut(&head.release.block_id).unwrap();
    Arc::make_mut(&mut entry.state).ledger =
        SettledLedger::from_state(1, head.ledger.improvements(), state, ledger).unwrap();
    builder.published.tip = entry.state.clone();
}

fn first_use_transfer(nonce: u64) -> Vec<u8> {
    let (sender, rule) = first_use_sender();
    fee_limit_transfer(sender, (nonce == 0).then_some(rule), nonce, RECIPIENT, 0)
}

fn fee_limit_transfer(
    sender: Hash,
    rule: Option<AuthRule>,
    nonce: u64,
    recipient: Hash,
    tip: u128,
) -> Vec<u8> {
    let domain = net();
    let mut core = vec![1, 0];
    domain.network_id().encode(&mut core);
    domain.fork_id().encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.push(0); // Master authority.
    rule.encode(&mut core);
    1u128.encode(&mut core);
    tip.encode(&mut core);
    TRANSFER_UNIT_LIMIT.encode(&mut core);
    80u64.encode(&mut core);
    core.extend([0, 1, 0]); // No sponsor, one transfer.
    recipient.encode(&mut core);
    [0u8; 32].encode(&mut core);
    CREATING_TRANSFER.encode(&mut core);
    core.push(0); // No memo.
    let mut wire = vec![1, 0];
    wire.extend(&core);
    signature(domain, SigningPurpose::Tx, &core).encode(&mut wire);
    wire.push(0); // No payer witness.
    wire
}

fn check_fee_limit_template(
    case: FeeLimitCase,
    payout: Hash,
    items: u64,
    build: impl Fn(&[&[u8]]) -> (BlockInput, BranchSnapshot, Hash, TransactionOutcome),
) {
    let first = first_use_transfer(0);
    let second = first_use_transfer(1);
    let supplied = [first.as_slice(), second.as_slice()];
    let included = case.included_units.len();
    let attempted = if included == 0 { 1 } else { supplied.len() };
    let (input, parent, key, mut outcome) = build(&supplied[..attempted]);
    let (rebuilt, rebuilt_parent, rebuilt_key, survivors) = build(&supplied[..included]);
    assert_eq!((parent, key), (rebuilt_parent, rebuilt_key));
    assert_eq!(input.header, rebuilt.header);
    assert_eq!(input.body, rebuilt.body);
    assert_eq!(input.payloads, rebuilt.payloads);
    assert_eq!(
        outcome.omitted,
        (included..attempted)
            .map(|index| (index, Omission::Capacity))
            .collect::<Vec<_>>(),
    );
    assert_eq!(outcome.included.len(), included);
    assert_eq!(outcome.receipts.len(), included);
    for (receipt, &units) in outcome.receipts.iter().zip(case.included_units) {
        assert_eq!(receipt.outcome, Outcome::Success);
        assert_eq!(
            (receipt.units, receipt.fee_burned, receipt.tip),
            (units, nacre_rewards::base_fee(1, units).unwrap(), 0)
        );
    }
    assert_eq!(
        outcome.units,
        case.included_units
            .iter()
            .copied()
            .map(u128::from)
            .sum::<u128>()
    );
    assert_eq!(outcome.tips, 0);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(header.height, parent.head.height + 1);
    assert_eq!(header.producer, payout);
    assert_eq!(header.tx_count, included as u32);
    assert_eq!(header.item_count, items);
    outcome.omitted.clear();
    assert_eq!(outcome, survivors);
    println!(
        "FeeLimit {} with {items} rows: {} included, {} omitted, {} units, survivor rebuild matched",
        case.limit,
        included,
        attempted - included,
        outcome.units,
    );
}

fn check_rowless_fee_limit(case: FeeLimitCase) {
    let (_dir, builder, payout) = rowless_fee_limit_builder(case);
    let head = builder.read(Select::Head).unwrap().snapshot();
    let time = next_time(&builder);
    check_fee_limit_template(case, payout, 0, |txs| {
        let template = builder
            .prepare_transaction_block(head, payout, time, [], txs.iter().copied())
            .unwrap_or_else(|error| panic!("rowless FeeLimit {}: {error:?}", case.limit));
        (
            template.input,
            template.parent,
            template.work_key,
            template.transactions,
        )
    });
}

fn rowless_fee_limit_builder(case: FeeLimitCase) -> (Temp, Node, Hash) {
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let table = case.parameters(&table);
    let bundle = tiny_genesis::genesis(&table);
    let dir = Temp::new();
    let mut builder =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let payout = [0x73; 32];
    let genesis = builder.read(Select::Head).unwrap().snapshot();
    let (one, _, key) = builder
        .prepare_empty_block(genesis, payout, next_time(&builder))
        .unwrap();
    builder.stage(finish_work(&one, &key).0).unwrap();
    builder.follow([]).unwrap();
    fund_first_use_sender(&mut builder);
    let head = builder.read(Select::Head).unwrap().snapshot();
    assert_eq!(head.head.height, 1);
    (dir, builder, payout)
}

#[test]
fn pilot_template_fee_limit_rowless_single() {
    check_rowless_fee_limit(FIRST_TRANSFER_LIMIT);
}

#[test]
fn pilot_template_fee_limit_rowless_prefix() {
    for case in PREFIX_LIMITS {
        check_rowless_fee_limit(case);
    }
}

#[test]
fn pilot_template_fee_limit_scored() {
    for case in std::iter::once(FIRST_TRANSFER_LIMIT).chain(PREFIX_LIMITS) {
        scored_fixture_with_fee_limit(false, false, Some(case));
    }
}

#[test]
fn pilot_template_fee_limit_keeps_later_tip() {
    let (_dir, mut builder, payout) = rowless_fee_limit_builder(FeeLimitCase {
        limit: 1_230_000,
        included_units: &[1_219_024],
    });
    let (first, rule) = first_use_sender();
    let later = [0xff; 32];
    let recipient = [0x53; 32];
    let tip = 17;
    assert!(first < later);
    fund_fee_limit_sender(&mut builder, later, Some(rule.clone()));
    let oversized = fee_limit_transfer(first, Some(rule), 0, RECIPIENT, 41);
    let tipped = fee_limit_transfer(later, None, 0, recipient, tip);
    let untipped = fee_limit_transfer(later, None, 0, recipient, 0);
    let head = builder.read(Select::Head).unwrap().snapshot();
    let time = next_time(&builder);
    let build = |txs: &[&[u8]]| {
        builder
            .prepare_transaction_block(head, payout, time, [], txs.iter().copied())
            .unwrap()
    };
    let mut template = build(&[&oversized, &tipped]);
    let survivor = build(&[&tipped]);
    let without_tip = build(&[&untipped]);
    assert_eq!(template.transactions.omitted, [(0, Omission::Capacity)]);
    assert_eq!(template.transactions.receipts.len(), 1);
    let receipt = &template.transactions.receipts[0];
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!((receipt.units, receipt.tip), (1_219_024, tip));
    assert_eq!(template.transactions.tips, tip);
    template.transactions.omitted.clear();
    assert_eq!(template.transactions, survivor.transactions);
    assert_eq!(template.input.header, survivor.input.header);
    assert_eq!(template.input.body, survivor.input.body);
    assert_eq!(template.input.payloads, survivor.input.payloads);
    assert_eq!(template.parent, survivor.parent);
    assert_eq!(template.work_key, survivor.work_key);

    let unlock = head.head.height + 1 + builder.tip().rules.terms.commitment.maturity;
    let credit = |builder: &mut Node, template: TransactionTemplate| {
        let (input, _) = finish_work(&template.input, &template.work_key);
        let id = builder.stage(input).unwrap();
        let credit = builder.nodes[&id]
            .state
            .ledger
            .ledger()
            .get(&LedgerKey::ImmatureCredit {
                account: payout,
                unlock,
            })
            .unwrap();
        let Some(LedgerLeaf::ImmatureCredit(credit)) = credit else {
            panic!("missing producer payout");
        };
        credit.amount
    };
    let tipped_credit = credit(&mut builder, template);
    let untipped_credit = credit(&mut builder, without_tip);
    assert_eq!(tipped_credit, untipped_credit + tip);
}

fn transfer_at(domain: Net, expiry: u64, nonce: u64, amount: u128) -> Vec<u8> {
    let mut action = vec![0];
    RECIPIENT.encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    signed_actions_at_with_limit(domain, expiry, nonce, &[&action], TRANSFER_UNIT_LIMIT)
}

fn next_time(node: &Node) -> u64 {
    let pin = node.read(Select::Head).unwrap();
    pin.order.median_at(pin.snapshot().head.height).unwrap() + 600_000
}

/// The production journal for a keyless ordinary child of the published head.
fn ordinary_journal<'a>(
    node: &Node,
    pin: &'a ReadPin<'a, Fixture>,
) -> nacre_ledger::HeightJournal<'a> {
    let order = pin.order;
    let parent = &pin.entry.state;
    let (net, _) = node.env.domain(order, parent).unwrap();
    parent
        .ledger
        .begin_height_with_upgrades(
            &parent.rules.terms,
            nacre_ledger::BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: order.active().pool,
                kind: nacre_ledger::BlockKind::Ordinary(attempt(net, order.opening().unwrap().0)),
            },
            None,
            parent.upgrades.retiring(),
        )
        .unwrap()
}

fn tip_roots(node: &Node) -> (Hash, Hash, Hash, Vec<nacre_ledger::Receipt>, u128) {
    let tip = node.tip();
    (
        tip.release.block_id,
        tip.ledger.ledger().root(),
        tip.ledger.state().hash(),
        tip.receipts.clone(),
        tip.chainwork,
    )
}

#[test]
fn pilot_template_transactions_omission() {
    use crate::log::HISTORY_CLONES;
    use producer::transactions::{Omission, Room, TransactionBudget, TransactionQueue};

    let _funds = fixture_funds(TRANSFER_FUNDS);
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let bundle = tiny_genesis::genesis(&table);
    let open =
        |dir: &Temp| Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let builder_dir = Temp::new();
    let follower_dir = Temp::new();
    let mut builder = open(&builder_dir);
    let mut follower = open(&follower_dir);
    let payout = [0x73; 32];
    let origin = builder.read(Select::Head).unwrap().snapshot();

    // Height one installs the funded fixture account on every replay.
    let (one, _, one_key) = builder
        .prepare_empty_block(origin, payout, next_time(&builder))
        .unwrap();
    let (one, _) = finish_work(&one, &one_key);
    let one_id = builder.stage(one.clone()).unwrap();
    builder.follow([]).unwrap();
    assert_eq!(follower.stage(one.clone()).unwrap(), one_id);
    follower.follow([]).unwrap();
    let head = builder.read(Select::Head).unwrap().snapshot();
    assert_eq!(head.head.block_id, one_id);
    let sender = builder
        .tip()
        .ledger
        .ledger()
        .account(SENDER)
        .unwrap()
        .unwrap();
    assert_eq!(sender.balance, TRANSFER_FUNDS);
    let time = next_time(&builder);
    let height = head.head.height + 1;
    assert_eq!(height, 2);

    // Overlapping starts: one registration for the start opened at height
    // one and one for the start opened at height two.
    let manifest = builder
        .env
        .store
        .read_manifest(builder.tip().release.point.model)
        .unwrap();
    let edit = tiny_genesis::model_edit(&manifest, 0, 0.25, false);
    let registration = tiny_genesis::signed_training(
        &builder,
        one_id,
        &tiny_genesis::mining_key(),
        &edit,
        None,
        None,
    );
    let early_key = HybridSecretKey::from_seeds(&[12; 32], &[13; 32]).unwrap();
    let early = tiny_genesis::signed_training(
        &builder,
        origin.head.block_id,
        &early_key,
        &edit,
        None,
        None,
    );
    let starts: BTreeSet<_> = [&registration, &early]
        .map(|case| case.opening.context.start)
        .into();
    assert_eq!(starts, BTreeSet::from([1, 2]));
    let registrations = [registration.signed.as_slice(), early.signed.as_slice()];
    let registration_bytes = registration.signed.len() + early.signed.len();

    let valid = transfer_at(net(), 80, 0, CREATING_TRANSFER);
    let revert = transfer_at(net(), 80, 1, TRANSFER_FUNDS * 2);
    let inclusive = transfer_at(net(), height, 2, 5);
    let gap = transfer_at(net(), 80, 9, 1);
    let expired = transfer_at(net(), height - 1, 2, 5);
    let other_domain = transfer_at(
        Net::new(u32::from_le_bytes(*b"NT2\0"), 0).unwrap(),
        80,
        2,
        5,
    );
    let garbage = vec![1, 0, 7];
    let supplied: Vec<&[u8]> = vec![
        &garbage,
        &gap,
        &valid,
        &revert,
        &valid,
        &expired,
        &other_domain,
        &inclusive,
    ];
    let survivors: Vec<&[u8]> = vec![&inclusive, &revert, &valid];
    let supplied_bytes: usize = supplied.iter().map(|raw| raw.len()).sum();
    let wide = TransactionBudget {
        entries: supplied.len(),
        bytes: supplied_bytes,
    };

    let before = builder.tip();
    let checkpoint = builder.checkpoint();
    let cursors = builder.cursors.len();
    let staged_inputs = builder.inputs.len();
    let journal_entries = std::fs::read_dir(builder_dir.0.join("chain"))
        .unwrap()
        .count();
    let prepare = |builder: &Node, parent, txs: &[&[u8]], budget| {
        builder.prepare_transaction_block_with_budget(
            parent,
            payout,
            time,
            registrations,
            txs.iter().copied(),
            2,
            registration_bytes,
            budget,
        )
    };
    HISTORY_CLONES.set(0);
    CURSOR_VISITS.set(0);
    let omission = prepare(&builder, head, &supplied, wide).unwrap();
    assert_eq!(HISTORY_CLONES.get(), 0);
    assert_eq!(CURSOR_VISITS.get(), 0);
    assert_eq!(omission.parent, head);
    assert_eq!(
        omission.work_key,
        builder
            .read(Select::Head)
            .unwrap()
            .order
            .next_work_key()
            .unwrap()
    );
    assert_eq!(
        omission.registered.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from(registrations.map(|raw| h(HashContext::Commit, raw)))
    );
    let outcome = &omission.transactions;
    assert_eq!(
        outcome.omitted,
        [
            (0, Omission::Framing),
            (1, Omission::Inclusion),
            (5, Omission::Framing),
            (6, Omission::Framing),
        ]
    );
    let id = |raw: &[u8]| {
        SignedTx::read(&mut Reader::new(raw), before.rules.terms.authority_policy())
            .unwrap()
            .sibling_frame(net(), height)
            .unwrap()
            .id
    };
    assert_eq!(outcome.included, [id(&valid), id(&revert), id(&inclusive)]);
    let outcomes: Vec<_> = outcome.receipts.iter().map(|r| r.outcome).collect();
    assert_eq!(
        outcomes,
        [
            nacre_ledger::Outcome::Success,
            nacre_ledger::Outcome::Reverted(0),
            nacre_ledger::Outcome::Success,
        ]
    );
    assert!(outcome.receipts.iter().all(|receipt| receipt.units > 0));
    assert_eq!(
        outcome.units,
        outcome
            .receipts
            .iter()
            .map(|r| u128::from(r.units))
            .sum::<u128>()
    );
    assert_eq!(outcome.tips, 0);
    println!(
        "omission run: included {} omitted {:?} units {} receipts {:?}",
        outcome.included.len(),
        outcome.omitted,
        outcome.units,
        outcomes
    );

    // Body: version, the registration, then the transactions in consensus order.
    let header = BlockHeader::decode_exact(&omission.input.header).unwrap();
    assert_eq!(header.nonce, 0);
    assert_eq!((header.tx_count, header.item_count, header.gain), (3, 0, 0));
    assert_eq!(header.bond, 0);
    assert!(header.score_auth.is_none());
    assert_eq!(header.producer, payout);
    assert_eq!(header.tx_root, nacre_codec::merkle_root(&outcome.included));
    let mut expected_body = 6u16.encode_to_vec();
    VarU64(2).encode(&mut expected_body);
    // The queue selects registrations in signed-byte order.
    let mut listed = registrations;
    listed.sort_unstable();
    for raw in listed {
        expected_body.extend_from_slice(raw);
    }
    VarU64(3).encode(&mut expected_body);
    for raw in [&valid, &revert, &inclusive] {
        expected_body.extend_from_slice(raw);
    }
    expected_body.extend([0, 0, 0]);
    assert_eq!(omission.input.body, expected_body);
    assert_eq!(header.package_bytes, expected_body.len() as u64);
    assert_eq!(
        header.part_root,
        nacre_codec::merkle_root(&[&expected_body])
    );
    assert!(omission.input.payloads.is_empty());

    // Survivor-only and reordered supply build the same template.
    let survivor = prepare(&builder, head, &survivors, wide).unwrap();
    assert!(survivor.transactions.omitted.is_empty());
    let mut reversed = supplied.clone();
    reversed.reverse();
    let reordered = prepare(&builder, head, &reversed, wide).unwrap();
    for other in [&survivor, &reordered] {
        assert_eq!(other.input.header, omission.input.header);
        assert_eq!(other.input.body, omission.input.body);
        assert_eq!(other.transactions.included, outcome.included);
        assert_eq!(other.transactions.receipts, outcome.receipts);
        assert_eq!(other.registered, omission.registered);
    }
    println!(
        "survivor-only and reversed supply match header {} bytes, body {} bytes",
        omission.input.header.len(),
        omission.input.body.len()
    );

    // Local intake counts every supplied record and byte before dedup.
    for (entries, bytes, refused) in [
        (
            wide.entries - 1,
            wide.bytes,
            Some("transaction queue entries"),
        ),
        (wide.entries, wide.bytes, None),
        (wide.entries + 1, wide.bytes, None),
        (
            wide.entries,
            wide.bytes - 1,
            Some("transaction queue bytes"),
        ),
        (wide.entries, wide.bytes + 1, None),
    ] {
        let result = prepare(
            &builder,
            head,
            &supplied,
            TransactionBudget { entries, bytes },
        );
        match refused {
            Some(resource) => assert!(
                matches!(result, Err(Failure::StagingCapacity(r)) if r == resource),
                "entries {entries} bytes {bytes}"
            ),
            None => assert_eq!(result.unwrap().input.header, omission.input.header),
        }
    }
    // Zero and one record.
    let empty = TransactionBudget {
        entries: 0,
        bytes: 0,
    };
    let none = prepare(&builder, head, &[], empty).unwrap();
    let (registration_only, _, _, _) = builder
        .prepare_registration_block(head, payout, time, registrations)
        .unwrap();
    assert_eq!(none.input.header, registration_only.header);
    assert_eq!(none.input.body, registration_only.body);
    assert!(matches!(
        prepare(&builder, head, &[&valid], empty),
        Err(Failure::StagingCapacity("transaction queue entries"))
    ));
    let single = TransactionBudget {
        entries: 1,
        bytes: valid.len(),
    };
    assert_eq!(
        prepare(&builder, head, &[&valid], single)
            .unwrap()
            .transactions
            .included,
        [id(&valid)]
    );

    // Inclusive validity: expiry height - 1 / height / height + 1.
    for (expiry, included) in [(height - 1, false), (height, true), (height + 1, true)] {
        let raw = transfer_at(net(), expiry, 0, CREATING_TRANSFER);
        let result = builder
            .prepare_transaction_block(head, payout, time, [], [raw.as_slice()])
            .unwrap();
        assert_eq!(result.transactions.included.len(), usize::from(included));
        if !included {
            assert_eq!(result.transactions.omitted, [(0, Omission::Framing)]);
        }
    }

    // Intrinsic and reserved units and the base fee bound at L - 1 / L / L + 1.
    {
        let mut action = vec![0];
        RECIPIENT.encode(&mut action);
        [0u8; 32].encode(&mut action);
        CREATING_TRANSFER.encode(&mut action);
        let with = |limit: u64, max_base_fee: u128| {
            signed_actions_at_with_fee(net(), 80, 0, &[&action], limit, max_base_fee)
        };
        let base_rate = before.ledger.state().base_rate;
        let probe = with(500_000, base_rate);
        let intrinsic = 1000 + 16 * probe.len() as u64;
        let run = |raw: Vec<u8>| {
            let template = builder
                .prepare_transaction_block(head, payout, time, [], [raw.as_slice()])
                .unwrap();
            (
                template.transactions.omitted,
                template
                    .transactions
                    .receipts
                    .iter()
                    .map(|r| (r.outcome, r.units))
                    .collect::<Vec<_>>(),
            )
        };
        let refused = vec![(0, Omission::Inclusion)];
        let exhausted = |limit| vec![(nacre_ledger::Outcome::Exhausted(0), limit)];
        assert_eq!(
            run(with(intrinsic - 1, base_rate)),
            (refused.clone(), vec![])
        );
        for limit in [intrinsic, intrinsic + 1] {
            assert_eq!(run(with(limit, base_rate)), (vec![], exhausted(limit)));
        }
        let cap = nacre_ledger::TX_UNITS;
        for limit in [cap - 1, cap] {
            let (omitted, receipts) = run(with(limit, base_rate));
            assert!(omitted.is_empty(), "unit limit {limit}");
            assert_eq!(receipts[0].0, nacre_ledger::Outcome::Success);
        }
        assert_eq!(run(with(cap + 1, base_rate)), (refused.clone(), vec![]));
        assert_eq!(
            run(with(TRANSFER_UNIT_LIMIT, base_rate - 1)),
            (refused, vec![])
        );
        for max_base_fee in [base_rate, base_rate + 1] {
            assert_eq!(
                run(with(TRANSFER_UNIT_LIMIT, max_base_fee)).1[0].0,
                nacre_ledger::Outcome::Success
            );
        }
        println!("intrinsic {intrinsic} units, reserved cap {cap}, base rate {base_rate}");
    }

    let mut settle = vec![24];
    [0x24u8; 32].encode(&mut settle);
    let settle = signed(3, &settle);

    // Consensus room at count, list bytes and fee units, each at L - 1 / L / L + 1.
    {
        let pin = builder.read(Select::Head).unwrap();
        let parent = &pin.entry.state;
        let policy = parent.rules.terms.authority_policy();
        let base_rate = parent.ledger.state().base_rate;
        let queue = TransactionQueue::from_attempts(survivors.iter().copied(), wide).unwrap();
        let production = Room::new(parent, &ordinary_journal(&builder, &pin), 6, 0, &[]).unwrap();
        assert_eq!(production.count, parent.rules.order.get("BlockTx"));
        assert_eq!(
            production.fee_units,
            parent.rules.order.value(7, "FeeLimit")
        );
        let list_bytes = 1 + survivors.iter().map(|raw| raw.len() as u128).sum::<u128>();
        // The room derives from the body and block limits of every limit set.
        let fixed = 6;
        let header_bytes = BlockHeader::MIN_ENCODED_LEN as u128;
        let exact = nacre_rules::capacity::WireLimits {
            body: fixed + list_bytes,
            payload: 0,
            block: header_bytes + fixed + list_bytes,
        };
        for (body, block, room) in [
            (exact.body - 1, exact.block, list_bytes - 1),
            (exact.body, exact.block, list_bytes),
            (exact.body + 1, exact.block, list_bytes),
            (exact.body, exact.block - 1, list_bytes - 1),
            (exact.body, exact.block + 1, list_bytes),
        ] {
            let limits = nacre_rules::capacity::WireLimits {
                body,
                block,
                ..exact
            };
            let derived = Room::new(
                parent,
                &ordinary_journal(&builder, &pin),
                fixed as usize,
                0,
                &[exact, limits],
            )
            .unwrap();
            assert_eq!(derived.bytes, room, "body {body} block {block}");
        }
        let detached =
            Room::new(parent, &ordinary_journal(&builder, &pin), 6, 1, &[exact]).unwrap();
        assert_eq!(detached.bytes, list_bytes - 1);
        let open_room = Room {
            count: 3,
            bytes: list_bytes,
            fee_units: outcome.units,
        };
        let mut full = ordinary_journal(&builder, &pin);
        let carried = queue
            .execute(&mut full, net(), base_rate, policy, open_room, None, None)
            .unwrap();
        assert_eq!(carried.outcome.included, outcome.included);
        let mut without_context = ordinary_journal(&builder, &pin);
        let carried = TransactionQueue::from_attempts([settle.as_slice()], wide)
            .unwrap()
            .execute(
                &mut without_context,
                net(),
                base_rate,
                policy,
                open_room,
                None,
                None,
            )
            .unwrap();
        assert_eq!(carried.outcome.omitted, [(0, Omission::Unsupported)]);
        let mut two = ordinary_journal(&builder, &pin);
        TransactionQueue::from_attempts([valid.as_slice(), revert.as_slice()], wide)
            .unwrap()
            .execute(&mut two, net(), base_rate, policy, open_room, None, None)
            .unwrap();
        let rooms = [
            (
                "count",
                Room {
                    count: 2,
                    ..open_room
                },
                Room {
                    count: 4,
                    ..open_room
                },
            ),
            (
                "bytes",
                Room {
                    bytes: list_bytes - 1,
                    ..open_room
                },
                Room {
                    bytes: list_bytes + 1,
                    ..open_room
                },
            ),
            (
                "fee units",
                Room {
                    fee_units: outcome.units - 1,
                    ..open_room
                },
                Room {
                    fee_units: outcome.units + 1,
                    ..open_room
                },
            ),
        ];
        for (name, short, wider) in rooms {
            let mut journal = ordinary_journal(&builder, &pin);
            let carried = queue
                .execute(&mut journal, net(), base_rate, policy, short, None, None)
                .unwrap();
            // The last in consensus order is omitted and leaves no effect.
            assert_eq!(carried.outcome.omitted, [(0, Omission::Capacity)], "{name}");
            assert_eq!(carried.outcome.included, outcome.included[..2], "{name}");
            assert_eq!(
                journal.transaction_roots(),
                two.transaction_roots(),
                "{name}"
            );
            assert_eq!(journal.ledger().root(), two.ledger().root(), "{name}");
            assert_eq!(journal.receipts(), two.receipts(), "{name}");
            for room in [open_room, wider] {
                let mut journal = ordinary_journal(&builder, &pin);
                let carried = queue
                    .execute(&mut journal, net(), base_rate, policy, room, None, None)
                    .unwrap();
                assert!(carried.outcome.omitted.is_empty(), "{name}");
                assert_eq!(
                    journal.transaction_roots(),
                    full.transaction_roots(),
                    "{name}"
                );
                assert_eq!(journal.ledger().root(), full.ledger().root(), "{name}");
            }
            println!("{name}: limit - 1 omitted one, limit and limit + 1 included three");
        }
    }

    // Session inputs: a master grant and a session-signed transfer in one
    // child, the same transfer under a changed or absent session, and a
    // bounty settlement with a nonce gap.
    {
        use nacre_ledger::{AuthorityAction, SessionGrant, Signer, TxParticipant, TxSender};
        let policy = before.rules.terms.authority_policy();
        let grant = SessionGrant::decode_exact(include_bytes!(
            "../../../../nacre-ledger/tests/fixtures/authority/session-grant.bin"
        ))
        .unwrap();
        // The fixture grant allows transfers to the fixture C account only.
        let permitted: Hash =
            *include_bytes!("../../../../nacre-ledger/tests/fixtures/authority/c-account.bin");
        assert_eq!(
            grant.recipients.as_ref().map(|set| set.as_slice().to_vec()),
            Some(vec![permitted])
        );
        let mut changed = grant.clone();
        *changed.key = HybridSecretKey::from_seeds(&[9; 32], &[10; 32])
            .unwrap()
            .public_key()
            .unwrap();
        let add = |grant: &SessionGrant| {
            let action = AuthorityAction::AddSessionKey(Box::new(grant.clone())).encode_to_vec();
            signed_actions_at_with_limit(net(), 80, 0, &[&action], 2_000_000)
        };
        let (add, add_changed) = (add(&grant), add(&changed));
        let mut action = vec![0];
        permitted.encode(&mut action);
        [0u8; 32].encode(&mut action);
        CREATING_TRANSFER.encode(&mut action);
        let mut core = vec![1, 0];
        net().network_id().encode(&mut core);
        net().fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: SENDER,
                lane: grant.lane,
                nonce: 0,
                initial: None,
            },
            signer: Signer::Session { key_id: 0 },
        }
        .encode_with_caps(policy.caps, &mut core)
        .unwrap();
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        TRANSFER_UNIT_LIMIT.encode(&mut core);
        80u64.encode(&mut core);
        core.push(0);
        VarU64(1).encode(&mut core);
        core.extend(&action);
        core.push(0);
        let session_key = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
        let context = SigningContext::from_core(
            net(),
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            &core,
        )
        .unwrap();
        let mut session = vec![1, 0];
        session.extend(&core);
        Proof::new(vec![session_key.sign(context.message()).unwrap()])
            .unwrap()
            .encode(&mut session);
        session.push(0);
        let preview = |txs: &[&[u8]]| {
            builder
                .prepare_transaction_block(head, payout, time, [], txs.iter().copied())
                .unwrap()
                .transactions
        };
        let granted = preview(&[&settle, &session, &add]);
        println!(
            "session: included {} omitted {:?} receipts {:?}",
            granted.included.len(),
            granted.omitted,
            granted
                .receipts
                .iter()
                .map(|r| r.outcome)
                .collect::<Vec<_>>()
        );
        assert_eq!(granted.included, [id(&add), id(&session)]);
        assert_eq!(granted.omitted, [(0, Omission::Inclusion)]);
        assert!(
            granted
                .receipts
                .iter()
                .all(|r| r.outcome == nacre_ledger::Outcome::Success)
        );
        let moved = preview(&[&add_changed, &session]);
        assert_eq!(moved.included, [id(&add_changed)]);
        assert_eq!(moved.omitted, [(1, Omission::Inclusion)]);
        let absent = preview(&[&session]);
        assert!(absent.included.is_empty());
        assert_eq!(absent.omitted, [(0, Omission::Inclusion)]);
    }

    check_registration_fee_order();

    // Previews leave the live branch and archive untouched.
    assert!(Arc::ptr_eq(&before, &builder.tip()));
    assert_eq!(builder.checkpoint(), checkpoint);
    assert_eq!(builder.cursors.len(), cursors);
    assert_eq!(builder.inputs.len(), staged_inputs);
    assert_eq!(
        std::fs::read_dir(builder_dir.0.join("chain"))
            .unwrap()
            .count(),
        journal_entries
    );

    // An independent follower stages, follows and reopens the mined template.
    let (mined, solved) = finish_work(&omission.input, &omission.work_key);
    let two_id = follower.stage(mined.clone()).unwrap();
    assert_eq!(two_id, solved.id());
    follower.follow([]).unwrap();
    let staged = tip_roots(&follower);
    assert_eq!(staged.0, two_id);
    assert_eq!(staged.2, solved.state);
    assert_eq!(staged.3, outcome.receipts);
    let recipient = follower
        .tip()
        .ledger
        .ledger()
        .account(RECIPIENT)
        .unwrap()
        .unwrap();
    assert_eq!(recipient.balance, CREATING_TRANSFER + 5);
    drop(follower);
    let follower = open(&follower_dir);
    assert_eq!(tip_roots(&follower), staged);
    drop(follower);

    // A later tip change: the builder publishes a heavier branch whose first
    // child carries only the valid transfer.
    let replacement = prepare(&builder, head, &[&valid], wide).unwrap();
    let (replacement_mined, _) = finish_work(&replacement.input, &replacement.work_key);
    let replacement_id = builder.stage(replacement_mined.clone()).unwrap();
    assert_ne!(replacement_id, two_id);
    builder.follow([]).unwrap();
    assert!(matches!(
        prepare(&builder, head, &supplied, wide),
        Err(Failure::WrongBranch)
    ));
    let moved = builder.read(Select::Head).unwrap().snapshot();
    let later_time = next_time(&builder);
    let later = |txs: &[&[u8]]| {
        builder
            .prepare_transaction_block_with_budget(
                moved,
                payout,
                later_time,
                [],
                txs.iter().copied(),
                0,
                0,
                wide,
            )
            .unwrap()
    };
    let rebuilt = later(&supplied);
    assert_eq!(
        rebuilt.transactions.omitted,
        [
            (0, Omission::Framing),
            (1, Omission::Inclusion),
            (2, Omission::Inclusion),
            (5, Omission::Framing),
            (6, Omission::Framing),
            (7, Omission::Framing),
        ]
    );
    assert_eq!(rebuilt.transactions.included, [id(&revert)]);
    let rebuilt_survivor = later(&[&revert]);
    assert_eq!(rebuilt_survivor.input.header, rebuilt.input.header);
    assert_eq!(rebuilt_survivor.input.body, rebuilt.input.body);
    let (three, _) = finish_work(&rebuilt.input, &rebuilt.work_key);
    builder.stage(three.clone()).unwrap();
    builder.follow([]).unwrap();
    let mut follower = open(&follower_dir);
    follower.stage(replacement_mined).unwrap();
    follower.stage(three).unwrap();
    follower.follow([]).unwrap();
    assert_eq!(tip_roots(&follower), tip_roots(&builder));
    drop(follower);
    let follower = open(&follower_dir);
    assert_eq!(tip_roots(&follower), tip_roots(&builder));
    println!(
        "follower reopened at height {} after the tip change",
        follower.tip().release.point.height
    );
    drop(follower);

    // One landing, its rows and both columns, with transactions after it.
    scored_fixture(false, true);
}

/// Registration fees are charged before the transaction list: the largest
/// successful transfer from the paying account shrinks by exactly the fee.
fn check_registration_fee_order() {
    let _funds = fixture_funds(TRANSFER_FUNDS);
    // Starts at or below Maturity, or at FreeTrial and later trials, register
    // without a fee. Maturity must exceed the fixed 24-block Finality.
    let table = ParameterTable::private_tiny()
        .with_values(&[
            (6, "InitialWork", 1),
            (7, "Maturity", 25),
            (7, "FreeTrial", 16),
        ])
        .unwrap();
    let bundle = tiny_genesis::genesis(&table);
    let dir = Temp::new();
    let mut node = Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let payout = [0x73; 32];
    let mut fee = 0;
    let mut own = None;
    while fee == 0 {
        let head = node.read(Select::Head).unwrap().snapshot();
        assert!(head.head.height < 128, "no paid registration start");
        let (input, _, work_key) = node
            .prepare_empty_block(head, payout, next_time(&node))
            .unwrap();
        let (input, _) = finish_work(&input, &work_key);
        node.stage(input).unwrap();
        node.follow([]).unwrap();
        let tip = node.tip().release.block_id;
        let manifest = node
            .env
            .store
            .read_manifest(node.tip().release.point.model)
            .unwrap();
        let edit = tiny_genesis::model_edit(&manifest, 0, 0.25, false);
        let signed = tiny_genesis::signed_training(&node, tip, &key(), &edit, None, None);
        let order = node.prefix(tip).unwrap();
        let starts: BTreeMap<_, _> = order
            .registrations()
            .unwrap()
            .into_iter()
            .map(|(_, start)| (start.heights.start, start))
            .collect();
        let parsed =
            body::Registration::read(&mut Reader::new(&signed.signed), &node.tip().rules, &starts)
                .unwrap()
                .parsed;
        assert_eq!(parsed.payer, SENDER);
        fee = parsed.fee;
        own = Some(signed);
    }
    let own = own.unwrap();
    let head = node.read(Select::Head).unwrap().snapshot();
    let time = next_time(&node);
    let tip = node.tip();
    let balance = tip
        .ledger
        .ledger()
        .account(SENDER)
        .unwrap()
        .unwrap()
        .balance;
    let reserve =
        nacre_rewards::base_fee(tip.ledger.state().base_rate, TRANSFER_UNIT_LIMIT).unwrap();
    let largest = balance - fee - reserve;
    let outcome = |registered: bool, amount: u128| {
        let raw = transfer_at(net(), 80, 0, amount);
        let registrations: &[&[u8]] = if registered { &[&own.signed] } else { &[] };
        let template = node
            .prepare_transaction_block(
                head,
                payout,
                time,
                registrations.iter().copied(),
                [raw.as_slice()],
            )
            .unwrap();
        assert_eq!(template.registered.len(), usize::from(registered));
        let [receipt] = template.transactions.receipts.as_slice() else {
            panic!("one receipt for amount {amount}");
        };
        receipt.outcome
    };
    let success = nacre_ledger::Outcome::Success;
    let reverted = nacre_ledger::Outcome::Reverted(0);
    for (amount, expected) in [
        (largest - 1, success),
        (largest, success),
        (largest + 1, reverted),
    ] {
        assert_eq!(outcome(true, amount), expected, "amount {amount} after fee");
    }
    for (amount, expected) in [
        (largest + fee - 1, success),
        (largest + fee, success),
        (largest + fee + 1, reverted),
    ] {
        assert_eq!(
            outcome(false, amount),
            expected,
            "amount {amount} without fee"
        );
    }
    println!(
        "registration fee {fee} at height {} precedes the transfer: largest {largest} with, {} without",
        head.head.height + 1,
        largest + fee
    );
    check_registration_units(&mut node);
}

/// A signed commitment by `secret` for the start opening after `parent`,
/// with its fee paid by the funded fixture account through a Master
/// sponsor proof.
fn sponsored_registration(
    node: &Node,
    parent: Hash,
    secret: &HybridSecretKey,
    edit: &nacre_edit::EditPayload,
) -> Vec<u8> {
    use nacre_ledger::{AccountSigningContext, AuthorityContent, Signer};
    use nacre_rules::{admission::CommitmentCore, trials::hiding_preimage};

    let order = node.prefix(parent).unwrap();
    let (_, start) = order.opening().unwrap();
    let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
    let rule = AuthRule::Single(Box::new(secret.public_key().unwrap()));
    let author = h(HashContext::Account, &rule.encode_to_vec());
    let salt = [start.context.start as u8; 32];
    let prior = &node.nodes[&parent].state;
    let rules = &prior.rules;
    let limits = Window::opening_limits(rules, start, prior).unwrap();
    let payload = h(HashContext::EditPayload, &edit.encode(&limits).unwrap());
    let declared = edit.declaration(order.height(), &limits).unwrap();
    let declaration = declared.encode(&limits).unwrap();
    let (fee, bits) = rules
        .registrations
        .terms(
            start.context,
            declared.uses.len() as u128,
            !declared.changes.is_empty(),
        )
        .unwrap();
    let mut commit = CommitmentCore {
        context: start.context,
        rules: order.active().rules,
        pool: order.active().pool,
        author,
        payer: SENDER,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(start.context, author, salt, payload),
        ),
        bounty: None,
        expected: None,
        declaration: &declaration,
        fee,
        stamp: 0,
    };
    let mut signed = loop {
        let wire = commit.wire();
        if nacre_rules::admission::stamp_passes(&wire, bits) {
            break wire;
        }
        commit.stamp += 1;
    };
    assert!(prior.ledger.ledger().account(author).unwrap().is_none());
    let caps = rules.terms.authority_policy().caps;
    let sign = SigningPurpose::CommitSign;
    let signing = SigningContext::from_core(net, sign, sign.signer_role(), &signed).unwrap();
    let authority = AuthorityContent {
        signer: Signer::Master,
        initial: Some(rule),
        proof: Proof::new(vec![secret.sign(signing.message()).unwrap()]).unwrap(),
    };
    let pay = SigningPurpose::CommitPay;
    let paying =
        AccountSigningContext::from_core(net, pay, pay.signer_role(), SENDER, &signed).unwrap();
    let sponsor = AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: Proof::new(vec![key().sign(paying.message()).unwrap()]).unwrap(),
    };
    signed.extend(authority.to_nbe(caps).unwrap());
    true.encode(&mut signed);
    signed.extend(sponsor.to_nbe(caps).unwrap());
    signed
}

/// Registration units with a transaction in the same template: the
/// per-start count at limit - 1 / limit / limit + 1 and the local intake at
/// -1 / exact / +1. The funded account pays every selected fee ahead of its
/// own transfer at the exact remaining balance.
fn check_registration_units(node: &mut Node) {
    use nacre_rules::capacity::ScaledLimit;
    use producer::transactions::TransactionBudget;

    let head = node.read(Select::Head).unwrap().snapshot();
    let parent = head.head.block_id;
    let tip = node.tip();
    let time = next_time(node);
    let order = node.prefix(parent).unwrap();
    let starts: BTreeMap<_, _> = order
        .registrations()
        .unwrap()
        .into_iter()
        .map(|(_, start)| (start.heights.start, start))
        .collect();
    let (_, opening) = order.opening().unwrap();
    let limit = ScaledLimit::new(
        tip.rules.registrations.registrations,
        opening.frozen.registration,
    )
    .charge_limit() as usize;
    assert_eq!(
        (limit, opening.frozen.registration),
        (tip.rules.order.get("Registrations") as usize, 0)
    );
    let manifest = node
        .env
        .store
        .read_manifest(tip.release.point.model)
        .unwrap();
    let edit = tiny_genesis::model_edit(&manifest, 0, 0.25, false);
    let mut records: Vec<_> = (0..=limit as u8)
        .map(|i| {
            let secret = HybridSecretKey::from_seeds(&[0x60 + i; 32], &[0x70 + i; 32]).unwrap();
            sponsored_registration(node, parent, &secret, &edit)
        })
        .collect();
    records.sort_unstable();
    let parsed: Vec<_> = records
        .iter()
        .map(|raw| {
            body::Registration::read(&mut Reader::new(raw), &tip.rules, &starts)
                .unwrap()
                .parsed
        })
        .collect();
    let fee = parsed[0].fee;
    assert!(fee > 0);
    assert!(parsed.iter().all(|core| {
        core.payer == SENDER
            && core.author != SENDER
            && core.fee == fee
            && core.context.start == opening.heights.start
    }));
    let balance = tip
        .ledger
        .ledger()
        .account(SENDER)
        .unwrap()
        .unwrap()
        .balance;
    let base_rate = tip.ledger.state().base_rate;
    let reserve = nacre_rewards::base_fee(base_rate, TRANSFER_UNIT_LIMIT).unwrap();
    let ids: Vec<_> = records
        .iter()
        .map(|raw| h(HashContext::Commit, raw))
        .collect();
    let prepare = |count: usize, raw: &[u8], entries: usize, bytes: usize| {
        // Supply in reverse signed-byte order.
        let supplied: Vec<&[u8]> = records[..count].iter().rev().map(Vec::as_slice).collect();
        node.prepare_transaction_block_with_budget(
            head,
            [0x73; 32],
            time,
            supplied,
            [raw],
            entries,
            bytes,
            TransactionBudget {
                entries: 1,
                bytes: raw.len(),
            },
        )
    };
    let bytes_of = |count: usize| records[..count].iter().map(Vec::len).sum::<usize>();
    let mut limit_template = None;
    for count in [limit - 1, limit, limit + 1] {
        let selected = count.min(limit);
        // The selected fees are charged before the transaction list.
        let largest = balance - selected as u128 * fee - reserve;
        for (amount, outcome) in [
            (largest, nacre_ledger::Outcome::Success),
            (largest + 1, nacre_ledger::Outcome::Reverted(0)),
        ] {
            let raw = transfer_at(net(), 80, 0, amount);
            let template = prepare(count, &raw, count, bytes_of(count)).unwrap();
            // Successful IDs are reported in ID order.
            let mut enrolled = ids[..selected].to_vec();
            enrolled.sort_unstable();
            assert_eq!(template.registered, enrolled, "count {count}");
            let receipts: Vec<_> = template
                .transactions
                .receipts
                .iter()
                .map(|r| r.outcome)
                .collect();
            assert_eq!(receipts, [outcome], "count {count} amount {amount}");
            // Body: version, the selected records in signed-byte order, the
            // transaction, then no transition, improvement or items.
            let mut expected = 6u16.encode_to_vec();
            VarU64(selected as u64).encode(&mut expected);
            for record in &records[..selected] {
                expected.extend_from_slice(record);
            }
            VarU64(1).encode(&mut expected);
            expected.extend_from_slice(&raw);
            expected.extend([0, 0, 0]);
            assert_eq!(template.input.body, expected, "count {count}");
            if count == limit && outcome == nacre_ledger::Outcome::Success {
                limit_template = Some((template, raw, amount));
            }
        }
    }
    let (template, raw, amount) = limit_template.unwrap();

    // Local intake at -1 / exact / +1 records and bytes, with the transaction.
    let exact = bytes_of(limit);
    for (entries, bytes, refused) in [
        (limit - 1, exact, Some("registration queue entries")),
        (limit, exact - 1, Some("registration queue bytes")),
        (limit, exact, None),
        (limit + 1, exact + 1, None),
    ] {
        let result = prepare(limit, &raw, entries, bytes);
        match refused {
            Some(resource) => assert!(
                matches!(result, Err(Failure::StagingCapacity(r)) if r == resource),
                "entries {entries} bytes {bytes}"
            ),
            None => {
                let same = result.unwrap();
                assert_eq!(same.input.header, template.input.header);
                assert_eq!(same.input.body, template.input.body);
                assert_eq!(same.registered, template.registered);
                assert_eq!(same.transactions, template.transactions);
            }
        }
    }

    // Consensus refuses the fifth record of one start, even ahead of a
    // transaction, through the same replay that checks the template.
    let header = BlockHeader::decode_exact(&template.input.header).unwrap();
    let mut over = 6u16.encode_to_vec();
    VarU64(limit as u64 + 1).encode(&mut over);
    for record in &records {
        over.extend_from_slice(record);
    }
    VarU64(1).encode(&mut over);
    over.extend_from_slice(&raw);
    over.extend([0, 0, 0]);
    let mut over_header = header.clone();
    over_header.body_id = h(HashContext::BlockBody, &over);
    over_header.package_bytes = over.len() as u64;
    over_header.part_root = nacre_codec::merkle_root(&[&over]);
    let refused = {
        let pin = node.read(Select::Head).unwrap();
        node.env.check_ordinary_template(
            &ServiceBranch {
                order: pin.order,
                nodes: &node.nodes,
                lookback: None,
                provisional: None,
            },
            &pin.entry.state,
            &BlockInput {
                header: over_header.encode_to_vec(),
                body: over,
                payloads: BTreeMap::new(),
            },
            &mut *node.source.reader().unwrap(),
            &node.inputs,
        )
    };
    assert!(
        matches!(refused, Err(Failure::Invalid("registration list"))),
        "limit + 1 records: {:?}",
        refused.err()
    );

    // The node stages the limit template: four sponsored fees, then the
    // transfer of everything but its own fee reserve.
    let (mined, solved) = finish_work(&template.input, &template.work_key);
    assert_eq!(node.stage(mined).unwrap(), solved.id());
    node.follow([]).unwrap();
    let staged = node.tip();
    assert_eq!(staged.release.block_id, solved.id());
    assert_eq!(staged.ledger.state().hash(), solved.state);
    assert_eq!(staged.receipts, template.transactions.receipts);
    assert_eq!(
        staged.registered.iter().map(|r| r.id).collect::<Vec<_>>(),
        template.registered
    );
    for id in &ids[..limit] {
        let live = staged.live_registrations.get(id).unwrap();
        assert_eq!((live.payer, live.fee), (SENDER, fee));
    }
    assert!(staged.live_registrations.get(&ids[limit]).is_none());
    let receipt = &template.transactions.receipts[0];
    let spent = balance
        - staged
            .ledger
            .ledger()
            .account(SENDER)
            .unwrap()
            .unwrap()
            .balance;
    println!(
        "registration units: limit {limit} at start {}, fee {fee} each; counts {}/{limit}/{} select {}/{limit}/{limit}; transfer {amount} after {limit} fees, units {}, sender spent {spent}",
        opening.heights.start,
        limit - 1,
        limit + 1,
        limit - 1,
        receipt.units,
    );
    assert_eq!(
        spent,
        limit as u128 * fee + amount + nacre_rewards::base_fee(base_rate, receipt.units).unwrap()
    );
}

#[test]
fn pilot_template_backed_scored_signs_and_replays() {
    backed_fixture(2 * tiny_genesis::FIRST_SCORE_BOND);
}

#[test]
fn pilot_template_backed_scored_short_grant_keeps_keyless() {
    backed_fixture(tiny_genesis::FIRST_SCORE_BOND - 1);
}

/// A funded Master opens one grant at height 2 and lands one comparison at
/// 18. The backed export shares every byte with the replayed keyless
/// template except its bond and State commitment. Only a proof by the
/// enrolled key for this grant installs searchable work, and the mined block
/// passes full replay with the bond locked. A grant below the bond refuses
/// backing and leaves the keyless template minable to the same payout.
fn backed_fixture(limit: u128) {
    use crate::{BackedWorkTemplate, BackingRefusal, CheckedWorkRequest};
    use nacre_crypto::SigningMessage;
    use nacre_rules::grants::ScoreMode;

    let mut landing = backed_landing(limit);
    let BackedLanding {
        parent,
        payout,
        time,
        parent_root,
        release,
        ..
    } = landing;
    let grant = landing.grant.clone();
    let (proof, payloads) = (&landing.proof, &landing.payloads);
    let signed = [landing.reveal.as_slice()];
    let builder = &mut landing.builder;
    let request = CheckedWorkRequest::Scored {
        trial: proof,
        signed: &signed,
        payloads,
        transactions: &[],
        budget: None,
    };
    let prepare = |grant_id| {
        BackedWorkTemplate::prepare(builder, parent, payout, time, grant_id, request)
            .unwrap()
            .expect("scored landing")
    };
    // A grant this payout does not hold refuses backing and keeps the work.
    let other = prepare([0x99; 32]);
    assert_eq!(other.backed.err(), Some(BackingRefusal::WrongGrant));
    let work = prepare(grant.id);
    let keyless = work.keyless.header().clone();
    assert_eq!(work.keyless.mode(), MiningMode::Full);
    assert_eq!((keyless.bond, keyless.score_auth.is_some()), (0, false));
    assert_eq!(keyless, *other.keyless.header());
    // Without transactions the backed room selects the same keyless bytes.
    let (plain, _, key) = builder
        .prepare_scored_block(parent, payout, time, proof, &signed, payloads)
        .unwrap()
        .unwrap();
    assert_eq!(work.keyless.test_input().header, plain.header);
    assert_eq!(work.keyless.test_input().body, plain.body);
    let required = work.keyless.required_bond();
    assert_eq!(required, tiny_genesis::FIRST_SCORE_BOND);

    if limit < required {
        use super::tiny_genesis::mining::lifecycle::{MiningWork, SigningState};

        assert_eq!(
            work.backed.as_ref().err(),
            Some(&BackingRefusal::ShortGrant)
        );
        // Exhaustion stops backed signing and continues keyless to the
        // same payout. A new grant needs explicit configuration.
        let mut miner = MiningWork::new(payout, Some(grant.id));
        let _ = miner.start(&*builder).unwrap();
        miner
            .enable_signing(Box::new(FixtureSigner(grant.key.to_vec())))
            .unwrap();
        let selected = miner.select_scored(&*builder, work.clone()).unwrap();
        assert_eq!(selected.warning, Some("short-grant"));
        assert_eq!(selected.template.mode(), MiningMode::Full);
        assert!(selected.template.matches(&work.keyless));
        assert_eq!(selected.record.free, (Some(limit), Some(limit)));
        assert_eq!(
            miner.status(&*builder).unwrap().signing,
            SigningState::Locked
        );
        miner.stop();
        drop(miner);
        // Keyless fallback mines to the same payout and leaves the grant.
        let (mined, solved) = finish_work(work.keyless.test_input(), &key);
        assert_eq!(builder.stage(mined).unwrap(), solved.id());
        builder.follow([]).unwrap();
        let tip = builder.tip();
        assert_eq!(tip.release.block_id, solved.id());
        let kept = tip.ledger.ledger().mining_grant(payout).unwrap().unwrap();
        assert_eq!((kept.free, kept.locked), (limit, 0));
        let budget = builder.budget_status(None).unwrap();
        assert_eq!(budget.mode, ScoreMode::FullCheck);
        eprintln!(
            "short grant {limit} < {required}: keyless fallback {:?}",
            solved.id()
        );
        return;
    }

    let backed = work.backed.expect("usable grant");
    let header = backed.header().clone();
    assert_eq!(header.bond, required);
    assert_eq!(backed.required_bond(), required);
    assert_eq!(backed.grant(), grant.id);
    let (reward, tips) = backed.exposure();
    assert_eq!(backed.terms().required(reward, tips), Ok(required));
    assert_eq!(backed.policy(), table_policy(builder));
    assert_eq!(backed.parent_ledger().root(), parent_root);
    let post = backed
        .post_tx_ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap();
    assert_eq!((post.free, post.locked), (limit, 0));
    assert_eq!(backed.binding(), work.keyless.binding());
    assert_eq!(
        backed.prefix(),
        &header.encode_to_vec()[..HEADER_PREFIX_BYTES]
    );
    assert_eq!(backed.template().encode_to_vec(), backed.prefix());
    let mut unbonded = header.clone();
    unbonded.bond = 0;
    unbonded.state = keyless.state;
    assert_eq!(unbonded, keyless);
    assert_ne!(header.state, keyless.state);

    let net = Net::new(header.network, header.fork).unwrap();
    let attest = |secret: &HybridSecretKey, grant_id: Hash| {
        let mut core = backed.prefix().to_vec();
        core.extend(grant_id);
        let message = SigningMessage::from_core(net, SigningPurpose::ScoreAttest, &core).unwrap();
        let mut proof = grant_id.to_vec();
        proof.extend(secret.sign(&message).unwrap().to_nbe().unwrap());
        proof
    };
    // Another key, another grant ID or a cut proof installs no work.
    let other_key = HybridSecretKey::from_seeds(&[0x50; 32], &[0x51; 32]).unwrap();
    assert!(backed.attest(&attest(&other_key, grant.id)).is_err());
    assert!(
        backed
            .attest(&attest(&tiny_genesis::mining_key(), [0x99; 32]))
            .is_err()
    );
    let good = attest(&tiny_genesis::mining_key(), grant.id);
    assert!(backed.attest(&good[..good.len() - 1]).is_err());
    let attested = backed.attest(&good).unwrap();
    assert_eq!(attested.mode(), MiningMode::Backed);
    assert_eq!(attested.binding(), backed.binding());
    assert_eq!(attested.required_bond(), required);
    assert_eq!(attested.test_input().header.len(), 3997);
    assert_eq!(attested.test_input().body, work.keyless.test_input().body);
    assert!(!attested.matches(&work.keyless));

    // Host status from the exact replayed candidate shows usable backing.
    let pin = builder.read(Select::Head).unwrap();
    assert_eq!(pin.release(), release);
    let observation = CandidateObservation::from_versioned_replay(
        &pin,
        Some(grant.id),
        &crate::HeaderEnvelope::new(crate::BlockVersion::Prepared, attested.header().clone()),
        backed.post_tx_ledger(),
        backed.terms(),
        backed.exposure(),
        Some(&grant.key),
    );
    let status = builder
        .mining_status(
            payout,
            Some(&MiningObservation {
                payout,
                configured: Some(grant.id),
                activity: MiningActivity::Candidate {
                    header: attested.header(),
                    replay: &observation,
                },
            }),
            None,
        )
        .unwrap();
    assert_eq!(status.candidate.mode, Some(MiningMode::Backed));
    assert_eq!(status.candidate.bond, Some(required));
    assert_eq!(status.grant.usable_bond, required);
    assert_eq!(status.warning, None);

    let (mined, solved) = finish_work(attested.test_input(), &key);
    assert_eq!(builder.stage(mined).unwrap(), solved.id());
    builder.follow([]).unwrap();
    let tip = builder.tip();
    assert_eq!(tip.release.block_id, solved.id());
    assert_eq!(tip.ledger.state().hash(), header.state);
    let locked = tip.ledger.ledger().mining_grant(payout).unwrap().unwrap();
    assert_eq!((locked.free, locked.locked), (limit - required, required));
    let budget = builder.budget_status(None).unwrap();
    assert_eq!(budget.mode, ScoreMode::Backed { amount: required });
    eprintln!(
        "backed {required} of {limit}: header {} bytes, block {:?}",
        attested.test_input().header.len(),
        solved.id()
    );
}

/// One scored landing at 18 for the funded fixture Master, which opened a
/// grant of `limit` at height 2 and is the payout.
struct BackedLanding {
    _funds: Box<dyn std::any::Any>,
    _dir: Temp,
    builder: Coordinator<PreviewSource, Fixture>,
    parent: BranchSnapshot,
    net: Net,
    payout: Hash,
    time: u64,
    proof: crate::TrialProof,
    reveal: Vec<u8>,
    payloads: BTreeMap<Hash, Vec<u8>>,
    grant: nacre_ledger::MiningGrantEntry,
    parent_root: Hash,
    release: nacre_store::Release,
}

fn backed_landing(limit: u128) -> BackedLanding {
    backed_landing_for(
        limit,
        &tiny_genesis::mining_key().public_key().unwrap().to_nbe(),
    )
}

fn backed_landing_for(limit: u128, mining_key: &[u8]) -> BackedLanding {
    let funds: Box<dyn std::any::Any> = Box::new(fixture_funds(TRANSFER_FUNDS));
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1), (6, "InitialTarget", 800_000_000)])
        .unwrap();
    let bundle = tiny_genesis::genesis(&table);
    let tokenizer_dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        std::path::PathBuf::from,
    );
    let tokenizer =
        Arc::new(Tokenizer::load(&tokenizer_dir).expect("load the pinned tokenizer bundle"));
    let dir = Temp::new();
    let genesis = &bundle.genesis;
    let mut builder = Coordinator::open_staged(
        &dir.0,
        genesis,
        &table,
        None,
        PreviewSource(Source),
        Some(tokenizer),
        upgrade::fixture_catalog,
        |recording| {
            Catalog::stage_fixture(
                pins(genesis),
                genesis.network,
                genesis.zero_model,
                recording,
            )
        },
        vec![],
        ArchiveAccess::Write(Check::Sample),
    )
    .unwrap();
    // The fixture Master is the grant owner and the payout.
    let payout = SENDER;
    let start = builder.read(Select::Head).unwrap().snapshot();
    let manifest = builder.model().unwrap().manifest().clone();
    let author = HybridSecretKey::from_seeds(&[0x40; 32], &[0x41; 32]).unwrap();
    let case = tiny_genesis::signed_training(
        &builder,
        start.head.block_id,
        &author,
        &tiny_genesis::model_edit(&manifest, 0, 1.0, false),
        Some(manifest.model_hash()),
        None,
    );
    let mut setup = vec![42];
    setup.extend(mining_key);
    limit.encode(&mut setup);
    let setup = signed_actions_at(net(), 80, 0, &[&setup]);
    for height in 1..=17 {
        let pin = builder.read(Select::Head).unwrap();
        let time = pin.order.median_at(height - 1).unwrap() + 600_000;
        let records: &[&[u8]] = if height == 1 {
            &[case.signed.as_slice()]
        } else {
            &[]
        };
        let (template, key) = if height == 2 {
            let template = builder
                .prepare_transaction_block(
                    pin.snapshot(),
                    payout,
                    time,
                    records.iter().copied(),
                    [setup.as_slice()],
                )
                .unwrap();
            assert_eq!(
                template.transactions.included.len(),
                1,
                "{:?}",
                template.transactions.omitted
            );
            (template.input, template.work_key)
        } else {
            let (input, _, key, _) = builder
                .prepare_registration_block(pin.snapshot(), payout, time, records.iter().copied())
                .unwrap();
            (input, key)
        };
        let (input, header) = finish_work(&template, &key);
        assert_eq!(builder.stage(input).unwrap(), header.id());
        builder.follow([]).unwrap();
    }

    let pin = builder.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let order = pin.order;
    let prior = &pin.entry.state;
    assert_eq!(parent.head.height, 17);
    let net = Net::new(parent.head.network, parent.head.fork).unwrap();
    let (trial, _) = order.landing().unwrap().unwrap();
    let draw_input = order.draw_input_at(1).unwrap();
    let (delay, seed) = crate::DelayProof::generate(&draw_input, &prior.rules.order).unwrap();
    let proof = crate::TrialProof {
        anchor: trial.anchor,
        start: 1,
        trial: trial.heights.j,
        draw_height: draw_input.s,
        draw_block: draw_input.block_id,
        seed: seed.hash(),
        delay,
    };
    let view = prior.trial_exams[&1].view(exam_trial(trial)).unwrap();
    let draw = view.draw(seed.hash()).unwrap();
    let (opening, authority) = case.reveal_proof(draw.hash(), &author);
    let mut reveal = opening.wire();
    reveal.extend(
        authority
            .to_nbe(prior.rules.terms.authority_policy().caps)
            .unwrap(),
    );
    let payloads = BTreeMap::from([(case.opening.payload, case.raw.clone())]);
    let grant = prior.ledger.ledger().mining_grant(payout).unwrap().unwrap();
    assert_eq!((grant.limit, grant.free, grant.locked), (limit, limit, 0));
    let parent_root = prior.ledger.ledger().root();
    let release = prior.release;
    let time = order.median_at(17).unwrap() + 600_000;
    BackedLanding {
        _funds: funds,
        _dir: dir,
        builder,
        parent,
        net,
        payout,
        time,
        proof,
        reveal,
        payloads,
        grant,
        parent_root,
        release,
    }
}

fn table_policy<S: CatalogSource>(node: &Coordinator<S, Fixture>) -> nacre_ledger::AuthorityPolicy {
    node.tip().rules.terms.authority_policy()
}

/// O49 at the host on a real export: both free checks, keyless fallback
/// to the same payout, per-template award records, exposure restored on
/// replacement and rollback risk cleared only when the close pins after 24
/// descendants (13 §3, the 509 and 533 case).
#[test]
fn grant_509() {
    use super::tiny_genesis::mining::lifecycle::{MiningWork, SigningState};
    use crate::{BackedWorkTemplate, BackingRefusal, CheckedWorkRequest};

    use tiny_genesis::signer::{
        LockedIdentity,
        backing::{GrantPin, HostSigner},
    };

    let limit = 2 * tiny_genesis::FIRST_SCORE_BOND;
    let password = "disposable grant test";
    let identity = LockedIdentity::generate(password).unwrap();
    let mut landing = backed_landing_for(limit, identity.public_key());
    let BackedLanding {
        parent,
        net,
        payout,
        time,
        ..
    } = landing;
    let grant = landing.grant.clone();
    let signed = [landing.reveal.as_slice()];
    let mut close_action = vec![43];
    grant.id.encode(&mut close_action);
    let close_in_candidate = signed_actions_at(net, 80, 1, &[&close_action]);
    let closing_list = [close_in_candidate.as_slice()];
    let (proof, payloads) = (&landing.proof, &landing.payloads);
    let scored = |transactions| CheckedWorkRequest::Scored {
        trial: proof,
        signed: &signed,
        payloads,
        transactions,
        budget: None,
    };
    let builder = &mut landing.builder;
    let prepare = |builder: &Coordinator<PreviewSource, Fixture>, transactions| {
        BackedWorkTemplate::prepare(
            builder,
            parent,
            payout,
            time,
            grant.id,
            scored(transactions),
        )
        .unwrap()
        .expect("scored landing")
    };

    // Both free checks: a close in the candidate's own transaction list
    // removes backing although the parent still holds the whole grant.
    let closing = prepare(builder, &closing_list);
    assert_eq!(
        closing.backed.as_ref().err(),
        Some(&BackingRefusal::MissingGrant)
    );
    assert_eq!(closing.keyless.transactions().included.len(), 1);
    let work = builder
        .pin_landing(parent)
        .unwrap()
        .prepare_backed_explained(
            payout,
            time,
            grant.id,
            (proof, &signed, payloads),
            &mut |_| {},
        )
        .unwrap()
        .expect("host landing on a checked parent");
    let export = work.backed.as_ref().expect("usable grant");
    let required = export.required_bond();
    assert_eq!(required, tiny_genesis::FIRST_SCORE_BOND);
    for ledger in [export.parent_ledger(), export.post_tx_ledger()] {
        let entry = ledger.mining_grant(payout).unwrap().unwrap();
        assert_eq!((entry.free, entry.locked), (limit, 0));
    }

    // The host never signs while locked and continues keyless instead.
    let mut miner = MiningWork::new(payout, Some(grant.id));
    let _ = miner.start(&*builder).unwrap();
    let locked = miner.select_scored(&*builder, work.clone()).unwrap();
    assert_eq!(locked.template.mode(), MiningMode::Full);
    assert_eq!(locked.template.header().producer, payout);
    assert_eq!(locked.warning, Some("unavailable"));
    assert_eq!(
        miner.status(&*builder).unwrap().signing,
        SigningState::Locked
    );
    let grant_pin = GrantPin::configure(
        identity.public_key(),
        net,
        payout,
        grant.id,
        export.parent_ledger(),
    )
    .unwrap();
    let signer = HostSigner::unlock(identity, grant_pin, password, export.parent_ledger()).unwrap();
    miner.enable_signing(Box::new(signer)).unwrap();
    assert_eq!(
        miner.status(&*builder).unwrap().signing,
        SigningState::Unlocked
    );
    let backed = miner.select_scored(&*builder, work.clone()).unwrap();
    assert_eq!(backed.template.mode(), MiningMode::Backed);
    assert_eq!(backed.warning, None);
    assert_eq!(backed.template.header().bond, required);
    // A post-transaction close drops the signer and keeps keyless work.
    let fallback = miner.select_scored(&*builder, closing.clone()).unwrap();
    assert_eq!(fallback.template.mode(), MiningMode::Full);
    assert_eq!(fallback.warning, Some("missing-grant"));
    assert_eq!(fallback.template.header().producer, payout);
    assert_eq!(
        miner.status(&*builder).unwrap().signing,
        SigningState::Locked
    );

    // Per-template records: awards, maturity, exposure, bonds, both free
    // checks and the lock's return.
    let (gross, tips) = export.exposure();
    let terms = export.terms();
    let records = miner.templates().to_vec();
    assert_eq!(records.len(), 3);
    let cut = gross / 8;
    for record in &records {
        assert_eq!((record.parent, record.payout), (parent, payout));
        assert_eq!(
            (record.block_pay, record.gross, record.tips),
            (terms.block_pay, gross, tips)
        );
        assert_eq!(record.cut, cut);
        assert_eq!(record.authors, gross - cut);
        assert_eq!(record.producer_award, terms.block_pay + cut + tips);
        assert_eq!(record.award_unlock, 18 + terms.maturity);
        assert_eq!(record.exposure, terms.block_pay + gross + tips);
        assert_eq!(record.required, required);
    }
    assert_eq!(
        records
            .iter()
            .map(|r| (r.mode, r.bond, r.free, r.bond_return, r.warning))
            .collect::<Vec<_>>(),
        [
            (
                MiningMode::Full,
                0,
                (Some(limit), Some(limit)),
                None,
                Some("unavailable")
            ),
            (
                MiningMode::Backed,
                required,
                (Some(limit), Some(limit)),
                Some(18 + 25),
                None
            ),
            (
                MiningMode::Full,
                0,
                (Some(limit), None),
                None,
                Some("missing-grant")
            ),
        ]
    );
    assert_ne!(records[0].template, records[1].template);
    miner.stop();
    drop(miner);

    // Mine the backed landing. Its lock is visible in checked status.
    let (mined, solved) = finish_work(backed.template.test_input(), &parent_key(builder));
    let backed_id = builder.stage(mined).unwrap();
    assert_eq!(backed_id, solved.id());
    builder.follow([]).unwrap();
    let status = builder.mining_status(payout, None, None).unwrap();
    assert_eq!(status.at.block_id, backed_id);
    assert_eq!(
        (
            status.grant.free,
            status.grant.locked,
            status.grant.remaining_risk
        ),
        (limit - required, required, limit)
    );

    // Replace 18 with the keyless sibling and one child. The checked
    // exposure is restored on the surviving branch.
    let (sibling, header) = finish_work(work.keyless.test_input(), &parent_key(builder));
    let sibling_id = builder.stage(sibling).unwrap();
    assert_eq!(sibling_id, header.id());
    let child = payment(&*builder, sibling_id, payout, &[]).unwrap();
    let mut tip = builder.stage(child).unwrap();
    builder.follow([]).unwrap();
    assert_eq!(builder.tip().release.block_id, tip);
    let status = builder.mining_status(payout, None, None).unwrap();
    assert_eq!(
        (status.grant.current, status.grant.free, status.grant.locked),
        (Some(grant.id), limit, 0)
    );
    let replaced = builder.nodes[&backed_id].state.ledger.ledger();
    let kept = replaced.mining_grant(payout).unwrap().unwrap();
    assert_eq!((kept.free, kept.locked), (limit - required, required));
    let rows = builder
        .mining_exposure(payout, None, None, None)
        .unwrap()
        .items;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].id, rows[0].limit, rows[0].lost),
        (grant.id, limit, 0)
    );
    assert_eq!(rows[0].closed, None);

    // Delete the unlocked grant. Its rollback risk stays until 24
    // descendants pin the close, then only that exposure clears.
    let close = signed_actions_at(net, 80, 1, &[&close_action]);
    let closed_at = builder.tip().release.point.height + 1;
    tip = builder
        .stage(payment(&*builder, tip, payout, &[close]).unwrap())
        .unwrap();
    builder.follow([]).unwrap();
    assert!(
        builder
            .tip()
            .ledger
            .ledger()
            .mining_grant(payout)
            .unwrap()
            .is_none()
    );
    loop {
        let height = builder.tip().release.point.height;
        let status = builder.mining_status(payout, None, None).unwrap();
        assert_eq!(status.grant.current, None);
        assert_eq!((status.grant.free, status.grant.locked), (0, 0));
        assert_eq!(status.grant.usable_bond, 0);
        let row = status
            .grant
            .last_closed
            .expect("closed grant stays visible");
        assert_eq!(
            (row.id, row.closed, row.returned),
            (grant.id, Some(closed_at), limit)
        );
        if height < closed_at + 24 {
            assert!(!row.pinned, "at {height}");
            assert_eq!(row.rollback_risk, limit, "at {height}");
        } else {
            assert_eq!(builder.checkpoint().0, closed_at);
            assert!(row.pinned);
            assert_eq!(row.rollback_risk, 0);
            break;
        }
        tip = builder
            .stage(payment(&*builder, tip, payout, &[]).unwrap())
            .unwrap();
        builder.follow([]).unwrap();
    }
    eprintln!(
        "grant {limit}: backed {required} replaced at 18, closed at {closed_at}, pinned at {}",
        closed_at + 24
    );
}

/// A checked block revokes the grant while the host has only rowless work.
/// Binding that block drops the open signer before any scored candidate
/// reaches selection. Keyless work continues to the same payout.
#[test]
fn grant_revoked_while_rowless() {
    use super::tiny_genesis::mining::{
        host::child_time,
        lifecycle::{MiningWork, SigningState},
    };

    use tiny_genesis::signer::{
        LockedIdentity,
        backing::{GrantPin, HostSigner},
    };

    let limit = 2 * tiny_genesis::FIRST_SCORE_BOND;
    let password = "disposable grant test";
    let identity = LockedIdentity::generate(password).unwrap();
    let mut landing = backed_landing_for(limit, identity.public_key());
    let BackedLanding {
        parent,
        net,
        payout,
        time,
        ..
    } = landing;
    let grant = landing.grant.clone();
    let signed = [landing.reveal.as_slice()];
    let (proof, payloads) = (&landing.proof, &landing.payloads);
    let builder = &mut landing.builder;
    let work = builder
        .pin_landing(parent)
        .unwrap()
        .prepare_backed_explained(
            payout,
            time,
            grant.id,
            (proof, &signed, payloads),
            &mut |_| {},
        )
        .unwrap()
        .expect("host landing on a checked parent");
    let export = work.backed.as_ref().expect("usable grant");
    let grant_pin = GrantPin::configure(
        identity.public_key(),
        net,
        payout,
        grant.id,
        export.parent_ledger(),
    )
    .unwrap();
    let signer = HostSigner::unlock(identity, grant_pin, password, export.parent_ledger()).unwrap();
    let signing = |miner: &MiningWork, builder: &Coordinator<PreviewSource, Fixture>| {
        miner.status(builder).unwrap().signing
    };

    // The host unlocks before it binds its first parent, as at startup.
    let mut miner = MiningWork::new(payout, Some(grant.id));
    miner.enable_signing(Box::new(signer)).unwrap();
    let _ = miner.start(&*builder).unwrap();
    assert_eq!(signing(&miner, builder), SigningState::Unlocked);
    let backed = miner.select_scored(&*builder, work).unwrap();
    assert_eq!(backed.template.mode(), MiningMode::Backed);

    // The backed landing locks its bond. The grant stays usable on the new
    // parent, so binding it keeps the signer.
    let (mined, solved) = finish_work(backed.template.test_input(), &parent_key(builder));
    assert_eq!(builder.stage(mined).unwrap(), solved.id());
    builder.follow([]).unwrap();
    let _ = miner.refresh(&*builder).unwrap();
    assert_eq!(signing(&miner, builder), SigningState::Unlocked);

    // A close while the bond is locked revokes the grant in the next block.
    let mut close = vec![43];
    grant.id.encode(&mut close);
    let close = signed_actions_at(net, 80, 1, &[&close]);
    let revoked = builder
        .stage(payment(&*builder, solved.id(), payout, &[close]).unwrap())
        .unwrap();
    builder.follow([]).unwrap();
    assert_eq!(builder.tip().release.block_id, revoked);
    let entry = builder
        .tip()
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap();
    assert_eq!((entry.id, entry.revoked), (grant.id, true));

    // Binding the revoking block drops the signer. Only rowless work is
    // issued afterwards, still to the configured payout.
    let _ = miner.refresh(&*builder).unwrap();
    assert_eq!(signing(&miner, builder), SigningState::Locked);
    let rowless = miner
        .nonce(&*builder, child_time(&*builder, time).unwrap())
        .unwrap();
    let (bound, _) = rowless.rowless().expect("rowless keyless work");
    assert_eq!(bound.head.block_id, revoked);
    drop(rowless);
    let status = miner.status(&*builder).unwrap();
    assert_eq!(status.node.warning, Some("revoked"));
    assert_eq!(status.node.payout, payout);
    miner.stop();
    eprintln!("grant revoked at {revoked:?}: signer dropped on rebind, rowless work continues");
}

/// Signs only the exported prefix, with the enrolled fixture key.
struct FixtureSigner(Vec<u8>);

impl super::tiny_genesis::mining::lifecycle::MiningSigner for FixtureSigner {
    fn enable(&mut self) -> Result<()> {
        Ok(())
    }

    fn attest(
        &mut self,
        current: super::tiny_genesis::mining::WorkBinding,
        work: &crate::BackedWorkTemplate,
    ) -> std::result::Result<
        crate::CheckedWorkTemplate,
        super::tiny_genesis::mining::lifecycle::SignerRefusal,
    > {
        use super::tiny_genesis::mining::lifecycle::SignerRefusal;

        if (current.parent, current.key) != work.binding() {
            return Err(SignerRefusal::Stale);
        }
        let header = work.header();
        let net = Net::new(header.network, header.fork).unwrap();
        let mut core = work.prefix().to_vec();
        core.extend(work.grant());
        let message =
            nacre_crypto::SigningMessage::from_core(net, SigningPurpose::ScoreAttest, &core)
                .unwrap();
        let mut proof = work.grant().to_vec();
        proof.extend(
            tiny_genesis::mining_key()
                .sign(&message)
                .unwrap()
                .to_nbe()
                .unwrap(),
        );
        work.attest(&proof).map_err(|_| SignerRefusal::Unverified)
    }

    fn public_key(&self) -> Option<&[u8]> {
        Some(&self.0)
    }
}

/// The work key for the published head's next child.
fn parent_key(node: &Coordinator<PreviewSource, Fixture>) -> Hash {
    node.read(Select::Head)
        .unwrap()
        .order
        .next_work_key()
        .unwrap()
}
