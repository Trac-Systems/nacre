use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Network, h, merkle_root};
use nacre_order::{
    ActiveRules, BlockHeader, BlockHistory, CheckedBody, Checkpoint, Conflict, DelayProof,
    DrawInput, OrderParameters, ScoreAuthority, SeedInput, TrialHeights, TrialProof,
    improvement_target, median_time, next_work,
};
use nacre_replay::parse_hash;
use nacre_rules::Genesis;

const Z: Hash = [0; 32];
const EMPTY: &[u8] = &[6, 0, 0, 0, 0, 0, 0];
const MILLIS: u64 = 600_000;

fn genesis(table: &OrderParameters, time_ms: u64) -> Genesis {
    Genesis {
        network: Network::Devnet,
        time_ms,
        zero_model: Z,
        initial_state: Z,
        rules: [1; 32],
        parameters: table.hash(),
        reward_table: Z,
        pool: [2; 32],
        guards: [3; 32],
        tokenizer: Z,
    }
}

fn history() -> BlockHistory {
    let table = OrderParameters::private_tiny();
    BlockHistory::new(&genesis(&table, 0), &table).unwrap()
}

fn template(branch: &BlockHistory, time_ms: u64) -> BlockHeader {
    let active = branch.active();
    let empty = h(HashContext::MerkleEmpty, &[]);
    let parent = branch.block(branch.height()).map(|b| b.header());
    BlockHeader {
        network: branch.network(),
        fork: active.fork,
        genesis: branch.genesis_id(),
        height: branch.height() + 1,
        parent: branch.tip_id(),
        time_ms,
        work: branch.next_work().unwrap(),
        producer: [4; 32],
        rules: active.rules,
        parameters: active.parameters.hash(),
        pool: active.pool,
        guards: active.guards,
        model: parent.map_or(Z, |h| h.model),
        state: [5; 32],
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: 0,
        item_root: empty,
        gain: 0,
        last_target: branch.last_target(),
        improvements: parent.map_or(0, |h| h.improvements),
        body_id: h(HashContext::BlockBody, EMPTY),
        package_bytes: 7,
        part_root: [0; 32],
        bond: 0,
        score_auth: None,
        nonce: 0,
    }
}

fn mine(header: BlockHeader) -> BlockHeader {
    assert!((1..=64).contains(&header.work));
    let key = header.genesis;
    crate::work::mine_for_test(header, &key)
}

fn pay(branch: &mut BlockHistory, time_ms: u64) -> Hash {
    let header =
        crate::work::mine_for_test(template(branch, time_ms), &branch.next_work_key().unwrap());
    let staged = branch.stage(header).unwrap();
    branch
        .settle(&staged, EMPTY, |_, _| Ok(CheckedBody::Ordinary))
        .unwrap()
}

#[test]
fn randomx_keys_follow_both_sides_of_reorganizations() {
    let mut branch = history();
    assert_eq!(branch.next_work_key().unwrap(), branch.genesis_id());
    for (preparation, boundary) in [(1984, 2048), (4032, 4096)] {
        let (fork_before_key, fork_after_key) = {
            let _work = crate::work::test_work();
            extend(&mut branch, preparation - 1, MILLIS);
            let mut fork_before_key = branch.clone();
            let old = branch.next_work_key().unwrap();
            let selected_key = pay(&mut branch, preparation * MILLIS);
            let fork_key = pay(&mut fork_before_key, preparation * MILLIS + 1);
            assert_ne!(selected_key, fork_key);
            assert_eq!(branch.next_work_key().unwrap(), old);
            assert_eq!(fork_before_key.next_work_key().unwrap(), old);
            let mut fork_after_key = branch.clone();
            pay(&mut fork_after_key, (preparation + 1) * MILLIS + 1);
            for history in [&mut branch, &mut fork_before_key, &mut fork_after_key] {
                extend(history, boundary, MILLIS);
            }
            (fork_before_key, fork_after_key)
        };
        let key = branch.next_work_key().unwrap();
        assert_eq!(Some(key), branch.id_at(preparation));
        assert_eq!(fork_after_key.next_work_key().unwrap(), key);
        assert_ne!(fork_before_key.next_work_key().unwrap(), key);

        for history in [&branch, &fork_before_key, &fork_after_key] {
            let child = template(history, (boundary + 1) * MILLIS);
            let child = crate::work::mine_for_test(child, &history.next_work_key().unwrap());
            assert_eq!(history.stage(child.clone()).unwrap().id(), child.id());
            let mut page = vec![6, 0];
            history.tip_id().encode(&mut page);
            page.push(1);
            child.encode(&mut page);
            history
                .check_page(boundary, &page, child.id(), None, |_| None)
                .unwrap();
        }

        for (replacement, common) in [
            (&fork_before_key, preparation - 1),
            (&fork_after_key, preparation),
        ] {
            let mut selected = branch.clone();
            selected.truncate(boundary - 1).unwrap();
            let change = selected.select([replacement]).unwrap().unwrap();
            assert_eq!(change.common_height, common);
            assert_eq!(selected.next_work_key(), replacement.next_work_key());
        }

        let mut rewound = branch.clone();
        rewound.truncate(preparation - 1).unwrap();
        assert_eq!(
            rewound.next_work_key().unwrap(),
            branch
                .id_at(if preparation == 1984 { 0 } else { 1984 })
                .unwrap()
        );
    }
}

#[test]
fn ancestry_can_resolve_a_rollover_key_inside_the_page() {
    use nacre_p2p::{Control, Data, Find, Get, Inv, Net, Part, Route};

    let table = OrderParameters::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut base = BlockHistory::new(&genesis(&table, 0), &table).unwrap();
    {
        let _work = crate::work::test_work();
        extend(&mut base, 1983, MILLIS);
    }
    let mut history = base.clone();
    let mut page = vec![6, 0];
    base.tip_id().encode(&mut page);
    page.push(66);
    for height in 1984..=2049 {
        let id = pay(&mut history, height * MILLIS);
        let block = history.block(height).unwrap();
        assert_eq!(id, block.id());
        block.header().encode(&mut page);
    }
    assert_eq!(
        history.next_work_key().unwrap(),
        history.id_at(1984).unwrap()
    );
    let net = Net {
        network: base.network(),
        fork: 0,
    };
    let route = Route {
        net,
        genesis: base.genesis_id(),
    };
    let query = Find {
        request: 11,
        kind: 56,
        anchor: history.tip_id(),
        key: base.tip_id(),
        index: 66,
    };
    let inv = Inv {
        net,
        kind: query.kind,
        id: h(
            HashContext::TransportObject,
            &[&[1, 0, 56], page.as_slice()].concat(),
        ),
        length: page.len() as u64,
    };
    let found = Control::Found {
        query,
        item: Some(inv),
    };
    let packet = found.encode_packet(route).unwrap();
    assert_eq!(Control::decode_packet(route, &packet).unwrap(), found);
    let get = Get::from_inventory(query.request, inv, 0).unwrap();
    let reply = Data {
        get,
        total: inv.length,
        content: Some(Part::new(page).unwrap()),
    };
    let reply = Data::decode_exact(&reply.encode_to_vec()).unwrap();
    reply.check_for(get, Some(inv.length)).unwrap();
    base.check_page(
        1983,
        reply.content.unwrap().as_slice(),
        query.anchor,
        None,
        |_| None,
    )
    .unwrap();
}

fn extend(branch: &mut BlockHistory, height: u64, spacing: u64) {
    while branch.height() < height {
        pay(branch, (branch.height() + 1) * spacing);
    }
}

fn exact<T: Decode + Encode + std::fmt::Debug + Eq>(value: &T, bytes: &[u8]) {
    assert_eq!(value.encode_to_vec(), bytes);
    assert_eq!(&T::decode_exact(bytes).unwrap(), value);
    for end in 0..bytes.len() {
        assert!(
            T::decode_exact(&bytes[..end]).is_err(),
            "accepted prefix {end}"
        );
    }
    assert!(T::decode_exact(&[bytes, &[0]].concat()).is_err());
    let mut wrong = bytes.to_vec();
    wrong[0] ^= 3;
    assert!(T::decode_exact(&wrong).is_err());
}

#[test]
fn complete_parameters_and_joint_bounds() {
    let default = OrderParameters::default();
    let tiny = OrderParameters::private_tiny();
    assert_eq!(
        default.hash(),
        parse_hash("fbee5e0b421cf6084938f7f6423f3d480d9351a5afe00f68a3dfb5cfbee56c42").unwrap()
    );
    assert_eq!(
        tiny.hash(),
        parse_hash("c5cd867737183299828f89e71291620c2e6d77c7c7057ccdc24ce199a01a06b4").unwrap()
    );
    assert!(BlockHistory::new(&genesis(&tiny, 0), &default).is_err());
    for (name, value) in [
        ("Version", 1),
        ("Median", 10),
        ("WorkMin", 9),
        ("WorkWindow", 31),
        ("RegisterBlocks", 1),
        ("K", 64),
        ("TrialBlocks", 4),
        ("ImprovementBlocks", 7),
        ("InitialTarget", 4294),
        ("Retain", 99),
        ("SampleNumerator", 33),
        ("MessageLimit", 1_048_645),
    ] {
        assert!(tiny.with_values(&[(6, name, value)]).is_err(), "{name}");
    }
    assert!(tiny.with_values(&[(5, "ExamDelay", 1)]).is_err());
    assert!(tiny.with_values(&[(6, "K", 3), (6, "K", 4)]).is_err());
}

#[test]
fn header_v6_matches_isolated_consensus_vectors() {
    let mut wire = vec![6, 0, 0x4e, 0x54, 0x31, 0, 0, 0, 0, 0];
    wire.resize(591, 0);
    // The isolated example deliberately has zero package length and no work.
    let header = BlockHeader::read(&mut nacre_codec::Reader::new(&wire)).unwrap();
    assert_eq!(header.encode_to_vec(), wire);
    assert_eq!(header.encoded_len(), 591);
    assert_eq!(
        header.id(),
        parse_hash("8ab4f8b67aa00697f4edf8dba2cbe92530ca25c6ae9f40c1b0ea176febb01276").unwrap()
    );
    assert_eq!(
        h(HashContext::BlockBody, EMPTY),
        parse_hash("a2bda5f4a36876ec904abd957665354b88f1c5a9ff6313cc9b160ebfda2108f1").unwrap()
    );
    wire.truncate(crate::HEADER_PREFIX_BYTES);
    wire.extend([0xbb; 32]);
    assert_eq!(
        h(HashContext::ScoreCore, &wire),
        parse_hash("ce527d9f08416b6b3386813f968acf9cc6dddac25a47b21381704cab19fc0a50").unwrap()
    );
}

#[test]
fn header_v6_exact_bytes_and_full_id() {
    // Field markers increase in wire order. Multi-byte scalars are deliberately
    // asymmetric. The authority contents are opaque at this layer.
    let mut header = BlockHeader {
        network: 0x04030201,
        fork: 0x08070605,
        genesis: [9; 32],
        height: 0x11100f0e0d0c0b0a,
        parent: [18; 32],
        time_ms: 0x1a19181716151413,
        work: 0x2221201f1e1d1c1b,
        producer: [35; 32],
        rules: [36; 32],
        parameters: [37; 32],
        pool: [38; 32],
        guards: [39; 32],
        model: [40; 32],
        state: [41; 32],
        tx_count: 0x12a,
        tx_root: [43; 32],
        witness_root: [44; 32],
        receipt_root: [45; 32],
        item_count: 1544,
        item_root: [47; 32],
        gain: 0x3736353433323130,
        last_target: 0x3f3e3d3c3b3a3938,
        improvements: 0x4746454443424140,
        body_id: [72; 32],
        package_bytes: 7,
        part_root: [73; 32],
        bond: 0x5857565554535251504f4e4d4c4b4a49,
        score_auth: Some(
            ScoreAuthority::new([vec![89; 32], vec![0], vec![90; 3373]].concat()).unwrap(),
        ),
        nonce: 0x6b6a696867666564636261605f5e5d5c,
    };
    let mut wire = vec![6, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    wire.extend([9; 32]);
    wire.extend(10..18);
    wire.extend([18; 32]);
    wire.extend(19..35);
    for marker in 35..42 {
        wire.extend([marker; 32]);
    }
    assert_eq!(wire.len(), 322);
    wire.extend([42, 1, 0, 0]);
    for marker in 43..46 {
        wire.extend([marker; 32]);
    }
    wire.extend([8, 6, 0, 0, 0, 0, 0, 0]);
    wire.extend([47; 32]);
    wire.extend(48..72);
    wire.extend([72; 32]);
    wire.extend([7, 0, 0, 0, 0, 0, 0, 0]);
    wire.extend([73; 32]);
    wire.extend(73..89);
    assert_eq!(wire.len(), 574);
    wire.push(1);
    wire.extend([89; 32]);
    wire.push(0);
    wire.extend([90; 3373]);
    wire.extend(92..108);
    assert_eq!(header.encoded_len(), 3997);
    exact(&header, &wire);
    assert_eq!(
        header.id(),
        parse_hash("a5978d8c8894583b093d742aa0ddceeeff49af99e59e59b42dd5955b65cfb7e1").unwrap()
    );
    assert_eq!(
        BlockHeader::decode_with(&wire, &OrderParameters::default()).unwrap(),
        header
    );
    for i in [575, 608, 3996] {
        let mut changed = wire.clone();
        changed[i] ^= 1;
        assert_ne!(
            BlockHeader::decode_exact(&changed).unwrap().id(),
            header.id()
        );
    }
    let mut bad = wire.clone();
    bad[574] = 2;
    assert!(BlockHeader::decode_exact(&bad).is_err());
    bad = wire.clone();
    bad[607] = 1;
    assert!(BlockHeader::decode_exact(&bad).is_err());
    bad = wire.clone();
    bad.remove(608);
    assert!(BlockHeader::decode_exact(&bad).is_err());

    let empty =
        parse_hash("dbc59a3905fb2a1f2f8e0ac6cc1b65fcfb80bec724bcd13958ecb314ca208ea6").unwrap();
    header.body_id =
        parse_hash("a2bda5f4a36876ec904abd957665354b88f1c5a9ff6313cc9b160ebfda2108f1").unwrap();
    header.part_root =
        parse_hash("d08415b8895c368fd324319181ad6cb7cb9a73678d5c7f223c1192e0d16a47a4").unwrap();
    header.verify_body_id(EMPTY).unwrap();
    assert!(header.verify_body_id(&EMPTY[..6]).is_err());
    header.tx_count = 0;
    header.tx_root = empty;
    header.witness_root = empty;
    header.receipt_root = empty;
    header.item_count = 0;
    header.item_root = empty;
    header.gain = 0;
    header.bond = 0;
    header.score_auth = None;
    wire.truncate(322);
    wire.extend([0; 4]);
    for _ in 0..3 {
        wire.extend(empty);
    }
    wire.extend([0; 8]);
    wire.extend(empty);
    wire.extend([0; 8]);
    wire.extend(56..72);
    wire.extend(header.body_id);
    wire.extend([7, 0, 0, 0, 0, 0, 0, 0]);
    wire.extend(header.part_root);
    wire.extend([0; 17]);
    wire.extend(92..108);
    exact(&header, &wire);
    assert_eq!(
        header.id(),
        parse_hash("80303c45ae7292ab00cf8b01b5d77a25447b84b81ba888badd6fbfa6bf54d7a5").unwrap()
    );
    assert_eq!(header.encoded_len(), 591);
    assert_eq!(wire.len() + EMPTY.len(), 598);
}

#[test]
fn header_bounded_counts_roots_and_authority() {
    let table = OrderParameters::default();
    let plain = template(&history(), 1);
    let valid =
        |header: &BlockHeader| BlockHeader::decode_with(&header.encode_to_vec(), &table).is_ok();
    assert!(valid(&plain));
    for malformed in [
        BlockHeader {
            tx_root: Z,
            ..plain.clone()
        },
        BlockHeader {
            witness_root: Z,
            ..plain.clone()
        },
        BlockHeader {
            receipt_root: Z,
            ..plain.clone()
        },
        BlockHeader {
            item_root: Z,
            ..plain.clone()
        },
        BlockHeader {
            bond: 1,
            ..plain.clone()
        },
        BlockHeader {
            tx_count: 8193,
            ..plain.clone()
        },
        BlockHeader {
            package_bytes: 0,
            ..plain.clone()
        },
        BlockHeader {
            score_auth: Some(ScoreAuthority::new(vec![0; 3406]).unwrap()),
            ..plain.clone()
        },
    ] {
        assert!(!valid(&malformed));
    }
    let mut scored = BlockHeader {
        item_count: 1544,
        item_root: [5; 32],
        ..plain
    };
    assert!(valid(&scored));
    scored.bond = 1_000_000;
    assert!(!valid(&scored));
    for length in [1, 3405, 3406, 3407] {
        scored.score_auth = Some(ScoreAuthority::new(vec![0; length]).unwrap());
        assert_eq!(scored.encoded_len(), scored.encode_to_vec().len());
        assert_eq!(valid(&scored), length == 3406);
    }
    scored.score_auth = Some(ScoreAuthority::new(vec![1; 3406]).unwrap());
    assert!(!valid(&scored));
    scored.score_auth = None;
    scored.bond = 0;
    for count in [1, 1543, 1545, u64::MAX] {
        scored.item_count = count;
        assert!(!valid(&scored));
    }
    scored.item_count = 65_536 * 1544;
    assert!(valid(&scored));
    scored.tx_count = 65_536;
    assert!(BlockHeader::decode_exact(&scored.encode_to_vec()).is_ok());
    scored.tx_count += 1;
    assert!(BlockHeader::decode_exact(&scored.encode_to_vec()).is_err());
}

#[test]
fn exact_median_time_bounds_and_checked_arithmetic() {
    let _work = crate::work::test_work();
    let table = OrderParameters::private_tiny();
    assert_eq!(median_time(&table, &[0, 2, 1, 3], 3).unwrap(), 2);
    assert_eq!(median_time(&table, &[9, 0, 2, 1, 3], 1).unwrap(), 9);
    assert!(median_time(&table, &[], 0).is_err());
    assert!(median_time(&table, &[0], u64::MAX).is_err());
    let mut branch = BlockHistory::new(&genesis(&table, 1000), &table).unwrap();
    assert_eq!(branch.median_at(0).unwrap(), 1000);
    for (time, valid) in [
        (1000, false),
        (1001, true),
        (14_401_000, true),
        (14_401_001, false),
    ] {
        assert_eq!(branch.stage(mine(template(&branch, time))).is_ok(), valid);
    }
    pay(&mut branch, 6000);
    pay(&mut branch, 11000);
    assert_eq!(branch.median_at(2).unwrap(), 6000);
    pay(&mut branch, 6001); // Earlier than the parent, above the median.
    assert_eq!(branch.median_at(3).unwrap(), 6001);
    let mut extreme = BlockHistory::new(&genesis(&table, u64::MAX - 1), &table).unwrap();
    pay(&mut extreme, u64::MAX);
    assert_eq!(extreme.median_at(1).unwrap(), u64::MAX);
    assert!(extreme.stage(mine(template(&extreme, 0))).is_err());
}

#[test]
fn retarget_starts_at_241_then_every_window() {
    let _work = crate::work::test_work();
    let main = OrderParameters::default();
    let initial = 6_000_000;
    assert_eq!(next_work(&main, &[0], 0).unwrap(), initial);
    assert!(next_work(&main, &[], 0).is_err());
    assert!(next_work(&main, &[0, 1], 0).is_err());
    for (spacing, work, expected, total) in [
        (300_000, 12_000_000, [8, 8, 8, 16, 16, 32], 3872),
        (600_000, 6_000_000, [8, 8, 8, 8, 8, 8], 2888),
        (1_200_000, 3_000_000, [8, 8, 8, 4, 4, 2], 2402),
    ] {
        let times: Vec<_> = (0..=240).map(|i| i * spacing).collect();
        assert_eq!(next_work(&main, &times[..240], initial).unwrap(), initial);
        assert_eq!(next_work(&main, &times, initial).unwrap(), work);
        let mut branch = history();
        extend(&mut branch, 361, spacing);
        assert_eq!(
            [1, 121, 240, 241, 360, 361].map(|i| branch.block(i).unwrap().header().work),
            expected
        );
        assert_eq!(branch.chainwork(), total);
        branch.truncate(240).unwrap();
        assert_eq!(branch.next_work().unwrap(), expected[3]);
        assert_eq!(branch.chainwork(), 1920);
    }
    let mut times = [1; 241];
    assert_eq!(next_work(&main, &times, initial).unwrap(), initial * 2);
    assert_eq!(
        next_work(&main, &times, 281_474_976_710_656).unwrap(),
        281_474_976_710_656
    );
    times[121..].fill(u64::MAX);
    assert_eq!(next_work(&main, &times, 1024).unwrap(), 1024);
    assert_eq!(next_work(&main, &times, initial).unwrap(), initial / 2);
    times.reverse();
    assert!(next_work(&main, &times, initial).is_err());

    // Both medians still have the same spacing when the last timestamp is
    // above its neighbors. The raw endpoint span would change the result.
    let mut jitter: Vec<_> = (0..=240).map(|i| i * MILLIS).collect();
    jitter[240] += 5 * MILLIS;
    assert_eq!(next_work(&main, &jitter, initial).unwrap(), initial);
}

#[test]
fn rejects_bad_links_domains_and_header_progress() {
    let branch = history();
    let valid = template(&branch, MILLIS);
    let mut invalid = valid.clone();
    invalid.work = 0;
    assert!(invalid.verify_work(&branch.genesis_id()).is_err());
    assert!(branch.stage(invalid).is_err());
    let mut unsolved = valid.clone();
    while unsolved.verify_work(&branch.genesis_id()).is_ok() {
        unsolved.nonce += 1;
    }
    assert!(branch.stage(unsolved).is_err());
    for changed in [
        BlockHeader {
            network: 0,
            ..valid.clone()
        },
        BlockHeader {
            fork: 1,
            ..valid.clone()
        },
        BlockHeader {
            genesis: Z,
            ..valid.clone()
        },
        BlockHeader {
            height: 2,
            ..valid.clone()
        },
        BlockHeader {
            parent: Z,
            ..valid.clone()
        },
        BlockHeader {
            work: 1,
            ..valid.clone()
        },
        BlockHeader {
            parameters: Z,
            ..valid.clone()
        },
        BlockHeader {
            rules: Z,
            ..valid.clone()
        },
        BlockHeader {
            pool: Z,
            ..valid.clone()
        },
        BlockHeader {
            guards: Z,
            ..valid.clone()
        },
        BlockHeader {
            model: [7; 32],
            ..valid.clone()
        },
        BlockHeader {
            last_target: 8590,
            ..valid.clone()
        },
        BlockHeader {
            improvements: 1,
            ..valid.clone()
        },
        BlockHeader {
            gain: 17180,
            ..valid.clone()
        },
    ] {
        assert!(branch.stage(mine(changed)).is_err());
    }
    assert_eq!(branch.height(), 0);
    assert_eq!(branch.chainwork(), 0);
}

#[test]
fn staging_and_failed_replay_never_make_an_eligible_tip() {
    let mut branch = history();
    let header = mine(template(&branch, MILLIS));
    let wire = header.encode_to_vec();
    let staged = branch
        .stage(BlockHeader::decode_with(&wire, &branch.active().parameters).unwrap())
        .unwrap();
    assert_eq!(staged.id(), header.id());
    assert_eq!(staged.header(), &header);
    let mut sibling = branch.clone();
    let other = sibling.stage(mine(template(&sibling, MILLIS + 1))).unwrap();
    assert!(
        branch
            .settle(&staged, &EMPTY[..6], |_, _| panic!("wrong body"))
            .is_err()
    );
    for failure in ["missing-data", "invalid payload"] {
        assert_eq!(
            branch.settle(&staged, EMPTY, |candidate, bytes| {
                assert_eq!(candidate, &header);
                assert_eq!(bytes, EMPTY);
                Err(Error::InvalidValue(failure))
            }),
            Err(Error::InvalidValue(failure))
        );
    }
    assert!(
        branch
            .settle(&staged, EMPTY, |_, _| Ok(CheckedBody::Transition))
            .is_err()
    );
    assert_eq!(branch.tip_id(), branch.genesis_id());
    assert_eq!(branch.id_at(1), None);
    assert_eq!(branch.chainwork(), 0);
    assert_eq!(sibling.select([&branch]).unwrap(), None);

    let id = branch
        .settle(&staged, EMPTY, |_, _| Ok(CheckedBody::Ordinary))
        .unwrap();
    assert_eq!(id, header.id());
    assert_eq!(branch.chainwork(), 8);
    assert_eq!(branch.block(1).unwrap().chainwork(), 8);
    assert!(
        branch
            .settle(&other, EMPTY, |_, _| panic!("stale link"))
            .is_err()
    );
    assert!(
        branch
            .settle(&staged, EMPTY, |_, _| panic!("duplicate"))
            .is_err()
    );
    assert_eq!(sibling.select([&branch]).unwrap().unwrap().attach, [id]);
}

#[test]
fn enclosing_body_limit_is_checked_before_replay() {
    let _work = crate::work::test_work();
    let mut branch = history();
    let mut header = template(&branch, MILLIS);
    let bounds = branch.wire_limits(&header).unwrap();
    let mut body = vec![0; bounds.body as usize + 1];
    body[0] = EMPTY[0];
    header.package_bytes = body.len() as u64;
    header.body_id = h(HashContext::BlockBody, &body);
    let too_large = branch.stage(mine(header.clone())).unwrap();
    assert!(
        branch
            .settle(&too_large, &body, |_, _| panic!("over budget"))
            .is_err()
    );
    body.pop();
    header.package_bytes = body.len() as u64;
    header.body_id = h(HashContext::BlockBody, &body);
    let maximum = branch.stage(mine(header)).unwrap();
    branch
        .settle(&maximum, &body, |_, _| Ok(CheckedBody::Ordinary))
        .unwrap();
}

#[test]
fn shorter_heavier_history_wins_and_replaces_the_whole_suffix() {
    let _work = crate::work::test_work();
    let mut fast = history();
    let mut slow = fast.clone();
    extend(&mut fast, 241, MILLIS / 2);
    extend(&mut slow, 243, MILLIS * 2);
    assert_eq!((fast.chainwork(), slow.chainwork()), (1936, 1932));
    assert_eq!(fast.common_ancestor(&slow).unwrap(), 0);
    assert_eq!(fast.select([&slow]).unwrap(), None);
    let old_tip = slow.tip_id();
    let change = slow.select([&fast]).unwrap().unwrap();
    assert_eq!(change.common_height, 0);
    assert_eq!(change.detach.len(), 243);
    assert_eq!(change.detach[0], old_tip);
    assert_eq!(change.attach.len(), 241);
    assert_eq!(change.attach[0], fast.id_at(1).unwrap());
    assert_eq!(change.attach[240], fast.tip_id());
    assert_eq!(slow.tip_id(), fast.tip_id());
    assert_eq!(slow.chainwork(), fast.chainwork());
    assert_eq!(slow.next_work().unwrap(), 16);
    assert_eq!(slow.median_at(241).unwrap(), fast.median_at(241).unwrap());
    assert_eq!(slow.common_ancestor(&fast).unwrap(), 241);
    assert_eq!(slow.pinned_height(), 0); // First sync still processing histories.
}

#[test]
fn equal_work_selects_least_raw_id_in_either_order() {
    let _work = crate::work::test_work();
    let mut base = history();
    extend(&mut base, 4, MILLIS);
    let mut a = base.clone();
    let mut b = base.clone();
    pay(&mut a, 5 * MILLIS);
    pay(&mut b, 5 * MILLIS + 1);
    assert_eq!(a.common_ancestor(&b).unwrap(), 4);
    assert_ne!(a.tip_id(), b.tip_id());
    let winner = a.tip_id().min(b.tip_id());
    for candidates in [[&a, &b], [&b, &a]] {
        let mut selected = base.clone();
        let change = selected.select(candidates).unwrap().unwrap();
        assert_eq!(change.attach, [winner]);
        assert!(change.detach.is_empty());
        assert_eq!(selected.tip_id(), winner);
        assert!(selected.select(candidates).unwrap().is_none());
    }
    let table = OrderParameters::private_tiny();
    let other = BlockHistory::new(&genesis(&table, 1), &table).unwrap();
    assert!(base.select([&other]).is_err());
    assert!(base.common_ancestor(&other).is_err());
    assert_eq!(base.conflict(), None);
}

#[test]
fn checkpoint_pins_after_twenty_four_checked_descendants_and_honors_proofs_first() {
    let _work = crate::work::test_work();
    let mut branch = history();
    let g = branch.genesis_id();
    let genesis_leaf = [&0u64.to_le_bytes()[..], &g].concat();
    let initial = branch.checkpoint();
    assert_eq!(initial.height, 0);
    assert_eq!(initial.block_id, g);
    assert_eq!(initial.chainwork, 0);
    assert_eq!(
        initial.lookback_root,
        merkle_root(std::slice::from_ref(&genesis_leaf))
    );
    extend(&mut branch, 24, MILLIS);
    let one = branch.id_at(1).unwrap();
    assert_eq!(branch.advance_checkpoint().unwrap(), 0);
    let boundary = branch.stage(mine(template(&branch, 25 * MILLIS))).unwrap();
    assert_eq!(branch.advance_checkpoint().unwrap(), 0);
    branch
        .settle(&boundary, EMPTY, |_, _| Ok(CheckedBody::Ordinary))
        .unwrap();
    let mut timely = branch.clone();
    let change = timely.invalidate(1, one).unwrap();
    assert_eq!(change.detach.len(), 25);
    assert_eq!(change.detach.last(), Some(&one));
    assert_eq!(timely.tip_id(), g);
    assert_eq!(timely.advance_checkpoint().unwrap(), 0);

    assert_eq!(branch.advance_checkpoint().unwrap(), 1);
    let root = merkle_root(&[genesis_leaf, [&1u64.to_le_bytes()[..], &one].concat()]);
    let checkpoint = branch.checkpoint();
    assert_eq!(checkpoint.chainwork, 8);
    assert_eq!(checkpoint.lookback_start, 0);
    assert_eq!(checkpoint.lookback_root, root);
    let mut bytes = vec![2, 0];
    bytes.extend(branch.network().to_le_bytes());
    bytes.extend([0; 4]);
    bytes.extend(g);
    bytes.extend(1u64.to_le_bytes());
    bytes.extend(one);
    bytes.extend(8u128.to_le_bytes());
    bytes.extend([0; 8]);
    bytes.extend(root);
    assert_eq!(bytes.len(), 138);
    exact(&checkpoint, &bytes);
    bytes[98] = 2;
    assert!(Checkpoint::decode_exact(&bytes).is_err());

    assert!(branch.truncate(0).is_err());
    assert!(branch.truncate(26).is_err());
    assert!(branch.invalidate(1, Z).is_err());
    assert_eq!(branch.conflict(), None);
    assert!(branch.invalidate(1, one).is_err());
    assert_eq!(
        branch.conflict(),
        Some(Conflict::ProvenError {
            height: 1,
            block_id: one
        })
    );
    assert_eq!(branch.height(), 25);
    assert!(branch.advance_checkpoint().is_err());
    assert!(branch.truncate(1).is_err());
}

#[test]
fn reversible_suffix_switches_but_superior_checkpoint_conflict_stops() {
    let _work = crate::work::test_work();
    let mut local = history();
    let mut divergent = local.clone();
    extend(&mut local, 27, MILLIS);
    assert_eq!(local.advance_checkpoint().unwrap(), 3);
    let checkpoint = local.checkpoint();
    let mut replacement = local.clone();
    replacement.truncate(3).unwrap();
    extend(&mut replacement, 28, MILLIS + 1);
    replacement.advance_checkpoint().unwrap();
    let detach: Vec<_> = (4..=27).rev().map(|h| local.id_at(h).unwrap()).collect();
    let attach: Vec<_> = (4..=28).map(|h| replacement.id_at(h).unwrap()).collect();
    let switched = local.select([&replacement]).unwrap().unwrap();
    assert_eq!(switched.common_height, 3);
    assert_eq!(switched.detach, detach);
    assert_eq!(switched.attach, attach);
    assert_eq!(local.checkpoint(), checkpoint);
    extend(&mut divergent, 27, MILLIS + 2);
    assert!(local.select([&divergent]).unwrap().is_none());
    assert_eq!(local.conflict(), None);

    let pending = local.stage(mine(template(&local, 29 * MILLIS))).unwrap();
    extend(&mut divergent, 29, MILLIS + 2);
    assert!(local.select([&divergent]).is_err());
    assert_eq!(
        local.conflict(),
        Some(Conflict::SuperiorHistory {
            checkpoint: checkpoint.block_id,
            candidate: divergent.tip_id(),
            common_height: 0,
        })
    );
    assert!(
        local
            .settle(&pending, EMPTY, |_, _| panic!("stopped"))
            .is_err()
    );
    assert!(local.stage(pending.header().clone()).is_err());
    assert!(local.select([&replacement]).is_err());
    assert!(local.advance_checkpoint().is_err());
    assert_eq!(local.tip_id(), replacement.tip_id());
    assert_eq!(local.checkpoint(), checkpoint);
}

#[test]
fn trial_intervals_include_both_endpoints_and_reject_overflow() {
    let table = OrderParameters::default();
    let first = TrialHeights {
        r: 0,
        j: 0,
        a: 1,
        c: 2,
        s: 5,
        f: 8,
        b: 18,
    };
    assert_eq!(TrialHeights::new(&table, 0, 1).unwrap(), first);
    for h in 1..=18 {
        assert_eq!(first.registers(h), h <= 2);
        assert_eq!(first.opens(h), h == 3 || h == 4);
        assert_eq!(first.can_improve(h), h == 18);
    }
    assert!(!first.can_improve(19));
    assert_eq!(
        TrialHeights::new(&table, 0, 19).unwrap(),
        TrialHeights {
            r: 0,
            j: 1,
            a: 19,
            c: 20,
            s: 23,
            f: 26,
            b: 36
        }
    );
    assert_eq!(
        TrialHeights::new(&table, 9, 10).unwrap(),
        TrialHeights {
            r: 9,
            j: 0,
            a: 10,
            c: 11,
            s: 14,
            f: 17,
            b: 27
        }
    );
    assert!(TrialHeights::new(&table, 0, 0).is_err());
    assert!(TrialHeights::new(&table, 9, 9).is_err());
    let last = u64::MAX - 117;
    assert_eq!(
        TrialHeights::new(&table, last - 1, last).unwrap().b,
        u64::MAX - 100
    );
    assert!(TrialHeights::new(&table, last - 1, last + 1).is_err());
    assert!(TrialHeights::new(&table, u64::MAX, 0).is_err());
}

#[test]
fn gain_feedback_uses_success_heights_and_last_reduced_target() {
    let table = OrderParameters::default();
    let target = |l: &[u64], q, j| improvement_target(&table, l, q, j).unwrap();
    assert_eq!(
        [0, 1, 2, 3, 63, 64, u64::MAX].map(|j| target(&[0], 17180, j)),
        [17180, 8590, 4295, 4295, 4295, 4295, 4295]
    );
    assert_eq!(target(&[0, 26], 8590, 0), 8590);
    for (spacing, demand) in [(1, 8000), (2, 7000), (24, 7000)] {
        let mut heights: Vec<_> = (0..=155).map(|i| i * spacing).collect();
        assert_eq!(target(&heights[..155], 8000, 0), 8000);
        assert_eq!(target(&heights, 8000, 0), demand);
        assert_eq!(target(&heights, 8000, 1), 4295.max(demand / 2));
        // M(155) is L[150], M(11) is L[6]. The last five steps do
        // not enter the span, however long the drought at the end.
        for h in &mut heights[151..] {
            *h += 10_000;
        }
        assert_eq!(target(&heights, 8000, 0), demand);
    }
    let fast: Vec<_> = (0..=155).collect();
    let slow: Vec<_> = (0..=155).map(|i| i * 50).collect();
    assert_eq!(target(&slow, 4295, 0), 4295);
    assert_eq!(target(&fast, i64::MAX as u64, 0), i64::MAX as u64);
    let minimum = table
        .with_values(&[(6, "Floor", 1), (6, "InitialTarget", 1)])
        .unwrap();
    assert_eq!(improvement_target(&minimum, &fast, 1, 0).unwrap(), 1);
    assert!(
        minimum
            .with_values(&[(6, "ImprovementBlocks", 16)])
            .is_err()
    );
    for invalid in [&[][..], &[1], &[0, 9, 9], &[0, 10, 9]] {
        assert!(improvement_target(&table, invalid, 8000, 0).is_err());
    }
    for q in [4294, 1 << 63] {
        assert!(improvement_target(&table, &[0, 9], q, 20).is_err());
    }
}

#[test]
fn segmented_delay_v1_vectors_and_mutations() {
    let table = OrderParameters::private_tiny();
    let input = DrawInput {
        network: 1,
        fork: 0,
        s: 5,
        block_id: [42; 32],
    };
    let mut wire = vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0];
    wire.extend([42; 32]);
    exact(&input, &wire);
    assert_eq!(
        input.hash(),
        parse_hash("a278900e4423bc25725521bf237c616347bfb250753d38ec4d8af761e895d51f").unwrap()
    );
    let ends = [
        "70b8727ef233c93aa9e938b0039a344a3992d111639466748ceb3e66529ec2ea",
        "dd9043ad9f29d57ef6e3fcb701a334b15407cd80dc9c2f6fb9eead2f637c377b",
        "1fd157f9dbf471822932e7a9383ddde957c0fcc107f4db1316e1756669bd71cd",
        "10555bfde14cc4338cc81b3e18acea13dca0772cda6afaa4fc4933ad89b24202",
    ]
    .map(|s| parse_hash(s).unwrap());
    let (proof, seed) = DelayProof::generate(&input, &table).unwrap();
    let mut bytes = vec![1, 0, 4];
    bytes.extend(ends.as_flattened());
    exact(&proof, &bytes);
    assert_eq!(bytes.len(), 131);
    assert_eq!(proof.ends(), ends);
    assert_eq!(DelayProof::decode_with(&bytes, &table).unwrap(), proof);
    wire[18..].copy_from_slice(&ends[3]);
    exact::<SeedInput>(&seed, &wire);
    assert_eq!(
        seed.hash(),
        parse_hash("ca48e567394990f27a5ba650177478b40079139c07c5b1c3b594c61030789cc6").unwrap()
    );
    assert_eq!(proof.verify(&input, &table).unwrap(), seed);
    for i in 0..ends.len() {
        let mut wrong = ends.to_vec();
        wrong[i][0] ^= 1;
        assert!(
            DelayProof::new(wrong, &table)
                .unwrap()
                .verify(&input, &table)
                .is_err()
        );
    }
    for changed in [
        DrawInput {
            network: 2,
            ..input
        },
        DrawInput { fork: 1, ..input },
        DrawInput { s: 6, ..input },
        DrawInput {
            block_id: Z,
            ..input
        },
    ] {
        assert!(proof.verify(&changed, &table).is_err());
    }
    assert!(DelayProof::new(vec![Z; 3], &table).is_err());
    assert!(DelayProof::decode_with(&bytes, &OrderParameters::default()).is_err());
    bytes.splice(2..3, [0x84, 0]);
    assert!(DelayProof::decode_with(&bytes, &table).is_err());
    let full = DelayProof::new(vec![Z; 1024], &OrderParameters::default()).unwrap();
    assert_eq!(full.encode_to_vec().len(), 32772);
}

fn trial_proof(branch: &BlockHistory) -> TrialProof {
    let trial = branch.trial().unwrap();
    let input = branch.draw_input().unwrap();
    let (delay, seed) = DelayProof::generate(&input, &branch.active().parameters).unwrap();
    TrialProof {
        anchor: trial.anchor,
        start: trial.heights.a,
        trial: trial.heights.j,
        draw_height: input.s,
        draw_block: input.block_id,
        seed: seed.hash(),
        delay,
    }
}

// Stand-ins with the v6 prefix and an authenticated body ID. The hook
// supplies the remaining order-related fields of the decoded body.
const IMPROVEMENT: &[u8] = b"\x06\0checked improvement";
const TRANSITION: &[u8] = b"\x06\0checked transition";

fn carrying_header(branch: &BlockHistory) -> BlockHeader {
    let mut header = template(branch, (branch.height() + 1) * MILLIS);
    header.last_target = branch.demand().unwrap();
    header.gain = header.last_target;
    header.improvements += 1;
    header.item_count = 1544;
    header.item_root = [8; 32];
    header.model = [9; 32];
    header.body_id = h(HashContext::BlockBody, IMPROVEMENT);
    header.package_bytes = IMPROVEMENT.len() as u64;
    header
}

fn improve(branch: &mut BlockHistory, trial: TrialProof) -> Result<Hash, Error> {
    let staged = branch.stage(mine(carrying_header(branch)))?;
    branch.settle(&staged, IMPROVEMENT, |header, _| {
        Ok(CheckedBody::Improvement {
            trial,
            gains: vec![header.gain],
        })
    })
}

#[test]
fn draw_starts_at_s_and_inclusion_is_only_at_b() {
    let _work = crate::work::test_work();
    let mut branch = history();
    extend(&mut branch, 1, MILLIS);
    assert!(branch.registration_blocks_at(1).is_err());
    extend(&mut branch, 4, MILLIS);
    let registrations = branch.registration_blocks_at(1).unwrap();
    assert_eq!(registrations.len(), 2);
    assert_eq!(registrations[0].id(), branch.id_at(1).unwrap());
    assert_eq!(registrations[1].id(), branch.id_at(2).unwrap());
    assert!(branch.draw_input_at(1).is_err());

    let mut sibling = branch.clone();
    extend(&mut branch, 5, MILLIS);
    let start = branch.trial_at(1).unwrap();
    let input = branch.draw_input_at(1).unwrap();
    let (delay, seed) = DelayProof::generate(&input, &branch.active().parameters).unwrap();
    let proof = TrialProof {
        anchor: start.anchor,
        start: start.heights.a,
        trial: start.heights.j,
        draw_height: input.s,
        draw_block: input.block_id,
        seed: seed.hash(),
        delay,
    };
    assert_eq!(proof.anchor, branch.genesis_id());
    assert_eq!(proof.draw_block, branch.tip_id());
    extend(&mut branch, 7, MILLIS);
    assert!(branch.verify_trial(&proof).is_err());
    assert!(improve(&mut branch, proof.clone()).is_err());
    extend(&mut branch, 17, MILLIS);
    assert_eq!(branch.verify_trial(&proof).unwrap().hash(), proof.seed);
    for wrong in [
        TrialProof {
            anchor: Z,
            ..proof.clone()
        },
        TrialProof {
            start: 2,
            ..proof.clone()
        },
        TrialProof {
            trial: 1,
            ..proof.clone()
        },
        TrialProof {
            draw_height: 6,
            ..proof.clone()
        },
        TrialProof {
            draw_block: Z,
            ..proof.clone()
        },
        TrialProof {
            seed: Z,
            ..proof.clone()
        },
    ] {
        assert!(branch.verify_trial(&wrong).is_err());
    }
    extend(&mut sibling, 17, MILLIS + 1);
    let competing = trial_proof(&sibling);
    assert_ne!(competing.draw_block, proof.draw_block);
    assert!(sibling.verify_trial(&proof).is_err());
    assert!(
        sibling
            .verify_trial(&TrialProof {
                draw_block: competing.draw_block,
                ..proof.clone()
            })
            .is_err()
    );

    improve(&mut branch, proof.clone()).unwrap();
    assert_eq!(branch.success_heights(), &[0, 18]);
    assert!(branch.verify_trial(&proof).is_err());
    assert!(branch.trial_at(1).is_err());
}

#[test]
fn expiry_advances_to_the_next_start_and_drought_uses_the_live_parent() {
    let _work = crate::work::test_work();
    let mut retry = history();
    extend(&mut retry, 17, MILLIS);
    let first = trial_proof(&retry);
    let mut success = retry.clone();
    improve(&mut success, first.clone()).unwrap();
    extend(&mut retry, 18, MILLIS);

    let second = trial_proof(&retry);
    assert_eq!(second.start, 2);
    assert_eq!(second.anchor, retry.id_at(1).unwrap());
    assert_ne!(second.draw_block, first.draw_block);
    assert_eq!(second.trial, 0);
    assert_eq!(retry.demand().unwrap(), 8590);
    assert_eq!(success.demand().unwrap(), 17180);
    assert_eq!(retry.last_target(), 17180);
    assert!(retry.verify_trial(&first).is_err());

    extend(&mut retry, 35, MILLIS);
    let proof = trial_proof(&retry);
    assert_eq!(proof.start, 19);
    assert_eq!(proof.trial, 1);
    assert_eq!(proof.draw_block, retry.id_at(23).unwrap());
    assert_eq!(retry.registration_blocks().unwrap()[0].header().height, 19);
    for wrong in [first.anchor, success.tip_id(), retry.tip_id()] {
        assert!(
            improve(
                &mut retry,
                TrialProof {
                    anchor: wrong,
                    ..proof.clone()
                }
            )
            .is_err()
        );
        assert_eq!(retry.height(), 35);
    }
    improve(&mut retry, proof).unwrap();
    assert_eq!(retry.success_heights(), &[0, 36]);
    assert_eq!(retry.demand().unwrap(), 8590);
    let change = success.select([&retry]).unwrap().unwrap();
    assert_eq!(change.common_height, 17);
    assert_eq!(success.success_heights(), &[0, 36]);
    assert_eq!(success.last_target(), 8590);
    assert_eq!(success.trial().unwrap(), retry.trial().unwrap());
    success.truncate(17).unwrap();
    assert_eq!(success.last_target(), 17180);
    assert_eq!(success.success_heights(), &[0]);
    assert_eq!(success.trial().unwrap().heights.r, 0);
    assert!(success.verify_trial(&first).is_ok());
}

#[test]
fn one_success_per_block_checked_sum_and_no_gain_weight() {
    let _work = crate::work::test_work();
    let mut branch = history();
    let opening = branch.stage(mine(template(&branch, MILLIS))).unwrap();
    let mut checked = branch.check_body(&opening, CheckedBody::Ordinary).unwrap();
    checked.next_capacity.score = 1;
    branch.push_checked(checked).unwrap();
    extend(&mut branch, 18, MILLIS);
    let proof = trial_proof(&branch);
    let mut header = carrying_header(&branch);
    header.item_count = 2 * 1544;
    header.gain = 17600;
    for changed in [
        BlockHeader {
            last_target: 17180,
            ..header.clone()
        },
        BlockHeader {
            gain: 8589,
            ..header.clone()
        },
        BlockHeader {
            improvements: 2,
            ..header.clone()
        },
    ] {
        assert!(branch.stage(mine(changed)).is_err());
    }
    let staged = branch.stage(mine(header)).unwrap();
    assert!(
        branch
            .settle(&staged, IMPROVEMENT, |_, _| Ok(CheckedBody::Ordinary))
            .is_err()
    );
    let mut settle = |gains| {
        branch.settle(&staged, IMPROVEMENT, |_, _| {
            Ok(CheckedBody::Improvement {
                trial: proof.clone(),
                gains,
            })
        })
    };
    for wrong in [
        vec![17600],
        vec![9600, 7999],
        vec![1, 17599],
        vec![u64::MAX, 17601],
    ] {
        assert!(settle(wrong).is_err());
    }
    settle(vec![9600, 8000]).unwrap();
    assert_eq!(branch.success_heights(), &[0, 19]);
    assert_eq!(branch.last_target(), 8590);
    assert_eq!(branch.chainwork(), 152);
    let mut payments = history();
    extend(&mut payments, 20, MILLIS);
    branch.select([&payments]).unwrap().unwrap();
    assert_eq!(branch.success_heights(), &[0]);
    assert_eq!(branch.tip_id(), payments.tip_id());
}

#[test]
fn proven_fault_excludes_old_staged_header_and_cloned_suffix() {
    let _work = crate::work::test_work();
    let mut branch = history();
    extend(&mut branch, 17, MILLIS);
    let staged = branch.stage(mine(carrying_header(&branch))).unwrap();
    let proof = trial_proof(&branch);
    let bad = improve(&mut branch, proof).unwrap();
    extend(&mut branch, 23, MILLIS);
    let old = branch.clone();
    let undo = branch.invalidate(18, bad).unwrap();
    assert_eq!(undo.detach.len(), 6);
    assert_eq!(branch.success_heights(), &[0]);
    assert_eq!(branch.chainwork(), 136);
    assert!(branch.stage(staged.header().clone()).is_err());
    assert!(
        branch
            .settle(&staged, IMPROVEMENT, |_, _| panic!("excluded"))
            .is_err()
    );
    let mut replacement = branch.clone();
    pay(&mut replacement, 18 * MILLIS);
    let change = branch.select([&old, &replacement]).unwrap().unwrap();
    assert_eq!(change.common_height, 17);
    assert_eq!(change.attach, [replacement.tip_id()]);
    assert!(branch.select([&old]).unwrap().is_none());
}

fn transition(branch: &mut BlockHistory, active: ActiveRules) -> Result<Hash, Error> {
    let mut header = template(branch, (branch.height() + 1) * MILLIS);
    header.fork = active.fork;
    header.rules = active.rules;
    header.parameters = active.parameters.hash();
    header.body_id = h(HashContext::BlockBody, TRANSITION);
    header.package_bytes = TRANSITION.len() as u64;
    let staged = branch.stage_transition(mine(header), active)?;
    branch.settle(&staged, TRANSITION, |_, _| Ok(CheckedBody::Transition))
}

#[test]
fn scheduled_transition_resets_r_even_on_failure_but_keeps_i_q_and_l() {
    let _work = crate::work::test_work();
    let mut branch = history();
    extend(&mut branch, 25, MILLIS);
    let trial = trial_proof(&branch);
    improve(&mut branch, trial).unwrap();
    extend(&mut branch, 45, MILLIS);
    assert_eq!(branch.trial().unwrap().heights.j, 0);
    assert_eq!(branch.demand().unwrap(), 4295);
    let before = branch.active().clone();
    let mut split = branch.clone();
    let changed_work = ActiveRules {
        parameters: before
            .parameters
            .with_values(&[(6, "WorkWindow", 32)])
            .unwrap(),
        ..before.clone()
    };
    assert!(transition(&mut branch, changed_work).is_err());
    let high_floor = ActiveRules {
        parameters: before
            .parameters
            .with_values(&[(6, "Floor", 9000)])
            .unwrap(),
        ..before.clone()
    };
    assert!(transition(&mut branch, high_floor).is_err());
    let id = transition(&mut branch, before.clone()).unwrap();
    assert_eq!(branch.trial().unwrap().anchor, id);
    assert_eq!(
        branch.trial().unwrap().heights,
        TrialHeights {
            r: 46,
            j: 0,
            a: 47,
            c: 48,
            s: 51,
            f: 54,
            b: 64
        }
    );
    assert_eq!(branch.success_heights(), &[0, 26]);
    assert_eq!(branch.last_target(), 8590);
    assert_eq!(branch.demand().unwrap(), 8590);
    assert_eq!(branch.block(46).unwrap().header().improvements, 1);

    transition(
        &mut split,
        ActiveRules {
            fork: 7,
            ..before.clone()
        },
    )
    .unwrap();
    extend(&mut split, 51, MILLIS);
    assert_eq!(split.draw_input_at(47).unwrap().fork, 7);
    assert!(branch.select([&split]).is_err());
    assert_eq!(branch.conflict(), None);
    split.truncate(45).unwrap();
    assert_eq!(split.active(), &before);
    assert_eq!(split.trial().unwrap().heights.j, 0);
    assert_eq!(split.trial().unwrap().heights.r, 26);
}

#[test]
fn transition_cannot_select_a_shorter_finality() {
    let branch = history();
    assert!(
        branch
            .active()
            .parameters
            .with_values(&[(6, "Finality", 2)])
            .is_err()
    );
}

#[test]
#[ignore = "host timing: 17179869184 sequential steps per generation and verification; run in release"]
fn real_delay_timing() {
    let table = OrderParameters::default();
    let input = DrawInput {
        network: 1,
        fork: 0,
        s: 5,
        block_id: [42; 32],
    };
    let start = std::time::Instant::now();
    let (proof, seed) = DelayProof::generate(&input, &table).unwrap();
    eprintln!(
        "real delay generation {:?}, seed {:02x?}",
        start.elapsed(),
        seed.hash()
    );
    assert_eq!(proof.encode_to_vec().len(), 32772);
    let start = std::time::Instant::now();
    assert_eq!(proof.verify(&input, &table).unwrap(), seed);
    eprintln!("real delay verification {:?}", start.elapsed());
}
