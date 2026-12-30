use nacre_codec::{Decode, Encode, VarU64};
use nacre_p2p::framing::{read_frame, write_frame};
use nacre_p2p::message::{MAX_INLINE, decode_core, decode_sidecar, encode_core, encode_sidecar};
use nacre_p2p::{Channel, CoreMessage, Message, Payload, SidecarMessage};

const CHANNEL: &str = "nacre/4/0/blocks";
// Spec 11 §3 and §6: two versions, Net (4,0), kind 5, ID [7; 32],
// length 591, and absent inline bytes.
const GOSSIP: &str = concat!(
    "01000100040000000000000005",
    "0707070707070707070707070707070707070707070707070707070707070707",
    "4f0200000000000000",
);
const PUBLISH_HEADER: &str = "010000020100000000000000106e616372652f342f302f626c6f636b73";
const DELIVER_HEADER: &str = concat!(
    "010001000000000000000000106e616372652f342f302f626c6f636b73",
    "0707070707070707070707070707070707070707070707070707070707070707",
);

fn check_founding_proposal_round_trip(kind: u8, id: nacre_codec::Hash, bytes: &[u8]) {
    use nacre_p2p::gossip::{Inv, gossip_id};

    let channel = Channel::new("nacre/1/0/proposals".into()).unwrap();
    let inv = Inv {
        net: channel.net(),
        kind,
        id,
        length: bytes.len() as u64,
    };
    let outgoing = Payload::announce(&channel, inv, Some(bytes), MAX_INLINE).unwrap();
    assert_eq!(gossip_id(inv.net, kind, bytes), Ok(id));
    assert_eq!(outgoing.inline(), Some(bytes));
    assert_eq!(
        Payload::decode_exact(outgoing.as_slice()).unwrap(),
        outgoing
    );
}

#[test]
fn founding_pool_round_trips_as_inline_proposal_gossip() {
    use nacre_codec::{HashContext, exam::encode_safety_selector, h};
    use nacre_p2p::gossip::gossip_id;

    let earlier = include_bytes!("../../nacre-rules/tests/fixtures/pool.nbe");
    let mut pool = vec![4, 0, 0, 2, 0];
    pool.extend_from_slice(&earlier[5..]);
    encode_safety_selector(&mut pool);
    assert_eq!((earlier.len(), pool.len()), (304, 307));
    check_founding_proposal_round_trip(30, h(HashContext::ExamPool, &pool), &pool);

    let net = Channel::new("nacre/1/0/proposals".into()).unwrap().net();
    for (offset, value) in [(2, 1), (3, 0), (304, 0), (305, 1), (306, 7)] {
        let mut bad = pool.clone();
        bad[offset] = value;
        assert!(gossip_id(net, 30, &bad).is_err());
    }
    assert!(gossip_id(net, 30, &pool[..306]).is_err());
    assert!(gossip_id(net, 30, &[pool.as_slice(), &[0]].concat()).is_err());
}

#[test]
fn founding_formats_round_trip_as_inline_proposal_gossip() {
    use nacre_p2p::gossip::gossip_id;
    use nacre_rules::{DEFINITION_PATHS, FoundingDocuments};

    let definitions = DEFINITION_PATHS.map(|name| {
        let spec = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
        std::fs::read(spec.join(name)).unwrap()
    });
    let documents = FoundingDocuments::from_raw(
        include_bytes!("../../../spec/16-safety.md"),
        definitions.each_ref().map(Vec::as_slice),
    )
    .unwrap();
    let formats = documents.formats();
    let bytes = formats.encode_to_vec();
    assert_eq!(bytes.len(), 565);
    check_founding_proposal_round_trip(42, formats.hash(), &bytes);

    let net = Channel::new("nacre/1/0/proposals".into()).unwrap().net();
    for (offset, value) in [(3, 1), (4, 8), (4 + 35 * 15, 8), (563, 1), (564, 1)] {
        let mut bad = bytes.clone();
        bad[offset] = value;
        assert!(gossip_id(net, 42, &bad).is_err());
    }
}

#[test]
fn rule_objects_keep_their_transport_kinds() {
    use nacre_p2p::gossip::{Inv, Net, gossip_id, object_limit};
    use nacre_rules::{DEFINITION_PATHS, GenesisDocuments, ParameterTable};

    let net = Net {
        network: 4,
        fork: 0,
    };
    let channel = Channel::new("nacre/4/0/proposals".into()).unwrap();
    let reward = include_bytes!("../../nacre-rules/tests/fixtures/reward-table.nbe");
    let parameters = ParameterTable::default().encode_to_vec();
    let spec = include_bytes!("../../../spec/README.md");
    let definitions = DEFINITION_PATHS.map(|name| {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../spec")
                .join(name),
        )
        .unwrap()
    });
    let formats = GenesisDocuments::from_raw(spec, definitions.each_ref().map(Vec::as_slice))
        .unwrap()
        .formats()
        .clone();
    let formats_bytes = formats.encode_to_vec();
    for (kind, bytes, id) in [
        (32, parameters.as_slice(), ParameterTable::default().hash()),
        (33, reward.as_slice(), nacre_rewards::REWARD_TABLE_HASH),
        (42, formats_bytes.as_slice(), formats.hash()),
    ] {
        let inv = Inv {
            net,
            kind,
            id,
            length: bytes.len() as u64,
        };
        assert_eq!(gossip_id(net, kind, bytes).unwrap(), id);
        assert!(bytes.len() as u64 <= object_limit(kind).unwrap());
        let outgoing = Payload::announce(&channel, inv, Some(bytes), MAX_INLINE).unwrap();
        let incoming = Payload::decode_exact(outgoing.as_slice()).unwrap();
        assert_eq!(incoming, outgoing);
    }

    let mut previous_reward = reward.to_vec();
    previous_reward[0] = 1;
    assert!(gossip_id(net, 33, &previous_reward).is_err());
    previous_reward[0] = 2;
    previous_reward[2] = 1;
    assert!(gossip_id(net, 33, &previous_reward).is_err());
    let mut incomplete = parameters.clone();
    incomplete[2] = 0x9e;
    assert!(gossip_id(net, 32, &incomplete).is_err());
    let mut previous_formats = formats_bytes;
    previous_formats[4] = 2;
    assert!(gossip_id(net, 42, &previous_formats).is_err());
}

#[test]
fn production_and_tiny_nested_selectors_remain_distinct() {
    use nacre_p2p::gossip::{Net, gossip_id, object_limit};

    let net = Net {
        network: 4,
        fork: 0,
    };
    assert!(gossip_id(net, 17, &[2, 0, 0, 0]).is_ok());
    assert!(gossip_id(net, 17, &[1, 0, 1, 0]).is_ok());
    assert!(gossip_id(net, 17, &[2, 0, 1, 0]).is_err());

    use nacre_p2p::gossip::check_manifest_selector;
    let mut export = vec![0; 88];
    export[..5].copy_from_slice(&[1, 0, 1, 0, 4]);
    export[84..].copy_from_slice(&[0, 1, b'2', 0]);
    assert!(gossip_id(net, 52, &export).is_ok());
    assert!(check_manifest_selector(52, &export, 2).is_ok());
    assert!(check_manifest_selector(52, &export, 1).is_err());
    assert!(gossip_id(net, 17, &[1, 0, 0, 0]).is_err());

    let mut scorer = vec![1, 0];
    scorer.extend([0; 64]);
    scorer.extend([2, 0, 2, 0]);
    assert!(gossip_id(net, 36, &scorer).is_ok());
    assert!(check_manifest_selector(36, &scorer, 2).is_ok());
    assert!(check_manifest_selector(36, &scorer, 1).is_err());
    scorer[68] = 1;
    assert!(gossip_id(net, 36, &scorer).is_err());

    let mut inverse = vec![2, 0];
    inverse.extend([0; 32]);
    assert_eq!(object_limit(38), Some(inverse.len() as u64));
    assert!(gossip_id(net, 38, &inverse).is_ok());
    assert!(gossip_id(net, 38, &inverse[..26]).is_err());
}

fn gossip() -> Vec<u8> {
    hex::decode(GOSSIP).unwrap()
}

fn inline_gossip(bytes: &[u8]) -> Vec<u8> {
    let mut payload = gossip();
    payload[12] = 6;
    payload[13..45].copy_from_slice(&nacre_codec::h(nacre_codec::HashContext::BlockBody, bytes));
    payload[45..53].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    payload[53] = 1;
    VarU64(bytes.len() as u64).encode(&mut payload);
    payload.extend_from_slice(bytes);
    payload
}

fn body(header: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = hex::decode(header).unwrap();
    body.extend_from_slice(payload);
    body
}

fn roundtrip(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let channel = Channel::new(CHANNEL.into()).unwrap();
    let payload = Payload::new(raw.to_vec()).unwrap();
    assert_eq!(Payload::decode_exact(raw).unwrap(), payload);
    assert_eq!(payload.as_slice(), raw);
    let publish = CoreMessage::Publish {
        channel: channel.clone(),
        payload: payload.clone(),
    };
    let deliver = SidecarMessage::Deliver {
        channel,
        from_peer: [7; 32],
        payload,
    };
    let core = encode_core(1, &publish).unwrap();
    let sidecar = encode_sidecar(0, &deliver).unwrap();
    assert_eq!(core, body(PUBLISH_HEADER, raw));
    assert_eq!(sidecar, body(DELIVER_HEADER, raw));
    let mut core_frame = Vec::new();
    let mut sidecar_frame = Vec::new();
    write_frame(&mut core_frame, &core).unwrap();
    write_frame(&mut sidecar_frame, &sidecar).unwrap();
    assert_eq!(
        decode_core(&read_frame(&mut core_frame.as_slice()).unwrap()).unwrap(),
        Message {
            request: 1,
            message: publish,
        }
    );
    assert_eq!(
        decode_sidecar(&read_frame(&mut sidecar_frame.as_slice()).unwrap()).unwrap(),
        Message {
            request: 0,
            message: deliver,
        }
    );
    (core_frame, sidecar_frame)
}

fn rejects(payload: &[u8]) {
    assert!(Payload::new(payload.to_vec()).is_err());
    assert!(Payload::decode_exact(payload).is_err());
    assert!(decode_core(&body(PUBLISH_HEADER, payload)).is_err());
    assert!(decode_sidecar(&body(DELIVER_HEADER, payload)).is_err());
}

#[test]
fn publish_and_deliver_without_inline_match_spec() {
    let (publish, deliver) = roundtrip(&gossip());
    assert_eq!(&publish[..4], &[0x53, 0, 0, 0]);
    assert_eq!(&deliver[..4], &[0x73, 0, 0, 0]);

    let mut old = vec![0x36]; // Former varint payload length.
    old.extend(gossip());
    rejects(&old);

    let mut large_length = gossip();
    large_length[45..53].copy_from_slice(&u64::MAX.to_le_bytes());
    rejects(&large_length);
}

#[test]
fn malformed_gossip_is_rejected_in_both_directions() {
    for (offset, value) in [(0, 2), (2, 2), (4, 0), (53, 2)] {
        let mut malformed = gossip();
        malformed[offset] = value;
        rejects(&malformed);
    }
    let mut trailing = gossip();
    trailing.push(0);
    rejects(&trailing);
    for end in 0..gossip().len() {
        rejects(&gossip()[..end]);
    }

    let inline = inline_gossip(&[6, 0, 0, 0, 0, 0, 0]);
    roundtrip(&inline);
    rejects(&inline[..inline.len() - 1]);
    let mut wrong_length = inline.clone();
    wrong_length[45] = 8;
    rejects(&wrong_length);
    let mut nonminimal = inline;
    nonminimal.splice(54..55, [0x87, 0]);
    rejects(&nonminimal);
    rejects(&inline_gossip(&[]));
}

#[test]
fn inline_cap_is_inclusive() {
    let mut bytes = vec![0xa5; MAX_INLINE];
    bytes[..114].fill(0);
    bytes[..9].copy_from_slice(&[6, 0, 0, 1, 1, 0, 1, 0, 4]);
    bytes[109] = 1;
    let largest = inline_gossip(&bytes);
    assert_eq!(&largest[54..58], &[0x80, 0x80, 0x80, 0x02]);
    roundtrip(&largest);

    bytes.push(0);
    let too_large = inline_gossip(&bytes);
    rejects(&too_large);
    rejects(&too_large[..58]);
}

const NET: nacre_p2p::Net = nacre_p2p::Net {
    network: 4,
    fork: 0,
};

fn channel(family: &str) -> Channel {
    Channel::new(format!("nacre/4/0/{family}")).unwrap()
}

fn inventory(kind: u8, length: u64) -> nacre_p2p::Inv {
    nacre_p2p::Inv {
        net: NET,
        kind,
        id: [7; 32],
        length,
    }
}

fn wire(inv: nacre_p2p::Inv, bytes: Option<&[u8]>) -> Vec<u8> {
    let mut raw = 1u16.encode_to_vec();
    inv.encode(&mut raw);
    bytes.is_some().encode(&mut raw);
    if let Some(data) = bytes {
        VarU64(data.len() as u64).encode(&mut raw);
        raw.extend(data);
    }
    raw
}

fn both_directions(channel: &Channel, raw: &[u8], allowed: bool) {
    let mut publish = vec![1, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0];
    let mut deliver = vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    channel.encode(&mut publish);
    channel.encode(&mut deliver);
    deliver.extend([7; 32]);
    publish.extend(raw);
    deliver.extend(raw);
    assert_eq!(
        decode_core(&publish).is_ok(),
        allowed,
        "{}",
        channel.as_str()
    );
    assert_eq!(
        decode_sidecar(&deliver).is_ok(),
        allowed,
        "{}",
        channel.as_str()
    );
    if let Ok(payload) = Payload::new(raw.to_vec()) {
        let outgoing = CoreMessage::Publish {
            channel: channel.clone(),
            payload: payload.clone(),
        };
        let incoming = SidecarMessage::Deliver {
            channel: channel.clone(),
            from_peer: [7; 32],
            payload,
        };
        assert_eq!(encode_core(1, &outgoing).is_ok(), allowed);
        assert_eq!(encode_sidecar(0, &incoming).is_ok(), allowed);
    } else {
        assert!(!allowed);
    }
}

#[test]
fn exhaustive_route_matrix_and_domain_checks() {
    for (family, kinds) in [
        ("blocks", &[5, 6][..]),
        ("headers", &[5]),
        ("commits", &[8]),
        ("reveals", &[9]),
        ("txs", &[13]),
        (
            "proposals",
            &[
                16, 17, 24, 25, 26, 27, 28, 29, 30, 32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 44,
                45, 46, 47, 73,
            ],
        ),
        ("releases", &[18, 19, 50, 52]),
        ("disputes", &[70]),
    ] {
        let channel = channel(family);
        for kind in 0..=255 {
            let raw = wire(inventory(kind, sample_length(kind)), None);
            both_directions(&channel, &raw, kinds.contains(&kind));
        }
        let mut inv = inventory(kinds[0], sample_length(kinds[0]));
        inv.net.fork = 1;
        both_directions(&channel, &wire(inv, None), false);
        inv.net = nacre_p2p::Net {
            network: 5,
            fork: 0,
        };
        both_directions(&channel, &wire(inv, None), false);
    }
    for suffix in [
        "0/providers",
        "0/relays",
        "0/micro",
        "0/conflicts",
        "order/ticks",
        "order/registrations",
        "order/notices",
        "order/headers",
    ] {
        let name = format!("nacre/4/{suffix}");
        for (dir, tag, request) in [(0, 0, 1), (0, 1, 1), (0, 2, 1), (1, 0, 0)] {
            let mut raw = vec![
                1,
                0,
                dir,
                tag,
                request,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                name.len() as u8,
            ];
            raw.extend(name.as_bytes());
            if dir == 1 {
                raw.extend([7; 32]);
            }
            if dir == 1 || tag == 2 {
                raw.extend(gossip());
            }
            if dir == 0 {
                assert!(decode_core(&raw).is_err());
            } else {
                assert!(decode_sidecar(&raw).is_err());
            }
        }
    }
}

fn sample_length(kind: u8) -> u64 {
    match kind {
        5 => 591,
        16 => 7,
        18 => 82,
        32 => 12_084,
        33 => 54_118,
        34 => 123,
        35 => 761,
        36 => 70,
        37 => 218,
        38 => 26,
        41 => 291,
        50 => 285,
        73 => 100,
        _ => 1,
    }
}

#[test]
fn all_inline_thresholds_and_whole_object_caps() {
    use nacre_p2p::gossip::gossip_id;
    for (name, kind, threshold, max) in [
        ("blocks", 5, 3997, 3997),
        ("blocks", 6, 4194304, u64::MAX),
        ("txs", 13, 65536, 196608),
        ("proposals", 17, 1048576, u64::MAX),
        ("releases", 52, 65536, u64::MAX),
    ] {
        let channel = channel(name);
        let mut bytes = vec![0; threshold];
        bytes[0] = match kind {
            5 | 6 | 8 | 9 => 6,
            70 => 2,
            _ => 1,
        };
        if kind == 5 {
            bytes[2] = 4;
            bytes[422..430].copy_from_slice(&1544u64.to_le_bytes());
            bytes[518] = 7;
            bytes[558] = 1;
            bytes[574] = 1;
        }
        if kind == 6 {
            bytes[..9].copy_from_slice(&[6, 0, 0, 1, 1, 0, 1, 0, 4]);
            bytes[109] = 1;
        }
        if matches!(kind, 13 | 52) {
            bytes[2] = 1;
            bytes[4] = 4;
        }
        if kind == 13 {
            bytes[105] = 1;
        }
        if kind == 17 {
            bytes[2] = 1;
        }
        if kind == 52 {
            bytes[84..88].copy_from_slice(&[0, 1, b'1', 0]);
        }
        let mut inv = inventory(kind, bytes.len() as u64);
        inv.id = gossip_id(NET, kind, &bytes).unwrap();
        let raw = wire(inv, Some(&bytes));
        both_directions(&channel, &raw, true);
        let exact = Payload::announce(&channel, inv, Some(&bytes), raw.len()).unwrap();
        assert_eq!(exact.as_slice(), raw);
        assert_eq!(exact.inline(), Some(bytes.as_slice()));
        assert!(exact.matches_genesis(&[0; 32]));
        assert_eq!(exact.matches_genesis(&[1; 32]), kind != 5);
        let omitted = Payload::announce(&channel, inv, Some(&bytes), raw.len() - 1).unwrap();
        assert!(omitted.matches_genesis(&[1; 32]));
        assert_eq!(omitted.as_slice(), wire(inv, None));
        assert!(Payload::announce(&channel, inv, None, 53).is_err());
        if kind == 5 {
            let headers = Channel::new("nacre/4/0/headers".into()).unwrap();
            both_directions(&headers, &raw, false);
            assert!(
                Payload::announce(&headers, inv, Some(&bytes), raw.len())
                    .unwrap()
                    .inline()
                    .is_none()
            );
        }
        inv.id[0] ^= 1;
        both_directions(&channel, &wire(inv, Some(&bytes)), false);
        assert!(Payload::announce(&channel, inv, Some(&bytes), raw.len()).is_err());
        bytes.push(0);
        inv.length += 1;
        inv.id = gossip_id(NET, kind, &bytes).unwrap();
        both_directions(&channel, &wire(inv, Some(&bytes)), false);
        if inv.length <= max {
            assert!(
                Payload::announce(&channel, inv, Some(&bytes), usize::MAX)
                    .unwrap()
                    .inline()
                    .is_none()
            );
        }
        both_directions(&channel, &wire(inventory(kind, 0), None), false);
        both_directions(&channel, &wire(inventory(kind, max), None), true);
        if let Some(over) = max.checked_add(1) {
            both_directions(&channel, &wire(inventory(kind, over), None), false);
        }
    }
}

#[test]
fn linked_rule_set_and_pool_use_prepared_proposal_gossip() {
    use nacre_codec::{HashContext, h};
    use nacre_rules::{
        RuleSet,
        outcome::{ExamBridge, Registry},
    };

    let channel = Channel::new("nacre/4/0/proposals".into()).unwrap();
    let launch = Registry::launch();
    let mut families = launch.families().to_vec();
    families[0].enabled = true;
    let registry = Registry::new(families).unwrap();
    let mut pool = include_bytes!("../../nacre-rules/tests/fixtures/pool.nbe").to_vec();
    pool[0] = 3;
    pool[3] = 1;
    pool.extend(registry.encode_extension().unwrap());
    let bridge = ExamBridge {
        prior: [1; 32],
        pool: h(HashContext::ExamPool, &pool),
        evidence: [2; 32],
    };
    let rules = RuleSet {
        predecessor: bridge.prior,
        spec_hash: [0; 32],
        formats: [0; 32],
        parameters: [0; 32],
        tokenizer: [0; 32],
        scorer: [0; 32],
        pool: bridge.pool,
        guards: [0; 32],
        reward_table: [0; 32],
        bridge: Some(bridge.hash()),
    };
    let inv = inventory(41, 323);
    both_directions(&channel, &wire(inv, None), true);
    both_directions(&channel, &wire(inventory(41, 1), None), false);
    for (kind, bytes, id) in [
        (41, rules.encode_to_vec(), rules.hash()),
        (30, pool.clone(), bridge.pool),
    ] {
        let inv = nacre_p2p::Inv {
            id,
            ..inventory(kind, bytes.len() as u64)
        };
        both_directions(&channel, &wire(inv, Some(&bytes)), true);
    }

    pool[3] = 0;
    assert!(nacre_p2p::gossip::gossip_id(NET, 30, &pool).is_err());
}

#[test]
fn owner_ids_raw_exceptions_and_stale_selectors() {
    use nacre_codec::{HashContext, h};
    use nacre_p2p::gossip::gossip_id;
    use sha2::{Digest, Sha256};
    let raw = [1, 0, 4, 0, 0, 0, 1];
    let id = gossip_id(NET, 16, &raw).unwrap();
    assert_eq!(id, h(HashContext::Chunk, &raw[3..]));
    assert_ne!(id, h(HashContext::Chunk, &raw));
    for chunk in [
        &[1, 0, 4, 0, 0, 0, 0][..],
        &[1, 0, 3, 1, 2, 3],
        &[1, 0, 4, 1],
        &[1, 0, 4, 1, 2, 3, 4, 5],
    ] {
        assert!(gossip_id(NET, 16, chunk).is_err());
    }
    let sha: [u8; 32] = Sha256::digest(raw).into();
    assert_eq!(gossip_id(NET, 35, &raw).unwrap(), sha);
    let mut bridge = [7; 100];
    bridge[..2].copy_from_slice(&[1, 0]);
    bridge[98..].copy_from_slice(&[1, 1]);
    assert_eq!(
        gossip_id(NET, 73, &bridge).unwrap(),
        h(HashContext::ExamBridge, &bridge)
    );
    bridge[99] = 2;
    assert!(gossip_id(NET, 73, &bridge).is_err());
    for (kind, context) in [
        (43, HashContext::UpgradeSpec),
        (44, HashContext::FormatDefinition),
        (46, HashContext::MigrationTransform),
        (47, HashContext::Retirement),
    ] {
        assert_eq!(
            gossip_id(NET, kind, b"raw\n").unwrap(),
            h(context, b"raw\n")
        );
        assert!(gossip_id(NET, kind, &[255]).is_err());
    }
    for kind in [5, 6, 8, 9, 27, 28, 29, 30, 50] {
        assert!(gossip_id(NET, kind, &[1, 0, 4, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
    for kind in [5, 8, 9, 50] {
        assert!(gossip_id(NET, kind, &[2, 0, 4, 0, 0, 0, 1, 0, 0, 0]).is_err());
    }
    for kind in [13, 70] {
        let mut data = [0; 34];
        data[..5].copy_from_slice(&[1, 0, 1, 0, 4]);
        if kind == 70 {
            data[0] = 2;
        }
        let mut transport = vec![1, 0, kind];
        transport.extend(data);
        assert_eq!(
            gossip_id(NET, kind, &data).unwrap(),
            h(HashContext::TransportObject, &transport)
        );
    }
}

#[test]
fn branch_and_predecessor_selectors() {
    use nacre_p2p::gossip::gossip_id;
    let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../sidecar/test/fixtures/selectors.json"
    ))
    .unwrap();
    for vector in vectors {
        let kind = vector["kind"].as_u64().unwrap() as u8;
        let bytes = hex::decode(vector["data"].as_str().unwrap()).unwrap();
        if kind == 42 || (kind == 19 && bytes[0] == 1 && bytes[168] == 0) {
            assert!(gossip_id(NET, kind, &bytes).is_err(), "legacy selector");
            continue;
        }
        let mut inv = inventory(kind, bytes.len() as u64);
        inv.id = gossip_id(NET, kind, &bytes).unwrap();
        assert_eq!(hex::encode(inv.id), vector["id"].as_str().unwrap());
        let family = match kind {
            5 => "blocks",
            18 | 19 | 50 | 52 => "releases",
            _ => "proposals",
        };
        both_directions(&channel(family), &wire(inv, Some(&bytes)), true);
        for at in vector["offsets"].as_array().unwrap() {
            let at = at.as_u64().unwrap() as usize;
            let mut bad = bytes.clone();
            bad[at] = 255;
            assert!(gossip_id(NET, kind, &bad).is_err(), "kind {kind} at {at}");
            assert!(gossip_id(NET, kind, &bad[..at]).is_err());
        }
    }
}

#[test]
fn matching_inline_digest_does_not_skip_object_framing() {
    use nacre_p2p::gossip::gossip_id;
    for (family, kind, bytes) in [
        ("blocks", 6, &[6, 0, 0, 0, 0, 0, 0, 0][..]),
        ("proposals", 40, &[1, 0, 0]),
    ] {
        let inv = nacre_p2p::Inv {
            id: gossip_id(NET, kind, bytes).unwrap(),
            ..inventory(kind, bytes.len() as u64)
        };
        let channel = channel(family);
        both_directions(&channel, &wire(inv, Some(bytes)), false);
        assert!(Payload::announce(&channel, inv, Some(bytes), MAX_INLINE).is_err());
    }
    let mut commitment = [0; 225];
    commitment[..3].copy_from_slice(&[6, 0, 4]);
    commitment[219] = 2;
    let inv = nacre_p2p::Inv {
        id: gossip_id(NET, 8, &commitment).unwrap(),
        ..inventory(8, commitment.len() as u64)
    };
    both_directions(&channel("commits"), &wire(inv, Some(&commitment)), false);
}

#[test]
fn inline_body_accepts_a_skipped_registration() {
    let bytes = include_bytes!("../../../sidecar/test/fixtures/skipped-registration.body");
    let net = nacre_p2p::Net::decode_exact(&bytes[5..13]).unwrap();
    let inv = nacre_p2p::Inv {
        net,
        id: nacre_p2p::gossip::gossip_id(net, 6, bytes).unwrap(),
        ..inventory(6, bytes.len() as u64)
    };
    let channel = Channel::new(format!("nacre/{}/{}/blocks", net.network, net.fork)).unwrap();
    both_directions(&channel, &wire(inv, Some(bytes)), true);

    let registration = &bytes[3..bytes.len() - 4];
    let inv = nacre_p2p::Inv {
        kind: 8,
        id: nacre_p2p::gossip::gossip_id(net, 8, registration).unwrap(),
        length: registration.len() as u64,
        ..inv
    };
    assert!(Payload::new(wire(inv, Some(registration))).is_err());
}

#[test]
fn signed_records_round_trip_through_gossip() {
    use nacre_p2p::{
        Inv, Net, Route,
        gossip::{WireProfile, gossip_id},
    };
    let records: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../sidecar/test/fixtures/signed-records.json"
    ))
    .unwrap();
    let route = Route {
        net: Net {
            network: 3,
            fork: 0,
        },
        genesis: [1; 32],
    };
    for record in records {
        let kind = record["kind"].as_u64().unwrap() as u8;
        let bytes = hex::decode(record["nbe"].as_str().unwrap()).unwrap();
        let id = hex::decode(record["id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let channel =
            Channel::new(format!("nacre/3/0/{}", record["family"].as_str().unwrap())).unwrap();
        let inv = Inv {
            net: route.net,
            kind,
            id,
            length: bytes.len() as u64,
        };
        assert_eq!(gossip_id(route.net, kind, &bytes), Ok(id), "kind {kind}");
        inv.check_historical_copy(route, route.net, WireProfile::Safety, &bytes)
            .unwrap();
        assert!(
            inv.check_historical_copy(route, route.net, WireProfile::Active, &bytes)
                .is_err()
        );
        let inventory_only =
            Payload::announce(&channel, inv, Some(&bytes), Payload::MIN_ENCODED_LEN).unwrap();
        assert!(inventory_only.inline().is_none());
        if kind == 8 {
            let truncated = &bytes[..bytes.len() - 1];
            let truncated_inv = Inv {
                length: truncated.len() as u64,
                id: gossip_id(route.net, kind, truncated).unwrap(),
                ..inv
            };
            assert!(
                Payload::announce(&channel, truncated_inv, Some(truncated), MAX_INLINE).is_err()
            );
        }

        let outgoing = Payload::announce(&channel, inv, Some(&bytes), MAX_INLINE).unwrap();
        assert_eq!(
            Payload::decode_exact(outgoing.as_slice()).unwrap().inline(),
            Some(bytes.as_slice())
        );
    }
}
