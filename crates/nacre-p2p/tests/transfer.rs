use nacre_codec::{Decode, Encode};
use nacre_p2p::message::{decode_core, decode_sidecar, encode_core, encode_sidecar};
use nacre_p2p::transfer::PART_BYTES;
use nacre_p2p::{CoreMessage, Data, Get, Inv, Net, Part, PeerHints, Route, SidecarMessage};

const ROUTE: Route = Route {
    net: Net {
        network: 4,
        fork: 0,
    },
    genesis: [0; 32],
};
const PEER: [u8; 32] = [7; 32];
const PART: u64 = PART_BYTES as u64;
const GET: Get = Get {
    request: 13,
    kind: 6,
    id: [9; 32],
    offset: 0,
    length: PART_BYTES as u32,
};

fn part(get: Get, total: u64, size: usize) -> Data {
    Data {
        get,
        total,
        content: Some(Part::new(vec![8; size]).unwrap()),
    }
}

#[test]
fn full_and_final_part_known_and_unknown_lengths_and_absence() {
    let inv = Inv {
        net: ROUTE.net,
        kind: 6,
        id: GET.id,
        length: PART + 1,
    };
    assert_eq!(Get::from_inventory(13, inv, 0).unwrap(), GET);
    let tail = Get::from_inventory(13, inv, PART).unwrap();
    assert_eq!(tail.length, 1);
    assert!(Get::from_inventory(13, inv, PART + 1).is_err());
    assert!(Get::from_inventory(13, inv, 1).is_err());
    let full = part(GET, PART + 1, PART_BYTES);
    assert_eq!(3 + full.encode_to_vec().len(), 1048646);
    let absence = Data {
        get: GET,
        total: 0,
        content: None,
    };
    for data in [full, part(tail, PART + 1, 1), part(GET, 7, 7), absence] {
        assert_eq!(Data::decode_exact(&data.encode_to_vec()).unwrap(), data);
        assert!(data.check_for(data.get, Some(data.total)).is_ok());
        if data.total != 0 {
            assert!(data.check_for(data.get, Some(data.total + 1)).is_err());
        }
        let mut changed = data.get;
        changed.id[0] ^= 1;
        assert!(data.check_for(changed, None).is_err());
        let reply = SidecarMessage::FetchResult {
            route: ROUTE,
            peer: PEER,
            data,
        };
        let frame = encode_sidecar(13, &reply).unwrap();
        assert_eq!(decode_sidecar(&frame).unwrap().message, reply);
    }
    assert!(Part::new(vec![0; PART_BYTES + 1]).is_err());
}

#[test]
fn reject_illegal_ranges_content_and_kinds() {
    for get in [
        Get { offset: 1, ..GET },
        Get {
            offset: u64::MAX - PART + 1,
            ..GET
        },
        Get { length: 0, ..GET },
        Get {
            length: PART_BYTES as u32 + 1,
            ..GET
        },
        Get { kind: 70, ..GET },
        Get {
            kind: 70,
            length: 131_169,
            ..GET
        },
        Get {
            kind: 70,
            offset: PART,
            length: 1,
            ..GET
        },
        Get { kind: 60, ..GET },
    ] {
        assert!(get.check().is_err());
        assert!(Get::decode_exact(&get.encode_to_vec()).is_err());
    }
    for data in [
        part(GET, 0, 0),
        part(GET, 7, 6),
        part(GET, 7, 8),
        part(GET, PART + 1, 1),
        part(Get { kind: 70, ..GET }, 2649, 2649),
        part(Get { length: 8, ..GET }, 7, 7),
        part(
            Get {
                offset: PART,
                ..GET
            },
            PART + 1,
            1,
        ),
        Data {
            get: GET,
            total: 1,
            content: None,
        },
        part(GET, u64::MAX, 1),
    ] {
        assert!(data.check().is_err());
        assert!(Data::decode_exact(&data.encode_to_vec()).is_err());
    }
    let mut invalid_count = part(GET, 1, 1).encode_to_vec();
    invalid_count.splice(64.., [0x81, 0x80, 0x40]);
    assert!(Data::decode_exact(&invalid_count).is_err());
    invalid_count[63] = 2;
    assert!(Data::decode_exact(&invalid_count).is_err());
}

#[test]
fn all_four_directions_bind_handles_and_reject_bad_frames() {
    let fetch = CoreMessage::Fetch {
        route: ROUTE,
        get: GET,
        peers_hint: PeerHints::new(vec![PEER; 16]).unwrap(),
    };
    let data = part(GET, 7, 7);
    let serve = CoreMessage::Serve {
        route: ROUTE,
        peer: PEER,
        data: data.clone(),
    };
    let request = SidecarMessage::ServeRequest {
        handle: 25,
        route: ROUTE,
        peer: PEER,
        get: GET,
    };
    let result = SidecarMessage::FetchResult {
        route: ROUTE,
        peer: PEER,
        data,
    };
    assert!(PeerHints::new(vec![PEER; 17]).is_err());
    assert!(encode_core(12, &fetch).is_err());
    assert!(encode_sidecar(12, &result).is_err());
    assert!(encode_sidecar(13, &request).is_err());
    let mut too_many = encode_core(13, &fetch).unwrap();
    too_many[107] = 17;
    too_many.extend(PEER);
    assert!(decode_core(&too_many).is_err());
    for (wire, get_offset) in [
        (encode_core(13, &fetch).unwrap(), 52),
        (encode_core(25, &serve).unwrap(), 84),
        (encode_sidecar(25, &request).unwrap(), 84),
        (encode_sidecar(13, &result).unwrap(), 84),
    ] {
        let rejected = |bytes: &[u8]| {
            if wire[2] == 0 {
                decode_core(bytes).is_err()
            } else {
                decode_sidecar(bytes).is_err()
            }
        };
        assert!(!rejected(&wire));
        for n in 0..wire.len() {
            assert!(rejected(&wire[..n]));
        }
        let mut bad = wire.clone();
        bad.push(0);
        assert!(rejected(&bad));
        for (index, value) in [(4, 0), (12, 0), (get_offset, 2), (get_offset + 43, 1)] {
            let mut bad = wire.clone();
            bad[index] = value;
            assert!(rejected(&bad));
        }
        for kind in [1, 2, 3, 4, 10, 11, 12, 60, 61, 62, 63, 66, 75, 255] {
            let mut bad = wire.clone();
            bad[get_offset + 10] = kind;
            assert!(rejected(&bad));
        }
        if wire[4] == 13 {
            let mut bad = wire.clone();
            bad[4] = 14;
            assert!(rejected(&bad));
        }
    }
}

#[test]
fn streamed_objects_accept_large_checked_ranges() {
    for (kind, total) in [
        (17, (1 << 32) + 1),
        (19, (1 << 33) + 1),
        (20, 2_199_737_025),
        (21, 5_636_111),
        (73, 100),
        (52, (1 << 28) + 1),
    ] {
        let offset = (total - 1) / PART_BYTES as u64 * PART_BYTES as u64;
        let inv = nacre_p2p::Inv {
            net: nacre_p2p::Net {
                network: 4,
                fork: 0,
            },
            kind,
            id: [7; 32],
            length: total,
        };
        let get = Get::from_inventory(1, inv, offset).unwrap();
        let data = Data {
            get,
            total,
            content: Some(Part::new(vec![0; get.length as usize]).unwrap()),
        };
        assert_eq!(Data::decode_exact(&data.encode_to_vec()).unwrap(), data);
    }
}

#[test]
fn fixed_and_alternative_object_lengths_are_enforced() {
    for (kind, lengths) in [
        (5, &[591, 3997][..]),
        (35, &[761, 10950, 20217442]),
        (65, &[43]),
    ] {
        for &length in lengths {
            let inv = nacre_p2p::Inv {
                net: nacre_p2p::Net {
                    network: 4,
                    fork: 0,
                },
                kind,
                id: [7; 32],
                length,
            };
            assert!(nacre_p2p::Inv::decode_exact(&inv.encode_to_vec()).is_ok());
            let mut bad = inv;
            bad.length -= 1;
            assert!(nacre_p2p::Inv::decode_exact(&bad.encode_to_vec()).is_err());
        }
    }
    let get = Get {
        request: 1,
        kind: 65,
        id: [7; 32],
        offset: 0,
        length: PART_BYTES as u32,
    };
    assert!(
        Data {
            get,
            total: 44,
            content: Some(Part::new(vec![0; 44]).unwrap())
        }
        .check()
        .is_err()
    );
}

#[test]
fn sample_proofs_are_direct_only() {
    let route = nacre_p2p::Route {
        net: nacre_p2p::Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };
    let hello = nacre_p2p::Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route,
        split: None,
        kinds: nacre_codec::List::new(vec![5, 6, 70, 71, 72]).unwrap(),
    };
    let hello = nacre_p2p::Control::Hello(hello);
    assert_eq!(
        nacre_p2p::Control::decode_packet(route, &hello.encode_packet(route).unwrap()).unwrap(),
        hello
    );
    for (kind, total) in [(71, 1_050_680), (72, 4_194_304)] {
        let query = nacre_p2p::Find {
            request: 7,
            kind,
            anchor: [9; 32],
            key: [0; 32],
            index: 2,
        };
        let inv = nacre_p2p::Inv {
            net: route.net,
            kind,
            id: [7; 32],
            length: total,
        };
        let found = nacre_p2p::Control::Found {
            query,
            item: Some(inv),
        };
        assert_eq!(
            nacre_p2p::Control::decode_packet(route, &found.encode_packet(route).unwrap()).unwrap(),
            found
        );
        let get = Get::from_inventory(8, inv, 0).unwrap();
        let packet = nacre_p2p::Packet::Data(Data {
            get,
            total,
            content: Some(Part::new(vec![0; PART_BYTES]).unwrap()),
        });
        assert_eq!(
            nacre_p2p::Packet::decode(route, &packet.encode(route).unwrap()).unwrap(),
            packet
        );
        assert!(
            nacre_p2p::Payload::announce(
                &nacre_p2p::Channel::new("nacre/4/0/disputes".into()).unwrap(),
                inv,
                None,
                1024
            )
            .is_err()
        );
    }
}

#[test]
fn part_samples_bind_raw_final_length_and_path() {
    use nacre_codec::{HashContext, ListProof, VarU64, h, merkle_root};
    use nacre_p2p::sample::{SampleHeader, verify_part};

    let bytes = [vec![8; PART_BYTES], vec![9]];
    let header = SampleHeader {
        net: ROUTE.net,
        block: PEER,
        package_bytes: PART + 1,
        part_root: merkle_root(&bytes),
        item_count: 0,
        item_root: [0; 32],
    };
    let mut query = nacre_p2p::Find {
        request: 1,
        kind: 71,
        anchor: PEER,
        key: [0; 32],
        index: 1,
    };
    let mut proof = 1u16.encode_to_vec();
    PEER.encode(&mut proof);
    VarU64(1).encode(&mut proof);
    proof.extend_from_slice(&bytes[1]);
    ListProof::build(&bytes, 1).unwrap().encode(&mut proof);
    let inventory = |proof: &[u8]| Inv {
        net: ROUTE.net,
        kind: 71,
        id: h(
            HashContext::TransportObject,
            &[&[1, 0, 71][..], proof].concat(),
        ),
        length: proof.len() as u64,
    };
    assert!(verify_part(&header, query, inventory(&proof), &proof).is_ok());
    query.index = 0;
    assert!(verify_part(&header, query, inventory(&proof), &proof).is_err());
    query.index = 1;
    proof[35] ^= 1;
    assert!(verify_part(&header, query, inventory(&proof), &proof).is_err());
}

#[test]
fn comparison_sample_checks_every_row_and_names_one_context() {
    use nacre_codec::{HashContext, ListProof, VarU64, h, merkle_root};
    use nacre_p2p::sample::{ComparisonContext, SampleHeader, verify_comparison};

    let entries = vec![(0, 0); 1544];
    let mut context = ComparisonContext {
        draw: [1; 32],
        before: [2; 32],
        after: [3; 32],
        migration: true,
        entries: &entries,
    };
    let mut preimage = 2u16.encode_to_vec();
    for digest in [context.draw, context.before, context.after] {
        digest.encode(&mut preimage);
    }
    let rows: Vec<_> = (0..1544u16)
        .map(|pos| {
            let mut row = vec![0; 33];
            row[8..10].copy_from_slice(&pos.to_le_bytes());
            row
        })
        .collect();
    let leaves: Vec<_> = rows
        .iter()
        .map(|row| {
            h(
                HashContext::ExamResult,
                &[preimage.as_slice(), row].concat(),
            )
        })
        .collect();
    let header = SampleHeader {
        net: ROUTE.net,
        block: PEER,
        package_bytes: 0,
        part_root: [0; 32],
        item_count: 1544,
        item_root: merkle_root(&leaves),
    };
    let query = nacre_p2p::Find {
        request: 1,
        kind: 72,
        anchor: PEER,
        key: [0; 32],
        index: 0,
    };
    let mut proof = 1u16.encode_to_vec();
    PEER.encode(&mut proof);
    for digest in [context.draw, context.before, context.after] {
        digest.encode(&mut proof);
    }
    VarU64(1544).encode(&mut proof);
    for (i, row) in rows.iter().enumerate() {
        2u16.encode(&mut proof);
        PEER.encode(&mut proof);
        proof.extend_from_slice(row);
        ListProof::build(&leaves, i as u64)
            .unwrap()
            .encode(&mut proof);
    }
    let inventory = |proof: &[u8]| Inv {
        net: ROUTE.net,
        kind: 72,
        id: h(
            HashContext::TransportObject,
            &[&[1, 0, 72][..], proof].concat(),
        ),
        length: proof.len() as u64,
    };
    assert!(verify_comparison(&header, query, inventory(&proof), &proof, &context).is_ok());
    context.migration = false;
    assert!(verify_comparison(&header, query, inventory(&proof), &proof, &context).is_err());
    context.migration = true;
    proof[34] ^= 1;
    assert!(verify_comparison(&header, query, inventory(&proof), &proof, &context).is_err());
    proof[34] ^= 1;
    *proof.last_mut().unwrap() ^= 1;
    assert!(verify_comparison(&header, query, inventory(&proof), &proof, &context).is_err());
}

#[test]
fn shared_wire_metadata_and_boundary_dispositions() {
    let fixtures: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../sidecar/test/fixtures/conformance-11.json"
    ))
    .unwrap();
    for fixture in fixtures {
        let wire = hex::decode(fixture["wire"].as_str().unwrap()).unwrap();
        let packet = nacre_p2p::Packet::decode(ROUTE, &wire);
        assert_eq!(
            packet.is_ok(),
            fixture["valid"].as_bool().unwrap(),
            "{}",
            fixture["name"]
        );
        if let Ok(packet) = packet {
            assert_eq!(packet.encode(ROUTE).unwrap(), wire);
        }
    }
}
