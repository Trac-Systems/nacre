use nacre_codec::{
    Decode, Encode, Hash, HashContext, List, ListProof, VarU64, exam::QUOTAS, h, merkle_root,
};
use nacre_p2p::{
    Control, Data, Download, Find, Get, Hello, Inv, Net, Part, Route, SidecarMessage,
    gossip::{enabled, object_limit, transport_hasher},
    sample::{self, ComparisonContext, SampleHeader},
    transfer::PART_BYTES,
};
use nacre_rules::trials::TrainingVersion::{Active, Prepared};

const ZERO: Hash = [0; 32];
const BLOCK: Hash = [7; 32];
const ROUTE: Route = Route {
    net: Net {
        network: 4,
        fork: 0,
    },
    genesis: [1; 32],
};
const PART: u64 = PART_BYTES as u64;

fn inv(kind: u8, length: u64) -> Inv {
    Inv {
        kind,
        length,
        id: BLOCK,
        net: ROUTE.net,
    }
}

fn query(kind: u8, index: u64) -> Find {
    Find {
        request: 17,
        kind,
        anchor: BLOCK,
        key: ZERO,
        index: if kind == 56 { 1 } else { index },
    }
}

fn admits(ad: Inv, valid: bool) {
    let found = matches!(ad.kind, 7 | 13 | 15 | 50 | 51 | 53..=58 | 64 | 65 | 67 | 69..=72);
    let control = [
        (3, Control::Inv(ad), true),
        (
            6,
            Control::Feed {
                inv: ad,
                key: ZERO,
                first: 0,
                count: ad.length.div_ceil(PART),
            },
            true,
        ),
        (
            8,
            Control::Found {
                query: query(ad.kind, 0),
                item: Some(ad),
            },
            found,
        ),
    ];
    for (tag, packet, locator) in control {
        let expected = valid && locator;
        let mut wire = vec![1, 0, tag];
        match &packet {
            Control::Inv(ad) => ad.encode(&mut wire),
            Control::Feed {
                inv,
                key,
                first,
                count,
            } => {
                1u16.encode(&mut wire);
                inv.encode(&mut wire);
                key.encode(&mut wire);
                first.encode(&mut wire);
                count.encode(&mut wire);
            }
            Control::Found { query, item } => {
                query.encode(&mut wire);
                item.encode(&mut wire);
            }
            _ => unreachable!(),
        }
        assert_eq!(
            packet.encode_packet(ROUTE).is_ok(),
            expected,
            "encode {ad:?}, tag {tag}"
        );
        assert_eq!(
            Control::decode_packet(ROUTE, &wire).is_ok(),
            expected,
            "decode {ad:?}, tag {tag}"
        );
    }
    let bytes = ad.length.min(PART) as usize;
    let data = Data {
        get: Get {
            request: 17,
            kind: ad.kind,
            id: ad.id,
            offset: 0,
            length: bytes as u32,
        },
        total: ad.length,
        content: Some(Part::new(vec![0; bytes]).unwrap()),
    };
    assert_eq!(data.check().is_ok(), valid, "data {ad:?}");
    assert_eq!(
        Data::decode_exact(&data.encode_to_vec()).is_ok(),
        valid,
        "wire data {ad:?}"
    );
    assert_eq!(Get::from_inventory(17, ad, 0).is_ok(), valid, "get {ad:?}");
    let download = Download::new(ROUTE, ZERO, ad.kind, ad.id, Some(ad.length), u64::MAX);
    assert_eq!(download.is_ok(), valid, "download {ad:?}");
    if let Ok(mut download) = download {
        let get = download.get(17, 0).unwrap();
        assert_eq!(get, data.get);
        download
            .accept(
                get,
                SidecarMessage::FetchResult {
                    route: ROUTE,
                    peer: ZERO,
                    data,
                },
            )
            .unwrap();
        assert_eq!(download.missing(), (ad.length > PART).then_some(PART));
    }
}

#[test]
fn inventory_feed_found_data_and_download_agree() {
    for kind in 0..=u8::MAX {
        let supported = matches!(kind, 0 | 5..=9 | 13..=59 | 64..=65 | 67..=74);
        let mandatory = matches!(kind, 7 | 13 | 53..=59 | 64 | 65 | 67 | 69..=72 | 74);
        assert_eq!(enabled(kind), supported);
        let hello = Control::Hello(Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route: ROUTE,
            split: None,
            kinds: List::new(vec![kind]).unwrap(),
        });
        assert_eq!(hello.encode_packet(ROUTE).is_ok(), supported);
        assert_eq!(
            Download::new(ROUTE, ZERO, kind, BLOCK, None, u64::MAX).is_ok(),
            supported && !mandatory,
            "{kind}: unadvertised length",
        );
        let Some(cap) = object_limit(kind) else {
            assert!(!supported);
            admits(inv(kind, 1), false);
            continue;
        };
        admits(inv(kind, 0), false);
        admits(inv(kind, cap), true);
        if let Some(over) = cap.checked_add(1) {
            admits(inv(kind, over), false);
        }
    }

    for (kind, floor, former_floor) in [(71, 61, 55), (72, 377, 239)] {
        for (length, valid) in [
            (former_floor, false),
            (floor - 1, false),
            (floor, true),
            (floor + 1, true),
        ] {
            admits(inv(kind, length), valid);
        }
    }
    for (kind, accepted) in [
        (5, &[591, 3997][..]),
        (16, &[7, 127, 132, 16_384, 16_389]),
        (31, &[112_780, 112_819, 112_914, 112_916, 129_171, 129_173]),
        (35, &[761, 10_950, 20_217_442]),
        (38, &[26, 34]),
        (41, &[291, 323]),
        (49, &[116, 148]),
    ] {
        for &length in accepted {
            for candidate in [length - 1, length, length + 1] {
                let valid = if kind == 31 {
                    matches!(candidate, 112_780 | 112_819..=112_914 | 112_916..=129_171 | 129_173..=200_143)
                } else {
                    accepted.contains(&candidate)
                };
                admits(inv(kind, candidate), valid);
            }
        }
    }
    for (kind, length, prepared, active) in [
        (31, 112_780, true, false),
        (31, 112_819, false, true),
        (70, 2647, true, true),
        (70, 2648, true, true),
        (70, 2649, false, true),
        (72, 376, false, false),
        (72, 377, false, true),
        (72, 378, false, true),
        (72, 678_771, false, true),
        (72, 678_772, true, true),
        (72, 678_773, true, true),
    ] {
        for (policy, valid) in [(Prepared, prepared), (Active, active)] {
            assert_eq!(
                inv(kind, length).check_historical_length(policy).is_ok(),
                valid
            );
        }
    }
}

fn proof_inv(kind: u8, wire: &[u8]) -> Inv {
    let mut digest = transport_hasher(kind).unwrap();
    digest.update(wire);
    Inv {
        id: digest.finalize(),
        ..inv(kind, wire.len() as u64)
    }
}

fn row(comparison: u64, position: u64, kind: u8, ordinal: u32, wide: bool) -> Vec<u8> {
    let mut wire = comparison.encode_to_vec();
    if wide {
        position.encode(&mut wire);
    } else {
        u16::try_from(position).unwrap().encode(&mut wire);
    }
    kind.encode(&mut wire);
    ordinal.encode(&mut wire);
    let checks = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        0u64.encode(&mut wire);
        VarU64(checks).encode(&mut wire);
        for _ in 0..checks {
            0u64.encode(&mut wire);
        }
    }
    if kind >= 17 {
        wire.extend([1, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    }
    wire
}

fn result(version: u16, row: &[u8]) -> Hash {
    h(
        HashContext::ExamResult,
        &[version.encode_to_vec().as_slice(), &[0; 96], row].concat(),
    )
}

fn append_dispute(wire: &mut Vec<u8>, version: u16, row: &[u8], path: &ListProof) {
    version.encode(wire);
    BLOCK.encode(wire);
    wire.extend(row);
    path.encode(wire);
}

fn page_prefix(version: u16) -> Vec<u8> {
    let mut wire = version.encode_to_vec();
    BLOCK.encode(&mut wire);
    wire.extend([0; 96]);
    wire
}

#[test]
fn proof_floors_from_authenticated_paths() {
    let empty = [6, 0, 0, 0, 0, 0, 0];
    let mut part = 1u16.encode_to_vec();
    BLOCK.encode(&mut part);
    part.push(7);
    part.extend(empty);
    ListProof::build(&[empty], 0).unwrap().encode(&mut part);
    assert_eq!(part.len(), 61);
    let header = SampleHeader {
        net: ROUTE.net,
        block: BLOCK,
        package_bytes: 7,
        part_root: merkle_root(&[empty]),
        item_count: 0,
        item_root: ZERO,
    };
    sample::verify_part(&header, query(71, 0), proof_inv(71, &part), &part).unwrap();
    assert!(sample::verify_part(&header, query(71, 1), proof_inv(71, &part), &part).is_err());

    let index = 2055;
    let row_wire = row(1, index, 25, 15, true);
    assert_eq!(row_wire.len(), 49);
    let mut leaves = vec![ZERO; 2056];
    leaves[index as usize] = result(3, &row_wire);
    let path = ListProof::build(&leaves, index).unwrap();
    assert_eq!(path.siblings().len(), 4);
    let mut active = page_prefix(2);
    0u64.encode(&mut active);
    index.encode(&mut active);
    active.push(1);
    append_dispute(&mut active, 3, &row_wire, &path);
    assert_eq!(active.len(), 377);
    let ad = proof_inv(72, &active);
    let active_query = Find {
        key: sample::SINGLE_ROW_KEY,
        ..query(72, index)
    };
    let active_header = SampleHeader {
        item_count: 2056,
        item_root: merkle_root(&leaves),
        ..header
    };
    assert_eq!(
        sample::verify_active_page(&active_header, active_query, ad, &active, None)
            .unwrap()
            .len(),
        1
    );
    active_query.check_proof_selector(Active, &active).unwrap();
    assert!(
        Find {
            index: index - 1,
            ..active_query
        }
        .check_proof_selector(Active, &active)
        .is_err()
    );
    assert!(active_query.check_historical_selector(Prepared).is_err());
    assert!(
        Inv { id: ZERO, ..ad }
            .check_historical_copy(ROUTE, ROUTE.net, Active, &active)
            .is_err()
    );

    let entries: Vec<_> = QUOTAS
        .into_iter()
        .enumerate()
        .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind as u8, ordinal)))
        .collect();
    let rows: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(pos, &(kind, ordinal))| row(1, pos as u64, kind, ordinal, false))
        .collect();
    assert_eq!(rows.iter().map(Vec::len).sum::<usize>(), 54_856);
    let leaves: Vec<_> = rows.iter().map(|row| result(2, row)).collect();
    let mut prepared = page_prefix(1);
    VarU64(rows.len() as u64).encode(&mut prepared);
    let mut siblings = 0;
    for (position, row) in rows.iter().enumerate() {
        let path = ListProof::build(&leaves, position as u64).unwrap();
        siblings += path.siblings().len();
        append_dispute(&mut prepared, 2, row, &path);
    }
    assert_eq!(siblings, 16_936);
    assert_eq!(prepared.len(), 678_772);
    let prepared_header = SampleHeader {
        item_count: 1544,
        item_root: merkle_root(&leaves),
        ..header
    };
    let ctx = ComparisonContext {
        draw: ZERO,
        before: ZERO,
        after: ZERO,
        migration: false,
        entries: &entries,
    };
    let ad = proof_inv(72, &prepared);
    sample::verify_comparison(&prepared_header, query(72, 0), ad, &prepared, &ctx).unwrap();
    assert!(
        sample::verify_comparison(&prepared_header, query(72, 1), ad, &prepared, &ctx).is_err()
    );
    for (kind, wire, policy, other) in [
        (71, &part, Prepared, Active),
        (72, &active, Active, Prepared),
        (72, &prepared, Prepared, Active),
    ] {
        let ad = proof_inv(kind, wire);
        ad.check_historical_copy(ROUTE, ROUTE.net, policy, wire)
            .unwrap();
        assert_eq!(
            ad.check_historical_copy(ROUTE, ROUTE.net, other, wire)
                .is_ok(),
            kind == 71
        );
        let mut wrong_version = wire.clone();
        wrong_version[0] = 4;
        assert!(
            proof_inv(kind, &wrong_version)
                .check_historical_copy(ROUTE, ROUTE.net, policy, &wrong_version)
                .is_err()
        );
    }

    if let Some(directory) = std::env::var_os("NACRE_PROOF_ADVERTISEMENT_VECTORS") {
        let directory = std::path::PathBuf::from(directory);
        for (name, wire) in [
            ("part.nbe", part),
            ("active.nbe", active),
            ("prepared.nbe", prepared),
        ] {
            std::fs::write(directory.join(name), wire).unwrap();
        }
    }
    println!("Verified real paths at 61, 377, and 678772 bytes");
}
