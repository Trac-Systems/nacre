use nacre_codec::{Decode, Encode, List};
use nacre_p2p::gossip::{enabled, object_limit};
use nacre_p2p::locator::PROTOCOL;
use nacre_p2p::message::{decode_core, decode_sidecar, encode_core, encode_sidecar};
use nacre_p2p::{
    Control, CoreMessage, Find, Hello, Inv, Locate, Net, Page, Point, Points, Route, SidecarMessage,
};

const Z: [u8; 32] = [0; 32];
const PEER: [u8; 32] = [7; 32];
const ROUTE: Route = Route {
    net: Net {
        network: 4,
        fork: 0,
    },
    genesis: Z,
};

fn point(index: u64) -> Point {
    Point {
        index,
        id: [index as u8; 32],
    }
}

fn hello(kinds: &[u8]) -> Hello {
    Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: ROUTE,
        split: None,
        kinds: List::new(kinds.to_vec()).unwrap(),
    }
}

fn inventory(kind: u8, length: u64) -> Inv {
    Inv {
        net: ROUTE.net,
        kind,
        id: PEER,
        length,
    }
}

fn locate() -> Locate {
    Locate {
        request: 9,
        anchors: Points::new((0..=2).rev().map(point).collect()).unwrap(),
        limit: 2,
    }
}

fn page() -> Page {
    Page {
        request: 9,
        common: Some(point(2)),
        entries: Points::new(vec![point(3), point(4)]).unwrap(),
        more: true,
    }
}

fn find(kind: u8) -> Find {
    Find {
        request: u64::MAX,
        kind,
        anchor: PEER,
        key: Z,
        index: u64::from(kind == 56),
    }
}

fn variants() -> Vec<Control> {
    let inv = inventory(70, 592);
    vec![
        Control::Hello(hello(&[0, 5, 6, 7, 8, 9, 13, 55, 56, 57, 58, 59, 67, 70])),
        Control::Locate(locate()),
        Control::Page(page()),
        Control::Inv(inv),
        Control::Feed {
            inv: inventory(19, (1 << 20) + 1),
            key: PEER,
            first: 1,
            count: 2,
        },
        Control::Find(find(70)),
        Control::Found {
            query: find(70),
            item: Some(inv),
        },
        Control::Found {
            query: find(70),
            item: None,
        },
    ]
}

#[test]
fn control_ipc_roundtrips_and_rejects_malformed_packets() {
    for packet in variants() {
        let wire = packet.encode_packet(ROUTE).unwrap();
        assert_eq!(Control::decode_packet(ROUTE, &wire).unwrap(), packet);
        let send = CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet: packet.clone(),
        };
        let receive = SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer: PEER,
            packet,
        };
        let core = encode_core(33, &send).unwrap();
        let event = encode_sidecar(0, &receive).unwrap();
        assert_eq!(decode_core(&core).unwrap().message, send);
        assert_eq!(decode_sidecar(&event).unwrap().message, receive);
        assert!(encode_core(0, &send).is_err());
        assert!(encode_sidecar(1, &receive).is_err());
        assert!(decode_core(&event).is_err());
        assert!(decode_sidecar(&core).is_err());
        for (frame, dir, tag) in [(&core, 0, 9), (&event, 1, 6)] {
            assert_eq!(frame[..4], [1, 0, dir, tag]);
            assert_eq!(frame[84..], wire);
            let rejected = |bytes: &[u8]| {
                if dir == 0 {
                    decode_core(bytes).is_err()
                } else {
                    decode_sidecar(bytes).is_err()
                }
            };
            for end in 0..frame.len() {
                assert!(rejected(&frame[..end]));
            }
            for (offset, value) in [
                (0, 2),
                (4, dir),
                (12, 0),
                (84, 2),
                (86, 4),
                (86, 5),
                (86, 99),
                (87, 3),
            ] {
                let mut bad = frame.clone();
                bad[offset] = value;
                assert!(rejected(&bad), "{tag} at {offset}");
            }
            let mut bad = frame.clone();
            bad.push(0);
            assert!(rejected(&bad));
        }
    }
}

#[test]
fn only_one_topic_and_exact_hello_context() {
    assert_eq!(PROTOCOL, "nacre-data/7");
    assert_eq!(
        hex::encode(ROUTE.topic().unwrap()),
        "a2f3e0aca982418497de377aa40d28b310074425b174df758f50b6e175bfbbec"
    );
    let local = hello(&[5, 6, 73]);
    let remote = hello(&[58, 59]);
    local.check_peer(&remote).unwrap();
    let mut split = remote.clone();
    split.route.net.fork = 1;
    assert!(split.check().is_err());
    let mut digest = Z;
    digest[0] = 1;
    split.split = Some(digest);
    split.check().unwrap();
    assert_ne!(split.route.topic().unwrap(), ROUTE.topic().unwrap());
    digest[31] ^= 1;
    let other = Hello {
        split: Some(digest),
        ..split.clone()
    };
    assert!(split.check_peer(&other).is_err());
    assert!(Control::Hello(split).encode_packet(ROUTE).is_err());
    let mut bad = remote.clone();
    bad.route.genesis = PEER;
    assert!(local.check_peer(&bad).is_err());
    bad.route.net.network = 0;
    assert!(bad.route.topic().is_err());
    assert!(Route::decode_exact(&bad.route.encode_to_vec()).is_err());
    assert!(
        Hello {
            split: Some(Z),
            ..remote
        }
        .check()
        .is_err()
    );
    for kinds in [&[59, 58][..], &[5, 5], &[58, 59, 60]] {
        assert!(hello(kinds).check().is_err());
    }
    for packet in variants().iter().take(3) {
        let mut bytes = packet.encode_packet(ROUTE).unwrap();
        assert_eq!(
            bytes[3..5],
            [
                if matches!(packet, Control::Hello(_)) {
                    7
                } else {
                    2
                },
                0
            ]
        );
        bytes[3] = 1;
        assert!(Control::decode_packet(ROUTE, &bytes).is_err());
    }
}

#[test]
fn prepared_exam_bridge_inventory_and_draw_lengths() {
    let bridge = Control::Inv(inventory(73, 100));
    let bytes = bridge.encode_packet(ROUTE).unwrap();
    assert_eq!(Control::decode_packet(ROUTE, &bytes).unwrap(), bridge);
    for length in [99, 101] {
        assert!(
            Control::Inv(inventory(73, length))
                .encode_packet(ROUTE)
                .is_err()
        );
    }
    for length in [112_780, 112_819, 112_914, 112_916, 200_143] {
        assert!(
            Control::Inv(inventory(31, length))
                .encode_packet(ROUTE)
                .is_ok()
        );
    }
    for length in [112_800, 112_915, 200_144] {
        assert!(
            Control::Inv(inventory(31, length))
                .encode_packet(ROUTE)
                .is_err()
        );
    }
}

#[test]
fn proof_inventory_requires_minimum_framing() {
    for (kind, minimum) in [(71, 61), (72, 377)] {
        for (length, valid) in [(1, false), (minimum - 1, false), (minimum, true)] {
            let inv = inventory(kind, length);
            for packet in [
                Control::Inv(inv),
                Control::Found {
                    query: find(kind),
                    item: Some(inv),
                },
                Control::Feed {
                    inv,
                    key: Z,
                    first: 0,
                    count: 1,
                },
            ] {
                assert_eq!(
                    packet.encode_packet(ROUTE).is_ok(),
                    valid,
                    "{kind} {length}"
                );
            }
        }
    }
}

#[test]
fn registry_caps_and_reserved_kinds_even_when_nested() {
    for kind in 0..=255 {
        let allowed = !matches!(kind,1..=4|10..=12|60..=63|66|75..=255);
        assert_eq!(enabled(kind), allowed);
        assert_eq!(hello(&[kind]).check().is_ok(), allowed);
        let Some(max) = object_limit(kind) else {
            assert!(!allowed);
            for packet in [
                Control::Inv(inventory(kind, 1)),
                Control::Find(find(kind)),
                Control::Found {
                    query: find(kind),
                    item: None,
                },
            ] {
                assert!(packet.encode_packet(ROUTE).is_err());
            }
            continue;
        };
        let lengths = [(0, false), (max, true)]
            .into_iter()
            .chain(max.checked_add(1).map(|over| (over, false)));
        for (length, ok) in lengths {
            let inv = inventory(kind, length);
            assert_eq!(Control::Inv(inv).encode_packet(ROUTE).is_ok(), ok);
            assert_eq!(Inv::decode_exact(&inv.encode_to_vec()).is_ok(), ok);
        }
    }
    for (packet, offset) in [
        (Control::Hello(hello(&[58])), 47),
        (Control::Inv(inventory(5, 591)), 13),
        (
            Control::Feed {
                inv: inventory(5, 591),
                key: Z,
                first: 0,
                count: 1,
            },
            15,
        ),
        (Control::Find(find(70)), 13),
        (
            Control::Found {
                query: find(70),
                item: Some(inventory(70, 1)),
            },
            97,
        ),
    ] {
        let mut raw = packet.encode_packet(ROUTE).unwrap();
        raw[offset] = 60;
        assert!(Control::decode_packet(ROUTE, &raw).is_err(), "{packet:?}");
    }
}

#[test]
fn first_shared_anchor_and_resume_are_only_fetch_hints() {
    let history = |height| (height <= 5).then(|| point(height).id);
    let mut query = locate();
    query.anchors = Points::new(vec![
        point(9),
        Point {
            id: PEER,
            ..point(4)
        },
        point(2),
        point(0),
    ])
    .unwrap();
    let reply = query.reply(ROUTE, history).unwrap();
    assert_eq!(reply, page());
    assert_eq!(reply.check_for(ROUTE, &query).unwrap(), Some(point(4)));
    let next = Locate::from_history(10, 4, 128, history).unwrap();
    let last = next.reply(ROUTE, history).unwrap();
    assert_eq!(last.entries.as_slice(), &[point(5)]);
    assert!(!last.more);
    assert_eq!(last.check_for(ROUTE, &next).unwrap(), None);
    let missing = query.reply(ROUTE, |_| None).unwrap();
    assert_eq!(missing.common, None);
    assert!(missing.entries.as_slice().is_empty() && !missing.more);
    let deepest = Locate::from_history(0, u64::MAX, 1, |i| Some(point(i).id)).unwrap();
    assert_eq!(deepest.anchors.as_slice().last(), Some(&point(0)));
    assert!(deepest.anchors.as_slice().len() <= 128);
    assert!(Locate::from_history(1, 1, 1, |_| None).is_err());
    assert!(
        query
            .reply(ROUTE, history)
            .unwrap()
            .check_for(
                ROUTE,
                &Locate {
                    limit: 1,
                    ..query.clone()
                }
            )
            .is_err()
    );
    assert!(
        page()
            .check_for(
                ROUTE,
                &Locate {
                    request: 10,
                    ..query
                }
            )
            .is_err()
    );
    assert!(page().check_for(ROUTE, &next).is_err());
}

#[test]
fn page_and_anchor_bounds_progress_genesis_and_overflow() {
    for size in [0, 1, 128, 129] {
        let points: Vec<_> = (0..size).rev().map(point).collect();
        if size == 129 {
            assert!(Points::new(points).is_err());
            continue;
        }
        let query = Locate {
            anchors: Points::new(points).unwrap(),
            ..locate()
        };
        assert_eq!(
            Control::Locate(query).encode_packet(ROUTE).is_ok(),
            size != 0
        );
        let reply = Page {
            entries: Points::new((3..3 + size).map(point).collect()).unwrap(),
            more: false,
            ..page()
        };
        assert!(Control::Page(reply).encode_packet(ROUTE).is_ok());
    }
    for limit in [0, 1, 128, 129] {
        assert_eq!(
            Control::Locate(Locate { limit, ..locate() })
                .encode_packet(ROUTE)
                .is_ok(),
            matches!(limit, 1 | 128)
        );
    }
    for anchors in [
        vec![point(1), point(1)],
        vec![point(0), point(1)],
        vec![Point { index: 0, id: PEER }],
    ] {
        assert!(
            Control::Locate(Locate {
                anchors: Points::new(anchors).unwrap(),
                ..locate()
            })
            .encode_packet(ROUTE)
            .is_err()
        );
    }
    for bad in [
        Page {
            common: None,
            ..page()
        },
        Page {
            common: Some(point(1)),
            ..page()
        },
        Page {
            entries: Points::new(vec![]).unwrap(),
            ..page()
        },
        Page {
            common: Some(point(u64::MAX)),
            entries: Points::new(vec![point(0)]).unwrap(),
            ..page()
        },
        Page {
            common: Some(point(u64::MAX - 1)),
            entries: Points::new(vec![point(u64::MAX)]).unwrap(),
            ..page()
        },
        Page {
            common: Some(Point { index: 0, id: PEER }),
            entries: Points::new(vec![point(1)]).unwrap(),
            ..page()
        },
    ] {
        assert!(Control::Page(bad).encode_packet(ROUTE).is_err());
    }
    let mut query = locate().encode_to_vec();
    query.splice(10..11, [0x81, 1]);
    assert!(Locate::decode_exact(&query).is_err());
    let mut raw = page().encode_to_vec();
    raw[51] = 129;
    raw[52] = 1;
    assert!(Page::decode_exact(&raw).is_err());
}

#[test]
fn find_and_feed_selectors() {
    for kind in 0..=70 {
        let valid = matches!(
            kind,
            7 | 13 | 15 | 50 | 51 | 53..=58 | 64 | 65 | 67 | 69 | 70
        );
        let selector = find(kind);
        assert_eq!(Control::Find(selector).encode_packet(ROUTE).is_ok(), valid);
        let wrong_key = Find {
            key: PEER,
            ..selector
        };
        assert_eq!(
            Control::Find(wrong_key).encode_packet(ROUTE).is_ok(),
            valid && !matches!(kind, 7 | 50 | 51 | 69 | 70)
        );
        let high = Find {
            index: u64::MAX,
            ..selector
        };
        assert_eq!(
            Control::Find(high).encode_packet(ROUTE).is_ok(),
            matches!(kind, 51 | 69 | 70)
        );
    }
    for (kind, index, valid) in [
        (56, 0, false),
        (56, 128, true),
        (56, 129, false),
        (70, 24703, true),
        (70, 24704, true),
    ] {
        assert_eq!(
            Control::Find(Find {
                index,
                ..find(kind)
            })
            .encode_packet(ROUTE)
            .is_ok(),
            valid
        );
    }
    let mut wrong = inventory(70, 10);
    wrong.net.fork = 1;
    for item in [wrong, inventory(13, 10), inventory(70, 131_169)] {
        assert!(
            Control::Found {
                query: find(70),
                item: Some(item)
            }
            .encode_packet(ROUTE)
            .is_err()
        );
    }
    for (first, count, ok) in [
        (0, 0, false),
        (1, 1, false),
        (u64::MAX - 1, 2, true),
        (u64::MAX, 2, false),
        (0, 3, false),
    ] {
        let packet = Control::Feed {
            inv: inventory(6, 1048577),
            key: PEER,
            first,
            count,
        };
        assert_eq!(packet.encode_packet(ROUTE).is_ok(), ok);
    }
}

/// Spec 16: a founding domain negotiates only `nacre-data/8` with Hello 8
/// first in the same packet envelope. Older Hellos, the bridge kind and
/// mixed first parts are refused before use. Earlier networks keep data/7.
#[test]
fn founding_domain_negotiates_only_data_8() {
    use nacre_p2p::message::founding;
    use nacre_p2p::{Data, DataProtocol, Exchange, Get, Part};
    use std::time::Instant;

    let kinds = [5, 6, 20, 70, 71, 72];
    let local = founding::hello(ROUTE.net, ROUTE.genesis, kinds.to_vec()).unwrap();
    assert_eq!(local.protocol, DataProtocol::Founding);
    assert_eq!(DataProtocol::Founding.name(), "nacre-data/8");
    assert_eq!(DataProtocol::Origin.name(), PROTOCOL);
    let origin = Hello {
        protocol: DataProtocol::Origin,
        ..local.clone()
    };
    // The envelope, tag and fields are shared. Only the Hello version differs.
    let wire = Control::Hello(local.clone()).encode_packet(ROUTE).unwrap();
    let older = Control::Hello(origin.clone()).encode_packet(ROUTE).unwrap();
    assert_eq!(wire[..5], [1, 0, 0, 8, 0]);
    assert_eq!(older[..5], [1, 0, 0, 7, 0]);
    assert_eq!(wire[5..], older[5..]);
    assert_eq!(
        Control::decode_packet(ROUTE, &wire).unwrap(),
        Control::Hello(local.clone())
    );
    assert_eq!(Hello::decode_exact(&local.encode_to_vec()).unwrap(), local);
    let mut nine = local.encode_to_vec();
    nine[0] = 9;
    assert!(Hello::decode_exact(&nine).is_err());
    // Mixed versions never pair, in either direction.
    assert!(local.check_peer(&origin).is_err());
    assert!(origin.check_peer(&local).is_err());
    assert_eq!(
        local
            .negotiate("nacre-data/8", &local.encode_to_vec())
            .unwrap(),
        local
    );
    assert!(local.negotiate(PROTOCOL, &local.encode_to_vec()).is_err());
    assert!(
        local
            .negotiate("nacre-data/8", &origin.encode_to_vec())
            .is_err()
    );
    assert!(
        origin
            .negotiate("nacre-data/8", &local.encode_to_vec())
            .is_err()
    );
    assert!(origin.negotiate(PROTOCOL, &origin.encode_to_vec()).is_ok());
    // The bridge kind is disabled only on the founding domain.
    let bridge = Hello {
        kinds: List::new(vec![5, 73]).unwrap(),
        ..local.clone()
    };
    assert!(bridge.check().is_err());
    assert!(Control::Hello(bridge.clone()).encode_packet(ROUTE).is_err());
    let mut bridge_wire = Control::Hello(Hello {
        protocol: DataProtocol::Origin,
        ..bridge
    })
    .encode_packet(ROUTE)
    .unwrap();
    bridge_wire[3] = 8;
    assert!(Control::decode_packet(ROUTE, &bridge_wire).is_err());
    for kind in 0..=255 {
        assert_eq!(
            DataProtocol::Founding.enabled(kind),
            enabled(kind) && kind != 73,
            "{kind}"
        );
        assert_eq!(DataProtocol::Origin.enabled(kind), enabled(kind), "{kind}");
    }
    let bridge_inv = Control::Inv(inventory(73, 100));
    assert!(bridge_inv.check_protocol(DataProtocol::Founding).is_err());
    bridge_inv.check_protocol(DataProtocol::Origin).unwrap();
    Control::Inv(inventory(6, 100))
        .check_protocol(DataProtocol::Founding)
        .unwrap();

    // The founding exchange refuses Hello 7, a bridge inventory and an older
    // first part, and keeps the same selectors on an origin exchange.
    let now = Instant::now();
    let mut exchange = Exchange::new(local.clone()).unwrap();
    assert!(
        exchange
            .receive(&Control::Hello(origin.clone()), now)
            .is_err()
    );
    exchange
        .receive(&Control::Hello(local.clone()), now)
        .unwrap();
    assert!(exchange.receive(&bridge_inv, now).is_err());
    assert!(exchange.send(&bridge_inv, now).is_err());
    let header = |version: u16| {
        let mut bytes = vec![0; 574];
        bytes[..2].copy_from_slice(&version.to_le_bytes());
        bytes.push(0);
        bytes.extend([0; 16]);
        bytes
    };
    let data = |request: u64, bytes: Vec<u8>| {
        let get = Get {
            request,
            kind: 5,
            id: [request as u8; 32],
            offset: 0,
            length: bytes.len() as u32,
        };
        (
            get,
            Data {
                get,
                total: bytes.len() as u64,
                content: Some(Part::new(bytes).unwrap()),
            },
        )
    };
    let (get, eight) = data(1, header(8));
    exchange.send_get(get, now).unwrap();
    exchange.receive_data(&eight, now).unwrap();
    let (get, seven) = data(2, header(7));
    exchange.send_get(get, now).unwrap();
    assert!(exchange.receive_data(&seven, now).is_err());
    assert!(exchange.check_first_part(&seven).is_err());
    // The refused part consumed its request: a late copy is not used.
    assert!(exchange.receive_data(&eight_for(2, &eight), now).is_err());
    let mut earlier = Exchange::new(origin.clone()).unwrap();
    earlier
        .receive(&Control::Hello(origin.clone()), now)
        .unwrap();
    let (get, seven) = data(3, header(7));
    earlier.send_get(get, now).unwrap();
    earlier.receive_data(&seven, now).unwrap();

    // A larger body checks its leading selector on the first part.
    let body = |version: u16| {
        let mut bytes = vec![0; 1_048_576];
        bytes[..2].copy_from_slice(&version.to_le_bytes());
        bytes
    };
    DataProtocol::Founding
        .check_first_part(6, 3 << 20, &body(8))
        .unwrap();
    assert!(
        DataProtocol::Founding
            .check_first_part(6, 3 << 20, &body(7))
            .is_err()
    );
    DataProtocol::Origin
        .check_first_part(6, 3 << 20, &body(7))
        .unwrap();
    // A founding header split across parts is refused.
    assert!(
        DataProtocol::Founding
            .check_first_part(5, 5000, &header(8))
            .is_err()
    );
    // Edit payloads carry no selector of their own.
    DataProtocol::Founding
        .check_first_part(20, 3 << 20, &body(7))
        .unwrap();
}

fn eight_for(request: u64, data: &nacre_p2p::Data) -> nacre_p2p::Data {
    let mut copy = data.clone();
    copy.get.request = request;
    copy.get.id = [request as u8; 32];
    copy
}
