use std::io::Cursor;
use std::time::{Duration, Instant};

use nacre_codec::{Decode, Encode, Hash, List};
use nacre_p2p::framing::{read_frame, write_frame};
use nacre_p2p::message::{decode_core, decode_sidecar, encode_core, encode_sidecar};
use nacre_p2p::transfer::PART_BYTES;
use nacre_p2p::{
    Control, CoreMessage, Data, DisputedHistory, Download, Exchange, Find, Get, Hello, Inv, Packet,
    Part, PeerHints, Route, SidecarMessage,
};
use serde_json::Value;

const PEER: Hash = [7; 32];
const ALTERNATE: Hash = [8; 32];

fn unframe(body: &[u8]) -> Vec<u8> {
    let mut pipe = Vec::new();
    write_frame(&mut pipe, body).unwrap();
    read_frame(&mut Cursor::new(pipe)).unwrap()
}

fn transfer(
    route: Route,
    peer: Hash,
    client: &mut Exchange,
    server: &mut Exchange,
    get: Get,
    source: Option<&[u8]>,
    now: Instant,
) -> SidecarMessage {
    let command = CoreMessage::Fetch {
        route,
        get,
        peers_hint: PeerHints::new(vec![peer]).unwrap(),
    };
    let frame = unframe(&encode_core(get.request, &command).unwrap());
    assert_eq!(decode_core(&frame).unwrap().message, command);
    client.send_get(get, now).unwrap();
    let wire = Packet::Get(get).encode(route).unwrap();
    let Packet::Get(remote) = Packet::decode(route, &wire).unwrap() else {
        panic!("Get")
    };
    server.receive_get(remote, now).unwrap();

    let handle = get.request + 100;
    let request = SidecarMessage::ServeRequest {
        handle,
        route,
        peer,
        get: remote,
    };
    let frame = unframe(&encode_sidecar(handle, &request).unwrap());
    assert_eq!(decode_sidecar(&frame).unwrap().message, request);
    let total = source.map_or(0, |bytes| bytes.len() as u64);
    let content = source.map(|bytes| {
        let start = remote.offset as usize;
        let end = (start + PART_BYTES).min(bytes.len());
        Part::new(bytes[start..end].to_vec()).unwrap()
    });
    let data = Data {
        get: remote,
        total,
        content,
    };
    let command = CoreMessage::Serve {
        route,
        peer,
        data: data.clone(),
    };
    let frame = unframe(&encode_core(handle, &command).unwrap());
    assert_eq!(decode_core(&frame).unwrap().message, command);
    server.send_data(&data, now).unwrap();

    let wire = Packet::Data(data).encode(route).unwrap();
    let Packet::Data(data) = Packet::decode(route, &wire).unwrap() else {
        panic!("Data")
    };
    client.receive_data(&data, now).unwrap();
    let reply = SidecarMessage::FetchResult { route, peer, data };
    let frame = unframe(&encode_sidecar(get.request, &reply).unwrap());
    decode_sidecar(&frame).unwrap().message
}

fn pair(hello: &Hello, now: Instant) -> (Exchange, Exchange) {
    let mut a = Exchange::new(hello.clone()).unwrap();
    let mut b = Exchange::new(hello.clone()).unwrap();
    let packet = Control::Hello(hello.clone());
    let wire = packet.encode_packet(hello.route).unwrap();
    let remote = Control::decode_packet(hello.route, &wire).unwrap();
    a.receive(&remote, now).unwrap();
    b.receive(&remote, now).unwrap();
    (a, b)
}

fn route_hello(route: Route) -> Hello {
    Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route,
        split: None,
        kinds: List::new(vec![5, 6, 70]).unwrap(),
    }
}

fn digest(value: &Value) -> Hash {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn rejected_sibling_over_frames_is_pending_until_complete_in_every_order() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../sidecar/test/fixtures/recovery-d21.json"
    ))
    .unwrap();
    assert_eq!(fixture["height"], 18);
    assert_eq!(fixture["verdict"], "invalid block");
    let decode = |key: &str| hex::decode(fixture[key]["nbe"].as_str().unwrap()).unwrap();
    let bytes = ["header", "body", "claim"].map(decode);
    let committed_result = decode("result");
    let honest = decode("checked_result");
    assert_eq!(committed_result[..98], honest[..98]);
    let ids = ["header", "body", "claim"].map(|key| digest(&fixture[key]["id"]));
    let mut transport = vec![1, 0, 70];
    transport.extend_from_slice(&bytes[2]);
    assert_eq!(
        ids[2],
        nacre_codec::h(nacre_codec::HashContext::TransportObject, &transport)
    );
    let path_offset = 34 + committed_result.len() - 98;
    assert_eq!(&bytes[2][34..path_offset], &committed_result[98..]);
    let path = nacre_codec::ListProof::decode_exact(&bytes[2][path_offset..]).unwrap();
    let item_root = digest(&fixture["item_root"]);
    let leaf = digest(&fixture["result"]["id"]);
    assert_eq!(path.index(), fixture["leaf_index"].as_u64().unwrap());
    assert_eq!(path.count(), fixture["item_count"].as_u64().unwrap());
    assert_eq!(bytes[0][..2], 6u16.to_le_bytes());
    assert_eq!(bytes[1][..2], 6u16.to_le_bytes());
    assert_eq!(bytes[2][..2], 2u16.to_le_bytes());
    let route = Route::decode_exact(&bytes[0][2..42]).unwrap();
    let hello = route_hello(route);
    let now = Instant::now();
    let evidence_inv = Inv {
        net: route.net,
        kind: 70,
        id: ids[2],
        length: bytes[2].len() as u64,
    };
    let query = Find {
        request: 1,
        kind: 70,
        anchor: ids[0],
        key: [0; 32],
        index: fixture["leaf_index"].as_u64().unwrap(),
    };

    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let (mut client, mut server) = pair(&hello, now);
        let packet = Control::Find(query);
        client.send(&packet, now).unwrap();
        let command = CoreMessage::SendControl {
            route,
            peer: PEER,
            packet,
        };
        let frame = unframe(&encode_core(10, &command).unwrap());
        let CoreMessage::SendControl { packet, .. } = decode_core(&frame).unwrap().message else {
            panic!("control")
        };
        server.receive(&packet, now).unwrap();
        let packet = Control::Found {
            query,
            item: Some(evidence_inv),
        };
        server.send(&packet, now).unwrap();
        let found = SidecarMessage::ReceiveControl {
            route,
            peer: PEER,
            packet,
        };
        let frame = unframe(&encode_sidecar(0, &found).unwrap());
        let SidecarMessage::ReceiveControl { packet, .. } = decode_sidecar(&frame).unwrap().message
        else {
            panic!("control")
        };
        client.receive(&packet, now).unwrap();

        let mut history = DisputedHistory::new(route, ids[0]).unwrap();
        history.expect_body(ids[1]).unwrap();
        history.expect_evidence(evidence_inv).unwrap();
        let open = |i: usize, peer| {
            Download::new(
                route,
                peer,
                [5, 6, 70][i],
                ids[i],
                (i == 2).then_some(evidence_inv.length),
                1 << 20,
            )
            .unwrap()
        };
        for (index, previous, expected) in [(0, 2u16, 6u16), (1, 2, 6), (2, 1, 2)] {
            let mut stale = bytes[index].clone();
            stale[..2].copy_from_slice(&previous.to_le_bytes());
            let mut copy = open(index, PEER);
            let get = copy.get(100 + index as u64, 0).unwrap();
            let reply = transfer(
                route,
                PEER,
                &mut client,
                &mut server,
                get,
                Some(&stale),
                now,
            );
            copy.accept(get, reply).unwrap();
            assert_eq!(
                history.stage(copy),
                Err(nacre_codec::Error::UnsupportedVersion {
                    expected,
                    actual: previous
                }),
            );
        }
        let mut wrong = bytes[1].clone();
        *wrong.last_mut().unwrap() ^= 1;
        let mut copy = open(1, PEER);
        let get = copy.get(11, 0).unwrap();
        copy.accept(
            get,
            transfer(
                route,
                PEER,
                &mut client,
                &mut server,
                get,
                Some(&wrong),
                now,
            ),
        )
        .unwrap();
        assert!(history.stage(copy).is_err());

        let mut old = None;
        for (step, i) in order.into_iter().enumerate() {
            assert_eq!(
                history.resolve::<(), ()>(|_, _, _| panic!("partial work")),
                Ok(None)
            );
            if let Some(get) = old {
                (client, server) = pair(&hello, now);
                assert!(
                    client
                        .receive_data(
                            &Data {
                                get,
                                total: 0,
                                content: None
                            },
                            now
                        )
                        .is_err()
                );
            }
            let mut copy = open(i, ALTERNATE);
            let get = copy.get(20 + step as u64, 0).unwrap();
            let reply = transfer(
                route,
                ALTERNATE,
                &mut client,
                &mut server,
                get,
                Some(&bytes[i]),
                now,
            );
            copy.accept(get, reply).unwrap();
            assert!(history.stage(copy).unwrap());
            if i == 0 {
                assert_eq!(history.header(), Some(bytes[0].as_slice()));
            }
            old = Some(get);
        }

        // Even complete transport bytes can be pending at the owning node.
        assert_eq!(history.resolve::<(), ()>(|_, _, _| Ok(None)), Ok(None));
        assert_eq!(
            history.resolve::<(), _>(|_, _, _| Err("missing work ancestry")),
            Err("missing work ancestry")
        );
        assert_eq!(
            history.resolve(|header, body, proof| {
                assert_eq!([header, body, proof], bytes.each_ref().map(Vec::as_slice));
                assert!(path.verify(&leaf, &item_root, path.index(), path.count(), path.count()));
                Ok::<_, ()>((committed_result[98..] != honest[98..]).then_some("item-mismatch"))
            }),
            Ok(Some("item-mismatch"))
        );
    }
}

#[test]
fn multipart_resume_after_cancel_and_absence_preserves_staged_prefix_or_suffix() {
    let hello = route_hello(Route {
        net: nacre_p2p::Net {
            network: 1,
            fork: 0,
        },
        genesis: [9; 32],
    });
    let route = hello.route;
    let bytes = vec![2; PART_BYTES + 13];
    let length = bytes.len() as u64;
    let now = Instant::now();
    let (mut client, mut server) = pair(&hello, now);
    let mut copy = Download::new(route, PEER, 6, [4; 32], Some(length), length).unwrap();
    let tail = copy.get(2, PART_BYTES as u64).unwrap();
    copy.accept(
        tail,
        transfer(
            route,
            PEER,
            &mut client,
            &mut server,
            tail,
            Some(&bytes),
            now,
        ),
    )
    .unwrap();
    let first = copy.get(3, 0).unwrap();
    client.send_get(first, now).unwrap();
    client.cancel(first.request);
    let absent = Data {
        get: first,
        total: 0,
        content: None,
    };
    assert!(client.receive_data(&absent, now).is_err());

    (client, server) = pair(&hello, now);
    let first = copy.get(4, 0).unwrap();
    copy.accept(
        first,
        transfer(route, PEER, &mut client, &mut server, first, None, now),
    )
    .unwrap();
    assert_eq!(copy.missing(), Some(0));
    let first = copy.get(5, 0).unwrap();
    copy.accept(
        first,
        transfer(
            route,
            PEER,
            &mut client,
            &mut server,
            first,
            Some(&bytes),
            now,
        ),
    )
    .unwrap();
    assert_eq!(copy.missing(), None);
    assert_eq!(copy.finish().unwrap(), Some(bytes));
}

#[test]
fn exchange_keeps_query_directions_separate_and_rejects_stale_or_oversize_packets() {
    let hello = route_hello(Route {
        net: nacre_p2p::Net {
            network: 1,
            fork: 0,
        },
        genesis: [9; 32],
    });
    let route = hello.route;
    let now = Instant::now();
    let mut unopened = Exchange::new(hello.clone()).unwrap();
    let query = Find {
        request: 1,
        kind: 70,
        anchor: [6; 32],
        key: [0; 32],
        index: 0,
    };
    assert!(unopened.receive(&Control::Find(query), now).is_err());
    let (mut client, mut server) = pair(&hello, now);
    client.send(&Control::Find(query), now).unwrap();
    server.receive(&Control::Find(query), now).unwrap();
    let mirror = Find { index: 1, ..query };
    client.receive(&Control::Find(mirror), now).unwrap();
    assert!(
        client
            .receive(
                &Control::Found {
                    query: mirror,
                    item: None
                },
                now
            )
            .is_err()
    );
    let found = Control::Found { query, item: None };
    assert!(
        client
            .receive(&found, now + Duration::from_secs(20))
            .is_err()
    );

    let full = Get {
        request: 2,
        kind: 6,
        id: [4; 32],
        offset: 0,
        length: PART_BYTES as u32,
    };
    let mut wire = Packet::Data(Data {
        get: full,
        total: PART_BYTES as u64,
        content: Some(Part::new(vec![0; PART_BYTES]).unwrap()),
    })
    .encode(route)
    .unwrap();
    assert_eq!(wire.len(), PART_BYTES + 70);
    assert!(Packet::decode(route, &wire).is_ok());
    wire.push(0);
    assert!(Packet::decode(route, &wire).is_err());
    let mut get = full.encode_to_vec();
    for kind in [1, 2, 3, 4, 10, 11, 12, 60, 61, 62, 63, 66, 74] {
        get[10] = kind;
        let wire = [&[1, 0, 4], get.as_slice()].concat();
        assert!(Packet::decode(route, &wire).is_err());
    }
}

#[cfg(any(unix, windows))]
fn private_staging_directory() -> std::path::PathBuf {
    let mut name = [0; 16];
    getrandom::fill(&mut name).unwrap();
    let label = format!("nacre-staging-{}", hex::encode(name));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let path = std::env::temp_dir().join(label);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        let root = std::path::PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"),
        );
        Directory::open(&root)
            .unwrap()
            .create_private_child(&Name::text(&label).unwrap())
            .unwrap();
        root.join(label)
    }
}

#[cfg(any(unix, windows))]
#[test]
fn durable_ranges_release_pending_work_and_resume_only_verified_offsets() {
    use std::fs;
    use std::io::{ErrorKind, Read};
    use std::sync::Arc;

    use nacre_codec::{HashContext, h};
    use nacre_p2p::{Net, StagedDownload, StagingQuota};

    let dir = private_staging_directory();
    let quota = Arc::new(StagingQuota::new(dir.clone(), PART_BYTES as u64 + 1).unwrap());
    let route = Route {
        net: Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };
    let bytes = vec![3; PART_BYTES + 1];
    let id = h(HashContext::BlockBody, &bytes);
    let total = bytes.len() as u64;
    let open = |length| StagedDownload::new(Arc::clone(&quota), route, PEER, 6, id, length, total);
    let mut staged = open(None).unwrap();
    assert_eq!(quota.reserved(), 0);

    let data = |get: Get, peer, content| SidecarMessage::FetchResult {
        route,
        peer,
        data: Data {
            get,
            total,
            content: Some(Part::new(content).unwrap()),
        },
    };
    let first = staged.get(11, 0).unwrap();
    staged
        .accept(
            first,
            data(first, PEER, bytes[..PART_BYTES].to_vec()),
            |_, _, _| Ok(true),
        )
        .unwrap();
    assert_eq!(staged.missing(), Some(PART_BYTES as u64));
    staged
        .accept(
            first,
            data(first, PEER, bytes[..PART_BYTES].to_vec()),
            |_, _, _| Ok(false),
        )
        .unwrap();
    assert_eq!(staged.missing(), Some(PART_BYTES as u64));
    assert_eq!(quota.reserved(), total);
    assert_eq!(
        open(Some(total)).err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
    let tail = staged.get(12, PART_BYTES as u64).unwrap();
    staged
        .accept(tail, data(tail, PEER, vec![8]), |_, _, _| Ok(false))
        .unwrap();
    assert_eq!(staged.missing(), None);
    assert!(
        staged
            .accept(tail, data(tail, PEER, vec![3]), |_, _, _| Ok(true))
            .is_err()
    );

    staged.restart_from(ALTERNATE).unwrap();
    assert_eq!(staged.missing(), Some(PART_BYTES as u64));
    assert_eq!(quota.reserved(), total);
    let retry = staged.get(21, PART_BYTES as u64).unwrap();
    assert!(
        staged
            .accept(retry, data(tail, PEER, vec![3]), |_, _, _| Ok(true))
            .is_err()
    );
    staged
        .accept(retry, data(retry, ALTERNATE, vec![3]), |_, _, _| Ok(true))
        .unwrap();
    assert_eq!(staged.missing(), None);

    let installed = dir.join("body");
    staged
        .install(&installed, |input: &mut dyn Read| {
            let mut bytes = Vec::new();
            input.read_to_end(&mut bytes)?;
            Ok(h(HashContext::BlockBody, &bytes))
        })
        .unwrap();
    assert_eq!(fs::read(installed).unwrap(), bytes);
    assert_eq!(quota.reserved(), 0);
    drop(quota);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn install_refuses_a_staging_file_longer_than_the_object() {
    use std::fs;
    use std::io::{ErrorKind, Write};
    use std::sync::Arc;

    use nacre_codec::{HashContext, h};
    use nacre_p2p::{Net, StagedDownload, StagingQuota};

    let dir = private_staging_directory();
    let quota = Arc::new(StagingQuota::new(dir.clone(), 64).unwrap());
    let lock = dir.join(".nacre-staging.lock");
    let lock_bytes = fs::read(&lock).unwrap();
    let route = Route {
        net: Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };
    let bytes = vec![5; 17];
    let id = h(HashContext::BlockBody, &bytes);
    let total = bytes.len() as u64;
    let mut staged =
        StagedDownload::new(Arc::clone(&quota), route, PEER, 6, id, Some(total), total).unwrap();
    let get = staged.get(31, 0).unwrap();
    staged
        .accept(
            get,
            SidecarMessage::FetchResult {
                route,
                peer: PEER,
                data: Data {
                    get,
                    total,
                    content: Some(Part::new(bytes.clone()).unwrap()),
                },
            },
            |_, _, _| Ok(true),
        )
        .unwrap();
    assert_eq!(staged.missing(), None);

    let mut stages = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            let name = entry.file_name();
            name.as_encoded_bytes()
                .strip_prefix(b".nacre-stage-")
                .is_some_and(|id| id.len() == 32 && id.iter().all(u8::is_ascii_hexdigit))
        });
    let stage = stages.next().expect("active staging file");
    assert!(stages.next().is_none());
    drop(stages);
    assert!(stage.file_type().unwrap().is_file());
    let stage = stage.path();
    assert_eq!(fs::read(&stage).unwrap(), bytes);

    // Append one byte outside every accepted range.
    fs::OpenOptions::new()
        .append(true)
        .open(&stage)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert_eq!(fs::metadata(&stage).unwrap().len(), total + 1);

    let installed = dir.join("body");
    let error = staged
        .install(&installed, |_| {
            panic!("overlong stage reached owner validation")
        })
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(!installed.exists());
    assert!(!stage.exists());
    assert_eq!(quota.reserved(), 0);
    assert_eq!(fs::read(lock).unwrap(), lock_bytes);
    drop(quota);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn historical_body_accepts_a_skipped_registration() {
    let bytes = include_bytes!("../../../sidecar/test/fixtures/skipped-registration.body");
    let route = Route {
        net: nacre_p2p::Net::decode_exact(&bytes[5..13]).unwrap(),
        genesis: [9; 32],
    };
    let id = nacre_codec::h(nacre_codec::HashContext::BlockBody, bytes);
    let total = bytes.len() as u64;
    let mut history = DisputedHistory::new(route, [4; 32]).unwrap();
    history.expect_body(id).unwrap();

    let mut copy = Download::new(route, PEER, 6, id, Some(total), total).unwrap();
    let get = copy.get(1, 0).unwrap();
    let data = Data {
        get,
        total,
        content: Some(Part::new(bytes.to_vec()).unwrap()),
    };
    copy.accept(
        get,
        SidecarMessage::FetchResult {
            route,
            peer: PEER,
            data,
        },
    )
    .unwrap();
    assert_eq!(history.stage(copy), Ok(true));
}

#[test]
fn dispute_inline_and_bulk_boundaries() {
    use nacre_codec::{
        ListProof,
        exam::{SafetyDispute, SafetyItem, ScoreRow},
    };
    use nacre_p2p::{
        Channel, Net, Payload,
        gossip::{WireProfile, gossip_id, transport_hasher},
    };

    let route = Route {
        net: Net {
            network: 3,
            fork: 0,
        },
        genesis: [9; 32],
    };
    let block = [4; 32];
    let channel = Channel::new("nacre/3/0/disputes".into()).unwrap();
    let now = Instant::now();
    for (history_ids, size, inline) in [(62, 2646, true), (63, 2650, false), (64, 2654, false)] {
        let score = ScoreRow {
            value: 0,
            checks: List::new(vec![]).unwrap(),
        };
        let wire = SafetyDispute {
            block,
            item: SafetyItem {
                comparison: 1,
                position: 1550,
                kind: 26,
                ordinal: 6,
                scores: [score.clone(), score],
                histories: Some([
                    List::new(vec![1; 64]).unwrap(),
                    List::new(vec![2; history_ids]).unwrap(),
                ]),
            },
            path: ListProof::new(0, u64::MAX, vec![[0; 32]; 64]).unwrap(),
        }
        .encode_to_vec();
        assert_eq!(wire.len(), size);
        let mut hasher = transport_hasher(70).unwrap();
        hasher.update(&wire);
        let inv = Inv {
            net: route.net,
            kind: 70,
            id: hasher.finalize(),
            length: size as u64,
        };
        inv.check_historical_length(WireProfile::Safety).unwrap();
        inv.check_historical_copy(route, route.net, WireProfile::Safety, &wire)
            .unwrap();
        if !inline {
            inv.check_bulk_dispute_copy(route, &wire).unwrap();
        }
        assert!(
            inv.check_historical_copy(route, route.net, WireProfile::Active, &wire)
                .is_err()
        );
        assert!(
            Inv {
                length: 2655,
                ..inv
            }
            .check_historical_length(WireProfile::Safety)
            .is_err()
        );
        let (mut client, mut server) = pair(&route_hello(route), now);
        let mut copy =
            Download::new(route, PEER, 70, inv.id, Some(inv.length), inv.length).unwrap();
        let get = copy.get(1, 0).unwrap();
        let reply = transfer(route, PEER, &mut client, &mut server, get, Some(&wire), now);
        copy.accept(get, reply).unwrap();
        let mut recovery = DisputedHistory::new(route, block).unwrap();
        recovery.expect_evidence(inv).unwrap();
        assert_eq!(recovery.stage(copy), Ok(true));

        assert_eq!(gossip_id(route.net, 70, &wire), Ok(inv.id));
        let payload = Payload::announce(&channel, inv, Some(&wire), 4096).unwrap();
        assert_eq!(
            Payload::new(payload.into_inner()).unwrap().inline(),
            inline.then_some(wire.as_slice())
        );
    }
}
