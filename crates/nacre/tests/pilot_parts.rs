#[path = "../src/proofs/parts.rs"]
mod parts;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{path::Path, time::Instant};

use nacre_codec::{
    Decode, Encode, Hash, HashContext, List, ListProof, Reader, VarU64, h, merkle_root,
};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_order::{
    BlockHeader,
    node::{BlockInput, Coordinator, Failure, ReadPin, Select},
};
use nacre_p2p::{
    Channel, Control, Data, Download, Exchange, Find, Get, Hello, Inv, Net, Packet, Route,
    SidecarMessage,
    gossip::{object_limit, possible_length, transport_hasher},
    sample::{SampleHeader, verify_part},
    transfer::PART_BYTES as P,
};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::{
    ParameterTable,
    trials::{RevealCore, TrainingContext},
};
use parts::{Allowance, KIND, Reservations};
use scratch::Scratch;

const PEER: Hash = [73; 32];

fn allowance() -> Allowance {
    Allowance {
        read: u64::MAX,
        hash: u128::MAX,
        buffer: usize::MAX,
        scratch: u64::MAX,
        transport: u64::MAX,
    }
}

fn query(anchor: Hash, index: u64) -> Find {
    Find {
        request: 17,
        kind: KIND,
        anchor,
        key: [0; 32],
        index,
    }
}

fn locator(net: Net, bytes: &[u8]) -> Inv {
    let mut digest = transport_hasher(KIND).unwrap();
    digest.update(bytes);
    Inv {
        kind: KIND,
        net,
        id: digest.finalize(),
        length: bytes.len() as u64,
    }
}

fn proof_bytes(block: Hash, content: &[u8], path: &ListProof) -> Vec<u8> {
    let mut bytes = 1u16.encode_to_vec();
    block.encode(&mut bytes);
    VarU64(content.len() as u64).encode(&mut bytes);
    bytes.extend_from_slice(content);
    path.encode(&mut bytes);
    bytes
}

fn opening(bytes: &[u8]) -> RevealCore {
    RevealCore {
        context: TrainingContext {
            net: (4, 0),
            anchor: [0; 32],
            start: 1,
            trial: 1,
        },
        commit: [1; 32],
        author: [2; 32],
        draw: [3; 32],
        salt: [4; 32],
        payload: h(HashContext::EditPayload, bytes),
        length: bytes.len() as u64,
        signals: 0,
    }
}

fn joined_parts(template: &BlockHeader) {
    // The shortest package is the seven-byte empty body. A shorter one has
    // no possible PartProof length.
    for size in [7, P - 1, P, P + 1, 2 * P - 1, 2 * P, 2 * P + 1, 11 * P + 1] {
        let splits = [P - 1, P, P + 1].map(|join| join.min(size));
        for join in splits {
            // With room for a detached object, append A/B/A while retaining
            // only A and B. Repetition and an unaligned join are intentional.
            let body = vec![47; join];
            let tail = size - join;
            let a = vec![183; tail.min(73) / 2];
            let b = vec![29; tail - 2 * a.len()];
            let mut input = BlockInput {
                body,
                ..BlockInput::default()
            };
            let mut ordered = Vec::new();
            let mut flat = input.body.clone();
            for segment in [&a, &b, &a] {
                if !segment.is_empty() {
                    let opening = opening(segment);
                    ordered.push(opening);
                    input.payloads.insert(opening.payload, segment.clone());
                    flat.extend_from_slice(segment);
                }
            }
            assert_eq!(flat.len(), size);
            let chunks: Vec<_> = flat.chunks(P).collect();
            let header = BlockHeader {
                package_bytes: size as u64,
                part_root: merkle_root(&chunks),
                ..template.clone()
            };
            let block = header.id();
            let net = Net {
                network: header.network,
                fork: header.fork,
            };
            let sample = SampleHeader {
                net,
                block,
                package_bytes: size as u64,
                part_root: header.part_root,
                item_count: 0,
                item_root: [0; 32],
            };
            for (index, expected) in chunks.iter().enumerate() {
                let index = index as u64;
                let (content, proof) =
                    ReadPin::<Fixture>::fixture_package_part(&input, &header, &ordered, index)
                        .unwrap();
                assert_eq!(&content, expected);
                assert_eq!(proof, ListProof::build(&chunks, index).unwrap());
                let bytes = proof_bytes(block, &content, &proof);
                verify_part(&sample, query(block, index), locator(net, &bytes), &bytes).unwrap();
            }
            for index in [chunks.len() as u64, chunks.len() as u64 + 1, u64::MAX] {
                assert!(matches!(
                    ReadPin::<Fixture>::fixture_package_part(&input, &header, &ordered, index),
                    Err(Failure::NotFound)
                ));
            }
            for claim in [size as u64 - 1, size as u64 + 1] {
                let wrong = BlockHeader {
                    package_bytes: claim,
                    ..header.clone()
                };
                assert!(
                    ReadPin::<Fixture>::fixture_package_part(&input, &wrong, &ordered, 0).is_err()
                );
            }
            if let Some(first) = ordered.first() {
                let bytes = input.payloads.remove(&first.payload).unwrap();
                assert!(matches!(
                    ReadPin::<Fixture>::fixture_package_part(&input, &header, &ordered, 0),
                    Err(Failure::Pending)
                ));
                input.payloads.insert(first.payload, bytes);
            }
            let wrong = BlockHeader {
                part_root: [0; 32],
                ..header.clone()
            };
            assert!(matches!(
                ReadPin::<Fixture>::fixture_package_part(&input, &wrong, &ordered, 0),
                Err(Failure::Invalid("package parts root"))
            ));
        }
    }
}

fn transport_bounds(route: Route) {
    let maximum = object_limit(KIND).unwrap();
    assert_eq!(maximum, 1_050_680);
    assert_eq!(parts::proof_length(P, 64).unwrap() as u64, maximum);
    assert_eq!(parts::proof_length(P - 1, 64).unwrap() as u64, maximum - 1);
    assert!(parts::proof_length(P + 1, 64).is_err());
    assert!(parts::proof_length(0, 0).is_err());
    // The shortest package, the seven-byte empty body, is one singleton part.
    let body = [0; 7];
    let singleton = ListProof::build(&[&body[..]], 0).unwrap();
    let minimum = proof_bytes([1; 32], &body, &singleton).len() as u64;
    assert_eq!(parts::proof_length(7, 0).unwrap() as u64, minimum);
    assert!(parts::proof_length(6, 0).is_err());
    assert!(!possible_length(KIND, minimum - 1) && possible_length(KIND, minimum));
    for depth in [63, 64, 65] {
        let proof = ListProof::new(0, u64::MAX, vec![[1; 32]; depth]);
        assert_eq!(proof.is_ok(), depth == 64);
    }
    assert!(ListProof::new(0, 1 << 63, vec![[1; 32]; 63]).is_ok());
    let path = ListProof::new(0, u64::MAX, vec![[1; 32]; 64]).unwrap();
    let mut bytes = proof_bytes([1; 32], &vec![7; P], &path);
    assert_eq!(bytes.len() as u64, maximum);
    for length in [maximum - 1, maximum, maximum + 1] {
        assert_eq!(possible_length(KIND, length), length <= maximum);
        let inv = Inv {
            net: route.net,
            kind: KIND,
            id: locator(route.net, &bytes).id,
            length,
        };
        let found = Control::Found {
            query: query([1; 32], 0),
            item: Some(inv),
        };
        assert_eq!(found.check(route).is_ok(), length <= maximum);
        assert_eq!(
            Get::from_inventory(4, inv, P as u64).is_ok(),
            length <= maximum
        );
    }
    let inv = locator(route.net, &bytes);
    let mut download =
        Download::new(route, PEER, KIND, inv.id, Some(inv.length), inv.length).unwrap();
    for offset in [P, 0] {
        let get = download.get(1 + offset as u64, offset as u64).unwrap();
        let data = Data {
            get,
            total: inv.length,
            content: Some(
                nacre_p2p::Part::new(bytes[offset..offset + get.length as usize].to_vec()).unwrap(),
            ),
        };
        download
            .accept(
                get,
                SidecarMessage::FetchResult {
                    route,
                    peer: PEER,
                    data,
                },
            )
            .unwrap();
    }
    assert_eq!(download.finish().unwrap().unwrap(), bytes);
    bytes.push(0);
    assert_eq!(bytes.len() as u64, maximum + 1);
    assert!(
        Channel::new(format!(
            "nacre/{}/{}/disputes",
            route.net.network, route.net.fork
        ))
        .unwrap()
        .inline_limit(KIND)
        .is_none()
    );
}

#[derive(Clone, Copy)]
struct Source<'a>(Option<&'a Traces>);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let traces = self.0.expect("cold reopen consulted the lost source");
        Ok(traces
            .file(Stage::Genesis)
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

fn trace_block(traces: &Traces, height: u64) -> BlockInput {
    let row = traces.block(Stage::MainOne, height).unwrap();
    let read = |kind, id| {
        traces
            .get(Stage::MainOne, kind, &id)
            .unwrap()
            .wire()
            .to_vec()
    };
    let header = read("BlockHeader", row.id);
    let body = read(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = row.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            let id = parse_hash(record.as_str().unwrap()).unwrap();
            (id, read("EditPayload", id))
        })
        .collect();
    BlockInput {
        header,
        body,
        payloads,
    }
}

fn exchanges(route: Route) -> (Exchange, Exchange) {
    let hello = Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route,
        split: None,
        kinds: List::new(vec![KIND]).unwrap(),
    };
    let mut receiver = Exchange::new(hello.clone()).unwrap();
    let mut publisher = Exchange::new(hello.clone()).unwrap();
    let packet = Control::Hello(hello).encode_packet(route).unwrap();
    let now = Instant::now();
    for exchange in [&mut receiver, &mut publisher] {
        exchange
            .receive(&Control::decode_packet(route, &packet).unwrap(), now)
            .unwrap();
    }
    (receiver, publisher)
}

fn fetch(
    route: Route,
    pin: &ReadPin<'_, Fixture>,
    offer: &parts::Offer<'_>,
    inv: Inv,
    bytes: &mut Allowance,
) -> Vec<u8> {
    let mut download =
        Download::new(route, PEER, KIND, inv.id, Some(inv.length), inv.length).unwrap();
    let (mut receiver, mut publisher) = exchanges(route);
    let now = Instant::now();
    while let Some(offset) = download.missing() {
        let get = download.get(11 + offset, offset).unwrap();
        receiver.send_get(get, now).unwrap();
        let packet = Packet::Get(get).encode(route).unwrap();
        let Packet::Get(get) = Packet::decode(route, &packet).unwrap() else {
            unreachable!()
        };
        publisher.receive_get(get, now).unwrap();
        let bulk = offer.data(route, pin, get, bytes).unwrap();
        publisher.send_data(bulk.data(), now).unwrap();
        let packet = Packet::Data(bulk.data().clone()).encode(route).unwrap();
        let Packet::Data(data) = Packet::decode(route, &packet).unwrap() else {
            unreachable!()
        };
        receiver.receive_data(&data, now).unwrap();
        download
            .accept(
                get,
                SidecarMessage::FetchResult {
                    route,
                    peer: PEER,
                    data,
                },
            )
            .unwrap();
    }
    download.finish().unwrap().unwrap()
}

fn malformed(route: Route, pin: &ReadPin<'_, Fixture>, find: Find, found: &Control, proof: &[u8]) {
    let verify = |found: &Control, bytes: Option<&[u8]>| {
        parts::verify(
            route,
            pin,
            pin.snapshot(),
            find,
            found,
            bytes,
            &mut allowance(),
        )
    };
    assert!(matches!(verify(found, None), Err(Failure::MissingData)));
    let absent = Control::Found {
        query: find,
        item: None,
    };
    assert!(matches!(
        verify(&absent, Some(proof)),
        Err(Failure::MissingData)
    ));
    let Control::Found {
        item: Some(inv), ..
    } = found
    else {
        unreachable!()
    };
    let wrong_digest = Control::Found {
        query: find,
        item: Some(Inv {
            id: [0; 32],
            ..*inv
        }),
    };
    assert!(verify(&wrong_digest, Some(proof)).is_err());
    let wrong_echo = Control::Found {
        query: Find {
            request: find.request + 1,
            ..find
        },
        item: Some(*inv),
    };
    assert!(verify(&wrong_echo, Some(proof)).is_err());

    let mut r = Reader::new(&proof[34..]);
    let length = VarU64::decode(&mut r).unwrap().0;
    let start = proof.len() - r.remaining();
    let path = start + length as usize;
    let reject = |bytes: Vec<u8>| {
        let found = Control::Found {
            query: find,
            item: Some(locator(route.net, &bytes)),
        };
        assert!(verify(&found, Some(&bytes)).is_err());
    };
    let mut changed = proof.to_vec();
    changed[2] ^= 1;
    reject(changed);
    let mut changed = proof.to_vec();
    changed[start] ^= 1;
    reject(changed);
    let mut changed = proof.to_vec();
    changed[path + 2..path + 10].copy_from_slice(&1u64.to_le_bytes());
    reject(changed);
    let mut changed = proof.to_vec();
    changed[path + 10..path + 18].copy_from_slice(&2u64.to_le_bytes());
    reject(changed);
    let mut changed = proof.to_vec();
    changed[path + 18] = 1;
    changed.extend_from_slice(&[0; 32]);
    reject(changed);
    let mut changed = proof.to_vec();
    changed.push(0);
    reject(changed);
    reject(proof[..proof.len() - 1].to_vec());
    let mut changed = proof[..34].to_vec();
    VarU64(length - 1).encode(&mut changed);
    changed.extend_from_slice(&proof[start..path - 1]);
    changed.extend_from_slice(&proof[path..]);
    reject(changed);
    let mut wrong = find;
    wrong.key[0] = 1;
    assert!(
        parts::verify(
            route,
            pin,
            pin.snapshot(),
            wrong,
            found,
            Some(proof),
            &mut allowance()
        )
        .is_err()
    );
}

fn local_bounds(route: Route, pin: &ReadPin<'_, Fixture>, find: Find, expected: &[u8]) {
    let input = pin.inputs().unwrap();
    let header = pin.header().unwrap();
    let distinct =
        input.body.len() as u64 + input.payloads.values().map(|p| p.len() as u64).sum::<u64>();
    // Loading the retained records reads their stored bytes and hashes them
    // twice, before the body, payloads and parts are charged.
    let load = pin.package_part_load_bytes().unwrap();
    assert!(load > distinct + input.header.len() as u64);
    let read = load + distinct + header.package_bytes;
    let hash = 2 * u128::from(load)
        + u128::from(distinct)
        + 2 * u128::from(header.package_bytes)
        + expected.len() as u128;
    let encoded = expected.len();
    let reserve = Reservations::new(3 * encoded as u64);
    let check = |available: &mut Allowance, resource, succeeds| match parts::find(
        route, pin, find, available, &reserve,
    ) {
        Ok((
            Control::Found {
                item: Some(inv), ..
            },
            Some(offer),
        )) if succeeds => {
            assert_eq!(fetch(route, pin, &offer, inv, &mut allowance()), expected);
        }
        Err(Failure::StagingCapacity(error)) if !succeeds => assert_eq!(error, resource),
        _ => panic!("unexpected admission for {resource}"),
    };
    for delta in [-1, 0, 1] {
        let succeeds = delta >= 0;
        check(
            &mut Allowance {
                read: read.checked_add_signed(delta).unwrap(),
                ..allowance()
            },
            "package part read bytes",
            succeeds,
        );
        check(
            &mut Allowance {
                hash: hash.checked_add_signed(delta as i128).unwrap(),
                ..allowance()
            },
            "package part hash bytes",
            succeeds,
        );
        check(
            &mut Allowance {
                buffer: encoded.checked_add_signed(delta as isize).unwrap(),
                ..allowance()
            },
            "part reply buffer",
            succeeds,
        );
        let cap = (encoded as u64).checked_add_signed(delta).unwrap();
        let slots = Reservations::new(cap);
        let result = parts::find(route, pin, find, &mut allowance(), &slots);
        assert_eq!(result.is_ok(), succeeds);
        if !succeeds {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("part reply reservation"))
            ));
        } else {
            assert!(matches!(
                parts::find(route, pin, find, &mut allowance(), &slots),
                Err(Failure::StagingCapacity("part reply reservation"))
            ));
            drop(result);
            assert!(parts::find(route, pin, find, &mut allowance(), &slots).is_ok());
        }
    }
    // Measure the first sufficient scratch allowance through the real request.
    let mut low = 0;
    let mut high = header.package_bytes + 128;
    while low < high {
        let middle = low + (high - low) / 2;
        if parts::find(
            route,
            pin,
            find,
            &mut Allowance {
                scratch: middle,
                ..allowance()
            },
            &reserve,
        )
        .is_ok()
        {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    assert!(low > header.package_bytes);
    for scratch in [low - 1, low, low + 1] {
        check(
            &mut Allowance {
                scratch,
                ..allowance()
            },
            "package part scratch bytes",
            scratch >= low,
        );
    }
    let mut cumulative = Allowance {
        read: 2 * read,
        hash: 2 * hash,
        ..allowance()
    };
    for _ in 0..2 {
        check(&mut cumulative, "cumulative local work", true);
    }
    assert_eq!((cumulative.read, cumulative.hash), (0, 0));
    // On a failed stream phase, the reached body and payload reads persist,
    // the reply reservation is returned, and a fresh allowance can retry.
    let mut short = Allowance {
        read: read - 1,
        ..allowance()
    };
    check(&mut short, "package part read bytes", false);
    assert_eq!(short.read, header.package_bytes - 1);
    check(&mut allowance(), "retry", true);
    println!("single-part reply {encoded} bytes, local read {read}, hash {hash}, scratch {low}");
}

#[test]
fn pilot_proofs_part_membership() {
    let tokenizer =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 fixture directory");
    let tokenizer =
        nacre_text::Tokenizer::load(tokenizer).expect("all three profile 0 files must match");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let traces = Traces::load(root).unwrap();
    let genesis = traces.genesis().unwrap();
    let end = traces.height(Stage::MainOne);
    let input = trace_block(&traces, end);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let route = Route {
        genesis: genesis.hash(),
        net: Net {
            network: header.network,
            fork: header.fork,
        },
    };
    joined_parts(&header);
    transport_bounds(route);

    let dir = Scratch::new();
    let rules = ParameterTable::private_tiny();
    let open = |source| Coordinator::fixture(&dir.0, &genesis, &rules, source, vec![]).unwrap();
    let mut node = open(Source(Some(&traces)));
    let reservation = Reservations::new(4 * P as u64);
    for height in 1..end {
        node.stage(trace_block(&traces, height))
            .unwrap_or_else(|error| panic!("stage height {height}: {error}"));
    }
    node.follow([]).unwrap();

    let part_at = |node: &Coordinator<Source<'_>, Fixture>| {
        let pin = node.read(Select::Height(end - 1)).unwrap();
        let target = query(pin.at().block_id, 0);
        let (found, offer) =
            parts::serve(route, node, target, &mut allowance(), &reservation).unwrap();
        let Control::Found {
            item: Some(inv), ..
        } = found
        else {
            unreachable!()
        };
        let bytes = fetch(route, &pin, &offer.unwrap(), inv, &mut allowance());
        let oracle = proof_bytes(
            target.anchor,
            &pin.inputs().unwrap().body,
            &ListProof::new(0, 1, vec![]).unwrap(),
        );
        assert_eq!(bytes, oracle);
        parts::verify(
            route,
            &pin,
            pin.snapshot(),
            target,
            &found,
            Some(&bytes),
            &mut allowance(),
        )
        .unwrap();
        (target, inv, bytes)
    };
    let ordinary = part_at(&node);
    drop(node);
    // The test source panics if this reopen asks for any publisher bytes.
    let cold = open(Source(None));
    assert_eq!(part_at(&cold), ordinary);
    drop(cold);

    let mut node = open(Source(Some(&traces)));
    node.fixture_attach_tokenizer(tokenizer).unwrap();
    let old = node.read(Select::Head).unwrap();
    let (_, old_offer) =
        parts::find(route, &old, ordinary.0, &mut allowance(), &reservation).unwrap();
    let old_offer = old_offer.unwrap();
    let old_snapshot = old.snapshot();
    let old_at = old.at();
    node.stage(input.clone())
        .unwrap_or_else(|error| panic!("stage scored height {end}: {error}"));
    node.follow([]).unwrap();
    let old = node.read_on(old_snapshot, Select::At(old_at)).unwrap();
    assert_eq!(
        fetch(route, &old, &old_offer, ordinary.1, &mut allowance()),
        ordinary.2
    );
    drop(old_offer);
    let find = query(header.id(), 0);
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, find.anchor);
    let branch = pin.snapshot();
    let at = pin.at();
    let (found, offer) = parts::serve(route, &node, find, &mut allowance(), &reservation).unwrap();
    let offer = offer.unwrap();
    let (mut receiver, mut publisher) = exchanges(route);
    let now = Instant::now();
    let request = Control::Find(find);
    receiver.send(&request, now).unwrap();
    let request = Control::decode_packet(route, &request.encode_packet(route).unwrap()).unwrap();
    publisher.receive(&request, now).unwrap();
    publisher.send(&found, now).unwrap();
    let found = Control::decode_packet(route, &found.encode_packet(route).unwrap()).unwrap();
    receiver.receive(&found, now).unwrap();
    let Control::Found {
        item: Some(inv), ..
    } = found
    else {
        unreachable!()
    };
    let proof = fetch(route, &pin, &offer, inv, &mut allowance());
    parts::verify(
        route,
        &pin,
        branch,
        find,
        &found,
        Some(&proof),
        &mut allowance(),
    )
    .unwrap();
    assert_eq!(input.payloads.len(), 1);
    let flat = [
        input.body.as_slice(),
        input.payloads.values().next().unwrap(),
    ]
    .concat();
    let path = ListProof::build(&[&flat], 0).unwrap();
    assert_eq!(proof, proof_bytes(find.anchor, &flat, &path));
    let (absent, absent_offer) = parts::find(
        route,
        &pin,
        query(find.anchor, 1),
        &mut allowance(),
        &reservation,
    )
    .unwrap();
    assert!(matches!(absent, Control::Found { item: None, .. }));
    assert!(absent_offer.is_none());
    malformed(route, &pin, find, &found, &proof);
    local_bounds(route, &pin, find, &proof);
    let get = Get::from_inventory(51, inv, 0).unwrap();
    for bad in [
        Get { id: [0; 32], ..get },
        Get {
            length: get.length - 1,
            ..get
        },
        Get { offset: 1, ..get },
    ] {
        assert!(offer.data(route, &pin, bad, &mut allowance()).is_err());
    }
    for transport in [inv.length - 1, inv.length, inv.length + 1] {
        let mut bytes = Allowance {
            transport,
            ..allowance()
        };
        let result = offer.data(route, &pin, get, &mut bytes);
        if transport < inv.length {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("part bulk transport bytes"))
            ));
        } else {
            assert_eq!(
                result.unwrap().data().content.as_ref().unwrap().as_slice(),
                proof
            );
            assert_eq!(bytes.transport, transport - inv.length);
        }
        let result = parts::verify(
            route,
            &pin,
            branch,
            find,
            &found,
            Some(&proof),
            &mut Allowance {
                transport,
                ..allowance()
            },
        );
        assert_eq!(result.is_ok(), transport >= inv.length);
    }
    let verify_hash = u128::from(inv.length) + flat.len() as u128;
    for hash in [verify_hash - 1, verify_hash, verify_hash + 1] {
        let mut bytes = Allowance {
            hash,
            ..allowance()
        };
        let result = parts::verify(route, &pin, branch, find, &found, Some(&proof), &mut bytes);
        if hash < verify_hash {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("part verify hash bytes"))
            ));
        } else {
            result.unwrap();
            assert_eq!(bytes.hash, hash - verify_hash);
        }
    }
    for capacity in [2 * inv.length - 1, 2 * inv.length, 2 * inv.length + 1] {
        let bytes = Reservations::new(capacity);
        let (_, offered) = parts::find(route, &pin, find, &mut allowance(), &bytes).unwrap();
        let offered = offered.unwrap();
        let result = offered.data(route, &pin, get, &mut allowance());
        if capacity < 2 * inv.length {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("part reply reservation"))
            ));
        } else {
            let bulk = result.unwrap();
            assert!(matches!(
                offered.data(route, &pin, get, &mut allowance()),
                Err(Failure::StagingCapacity("part reply reservation"))
            ));
            drop(bulk);
            assert!(offered.data(route, &pin, get, &mut allowance()).is_ok());
        }
    }
    let old = node.read(Select::Height(end - 1)).unwrap();
    assert!(matches!(
        parts::find(route, &old, find, &mut allowance(), &reservation),
        Err(Failure::WrongBranch)
    ));
    let alternate = node.stage_fixture_payment(header.parent, PEER).unwrap();
    let alternate = node.stage_fixture_payment(alternate, PEER).unwrap();
    let change = node.follow([]).unwrap();
    assert!(change.detach.contains(&find.anchor));
    assert_eq!(node.tip().release.block_id, alternate);
    assert!(matches!(
        node.read_on(branch, Select::At(at)),
        Err(Failure::WrongBranch)
    ));
    let current = node.read(Select::Head).unwrap();
    assert!(matches!(
        offer.data(route, &current, get, &mut allowance()),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        parts::verify(
            route,
            &current,
            branch,
            find,
            &found,
            Some(&proof),
            &mut allowance()
        ),
        Err(Failure::WrongBranch)
    ));
    drop(offer);
    drop(node);
}
