#[path = "../src/proofs.rs"]
mod proofs;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{cell::Cell, path::Path, sync::OnceLock, time::Duration};

use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, List, ListProof, Reader, VarU64, h, merkle_root,
};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_order::{
    BlockHeader,
    node::{BlockInput, Coordinator, Failure},
};
use nacre_p2p::{
    Channel, CoreMessage, Data, Download, Find, Inv, Net, Part, Route, SidecarMessage,
    gossip::{gossip_id, possible_length},
    message::{MAX_BODY, decode_core, decode_sidecar, encode_core, encode_sidecar},
};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::ParameterTable;
use proofs::{Batch, Disputes, ItemLocation, Received};
use scratch::Scratch;

#[cfg(unix)]
mod transfers {
    use super::*;
    use nacre_codec::List;
    use nacre_p2p::{Control, Get, Hello, Locate, StagingQuota};
    use proofs::sync::{
        self, Budget, Copies, FetchBudget, Peer, Wire,
        retry::{Limits, Retry},
    };
    use std::{
        collections::BTreeMap,
        sync::Arc,
        time::{Duration, Instant},
    };

    struct Publisher<'a> {
        hello: &'a Hello,
        key: Hash,
        objects: BTreeMap<(u8, Hash), &'a [u8]>,
        found: Inv,
        corrupt: bool,
        gets: Vec<Get>,
        invalid: usize,
    }

    impl Publisher<'_> {
        fn pin(&self) -> Peer {
            Peer::new(
                self.hello,
                &self.hello.encode_to_vec(),
                self.key,
                self.generation(),
            )
            .unwrap()
        }

        fn reply(&self, message: SidecarMessage) -> Result<SidecarMessage, sync::Error> {
            Ok(decode_sidecar(&encode_sidecar(0, &message)?)?.message)
        }
    }

    impl Wire for Publisher<'_> {
        fn generation(&self) -> u64 {
            1
        }

        fn locate(&mut self, _: Peer, _: &Locate) -> Result<SidecarMessage, sync::Error> {
            Err(sync::Error::Reply)
        }

        fn find(&mut self, _: Peer, query: Find) -> Result<SidecarMessage, sync::Error> {
            self.reply(SidecarMessage::ReceiveControl {
                route: self.hello.route,
                peer: self.key,
                packet: Control::Found {
                    query,
                    item: Some(self.found),
                },
            })
        }

        fn fetch(&mut self, _: Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
            self.gets.push(get);
            let (total, content) = match self.objects.get(&(get.kind, get.id)) {
                Some(&bytes) => {
                    let start = usize::try_from(get.offset).unwrap();
                    let end = bytes.len().min(start + get.length as usize);
                    let mut part = bytes[start..end].to_vec();
                    if self.corrupt {
                        *part.last_mut().unwrap() ^= 1;
                    }
                    (bytes.len() as u64, Some(Part::new(part).unwrap()))
                }
                None => (0, None),
            };
            let message = SidecarMessage::FetchResult {
                route: self.hello.route,
                peer: self.key,
                data: Data {
                    get,
                    total,
                    content,
                },
            };
            // Correlated fetch replies carry the IPC request as well as Get.
            Ok(decode_sidecar(&encode_sidecar(get.request, &message)?)?.message)
        }

        fn invalid_copy(&mut self, _: Peer) {
            self.invalid += 1;
        }
    }

    /// Fetch a complete ItemDispute 3 above the inline cap by its inventory
    /// and by an exact Find, as a follower does after an inventory-only
    /// announcement. A damaged copy is refused and reported.
    pub(super) fn bulk(
        relay: &Disputes,
        route: Route,
        proof: &[u8],
        location: ItemLocation,
    ) -> [Received; 2] {
        let queue = Scratch::new();
        let stage = Scratch::new();
        let inv = inventory(route.net, proof);
        let hello = Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route,
            split: None,
            kinds: List::new(vec![5, 6, 20, KIND]).unwrap(),
        };
        let limits = Limits {
            record_bytes: 4096,
            waiters: 1,
            distinct_objects: 4,
            cached_objects: 4,
            cached_bytes: inv.length,
        };
        let no_owner = |_: HashContext, _: Hash| None;
        let copies = Copies {
            quota: Arc::new(StagingQuota::new(stage.0.clone(), inv.length).unwrap()),
            directory: &stage.0,
            owner_length: &no_owner,
        };
        let publisher = |corrupt| Publisher {
            hello: &hello,
            key: B,
            objects: BTreeMap::from([((KIND, inv.id), proof)]),
            found: inv,
            corrupt,
            gets: vec![],
            invalid: 0,
        };
        let budget = || FetchBudget {
            parts: 1,
            requested_bytes: inv.length,
            pending_bytes: inv.length,
            owner_bytes: inv.length,
        };
        let mut requests = 0;
        let mut damaged = publisher(true);
        assert!(matches!(
            relay.fetch_copy(inv, damaged.pin(), &mut damaged, &copies, &mut requests, &mut budget()),
            Err(sync::Error::WrongCopy { kind: KIND, id }) if id == inv.id
        ));
        assert_eq!(damaged.invalid, 1);
        let mut source = publisher(false);
        let fetched = relay
            .fetch_copy(
                inv,
                source.pin(),
                &mut source,
                &copies,
                &mut requests,
                &mut budget(),
            )
            .unwrap();
        let mut retry = Retry::open(&queue.0, hello.clone(), limits).unwrap();
        let found = relay
            .find_copy(
                found_at(location.block, location.index),
                &mut retry,
                source.pin(),
                &mut source,
                &copies,
                &mut budget(),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(copies.quota.reserved(), 0);
        [fetched, found]
    }

    pub(super) fn check(
        relay: &Disputes,
        route: Route,
        node: &mut Node,
        query: Find,
        proof: &[u8],
        target: &BlockInput,
        landing: u64,
    ) {
        let queue = Scratch::new();
        let stage = Scratch::new();
        let inv = inventory(route.net, proof);
        let header = BlockHeader::decode_exact(&target.header).unwrap();
        let hello = Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route,
            split: None,
            kinds: List::new(vec![5, 6, 20, KIND]).unwrap(),
        };
        let limits = Limits {
            record_bytes: 4096,
            waiters: 1,
            distinct_objects: 4,
            cached_objects: 4,
            cached_bytes: header.package_bytes,
        };
        let mut retry = Retry::open(&queue.0, hello.clone(), limits).unwrap();
        let mut objects = BTreeMap::from([
            ((5, header.id()), target.header.as_slice()),
            ((6, header.body_id), target.body.as_slice()),
            ((KIND, inv.id), proof),
        ]);
        objects.extend(
            target
                .payloads
                .iter()
                .map(|(&id, bytes)| ((20, id), bytes.as_slice())),
        );
        let ancestors: Vec<_> = (1..landing).map(|height| block(height, None)).collect();
        for input in &ancestors {
            let header = BlockHeader::decode_exact(&input.header).unwrap();
            objects.insert((5, header.id()), &input.header);
            objects.insert((6, header.body_id), &input.body);
            objects.extend(
                input
                    .payloads
                    .iter()
                    .map(|(&id, bytes)| ((20, id), bytes.as_slice())),
            );
        }
        let known_length = |context, id| {
            let kind = match context {
                HashContext::BlockHeader => 5,
                HashContext::BlockBody => 6,
                HashContext::EditPayload => 20,
                _ => return None,
            };
            objects.get(&(kind, id)).map(|bytes| bytes.len() as u64)
        };
        let target_bytes = header.package_bytes + target.header.len() as u64;
        let copies = Copies {
            quota: Arc::new(StagingQuota::new(stage.0.clone(), target_bytes).unwrap()),
            directory: &stage.0,
            owner_length: &known_length,
        };
        let mut first = Publisher {
            hello: &hello,
            key: A,
            objects: BTreeMap::from([((KIND, inv.id), proof)]),
            found: inv,
            corrupt: true,
            gets: vec![],
            invalid: 0,
        };
        let mut second = Publisher {
            hello: &hello,
            key: B,
            objects: objects.clone(),
            found: inv,
            corrupt: false,
            gets: vec![],
            invalid: 0,
        };
        let fetch_budget = |length| FetchBudget {
            parts: 1,
            requested_bytes: length,
            pending_bytes: length,
            owner_bytes: inv.length,
        };
        let mut requests = 0;
        assert!(matches!(
            relay.fetch_copy(inv, first.pin(), &mut first, &copies, &mut requests, &mut fetch_budget(inv.length)),
            Err(sync::Error::WrongCopy { kind: KIND, id }) if id == inv.id
        ));
        assert_eq!(first.invalid, 1);
        assert_eq!(copies.quota.reserved(), 0);
        drop(first);
        for length in [inv.length - 1, inv.length, inv.length + 1] {
            let before = second.gets.len();
            let mut allowance = fetch_budget(inv.length);
            allowance.requested_bytes = length;
            let result = relay.fetch_copy(
                inv,
                second.pin(),
                &mut second,
                &copies,
                &mut requests,
                &mut allowance,
            );
            if length < inv.length {
                assert!(matches!(
                    result,
                    Err(sync::Error::Capacity("requested bytes"))
                ));
                assert_eq!(second.gets.len(), before);
            } else {
                assert_eq!(result.unwrap().inventory(), inv);
                assert_eq!(second.gets.len(), before + 1);
                assert_eq!(allowance.requested_bytes, length - inv.length);
            }
            assert_eq!(copies.quota.reserved(), 0);
        }
        let deadline = || Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            relay.find_copy(
                Find {
                    index: query.index + 1,
                    ..query
                },
                &mut retry,
                second.pin(),
                &mut second,
                &copies,
                &mut fetch_budget(inv.length),
                deadline(),
            ),
            Err(sync::Error::Protocol(Error::InvalidValue(
                "item dispute Find index"
            )))
        ));
        drop(retry);
        let mut retry = Retry::open(&queue.0, hello.clone(), limits).unwrap();
        let received = relay
            .find_copy(
                query,
                &mut retry,
                second.pin(),
                &mut second,
                &copies,
                &mut fetch_budget(inv.length),
                deadline(),
            )
            .unwrap();
        assert_eq!(received.inventory(), inv);
        assert_eq!(
            received.location().unwrap(),
            Some(ItemLocation {
                block: query.anchor,
                index: query.index
            })
        );

        let target_budget = || Budget {
            anchors: 0,
            blocks: 1,
            read_bytes: target_bytes + 2 + target.payloads.len() as u64,
            retained_bytes: target_bytes,
            scratch_bytes: header.package_bytes,
            fetch: FetchBudget {
                parts: 2 + target.payloads.len() as u64,
                requested_bytes: target_bytes,
                pending_bytes: target_bytes,
                owner_bytes: target_bytes,
            },
        };
        let mut budget = target_budget();
        let before = second.gets.len();
        assert!(matches!(
            relay.retain_child(
                node,
                header.parent,
                &received,
                second.pin(),
                &mut second,
                &copies,
                &mut requests,
                &mut budget
            ),
            Err(sync::Error::Archive(Failure::Pending))
        ));
        assert_eq!(second.gets.len(), before);
        assert_eq!(budget.blocks, 1);
        let mut parent = route.genesis;
        for ancestor in &ancestors {
            let header = BlockHeader::decode_exact(&ancestor.header).unwrap();
            let retained = header.package_bytes + ancestor.header.len() as u64;
            let mut fetch = FetchBudget {
                parts: 2 + ancestor.payloads.len() as u64,
                requested_bytes: retained,
                pending_bytes: retained,
                owner_bytes: retained,
            };
            let peer = second.pin();
            let pending = node
                .assemble_package(
                    parent,
                    header.id(),
                    &mut (retained + fetch.parts),
                    retained,
                    header.package_bytes,
                    |context, id| {
                        copies
                            .open(&mut second, peer, &mut requests, &mut fetch, context, id)
                            .map_err(std::io::Error::other)
                    },
                )
                .unwrap();
            parent = node.stage(pending).unwrap();
            assert_eq!(parent, header.id());
            assert_eq!((fetch.parts, fetch.requested_bytes), (0, 0));
        }
        node.follow([]).unwrap();
        assert_eq!(parent, header.parent);
        let before = second.gets.len();
        let body = second.objects.remove(&(6, header.body_id)).unwrap();
        assert!(matches!(
            relay.retain_child(
                node,
                header.parent,
                &received,
                second.pin(),
                &mut second,
                &copies,
                &mut requests,
                &mut budget
            ),
            Err(sync::Error::Missing)
        ));
        assert_eq!(
            second.gets[before..]
                .iter()
                .map(|get| get.kind)
                .collect::<Vec<_>>(),
            [5, 6]
        );
        assert_eq!(budget.blocks, 1);
        assert_eq!(
            budget.fetch.requested_bytes,
            target_bytes - target.header.len() as u64 - body.len() as u64
        );
        assert!(node.verdict(query.anchor, query.index as usize).is_none());
        assert_eq!(copies.quota.reserved(), 0);
        second.objects.insert((6, header.body_id), body);
        let mut budget = target_budget();
        let before = second.gets.len();
        relay
            .retain_child(
                node,
                header.parent,
                &received,
                second.pin(),
                &mut second,
                &copies,
                &mut requests,
                &mut budget,
            )
            .unwrap();
        assert_eq!(
            second.gets[before..]
                .iter()
                .map(|get| get.kind)
                .collect::<Vec<_>>(),
            [5, 6, 20]
        );
        assert!(node.verdict(query.anchor, query.index as usize).is_none());
        assert_eq!(budget.blocks, 0);
        let before = second.gets.len();
        assert!(matches!(
            relay.retain_child(
                node,
                header.parent,
                &received,
                second.pin(),
                &mut second,
                &copies,
                &mut requests,
                &mut budget
            ),
            Err(sync::Error::Capacity("item target checks"))
        ));
        assert_eq!(second.gets.len(), before);
        assert_eq!(copies.quota.reserved(), 0);
    }
}

const KIND: u8 = 70;
const A: Hash = [1; 32];
const B: Hash = [2; 32];
const STAGE: Stage = Stage::MainOne;
/// The ItemDispute 3 envelope and the inline gossip cap.
const ACTIVE_BYTES: u64 = 131_168;
const INLINE_BYTES: usize = 2648;
/// Each journal record ends with its seal.
const SEAL: usize = 32;

fn inventory(net: Net, bytes: &[u8]) -> Inv {
    Inv {
        net,
        kind: KIND,
        id: gossip_id(net, KIND, bytes).unwrap(),
        length: bytes.len() as u64,
    }
}

fn found_at(block: Hash, index: u64) -> Find {
    Find {
        request: 1,
        kind: KIND,
        anchor: block,
        key: [0; 32],
        index,
    }
}

fn envelope(inv: Inv, proof: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = 1u16.encode_to_vec();
    inv.encode(&mut bytes);
    proof.is_some().encode(&mut bytes);
    if let Some(proof) = proof {
        VarU64(proof.len() as u64).encode(&mut bytes);
        bytes.extend_from_slice(proof);
    }
    bytes
}

fn guard_proof(
    index: u64,
    count: u64,
    siblings: usize,
    histories: [usize; 2],
    comparison: u64,
    position: u16,
) -> Vec<u8> {
    let mut wire = 2u16.encode_to_vec();
    A.encode(&mut wire);
    comparison.encode(&mut wire);
    position.encode(&mut wire);
    17u8.encode(&mut wire);
    0u32.encode(&mut wire);
    for _ in 0..2 {
        0u64.encode(&mut wire);
        VarU64(0).encode(&mut wire);
    }
    for history in histories {
        VarU64(history as u64).encode(&mut wire);
        wire.resize(wire.len() + history * 4, 0);
    }
    1u16.encode(&mut wire);
    index.encode(&mut wire);
    count.encode(&mut wire);
    VarU64(siblings as u64).encode(&mut wire);
    wire.resize(wire.len() + 32 * siblings, 0);
    wire
}

fn transport_bounds(relay: &Disputes, route: Route) {
    // An inventory names any copy up to the ItemDispute 3 envelope. Only
    // copies within the 2648-byte inline cap travel inside the gossip.
    for length in [
        2647,
        2648,
        2649,
        ACTIVE_BYTES - 1,
        ACTIVE_BYTES,
        ACTIVE_BYTES + 1,
    ] {
        let inv = Inv {
            net: route.net,
            kind: KIND,
            id: A,
            length,
        };
        assert_eq!(possible_length(KIND, length), length <= ACTIVE_BYTES);
        let receipt = relay.receive(relay.channel(), envelope(inv, None), MAX_BODY);
        assert_eq!(
            receipt.is_ok(),
            length <= ACTIVE_BYTES,
            "inventory {length}"
        );
    }

    let validate = |proof: &[u8]| relay.receive_copy(inventory(route.net, proof), proof);
    let largest = guard_proof(0, u64::MAX, 64, [64, 64], 1, 0);
    assert_eq!(largest.len(), 2648);
    assert!(matches!(
        validate(&largest[..2647]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(validate(&largest).is_ok());
    // Above the inline cap only an ItemDispute 3 is framed.
    let mut over_limit = largest.clone();
    over_limit.push(0);
    assert!(matches!(
        validate(&over_limit),
        Err(Error::UnsupportedVersion {
            expected: 3,
            actual: 2
        })
    ));

    for (count, depth) in [(1 << 63, 63), (u64::MAX, 64), (1544, 11)] {
        for siblings in [depth - 1, depth, depth + 1] {
            let proof = guard_proof(0, count, siblings, [1, 1], 1, 0);
            assert_eq!(validate(&proof).is_ok(), siblings == depth);
        }
    }
    for index in [1542, 1543, 1544] {
        let siblings = if index == 1542 || index == 1543 {
            ListProof::build(&[[0u8]; 1544], index)
                .unwrap()
                .siblings()
                .len()
        } else {
            0
        };
        let proof = guard_proof(index, 1544, siblings, [1, 1], 1, (index % 1544) as u16);
        assert_eq!(validate(&proof).is_ok(), index < 1544);
    }
    for (comparison, position, index) in [(0, 0, 0), (1, 0, 0), (1, 1543, 1543), (2, 0, 1544)] {
        let path = ListProof::build(&[[0u8]; 3088], index).unwrap();
        let proof = guard_proof(
            index,
            3088,
            path.siblings().len(),
            [1, 1],
            comparison,
            position,
        );
        let received = validate(&proof).unwrap();
        assert!(Batch::new(relay, proof.len()).push(A, &received).is_ok());
    }
    let invalid_position = guard_proof(0, 1544, 11, [1, 1], 1, 1544);
    assert!(validate(&invalid_position).is_err());
    let overflow = guard_proof(0, 1544, 11, [1, 1], u64::MAX, 1);
    let overflow_copy = validate(&overflow).unwrap();
    assert!(matches!(
        Batch::new(relay, overflow.len()).push(A, &overflow_copy),
        Err(Failure::Encoding(Error::InvalidValue(
            "item dispute position"
        )))
    ));

    for side in 0..2 {
        for n in [0, 1, 2, 63, 64, 65] {
            let mut histories = [1, 1];
            histories[side] = n;
            let proof = guard_proof(0, 1544, 11, histories, 1, 0);
            assert_eq!(validate(&proof).is_ok(), (1..=64).contains(&n));
        }
    }

    let inv = inventory(route.net, &largest);
    let bytes = envelope(inv, Some(&largest));
    for budget in [bytes.len() - 1, bytes.len(), bytes.len() + 1] {
        let result = relay.receive(relay.channel(), bytes.clone(), budget);
        assert_eq!(result.is_ok(), budget >= bytes.len());
    }
    let stale = Inv {
        net: Net {
            fork: route.net.fork + 1,
            ..route.net
        },
        ..inv
    };
    assert!(matches!(
        relay.receive(relay.channel(), envelope(stale, Some(&largest)), MAX_BODY),
        Err(Error::InvalidValue("item dispute inventory"))
    ));
    let other = Channel::new(format!(
        "nacre/{}/{}/blocks",
        route.net.network, route.net.fork
    ))
    .unwrap();
    assert!(matches!(
        relay.receive(&other, envelope(inv, Some(&largest)), MAX_BODY),
        Err(Error::InvalidValue("item dispute channel"))
    ));
    let other_kind = Inv { kind: 64, ..inv };
    assert!(matches!(
        relay.receive(relay.channel(), envelope(other_kind, None), MAX_BODY),
        Err(Error::InvalidValue("item dispute inventory"))
    ));

    let received = validate(&largest).unwrap();
    for capacity in [
        0,
        largest.len() - 1,
        largest.len(),
        largest.len() + 1,
        2 * largest.len(),
    ] {
        let mut batch = Batch::new(relay, capacity);
        for amount in 1..=3 {
            let result = batch.push(A, &received);
            assert_eq!(result.is_ok(), amount * largest.len() <= capacity);
            if let Err(error) = result {
                assert!(matches!(
                    error,
                    Failure::StagingCapacity("item dispute queue bytes")
                ));
            }
        }
    }
}

fn traces() -> &'static Traces {
    static DATA: OnceLock<Traces> = OnceLock::new();
    DATA.get_or_init(|| Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap())
}

#[derive(Clone, Copy)]
struct Source;

impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(traces()
            .file(Stage::Genesis)
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

type Node = Coordinator<Source, Fixture>;

fn open(path: &Path) -> Node {
    Coordinator::fixture(
        path,
        &traces().genesis().unwrap(),
        &ParameterTable::private_tiny(),
        Source,
        vec![],
    )
    .unwrap()
}

thread_local! {
    static DISPUTE_TIME: Cell<u128> = const { Cell::new(0) };
}

fn open_with_dispute_clock(path: &Path) -> Node {
    Coordinator::fixture_with_dispute_clock(
        path,
        &traces().genesis().unwrap(),
        &ParameterTable::private_tiny(),
        Source,
        || DISPUTE_TIME.get(),
    )
    .unwrap()
}

fn wire(kind: &str, id: Hash) -> Vec<u8> {
    traces().get(STAGE, kind, &id).unwrap().wire().to_vec()
}

fn block(height: u64, alternate: Option<Hash>) -> BlockInput {
    let from = traces().block(STAGE, height).unwrap();
    let header = wire("BlockHeader", alternate.unwrap_or(from.id));
    let body = wire(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = from.summary["inputs"]["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|payload| {
            let id = parse_hash(payload.as_str().unwrap()).unwrap();
            (id, wire("EditPayload", id))
        })
        .collect();
    BlockInput {
        header,
        body,
        payloads,
    }
}

fn count_outcomes(path: &Path, proof: &[u8]) -> usize {
    let mut record = vec![2, 1, 0];
    VarU64(proof.len() as u64).encode(&mut record);
    record.extend_from_slice(proof);
    std::fs::read_dir(path.join("chain"))
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let number = name.to_str()?.strip_suffix(".nbe")?;
            (number.len() == 20 && number.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| entry.path())
        })
        .filter(|file| {
            let length = file.metadata().unwrap().len();
            length == (record.len() + SEAL) as u64
                && std::fs::read(file).unwrap().starts_with(&record)
        })
        .count()
}

fn stage_prefix(node: &mut Node, landing: u64) {
    for height in 1..landing {
        node.stage(block(height, None)).unwrap();
    }
    node.follow([]).unwrap();
}

fn download(route: Route, peer: Hash, kind: u8, id: Hash, bytes: &[u8]) -> Download {
    let length = bytes.len() as u64;
    let mut copy = Download::new(route, peer, kind, id, Some(length), length).unwrap();
    let get = copy.get(1, 0).unwrap();
    copy.accept(
        get,
        SidecarMessage::FetchResult {
            route,
            peer,
            data: Data {
                get,
                total: length,
                content: Some(Part::new(bytes.to_vec()).unwrap()),
            },
        },
    )
    .unwrap();
    copy
}

fn deliver(
    sender: &Disputes,
    receiver: &Disputes,
    publisher: &Node,
    query: Find,
    peer: Hash,
) -> Received {
    let message = sender
        .publish(publisher, query, MAX_BODY, MAX_BODY)
        .unwrap()
        .unwrap();
    let wire = encode_core(1, &message).unwrap();
    let CoreMessage::Publish { channel, payload } = decode_core(&wire).unwrap().message else {
        panic!("expected publish");
    };
    let (from_peer, received) = cross_delivery(
        receiver,
        SidecarMessage::Deliver {
            channel,
            from_peer: peer,
            payload,
        },
    );
    assert_eq!(from_peer, peer);
    received
}

fn cross_delivery(receiver: &Disputes, message: SidecarMessage) -> (Hash, Received) {
    let wire = encode_sidecar(0, &message).unwrap();
    #[cfg(unix)]
    let (mut sender, mut recipient) = std::os::unix::net::UnixStream::pair().unwrap();
    #[cfg(windows)]
    let (mut sender, mut recipient) = {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (recipient, _) = listener.accept().unwrap();
        (sender, recipient)
    };
    let wire = deliver_frame(&wire, &mut sender, &mut recipient).unwrap();
    receiver
        .receive_delivery(decode_sidecar(&wire).unwrap().message, MAX_BODY)
        .unwrap()
}

fn deliver_frame(
    wire: &[u8],
    sender: &mut impl std::io::Write,
    recipient: &mut impl std::io::Read,
) -> std::io::Result<Vec<u8>> {
    nacre_p2p::framing::write_frame(sender, wire)?;
    nacre_p2p::framing::read_frame(recipient)
}

#[test]
fn relay_delivery_checks_frame_length() {
    let body = [1, 2, 3];
    let frame = [3, 0, 0, 0, 1, 2, 3];
    let mut sent = Vec::new();
    assert_eq!(
        deliver_frame(&body, &mut sent, &mut &frame[..]).unwrap(),
        body
    );
    assert_eq!(sent, frame);
    assert_eq!(
        deliver_frame(&[], &mut sent, &mut &frame[..])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        deliver_frame(&body, &mut sent, &mut &frame[..frame.len() - 1])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

fn publication_bounds(relay: &Disputes, node: &Node, query: Find, proof: &[u8]) {
    let (inv, bytes) = relay.retained(node, query).unwrap().unwrap();
    assert_eq!(bytes, proof);
    let payload_bytes = envelope(inv, Some(bytes)).len();
    let inventory_bytes = envelope(inv, None).len();
    let prefix = encode_core(
        1,
        &CoreMessage::Join {
            channel: relay.channel().clone(),
        },
    )
    .unwrap()
    .len();
    let message_bytes = prefix + payload_bytes;
    for (envelope_limit, message_limit, inline) in [
        (payload_bytes - 1, MAX_BODY, false),
        (payload_bytes, MAX_BODY, true),
        (payload_bytes + 1, MAX_BODY, true),
        (MAX_BODY, message_bytes - 1, false),
        (MAX_BODY, message_bytes, true),
        (MAX_BODY, message_bytes + 1, true),
    ] {
        let message = relay
            .publish(node, query, envelope_limit, message_limit)
            .unwrap()
            .unwrap();
        assert!(encode_core(1, &message).unwrap().len() <= message_limit);
        let CoreMessage::Publish { payload, .. } = message else {
            panic!("expected publish")
        };
        assert_eq!(payload.inline(), inline.then_some(proof));
        assert_eq!(payload.inventory(), inv);
    }
    for (envelope_limit, message_limit, accepted) in [
        (inventory_bytes - 1, MAX_BODY, false),
        (inventory_bytes, MAX_BODY, true),
        (inventory_bytes + 1, MAX_BODY, true),
        (MAX_BODY, prefix + inventory_bytes - 1, false),
        (MAX_BODY, prefix + inventory_bytes, true),
        (MAX_BODY, prefix + inventory_bytes + 1, true),
    ] {
        let result = relay.publish(node, query, envelope_limit, message_limit);
        assert_eq!(result.is_ok(), accepted);
        if !accepted {
            assert!(matches!(
                result,
                Err(Failure::Encoding(Error::InvalidValue("inventory budget")))
            ));
        }
    }
}

fn row_proof(header: &BlockHeader, rows: &[Vec<u8>], ids: &[Hash], index: usize) -> Vec<u8> {
    let mut proof = 2u16.encode_to_vec();
    header.id().encode(&mut proof);
    proof.extend_from_slice(&rows[index]);
    ListProof::build(ids, index as u64)
        .unwrap()
        .encode(&mut proof);
    proof
}

#[cfg(unix)]
fn missing_model(relay: &Disputes, route: Route, node: &mut Node, path: &Path, genuine: &[u8]) {
    use std::fmt::Write as _;

    let model = traces().manifest(STAGE).unwrap();
    let digest = model
        .fields()
        .iter()
        .find_map(|(&digest, &size)| {
            (digest != nacre_store::zero_hash(size).unwrap()).then_some(digest)
        })
        .unwrap();
    let mut hex = String::new();
    for byte in digest {
        write!(&mut hex, "{byte:02x}").unwrap();
    }
    let field = path.join("model/chunks").join(&hex[..2]).join(&hex[2..]);
    let parked = path.join("unavailable-field");
    let received = relay
        .receive_copy(inventory(route.net, genuine), genuine)
        .unwrap();
    let at = received.location().unwrap().unwrap();
    let mut batch = Batch::new(relay, genuine.len());
    batch.push(A, &received).unwrap();
    std::fs::rename(&field, &parked).unwrap();
    let checked = batch.follow(node).unwrap();
    std::fs::rename(&parked, &field).unwrap();
    assert!(matches!(checked.selection, Err(Failure::Pending)));
    assert!(checked.upheld.is_empty());
    assert!(node.verdict(at.block, 0).is_none());
    assert!(node.evidence().next().is_none());
    let checked = batch.follow(node).unwrap();
    assert!(checked.selection.is_ok());
    assert!(!node.verdict(at.block, 0).unwrap().upheld);
}

struct LandingRows {
    offset: usize,
    rows: Vec<Vec<u8>>,
    first_guard: (usize, usize),
}

fn landing_rows(input: &BlockInput, genuine: &[u8]) -> LandingRows {
    // Locate the complete row table by its count and exact archived first row.
    let first = &genuine[34..67];
    let start = [VarU64(1544).encode_to_vec().as_slice(), first].concat();
    let (offset, start) = input
        .body
        .windows(start.len())
        .enumerate()
        .find(|&(_, bytes)| bytes == start)
        .unwrap();
    let mut reader = Reader::new(&input.body[offset + start.len() - first.len()..]);
    let mut rows = Vec::new();
    let mut first_guard = None;
    for index in 0..1544 {
        let bytes = reader.remaining_bytes();
        assert_eq!(u64::decode(&mut reader).unwrap(), 1);
        assert_eq!(usize::from(u16::decode(&mut reader).unwrap()), index);
        let kind = u8::decode(&mut reader).unwrap();
        u32::decode(&mut reader).unwrap();
        for _ in 0..2 {
            u64::decode(&mut reader).unwrap();
            List::<u64, 4>::decode(&mut reader).unwrap();
        }
        if kind >= 17 {
            let history_start = bytes.len() - reader.remaining();
            let left = List::<u32, 64>::decode(&mut reader).unwrap();
            List::<u32, 64>::decode(&mut reader).unwrap();
            if first_guard.is_none() {
                assert_eq!(left.as_slice()[0], 0);
                first_guard = Some((index, history_start + 1));
            }
        }
        rows.push(bytes[..bytes.len() - reader.remaining()].to_vec());
    }
    assert_eq!(reader.remaining(), 0);
    LandingRows {
        offset,
        rows,
        first_guard: first_guard.unwrap(),
    }
}

fn landing_row_ids(landing: u64, before: Hash, after: Hash, rows: &[Vec<u8>]) -> Vec<Hash> {
    let trace = traces().block(STAGE, landing).unwrap();
    let draw = parse_hash(trace.summary["improvement"]["draw"].as_str().unwrap()).unwrap();
    let context = [&[2, 0][..], &draw, &before, &after].concat();
    rows.iter()
        .map(|wire| {
            h(
                HashContext::ExamResult,
                &[context.as_slice(), wire].concat(),
            )
        })
        .collect()
}

fn guard_history(relay: &Disputes, route: Route, landing: u64, genuine: &[u8]) {
    let scratch = Scratch::new();
    let mut node = open(&scratch.0);
    let tokenizer =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 tokenizer directory");
    stage_prefix(&mut node, landing);
    let mut input = block(landing, None);
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let LandingRows {
        offset,
        mut rows,
        first_guard: (guard, first_id),
    } = landing_rows(&input, genuine);
    let before = node.tip().release.point.model;
    let ids = |rows: &[Vec<u8>]| landing_row_ids(landing, before, header.model, rows);
    let genuine_ids = ids(&rows);
    assert_eq!(merkle_root(&genuine_ids), header.item_root);
    assert_eq!(row_proof(&header, &rows, &genuine_ids, 0), genuine);

    node.retain_sibling(input.clone()).unwrap();
    // Keep both ScoreRows and the failed terminal verdict byte-identical.
    // The owner accepts the guard transcript's shape and reproduces the
    // causal history to detect the changed ID.
    rows[guard][first_id..first_id + 4].copy_from_slice(&1u32.to_le_bytes());
    let ids = ids(&rows);
    header.item_root = merkle_root(&ids);
    input.body.truncate(offset);
    VarU64(1544).encode(&mut input.body);
    for row in &rows {
        input.body.extend_from_slice(row);
    }
    header.body_id = h(HashContext::BlockBody, &input.body);
    let mut package = input.body.clone();
    for payload in input.payloads.values() {
        package.extend_from_slice(payload);
    }
    assert_eq!(package.len() as u64, header.package_bytes);
    assert!(package.len() <= nacre_p2p::transfer::PART_BYTES);
    header.part_root = merkle_root(&[package]);
    header.nonce = 0;
    loop {
        match header.verify_work(&route.genesis) {
            Ok(()) => break,
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("verify test work: {error}"),
        }
    }
    input.header = header.encode_to_vec();
    node.retain_sibling(input).unwrap();
    let proof = row_proof(&header, &rows, &ids, guard);
    let received = relay
        .receive_copy(inventory(route.net, &proof), &proof)
        .unwrap();
    let mut batch = Batch::new(relay, proof.len());
    batch.push(B, &received).unwrap();
    let pending = batch.follow(&mut node).unwrap();
    assert!(matches!(pending.selection, Err(Failure::Pending)));
    assert!(pending.upheld.is_empty());
    assert!(node.verdict(header.id(), guard).is_none());
    node.fixture_attach_tokenizer(nacre_text::Tokenizer::load(tokenizer).unwrap())
        .unwrap();
    let checked = batch.follow(&mut node).unwrap();
    assert!(checked.selection.is_ok());
    assert_eq!(
        checked.upheld.into_iter().collect::<Vec<_>>(),
        [ItemLocation {
            block: header.id(),
            index: guard as u64
        }]
    );
    assert_eq!(node.evidence().collect::<Vec<_>>(), [proof.as_slice()]);

    let scratch = Scratch::new();
    let mut equal = open(&scratch.0);
    equal
        .fixture_attach_tokenizer(
            nacre_text::Tokenizer::load(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap())
                .unwrap(),
        )
        .unwrap();
    stage_prefix(&mut equal, landing);
    let input = block(landing, None);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    equal.stage(input).unwrap();
    #[cfg(unix)]
    missing_model(relay, route, &mut equal, &scratch.0, genuine);
    // The last two real rows are the upper neighbor and the final leaf.
    // The transport probes above also exercise the first out-of-tree index.
    rows[guard][first_id..first_id + 4].copy_from_slice(&0u32.to_le_bytes());
    for index in [1542, 1543] {
        let proof = row_proof(&header, &rows, &genuine_ids, index);
        let received = relay
            .receive_copy(inventory(route.net, &proof), &proof)
            .unwrap();
        let mut batch = Batch::new(relay, proof.len());
        batch.push(B, &received).unwrap();
        assert!(batch.follow(&mut equal).unwrap().selection.is_ok());
        assert!(!equal.verdict(header.id(), index).unwrap().upheld);
    }

    let count = genuine_ids.len();
    let path_len = ListProof::build(&genuine_ids, 0)
        .unwrap()
        .encode_to_vec()
        .len();
    let mut ids = genuine_ids;
    ids.push([0; 32]);
    for leaves in [count - 1, count, count + 1] {
        let mut bytes = genuine[..genuine.len() - path_len].to_vec();
        ListProof::build(&ids[..leaves], 0)
            .unwrap()
            .encode(&mut bytes);
        let received = relay
            .receive_copy(inventory(route.net, &bytes), &bytes)
            .unwrap();
        let mut batch = Batch::new(relay, bytes.len());
        batch.push(B, &received).unwrap();
        let result = batch.follow(&mut equal).unwrap();
        assert!(result.upheld.is_empty());
        if leaves == count {
            assert!(result.selection.is_ok());
        } else {
            assert!(matches!(
                result.selection,
                Err(Failure::Invalid("filing position"))
            ));
        }
    }

    let finality =
        u64::try_from(ParameterTable::private_tiny().value(6, "Finality").unwrap()).unwrap();
    assert_eq!(finality, 24);
    let received = relay
        .receive_copy(inventory(route.net, genuine), genuine)
        .unwrap();
    let mut batch = Batch::new(relay, genuine.len());
    batch.push(A, &received).unwrap();
    for descendants in [finality - 1, finality, finality + 1] {
        equal.fixture_advance(landing + descendants, B).unwrap();
        let old = equal.checkpoint();
        assert_eq!(old.0, landing + descendants - finality);
        let checked = batch.follow(&mut equal).unwrap();
        assert!(checked.selection.unwrap().detach.is_empty());
        assert!(checked.upheld.is_empty());
        assert_eq!(equal.checkpoint(), old);
    }
}

#[test]
fn pilot_proofs_item_relay() {
    let genesis = traces().genesis().unwrap();
    let route = Route {
        genesis: genesis.hash(),
        net: Net {
            network: genesis.network.id(),
            fork: 0,
        },
    };
    let relay = Disputes::new(route).unwrap();
    let remote = Disputes::new(route).unwrap();
    transport_bounds(&relay, route);
    #[cfg(windows)]
    {
        use proofs::sync::{
            Error,
            retry::{Limits, Retry},
        };
        let hello = nacre_p2p::Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route,
            split: None,
            kinds: nacre_codec::List::new(vec![5, 6, 20, KIND]).unwrap(),
        };
        let limits = Limits {
            record_bytes: 0,
            waiters: 0,
            distinct_objects: 0,
            cached_objects: 0,
            cached_bytes: 0,
        };
        // The retry store opens on Windows too; a missing store is an I/O error.
        assert!(matches!(
            Retry::open(Path::new("unused"), hello, limits),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
    }

    let landing = traces().height(STAGE);
    let row = traces().block(STAGE, landing).unwrap();
    let cases = &row.summary["negative"];
    let proof = |n: usize| {
        wire(
            "ItemDispute",
            parse_hash(cases[n]["proof"].as_str().unwrap()).unwrap(),
        )
    };
    let sibling = |n: usize| parse_hash(cases[n]["block"].as_str().unwrap()).unwrap();
    let mismatch = proof(5);
    let genuine = proof(6);
    let target = sibling(5);
    let query = found_at(target, 0);
    let mut forged = query;
    forged.key = B;
    let inv = inventory(route.net, &mismatch);
    assert!(relay.recover(target, inv, Some(forged)).is_err());

    let (one, two, three) = (Scratch::new(), Scratch::new(), Scratch::new());
    let (mut origin, mut follower) = (open(&one.0), open(&two.0));
    stage_prefix(&mut origin, landing);
    origin.retain_sibling(block(landing, Some(target))).unwrap();
    let origin_tip = origin.tip();
    assert!(origin.dispute(B, &mismatch).unwrap());
    assert_eq!(origin.tip().release, origin_tip.release);
    assert_eq!(
        origin.tip().ledger.state().supply,
        origin_tip.ledger.state().supply
    );
    publication_bounds(&relay, &origin, query, &mismatch);
    assert!(
        relay
            .retained(&origin, found_at(target, 1))
            .unwrap()
            .is_none()
    );
    assert!(relay.retained(&origin, forged).is_err());
    let from_origin = deliver(&relay, &remote, &origin, query, A);
    assert_eq!(from_origin.inventory(), inv);
    assert_eq!(
        from_origin.location().unwrap(),
        Some(ItemLocation {
            block: target,
            index: 0
        })
    );
    let wrong_route = Disputes::new(Route {
        genesis: B,
        ..route
    })
    .unwrap();
    assert!(matches!(
        wrong_route.retained(&origin, query),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        Batch::new(&wrong_route, mismatch.len()).push(A, &from_origin),
        Err(Failure::WrongBranch)
    ));

    let mut queued = Batch::new(&relay, mismatch.len());
    queued.push(A, &from_origin).unwrap();
    let result = queued.follow(&mut follower).unwrap();
    assert!(matches!(result.selection, Err(Failure::Pending)));
    assert!(result.upheld.is_empty());
    assert!(follower.verdict(target, 0).is_none());

    let sibling_input = block(landing, Some(target));
    let header = BlockHeader::decode_exact(&sibling_input.header).unwrap();
    let mut recovery = relay.recover(target, inv, Some(query)).unwrap();
    assert!(
        recovery
            .retain(&relay, &mut follower, Default::default(), 0)
            .unwrap()
            .is_none()
    );
    assert!(
        recovery
            .stage(download(route, A, 5, target, &sibling_input.header))
            .unwrap()
    );
    assert_eq!(recovery.header().unwrap(), Some(header.clone()));
    let mut wrong_body = sibling_input.body.clone();
    *wrong_body.last_mut().unwrap() ^= 1;
    assert!(
        recovery
            .stage(download(route, A, 6, header.body_id, &wrong_body))
            .is_err()
    );
    assert!(
        recovery
            .stage(download(route, B, 6, header.body_id, &sibling_input.body))
            .unwrap()
    );
    let mut wrong_proof = mismatch.clone();
    *wrong_proof.last_mut().unwrap() ^= 1;
    assert!(
        recovery
            .stage(download(route, A, KIND, inv.id, &wrong_proof))
            .is_err()
    );
    assert!(
        recovery
            .stage(download(route, B, KIND, inv.id, &mismatch))
            .unwrap()
    );
    let bytes = sibling_input.header.len()
        + sibling_input.body.len()
        + sibling_input.payloads.values().map(Vec::len).sum::<usize>();
    assert!(matches!(
        recovery.retain(&relay, &mut follower, sibling_input.payloads.clone(), bytes),
        Err(Failure::Pending)
    ));
    stage_prefix(&mut follower, landing);
    assert!(matches!(
        recovery.retain(
            &relay,
            &mut follower,
            sibling_input.payloads.clone(),
            bytes - 1
        ),
        Err(Failure::StagingCapacity("item dispute input bytes"))
    ));
    recovery
        .retain(&relay, &mut follower, Default::default(), bytes)
        .unwrap()
        .unwrap();
    let pending = queued.follow(&mut follower).unwrap();
    assert!(matches!(pending.selection, Err(Failure::Pending)));
    assert!(pending.upheld.is_empty());
    assert!(follower.verdict(target, 0).is_none());
    let recovered = recovery
        .retain(&relay, &mut follower, sibling_input.payloads.clone(), bytes)
        .unwrap()
        .unwrap();
    recovery
        .retain(
            &relay,
            &mut follower,
            sibling_input.payloads.clone(),
            bytes + 1,
        )
        .unwrap()
        .unwrap();

    let mut wrong_index = relay
        .recover(target, inv, Some(found_at(target, 1)))
        .unwrap();
    for (kind, id, raw) in [
        (5, target, sibling_input.header.as_slice()),
        (6, header.body_id, sibling_input.body.as_slice()),
        (KIND, inv.id, mismatch.as_slice()),
    ] {
        wrong_index
            .stage(download(route, B, kind, id, raw))
            .unwrap();
    }
    assert!(matches!(
        wrong_index.retain(&relay, &mut follower, Default::default(), bytes),
        Err(Failure::Encoding(Error::InvalidValue(
            "item dispute Find index"
        )))
    ));

    let invalidator = relay
        .receive_copy(inventory(route.net, &wrong_proof), &wrong_proof)
        .unwrap();
    let mut invalid_batch = Batch::new(&relay, wrong_proof.len());
    invalid_batch.push(A, &invalidator).unwrap();
    assert!(matches!(
        invalid_batch.follow(&mut follower).unwrap().selection,
        Err(Failure::Invalid("filing path"))
    ));
    assert!(follower.verdict(target, 0).is_none());

    let genuine_inv = inventory(route.net, &genuine);
    let genuine_copy = relay.receive_copy(genuine_inv, &genuine).unwrap();
    let mut pending_and_valid = Batch::new(&relay, genuine.len() + 2 * mismatch.len());
    pending_and_valid.push(B, &genuine_copy).unwrap();
    pending_and_valid.push(A, &recovered).unwrap();
    pending_and_valid.push(B, &from_origin).unwrap();
    let previous = follower.tip();
    let checked = pending_and_valid.follow(&mut follower).unwrap();
    assert!(matches!(checked.selection, Err(Failure::Pending)));
    assert_eq!(
        checked.upheld.into_iter().collect::<Vec<_>>(),
        [ItemLocation {
            block: target,
            index: 0
        }]
    );
    assert_eq!(
        follower.evidence().collect::<Vec<_>>(),
        [mismatch.as_slice()]
    );
    let incorrect = invalid_batch.follow(&mut follower).unwrap();
    assert!(matches!(
        incorrect.selection,
        Err(Failure::Invalid("filing path"))
    ));
    assert!(incorrect.upheld.is_empty());
    assert_eq!(follower.tip().release, previous.release);
    assert_eq!(
        follower.tip().ledger.state().supply,
        previous.ledger.state().supply
    );

    follower.retain_sibling(block(landing, None)).unwrap();
    let retried = pending_and_valid.follow(&mut follower).unwrap();
    assert!(retried.selection.is_ok());
    assert!(retried.upheld.is_empty());
    let verdict = follower.verdict(sibling(6), 0).unwrap();
    assert!(!verdict.upheld);
    assert_eq!(verdict.proof, genuine);
    assert!(
        relay
            .retained(&follower, found_at(sibling(6), 0))
            .unwrap()
            .is_none()
    );

    #[cfg(unix)]
    {
        let store = Scratch::new();
        let mut replacement = open(&store.0);
        transfers::check(
            &relay,
            route,
            &mut replacement,
            query,
            &mismatch,
            &block(landing, Some(target)),
            landing,
        );
        let mut batch = Batch::new(&relay, mismatch.len());
        batch.push(B, &from_origin).unwrap();
        assert_eq!(batch.follow(&mut replacement).unwrap().upheld.len(), 1);
    }

    let from_follower = deliver(&remote, &relay, &follower, query, B);
    let mut replayed = Batch::new(&relay, mismatch.len());
    replayed.push(B, &from_follower).unwrap();
    let repeated = replayed.follow(&mut origin).unwrap();
    assert!(
        repeated
            .selection
            .expect("origin replays the relay")
            .detach
            .is_empty()
    );
    assert!(repeated.upheld.is_empty());

    let mut opposite = open(&three.0);
    stage_prefix(&mut opposite, landing);
    opposite.retain_sibling(sibling_input).unwrap();
    let mut reversed = Batch::new(&relay, genuine.len() + mismatch.len());
    reversed.push(A, &from_origin).unwrap();
    reversed.push(B, &genuine_copy).unwrap();
    let reverse = reversed.follow(&mut opposite).unwrap();
    assert!(matches!(reverse.selection, Err(Failure::Pending)));
    assert_eq!(reverse.upheld.len(), 1);
    assert_eq!(
        opposite.evidence().collect::<Vec<_>>(),
        [mismatch.as_slice()]
    );

    for node in [&mut origin, &mut follower, &mut opposite] {
        assert!(matches!(
            node.stage(block(landing, Some(target))),
            Err(Failure::Mismatch(id)) if id == target
        ));
    }

    for (node, path) in [(origin, &one.0), (follower, &two.0), (opposite, &three.0)] {
        let before = node.tip().release;
        assert_eq!(count_outcomes(path, &mismatch), 1);
        drop(node);
        let mut reopened = open(path);
        assert_eq!(reopened.tip().release, before);
        assert_eq!(
            reopened.evidence().collect::<Vec<_>>(),
            [mismatch.as_slice()]
        );
        let repeated = replayed.follow(&mut reopened).unwrap();
        assert!(
            repeated
                .selection
                .expect("reopened archive replays the relay")
                .detach
                .is_empty()
        );
        assert!(repeated.upheld.is_empty());
        assert_eq!(reopened.verdict(target, 0).unwrap().proof, mismatch);
        assert_eq!(count_outcomes(path, &mismatch), 1);
    }

    guard_history(&relay, route, landing, &genuine);
}

#[test]
fn pilot_proofs_item_relay_budgets() {
    let genesis = traces().genesis().unwrap();
    let route = Route {
        genesis: genesis.hash(),
        net: Net {
            network: genesis.network.id(),
            fork: 0,
        },
    };
    let relay = Disputes::new(route).unwrap();
    let landing = traces().height(STAGE);
    let trace = traces().block(STAGE, landing).unwrap();
    let cases = &trace.summary["negative"];
    let proof = |n: usize| {
        wire(
            "ItemDispute",
            parse_hash(cases[n]["proof"].as_str().unwrap()).unwrap(),
        )
    };
    let bad = parse_hash(cases[5]["block"].as_str().unwrap()).unwrap();
    let genuine = proof(6);
    let input = block(landing, None);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let good = header.id();
    let first = ItemLocation {
        block: bad,
        index: 0,
    };
    let window_ns = Duration::from_secs(60).as_nanos();
    let start = window_ns;
    DISPUTE_TIME.set(start);

    let scratch = Scratch::new();
    let mut node = open_with_dispute_clock(&scratch.0);
    let tokenizer =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 tokenizer directory");
    nacre_text::Tokenizer::load(tokenizer).expect("all three profile 0 artifacts");
    assert!(matches!(
        relay.checked_sibling_charge(&node, first),
        Err(Failure::NotFound)
    ));
    assert!(matches!(node.dispute_usage(A, bad), Err(Failure::NotFound)));
    stage_prefix(&mut node, landing);
    let LandingRows { rows, .. } = landing_rows(&input, &genuine);
    let ids = landing_row_ids(landing, node.tip().release.point.model, header.model, &rows);
    assert_eq!(merkle_root(&ids), header.item_root);
    assert_eq!(row_proof(&header, &rows, &ids, 0), genuine);
    node.retain_sibling(block(landing, Some(bad))).unwrap();
    node.retain_sibling(input.clone()).unwrap();
    assert!(matches!(
        relay.checked_sibling_charge(&node, first),
        Err(Failure::Unverified)
    ));
    let zero = node.dispute_usage(A, bad).unwrap();
    assert_eq!((zero.peer, zero.target), (0, 0));

    let operations = [
        (A, bad, 0, proof(5)),
        (B, good, 0, genuine),
        (A, good, 1, row_proof(&header, &rows, &ids, 1)),
        (A, good, 2, row_proof(&header, &rows, &ids, 2)),
    ];
    let charges = operations.map(|(peer, block, index, proof)| {
        let other_peer = if peer == A { B } else { A };
        let other_target = if block == good { bad } else { good };
        let before = node.dispute_usage(peer, block).unwrap();
        let other = node.dispute_usage(other_peer, other_target).unwrap();
        let (sender, received) = cross_delivery(
            &relay,
            SidecarMessage::Deliver {
                channel: relay.channel().clone(),
                from_peer: peer,
                payload: nacre_p2p::Payload::new(envelope(
                    inventory(route.net, &proof),
                    Some(&proof),
                ))
                .unwrap(),
            },
        );
        assert_eq!(sender, peer);
        let location = ItemLocation { block, index };
        assert_eq!(received.location().unwrap(), Some(location));
        let mut batch = Batch::new(&relay, proof.len());
        batch.push(sender, &received).unwrap();
        let result = batch.follow(&mut node).unwrap();
        let selection = result.selection.unwrap();
        assert!(selection.attach.is_empty() && selection.detach.is_empty());
        if block == bad {
            assert_eq!(result.upheld, [location]);
        } else {
            assert!(result.upheld.is_empty());
        }

        let after = node.dispute_usage(peer, block).unwrap();
        let work = after.peer.checked_sub(before.peer).unwrap();
        assert!(work > 0);
        assert_eq!(after.target.checked_sub(before.target), Some(work));
        let charge = relay.checked_sibling_charge(&node, location).unwrap();
        assert_eq!(charge.0, work);
        assert_eq!(before.checked_charge(work, charge.1).unwrap(), after);
        assert_eq!(node.dispute_usage(other_peer, other_target).unwrap(), other);

        // A fresh peer relaying an authenticated duplicate consumes no work.
        let mut replay = Batch::new(&relay, proof.len());
        replay.push(other_peer, &received).unwrap();
        let result = replay.follow(&mut node).unwrap();
        assert!(result.selection.is_ok() && result.upheld.is_empty());
        assert_eq!(node.dispute_usage(peer, block).unwrap(), after);
        assert_eq!(node.dispute_usage(other_peer, other_target).unwrap(), other);
        charge
    });

    let [
        (work, limit),
        (good_first, _),
        (good_second, _),
        (good_third, _),
    ] = charges;
    let a_good = node.dispute_usage(A, good).unwrap();
    assert_eq!(a_good.peer, work + good_second + good_third);
    assert_eq!(a_good.target, good_first + good_second + good_third);
    let b_bad = node.dispute_usage(B, bad).unwrap();
    assert_eq!((b_bad.peer, b_bad.target), (good_first, work));
    let a_bad = node.dispute_usage(A, bad).unwrap();
    assert!(work > 1 && work + 1 < limit);

    // Synthetic prior totals put the measured row at the active owner limit
    // through the arithmetic used by the live meter.
    for peer_bound in [true, false] {
        for total in [limit - 1, limit, limit + 1] {
            let mut used = zero;
            if peer_bound {
                used.peer = total - work;
            } else {
                used.target = total - work;
            }
            let projected = used.checked_charge(work, limit);
            if total <= limit {
                let projected = projected.unwrap();
                let expected = if peer_bound {
                    (total, work)
                } else {
                    (work, total)
                };
                assert_eq!((projected.peer, projected.target), expected);
            } else {
                assert!(matches!(projected, Err(Failure::RateLimited)));
            }
        }

        let mut used = zero;
        if peer_bound {
            used.peer = u128::MAX - work;
        } else {
            used.target = u128::MAX - work;
        }
        assert!(used.checked_charge(work - 1, u128::MAX).is_ok());
        assert!(used.checked_charge(work, u128::MAX).is_ok());
        assert!(matches!(
            used.checked_charge(work + 1, u128::MAX),
            Err(Failure::RateLimited)
        ));
    }

    assert_eq!(zero.checked_charge(0, 0).unwrap(), zero);
    assert!(matches!(
        zero.checked_charge(1, 0),
        Err(Failure::RateLimited)
    ));
    for available in [work - 1, work, work + 1] {
        let result = zero.checked_charge(work, available);
        if available < work {
            assert!(matches!(result, Err(Failure::RateLimited)));
        } else {
            let charged = result.unwrap();
            assert_eq!((charged.peer, charged.target), (work, work));
        }
    }

    let demand = good_first + good_second + good_third;
    let run = |available| {
        [good_first, good_second, good_third]
            .into_iter()
            .try_fold(zero, |used, work| used.checked_charge(work, available))
    };
    assert!(matches!(run(good_first), Err(Failure::RateLimited)));
    assert!(matches!(run(demand - 1), Err(Failure::RateLimited)));
    for available in [demand, demand + 1] {
        let charged = run(available).unwrap();
        assert_eq!((charged.peer, charged.target), (demand, demand));
    }

    drop(node);
    for (elapsed, expected) in [
        (window_ns - 1, [a_good, b_bad, a_bad]),
        (window_ns, [zero; 3]),
        (window_ns + 1, [zero; 3]),
    ] {
        DISPUTE_TIME.set(start + elapsed);
        let reopened = open_with_dispute_clock(&scratch.0);
        assert_eq!(
            relay.checked_sibling_charge(&reopened, first).unwrap(),
            charges[0]
        );
        assert_eq!(
            [(A, good), (B, bad), (A, bad)]
                .map(|(peer, block)| reopened.dispute_usage(peer, block).unwrap()),
            expected,
            "elapsed {elapsed} ns"
        );
    }
    assert_eq!(count_outcomes(&scratch.0, &proof(5)), 1);

    let submit = |node: &mut Node, peer, proof: &[u8]| {
        let delivery = SidecarMessage::Deliver {
            channel: relay.channel().clone(),
            from_peer: peer,
            payload: nacre_p2p::Payload::new(envelope(inventory(route.net, proof), Some(proof)))
                .unwrap(),
        };
        let (sender, received) = cross_delivery(&relay, delivery);
        assert_eq!(sender, peer);
        let mut batch = Batch::new(&relay, proof.len());
        batch.push(sender, &received).unwrap();
        let outcome = batch.follow(node).unwrap();
        assert!(outcome.upheld.is_empty());
        outcome.selection
    };

    // Measure the real demands on the first coordinator. The boundary store
    // has the same siblings but has never seen these authenticated rows.
    let mut reference = open_with_dispute_clock(&scratch.0);
    let boundary_rows = (3..9)
        .map(|index| {
            let proof = row_proof(&header, &rows, &ids, index);
            submit(&mut reference, A, &proof).unwrap();
            let location = ItemLocation {
                block: good,
                index: index as u64,
            };
            let (work, limit) = relay.checked_sibling_charge(&reference, location).unwrap();
            (index, proof, work, limit)
        })
        .collect::<Vec<_>>();
    drop(reference);

    let boundary = Scratch::new();
    let mut node = open_with_dispute_clock(&boundary.0);
    stage_prefix(&mut node, landing);
    node.retain_sibling(block(landing, Some(bad))).unwrap();
    node.retain_sibling(input).unwrap();
    let snapshot = boundary.0.join("chain/dispute-usage.v1");
    node.fixture_charge_dispute_usage(A, good, 0, 0).unwrap();
    assert!(matches!(
        node.fixture_charge_dispute_usage(A, good, 1, 0),
        Err(Failure::RateLimited)
    ));
    assert!(!snapshot.try_exists().unwrap());
    for (case, ((index, proof, work, limit), (peer_bound, edge))) in boundary_rows
        .into_iter()
        .zip([
            (true, -1),
            (true, 0),
            (true, 1),
            (false, -1),
            (false, 0),
            (false, 1),
        ])
        .enumerate()
    {
        let opened = start + (case as u128 + 2) * window_ns;
        DISPUTE_TIME.set(opened);
        let total = limit.checked_add_signed(edge).unwrap();
        let prior = total - work;
        let (seed_peer, seed_target) = if peer_bound { (A, bad) } else { (B, good) };
        assert_eq!(node.dispute_usage(A, good).unwrap(), zero);
        node.fixture_charge_dispute_usage(seed_peer, seed_target, prior, limit)
            .unwrap();
        let before = node.dispute_usage(A, good).unwrap();
        let separate = node.dispute_usage(seed_peer, seed_target).unwrap();
        let stored = std::fs::read(&snapshot).unwrap();
        drop(node);

        DISPUTE_TIME.set(opened + 1);
        node = open_with_dispute_clock(&boundary.0);
        assert_eq!(node.dispute_usage(A, good).unwrap(), before);
        assert_eq!(
            node.dispute_usage(seed_peer, seed_target).unwrap(),
            separate
        );
        if edge <= 0 {
            if case == 0 {
                node.fixture_interrupt_dispute_usage_write();
                assert!(matches!(
                    submit(&mut node, A, &proof),
                    Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted
                ));
                assert!(node.verdict(good, index).is_none());
                assert_eq!(std::fs::read(&snapshot).unwrap(), stored);
                assert!(matches!(node.dispute_usage(A, good), Err(Failure::Pending)));
            }
            submit(&mut node, A, &proof).unwrap();
            let actual = node.dispute_usage(A, good).unwrap();
            let expected = if peer_bound {
                (total, work)
            } else {
                (work, total)
            };
            assert_eq!((actual.peer, actual.target), expected);
        } else {
            for attempt in [2, 3] {
                DISPUTE_TIME.set(opened + attempt);
                assert!(matches!(
                    submit(&mut node, A, &proof),
                    Err(Failure::RateLimited)
                ));
                assert_eq!(node.dispute_usage(A, good).unwrap(), before);
                assert_eq!(
                    node.dispute_usage(seed_peer, seed_target).unwrap(),
                    separate
                );
                assert!(node.verdict(good, index).is_none());
                assert_eq!(std::fs::read(&snapshot).unwrap(), stored);
            }
            if peer_bound {
                // The rejected peer spent nothing, and a peer with room can
                // submit the exact same row inside the same window.
                submit(&mut node, B, &proof).unwrap();
                let retry = node.dispute_usage(B, good).unwrap();
                assert_eq!((retry.peer, retry.target), (work, work));
                assert_eq!(node.dispute_usage(A, bad).unwrap(), separate);
            } else {
                drop(node);
                DISPUTE_TIME.set(opened + window_ns);
                node = open_with_dispute_clock(&boundary.0);
                assert_eq!(node.dispute_usage(A, good).unwrap(), zero);
                submit(&mut node, A, &proof).unwrap();
                let retry = node.dispute_usage(A, good).unwrap();
                assert_eq!((retry.peer, retry.target), (work, work));
            }
        }
        assert!(node.verdict(good, index).is_some());
        println!(
            "dispute reopen peer bound={peer_bound} projected={total} limit={limit} work={work}"
        );
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A well-formed ItemDispute 3 of a generated row (kind 25) with zero
/// scores and IDs and a path of exact depth. No node has its target.
fn active_proof(
    target: Hash,
    (comparison, position): (u64, u64),
    histories: [usize; 2],
    (index, count): (u64, u64),
) -> Vec<u8> {
    let mut wire = 3u16.encode_to_vec();
    target.encode(&mut wire);
    comparison.encode(&mut wire);
    position.encode(&mut wire);
    25u8.encode(&mut wire);
    0u32.encode(&mut wire);
    for _ in 0..2 {
        0u64.encode(&mut wire);
        VarU64(0).encode(&mut wire);
    }
    for history in histories {
        VarU64(history as u64).encode(&mut wire);
        wire.resize(wire.len() + 4 * history, 0);
    }
    (0..=64)
        .find_map(|depth| ListProof::new(index, count, vec![[9; 32]; depth]).ok())
        .unwrap()
        .encode(&mut wire);
    wire
}

/// Announce `proof` on one relay and deliver the signed gossip to another.
fn gossip(sender: &Disputes, receiver: &Disputes, route: Route, proof: &[u8]) -> Received {
    let message = sender
        .reply(inventory(route.net, proof), proof, MAX_BODY, MAX_BODY)
        .unwrap();
    let wire = encode_core(1, &message).unwrap();
    let CoreMessage::Publish { channel, payload } = decode_core(&wire).unwrap().message else {
        panic!("expected publish");
    };
    let (from, received) = cross_delivery(
        receiver,
        SidecarMessage::Deliver {
            channel,
            from_peer: A,
            payload,
        },
    );
    assert_eq!(from, A);
    received
}

/// Network relay of ItemDispute 3. A copy within the inline cap travels in
/// the gossip; a larger one is announced by inventory and fetched complete.
/// Either way its location is the target and the path's flat leaf index,
/// and the exact bytes reach the follower's coordinator, which binds them
/// only to an installed policy-1 target and otherwise waits with no
/// verdict. The order crate's relay test judges relayed bytes on a node
/// that has the target installed.
#[test]
fn pilot_proofs_item_relay_v3() {
    let genesis = traces().genesis().unwrap();
    let route = Route {
        genesis: genesis.hash(),
        net: Net {
            network: genesis.network.id(),
            fork: 0,
        },
    };
    let relay = Disputes::new(route).unwrap();
    let remote = Disputes::new(route).unwrap();
    let scratch = Scratch::new();
    let mut node = open(&scratch.0);
    let follow = |node: &mut Node, received: &Received, bytes: usize| {
        let mut batch = Batch::new(&relay, bytes);
        batch.push(A, received).unwrap();
        let result = batch.follow(node).unwrap();
        assert!(matches!(result.selection, Err(Failure::Pending)));
        assert!(result.upheld.is_empty());
    };

    // The reference's T3 complaints over a 2104-row policy-1 landing, a
    // later comparison (flat index R + position, not 1544 + position) and a
    // copy at the inline cap all travel inline.
    let forks: serde_json::Value = serde_json::from_str(include_str!(
        "../../../reference/traces-node/forks/forks.json"
    ))
    .unwrap();
    let mut inline = Vec::new();
    for name in ["equal", "unequal", "thinking"] {
        let case = &forks["collection"][name];
        let target = &forks["blocks"][case["target"].as_str().unwrap()]["id"];
        let location = ItemLocation {
            block: hex(target.as_str().unwrap()).try_into().unwrap(),
            index: case["index"].as_u64().unwrap(),
        };
        inline.push((hex(case["proof"].as_str().unwrap()), location));
    }
    let later = ItemLocation {
        block: [7; 32],
        index: 2104 + 1544,
    };
    inline.push((
        active_proof(later.block, (2, 1544), [1, 1], (later.index, 2 * 2104)),
        later,
    ));
    let cap = ItemLocation {
        block: [8; 32],
        index: 1544,
    };
    let at_cap = active_proof(cap.block, (1, 1544), [271, 271], (cap.index, 2104));
    assert_eq!(at_cap.len(), INLINE_BYTES);
    inline.push((at_cap, cap));
    for (proof, location) in &inline {
        let received = gossip(&remote, &relay, route, proof);
        assert_eq!(received.inventory(), inventory(route.net, proof));
        assert_eq!(received.location().unwrap(), Some(*location));
        follow(&mut node, &received, proof.len());
        assert!(
            node.verdict(location.block, location.index as usize)
                .is_none()
        );
    }

    // Above the inline cap the gossip names only the inventory, which
    // locates nothing yet. The follower fetches the complete copy; it is
    // framed and bounded as policy 1 reads it, its digest is checked, and
    // the batch queue holds all of its bytes.
    let location = ItemLocation {
        block: [9; 32],
        index: 1544,
    };
    let above = active_proof(location.block, (1, 1544), [64, 63], (1544, u64::MAX));
    assert_eq!(above.len(), INLINE_BYTES + 2);
    let largest = active_proof(location.block, (1, 1544), [16128, 16128], (1544, u64::MAX));
    assert_eq!(largest.len() as u64, ACTIVE_BYTES);
    for proof in [&above, &largest] {
        let inv = inventory(route.net, proof);
        let announced = gossip(&remote, &relay, route, proof);
        assert_eq!(announced.inventory(), inv);
        assert_eq!(announced.location().unwrap(), None);
        assert!(matches!(
            Batch::new(&relay, proof.len()).push(A, &announced),
            Err(Failure::Pending)
        ));
        let mut damaged = proof.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(relay.receive_copy(inv, &damaged).is_err());
        let copy = relay.receive_copy(inv, proof).unwrap();
        assert_eq!(copy.inventory(), inv);
        assert_eq!(copy.location().unwrap(), Some(location));
        assert!(matches!(
            Batch::new(&relay, proof.len() - 1).push(A, &copy),
            Err(Failure::StagingCapacity("item dispute queue bytes"))
        ));
        follow(&mut node, &copy, proof.len());
        #[cfg(unix)]
        for received in transfers::bulk(&relay, route, proof, location) {
            assert_eq!(received.inventory(), inv);
            assert_eq!(received.location().unwrap(), Some(location));
            follow(&mut node, &received, proof.len());
        }
    }
    // One byte over the envelope is refused by its inventory.
    let mut over = largest.clone();
    over.push(0);
    assert!(matches!(
        relay.receive_copy(inventory(route.net, &over), &over),
        Err(Error::InvalidValue("item dispute inventory"))
    ));
    assert!(node.verdict(location.block, 1544).is_none());
    assert_eq!(node.evidence().count(), 0);
}
