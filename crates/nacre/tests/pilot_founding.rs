//! Founding history service over loopback (spec 16, 11 §§2 and 6). Two
//! supervised Bare children negotiate `nacre-data/8` with Hello 8 first. The
//! follower's own copy and proof paths fetch real BlockHeader 8 and
//! BlockBody 8 records, an edit payload in several parts, the target
//! Manifest and Chunk records of a coverage page supplement, which the
//! node's own assembler rebuilds against the parent model, and package part
//! proofs, and an independent replay of the founding framing checks each of
//! them. A node on `nacre-data/7` for the same route is never admitted, a
//! withheld payload and a restarted follower transport recover, and a copy
//! with an older selector or a wrong Chunk record is refused before use.
//! Requires a loopback-only host and the pinned Bare runtime.
#![cfg(unix)]

#[path = "../src/sync.rs"]
#[allow(dead_code, reason = "This pilot drives only the copy and proof paths")]
mod sync;

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, BufRead, BufReader, Read},
    net::UdpSocket,
    os::unix::{fs::DirBuilderExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use nacre_codec::{
    Decode, Encode, Hash, HashContext, List, ListProof, Reader, VarU64,
    exam::{self, DrawReceipt, SafetyDispute, SafetyDrawReceipt, SafetyItem, ScoreRow},
    h, merkle_empty, merkle_root,
};
use nacre_order::{
    BlockHeader, BlockVersion, DelayProof, HeaderEnvelope, OrderParameters, founding,
    node::{BlockInput, coverage},
};
use nacre_p2p::{
    AckStatus, Channel, Control, CoreMessage, Data, DataProtocol, DisputedHistory, Download, Find,
    Get, Hello, Inv, Locate, Net, Part, Payload, Route, Sidecar, SidecarConfig, SidecarMessage,
    StagingQuota,
    gossip::{WireProfile, gossip_id, possible_length, transport_hasher},
    message::founding as data8,
    sample::{SampleHeader, verify_part},
    transfer::PART_BYTES,
};
use nacre_store::{Chunk, Manifest, zero_hash};

const WAIT: Duration = Duration::from_secs(60);
const NET: Net = Net {
    network: 4,
    fork: 0,
};
const GENESIS: Hash = [0x47; 32];
const ROUTE: Route = Route {
    net: NET,
    genesis: GENESIS,
};
/// Owner copies, a page supplement's Chunk records and Manifest, edit
/// payloads and package part proofs.
const KINDS: [u8; 6] = [5, 6, 16, 17, 20, 71];
const PROOF: u8 = 71;
const PAYLOAD_BYTES: usize = 2 * PART_BYTES + 1234;
const HEADER_BYTES: u64 = 65_536;
const BLOCK_TX: u64 = 8192;
const LIMITS: founding::BodyLimits = founding::BodyLimits {
    registrations: 4,
    transactions: 8192,
    items: founding::ROWS * 9,
    segments: 4,
    winners: 8,
    authority_bytes: 32_768,
};

#[test]
fn founding_parameter_table_passes_inventory_and_transfer() {
    let prepared = nacre_rules::ParameterTable::private_tiny().encode_to_vec();
    let founding = nacre_rules::ParameterTable::founding_tiny(nacre_rules::SafetyMoney::default())
        .unwrap()
        .encode_to_vec();
    let protocols = [DataProtocol::Origin, DataProtocol::Founding];
    for (index, raw) in [&prepared, &founding].into_iter().enumerate() {
        assert_eq!(raw.len(), [11_934, 13_137][index]);
        let inv = owner_inventory(32, HashContext::Parameters, raw);
        Control::Inv(inv).check_protocol(protocols[index]).unwrap();
        assert!(
            Control::Inv(inv)
                .check_protocol(protocols[1 - index])
                .is_err()
        );
        assert_eq!(gossip_id(NET, inv.kind, raw).unwrap(), inv.id);
        assert_eq!(complete_download(inv, raw).finish().unwrap().unwrap(), *raw);
        protocols[index]
            .check_first_part(32, inv.length, raw)
            .unwrap();
        assert!(
            protocols[1 - index]
                .check_first_part(32, inv.length, raw)
                .is_err()
        );
        assert!(!possible_length(32, inv.length - 1));
        assert!(!possible_length(32, inv.length + 1));
        let mut malformed = raw.clone();
        malformed[0] = 0;
        assert!(gossip_id(NET, 32, &malformed).is_err());
        assert!(
            protocols[index]
                .check_first_part(32, inv.length, &malformed)
                .is_err()
        );
    }
}

#[test]
fn founding_draw_passes_inventory_and_historical_framing() {
    let mut rows = Vec::new();
    for (kind, quota) in exam::QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(rows.len() as u64).to_le_bytes());
            rows.push(exam::Row {
                kind: kind as u8,
                i,
                family: id,
                problem: id,
                start: 0,
            });
        }
    }
    let draw = SafetyDrawReceipt(DrawReceipt {
        seed: [1; 32],
        pool: [2; 32],
        rows: List::new(rows).unwrap(),
    });
    let raw = draw.encode_to_vec();
    assert_eq!(raw.len(), 112_783);
    let inv = owner_inventory(31, HashContext::ExamItems, &raw);
    assert_eq!(complete_download(inv, &raw).finish().unwrap().unwrap(), raw);
    DataProtocol::Founding
        .check_first_part(31, inv.length, &raw)
        .unwrap();
    inv.check_historical_copy(ROUTE, NET, WireProfile::Safety, &raw)
        .unwrap();
    assert!(inv.check_historical_length(WireProfile::Prepared).is_err());
    assert!(inv.check_historical_length(WireProfile::Active).is_err());
    assert!(inv.check_historical_length(WireProfile::Safety).is_ok());
    for (offset, value) in [(66, 2), (68, 7), (71, 1)] {
        let mut malformed = raw.clone();
        malformed[offset] = value;
        let inv = owner_inventory(31, HashContext::ExamItems, &malformed);
        assert!(
            inv.check_historical_copy(ROUTE, NET, WireProfile::Safety, &malformed)
                .is_err()
        );
        assert!(
            DataProtocol::Founding
                .check_first_part(31, inv.length, &malformed)
                .is_err()
        );
    }
}

#[test]
fn founding_inline_blocks_and_ancestry_preserve_origin_framing() {
    let history = History::new();
    let raw = &history.objects[&(5, history.ids[1])];
    let channel = Channel::new("nacre/4/0/blocks".into()).unwrap();
    let (_, page, _) = page_candidate();
    let paged = page_body(&page);
    for (kind, context, bytes) in [
        (5, HashContext::BlockHeader, raw.as_slice()),
        (6, HashContext::BlockBody, founding::EMPTY_BODY.as_slice()),
        (6, HashContext::BlockBody, paged.as_slice()),
    ] {
        let inv = owner_inventory(kind, context, bytes);
        let gossip = Payload::announce(&channel, inv, Some(bytes), 16_384).unwrap();
        assert!(gossip.inline().is_some_and(|inline| inline == bytes));
        inv.check_historical_copy(ROUTE, NET, WireProfile::Safety, bytes)
            .unwrap();
        assert!(
            inv.check_historical_copy(ROUTE, NET, WireProfile::Prepared, bytes)
                .is_err()
        );
    }

    // A page whose supplement length overflows package_bytes.
    let mut overflow = paged.clone();
    let at = overflow.len() - 8;
    overflow[at..].copy_from_slice(&u64::MAX.to_le_bytes());
    let inv = owner_inventory(6, HashContext::BlockBody, &overflow);
    assert!(
        inv.check_historical_copy(ROUTE, NET, WireProfile::Safety, &overflow)
            .is_err()
    );
    assert!(Payload::announce(&channel, inv, Some(&overflow), 16_384).is_err());

    let previous = HeaderEnvelope::new(
        BlockVersion::Active,
        BlockHeader::decode_founding(raw, HEADER_BYTES, BLOCK_TX).unwrap(),
    )
    .encode_to_vec();
    let mut ancestry = founding::VERSION.encode_to_vec();
    GENESIS.encode(&mut ancestry);
    VarU64(2).encode(&mut ancestry);
    ancestry.extend(&previous);
    ancestry.extend(raw);
    let verify_ancestry = |bytes: &[u8]| {
        inventory(56, bytes).check_historical_copy(ROUTE, NET, WireProfile::Safety, bytes)
    };
    assert_eq!(
        data8::ancestry(&ancestry).unwrap(),
        [previous.as_slice(), raw.as_slice()]
    );
    verify_ancestry(&ancestry).unwrap();
    let mut bad = ancestry.clone();
    bad[35 + previous.len()] = 7;
    assert!(verify_ancestry(&bad).is_err());
    let mut bad = ancestry.clone();
    bad[35 + 10] ^= 1;
    assert!(verify_ancestry(&bad).is_err());
    ancestry.push(0);
    assert!(verify_ancestry(&ancestry).is_err());

    let landing = &history.objects[&(5, history.ids[2])];
    let landing = BlockHeader::decode_founding(landing, HEADER_BYTES, BLOCK_TX).unwrap();
    let body = &history.objects[&(6, landing.body_id)];
    let verify_body = |bytes: &[u8]| {
        owner_inventory(6, HashContext::BlockBody, bytes).check_historical_copy(
            ROUTE,
            NET,
            WireProfile::Safety,
            bytes,
        )
    };
    verify_body(body).unwrap();
    let rows: Vec<_> = (0..founding::ROWS).map(|p| item(1, p)).collect();
    let count_at = body.len() - 3 - rows.iter().map(Vec::len).sum::<usize>();
    let mut repair = body.clone();
    repair[5] = 0; // No improvement.
    repair.insert(6, 1); // Present repair, followed by the same edit frame.
    repair.remove(count_at); // Remove the original absent-repair flag.
    verify_body(&repair).unwrap();
    let mut legacy_width = body[..count_at].to_vec();
    VarU64(exam::DRAW_ROWS as u64).encode(&mut legacy_width);
    for row in &rows[..exam::DRAW_ROWS] {
        legacy_width.extend(row);
    }
    legacy_width.push(0);
    assert!(verify_body(&legacy_width).is_err());
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(verify_body(&trailing).is_err());
    let mut coverage = founding::EMPTY_BODY.to_vec();
    *coverage.last_mut().unwrap() = 1;
    founding::Page {
        model: [8; 32],
        from: 4,
        manifest_bytes: 10,
        chunk_count: 1,
        chunk_bytes: 10,
    }
    .encode(&mut coverage);
    verify_body(&coverage).unwrap();
    coverage.pop();
    assert!(verify_body(&coverage).is_err());

    let mut registration = founding::VERSION.encode_to_vec();
    VarU64(1).encode(&mut registration);
    let mut declaration = 2u16.encode_to_vec();
    declaration.extend([0; 11]); // Rebase flag, units, change count and use count.
    let author = [3; 32];
    registration.extend(
        nacre_rules::PledgedCore {
            context: nacre_rules::trials::TrainingContext {
                net: (NET.network, NET.fork),
                anchor: GENESIS,
                start: 1,
                trial: 1,
            },
            rules: [4; 32],
            pool: [5; 32],
            author,
            payer: author,
            hidden: [6; 32],
            bounty: None,
            expected: None,
            declaration: &declaration,
            fee: 0,
            deposit: 1,
            repair_only: false,
            stamp: 0,
        }
        .wire(),
    );
    registration.extend([5, 1, 0, 0, 0, 0, 0]); // Author authority and absent sponsor.
    let pledge_at = registration.len();
    registration.extend([5, 1, 0, 0, 0, 0]); // Pledge authority.
    registration.extend(&founding::EMPTY_BODY[3..]);
    verify_body(&registration).unwrap();
    registration.remove(pledge_at);
    assert!(verify_body(&registration).is_err());
}

#[test]
fn founding_disputed_sibling_stages_header_body_and_proof() {
    let history = History::new();
    let target = history.ids[2];
    let raw = &history.objects[&(5, target)];
    let mut recovery = DisputedHistory::new(ROUTE, target).unwrap();
    assert!(
        recovery
            .stage(complete_download(
                owner_inventory(5, HashContext::BlockHeader, raw),
                raw
            ))
            .unwrap()
    );
    let header = HeaderEnvelope::decode_framed(recovery.header().unwrap()).unwrap();
    assert_eq!(header.version(), BlockVersion::Founding);
    assert_eq!(header.id(), target);
    recovery.expect_body(header.fields().body_id).unwrap();
    let body = &history.objects[&(6, header.fields().body_id)];
    assert!(
        recovery
            .stage(complete_download(
                owner_inventory(6, HashContext::BlockBody, body),
                body
            ))
            .unwrap()
    );
    let rows: Vec<_> = (0..founding::ROWS).map(|p| item(1, p)).collect();
    let proof = SafetyDispute {
        block: target,
        item: SafetyItem::decode_exact(&rows[0]).unwrap(),
        path: ListProof::build(&rows, 0).unwrap(),
    }
    .encode_to_vec();
    let inv = inventory(70, &proof);
    recovery.expect_evidence(inv).unwrap();
    assert!(recovery.stage(complete_download(inv, &proof)).unwrap());
    assert_eq!(
        recovery
            .resolve::<_, nacre_codec::Error>(|h, b, p| {
                assert_eq!(
                    (h, b, p),
                    (raw.as_slice(), body.as_slice(), proof.as_slice())
                );
                Ok(Some(target))
            })
            .unwrap(),
        Some(target)
    );
}

fn owner_inventory(kind: u8, context: HashContext, raw: &[u8]) -> Inv {
    Inv {
        net: NET,
        kind,
        id: h(context, raw),
        length: raw.len() as u64,
    }
}

fn complete_download(inv: Inv, raw: &[u8]) -> Download {
    let peer = [7; 32];
    let get = Get::from_inventory(1, inv, 0).unwrap();
    let mut copy =
        Download::new(ROUTE, peer, inv.kind, inv.id, Some(inv.length), inv.length).unwrap();
    let data = Data {
        get,
        total: inv.length,
        content: Some(Part::new(raw.to_vec()).unwrap()),
    };
    copy.accept(
        get,
        SidecarMessage::FetchResult {
            route: ROUTE,
            peer,
            data,
        },
    )
    .unwrap();
    copy
}

#[test]
fn pilot_founding_data_8_history() {
    let root = Root::new();
    preflight(&root.0);
    let (_testnet, bootstrap) = testnet();
    let founding_hello = domain(DataProtocol::Founding);
    let origin_hello = domain(DataProtocol::Origin);
    let history = Arc::new(History::new());
    let [dir_a, dir_b, dir_c, staging, retry_dir] =
        ["a", "b", "c", "staging", "retry"].map(|name| {
            let path = root.0.join(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            path
        });

    // A serves the founding history, B follows it and C still runs the
    // earlier data protocol on the same route and topic.
    let a = spawn(&dir_a, &bootstrap, founding_hello.clone());
    let c = spawn(&dir_c, &bootstrap, origin_hello.clone());
    let b = spawn(&dir_b, &bootstrap, founding_hello.clone());
    let withheld = Arc::new(AtomicBool::new(true));
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let (history, withheld, stop) = (history.clone(), withheld.clone(), stop.clone());
        thread::spawn(move || serve(a, &history, &withheld, &stop))
    };

    let (key_a, remote) = await_hello(&b);
    assert_eq!(remote, founding_hello, "Hello 8 from the founding peer");
    let remote = remote.encode_to_vec();
    assert_eq!(remote[..2], [8, 0]);
    let peer = sync::Peer::new(&founding_hello, &remote, key_a, b.generation()).unwrap();
    assert_eq!(peer.protocol(), DataProtocol::Founding);
    assert!(sync::Peer::new(&origin_hello, &remote, key_a, b.generation()).is_err());

    let quota = Arc::new(StagingQuota::new(staging.clone(), 8 * PART_BYTES as u64).unwrap());
    let copies = sync::Copies {
        quota,
        directory: &staging,
        owner_length: &|_, _| None,
    };
    let mut budget = ample();
    let mut requests = 0;
    let limits = sync::RetryLimits {
        record_bytes: 4 * 1024 * 1024,
        waiters: 256,
        distinct_objects: 256,
        cached_objects: 1024,
        cached_bytes: 256 * 1024 * 1024,
    };
    let mut retry = sync::retry::Retry::open(&retry_dir, founding_hello.clone(), limits).unwrap();

    // Locate, then copy every header and body and replay their framing.
    let mut wire = sync::SidecarWire {
        sidecar: &b,
        timeout: Duration::from_secs(20),
        pump: None,
    };
    let query = Locate::from_history(1, 0, 128, |height| (height == 0).then_some(GENESIS)).unwrap();
    let page = locate(&mut wire, peer, &query);
    page.check_for(ROUTE, &query).unwrap();
    let ids: Vec<Hash> = page
        .entries
        .as_slice()
        .iter()
        .map(|point| point.id)
        .collect();
    assert_eq!(ids, history.ids[1..]);
    let mut headers = Vec::new();
    let mut bodies = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let raw = read(copies.open(
            &mut wire,
            peer,
            &mut requests,
            &mut budget,
            HashContext::BlockHeader,
            *id,
        ));
        let parent = if i == 0 { GENESIS } else { ids[i - 1] };
        let header = replay_header(&raw, *id, parent, i as u64 + 1);
        let body = read(copies.open(
            &mut wire,
            peer,
            &mut requests,
            &mut budget,
            HashContext::BlockBody,
            header.body_id,
        ));
        headers.push(header);
        bodies.push(body);
    }

    // The payload of block 2 is withheld: absent, not invented.
    let payload_id = history.payload;
    assert!(matches!(
        copies.open(
            &mut wire,
            peer,
            &mut requests,
            &mut budget,
            HashContext::EditPayload,
            payload_id,
        ),
        Err(sync::Error::Missing)
    ));
    // The retry store is closed before the restart reopens it.
    drop(retry);

    // Restart the follower transport. The same identity negotiates Hello 8
    // again and the durable retry store reopens only under the founding pin.
    b.shutdown().unwrap();
    assert!(matches!(
        sync::retry::Retry::open(&retry_dir, origin_hello.clone(), limits),
        Err(sync::Error::Domain)
    ));
    retry = sync::retry::Retry::open(&retry_dir, founding_hello.clone(), limits).unwrap();
    let b = spawn(&dir_b, &bootstrap, founding_hello.clone());
    let (again, remote) = await_hello(&b);
    assert_eq!((again, &remote), (key_a, &founding_hello));
    let peer = sync::Peer::new(
        &founding_hello,
        &remote.encode_to_vec(),
        key_a,
        b.generation(),
    )
    .unwrap();
    let mut wire = sync::SidecarWire {
        sidecar: &b,
        timeout: Duration::from_secs(20),
        pump: None,
    };

    // Released: the payload arrives in all of its missing parts.
    withheld.store(false, Ordering::Release);
    let payload = read(copies.open(
        &mut wire,
        peer,
        &mut requests,
        &mut budget,
        HashContext::EditPayload,
        payload_id,
    ));
    assert_eq!(payload.len(), PAYLOAD_BYTES);
    assert!(payload.len().div_ceil(PART_BYTES) > 2);

    // The page block's supplement: the follower fetches the page's target
    // Manifest by its model ID and each Chunk record the target adds to the
    // parent model by its digest, then rebuilds the supplement with the
    // node's assembler. A wrong Chunk record is refused as a wrong copy.
    let page = founding::Body::read(&bodies[3], &headers[3], &LIMITS, &NoElements)
        .unwrap()
        .coverage
        .unwrap();
    let mut fetched = Vec::new();
    let supplement =
        coverage::assemble_supplement(&page, &history.parent, u64::MAX, |context, id, _| {
            fetched.push(context);
            Ok(read(copies.open(
                &mut wire,
                peer,
                &mut requests,
                &mut budget,
                context,
                id,
            )))
        })
        .unwrap();
    assert_eq!(supplement, history.supplement);
    assert_eq!(fetched[0], HashContext::Manifest);
    assert_eq!(fetched.len() as u64, page.chunk_count + 1);
    assert!(
        fetched[1..]
            .iter()
            .all(|&context| context == HashContext::Chunk)
    );
    assert!(matches!(
        copies.open(
            &mut wire,
            peer,
            &mut requests,
            &mut budget,
            HashContext::Chunk,
            history.wrong_chunk,
        ),
        Err(sync::Error::WrongCopy { kind: 16, .. })
    ));
    for (i, (header, body)) in headers.iter().zip(&bodies).enumerate() {
        let (payloads, supplement) = match i {
            1 => (vec![payload.clone()], None),
            3 => (Vec::new(), Some(supplement.as_slice())),
            _ => (Vec::new(), None),
        };
        let stream = replay_body(header, body, &payloads, supplement);
        // Every package part is proved under the header's part root.
        let sample = SampleHeader {
            net: NET,
            block: ids[i],
            package_bytes: header.package_bytes,
            part_root: header.part_root,
            item_count: header.item_count,
            item_root: header.item_root,
        };
        let parts = founding::part_count(header.package_bytes);
        assert_eq!(parts, stream.len().div_ceil(PART_BYTES) as u64);
        for index in 0..parts {
            let selector = Find {
                request: 0,
                kind: PROOF,
                anchor: ids[i],
                key: [0; 32],
                index,
            };
            let proof = read(retry.locate_copy(
                peer,
                &mut wire,
                selector,
                &copies,
                &mut budget,
                Instant::now() + WAIT,
            ));
            verify_part(&sample, selector, inventory(PROOF, &proof), &proof).unwrap();
            let offset = index as usize * PART_BYTES;
            let content = &stream[offset..(offset + PART_BYTES).min(stream.len())];
            let mut reader = Reader::new(&proof);
            assert_eq!(u16::decode(&mut reader).unwrap(), 1);
            assert_eq!(Hash::decode(&mut reader).unwrap(), ids[i]);
            let length = VarU64::decode(&mut reader).unwrap().0;
            assert_eq!(reader.take(length as usize).unwrap(), content);
        }
    }

    // A header with an older selector is never used. The supervisor drops
    // the part, so the follower sees the copy as absent.
    let mut short = sync::SidecarWire {
        sidecar: &b,
        timeout: Duration::from_secs(3),
        pump: None,
    };
    assert!(matches!(
        copies.open(
            &mut short,
            peer,
            &mut requests,
            &mut budget,
            HashContext::BlockHeader,
            history.mixed,
        ),
        Err(sync::Error::Missing)
    ));
    // One invalid copy does not exclude the peer: current history still flows.
    let tip = read(copies.open(
        &mut wire,
        peer,
        &mut requests,
        &mut budget,
        HashContext::BlockHeader,
        ids[2],
    ));
    replay_header(&tip, ids[2], ids[1], 3);

    // C connected on the shared topic but never negotiated with either side.
    stop.store(true, Ordering::Release);
    let (a, served) = server.join().unwrap();
    // Only the follower negotiated, before and after its restart.
    assert_eq!(served.hellos.len(), 1);
    assert!(
        served.connected.len() >= 2,
        "the earlier node reached the founding server"
    );
    let mut origin_events = Vec::new();
    while let Ok(message) = c.try_receive() {
        origin_events.push(message);
    }
    assert!(
        origin_events
            .iter()
            .any(|message| matches!(message, SidecarMessage::PeerEvent { up: true, .. })),
        "the earlier node saw no founding peer"
    );
    assert!(
        !origin_events
            .iter()
            .any(|message| matches!(message, SidecarMessage::ReceiveControl { .. })),
        "the earlier node received data/8 traffic"
    );
    for sidecar in [a, b, c] {
        sidecar.shutdown().unwrap();
    }
    eprintln!(
        "founding data/8: {} headers, {} bodies, {} payload bytes in {} parts, a {}-byte page supplement \
         from {} owner copies and {} part proofs replayed; data/7 peer refused, withheld payload and \
         restart recovered, older selector and wrong chunk refused",
        headers.len(),
        bodies.len(),
        payload.len(),
        payload.len().div_ceil(PART_BYTES),
        supplement.len(),
        fetched.len(),
        headers
            .iter()
            .map(|header| founding::part_count(header.package_bytes))
            .sum::<u64>()
    );
}

struct Served {
    hellos: BTreeSet<Hash>,
    connected: BTreeSet<Hash>,
}

/// The serving side: Locate from the founding history, Get of owner copies
/// and proofs, Find of part proofs. The payload stays absent while withheld.
fn serve(
    sidecar: Sidecar,
    history: &History,
    withheld: &AtomicBool,
    stop: &AtomicBool,
) -> (Sidecar, Served) {
    let mut served = Served {
        hellos: BTreeSet::new(),
        connected: BTreeSet::new(),
    };
    while !stop.load(Ordering::Acquire) {
        let Ok(message) = sidecar.receive_timeout(Duration::from_millis(25)) else {
            continue;
        };
        match &message {
            SidecarMessage::PeerEvent { peer, up: true, .. } => {
                served.connected.insert(*peer);
            }
            SidecarMessage::ReceiveControl {
                route,
                peer,
                packet,
            } => {
                assert_eq!(*route, ROUTE);
                let reply = match packet {
                    Control::Hello(hello) => {
                        assert_eq!(hello.protocol, DataProtocol::Founding);
                        served.hellos.insert(*peer);
                        continue;
                    }
                    Control::Locate(query) => Control::Page(
                        query
                            .reply(ROUTE, |height| {
                                history.ids.get(usize::try_from(height).ok()?).copied()
                            })
                            .unwrap(),
                    ),
                    Control::Find(query) => Control::Found {
                        query: *query,
                        item: history
                            .proofs
                            .get(&(query.anchor, query.index))
                            .map(|proof| inventory(PROOF, proof)),
                    },
                    _ => continue,
                };
                let status = sidecar
                    .send(CoreMessage::SendControl {
                        route: ROUTE,
                        peer: *peer,
                        packet: reply,
                    })
                    .unwrap()
                    .receive_timeout(WAIT)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    status.message,
                    SidecarMessage::Ack {
                        status: AckStatus::Queued
                    }
                );
            }
            SidecarMessage::ServeRequest { get, .. } => {
                let raw = if get.kind == 20 && withheld.load(Ordering::Acquire) {
                    None
                } else {
                    history.objects.get(&(get.kind, get.id))
                };
                let data = raw.and_then(|raw| slice(*get, raw)).unwrap_or(Data {
                    get: *get,
                    total: 0,
                    content: None,
                });
                let _ = sidecar.serve(&message, data);
            }
            _ => {}
        }
    }
    (sidecar, served)
}

fn slice(get: nacre_p2p::Get, raw: &[u8]) -> Option<Data> {
    let rest = raw.get(usize::try_from(get.offset).ok()?..)?;
    let content = rest[..rest.len().min(get.length as usize)].to_vec();
    Some(Data {
        get,
        total: raw.len() as u64,
        content: Some(Part::new(content).ok()?),
    })
}

/// A four-block founding history: an empty block, one accepting an edit
/// whose payload spans three parts, another empty block and one listing a
/// coverage page whose supplement follows the body in its package. Another
/// header object repeats block 3 under the earlier version 7. The page's
/// supplement is served only as its Manifest and Chunk owner copies, beside
/// one Chunk record that does not match its ID.
struct History {
    ids: Vec<Hash>,
    objects: BTreeMap<(u8, Hash), Vec<u8>>,
    proofs: BTreeMap<(Hash, u64), Vec<u8>>,
    payload: Hash,
    mixed: Hash,
    parent: Manifest,
    supplement: Vec<u8>,
    wrong_chunk: Hash,
}

impl History {
    fn new() -> Self {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i % 251) as u8).collect();
        let edit = improvement_body(&payload);
        let (parent, page, supplement) = page_candidate();
        let paged = page_body(&page);
        let mut ids = vec![GENESIS];
        let mut objects = BTreeMap::new();
        let mut proofs = BTreeMap::new();
        let mut mixed = None;
        let blocks: [(&[u8], Vec<&[u8]>); 4] = [
            (&founding::EMPTY_BODY, vec![]),
            (&edit, vec![&payload]),
            (&founding::EMPTY_BODY, vec![]),
            (&paged, vec![&supplement]),
        ];
        for (i, (body, payloads)) in blocks.iter().enumerate() {
            let mut stream = vec![*body];
            stream.extend(payloads.iter().copied());
            let package_bytes = stream.iter().map(|piece| piece.len() as u64).sum();
            let (_, part_root) = founding::part_root(&stream, package_bytes).unwrap();
            let items = if i != 1 {
                (0, merkle_empty())
            } else {
                let rows: Vec<Vec<u8>> = (0..founding::ROWS).map(|p| item(1, p)).collect();
                (founding::ROWS, merkle_root(&rows))
            };
            let empty = merkle_empty();
            let header = BlockHeader {
                network: NET.network,
                fork: NET.fork,
                genesis: GENESIS,
                height: i as u64 + 1,
                parent: *ids.last().unwrap(),
                time_ms: 1_800_000_000_000 + i as u64,
                work: 1,
                producer: [3; 32],
                rules: [4; 32],
                parameters: [5; 32],
                pool: [6; 32],
                guards: [7; 32],
                model: [8; 32],
                state: [9; 32],
                tx_count: 0,
                tx_root: empty,
                witness_root: empty,
                receipt_root: empty,
                item_count: items.0,
                item_root: items.1,
                gain: 0,
                last_target: 17_180,
                improvements: u64::from(i == 1),
                body_id: h(HashContext::BlockBody, body),
                package_bytes,
                part_root,
                bond: 0,
                score_auth: None,
                nonce: 0,
            };
            let raw = header.founding_bytes();
            let id = header.founding_id();
            objects.insert((5, id), raw.clone());
            objects.insert((6, header.body_id), body.to_vec());
            if i == 3 {
                // The node's own locator finds the supplement's owner copies.
                let input = BlockInput {
                    header: raw.clone(),
                    body: body.to_vec(),
                    payloads: BTreeMap::from([(page.model, supplement.clone())]),
                };
                let (found, copies) = coverage::supplement_copies(&input).unwrap();
                assert_eq!(found, page);
                for copy in copies {
                    let kind = if copy.context == HashContext::Manifest {
                        17
                    } else {
                        16
                    };
                    objects.insert((kind, copy.id), supplement[copy.range].to_vec());
                }
            } else {
                for payload in payloads {
                    objects.insert((20, h(HashContext::EditPayload, payload)), payload.to_vec());
                }
            }
            let joined = stream.concat();
            let chunks: Vec<&[u8]> = joined.chunks(PART_BYTES).collect();
            assert_eq!(merkle_root(&chunks), part_root);
            for (index, content) in chunks.iter().enumerate() {
                let path = ListProof::build(&chunks, index as u64).unwrap();
                let mut proof = 1u16.encode_to_vec();
                id.encode(&mut proof);
                VarU64(content.len() as u64).encode(&mut proof);
                proof.extend_from_slice(content);
                path.encode(&mut proof);
                // Found offers the proof by its transport ID for the bulk Gets.
                objects.insert((PROOF, inventory(PROOF, &proof).id), proof.clone());
                proofs.insert((id, index as u64), proof);
            }
            if i == 2 {
                let mut older = raw;
                older[..2].copy_from_slice(&7u16.to_le_bytes());
                let older_id = h(HashContext::BlockHeader, &older);
                objects.insert((5, older_id), older);
                mixed = Some(older_id);
            }
            ids.push(id);
        }
        // A Chunk record whose raw field does not hash to its ID.
        let other = Chunk::new(7f32.to_bits().to_le_bytes().repeat(16)).unwrap();
        let mut wrong = other.encode().unwrap();
        *wrong.last_mut().unwrap() ^= 1;
        objects.insert((16, other.digest()), wrong);
        Self {
            ids,
            objects,
            proofs,
            payload: h(HashContext::EditPayload, &payload),
            mixed: mixed.unwrap(),
            parent,
            supplement,
            wrong_chunk: other.digest(),
        }
    }
}

/// A coverage page candidate on the tiny layout: the zero model with the
/// first chunk of three tensors changed, its supplement against the zero
/// parent (the Manifest, then the three Chunk records in digest order) and
/// the page that lists it.
fn page_candidate() -> (Manifest, founding::Page, Vec<u8>) {
    let parent = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let mut chunks = Vec::new();
    let target = Manifest::build(nacre_model::Config::nacre_tiny(), |_, geometry, j| {
        let elements = geometry.chunk_elements(j)?;
        if j != 0 || chunks.len() == 3 {
            return zero_hash(elements);
        }
        let value = (chunks.len() as f32 + 1.0).to_bits().to_le_bytes();
        let chunk = Chunk::new(value.repeat(elements))?;
        let digest = chunk.digest();
        chunks.push(chunk);
        Ok(digest)
    })
    .unwrap();
    chunks.sort_by_key(Chunk::digest);
    let missing = coverage::missing_chunks(&parent, &target).unwrap();
    assert_eq!(
        missing
            .iter()
            .map(|(digest, _)| *digest)
            .collect::<Vec<_>>(),
        chunks.iter().map(Chunk::digest).collect::<Vec<_>>()
    );
    let (supplement, page) = coverage::encode_supplement(&target, &chunks).unwrap();
    (parent, page, supplement)
}

/// BlockBody 8 of an ordinary block with no edit that lists `page`.
fn page_body(page: &founding::Page) -> Vec<u8> {
    let mut out = founding::VERSION.encode_to_vec();
    VarU64(0).encode(&mut out); // registrations
    VarU64(0).encode(&mut out); // transactions
    out.extend([0, 0, 0]); // transition, improvement, repair
    VarU64(0).encode(&mut out); // items
    out.push(1); // coverage
    page.encode(&mut out);
    out
}

/// BlockBody 8 with one ordinary improvement accepting one edit, its
/// 1552 comparison rows and no coverage page.
fn improvement_body(payload: &[u8]) -> Vec<u8> {
    let mut out = founding::VERSION.encode_to_vec();
    VarU64(0).encode(&mut out); // registrations
    VarU64(0).encode(&mut out); // transactions
    out.push(0); // transition
    out.push(1); // improvement
    [1u8; 32].encode(&mut out); // anchor
    1u64.encode(&mut out); // start
    1u64.encode(&mut out); // trial
    1u64.encode(&mut out); // draw height
    for byte in [2u8, 3, 4, 5] {
        [byte; 32].encode(&mut out); // draw block, seed, view, draw
    }
    DelayProof::new(vec![[6; 32]; 4], &OrderParameters::private_tiny())
        .unwrap()
        .encode(&mut out);
    [7u8; 32].encode(&mut out); // registration root
    VarU64(1).encode(&mut out);
    let mut core = vec![0u8; founding::REVEAL_CORE_BYTES];
    core[..2].copy_from_slice(&founding::VERSION.to_le_bytes());
    core[2..6].copy_from_slice(&NET.network.to_le_bytes());
    core[186..218].copy_from_slice(&h(HashContext::EditPayload, payload));
    core[218..226].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend(&core);
    VarU64(5).encode(&mut out); // author authority
    out.extend([1, 0, 0, 0, 0]);
    0i64.encode(&mut out); // quality
    0u64.encode(&mut out); // credit
    0u64.encode(&mut out); // gain
    [8u8; 32].encode(&mut out); // after
    out.push(0); // repair
    VarU64(founding::ROWS).encode(&mut out);
    for position in 0..founding::ROWS {
        out.extend(item(1, position));
    }
    out.push(0); // coverage
    out
}

/// One fixture ItemResult at the founding kind and position.
fn item(comparison: u64, position: u64) -> Vec<u8> {
    let kind = exam::stored_kind(position).unwrap_or(exam::SAFETY_KIND);
    let check_count = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    SafetyItem {
        comparison,
        position,
        kind,
        ordinal: position.saturating_sub(exam::DRAW_ROWS as u64) as u32,
        scores: std::array::from_fn(|_| ScoreRow {
            value: 0,
            checks: List::new(vec![0; check_count]).unwrap(),
        }),
        histories: (kind >= 17).then(|| std::array::from_fn(|_| List::new(vec![0]).unwrap())),
    }
    .encode_to_vec()
}

struct NoElements;

impl founding::Elements for NoElements {
    fn registration<'a>(&self, _: &mut Reader<'a>) -> Result<&'a [u8], nacre_codec::Error> {
        Err(nacre_codec::Error::InvalidValue("no registrations"))
    }

    fn transaction<'a>(&self, _: &mut Reader<'a>) -> Result<&'a [u8], nacre_codec::Error> {
        Err(nacre_codec::Error::InvalidValue("no transactions"))
    }
}

/// Replay one copied header: the founding selector, BlockHeader 8, its ID,
/// parent, height and domain.
fn replay_header(raw: &[u8], id: Hash, parent: Hash, height: u64) -> BlockHeader {
    data8::check_selector(5, raw).unwrap();
    let header = BlockHeader::decode_founding(raw, HEADER_BYTES, BLOCK_TX).unwrap();
    assert_eq!(header.founding_id(), id);
    assert_eq!(h(HashContext::BlockHeader, raw), id);
    assert_eq!((header.parent, header.height), (parent, height));
    assert_eq!(
        (header.network, header.fork, header.genesis),
        (NET.network, NET.fork, GENESIS)
    );
    // An earlier version of the same fields is refused.
    let mut older = raw.to_vec();
    older[..2].copy_from_slice(&7u16.to_le_bytes());
    assert!(BlockHeader::decode_founding(&older, HEADER_BYTES, BLOCK_TX).is_err());
    assert!(data8::check_selector(5, &older).is_err());
    header
}

/// Replay one copied body against its header: BlockBody 8, the ordinary
/// shape, its openings' payloads, a page's supplement, the package length
/// and part root. Returns the package stream.
fn replay_body(
    header: &BlockHeader,
    raw: &[u8],
    payloads: &[Vec<u8>],
    supplement: Option<&[u8]>,
) -> Vec<u8> {
    data8::check_selector(6, raw).unwrap();
    header.verify_body_id(raw).unwrap();
    let body = founding::Body::read(raw, header, &LIMITS, &NoElements).unwrap();
    body.check_shape(false, false, header).unwrap();
    let openings: Vec<_> = body.openings().collect();
    assert_eq!(openings.len(), payloads.len());
    for (opening, payload) in openings.iter().zip(payloads) {
        assert_eq!(opening.payload, h(HashContext::EditPayload, payload));
        assert_eq!(opening.length, payload.len() as u64);
    }
    assert_eq!(body.coverage.is_some(), supplement.is_some());
    assert_eq!(
        founding::package_bytes(raw.len(), &body),
        Ok(header.package_bytes)
    );
    let mut stream = vec![raw];
    stream.extend(payloads.iter().map(Vec::as_slice));
    stream.extend(supplement);
    let (count, root) = founding::part_root(&stream, header.package_bytes).unwrap();
    assert_eq!(
        (count, root),
        (founding::part_count(header.package_bytes), header.part_root)
    );
    let mut older = raw.to_vec();
    older[..2].copy_from_slice(&7u16.to_le_bytes());
    assert!(founding::Body::read(&older, header, &LIMITS, &NoElements).is_err());
    assert!(data8::check_selector(6, &older).is_err());
    stream.concat()
}

fn inventory(kind: u8, bytes: &[u8]) -> Inv {
    let mut digest = transport_hasher(kind).unwrap();
    digest.update(bytes);
    Inv {
        kind,
        net: NET,
        id: digest.finalize(),
        length: bytes.len() as u64,
    }
}

fn domain(protocol: DataProtocol) -> Hello {
    Hello {
        protocol,
        route: ROUTE,
        split: None,
        kinds: List::new(KINDS.to_vec()).unwrap(),
    }
}

fn ample() -> sync::FetchBudget {
    sync::FetchBudget {
        parts: u64::MAX,
        requested_bytes: u64::MAX,
        pending_bytes: u64::MAX,
        owner_bytes: 1 << 30,
    }
}

fn read(file: Result<fs::File, sync::Error>) -> Vec<u8> {
    let mut bytes = Vec::new();
    file.unwrap().read_to_end(&mut bytes).unwrap();
    bytes
}

/// Locate replies arrive among other child events. Retry until the Page.
fn locate(wire: &mut sync::SidecarWire<'_>, peer: sync::Peer, query: &Locate) -> nacre_p2p::Page {
    use sync::Wire as _;
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if let Ok(SidecarMessage::ReceiveControl {
            packet: Control::Page(page),
            ..
        }) = wire.locate(peer, query)
            && page.request == query.request
        {
            return page;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("no Page from the founding peer");
}

fn await_hello(sidecar: &Sidecar) -> (Hash, Hello) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if let Ok(SidecarMessage::ReceiveControl {
            route,
            peer,
            packet: Control::Hello(hello),
        }) = sidecar.receive_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            assert_eq!(route, ROUTE);
            return (peer, hello);
        }
    }
    panic!("no Hello on the founding domain");
}

fn spawn(dir: &Path, bootstrap: &[String], hello: Hello) -> Sidecar {
    let mut config = SidecarConfig::new(bare(), sidecar_dir().join("main.js"), dir.to_path_buf());
    config.domains = vec![hello];
    config.local_only = true;
    config.bootstrap = Some(bootstrap.to_vec());
    Sidecar::spawn(config).unwrap()
}

fn sidecar_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar")
}

fn bare() -> PathBuf {
    PathBuf::from(env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable required"))
}

struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private loopback HyperDHT bootstrap.
fn testnet() -> (Helper, Vec<String>) {
    let mut helper = Helper(
        Command::new(bare())
            .arg(sidecar_dir().join("test/testnet.js"))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the loopback bootstrap"),
    );
    let stdout = helper.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut line = String::new();
        let _ = tx.send(BufReader::new(stdout).read_line(&mut line).map(|_| line));
    });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap();
    let bootstrap: Vec<String> = line.trim().split(',').map(str::to_owned).collect();
    for endpoint in &bootstrap {
        let address: std::net::SocketAddrV4 = endpoint.parse().unwrap();
        assert_eq!(address.ip().octets(), [127, 0, 0, 1]);
    }
    (helper, bootstrap)
}

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        loop {
            let mut nonce = [0; 8];
            getrandom::fill(&mut nonce).unwrap();
            // Keep the sidecar sockets within the Unix path limit.
            let path =
                Path::new("/tmp").join(format!("nacre-f8-{:016x}", u64::from_ne_bytes(nonce)));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path.canonicalize().unwrap()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create private root: {error}"),
            }
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn preflight(root: &Path) {
    UdpSocket::bind("127.0.0.1:0").expect("loopback UDP bind");
    let probe = root.join("probe.sock");
    drop(UnixListener::bind(&probe).expect("Unix IPC bind"));
    fs::remove_file(probe).unwrap();
    #[cfg(target_os = "linux")]
    {
        let interfaces = fs::read_to_string("/proc/net/dev").expect("test network namespace");
        let devices: Vec<_> = interfaces
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').unwrap().0.trim())
            .collect();
        assert_eq!(
            devices,
            ["lo"],
            "run in a network namespace with only loopback"
        );
    }
    #[cfg(target_os = "macos")]
    {
        assert!(
            env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some(),
            "loopback sandbox required"
        );
        for (bind, target) in [
            ("127.0.0.1:0", "192.0.2.1:9"),
            ("[::1]:0", "[2001:db8::1]:9"),
        ] {
            let socket = UdpSocket::bind(bind).expect("loopback UDP bind");
            assert!(
                socket.send_to(b"x", target).is_err(),
                "non-loopback UDP send to {target}"
            );
            assert!(
                std::net::TcpStream::connect_timeout(
                    &target.parse().unwrap(),
                    Duration::from_secs(2)
                )
                .is_err(),
                "non-loopback TCP connect to {target}"
            );
        }
    }
}
