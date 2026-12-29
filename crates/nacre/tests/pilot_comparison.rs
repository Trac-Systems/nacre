#[path = "../src/proofs/comparison.rs"]
mod comparison;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{path::Path, time::Instant};

use comparison::{Allowance, KIND, Request};
use nacre_codec::{Decode, Encode, Hash, HashContext, List, ListProof, Reader, VarU64, h};
use nacre_exam::{CatalogSource, DRAW_ROWS, Fixture, ObjectKey};
use nacre_order::{
    BlockHeader,
    node::{BlockInput, Coordinator, Failure, Select},
};
use nacre_p2p::{
    Control, Download, Exchange, Find, Get, Hello, Inv, Net, Packet, Route, SidecarMessage,
    gossip::{object_limit, possible_length, transport_hasher},
    sample::{ComparisonContext, SampleHeader, verify_comparison},
};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::ParameterTable;
use nacre_scorer::allowance::{Amounts, Meter, ResourceKind};
use scratch::Scratch;

const ROWS: u64 = DRAW_ROWS as u64;
const F: u64 = 1 << 32;
const PREFIX: usize = 132;
const PEER: Hash = [73; 32];

fn allowance() -> Allowance {
    Allowance {
        work: u128::MAX,
        response_bytes: usize::MAX,
        scratch_bytes: u128::MAX,
        transport_bytes: u64::MAX,
    }
}

fn response_pool(bytes: u128) -> Meter {
    Meter::new(
        Amounts::default().with(ResourceKind::HostBytes, bytes),
        Default::default(),
    )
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

fn found(net: Net, query: Find, bytes: &[u8]) -> Control {
    Control::Found {
        query,
        item: Some(locator(net, bytes)),
    }
}

struct WireCase {
    header: SampleHeader,
    entries: Vec<(u8, u32)>,
    bytes: Vec<u8>,
    starts: Vec<usize>,
}

/// Independent wire case. A changed row gets a new leaf, a complete new
/// path, a new item root and a new transport digest.
fn wire_case(
    count: u64,
    offset: u64,
    migration: bool,
    kind: u8,
    edit: impl FnOnce(&mut Vec<u8>),
) -> WireCase {
    let mut rows: Vec<_> = (0..count)
        .map(|index| {
            let comparison = if migration { 0 } else { index / ROWS + 1 };
            row(comparison, (index % ROWS) as u16, kind)
        })
        .collect();
    edit(&mut rows[((offset + 1) * ROWS - 1) as usize]);
    wire_proof(
        [17; 32],
        [21; 32],
        &[[22; 32], [23; 32], [24; 32]],
        vec![(kind, 31); DRAW_ROWS],
        &rows,
        offset,
    )
}

fn wire_proof(
    target: Hash,
    draw: Hash,
    models: &[Hash],
    entries: Vec<(u8, u32)>,
    rows: &[Vec<u8>],
    offset: u64,
) -> WireCase {
    let count = rows.len() as u64;
    let leaves = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let pair = index / DRAW_ROWS;
            let mut bytes = 2u16.encode_to_vec();
            draw.encode(&mut bytes);
            models[pair].encode(&mut bytes);
            models[pair + 1].encode(&mut bytes);
            bytes.extend_from_slice(row);
            h(HashContext::MerkleLeaf, &h(HashContext::ExamResult, &bytes))
        })
        .collect();
    let mut levels: Vec<Vec<Hash>> = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        levels.push(
            levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| {
                    if let [left, right] = pair {
                        let mut bytes = [0; 64];
                        bytes[..32].copy_from_slice(left);
                        bytes[32..].copy_from_slice(right);
                        h(HashContext::MerkleNode, &bytes)
                    } else {
                        pair[0]
                    }
                })
                .collect(),
        );
    }
    let mut bytes = 1u16.encode_to_vec();
    target.encode(&mut bytes);
    draw.encode(&mut bytes);
    models[offset as usize].encode(&mut bytes);
    models[offset as usize + 1].encode(&mut bytes);
    VarU64(ROWS).encode(&mut bytes);
    let mut starts = Vec::new();
    for index in offset * ROWS..(offset + 1) * ROWS {
        starts.push(bytes.len());
        2u16.encode(&mut bytes);
        target.encode(&mut bytes);
        bytes.extend_from_slice(&rows[index as usize]);
        let mut pos = index as usize;
        let mut siblings = Vec::new();
        for level in &levels[..levels.len() - 1] {
            siblings.extend(level.get(pos ^ 1).copied());
            pos /= 2;
        }
        ListProof::new(index, count, siblings)
            .unwrap()
            .encode(&mut bytes);
    }
    let header = SampleHeader {
        net: Net {
            network: 4,
            fork: 0,
        },
        block: target,
        package_bytes: 0,
        part_root: [0; 32],
        item_count: count,
        item_root: levels.last().unwrap()[0],
    };
    WireCase {
        header,
        entries,
        bytes,
        starts,
    }
}

fn row(comparison: u64, position: u16, kind: u8) -> Vec<u8> {
    let mut bytes = comparison.encode_to_vec();
    position.encode(&mut bytes);
    kind.encode(&mut bytes);
    31u32.encode(&mut bytes);
    let checks = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        0u64.encode(&mut bytes);
        VarU64(checks).encode(&mut bytes);
        for _ in 0..checks {
            F.encode(&mut bytes);
        }
    }
    if kind >= 17 {
        for _ in 0..2 {
            VarU64(1).encode(&mut bytes);
            0u32.encode(&mut bytes);
        }
    }
    bytes
}

fn verify_wire(
    header: &SampleHeader,
    entries: &[(u8, u32)],
    bytes: &[u8],
    offset: u64,
    migration: bool,
) -> Result<(), nacre_codec::Error> {
    let pair = u8::try_from(offset).unwrap_or(0).min(1);
    verify_comparison(
        header,
        query(header.block, offset),
        locator(header.net, bytes),
        bytes,
        &ComparisonContext {
            draw: [21; 32],
            before: [22 + pair; 32],
            after: [23 + pair; 32],
            entries,
            migration,
        },
    )
}

fn wire_ranges() {
    for (count, offset, migration) in [(ROWS, 0, true), (2 * ROWS, 0, false), (2 * ROWS, 1, false)]
    {
        let WireCase {
            mut header,
            entries,
            bytes,
            starts,
        } = wire_case(count, offset, migration, 0, |_| {});
        verify_wire(&header, &entries, &bytes, offset, migration).unwrap();
        assert!(verify_wire(&header, &entries, &bytes, offset, !migration).is_err());
        for wrong in [offset ^ 1, u64::MAX / ROWS, u64::MAX / ROWS + 1] {
            assert!(verify_wire(&header, &entries, &bytes, wrong, migration).is_err());
        }
        for item_count in [0, ROWS - 1, ROWS, ROWS + 1, count - 1, count, count + 1] {
            header.item_count = item_count;
            assert_eq!(
                verify_wire(&header, &entries, &bytes, offset, migration).is_ok(),
                item_count == count
            );
        }
        header.item_count = count;
        for len in [0, DRAW_ROWS - 1, DRAW_ROWS, DRAW_ROWS + 1] {
            let entries = vec![(0, 31); len];
            assert_eq!(
                verify_wire(&header, &entries, &bytes, offset, migration).is_ok(),
                len == DRAW_ROWS
            );
            let mut proof = bytes.clone();
            // Use the canonical count even for zero.
            proof.splice(PREFIX - 2..PREFIX, VarU64(len as u64).encode_to_vec());
            assert_eq!(
                verify_wire(&header, &entries, &proof, offset, migration).is_ok(),
                len == DRAW_ROWS
            );
        }
        for (start, index) in [
            (starts[0], offset * ROWS),
            (starts[DRAW_ROWS - 1], (offset + 1) * ROWS - 1),
        ] {
            let path = start + 34 + 33;
            for index in [index.checked_sub(1), Some(index), index.checked_add(1)] {
                let mut proof = bytes.clone();
                let original = u64::from_le_bytes(bytes[path + 2..path + 10].try_into().unwrap());
                proof[path + 2..path + 10]
                    .copy_from_slice(&index.unwrap_or(u64::MAX).to_le_bytes());
                assert_eq!(
                    verify_wire(&header, &entries, &proof, offset, migration).is_ok(),
                    index == Some(original)
                );
            }
            for wire_count in [count - 1, count, count + 1] {
                let mut proof = bytes.clone();
                proof[path + 10..path + 18].copy_from_slice(&wire_count.to_le_bytes());
                assert_eq!(
                    verify_wire(&header, &entries, &proof, offset, migration).is_ok(),
                    wire_count == count
                );
            }
            let depth = bytes[path + 18];
            for n in [depth - 1, depth, depth + 1] {
                let mut proof = bytes.clone();
                proof[path + 18] = n;
                assert_eq!(
                    verify_wire(&header, &entries, &proof, offset, migration).is_ok(),
                    n == depth
                );
            }
        }
    }
    let WireCase {
        header,
        entries,
        bytes,
        ..
    } = wire_case(2 * ROWS, 0, false, 0, |row| row[..8].fill(0));
    assert!(verify_wire(&header, &entries, &bytes, 0, false).is_err());
    assert!(verify_wire(&header, &entries, &bytes, 0, true).is_err());

    for siblings in [63, 64, 65] {
        let mut bytes = 1u16.encode_to_vec();
        0u64.encode(&mut bytes);
        u64::MAX.encode(&mut bytes);
        VarU64(siblings).encode(&mut bytes);
        bytes.resize(bytes.len() + siblings as usize * 32, 0);
        assert_eq!(ListProof::decode_exact(&bytes).is_ok(), siblings == 64);
    }
    // Kind 70 carries ItemDispute 3 up to the 06 bulk cap (11-p2p: inline
    // copies stay at 2648 bytes, larger ones are fetched with Get).
    for (kind, maximum) in [(70, 131_168), (KIND, 4_194_304)] {
        assert_eq!(object_limit(kind), Some(maximum));
        for n in [maximum - 1, maximum, maximum + 1] {
            assert_eq!(possible_length(kind, n), n <= maximum);
        }
    }
}

fn field_ranges() {
    let run = |kind, edit: &dyn Fn(&mut Vec<u8>), valid| {
        let WireCase {
            header,
            entries,
            bytes,
            ..
        } = wire_case(ROWS, 0, false, kind, edit);
        assert_eq!(
            verify_wire(&header, &entries, &bytes, 0, false).is_ok(),
            valid
        );
    };
    for (kind, max) in [(0, 128 * 525 * F), (9, F), (17, F)] {
        for side in [0, 1] {
            let width = if kind == 9 { 17 } else { 9 };
            let at = 15 + side * width;
            for value in [0, 1, max - 1, max, max + 1] {
                let valid = if kind >= 17 {
                    matches!(value, 0 | F)
                } else {
                    value <= max
                };
                run(
                    kind,
                    &|b| b[at..at + 8].copy_from_slice(&value.to_le_bytes()),
                    valid,
                );
            }
        }
    }
    for (kind, expected) in [(0, 0u8), (9, 1), (15, 1), (16, 2)] {
        for side in [0, 1] {
            let at = 23 + side * (9 + usize::from(expected) * 8);
            for count in [0, 1, 2, 3, 4, 5] {
                run(
                    kind,
                    &|b| {
                        b[at] = count;
                    },
                    count == expected,
                );
            }
            if expected != 0 {
                for value in [0, 1, F - 1, F, F + 1] {
                    let valid = if kind == 9 {
                        value <= F
                    } else {
                        matches!(value, 0 | F)
                    };
                    run(
                        kind,
                        &|b| b[at + 1..at + 9].copy_from_slice(&value.to_le_bytes()),
                        valid,
                    );
                }
            }
        }
    }
    for side in [0, 1] {
        let start = 33 + 5 * side;
        for length in [0, 1, 2, 63, 64, 65] {
            let mut list = VarU64(length).encode_to_vec();
            list.resize(1 + length as usize * 4, 0);
            run(
                24,
                &|b| {
                    b.splice(start..start + 5, list.iter().copied());
                },
                (1..=64).contains(&length),
            );
        }
        for id in [
            0,
            1,
            nacre_text::VOCAB_SIZE - 1,
            nacre_text::VOCAB_SIZE,
            nacre_text::VOCAB_SIZE + 1,
        ] {
            run(
                24,
                &|b| b[start + 1..start + 5].copy_from_slice(&id.to_le_bytes()),
                id < nacre_text::VOCAB_SIZE,
            );
        }
    }
    for side in [0, 1] {
        let start = 33 + 5 * side + 1;
        for stop in nacre_text::STOP_IDS {
            let WireCase {
                header,
                entries,
                mut bytes,
                starts,
            } = wire_case(ROWS, 0, false, 24, |b| {
                b[start..start + 4].copy_from_slice(&stop.to_le_bytes());
            });
            verify_wire(&header, &entries, &bytes, 0, false).unwrap();
            let at = starts[DRAW_ROWS - 1] + 34 + start;
            bytes[at..at + 4].fill(0);
            assert!(verify_wire(&header, &entries, &bytes, 0, false).is_err());
        }
    }
    for position in [1542u16, 1543, 1544] {
        run(
            0,
            &|b| b[8..10].copy_from_slice(&position.to_le_bytes()),
            position == 1543,
        );
    }
    for kind in [23, 24, 25] {
        run(
            24,
            &|b| {
                b[10] = kind;
            },
            kind == 24,
        );
    }
}

#[derive(Clone, Copy)]
struct Source<'a>(&'a Traces);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .file(Stage::Genesis)
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

fn trace_block(traces: &Traces, height: u64) -> BlockInput {
    let block = traces.block(Stage::MainOne, height).unwrap();
    let read = |kind, id| {
        traces
            .get(Stage::MainOne, kind, &id)
            .unwrap()
            .wire()
            .to_vec()
    };
    let header = read("BlockHeader", block.id);
    let body = read(
        "BlockBody",
        BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let payloads = block.summary["inputs"]["payloads"]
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

fn migration_contract(node: &Coordinator<Source<'_>, Fixture>, candidate: Hash) {
    let parent = node.tip();
    let before = parent.release.point.model;
    assert_ne!(before, candidate);
    let net = Net {
        network: parent.release.network.id(),
        fork: parent.release.fork,
    };
    let mut seed = 1u16.encode_to_vec();
    net.network.encode(&mut seed);
    net.fork.encode(&mut seed);
    [71u8; 32].encode(&mut seed);
    parent.release.block_id.encode(&mut seed);
    let base = parent.exams.active();
    let draw = base
        .migration_draw(h(HashContext::MigrationDraw, &seed))
        .unwrap();
    assert_eq!(draw.pool(), base.pins().pool);
    let entries: Vec<_> = draw
        .items()
        .iter()
        .map(|item| (item.row.kind, item.ordinal))
        .collect();
    let rows: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(position, &(kind, ordinal))| {
            let mut row = row(0, position as u16, kind);
            row[11..15].copy_from_slice(&ordinal.to_le_bytes());
            row
        })
        .collect();
    let draw_id = draw.hash();
    let WireCase {
        mut header,
        entries,
        bytes,
        ..
    } = wire_proof([17; 32], draw_id, &[before, candidate], entries, &rows, 0);
    header.net = net;
    let find = query(header.block, 0);
    let inv = locator(net, &bytes);
    let mut context = ComparisonContext {
        draw: draw_id,
        before,
        after: candidate,
        migration: true,
        entries: &entries,
    };
    verify_comparison(&header, find, inv, &bytes, &context).unwrap();
    // A rules migration must use its predecessor base and the actual
    // predecessor in the seed, which determines a different draw here.
    *seed.last_mut().unwrap() ^= 1;
    context.draw = base
        .migration_draw(h(HashContext::MigrationDraw, &seed))
        .unwrap()
        .hash();
    assert_ne!(context.draw, draw_id);
    assert!(verify_comparison(&header, find, inv, &bytes, &context).is_err());
}

/// Inspect the real response independently of the size and work planner.
fn check_rows(bytes: &[u8], archived_body: &[u8]) -> (usize, usize) {
    let mut reader = Reader::new(&bytes[PREFIX..]);
    let (mut widest, mut start) = (0, 0);
    let mut histories = 0;
    let mut items = VarU64(ROWS).encode_to_vec();
    for position in 0..DRAW_ROWS {
        start = bytes.len() - reader.remaining();
        assert_eq!(u16::decode(&mut reader).unwrap(), 2);
        reader.take(32).unwrap();
        let item = reader.remaining_bytes();
        assert_eq!(u64::decode(&mut reader).unwrap(), 1);
        assert_eq!(usize::from(u16::decode(&mut reader).unwrap()), position);
        let kind = u8::decode(&mut reader).unwrap();
        u32::decode(&mut reader).unwrap();
        for _ in 0..2 {
            u64::decode(&mut reader).unwrap();
            let count = VarU64::decode(&mut reader).unwrap().0;
            reader.take(count as usize * 8).unwrap();
        }
        if kind >= 17 {
            for _ in 0..2 {
                let ids = List::<u32, 64>::decode(&mut reader).unwrap();
                assert!(!ids.as_slice().is_empty());
                histories += 1;
            }
        }
        items.extend_from_slice(&item[..item.len() - reader.remaining()]);
        let path = ListProof::decode(&mut reader).unwrap();
        assert_eq!(path.count(), ROWS);
        assert_eq!(path.index(), position as u64);
        widest = widest.max(bytes.len() - reader.remaining() - start);
    }
    assert_eq!(histories, 64);
    assert_eq!(reader.remaining(), 0);
    // The block ends with the original item table, including histories that stop early.
    assert!(
        archived_body.ends_with(&items),
        "comparison items differ from the archive"
    );
    (widest, start)
}

fn checked_history(tokenizer: nacre_text::Tokenizer) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let traces = Traces::load(root).unwrap();
    let genesis = traces.genesis().unwrap();
    let end = traces.height(Stage::MainOne);
    let dir = Scratch::new();
    let mut node = Coordinator::<_, Fixture>::fixture(
        &dir.0,
        &genesis,
        &ParameterTable::private_tiny(),
        Source(&traces),
        vec![],
    )
    .unwrap();
    node.fixture_attach_tokenizer(tokenizer).unwrap();
    let candidate = BlockHeader::decode_exact(&trace_block(&traces, end).header)
        .unwrap()
        .model;
    migration_contract(&node, candidate);
    for height in 1..=end {
        node.stage(trace_block(&traces, height))
            .unwrap_or_else(|error| panic!("stage height {height}: {error}"));
    }
    node.follow([]).unwrap();

    let pin = node.read(Select::Head).unwrap();
    let at = pin.at();
    let old = node.read(Select::Height(end - 1)).unwrap();
    let route = Route {
        genesis: genesis.hash(),
        net: Net {
            network: at.network,
            fork: at.fork,
        },
    };
    let request = query(at.block_id, 0);
    let responses = response_pool(u128::MAX);
    let work_before = node.tip().chainwork;
    let score_before = node.tip().score_work;
    let ledger_before = pin.ledger().state().hash();
    let check = Request::begin(route, &pin, request, &mut allowance()).unwrap();
    let quiet = query(old.at().block_id, 0);
    assert!(matches!(
        Request::begin(route, &old, quiet, &mut allowance()),
        Err(Failure::NotFound)
    ));
    let (Control::Found { item: None, .. }, None) =
        comparison::find(route, &old, quiet, &mut allowance(), &responses).unwrap()
    else {
        panic!("rowless reply")
    };
    let wrong = comparison::find(
        route,
        &pin,
        query(at.block_id, 1),
        &mut allowance(),
        &responses,
    )
    .unwrap();
    assert!(matches!(wrong, (Control::Found { item: None, .. }, None)));
    for offset in [u64::MAX / ROWS, u64::MAX / ROWS + 1] {
        assert!(matches!(
            comparison::find(
                route,
                &pin,
                query(at.block_id, offset),
                &mut allowance(),
                &responses
            ),
            Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
                "order arithmetic"
            )))
        ));
    }
    let mut budget = allowance();
    for unavailable in [genesis.hash(), [72; 32], old.at().block_id] {
        let find = query(unavailable, 0);
        let (reply, offer) =
            comparison::serve(route, &node, find, &mut allowance(), &responses).unwrap();
        assert_eq!(
            reply,
            Control::Found {
                query: find,
                item: None
            }
        );
        assert!(offer.is_none());
    }
    let (reply, offer) = comparison::serve(route, &node, request, &mut budget, &responses).unwrap();
    let offer = offer.unwrap();
    let find_work = u128::MAX - budget.work;

    let hello = Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route,
        split: None,
        kinds: List::new(vec![KIND]).unwrap(),
    };
    let (mut publisher, mut receiver) = (
        Exchange::new(hello.clone()).unwrap(),
        Exchange::new(hello.clone()).unwrap(),
    );
    let now = Instant::now();
    for exchange in [&mut publisher, &mut receiver] {
        exchange
            .receive(&Control::Hello(hello.clone()), now)
            .unwrap();
    }
    let find = Control::Find(request);
    receiver.send(&find, now).unwrap();
    publisher.receive(&find, now).unwrap();
    publisher.send(&reply, now).unwrap();
    let reply = Control::decode_packet(route, &reply.encode_packet(route).unwrap()).unwrap();
    receiver.receive(&reply, now).unwrap();
    let Control::Found {
        item: Some(inv), ..
    } = reply
    else {
        panic!("checked reply absent")
    };
    let mut download =
        Download::new(route, PEER, KIND, inv.id, Some(inv.length), inv.length).unwrap();
    let get = download.get(51, 0).unwrap();
    receiver.send_get(get, now).unwrap();
    let Packet::Get(get) = Packet::decode(route, &Packet::Get(get).encode(route).unwrap()).unwrap()
    else {
        panic!("expected bulk request")
    };
    publisher.receive_get(get, now).unwrap();
    let bulk = offer.data(&node, route, get, &mut allowance()).unwrap();
    publisher.send_data(bulk.data(), now).unwrap();
    let packet = Packet::Data(bulk.data().clone());
    drop(bulk);
    let Packet::Data(data) = Packet::decode(route, &packet.encode(route).unwrap()).unwrap() else {
        panic!("expected bulk response")
    };
    receiver.receive_data(&data, now).unwrap();
    download
        .accept(
            get,
            SidecarMessage::FetchResult {
                route,
                peer: PEER,
                data: data.clone(),
            },
        )
        .unwrap();
    let bytes = download.finish().unwrap().unwrap();
    let mut verified = allowance();
    check.verify(&node, &reply, &bytes, &mut verified).unwrap();
    let verify_work = u128::MAX - verified.work;
    let trace = traces.block(Stage::MainOne, end).unwrap();
    let archived_body = traces
        .get(Stage::MainOne, "BlockBody", &trace.body)
        .unwrap();
    let (widest_row, late_row) = check_rows(&bytes, archived_body.wire());
    let depth = u64::BITS - (ROWS - 1).leading_zeros();
    let tree_peak = u128::from(ROWS + ROWS.div_ceil(2)) * 32
        + 2 * widest_row as u128
        + 32 * u128::from(depth.next_power_of_two());

    let recorded = |name| parse_hash(trace.summary["improvement"][name].as_str().unwrap()).unwrap();
    let binding = pin.comparison(0, &mut allowance().work).unwrap().binding();
    assert_eq!(
        binding,
        [
            pin.header().unwrap().rules,
            recorded("view"),
            recorded("draw"),
            old.release().point.model,
            pin.release().point.model,
        ]
    );

    // The full transfer demonstrated a successful demand. Bracket each
    // allowance independently while keeping the other allowances slack.
    for delta in [-1, 0, 1] {
        let mut work = allowance();
        work.work = find_work.checked_add_signed(delta).unwrap();
        let result = comparison::find(route, &pin, request, &mut work, &responses);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison proof work"))
            ));
        } else {
            assert_eq!(result.unwrap().0, reply);
            assert_eq!(work.work, delta as u128);
        }

        let mut buffer = allowance();
        buffer.response_bytes = bytes.len().checked_add_signed(delta as isize).unwrap();
        let result = comparison::find(route, &pin, request, &mut buffer, &responses);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison response bytes"))
            ));
        } else {
            assert_eq!(result.unwrap().0, reply);
        }

        let mut scratch = allowance();
        scratch.scratch_bytes = tree_peak.checked_add_signed(delta).unwrap();
        let result = comparison::find(route, &pin, request, &mut scratch, &responses);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison proof scratch bytes"))
            ));
        } else {
            assert_eq!(result.unwrap().0, reply);
        }

        let mut work = allowance();
        work.work = verify_work.checked_add_signed(delta).unwrap();
        let result = check.verify(&node, &reply, &bytes, &mut work);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison verify work"))
            ));
        } else {
            result.unwrap();
            assert_eq!(work.work, delta as u128);
        }
        let pool = response_pool(u128::from(inv.length).checked_add_signed(delta).unwrap());
        let held = comparison::find(route, &pin, request, &mut allowance(), &pool);
        if delta < 0 {
            assert!(matches!(
                held,
                Err(Failure::StagingCapacity("comparison response reservation"))
            ));
        } else {
            let (same, held) = held.unwrap();
            assert_eq!(same, reply);
            assert!(matches!(
                comparison::find(route, &pin, request, &mut allowance(), &pool),
                Err(Failure::StagingCapacity("comparison response reservation"))
            ));
            drop(held);
            assert_eq!(
                pool.remaining(ResourceKind::HostBytes),
                u128::from(inv.length) + delta as u128
            );
        }

        let mut transport = allowance();
        transport.transport_bytes = inv.length.checked_add_signed(delta as i64).unwrap();
        let result = check.verify(&node, &reply, &bytes, &mut transport);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity(
                    "comparison verify transport bytes"
                ))
            ));
        } else {
            result.unwrap();
            assert_eq!(transport.transport_bytes, delta as u64);
        }
        let mut buffer = allowance();
        buffer.response_bytes = bytes.len().checked_add_signed(delta as isize).unwrap();
        let result = check.verify(&node, &reply, &bytes, &mut buffer);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison verify response bytes"))
            ));
        } else {
            result.unwrap();
        }
        let mut transport = allowance();
        transport.transport_bytes = u64::from(get.length)
            .checked_add_signed(delta as i64)
            .unwrap();
        let result = offer.data(&node, route, get, &mut transport);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison transport bytes"))
            ));
        } else {
            assert_eq!(result.unwrap().data(), &data);
        }
        let mut buffer = allowance();
        buffer.response_bytes = (2 * bytes.len())
            .checked_add_signed(delta as isize)
            .unwrap();
        let result = offer.data(&node, route, get, &mut buffer);
        if delta < 0 {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("comparison bulk response bytes"))
            ));
        } else {
            assert_eq!(result.unwrap().data(), &data);
        }
    }
    let limited = response_pool(u128::from(inv.length));
    let mut work = allowance();
    work.work = find_work - 1;
    assert!(matches!(
        comparison::find(route, &pin, request, &mut work, &limited),
        Err(Failure::StagingCapacity("comparison proof work"))
    ));
    assert_eq!(
        limited.remaining(ResourceKind::HostBytes),
        u128::from(inv.length)
    );
    let pool = response_pool(2 * u128::from(inv.length));
    let held = comparison::find(route, &pin, request, &mut allowance(), &pool)
        .unwrap()
        .1
        .unwrap();
    let bulk = held.data(&node, route, get, &mut allowance()).unwrap();
    assert!(matches!(
        held.data(&node, route, get, &mut allowance()),
        Err(Failure::StagingCapacity("comparison response reservation"))
    ));
    drop(bulk);
    assert_eq!(
        held.data(&node, route, get, &mut allowance())
            .unwrap()
            .data(),
        &data
    );
    drop(held);
    assert_eq!(
        pool.remaining(ResourceKind::HostBytes),
        2 * u128::from(inv.length)
    );
    let mut cumulative = allowance();
    cumulative.work = 2 * verify_work;
    cumulative.transport_bytes = 2 * inv.length;
    for _ in 0..2 {
        check
            .verify(&node, &reply, &bytes, &mut cumulative)
            .unwrap();
    }
    assert_eq!(cumulative.work, 0);
    assert_eq!(cumulative.transport_bytes, 0);
    assert!(matches!(
        check.verify(&node, &reply, &bytes, &mut cumulative),
        Err(Failure::StagingCapacity(
            "comparison verify transport bytes"
        ))
    ));
    check
        .verify(&node, &reply, &bytes, &mut allowance())
        .unwrap();

    for index in [
        34,
        66,
        98,
        PREFIX + 34,
        PREFIX + 45,
        late_row + 34 + 15,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let reply = found(route.net, request, &changed);
        assert!(
            check
                .verify(&node, &reply, &changed, &mut allowance())
                .is_err()
        );
    }
    let wrong = Control::Found {
        query: request,
        item: Some(Inv { id: [0; 32], ..inv }),
    };
    assert!(
        check
            .verify(&node, &wrong, &bytes, &mut allowance())
            .is_err()
    );
    let wrong = Control::Found {
        query: query(at.block_id, 1),
        item: Some(inv),
    };
    assert!(
        check
            .verify(&node, &wrong, &bytes, &mut allowance())
            .is_err()
    );
    assert!(
        offer
            .data(&node, route, Get { offset: 1, ..get }, &mut allowance())
            .is_err()
    );

    assert_eq!(node.tip().release.point.height, end);
    assert_eq!(node.tip().chainwork, work_before);
    assert_eq!(node.tip().score_work, score_before);
    assert_eq!(pin.ledger().state().hash(), ledger_before);
    let parent = pin.header().unwrap().parent;
    let append = node.stage_fixture_payment(at.block_id, PEER).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, append);
    check
        .verify(&node, &reply, &bytes, &mut allowance())
        .unwrap();
    let mut replacement = parent;
    for _ in 0..3 {
        replacement = node.stage_fixture_payment(replacement, PEER).unwrap();
    }
    assert!(node.follow([]).unwrap().detach.contains(&at.block_id));
    assert_eq!(node.tip().release.block_id, replacement);
    assert!(matches!(
        check.verify(&node, &reply, &bytes, &mut allowance()),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        offer.data(&node, route, get, &mut allowance()),
        Err(Failure::WrongBranch)
    ));
    let pin = node.read(Select::Height(end)).unwrap();
    assert_ne!(pin.at().block_id, at.block_id);
    assert!(
        comparison::find(
            route,
            &pin,
            query(pin.at().block_id, 0),
            &mut allowance(),
            &responses
        )
        .unwrap()
        .1
        .is_none()
    );
    println!(
        "comparison response {} bytes, construction {find_work} work units, verification {verify_work} work units",
        bytes.len()
    );
}

#[test]
fn pilot_proofs_checked_comparison() {
    let dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 fixture directory");
    let tokenizer = nacre_text::Tokenizer::load(dir).expect("all three profile 0 files must match");
    wire_ranges();
    field_ranges();
    checked_history(tokenizer);
}
