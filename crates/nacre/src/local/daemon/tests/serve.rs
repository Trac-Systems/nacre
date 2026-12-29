//! Locate pages on the daemon's own node from the
//! checked selected branch, owner copies, part and comparison proofs with
//! their bulk Gets, and withdrawal of expired and replaced offers.

use std::time::{Duration, Instant};

use nacre_codec::Hash;
use nacre_p2p::{Control, Data, Find, Get, Locate, Net, Point, Route, transfer::PART_BYTES};
use nacre_replay::Stage;

use super::*;
use crate::{
    local::serve::Owner,
    proofs::{comparison, parts},
};

const PEER: Hash = [0x71; 32];
const OTHER: Hash = [0x72; 32];
const GENERATION: u64 = 1;

fn get(request: u64, kind: u8, id: Hash, offset: u64) -> Get {
    Get {
        request,
        kind,
        id,
        offset,
        length: PART_BYTES as u32,
    }
}

fn find(request: u64, kind: u8, anchor: Hash, index: u64) -> Find {
    Find {
        request,
        kind,
        anchor,
        key: [0; 32],
        index,
    }
}

fn locate(anchors: &[(u64, Hash)], limit: u16) -> Locate {
    Locate {
        request: 9,
        anchors: nacre_p2p::Points::new(
            anchors
                .iter()
                .map(|&(index, id)| Point { index, id })
                .collect(),
        )
        .unwrap(),
        limit,
    }
}

fn page(owner: &mut Owner, node: &Node, query: &Locate) -> nacre_p2p::Page {
    let Some(Control::Page(page)) = owner.locate(node, query) else {
        panic!("expected a page");
    };
    assert_eq!(page.request, query.request);
    page
}

fn absent(data: &Data) -> bool {
    data.total == 0 && data.content.is_none()
}

/// Every part of an offered proof, in offset order.
fn proof_bytes(owner: &mut Owner, node: &Node, peer: Hash, inv: nacre_p2p::Inv) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut offset = 0;
    while offset < inv.length {
        let get = Get::from_inventory(40 + offset, inv, offset).unwrap();
        let data = owner.get(node, peer, GENERATION, get);
        data.check_for(get, Some(inv.length)).unwrap();
        let content = data.content.expect("offered part");
        bytes.extend_from_slice(content.as_slice());
        offset += content.as_slice().len() as u64;
    }
    bytes
}

fn part_allowance() -> parts::Allowance {
    parts::Allowance {
        read: u64::MAX,
        hash: u128::MAX,
        buffer: usize::MAX,
        scratch: u64::MAX,
        transport: u64::MAX,
    }
}

fn comparison_allowance() -> comparison::Allowance {
    comparison::Allowance {
        work: u128::MAX,
        response_bytes: usize::MAX,
        scratch_bytes: u128::MAX,
        transport_bytes: u64::MAX,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scored_feed_allows_status_serving_and_follow() {
    use std::{num::NonZeroUsize, sync::mpsc};

    use crate::local::miner;

    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let (bundle, _) = grant_fixture::short_definition(path);
    let genesis = bundle.genesis.hash();
    let payout = [0x73; 32];

    let operations = &["node/status"];
    let admission = Arc::new(super::stop::daemon(&launcher, operations));
    let handle = super::stop::attach(&admission, &launcher, operations).await;
    let (parent, child, copies) = admission
        .update(|_, node| {
            let first = node.0.stage_fixture_payment(genesis, payout).unwrap();
            node.0.follow([]).unwrap();
            let child = node.0.stage_fixture_payment(first, payout).unwrap();
            let pin = node.0.read(Select::Head).unwrap();
            assert_eq!(pin.at().block_id, first);
            let input = pin.inputs().unwrap();
            let copies = [
                (5, first, input.header),
                (6, pin.header().unwrap().body_id, input.body),
            ];
            (pin.at(), child, copies)
        })
        .unwrap();

    private::replace(
        launcher.config(),
        miner::CONFIG,
        json!({
            "version": 1,
            "payout": blake3::Hash::from_bytes(payout).to_hex().as_str(),
            "isolated": true,
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let (miner, _halt) = miner::start(
        &admission,
        miner::MiningConfig {
            payout,
            grant: None,
            isolated: false,
        }
        .check(launcher.config())
        .unwrap(),
        NonZeroUsize::MIN,
        &[0; 32],
    )
    .unwrap();
    let (started, scoring) = tokio::sync::oneshot::channel();
    let (release, resume) = mpsc::channel();
    let worker = tokio::task::spawn_blocking(move || {
        miner.host().test_score(move || {
            started.send(()).unwrap();
            resume.recv().unwrap();
            // Even a scoring error belongs only to its original parent.
            Err(Code::Unverified)
        })
    });
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, scoring).await.unwrap().unwrap();
    let status_node = Arc::clone(&admission);
    let status =
        tokio::spawn(async move { request(&status_node, "/v1/node/status", &handle, b"{}").await });
    let status = tokio::time::timeout(limit, status).await.unwrap().unwrap();
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        status["data"]["head"],
        json!({
            "network": parent.network,
            "fork": parent.fork,
            "height": "1",
            "block_id": blake3::Hash::from_bytes(parent.block_id).to_hex().as_str(),
        })
    );

    let route = Route {
        net: Net {
            network: parent.network,
            fork: parent.fork,
        },
        genesis,
    };
    let serve = Arc::clone(&admission);
    let served = tokio::task::spawn_blocking(move || {
        let mut owner = Owner::new(route);
        serve
            .update(|_, node| {
                for (kind, id, wire) in copies {
                    for (index, expected) in wire.chunks(PART_BYTES).enumerate() {
                        let get = get(1, kind, id, (index * PART_BYTES) as u64);
                        let data = owner.get(node, PEER, GENERATION, get);
                        data.check_for(get, Some(wire.len() as u64)).unwrap();
                        assert_eq!(data.content.unwrap().as_slice(), expected);
                    }
                }
            })
            .unwrap()
    });
    tokio::time::timeout(limit, served).await.unwrap().unwrap();

    let follow = Arc::clone(&admission);
    let advanced = tokio::task::spawn_blocking(move || {
        follow
            .update(|_, node| {
                node.0.follow([]).unwrap();
                node.checked_head().unwrap()
            })
            .unwrap()
    });
    assert_eq!(
        tokio::time::timeout(limit, advanced)
            .await
            .unwrap()
            .unwrap()
            .block_id,
        child
    );
    release.send(()).unwrap();
    assert!(
        !tokio::time::timeout(limit, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    );
}

#[test]
fn resumable_parts_serves_retained_history_and_withdraws_stale_offers() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path().to_owned();
    copy_tokenizer(&path);
    let data = launcher.root(RootKind::Data).unwrap();
    let (definition, ..) = local_definition(data).unwrap();
    let bundle = trial_archive::bundle(&definition.genesis);
    trial_archive::publish(&path, &bundle, Stage::MainOne, 1..=18);
    let old = trial_archive::publish(&path, &bundle, Stage::MainTwo, 19..=19);
    let options = Options::from_fields(&object([])).unwrap();
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let genesis = node.0.read(Select::Height(0)).unwrap().at().block_id;
    let route = Route {
        net: Net {
            network: old.network,
            fork: old.fork,
        },
        genesis,
    };
    let ids: Vec<Hash> = (0..=old.height)
        .map(|height| node.0.read(Select::Height(height)).unwrap().at().block_id)
        .collect();
    let mut owner = Owner::new(route);
    // Offers expire on the owner's clock. Real time passes while proofs are
    // checked and the branch is replaced, so the test moves the clock itself.
    let mut now = Instant::now();
    owner.set_clock(now);

    // Locate: the first shared point and its checked successors.
    let all = page(&mut owner, &node, &locate(&[(0, genesis)], 128));
    assert_eq!(
        all.common,
        Some(Point {
            index: 0,
            id: genesis
        })
    );
    let listed: Vec<Hash> = all
        .entries
        .as_slice()
        .iter()
        .map(|point| point.id)
        .collect();
    assert_eq!(listed, ids[1..]);
    assert!(!all.more);
    let first = page(&mut owner, &node, &locate(&[(0, genesis)], 4));
    assert_eq!(first.entries.as_slice().len(), 4);
    assert!(first.more);
    // A foreign anchor falls back to the next shared one. With none shared
    // the page is empty: nothing is claimed.
    let fork = page(
        &mut owner,
        &node,
        &locate(&[(12, [0x5a; 32]), (8, ids[8])], 128),
    );
    assert_eq!(
        fork.common,
        Some(Point {
            index: 8,
            id: ids[8]
        })
    );
    assert_eq!(fork.entries.as_slice()[0].id, ids[9]);
    let none = page(&mut owner, &node, &locate(&[(3, [0x5b; 32])], 128));
    assert_eq!(none.common, None);
    assert!(none.entries.as_slice().is_empty() && !none.more);

    // Owner copies: header, body and edit payloads of selected blocks.
    let mut payloads = 0;
    for height in 1..=old.height {
        let pin = node.0.read(Select::Height(height)).unwrap();
        let input = pin.inputs().unwrap().clone();
        let header = pin.header().unwrap().clone();
        let mut copies = vec![(5, ids[height as usize], input.header.clone())];
        copies.push((6, header.body_id, input.body.clone()));
        for (id, raw) in &input.payloads {
            copies.push((20, *id, raw.clone()));
            payloads += 1;
        }
        for (kind, id, raw) in copies {
            let request = get(height, kind, id, 0);
            let data = owner.get(&node, PEER, GENERATION, request);
            data.check_for(request, Some(raw.len() as u64)).unwrap();
            assert_eq!(data.total, raw.len() as u64, "kind {kind} at {height}");
            let served = data.content.unwrap();
            assert_eq!(
                served.as_slice(),
                &raw[..raw.len().min(PART_BYTES)],
                "kind {kind} at {height}"
            );
        }
    }
    assert!(payloads > 0, "the trace carries edit payloads");
    for request in [
        get(1, 5, [0x5c; 32], 0),
        get(2, 6, [0x5d; 32], 0),
        get(3, 20, [0x5e; 32], 0),
        // Past the end of a header.
        get(4, 5, old.block_id, PART_BYTES as u64),
        // A kind this owner does not serve.
        get(5, 13, old.block_id, 0),
    ] {
        assert!(absent(&owner.get(&node, PEER, GENERATION, request)));
    }

    // A part proof: offered to the asking peer only, and checked against
    // the receiver's own copy of the block.
    let pin = node.0.read(Select::Head).unwrap();
    let query = find(21, parts::KIND, old.block_id, 0);
    let found = owner.find(&node, PEER, GENERATION, query);
    let Control::Found {
        item: Some(inv), ..
    } = found
    else {
        panic!("part proof offered: {found:?}")
    };
    let bytes = proof_bytes(&mut owner, &node, PEER, inv);
    parts::verify(
        route,
        &pin,
        pin.snapshot(),
        query,
        &found,
        Some(&bytes),
        &mut part_allowance(),
    )
    .unwrap();
    let bulk = Get::from_inventory(60, inv, 0).unwrap();
    assert!(absent(&owner.get(&node, OTHER, GENERATION, bulk)));
    assert!(absent(&owner.get(&node, PEER, GENERATION + 1, bulk)));
    // A repeated Find replaces that peer's offer. Another part of the same
    // block is a separate offer.
    assert_eq!(owner.find(&node, PEER, GENERATION, query), found);
    assert_eq!(owner.offered_at(now), 1);
    let beyond = find(22, parts::KIND, old.block_id, u64::from(u32::MAX));
    assert_eq!(
        owner.find(&node, PEER, GENERATION, beyond),
        Control::Found {
            query: beyond,
            item: None
        }
    );
    for anchor in [[0x5f; 32], genesis] {
        let unknown = find(23, parts::KIND, anchor, 0);
        assert_eq!(
            owner.find(&node, PEER, GENERATION, unknown),
            Control::Found {
                query: unknown,
                item: None
            }
        );
    }

    // Comparison paths: the improvement at 18 carries one, its parent none.
    let scored = node.0.read(Select::Height(18)).unwrap();
    let query = find(24, comparison::KIND, ids[18], 0);
    let found = owner.find(&node, PEER, GENERATION, query);
    let Control::Found {
        item: Some(inv), ..
    } = found
    else {
        panic!("comparison proof offered: {found:?}")
    };
    let check =
        comparison::Request::begin(route, &scored, query, &mut comparison_allowance()).unwrap();
    let bytes = proof_bytes(&mut owner, &node, PEER, inv);
    check
        .verify(&node.0, &found, &bytes, &mut comparison_allowance())
        .unwrap();
    let rowless = find(25, comparison::KIND, ids[17], 0);
    assert_eq!(
        owner.find(&node, PEER, GENERATION, rowless),
        Control::Found {
            query: rowless,
            item: None
        }
    );

    // An unused offer expires and its parts are no longer served.
    assert_eq!(owner.offered_at(now), 2);
    now += Duration::from_secs(61);
    owner.set_clock(now);
    assert_eq!(owner.offered_at(now), 0);
    assert!(absent(&owner.get(&node, PEER, GENERATION, bulk)));

    // A replaced branch withdraws its offers and its advertisement.
    let query = find(26, parts::KIND, old.block_id, 0);
    let Control::Found {
        item: Some(stale), ..
    } = owner.find(&node, PEER, GENERATION, query)
    else {
        panic!("part proof offered again")
    };
    drop((node, lock));
    let replacement = trial_archive::publish(&path, &bundle, Stage::Retry, 18..=20);
    assert_ne!(replacement.block_id, old.block_id);
    let (node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(owner.offered_at(now), 1);
    let stale = Get::from_inventory(70, stale, 0).unwrap();
    assert!(absent(&owner.get(&node, PEER, GENERATION, stale)));
    assert_eq!(owner.offered_at(now), 0, "stale offer withdrawn");
    assert!(absent(&owner.get(
        &node,
        PEER,
        GENERATION,
        get(7, 5, old.block_id, 0)
    )));
    let replaced = page(&mut owner, &node, &locate(&[(0, genesis)], 128));
    let listed: Vec<Hash> = replaced
        .entries
        .as_slice()
        .iter()
        .map(|point| point.id)
        .collect();
    assert_eq!(listed.len() as u64, replacement.height);
    assert_eq!(listed[..17], ids[1..18]);
    assert_eq!(listed.last(), Some(&replacement.block_id));
    assert!(!listed.contains(&old.block_id));
    let unknown = find(27, parts::KIND, old.block_id, 0);
    assert_eq!(
        owner.find(&node, PEER, GENERATION, unknown),
        Control::Found {
            query: unknown,
            item: None
        }
    );
}
