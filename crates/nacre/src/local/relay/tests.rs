//! The pending item codec and the bounded pool (11 §2.2).

use super::*;

fn proof() -> TrialProof {
    TrialProof {
        anchor: [1; 32],
        start: 2,
        trial: 3,
        draw_height: 4,
        draw_block: [5; 32],
        seed: [6; 32],
        // Version 1 with one segment end.
        delay: DelayProof::decode(&mut Reader::new(&[[1, 0, 1].as_slice(), &[9; 32]].concat()))
            .unwrap(),
    }
}

/// Fabricated bytes of `length` standing for an encoded item.
fn object(seed: u32, length: usize) -> Vec<u8> {
    let mut bytes = seed.to_le_bytes().to_vec();
    bytes.resize(length.max(4), 0xab);
    bytes
}

fn tx(owner: u32, tip: u128) -> (Hash, Meta, u128) {
    let mut id = [0; 32];
    id[..4].copy_from_slice(&owner.to_le_bytes());
    (
        id,
        Meta::Tx {
            class: TxClass::Payment,
            valid_until: 100,
        },
        tip,
    )
}

#[test]
fn forecast_counts_the_complete_pending_opening() {
    const REVEAL: u64 = 3_611;
    const SEGMENTS: u64 = 1024;
    const DETACHED: u64 = 4_157_792;
    let mut trial = proof();
    let mut delay = vec![1, 0, 0x80, 8];
    delay.resize(4 + 32 * SEGMENTS as usize, 0x71);
    trial.delay = DelayProof::decode(&mut Reader::new(&delay)).unwrap();
    for payload in [DETACHED - 1, DETACHED, DETACHED + 1] {
        let expected = if payload <= DETACHED {
            Ok(PENDING_BYTES - (DETACHED - payload))
        } else {
            Err(Code::TooLarge)
        };
        assert_eq!(opening_bytes(REVEAL, SEGMENTS, payload), expected);
        let item = Item::Opening {
            reveal: vec![0; REVEAL as usize],
            proof: trial.clone(),
            payload: vec![0; payload as usize],
        };
        assert_eq!(item.encode().map(|bytes| bytes.len() as u64), expected);
    }
    assert_eq!(
        opening_bytes(REVEAL, SEGMENTS, 100_145_791),
        Err(Code::TooLarge)
    );
    assert_eq!(opening_bytes(REVEAL, u64::MAX, 0), Err(Code::TooLarge));
    assert_eq!(
        commitment_bytes(COMMITMENT_BYTES as u64),
        Ok(COMMITMENT_BYTES as u64 + 6)
    );
    assert_eq!(
        commitment_bytes(COMMITMENT_BYTES as u64 + 1),
        Err(Code::TooLarge)
    );
}

#[test]
fn pending_items_round_trip_and_refuse_malformed_bytes() {
    let items = [
        Item::Tx(vec![1; 300]),
        Item::Commitment(vec![2; 4000]),
        Item::Opening {
            reveal: vec![3; 700],
            proof: proof(),
            payload: vec![4; 9000],
        },
    ];
    for item in &items {
        let bytes = item.encode().unwrap();
        assert_eq!(&Item::decode(&bytes).unwrap(), item);
        // The locator is the 11 §6 transport locator of kind 74.
        let mut hasher = transport_hasher(KIND).unwrap();
        hasher.update(&bytes);
        assert_eq!(locator(&bytes), hasher.finalize());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Item::decode(&trailing).is_err());
        assert!(Item::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut version = bytes.clone();
        version[0] = 2;
        assert!(Item::decode(&version).is_err());
    }
    let mut class = items[0].encode().unwrap();
    class[2] = 3;
    assert!(Item::decode(&class).is_err());
    // Over the 4 MiB object cap in either direction.
    assert_eq!(
        Item::Opening {
            reveal: vec![3; 700],
            proof: proof(),
            payload: vec![4; OBJECT_BYTES],
        }
        .encode(),
        Err(Code::TooLarge)
    );
    assert!(Item::Tx(vec![0; TX_BYTES + 1]).encode().is_err());
    assert!(Item::decode(&vec![0; OBJECT_BYTES + 1]).is_err());
}

/// Each peer holds at most 128 items, the pool 1024. A full scope evicts
/// its lowest fee per byte, then its oldest. An item with a lower fee per
/// byte than everything held is refused and nothing is evicted.
#[test]
fn caps_evict_lowest_fee_per_byte_then_oldest() {
    let mut pool = Pool::default();
    let peer = Some([7; 32]);
    let mut first = None;
    for n in 0..PEER_ITEMS as u32 {
        // Equal fee per byte throughout: tip 10 per 100 bytes.
        let locator = pool
            .insert(object(n, 100), tx(n, 10), peer)
            .expect("room for the peer");
        first.get_or_insert(locator);
    }
    assert_eq!(pool.len(), PEER_ITEMS);
    // A duplicate owner or locator is refused before any cap.
    assert_eq!(
        pool.insert(object(1, 100), tx(1, 99), peer),
        Err(Refusal::Duplicate)
    );
    // A lower fee per byte than every held item: refused, nothing evicted.
    assert_eq!(
        pool.insert(object(1000, 200), tx(1000, 10), peer),
        Err(Refusal::Full)
    );
    assert_eq!(pool.len(), PEER_ITEMS);
    // Equal fee per byte: the oldest held item leaves for the new one.
    let first = first.unwrap();
    assert!(pool.contains(&first));
    pool.insert(object(1001, 100), tx(1001, 10), peer).unwrap();
    assert!(!pool.contains(&first));
    assert_eq!(pool.len(), PEER_ITEMS);
    // A higher fee per byte evicts the next oldest of the equal lowest.
    let second = locator(&object(1, 100));
    pool.insert(object(1002, 100), tx(1002, 11), peer).unwrap();
    assert!(!pool.contains(&second));
    assert!(pool.contains(&locator(&object(2, 100))));
    assert_eq!(pool.len(), PEER_ITEMS);
    // Another peer has its own allowance.
    pool.insert(object(2000, 100), tx(2000, 1), Some([8; 32]))
        .unwrap();
    assert_eq!(pool.len(), PEER_ITEMS + 1);

    // The total cap evicts across peers by the same ranking: fill it from
    // more peers, then a better item replaces the lowest one anywhere.
    let mut n = 3000;
    'fill: for peer in 9u8.. {
        for _ in 0..PEER_ITEMS {
            if pool.len() == TOTAL_ITEMS {
                break 'fill;
            }
            pool.insert(object(n, 100), tx(n, 20), Some([peer; 32]))
                .unwrap();
            n += 1;
        }
    }
    assert_eq!(pool.len(), TOTAL_ITEMS);
    let lowest = locator(&object(2000, 100));
    assert!(pool.contains(&lowest));
    pool.insert(object(n, 100), tx(n, 30), Some([200; 32]))
        .unwrap();
    assert_eq!(pool.len(), TOTAL_ITEMS);
    assert!(
        !pool.contains(&lowest),
        "the lowest fee per byte left first"
    );
    // A local item competes by fee alone.
    assert_eq!(
        pool.insert(object(n + 1, 100), tx(n + 1, 0), None),
        Err(Refusal::Full)
    );
    pool.insert(object(n + 2, 100), tx(n + 2, 1000), None)
        .unwrap();
    assert_eq!(pool.len(), TOTAL_ITEMS);
}

#[test]
fn byte_caps_bound_each_peer_and_the_pool() {
    let mut pool = Pool::default();
    let peer = Some([7; 32]);
    let big = PEER_BYTES / 4;
    for n in 0..4 {
        pool.insert(object(n, big), tx(n, 100), peer).unwrap();
    }
    assert_eq!(pool.bytes(), PEER_BYTES);
    // One more byte from the same peer needs room: a better item evicts
    // exactly enough, a worse one is refused.
    assert_eq!(
        pool.insert(object(9, 10), tx(9, 0), peer),
        Err(Refusal::Full)
    );
    pool.insert(object(10, 10), tx(10, 1_000_000), peer)
        .unwrap();
    assert_eq!(pool.len(), 4);
    assert!(pool.bytes() <= PEER_BYTES);
    // Pool-wide bytes: four peers fill 64 MiB.
    for peer in 20u8..24 {
        for n in 0..4 {
            let owner = u32::from(peer) * 100 + n;
            let _ = pool.insert(object(owner, big), tx(owner, 100), Some([peer; 32]));
        }
    }
    assert!(pool.bytes() <= TOTAL_BYTES);
    assert!(pool.len() <= TOTAL_ITEMS);
}

#[test]
fn announcements_skip_the_source_and_reset_on_a_new_round() {
    let mut pool = Pool::default();
    let (source, other) = ([7; 32], [8; 32]);
    let relayed = pool.insert(object(1, 50), tx(1, 1), Some(source)).unwrap();
    let local = pool.insert(object(2, 60), tx(2, 1), None).unwrap();
    // Nothing local is sent before its first announcement.
    assert_eq!(
        pool.counts(),
        Counts {
            sent: 0,
            included: 0,
            relayed: 1
        }
    );
    assert_eq!(pool.announce(source, 8), vec![(local, 60)]);
    let mut sent = pool.announce(other, 1);
    sent.extend(pool.announce(other, 8));
    assert_eq!(sent, vec![(relayed, 50), (local, 60)]);
    assert!(pool.announce(other, 8).is_empty());
    assert_eq!(
        pool.counts(),
        Counts {
            sent: 1,
            included: 0,
            relayed: 1
        }
    );
    // A new head or a new child announces everything again, never back to
    // the source.
    pool.refuse([9; 32]);
    assert!(pool.known(&[9; 32]));
    pool.reset_rounds();
    assert!(!pool.known(&[9; 32]));
    assert_eq!(pool.announce(source, 8), vec![(local, 60)]);
    assert_eq!(pool.announce(other, 8).len(), 2);
}

#[test]
fn copies_serve_aligned_parts_or_absent() {
    let mut pool = Pool::default();
    let bytes = object(1, 3 * 1024 * 1024 + 5);
    let id = pool.insert(bytes.clone(), tx(1, 1), None).unwrap();
    let inv = Inv {
        net: nacre_p2p::Net {
            network: 1,
            fork: 0,
        },
        kind: KIND,
        id,
        length: bytes.len() as u64,
    };
    let mut copied = Vec::new();
    let mut offset = 0;
    while offset < inv.length {
        let get = Get::from_inventory(1, inv, offset).unwrap();
        let data = pool.copy(get).expect("a staged part");
        data.check_for(get, Some(inv.length)).unwrap();
        let part = data.content.unwrap();
        offset += part.as_slice().len() as u64;
        copied.extend_from_slice(part.as_slice());
    }
    assert_eq!(copied, bytes);
    let absent = Get {
        id: [0; 32],
        ..Get::from_inventory(1, inv, 0).unwrap()
    };
    assert!(pool.copy(absent).is_none());
}
