use super::*;
use crate::HeaderEnvelope;
use nacre_codec::{
    List, ListProof,
    exam::{DrawReceipt, QUOTAS, Row},
    merkle_root,
};
use nacre_crypto::SigningMessage;
use nacre_p2p::{
    Channel, Control, Data, Download, Find, Get, Hello, Inv, Part, Payload, Route,
    gossip::{gossip_id, transport_hasher},
    locator::{PROTOCOL, SINGLE_ROW_KEY},
    message::{decode_core, encode_core},
    transfer::PART_BYTES,
};
use nacre_rules::{
    admission::CommitmentCore,
    outcome::{OutcomeDraw, Plan, Registry},
    trials::{RevealCore, TrainingContext, TrainingVersion},
};
use serde_json::{Value, json};

const ACTIVE: TrainingVersion = TrainingVersion::Active;
const PREPARED: TrainingVersion = TrainingVersion::Prepared;
const ZERO: Hash = [0; 32];
const BLOCK: Hash = [7; 32];
const DRAW: Hash = [8; 32];
const BEFORE: Hash = [9; 32];
const AFTER: Hash = [10; 32];
const R: u64 = 2104;
const ROUTE: Route = Route {
    net: nacre_p2p::Net {
        network: 4,
        fork: 0,
    },
    genesis: [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
};
const SHARED: &str =
    include_str!("../../../../../../reference/traces-node/wire/reader-vectors.txt");

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn vector(name: &str) -> Vec<u8> {
    let (_, digits) = SHARED
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(key, _)| *key == name)
        .unwrap();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn inventory(kind: u8, bytes: &[u8]) -> Inv {
    let id = if let Some(mut transport) = transport_hasher(kind) {
        transport.update(bytes);
        transport.finalize()
    } else {
        let domain = match kind {
            5 => HashContext::BlockHeader,
            6 => HashContext::BlockBody,
            8 => HashContext::Commit,
            9 => HashContext::Reveal,
            14 => HashContext::Tx,
            31 => HashContext::ExamItems,
            _ => panic!("test inventory kind {kind}"),
        };
        h(domain, bytes)
    };
    Inv {
        kind,
        id,
        net: ROUTE.net,
        length: bytes.len() as u64,
    }
}

fn publish(family: &str, inv: Inv, wire: &[u8]) -> Payload {
    let channel = Channel::new(format!("nacre/4/0/{family}")).unwrap();
    let payload = Payload::announce(&channel, inv, Some(wire), 4_194_304).unwrap();
    let ipc = nacre_p2p::CoreMessage::Publish {
        channel,
        payload: payload.clone(),
    };
    assert_eq!(
        decode_core(&encode_core(1, &ipc).unwrap()).unwrap().message,
        ipc
    );
    payload
}

fn signature_for(purpose: SigningPurpose, format: u16, core: &[u8]) -> Proof {
    let message =
        SigningMessage::from_core_version(Net::new(4, 0).unwrap(), purpose, format, core).unwrap();
    Proof::new(vec![key().sign(&message).unwrap()]).unwrap()
}

fn authority(core: &[u8], purpose: SigningPurpose) -> Vec<u8> {
    let caps = nacre_ledger::AuthorityPolicy::from_table(&ParameterTable::active())
        .unwrap()
        .caps;
    nacre_ledger::AuthorityContent {
        signer: nacre_ledger::Signer::Master,
        initial: None,
        proof: signature_for(purpose, 7, core),
    }
    .to_nbe(caps)
    .unwrap()
}

fn training() -> (Vec<u8>, Vec<u8>) {
    let context = TrainingContext {
        net: (4, 0),
        anchor: [3; 32],
        start: 5,
        trial: 0,
    };
    let declaration =
        include_bytes!("../../../../../../sidecar/test/fixtures/rank-one-declaration.nbe");
    let mut commit = CommitmentCore {
        context,
        rules: [4; 32],
        pool: [5; 32],
        author: SENDER,
        payer: SENDER,
        hidden: h(
            HashContext::CommitHide,
            &nacre_rules::trials::hiding_preimage_for(context, SENDER, [6; 32], [7; 32], ACTIVE),
        ),
        bounty: None,
        expected: None,
        declaration,
        fee: 1000,
        stamp: 0,
    }
    .wire_for(ACTIVE);
    commit.extend(authority(&commit, SigningPurpose::CommitSign));
    commit.push(0);
    let mut reveal = RevealCore {
        context,
        commit: h(HashContext::Commit, &commit),
        author: SENDER,
        draw: DRAW,
        salt: [6; 32],
        payload: [7; 32],
        length: 76,
        signals: 0,
    }
    .wire_for(ACTIVE);
    reveal.extend(authority(&reveal, SigningPurpose::RevealSign));
    (commit, reveal)
}

fn signed_filing(path: &ListProof) -> (Vec<u8>, Vec<u8>) {
    let mut tx = 2u16.encode_to_vec();
    4u32.encode(&mut tx);
    0u32.encode(&mut tx);
    SENDER.encode(&mut tx);
    0u16.encode(&mut tx);
    0u64.encode(&mut tx);
    tx.extend([0, 0]); // Master, no initial rule
    1u128.encode(&mut tx);
    0u128.encode(&mut tx);
    500_000u64.encode(&mut tx);
    42u64.encode(&mut tx);
    tx.extend([0, 1, 55]); // no sponsor, one action, compact Filing
    1u16.encode(&mut tx);
    BLOCK.encode(&mut tx);
    [11; 32].encode(&mut tx);
    path.encode(&mut tx);
    tx.push(0); // empty memo
    let mut signed = 2u16.encode_to_vec();
    signed.extend_from_slice(&tx);
    signature_for(SigningPurpose::Tx, 2, &tx).encode(&mut signed);
    signed.push(0);
    (tx, signed)
}

fn row(position: u64, kind: u8, ordinal: u32, before: usize, after: usize) -> Vec<u8> {
    let mut wire = 1u64.encode_to_vec();
    position.encode(&mut wire);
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
        for len in [before, after] {
            VarU64(len as u64).encode(&mut wire);
            for _ in 0..len {
                154_842u32.encode(&mut wire);
            }
        }
    }
    wire
}

fn dispute(row: &[u8], path: &ListProof) -> Vec<u8> {
    let mut wire = 3u16.encode_to_vec();
    BLOCK.encode(&mut wire);
    wire.extend_from_slice(row);
    path.encode(&mut wire);
    wire
}

fn proof_query(kind: u8, index: u64) -> Find {
    Find {
        request: 17,
        kind,
        anchor: BLOCK,
        key: ZERO,
        index,
    }
}

#[test]
fn active_wire_matches_node_and_bare_corpus() {
    let (commit, reveal) = training();
    const POSITION: u64 = 1544;
    let (tx, signed) = signed_filing(&ListProof::new(0, 1, vec![]).unwrap());
    let policy = nacre_ledger::AuthorityPolicy::from_table(&ParameterTable::active()).unwrap();
    let signed_decoded = nacre_ledger::SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
    assert_eq!(signed_decoded.core, tx.as_slice());
    let (tx_id, witness_id) = signed_decoded.identity();
    let tx_path = ListProof::build(&[tx_id], 0).unwrap();
    let witness_path = ListProof::build(&[witness_id], 0).unwrap();
    assert!(tx_path.verify(&tx_id, &merkle_root(&[tx_id]), 0, 1, 1));
    assert!(witness_path.verify(&witness_id, &merkle_root(&[witness_id]), 0, 1, 1));
    let mut tx_proof = 3u16.encode_to_vec();
    BLOCK.encode(&mut tx_proof);
    tx_proof.extend_from_slice(&signed);
    tx_path.encode(&mut tx_proof);
    witness_path.encode(&mut tx_proof);
    let mut receipt_proof = 3u16.encode_to_vec();
    receipt_proof.extend_from_slice(&tx_proof);
    let receipt = nacre_ledger::Receipt {
        tx_id,
        outcome: nacre_ledger::Outcome::Success,
        units: 0,
        fee_burned: 0,
        tip: 0,
    }
    .encode_to_vec();
    let receipt_path = ListProof::build(&[&receipt], 0).unwrap();
    assert!(receipt_path.verify(&receipt, &merkle_root(&[&receipt]), 0, 1, 1));
    receipt_proof.extend_from_slice(&receipt);
    receipt_path.encode(&mut receipt_proof);

    let header6 = vector("header6");
    let mut header7 = vector("header7");
    header7[422..430].copy_from_slice(&R.to_le_bytes());
    assert!(HeaderEnvelope::decode_bounded(&header7, &OrderParameters::default()).is_ok());
    let mut ancestry = 7u16.encode_to_vec();
    ZERO.encode(&mut ancestry);
    ancestry.push(2);
    ancestry.extend(&header6);
    ancestry.extend(&header7);

    let empty = vector("empty7");
    let mut tx_body = 7u16.encode_to_vec();
    tx_body.extend([1]);
    tx_body.extend_from_slice(&commit);
    tx_body.push(1);
    tx_body.extend_from_slice(&signed);
    tx_body.extend([0, 0, 0]);

    let mut rows = Vec::new();
    let mut draw_rows = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for ordinal in 0..quota {
            rows.push(row(rows.len() as u64, kind as u8, ordinal, 1, 1));
            let mut id = ZERO;
            id[..8].copy_from_slice(&(rows.len() as u64).to_le_bytes());
            draw_rows.push(Row {
                kind: kind as u8,
                i: ordinal,
                family: id,
                problem: id,
                start: 0,
            });
        }
    }
    assert_eq!(rows.len(), POSITION as usize);
    let sample_shape = ListProof::build(&vec![ZERO; R as usize], POSITION).unwrap();
    let path_len = sample_shape.encode_to_vec().len();
    // Two canonical count prefixes can contribute one or two extra bytes.
    // At this depth 2649 cannot encode a row. The next valid size is 2651.
    let histories = |length| {
        let base = 34 + 39 + path_len;
        (1usize..=129)
            .flat_map(|a| (1usize..=700).map(move |b| (a, b)))
            .find(|&(a, b)| {
                base + 4 * (a + b) + 2 + usize::from(a >= 128) + usize::from(b >= 128) == length
            })
            .unwrap()
    };
    let mut wide_body = 7u16.encode_to_vec();
    wide_body.extend([0, 0, 0, 1]);
    wide_body.extend([0; 184]);
    wide_body.extend([1, 0, 1]);
    wide_body.extend([0; 64]); // delay end and registration root
    wide_body.push(1);
    wide_body.extend_from_slice(&reveal);
    wide_body.extend([0; 56]);
    VarU64(R).encode(&mut wide_body);
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    let registry = Registry::new(families).unwrap();
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let draw = OutcomeDraw {
        base: DrawReceipt {
            seed: DRAW,
            pool: [5; 32],
            rows: List::new(draw_rows).unwrap(),
        },
        plan: plan.clone(),
    }
    .encode_to_vec();
    let inv = inventory(31, &draw);
    inv.check_active_draw(ROUTE, &registry, &plan, &draw)
        .unwrap();
    assert!(
        inv.check_active_draw(ROUTE, &registry, &Plan::initial(&registry), &draw)
            .is_err()
    );
    let schedule = plan.schedule(&registry).unwrap();
    assert_eq!(schedule.rows(), R);
    for position in POSITION..R {
        rows.push(row(
            position,
            25,
            schedule.job(DRAW, position).unwrap().ordinal,
            1,
            1,
        ));
    }
    for raw in &rows {
        wide_body.extend_from_slice(raw);
    }
    let (a, b) = histories(2648);
    rows[POSITION as usize] = row(POSITION, 25, 0, a, b);
    let leaf = |wire: &[u8]| {
        h(
            HashContext::ExamResult,
            &[
                &[3, 0],
                DRAW.as_slice(),
                BEFORE.as_slice(),
                AFTER.as_slice(),
                wire,
            ]
            .concat(),
        )
    };
    let mut leaves: Vec<_> = rows.iter().map(|wire| leaf(wire)).collect();
    let path = ListProof::build(&leaves, POSITION).unwrap();
    let inline = dispute(&rows[POSITION as usize], &path);
    assert_eq!(inline.len(), 2648);
    assert!(path.verify(
        &leaves[POSITION as usize],
        &merkle_root(&leaves),
        POSITION,
        R,
        R
    ));
    let (a, b) = histories(2651);
    let wide = row(POSITION, 25, 0, a, b);
    leaves[POSITION as usize] = leaf(&wide);
    let bulk_path = ListProof::build(&leaves, POSITION).unwrap();
    let bulk = dispute(&wide, &bulk_path);
    assert_eq!(bulk.len(), 2651);
    assert!(bulk_path.verify(&leaf(&wide), &merkle_root(&leaves), POSITION, R, R));
    let (a, b) = histories(2647);
    let below = dispute(&row(POSITION, 25, 0, a, b), &bulk_path);
    assert_eq!(below.len(), 2647);
    let max_path = ListProof::new(65536, u64::MAX, vec![ZERO; 64]).unwrap();
    let maximum = dispute(&row(65536, 25, 0, 16128, 16128), &max_path);
    assert_eq!(maximum.len(), 131_168);

    let mut page = 2u16.encode_to_vec();
    for id in [BLOCK, DRAW, BEFORE, AFTER] {
        id.encode(&mut page);
    }
    0u64.encode(&mut page);
    POSITION.encode(&mut page);
    page.push(1);
    page.extend_from_slice(&bulk);
    let mut part = 1u16.encode_to_vec();
    BLOCK.encode(&mut part);
    part.push(7);
    part.extend_from_slice(&empty);
    ListProof::build(&[&empty], 0).unwrap().encode(&mut part);

    let vectors: [(&str, u8, &str, &[u8]); 17] = [
        ("header", 5, "blocks", &header7),
        ("empty", 6, "blocks", &empty),
        ("txBody", 6, "blocks", &tx_body),
        ("wideBody", 6, "blocks", &wide_body),
        ("commitment", 8, "commits", &commit),
        ("reveal", 9, "reveals", &reveal),
        ("signedTx", 13, "txs", &signed),
        ("tx", 14, "", &tx),
        ("draw", 31, "", &draw),
        ("receiptProof", 55, "", &receipt_proof),
        ("ancestry", 56, "", &ancestry),
        ("txProof", 67, "", &tx_proof),
        ("inlineDispute", 70, "disputes", &inline),
        ("belowInlineDispute", 70, "disputes", &below),
        ("maxDispute", 70, "", &maximum),
        ("partProof", 71, "", &part),
        ("comparisonPage", 72, "", &page),
    ];
    let mut corpus: Vec<Value> = Vec::new();
    for (name, kind, family, wire) in vectors {
        let inv = inventory(kind, wire);
        inv.check_historical_copy(ROUTE, ROUTE.net, ACTIVE, wire)
            .unwrap();
        if kind != 71 {
            assert!(
                inv.check_historical_copy(ROUTE, ROUTE.net, PREPARED, wire)
                    .is_err(),
                "{name}"
            );
        }
        if !family.is_empty() {
            assert_eq!(gossip_id(ROUTE.net, kind, wire).unwrap(), inv.id, "{name}");
            assert_eq!(publish(family, inv, wire).inline(), Some(wire), "{name}");
        }
        corpus.push(json!({"name": name, "kind": kind, "family": family, "id": hex(&inv.id), "wire": hex(wire)}));
    }
    let inv = inventory(70, &bulk);
    assert_eq!(publish("disputes", inv, &bulk).inline(), None);
    inv.check_historical_copy(ROUTE, ROUTE.net, ACTIVE, &bulk)
        .unwrap();
    assert!(
        inv.check_historical_copy(ROUTE, ROUTE.net, PREPARED, &bulk)
            .is_err()
    );
    let find = proof_query(70, POSITION);
    let found = Control::Found {
        query: find,
        item: Some(inv),
    };
    assert_eq!(find.check_found(ROUTE, &found).unwrap(), Some(inv));
    find.check_proof_selector(ACTIVE, &bulk).unwrap();
    let wrong = Find {
        index: POSITION + 1,
        ..find
    };
    assert!(wrong.check_found(ROUTE, &found).is_err());
    assert!(wrong.check_proof_selector(ACTIVE, &bulk).is_err());
    let wrong = Inv {
        id: [99; 32],
        ..inv
    };
    assert_eq!(
        wrong.check_historical_copy(ROUTE, ROUTE.net, ACTIVE, &bulk),
        Err(Error::InvalidValue("copy digest"))
    );
    let branch = Route {
        net: nacre_p2p::Net {
            fork: 2,
            ..ROUTE.net
        },
        ..ROUTE
    };
    let inv = Inv {
        net: branch.net,
        ..inventory(5, &header6)
    };
    inv.check_historical_copy(branch, ROUTE.net, PREPARED, &header6)
        .unwrap();
    assert!(
        inv.check_historical_copy(branch, branch.net, PREPARED, &header6)
            .is_err()
    );
    assert!(
        inv.check_historical_copy(
            Route {
                genesis: ZERO,
                ..branch
            },
            ROUTE.net,
            PREPARED,
            &header6
        )
        .is_err()
    );
    let mut bad = tx_proof.clone();
    bad[36] = 1;
    assert!(
        inventory(67, &bad)
            .check_historical_copy(ROUTE, ROUTE.net, ACTIVE, &bad)
            .is_err()
    );
    let mut bad = receipt_proof.clone();
    bad[2] = 2;
    assert!(
        inventory(55, &bad)
            .check_historical_copy(ROUTE, ROUTE.net, ACTIVE, &bad)
            .is_err()
    );
    let mut bad = tx_body.clone();
    bad[3] = 6;
    assert!(
        Payload::announce(
            &Channel::new("nacre/4/0/blocks".into()).unwrap(),
            inventory(6, &bad),
            Some(&bad),
            4_194_304
        )
        .is_err()
    );
    let single = Find {
        key: SINGLE_ROW_KEY,
        ..proof_query(72, POSITION)
    };
    single.check_proof_selector(ACTIVE, &page).unwrap();
    assert!(single.check_historical_selector(PREPARED).is_err());
    proof_query(71, 0)
        .check_proof_selector(ACTIVE, &part)
        .unwrap();
    corpus.push(json!({"name":"bulkDispute","kind":70,"family":"","id":hex(&inventory(70, &bulk).id),"wire":hex(&bulk)}));

    if let Some(path) = std::env::var_os("NACRE_NETWORK_GRAMMAR_VECTORS") {
        std::fs::write(path, serde_json::to_vec(&corpus).unwrap()).unwrap();
    }
}

#[test]
fn bounds_apply_to_inv_feed_found_get_and_ipc() {
    assert_eq!(PROTOCOL, "nacre-data/7");
    let hello = Control::Hello(Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: ROUTE,
        split: None,
        kinds: List::new(vec![5, 6, 8, 9, 13, 55, 56, 67, 70, 71, 72, 73]).unwrap(),
    });
    assert_eq!(hello.encode_packet(ROUTE).unwrap()[3..5], [7, 0]);
    for length in [2647, 2648, 2649, 131_167, 131_168, 131_169] {
        let inv = Inv {
            kind: 70,
            id: BLOCK,
            net: ROUTE.net,
            length,
        };
        let query = proof_query(70, 0);
        let valid = length <= 131_168;
        for packet in [
            Control::Inv(inv),
            Control::Feed {
                inv,
                key: ZERO,
                first: 0,
                count: 1,
            },
            Control::Found {
                query,
                item: Some(inv),
            },
        ] {
            assert_eq!(packet.encode_packet(ROUTE).is_ok(), valid);
        }
        assert_eq!(Get::from_inventory(17, inv, 0).is_ok(), valid);
        let get = Get {
            request: 17,
            kind: 70,
            id: BLOCK,
            offset: 0,
            length: length as u32,
        };
        let data = Data {
            get,
            total: length,
            content: Some(Part::new(vec![0; length as usize]).unwrap()),
        };
        let serve = nacre_p2p::CoreMessage::Serve {
            route: ROUTE,
            peer: BLOCK,
            data,
        };
        assert_eq!(encode_core(17, &serve).is_ok(), valid);
        assert!(Download::new(ROUTE, BLOCK, 70, inv.id, None, u64::MAX).is_err());
    }
    let query = proof_query(72, 1 << 40);
    for key in [ZERO, SINGLE_ROW_KEY, [2; 32]] {
        assert_eq!(
            Control::Find(Find { key, ..query })
                .encode_packet(ROUTE)
                .is_ok(),
            key != [2; 32]
        );
    }
    for kind in [31, 60, 61, 62, 63, 66, 74, 255] {
        assert!(
            Control::Find(Find { kind, ..query })
                .encode_packet(ROUTE)
                .is_err()
        );
    }
    let inv = Inv {
        kind: 72,
        net: ROUTE.net,
        id: BLOCK,
        length: PART_BYTES as u64 + 377,
    };
    for (length, prepared, active) in [
        (376, false, false),
        (377, false, true),
        (378, false, true),
        (678_771, false, true),
        (678_772, true, true),
        (678_773, true, true),
    ] {
        let inv = Inv { length, ..inv };
        assert_eq!(inv.check_historical_length(PREPARED).is_ok(), prepared);
        assert_eq!(inv.check_historical_length(ACTIVE).is_ok(), active);
    }
    let get = Get::from_inventory(17, inv, PART_BYTES as u64).unwrap();
    assert_eq!(get.length, 377);
    let data = Data {
        get,
        total: inv.length,
        content: Some(Part::new(vec![0; 377]).unwrap()),
    };
    data.check_for(get, Some(inv.length)).unwrap();
    assert!(
        data.check_for(Get { length: 376, ..get }, Some(inv.length))
            .is_err()
    );
    assert!(
        Data {
            get: Get { length: 376, ..get },
            ..data
        }
        .check()
        .is_err()
    );
}
