use super::super::*;
use crate::parameters::profile::{HistoricalDefinitions, tests::pool1};
use crate::proofs::{Settlement, witness_id};
use crate::{ActiveRules, BlockVersion, CheckedBody, HeaderEnvelope};
use nacre_codec::{BoundedBytes, ListProof, merkle_root};
use nacre_ledger::{AccountSigningContext, AuthorityPolicy};

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../../../../reference/traces-node/wire/active-proof-inputs.json"
    ))
    .unwrap()
}

fn bytes(vector: &serde_json::Value, name: &str) -> Vec<u8> {
    let (pairs, remainder) = vector[name].as_str().unwrap().as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn active_header() -> HeaderEnvelope {
    HeaderEnvelope::decode_bounded(
        &bytes(&vector(), "header"),
        &OrderParameters::private_tiny(),
    )
    .unwrap()
}

#[test]
fn active_wire_matches_python() {
    let vector = vector();
    let header = active_header();
    let signed = bytes(&vector, "signed_tx");
    let raw_receipt = bytes(&vector, "receipt");
    let receipt = Receipt::decode_exact(&raw_receipt).unwrap();
    let id = receipt.tx_id;
    let witness = SignedTx::read(
        &mut Reader::new(&signed),
        AuthorityPolicy::from_table(&ParameterTable::active()).unwrap(),
    )
    .unwrap();
    let block = bytes(&vector, "block_id");
    let singleton = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let archived_tx = [&[3, 0][..], &block, &signed, &singleton, &singleton].concat();
    let archived_full = [&[3, 0][..], &archived_tx, &raw_receipt, &singleton].concat();
    assert_eq!(header.id().as_slice(), block);
    assert_eq!(header.fields().receipt_root, merkle_root(&[&raw_receipt]));
    let paths = Settlement::from_envelope(&header).unwrap();
    assert_eq!(paths.verify_tx(&archived_tx, id, 0).unwrap().wire, signed);
    assert_eq!(
        paths.verify_receipt(&archived_full, id, 0),
        Err(Error::InvalidValue("receipt fee"))
    );

    let receipt = Receipt {
        fee_burned: nacre_rewards::base_fee(2, receipt.units).unwrap(),
        ..receipt
    };
    let raw_receipt = receipt.encode_to_vec();
    let mut fields = header.fields().clone();
    fields.receipt_root = merkle_root(&[&raw_receipt]);
    let header = HeaderEnvelope::new(BlockVersion::Active, fields);
    let paths = Settlement::from_envelope(&header).unwrap();
    let (tx, full) = paths
        .build(
            &signed,
            &[id],
            &[witness_id(&witness)],
            std::slice::from_ref(&receipt),
            0,
        )
        .unwrap();
    assert_eq!(
        tx,
        [&[3, 0][..], &header.id(), &signed, &singleton, &singleton].concat()
    );
    assert_eq!(full, [&[3, 0][..], &tx, &raw_receipt, &singleton].concat());
    assert_eq!(paths.verify_tx(&tx, id, 0).unwrap().wire, signed);
    assert_eq!(paths.verify_receipt(&full, id, 0), Ok(receipt));
    assert!(matches!(
        Settlement::new(header.fields())
            .unwrap()
            .verify_tx(&tx, id, 0),
        Err(Error::UnsupportedVersion {
            expected: 2,
            actual: 3
        })
    ));
}

fn active_signed(policy: AuthorityPolicy, nonce: u64, action: &[u8]) -> Vec<u8> {
    let domain = net();
    let purpose = SigningPurpose::Tx;
    let mut core = vec![2, 0];
    domain.network_id().encode(&mut core);
    domain.fork_id().encode(&mut core);
    SENDER.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    3u128.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    2u64.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    let context = AccountSigningContext::from_transaction_core(
        domain,
        purpose,
        purpose.signer_role(),
        SENDER,
        &core,
        policy,
    )
    .unwrap();
    let mut out = vec![2, 0];
    out.extend(core);
    Proof::new(vec![key().sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut out);
    out.push(0);
    out
}

fn transfer() -> Vec<u8> {
    let mut action = vec![0];
    [44u8; 32].encode(&mut action);
    [0u8; 32].encode(&mut action);
    1u128.encode(&mut action);
    action
}

#[test]
fn framing_and_paths_authenticate_each_column_independently() {
    let table = ParameterTable::active();
    let policy = AuthorityPolicy::from_table(&table).unwrap();
    // Deliberately impossible as a full score dispute. Settlement only
    // authenticates the compact filing's inclusion, even with status 0.
    let mut filing = vec![55, 1, 0];
    filing.extend([0; 64]);
    ListProof::new(0, 1, vec![]).unwrap().encode(&mut filing);
    let inputs = [
        active_signed(policy, 0, &filing),
        active_signed(policy, 1, &transfer()),
        active_signed(policy, 2, &transfer()),
    ];
    let signed = inputs
        .each_ref()
        .map(|raw| SignedTx::read(&mut Reader::new(raw), policy).unwrap());
    let ids = signed.each_ref().map(|tx| tx.identity().0);
    let witnesses = signed.each_ref().map(witness_id);
    let receipts = ids.map(|tx_id| Receipt {
        tx_id,
        units: 100,
        fee_burned: 1,
        tip: 0,
        outcome: Outcome::Success,
    });
    let raw_receipts = receipts.each_ref().map(Encode::encode_to_vec);
    let fields = BlockHeader {
        network: net().network_id(),
        height: 2,
        parameters: table.hash(),
        tx_count: 3,
        tx_root: merkle_root(&ids),
        witness_root: merkle_root(&witnesses),
        receipt_root: merkle_root(&raw_receipts),
        ..active_header().fields().clone()
    };
    let header = HeaderEnvelope::new(BlockVersion::Active, fields);
    let paths = Settlement::with_envelope_parameters(&header, &table).unwrap();
    let (filing_tx, filing_receipt) = paths
        .build(&inputs[0], &ids, &witnesses, &receipts, 0)
        .unwrap();
    assert_eq!(paths.verify_tx(&filing_tx, ids[0], 0).unwrap().tags(), [55]);
    assert_eq!(
        paths
            .verify_receipt(&filing_receipt, ids[0], 0)
            .unwrap()
            .outcome,
        Outcome::Success
    );

    let (tx, full) = paths
        .build(&inputs[1], &ids, &witnesses, &receipts, 1)
        .unwrap();
    for (offset, tag, error) in [
        (
            0,
            3,
            Error::UnsupportedVersion {
                expected: 3,
                actual: 2,
            },
        ),
        (
            2,
            3,
            Error::UnsupportedVersion {
                expected: 3,
                actual: 2,
            },
        ),
        (36, 2, Error::InvalidValue("signed transaction version")),
        (38, 2, Error::InvalidValue("transaction version")),
    ] {
        let mut bad = full.clone();
        bad[offset] = tag - 1;
        assert_eq!(paths.verify_receipt(&bad, ids[1], 1), Err(error));
    }
    let tx_path = 34 + inputs[1].len();
    let witness_path = tx_path + ListProof::MIN_ENCODED_LEN + 64;
    let receipt_path = 2 + tx.len() + raw_receipts[1].len();
    for start in [2 + tx_path, 2 + witness_path, receipt_path] {
        for (offset, values) in [(2, [0u64, 2]), (10, [2, 4])] {
            for value in values {
                let mut bad = full.clone();
                bad[start + offset..start + offset + 8].copy_from_slice(&value.to_le_bytes());
                assert!(paths.verify_receipt(&bad, ids[1], 1).is_err());
            }
        }
    }
    let mut witness_only = tx.clone();
    witness_only[tx_path - 2] ^= 1;
    assert!(matches!(
        paths.verify_tx(&witness_only, ids[1], 1),
        Err(Error::InvalidValue("settlement list path"))
    ));
    let mut receipt_only = full.clone();
    let changed = Receipt {
        units: 101,
        ..receipts[1].clone()
    }
    .encode_to_vec();
    let start = 2 + tx.len();
    receipt_only[start..start + changed.len()].copy_from_slice(&changed);
    assert_eq!(
        paths.verify_receipt(&receipt_only, ids[1], 1),
        Err(Error::InvalidValue("settlement list path"))
    );
    assert_eq!(
        paths.verify_receipt(&full, ids[1], 1),
        Ok(receipts[1].clone())
    );
}

#[test]
fn published_pin_serves_legacy_paths_and_historical_state() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = fund(dir.current_node());
    let raw = signed(0, &transfer());
    let block = node
        .stage(
            payment(
                &node,
                parent_id(&node),
                [11; 32],
                std::slice::from_ref(&raw),
            )
            .unwrap(),
        )
        .unwrap();
    node.follow([]).unwrap();
    let pinned = node.read(Select::Height(2)).unwrap();
    assert_eq!(pinned.at().block_id, block);
    let genesis = node.read(Select::Height(0)).unwrap();
    let key = LedgerKey::Account(SENDER);
    let absence = genesis.balance_proof(&key).unwrap();
    assert_eq!(genesis.verify_balance_proof(&absence, &key).unwrap(), None);
    assert!(pinned.verify_balance_proof(&absence, &key).is_err());
    let presence = pinned.balance_proof(&key).unwrap();
    assert!(
        pinned
            .verify_balance_proof(&presence, &key)
            .unwrap()
            .is_some()
    );
    assert!(
        pinned
            .verify_balance_proof(&presence, &LedgerKey::Account([44; 32]))
            .is_err()
    );
    let (included, receipt) = pinned.settlement_proofs(0).unwrap();
    assert_eq!(&included[..2], &[2, 0]);
    let paths = pinned.settlement().unwrap();
    let expected = &pinned.receipts()[0];
    assert_eq!(
        paths.verify_tx(&included, expected.tx_id, 0).unwrap().wire,
        raw
    );
    assert_eq!(
        paths.verify_receipt(&receipt, expected.tx_id, 0).unwrap(),
        *expected
    );
    let page = pinned.ancestry_page(genesis.at()).unwrap();
    assert_eq!(&page[..2], &[6, 0]);
    pinned
        .verify_ancestry_page(genesis.at(), &page, block)
        .unwrap();
    node.verify_ancestry(&page, block).unwrap();
}

#[test]
fn mixed_ancestry_ends_at_activation_and_uses_original_work_bytes() {
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let legacy = advance(&mut node, genesis, 1, 1);
    node.follow([]).unwrap();
    let mut order = node.cursors[&legacy].clone();
    let table = ParameterTable::active()
        .with_values(&[
            (6, "InitialWork", 8),
            (6, "WorkMin", 1),
            (6, "Segments", 4),
            (6, "Steps", 32),
            (6, "StampBits", 8),
            (6, "FreeBits", 1),
        ])
        .unwrap();
    let documents = nacre_rules::GenesisDocuments::pinned().unwrap();
    let formats = documents.formats();
    let pool = pool1();
    let rules = nacre_rules::RuleSet {
        predecessor: order.active().rules,
        spec_hash: [1; 32],
        formats: formats.hash(),
        parameters: table.hash(),
        tokenizer: [2; 32],
        scorer: [3; 32],
        pool: pool.pool(),
        guards: pool.guards(),
        reward_table: [4; 32],
        bridge: None,
    };
    let parameters = OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: rules.hash(),
        rules: &rules,
        formats,
        prepared_pin: formats.hash(),
        table: &table,
        pool,
    })
    .unwrap();
    let active = ActiveRules {
        fork: 0,
        rules: rules.hash(),
        parameters: parameters.clone(),
        pool: rules.pool,
        guards: rules.guards,
    };
    assert!(BlockHistory::new(&node.genesis, &active.parameters).is_err());
    let mut body = vec![7, 0, 0, 0, 1];
    body.extend([12; 32]);
    body.extend([0, 0]);
    let previous = order.block(1).unwrap().envelope().clone();
    let mut fields = BlockHeader {
        height: 2,
        parent: legacy,
        time_ms: previous.fields().time_ms + 1,
        work: order.next_work().unwrap(),
        rules: active.rules,
        parameters: active.parameters.hash(),
        pool: active.pool,
        guards: active.guards,
        body_id: h(HashContext::BlockBody, &body),
        package_bytes: body.len() as u64,
        part_root: merkle_root(&[&body]),
        nonce: 0,
        ..previous.fields().clone()
    };
    loop {
        match fields.verify_work_for(BlockVersion::Active, &genesis) {
            Ok(()) => break,
            Err(Error::InvalidValue("block puzzle")) => fields.nonce += 1,
            Err(error) => panic!("test work failed: {error}"),
        }
    }
    let header = HeaderEnvelope::new(BlockVersion::Active, fields);
    let staged = order
        .stage_envelope(header.clone(), Some(active.clone()), None)
        .unwrap();
    let id = order
        .settle(&staged, &body, |_, _| Ok(CheckedBody::Transition))
        .unwrap();
    let mut page = vec![7, 0];
    genesis.encode(&mut page);
    page.push(2);
    previous.encode(&mut page);
    let boundary = page.len();
    header.encode(&mut page);
    let check = |page: &[u8], id| {
        order.check_page(0, page, id, Some(2), |block| {
            (*block == header.id()).then_some(&active)
        })
    };
    check(&page, id).unwrap();
    assert_eq!(
        order.check_page(0, &page, id, Some(2), |_| None),
        Err(crate::log::ANCESTRY_RULES_UNAVAILABLE)
    );
    for (offset, correct) in [(0, 7), (35, 6), (boundary, 7)] {
        for tag in [correct - 1, correct + 1] {
            let mut bad = page.clone();
            bad[offset] = tag;
            assert!(check(&bad, id).is_err());
        }
    }
    assert!(check(&page[..page.len() - 1], id).is_err());
    assert!(check(&[page.as_slice(), &[0]].concat(), id).is_err());
    let mut bad = page.clone();
    bad[34] = 0;
    assert!(check(&bad, id).is_err());
    assert!(check(&page, legacy).is_err());
    check(&page, id).unwrap();

    // Install the checked activation boundary in the history fixture.
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let mut snapshot = node.nodes[&legacy].state.as_ref().clone();
    let mut rules = Rules::project(&snapshot.rules.table, Some(terms)).unwrap();
    rules.order = parameters;
    rules.table = table;
    snapshot.rules = Arc::new(rules);
    snapshot.release.block_id = id;
    snapshot.release.point.height = 2;
    node.nodes.insert(
        id,
        Entry {
            block: order.block(2).cloned(),
            filing_inputs: vec![],
            proposal_count: 0,
            state: Arc::new(snapshot),
            panel: None,
            children: vec![],
            #[cfg(windows)]
            detached: Default::default(),
            #[cfg(windows)]
            detached_ancestor: None,
        },
    );
    let legacy_pin = node.read(Select::Height(1)).unwrap();
    assert_eq!(
        AuthorityPolicy::from_table(legacy_pin.transaction_parameters().unwrap())
            .unwrap()
            .transaction_version(),
        1
    );
    let mut enabling = legacy_pin;
    enabling.entry = &node.nodes[&id];
    enabling.order = &order;
    assert_eq!(
        AuthorityPolicy::from_table(enabling.transaction_parameters().unwrap())
            .unwrap()
            .transaction_version(),
        2
    );
    let legacy_policy =
        AuthorityPolicy::from_table(enabling.transaction_parameters_at(1).unwrap()).unwrap();
    let domain = net();
    let mut total = 1u16.encode_to_vec();
    domain.network_id().encode(&mut total);
    domain.fork_id().encode(&mut total);
    [35u8; 32].encode(&mut total);
    1u64.encode(&mut total);
    200_000u128.encode(&mut total);
    let message =
        nacre_crypto::SigningMessage::from_core(domain, SigningPurpose::TabTotal, &total).unwrap();
    BoundedBytes::<8192>::new(key().sign(&message).unwrap().to_nbe().unwrap())
        .unwrap()
        .encode(&mut total);
    let historic = signed(0, &[&[38][..], &total].concat());
    assert_eq!(
        SignedTx::read(&mut Reader::new(&historic), legacy_policy)
            .unwrap()
            .tags(),
        [38]
    );
    let active_policy = AuthorityPolicy::from_table(enabling.parameters()).unwrap();
    assert!(SignedTx::read(&mut Reader::new(&historic), active_policy).is_err());
}
