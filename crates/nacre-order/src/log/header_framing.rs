use super::*;
use nacre_codec::{Decode, Encode, HashContext, Network, h, merkle_root};
use nacre_rules::{
    GenesisDocuments, ParameterTable, RuleSet,
    outcome::{Plan, Registry},
};

use crate::parameters::profile::{HistoricalDefinitions, tests::pool1};

const PREPARED_EMPTY: [u8; 7] = [6, 0, 0, 0, 0, 0, 0];
const ACTIVE_EMPTY: [u8; 7] = [7, 0, 0, 0, 0, 0, 0];
const MILLIS: u64 = 600_000;

fn genesis(parameters: &OrderParameters) -> Genesis {
    Genesis {
        network: Network::Devnet,
        time_ms: 0,
        zero_model: [0; 32],
        initial_state: [0; 32],
        rules: [1; 32],
        parameters: parameters.hash(),
        reward_table: [2; 32],
        pool: [3; 32],
        guards: [4; 32],
        tokenizer: [5; 32],
    }
}

fn resolved_active(order: &BlockHistory) -> ActiveRules {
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
    assert!(OrderParameters::from_table(&table).is_err());
    let documents = GenesisDocuments::pinned().unwrap();
    let formats = documents.formats();
    let pool = pool1();
    let rules = RuleSet {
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
    ActiveRules {
        rules: rules.hash(),
        pool: rules.pool,
        guards: rules.guards,
        parameters,
        ..order.active().clone()
    }
}

fn child(order: &BlockHistory, rules: &ActiveRules, body: &[u8]) -> BlockHeader {
    let empty = h(HashContext::MerkleEmpty, &[]);
    let height = order.height() + 1;
    BlockHeader {
        network: order.network(),
        fork: rules.fork,
        genesis: order.genesis_id(),
        parent: order.tip_id(),
        height,
        time_ms: height * MILLIS,
        work: order.next_work().unwrap(),
        producer: [9; 32],
        rules: rules.rules,
        parameters: rules.parameters.hash(),
        pool: rules.pool,
        guards: rules.guards,
        model: [0; 32],
        state: [10; 32],
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: 0,
        item_root: empty,
        gain: 0,
        last_target: order.last_target(),
        improvements: 0,
        body_id: h(HashContext::BlockBody, body),
        package_bytes: body.len() as u64,
        part_root: merkle_root(&[body]),
        bond: 0,
        score_auth: None,
        nonce: 0,
    }
}

fn mine(order: &BlockHistory, mut fields: BlockHeader, version: BlockVersion) -> HeaderEnvelope {
    let key = order.next_work_key().unwrap();
    loop {
        match fields.verify_work_for(version, &key) {
            Ok(()) => return HeaderEnvelope::new(version, fields),
            Err(Error::InvalidValue("block puzzle")) => fields.nonce += 1,
            Err(error) => panic!("fixture work failed: {error}"),
        }
    }
}

fn launch_schedule(scale: u32) -> Schedule {
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|family| {
                let mut family = *family;
                family.enabled = true;
                family
            })
            .collect(),
    )
    .unwrap();
    Plan::new(&registry, scale, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

#[test]
fn python_bonded_v7_landing_uses_the_exact_randomx_input() {
    let raw = include_bytes!("../../../../reference/traces-node/wire/header-v7.nbe");
    let table = OrderParameters::private_tiny();
    let envelope = HeaderEnvelope::decode_bounded(raw, &table).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Active);
    assert_eq!(envelope.fields().item_count, launch_schedule(1).rows());
    assert_eq!(envelope.encode_to_vec().as_slice(), raw);
    assert_eq!(
        envelope.id(),
        nacre_replay::parse_hash(
            "456de40f847687ecc7b26eae63409596da72e70bc061fb67888b3e935e4e9860"
        )
        .unwrap()
    );
    let header = envelope.fields();
    let key = crate::work::WorkDatasetKey::for_child(header.rules, header.height, |height| {
        assert_eq!(height, 0);
        Some(header.genesis)
    })
    .unwrap()
    .ancestor_id();
    assert_eq!(
        crate::work_hash(&key, raw).unwrap(),
        nacre_replay::parse_hash(
            "f106b09a68d82617cedbfd4ddec0ae1a86e030f92993dba939088c666b5cdbcb"
        )
        .unwrap()
    );
    envelope.verify_work(&key).unwrap();
}

#[test]
fn v7_envelope_retains_exact_bytes_without_deriving_row_shape() {
    let table = OrderParameters::private_tiny();
    let order = BlockHistory::new(&genesis(&table), &table).unwrap();
    let mut fields = child(&order, order.active(), &ACTIVE_EMPTY);
    for (count, bond) in [(0, 0), (2103, 0), (2104, 0), (2105, 0), (u64::MAX, 1)] {
        fields.item_count = count;
        fields.bond = bond;
        fields.item_root = if count == 0 {
            h(HashContext::MerkleEmpty, &[])
        } else {
            [11; 32]
        };
        fields.score_auth = (bond > 0).then(|| crate::ScoreAuthority::new(vec![0; 3406]).unwrap());
        let length = if bond == 0 { 591 } else { 3997 };
        let envelope = HeaderEnvelope::new(BlockVersion::Active, fields.clone());
        let raw = envelope.encode_to_vec();
        let legacy = fields.encode_to_vec();
        assert_eq!(raw.len(), length);
        assert_eq!(&raw[..2], &[7, 0]);
        assert_eq!(&raw[2..], &legacy[2..]);
        assert_eq!(&raw[558..574], &bond.to_le_bytes());
        assert_eq!(raw[574], u8::from(bond > 0));
        assert_eq!(envelope.id(), h(HashContext::BlockHeader, &raw));
        assert_ne!(envelope.id(), fields.id());
        assert_eq!(HeaderEnvelope::decode_bounded(&raw, &table), Ok(envelope));
        assert!(BlockHeader::decode_exact(&raw).is_err());
        assert!(BlockHeader::decode_with(&raw, &table).is_err());
        assert!(HeaderEnvelope::decode_bounded(&raw[..length - 1], &table).is_err());
        assert!(HeaderEnvelope::decode_bounded(&[raw.as_slice(), &[0]].concat(), &table).is_err());

        for invalid in [0, 2, 255] {
            let mut changed = raw.clone();
            changed[574] = invalid;
            assert_eq!(
                HeaderEnvelope::decode_bounded(&changed, &table).is_ok(),
                bond == 0 && invalid == 0
            );
        }
        for version in [5, 6, 8] {
            let mut changed = raw.clone();
            changed[0] = version;
            assert_eq!(
                HeaderEnvelope::decode_bounded(&changed, &table).is_ok(),
                version == 6
            );
        }
        if bond > 0 {
            let mut changed = raw.clone();
            changed[607] = 1;
            assert_eq!(
                HeaderEnvelope::decode_bounded(&changed, &table),
                Err(Error::InvalidValue("mining proof or bond"))
            );
        }
    }

    fields = child(&order, order.active(), &ACTIVE_EMPTY);
    for count in [8191, 8192, 8193] {
        fields.tx_count = count;
        let raw = HeaderEnvelope::new(BlockVersion::Active, fields.clone()).encode_to_vec();
        assert_eq!(
            HeaderEnvelope::decode_bounded(&raw, &table).is_ok(),
            count <= 8192
        );
    }
    fields.tx_count = 0;
    for root in [
        &mut fields.item_root,
        &mut fields.tx_root,
        &mut fields.witness_root,
        &mut fields.receipt_root,
    ] {
        *root = [11; 32];
    }
    let raw = HeaderEnvelope::new(BlockVersion::Active, fields).encode_to_vec();
    assert_eq!(
        HeaderEnvelope::decode_bounded(&raw, &table),
        Err(Error::InvalidValue("empty block roots"))
    );
}

#[test]
fn comparison_shape_checks_counts_and_flat_indices_without_allocating_rows() {
    let none = ComparisonShape::ordinary();
    assert!(none.check_counts(0, 0).is_ok());
    assert!(none.locate(0).is_err());
    let migration = ComparisonShape::migration();
    assert_eq!(migration.locate(0), Ok((0, 0)));
    assert_eq!(migration.index(0, 1543), Ok(1543));
    assert!(migration.index(1, 0).is_err());
    for (scale, rows) in [(0, 1544), (1, 2104), (2, 2664), (8192, 4589064)] {
        let schedule = launch_schedule(scale);
        assert_eq!(schedule.rows(), rows);
        let bound = u64::MAX / rows;
        for count in [0, 1, 2, bound - 1, bound, bound + 1] {
            let result = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), count);
            if count == 0 || count > bound {
                assert!(result.is_err());
                continue;
            }
            let shape = result.unwrap();
            let total = rows * count;
            assert_eq!(shape.locate(total - 1), Ok((count, rows - 1)));
            assert_eq!(shape.index(count, rows - 1), Ok(total - 1));
            assert_eq!(shape.locate(0), Ok((1, 0)));
            assert!(shape.locate(total).is_err());
            assert!(shape.index(1, rows).is_err());
            assert!(shape.index(0, 0).is_err());
            assert!(shape.index(count + 1, 0).is_err());
            for other in [total - 1, total, total + 1] {
                assert_eq!(shape.check_counts(other, total).is_ok(), other == total);
                assert_eq!(shape.check_counts(total, other).is_ok(), other == total);
            }
        }
    }
}

#[test]
fn activation_selects_the_wire_version_and_only_checked_blocks_earn_weight() {
    let _work = crate::work::test_work();
    let table = OrderParameters::private_tiny();
    let mut order = BlockHistory::new(&genesis(&table), &table).unwrap();
    let prepared = mine(
        &order,
        child(&order, order.active(), &PREPARED_EMPTY),
        BlockVersion::Prepared,
    );
    let staged = order.stage_envelope(prepared, None, None).unwrap();
    order
        .settle(&staged, &PREPARED_EMPTY, |_, _| Ok(CheckedBody::Ordinary))
        .unwrap();
    let active = resolved_active(&order);
    assert!(BlockHistory::new(&genesis(&active.parameters), &active.parameters).is_err());

    let mut transition_body = vec![7, 0, 0, 0, 1];
    transition_body.extend([12; 32]);
    transition_body.extend([0, 0]);
    let fields = child(&order, &active, &transition_body);
    let activation = mine(&order, fields.clone(), BlockVersion::Active);
    assert_eq!(order.next_work_key().unwrap(), order.genesis_id());
    assert!(
        order
            .stage_envelope(activation.clone(), None, None)
            .is_err()
    );
    assert!(matches!(
        order.stage_envelope(
            HeaderEnvelope::new(BlockVersion::Prepared, fields),
            Some(active.clone()),
            None
        ),
        Err(Error::UnsupportedVersion {
            expected: 7,
            actual: 6
        })
    ));
    let previous = order.active().clone();
    let mut failed_body = transition_body.clone();
    failed_body[0] = 6;
    let failed = mine(
        &order,
        child(&order, &previous, &failed_body),
        BlockVersion::Prepared,
    );
    assert!(
        order
            .stage_envelope(failed.clone(), Some(previous.clone()), None)
            .is_ok()
    );
    let wrong = HeaderEnvelope::new(BlockVersion::Active, failed.fields().clone());
    assert!(matches!(
        order.stage_envelope(wrong, Some(previous), None),
        Err(Error::UnsupportedVersion {
            expected: 6,
            actual: 7
        })
    ));

    for (time, valid) in [
        (MILLIS, false),
        (MILLIS + 1, true),
        (MILLIS + table.get("BlockDrift"), true),
        (MILLIS + table.get("BlockDrift") + 1, false),
    ] {
        let fields = BlockHeader {
            time_ms: time,
            ..activation.fields().clone()
        };
        let header = mine(&order, fields, BlockVersion::Active);
        assert_eq!(
            order
                .stage_envelope(header, Some(active.clone()), None)
                .is_ok(),
            valid
        );
    }

    let staged = order
        .stage_envelope(activation.clone(), Some(active), None)
        .unwrap();
    assert_eq!(order.chainwork(), 8);
    assert_eq!(order.height(), 1);
    assert_eq!(staged.version(), BlockVersion::Active);
    let id = order
        .settle(&staged, &transition_body, |_, _| {
            Ok(CheckedBody::Transition)
        })
        .unwrap();
    assert_eq!(id, activation.id());
    assert_eq!(order.block(1).unwrap().version(), BlockVersion::Prepared);
    assert_eq!(order.block(2).unwrap().version(), BlockVersion::Active);
    assert_eq!(order.block(2).unwrap().envelope(), &activation);
    assert_eq!(order.chainwork(), 16);

    let mut wrong_body = ACTIVE_EMPTY;
    wrong_body[0] = 6;
    let wrong = mine(
        &order,
        child(&order, order.active(), &wrong_body),
        BlockVersion::Active,
    );
    let staged = order.stage_envelope(wrong, None, None).unwrap();
    assert!(matches!(
        order.settle(&staged, &wrong_body, |_, _| panic!("body decoding started")),
        Err(Error::UnsupportedVersion {
            expected: 7,
            actual: 6
        })
    ));
    assert_eq!(order.chainwork(), 16);

    let mut a = order.clone();
    let mut b = order.clone();
    for (branch, offset) in [(&mut a, 0), (&mut b, 1)] {
        let mut fields = child(branch, branch.active(), &ACTIVE_EMPTY);
        fields.time_ms += offset;
        let header = mine(branch, fields, BlockVersion::Active);
        let staged = branch.stage_envelope(header, None, None).unwrap();
        branch
            .settle(&staged, &ACTIVE_EMPTY, |_, _| Ok(CheckedBody::Ordinary))
            .unwrap();
    }
    for candidates in [[&a, &b], [&b, &a]] {
        let mut selected = order.clone();
        assert_eq!(
            selected.select(candidates).unwrap().unwrap().attach,
            [a.tip_id().min(b.tip_id())]
        );
    }

    while order.height() < 19 {
        let header = mine(
            &order,
            child(&order, order.active(), &ACTIVE_EMPTY),
            BlockVersion::Active,
        );
        let staged = order.stage_envelope(header, None, None).unwrap();
        order
            .settle(&staged, &ACTIVE_EMPTY, |_, _| Ok(CheckedBody::Ordinary))
            .unwrap();
    }
    let next = order.height() + 1;
    assert_eq!(order.landing().unwrap().unwrap().0.heights.b, next);
    let mut fields = child(&order, order.active(), &ACTIVE_EMPTY);
    fields.gain = order.demand().unwrap();
    fields.last_target = fields.gain;
    fields.improvements = 1;
    fields.package_bytes = 100_000;
    fields.item_root = [13; 32];
    let schedule = launch_schedule(1);
    for count in [2103, 2104, 2105, 4208] {
        fields.item_count = count;
        let header = mine(&order, fields.clone(), BlockVersion::Active);
        let raw = header.encode_to_vec();
        let parsed = HeaderEnvelope::decode_bounded(&raw, &order.active().parameters).unwrap();
        assert!(order.stage_envelope(parsed.clone(), None, None).is_err());
        let result = order.stage_envelope(parsed, None, Some(&schedule));
        if count == 2104 {
            let staged = result.unwrap();
            assert_eq!(staged.comparison_shape().item_count(), 2104);
            assert_eq!(staged.comparison_shape().comparisons(), 1);
        } else {
            assert!(result.is_err());
        }
        assert_eq!(order.height(), 19);
        assert_eq!(order.chainwork(), 152);
    }
}
