use std::{fmt::Debug, fs, path::Path};

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Network, Reader, h};
use nacre_model::Profile;
use nacre_rewards::{REWARD_TABLE_HASH, RewardTable, canonical_reward_table};
use nacre_rules::{
    COEFFICIENTS_HASH, DEFINITION_PATHS, Formats, GENESIS_BYTES, Genesis, GenesisBundle,
    GenesisDocuments, INVERSE_ROOT_HASH, MAX_DOCUMENT_BYTES, ParameterTable, PoolCommitments,
    ProposalState, ProposalStatus, RuleSet, SCORER_ID, STATE_BYTES, ScorerBundle, State,
    TOKENIZER_ID, TokenizerBundle, Transition, TransitionOutcome, UpgradeState, tokenizer_preimage,
};
use nacre_scorer::nonlinear::{Coefficients, InverseRoot};

#[path = "fixtures/genesis_vectors.rs"]
mod vectors;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hash(text: &str) -> Hash {
    hex(text).try_into().unwrap()
}

fn check<T: Encode + Decode + PartialEq + Debug>(
    value: &T,
    expected_hex: &str,
    id: Hash,
    expected_id: &str,
) {
    let bytes = hex(expected_hex);
    assert_eq!(value.encode_to_vec(), bytes);
    assert_eq!(T::decode_exact(&bytes).unwrap(), *value);
    assert_eq!(id, hash(expected_id));
    assert!(T::decode_exact(&bytes[..bytes.len() - 1]).is_err());
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(T::decode_exact(&bad).is_err());
    bad.pop();
    bad[0] = if bytes[0] == 1 { 2 } else { 1 };
    assert!(T::decode_exact(&bad).is_err());
}

fn raw_documents() -> (Vec<u8>, [Vec<u8>; 16]) {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let document = fs::read(spec.join("README.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
    (document, definitions)
}

fn documents() -> GenesisDocuments {
    let (spec, definitions) = raw_documents();
    GenesisDocuments::from_raw(&spec, definitions.each_ref().map(Vec::as_slice)).unwrap()
}

const POOL: &[u8] = include_bytes!("fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("fixtures/suites.nbe");

fn pool() -> PoolCommitments {
    PoolCommitments::from_raw(POOL, SUITES).unwrap()
}

fn network() -> Network {
    Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap()
}

#[test]
fn frozen_source_revision_matches_documents() {
    documents()
        .verify_source_revision(hash(vectors::SOURCE_REVISION))
        .unwrap();
}

#[test]
fn prepared_genesis_rejects_policy_one_pool() {
    use nacre_rules::outcome::Registry;

    let mut families = Registry::launch().families().to_vec();
    families[0].enabled = true;
    let registry = Registry::new(families).unwrap();
    let mut raw = POOL.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    let policy_one = PoolCommitments::from_policy1_raw(&raw, SUITES, &registry).unwrap();
    pool().check_outcome_enablement(&policy_one).unwrap();
    assert_ne!(policy_one.pool(), pool().pool());
    let mut changed_buckets = raw;
    changed_buckets[12] ^= 0x80; // first loss shard ID
    let changed = PoolCommitments::from_policy1_raw(&changed_buckets, SUITES, &registry).unwrap();
    assert_eq!(
        pool().check_outcome_enablement(&changed),
        Err(Error::InvalidValue(
            "enablement Pool loss buckets or Suites"
        ))
    );
    let mut changed_suites = SUITES.to_vec();
    changed_suites[9] ^= 0x80; // first suite shard ID
    let guards = h(HashContext::ExamSuites, &changed_suites);
    let mut changed_pool = changed_buckets;
    changed_pool[12] ^= 0x80; // restore loss
    changed_pool[POOL.len() - 32..POOL.len()].copy_from_slice(&guards);
    let changed =
        PoolCommitments::from_policy1_raw(&changed_pool, &changed_suites, &registry).unwrap();
    assert_eq!(
        pool().check_outcome_enablement(&changed),
        Err(Error::InvalidValue(
            "enablement Pool loss buckets or Suites"
        ))
    );
    let error = GenesisBundle::build(
        network(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents(),
        &ParameterTable::private_tiny(),
        policy_one,
    )
    .unwrap_err();
    assert!(error.to_string().contains("answer credit at genesis"));
    let error = GenesisBundle::build(
        network(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents(),
        &ParameterTable::active(),
        policy_one,
    )
    .unwrap_err();
    assert!(error.to_string().contains("answer credit at genesis"));
}

#[test]
fn prepared_genesis_catalog_and_parameter_pins() {
    let documents = documents();
    documents
        .verify_source_revision(nacre_rules::SOURCE_REVISION)
        .unwrap();
    assert_eq!(
        documents.spec_hash(),
        hash("53cd1313ce22ba140ddb3fdb6ae1f5c85435e334ce73e51f6de5e04782c961e5"),
    );
    assert_eq!(
        documents.formats().hash(),
        hash("1789b2a46e44cd0c65f04fa5f12e5dceef564d3559dd4086baa0045d72e25f18"),
    );
    assert!(
        GenesisBundle::build(
            network(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &documents,
            &ParameterTable::active(),
            pool(),
        )
        .is_err()
    );
    for (net, time, profile, table, parameters_id) in [
        (
            network(),
            1_800_000_000_000,
            Profile::NacreTiny,
            ParameterTable::private_tiny(),
            "e9ae6e1acae25bbaf782ce82eaf57f818acde80db323bb404e9d113ab3dc92b9",
        ),
        (
            Network::Mainnet,
            123,
            Profile::Nacre,
            ParameterTable::default(),
            "5af0cb2bd871ba39bd4cb2f99af303bcd0772eefc1632dd7e403199ad9a9cb5c",
        ),
    ] {
        let bytes = table.encode_to_vec();
        assert_eq!(table.rows().len(), 176);
        assert_eq!(bytes.len(), 12_084);
        assert_eq!(&bytes[..4], &[1, 0, 0xb0, 1]);
        assert_eq!(table.hash(), hash(parameters_id));
        assert_eq!(ParameterTable::decode_exact(&bytes).unwrap(), table);
        let derived = GenesisBundle::build(net, time, profile, &documents, &table, pool()).unwrap();
        assert_eq!(derived.genesis.parameters, table.hash());
        assert_eq!(derived.genesis.initial_state, derived.state.hash());
        assert_eq!(derived.genesis.rules, derived.rules.hash());
        assert_eq!(derived.state.upgrade, derived.upgrade.hash());
        assert_eq!(derived.state.base_rate, 1);
        assert_eq!(derived.initial_target, 17_180);
        assert_eq!(derived.genesis.encode_to_vec().len(), 274);
        for (label, digest) in [
            ("genesis", derived.genesis.hash()),
            ("rules", derived.rules.hash()),
            ("state", derived.state.hash()),
            ("upgrade", derived.upgrade.hash()),
            ("model", derived.genesis.zero_model),
        ] {
            let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            println!("{profile:?} {label} {digest}");
        }
    }
}

#[test]
fn exact_genesis_state_rules_and_format_commitments() {
    let documents = documents();
    assert_eq!(
        documents.spec_hash(),
        hash("53cd1313ce22ba140ddb3fdb6ae1f5c85435e334ce73e51f6de5e04782c961e5")
    );
    let formats = documents.formats();
    check(
        formats,
        vectors::FORMATS_HEX,
        formats.hash(),
        vectors::FORMATS_ID,
    );
    assert_eq!(formats.encode_to_vec().len(), 565);
    assert_eq!(formats.catalog().len(), 16);
    let versions: Vec<_> = formats
        .catalog()
        .iter()
        .map(|format| format.version)
        .collect();
    assert_eq!(versions, [8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8]);
    assert!(formats.vm.is_none() && formats.retirement.is_none());
    let pool = pool();
    assert_eq!(
        pool.pool(),
        hash("33ddf94a552d2ec0eaa9ef94740966382c772ab01f72f4213502a57950fa7c70")
    );
    assert_eq!(
        pool.guards(),
        hash("576572a7b6a6dc04b09f724605a40137791f6934d7bdd745b8783f0fd8253f7c")
    );
    let parameters = ParameterTable::private_tiny();
    let derived = GenesisBundle::build(
        network(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        &parameters,
        pool,
    )
    .unwrap();
    check(
        &derived.rules,
        vectors::RULE_SET_HEX,
        derived.rules.hash(),
        vectors::RULE_SET_ID,
    );
    check(
        &derived.upgrade,
        vectors::UPGRADE_STATE_HEX,
        derived.upgrade.hash(),
        vectors::UPGRADE_STATE_ID,
    );
    check(
        &derived.state,
        vectors::STATE_HEX,
        derived.state.hash(),
        vectors::STATE_ID,
    );
    check(
        &derived.genesis,
        vectors::GENESIS_HEX,
        derived.genesis.hash(),
        vectors::GENESIS_ID,
    );
    assert_eq!(derived.genesis.encode_to_vec().len(), GENESIS_BYTES);
    assert_eq!(GENESIS_BYTES, 274);
    assert_eq!(derived.state.encode_to_vec().len(), STATE_BYTES);
    assert_eq!(derived.upgrade.encode_to_vec().len(), 35);
    assert_eq!(derived.rules.encode_to_vec().len(), 291);
    assert_eq!(derived.rules.predecessor, [0; 32]);
    assert_eq!(derived.genesis.initial_state, derived.state.hash());
    assert_eq!(derived.genesis.zero_model, derived.zero_model.model_hash());
    assert_eq!(derived.state.minimum, 5_020_566);
    assert_eq!(derived.state.ledger, [0; 32]);
    assert_eq!(derived.state.base_rate, 1);
    assert_eq!(derived.state.supply, 0);
    assert_eq!(derived.state.epoch_supply, 0);
    assert!(!derived.state.tail);
    assert_eq!(derived.state.upgrade, derived.upgrade.hash());
    assert_eq!(derived.upgrade.active, derived.rules.hash());
    assert!(derived.upgrade.proposals().is_empty());
    assert_eq!(derived.initial_target, 17_180);

    let mut bad = derived.genesis.encode_to_vec();
    bad[6] = 1; // fork must be zero
    assert!(Genesis::decode_exact(&bad).is_err());
    bad[6] = 0;
    bad[2..6].fill(0); // network zero is invalid
    assert!(Genesis::decode_exact(&bad).is_err());
}

#[test]
fn state_v2_distinguishes_all_monetary_fields() {
    // nacre_ref.network.state with one account (ID 0x11 repeated 32 times)
    // holding the supply. Use distinct high words and the non-genesis tail.
    let state = State {
        ledger: hash("684b46ba42ebdf574506cef88f543300621fc24edfc904de9dddfbda9a77056b"),
        minimum: (1 << 96) + 1,
        supply: (1 << 112) + 2,
        epoch_supply: (1 << 80) + 3,
        tail: true,
        base_rate: (1 << 32) + 4,
        upgrade: [0x99; 32],
    };
    assert_eq!(STATE_BYTES, 131);
    check(
        &state,
        concat!(
            "0200684b46ba42ebdf574506cef88f543300621fc24edfc904de9dddfbda9a77056b",
            "0100000000000000000000000100000002000000000000000000000000000100",
            "030000000000000000000100000000000104000000010000000000000000000000",
            "9999999999999999999999999999999999999999999999999999999999999999",
        ),
        state.hash(),
        "897617ddf16f2f8817e3a2b58911223fbe282eddd62ae82c1486810559bb11a3",
    );
    let mut bad = state.encode_to_vec();
    bad.splice(99..99, [0; 16]); // removed held tips
    assert!(State::decode_exact(&bad).is_err());
    let mut bad = state.encode_to_vec();
    bad[82] = 2; // tail flag
    assert!(State::decode_exact(&bad).is_err());
}

#[test]
fn mainnet_profile_and_genesis_values_come_from_network_definition() {
    let documents = documents();
    let parameters = ParameterTable::default()
        .with_values(&[(7, "BaseInitial", 45), (6, "InitialTarget", 20_000)])
        .unwrap();
    assert!(
        GenesisBundle::build(
            Network::Mainnet,
            123,
            Profile::NacreTiny,
            &documents,
            &parameters,
            pool()
        )
        .is_err()
    );
    let production = GenesisBundle::build(
        Network::Mainnet,
        123,
        Profile::Nacre,
        &documents,
        &parameters,
        pool(),
    )
    .unwrap();
    assert_eq!(production.genesis.time_ms, 123);
    assert_eq!(
        production.genesis.zero_model,
        hash("046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0")
    );
    assert_eq!(production.state.minimum, 549_913_472);
    assert_eq!(production.state.base_rate, 45);
    assert_eq!(production.initial_target, 20_000);
    assert_eq!(production.genesis.tokenizer, TOKENIZER_ID);
    assert_eq!(
        production.rules.scorer,
        hash("d31780313d50887a8d548025c54e073dcf69203149cab47113df7ce5322638cd")
    );
    assert_eq!(production.genesis.parameters, parameters.hash());
}

#[test]
fn genesis_reserves_two_worst_panels_a_single_write_and_historical_service() {
    use nacre_rules::capacity::{
        CapacityParameters, Maxima, PanelPrice, check_after_decay, shortest_editable_field,
    };
    let model = nacre_store::Manifest::genesis(Profile::NacreTiny).unwrap();
    let panel = model.config().worst_panel_work().unwrap();
    let service = model.config().service_work().unwrap();
    let required = 2 * panel + 1_073_741_824 + service;
    let field = shortest_editable_field(&model).unwrap();
    let capacity = CapacityParameters::from_table(&ParameterTable::private_tiny());
    let check = |score_unit| {
        check_after_decay(
            CapacityParameters {
                score_unit,
                ..capacity
            },
            PanelPrice::plain(panel),
            Maxima { service, job: 0 },
            field,
            4,
        )
    };
    let envelope = check(required - 1).unwrap();
    assert_eq!(envelope.landing, required);
    assert!(
        envelope
            .check_forward(PanelPrice::plain(panel), service, service)
            .is_ok()
    );
    assert!(
        envelope
            .check_forward(PanelPrice::plain(panel + 1), service, service)
            .is_err()
    );
    assert!(
        check_after_decay(
            CapacityParameters {
                payload_unit: 75,
                ..capacity
            },
            PanelPrice::plain(panel),
            Maxima { service, job: 0 },
            field,
            4,
        )
        .is_err()
    );
    assert!(
        GenesisBundle::build(
            network(),
            0,
            Profile::NacreTiny,
            &documents(),
            &ParameterTable::private_tiny(),
            pool()
        )
        .is_ok()
    );
}

#[test]
fn raw_documents_and_catalog_require_exact_order_and_bounds() {
    let (spec, mut definitions) = raw_documents();
    let original =
        GenesisDocuments::from_raw(&spec, definitions.each_ref().map(Vec::as_slice)).unwrap();
    definitions[0].push(b'\n');
    let changed =
        GenesisDocuments::from_raw(&spec, definitions.each_ref().map(Vec::as_slice)).unwrap();
    assert_ne!(changed.formats().hash(), original.formats().hash());
    assert_eq!(changed.spec_hash(), original.spec_hash());
    assert!(
        changed
            .verify_source_revision(original.source_revision())
            .is_err()
    );
    let mut valid = [b"document".as_slice(); 16];
    valid[6] = &definitions[6];
    let maximal = vec![b'x'; MAX_DOCUMENT_BYTES];
    assert!(GenesisDocuments::from_raw(&maximal, valid).is_ok());
    assert!(GenesisDocuments::from_raw(&vec![b'x'; MAX_DOCUMENT_BYTES + 1], valid).is_err());
    assert!(GenesisDocuments::from_raw(b"", valid).is_err());
    assert!(GenesisDocuments::from_raw(b"\xff", valid).is_err());
    let mut invalid = valid;
    invalid[3] = b"";
    assert!(GenesisDocuments::from_raw(b"spec", invalid).is_err());
    invalid[3] = b"\xff";
    assert!(GenesisDocuments::from_raw(b"spec", invalid).is_err());
    let mut catalog = original.formats().catalog().to_vec();
    catalog.swap(0, 1);
    assert!(Formats::new(catalog, None, None).is_err());
    let mut catalog = original.formats().catalog().to_vec();
    catalog.pop();
    assert!(Formats::new(catalog, None, None).is_err());
    let mut catalog = original.formats().catalog().to_vec();
    catalog[0].version = 0;
    assert!(Formats::new(catalog, None, None).is_err());
    let mut wire = original.formats().encode_to_vec();
    wire[3] = 1; // repeated catalog file
    assert!(Formats::decode_exact(&wire).is_err());
}

#[test]
fn live_documents_require_the_pinned_randomx_source() {
    let (spec, definitions) = raw_documents();
    let source = std::str::from_utf8(&definitions[6]).unwrap();
    for broken in [
        source.replace("| RandomXRelease | v2.0.1 |", ""),
        source.replace("aaafe71322df6602c21a5c72937ac284724ae561", "HEAD"),
        format!("{source}\n| RandomXRelease | v2.0.1 |\n"),
    ] {
        let mut raw = definitions.each_ref().map(Vec::as_slice);
        raw[6] = broken.as_bytes();
        assert_eq!(
            GenesisDocuments::from_raw(&spec, raw),
            Err(Error::InvalidValue("unsupported RandomX source pin"))
        );
    }
}

#[test]
fn verify_direct_pool_and_suites_commitments() {
    let pool = pool();
    assert_eq!(pool.pool(), h(HashContext::ExamPool, POOL));
    assert_eq!(pool.guards(), h(HashContext::ExamSuites, SUITES));
    let mut old_pool = POOL.to_vec();
    old_pool[0] = 1;
    assert!(PoolCommitments::from_raw(&old_pool, SUITES).is_err());
    let mut old_suites = SUITES.to_vec();
    old_suites[0] = 1;
    assert!(PoolCommitments::from_raw(POOL, &old_suites).is_err());
    for offset in [0, 2, 3, 5, 6, POOL.len() - 1] {
        let mut bad = POOL.to_vec();
        bad[offset] ^= 0x80;
        assert!(
            PoolCommitments::from_raw(&bad, SUITES).is_err(),
            "pool offset {offset}"
        );
    }
    let mut bad = POOL.to_vec();
    bad[7..11].fill(0); // below the required draw quota
    assert!(PoolCommitments::from_raw(&bad, SUITES).is_err());
    let mut bad = SUITES.to_vec();
    bad[3] = 8; // suite kinds must begin at 7
    assert!(PoolCommitments::from_raw(POOL, &bad).is_err());
    assert!(PoolCommitments::from_raw(&POOL[..POOL.len() - 1], SUITES).is_err());
    assert!(PoolCommitments::from_raw(POOL, &SUITES[..SUITES.len() - 1]).is_err());
    let mut trailing = POOL.to_vec();
    trailing.push(0);
    assert!(PoolCommitments::from_raw(&trailing, SUITES).is_err());
}

#[test]
fn fixed_bundles_and_reward_table_match_all_python_bytes() {
    let tokenizer = TokenizerBundle::pinned().unwrap();
    check(
        &tokenizer,
        vectors::TOKENIZER_HEX,
        tokenizer.hash(),
        vectors::TOKENIZER_ID,
    );
    assert_eq!(tokenizer.hash(), TOKENIZER_ID);
    assert_eq!(tokenizer_preimage().as_slice(), hex(vectors::TOKENIZER_HEX));

    let scorer = ScorerBundle::pinned().unwrap();
    check(
        &scorer,
        vectors::SCORER_HEX,
        scorer.hash(),
        vectors::SCORER_ID,
    );
    assert_eq!(scorer.hash(), SCORER_ID);
    let coefficients = hex(vectors::COEFFICIENTS_HEX);
    let inverse = hex(vectors::INVERSE_ROOT_HEX);
    assert_eq!(Coefficients.encode_to_vec(), coefficients);
    assert_eq!(InverseRoot.encode_to_vec(), inverse);
    assert_eq!(
        h(HashContext::Coefficients, &coefficients),
        hash(vectors::COEFFICIENTS_ID)
    );
    assert_eq!(
        h(HashContext::InverseRoot, &inverse),
        hash(vectors::INVERSE_ROOT_ID)
    );
    assert_eq!(COEFFICIENTS_HASH, hash(vectors::COEFFICIENTS_ID));
    assert_eq!(INVERSE_ROOT_HASH, hash(vectors::INVERSE_ROOT_ID));
    scorer.verify_tables(&coefficients, &inverse).unwrap();
    let mut bad = coefficients.clone();
    bad[2] ^= 1;
    assert!(scorer.verify_tables(&bad, &inverse).is_err());
    let mut bad = inverse.clone();
    bad[2] ^= 1;
    assert!(scorer.verify_tables(&coefficients, &bad).is_err());
    assert!(scorer.verify_tables(&inverse, &coefficients).is_err());

    let mut bad = tokenizer.encode_to_vec();
    bad[2] = 1; // tiny model profile is not the tokenizer profile
    assert!(TokenizerBundle::decode_exact(&bad).is_err());
    bad[2] = 0;
    let (a, b) = bad[3..83].split_at_mut(40);
    a.swap_with_slice(b);
    assert!(TokenizerBundle::decode_exact(&bad).is_err());
    let mut bad = tokenizer.encode_to_vec();
    bad[11] ^= 1;
    assert!(TokenizerBundle::decode_exact(&bad).is_err());

    let mut bad = scorer.encode_to_vec();
    let (a, b) = bad[2..66].split_at_mut(32);
    a.swap_with_slice(b);
    assert!(ScorerBundle::decode_exact(&bad).is_err());
    for offset in [66, 68] {
        // arithmetic and cost versions
        let mut bad = scorer.encode_to_vec();
        bad[offset] = 2;
        assert!(ScorerBundle::decode_exact(&bad).is_err());
    }
    let mut combined = tokenizer.encode_to_vec();
    combined.extend(scorer.encode_to_vec());
    let mut reader = Reader::new(&combined);
    assert_eq!(TokenizerBundle::decode(&mut reader).unwrap(), tokenizer);
    assert_eq!(ScorerBundle::decode(&mut reader).unwrap(), scorer);
    assert_eq!(reader.remaining(), 0);

    let reward = canonical_reward_table().unwrap();
    let reward_bytes = include_bytes!("fixtures/reward-table.nbe");
    assert_eq!(reward_bytes.len(), 54_118);
    assert_eq!(reward.encode_to_vec(), reward_bytes);
    assert_eq!(reward.hash(), REWARD_TABLE_HASH);
    assert_eq!(
        reward.hash(),
        hash("69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a")
    );
    assert_eq!(RewardTable::decode_verified(reward_bytes).unwrap(), *reward);
}

#[test]
fn upgrade_proposal_state_option_order_and_validation() {
    let active = [0x11; 32];
    let defined = ProposalState {
        id: [0x22; 32],
        bit: 1,
        status: ProposalStatus::Defined,
        window_start: 2017,
        yes: 0,
        total: 0,
        streak: 0,
        lock: None,
        activation: None,
        refunded: false,
    };
    let started = ProposalState {
        id: [0x33; 32],
        bit: 31,
        status: ProposalStatus::Started,
        window_start: 4033,
        yes: (1 << 100) + 5,
        total: (1 << 101) + 9,
        streak: 2,
        lock: None,
        activation: None,
        refunded: true,
    };
    let live = UpgradeState::new(active, vec![defined.clone(), started.clone()]).unwrap();
    check(
        &live,
        vectors::LIVE_UPGRADE_HEX,
        live.hash(),
        vectors::LIVE_UPGRADE_ID,
    );
    let locked = UpgradeState::new(
        active,
        vec![ProposalState {
            id: [0x44; 32],
            bit: 8,
            status: ProposalStatus::LockedIn,
            window_start: 2017,
            yes: 0,
            total: 0,
            streak: 3,
            lock: Some(4033),
            activation: Some(6049),
            refunded: true,
        }],
    )
    .unwrap();
    check(
        &locked,
        vectors::LOCKED_UPGRADE_HEX,
        locked.hash(),
        vectors::LOCKED_UPGRADE_ID,
    );
    assert!(UpgradeState::new(active, vec![started.clone(), defined.clone()]).is_err());
    assert!(UpgradeState::new(active, vec![defined.clone(), defined.clone()]).is_err());
    let mut out_of_range = started.clone();
    out_of_range.bit = 32;
    assert!(UpgradeState::new(active, vec![out_of_range]).is_err());
    let mut duplicated_id = started.clone();
    duplicated_id.id = defined.id;
    assert!(UpgradeState::new(active, vec![defined, duplicated_id]).is_err());
    let mut invalid = live.encode_to_vec();
    invalid[35 + 33] = 3; // unknown status
    assert!(UpgradeState::decode_exact(&invalid).is_err());
    invalid[35 + 33] = 0;
    invalid[35 + 32] = 32; // invalid bit
    assert!(UpgradeState::decode_exact(&invalid).is_err());
    // RuleSet's bridge option is structural; verification of supported
    // successor semantics and its predecessor belongs to proposal admission.
    let mut rule = RuleSet::decode_exact(&hex(vectors::RULE_SET_HEX)).unwrap();
    rule.bridge = Some([0x55; 32]);
    assert_eq!(RuleSet::decode_exact(&rule.encode_to_vec()).unwrap(), rule);
    assert_eq!(rule.encode_to_vec().len(), 323);
}

#[test]
fn transition_v2_matches_python_activation_vectors() {
    // Same inputs as reference/py/tests/test_consensus.py::test_activation_bytes.
    let minimum = (1u128 << 100) + 11;
    for (outcome, tag, ordinary_id, migration_id) in [
        (
            TransitionOutcome::Active,
            0,
            "3df0634f80c97d58296666332c6d56f0f177686d44903dc8c90bcdceaea2a344",
            "d7987403fa70e67f51d16f1d47a8c9aad7d27460b9fd66632085a3527f9d98d3",
        ),
        (
            TransitionOutcome::Failed,
            1,
            "48ab883c88b804f2c29a3c49b17f73b5818f029d0033a247b03283fe188ca483",
            "e003732aa99fb504573572a9ca147bd3ea63a0450b5bf139ada6b6ce4aeaaec0",
        ),
        (
            TransitionOutcome::Rejected,
            3,
            "f8b44ab3fb12d0b3b112edc0c112c9c506c735b61d72b6fe8ca62a84183ebefd",
            "0bc007baecec98664779dd9b47e74c3b5e3a8048c7399fe340124f958d250336",
        ),
    ] {
        for (artifact, length, id) in [(None, 116, ordinary_id), (Some([2; 32]), 148, migration_id)]
        {
            let transition = Transition {
                proposal: [1; 32],
                artifact,
                outcome,
                rules: [3; 32],
                model: [4; 32],
                minimum,
            };
            let mut expected = vec![2, 0];
            expected.extend([1; 32]);
            expected.push(u8::from(artifact.is_some()));
            if let Some(artifact) = artifact {
                expected.extend(artifact);
            }
            let outcome_offset = expected.len();
            expected.push(tag);
            expected.extend([3; 32]);
            expected.extend([4; 32]);
            expected.extend(minimum.to_le_bytes());

            let wire = transition.encode_to_vec();
            assert_eq!(wire.len(), length);
            assert_eq!(wire, expected);
            assert_eq!(transition.hash(), hash(id));
            assert_eq!(Transition::decode_exact(&wire).unwrap(), transition);
            assert!(Transition::decode_exact(&wire[..wire.len() - 1]).is_err());
            let mut bad = wire.clone();
            bad.push(0);
            assert!(Transition::decode_exact(&bad).is_err());
            bad.pop();
            bad[0] = 1;
            assert!(Transition::decode_exact(&bad).is_err());
            bad[0] = 2;
            bad[34] = 2;
            assert!(Transition::decode_exact(&bad).is_err());
            bad[34] = wire[34];
            for invalid_tag in [2, 4] {
                bad[outcome_offset] = invalid_tag;
                assert!(Transition::decode_exact(&bad).is_err());
            }
        }
    }
}
