use super::super::*;
use crate::parameters::profile::HistoricalDefinitions;
use crate::{ActiveRules, BlockVersion, HeaderEnvelope, proofs::Settlement};
use nacre_codec::{Network, VarU64, merkle_root};
use nacre_rules::{
    DEFINITION_FILES, GenesisBundle, GenesisDocuments, PoolCommitments, Proposal, ProposalState,
    ProposalStatus, RuleSet, State, Transition, TransitionOutcome, UPGRADE_WINDOW, UpgradeState,
    outcome::{ExamBridge, Plan, Registry},
};
use serde_json::Value;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../reference/traces-node/transitions/history.json");
    serde_json::from_slice(&std::fs::read(path).expect("read transition fixture")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    let (pairs, remainder) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hash(value: &Value) -> Hash {
    parse_hash(value.as_str().unwrap()).unwrap()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn object<D: Decode>(data: &Value, kind: u64, id: Hash) -> D {
    D::decode_exact(&object_bytes(data, kind, id)).unwrap()
}

fn object_bytes(data: &Value, kind: u64, id: Hash) -> Vec<u8> {
    let item = data["active_objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| number(&item["kind"]) == kind && hash(&item["id"]) == id)
        .unwrap_or_else(|| panic!("missing upgrade object of kind {kind}"));
    bytes(&item["nbe"])
}

fn header(data: &Value, prior: &ParameterTable) -> HeaderEnvelope {
    let raw = bytes(&data["header"]);
    let order = OrderParameters::from_table(prior).unwrap();
    let envelope = HeaderEnvelope::decode_bounded(&raw, &order).unwrap();
    assert_eq!(envelope.encode_to_vec(), raw);
    assert_eq!(envelope.id(), hash(&data["block"]));
    envelope
}

fn commitments(row: &Value, envelope: &HeaderEnvelope) {
    let hdr = envelope.fields();
    let state = State::decode_exact(&bytes(&row["state"])).unwrap();
    let body = bytes(&row["body"]);
    hdr.verify_body_id(&body).unwrap();
    envelope.check_body_prefix(&body).unwrap();
    assert_eq!(hdr.state, state.hash());
    let mut package = body;
    for payload in row["payloads"].as_array().unwrap() {
        let wire = bytes(&payload["nbe"]);
        assert_eq!(h(HashContext::EditPayload, &wire), hash(&payload["id"]));
        package.extend(wire);
    }
    assert_eq!(package.len() as u64, hdr.package_bytes);
    assert_eq!(merkle_root(&[package]), hdr.part_root);
    assert_eq!(
        number(&row["work_key_height"]),
        nacre_rules::work_key_height(hdr.height).unwrap()
    );
    envelope.verify_work(&hash(&row["work_key"])).unwrap();
}

fn genesis(
    data: &Value,
    table: &ParameterTable,
    first: &HeaderEnvelope,
) -> (GenesisBundle, GenesisDocuments) {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let mut definitions: [Vec<u8>; 16] = std::array::from_fn(|file| {
        let directory = if [5, 10, 15].contains(&file) {
            spec.join("frozen/d24")
        } else {
            spec.clone()
        };
        std::fs::read(directory.join(DEFINITION_FILES[file])).unwrap()
    });
    let old_documents = GenesisDocuments::from_raw(
        &std::fs::read(spec.join("README.md")).unwrap(),
        definitions.each_ref().map(Vec::as_slice),
    )
    .unwrap();
    definitions[10] = bytes(&data["definition_10"]);
    let documents = GenesisDocuments::from_raw(
        &std::fs::read(spec.join("README.md")).unwrap(),
        definitions.each_ref().map(Vec::as_slice),
    )
    .unwrap();
    assert_eq!(documents.source_revision(), hash(&data["source_revision"]));
    let catalog = tiny_genesis::objects();
    let hdr = first.fields();
    let pool = catalog.get("Pool", &hdr.pool).unwrap().wire();
    let suites = catalog.get("Suites", &hdr.guards).unwrap().wire();
    let pools = PoolCommitments::from_raw(pool, suites).unwrap();
    let build = |network, docs| {
        GenesisBundle::build(
            network,
            1_800_000_000_000,
            nacre_model::Profile::NacreTiny,
            docs,
            table,
            pools,
        )
        .unwrap()
    };
    let default = build(
        Network::from_id(net().network_id()).unwrap(),
        &old_documents,
    );
    assert_eq!(default.genesis.hash(), hash(&data["default_genesis"]));
    let isolated = build(Network::from_id(hdr.network).unwrap(), &documents);
    assert_eq!(isolated.genesis.hash(), hash(&data["genesis"]));
    assert_ne!(isolated.genesis.hash(), default.genesis.hash());
    assert_eq!(isolated.rules.bridge, None);
    assert_eq!(isolated.genesis.hash(), hdr.genesis);
    assert_eq!(isolated.genesis.parameters, table.hash());
    assert_eq!(isolated.rules.hash(), hdr.rules);
    assert_eq!(first.version(), BlockVersion::Prepared);
    assert!(
        BlockHistory::new(
            &default.genesis,
            &OrderParameters::from_table(table).unwrap()
        )
        .unwrap()
        .stage_envelope(first.clone(), None, None)
        .is_err()
    );
    (isolated, documents)
}

fn proof<'a>(
    row: &Value,
    envelope: &HeaderEnvelope,
    table: &ParameterTable,
    tx_proof: &'a [u8],
) -> SignedTx<'a> {
    let settlement = Settlement::with_envelope_parameters(envelope, table).unwrap();
    let id = hash(&row["id"]);
    let signed = settlement.verify_tx(tx_proof, id, 0).unwrap();
    let receipt_proof = bytes(&row["receipt"]);
    let receipt = settlement.verify_receipt(&receipt_proof, id, 0).unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    assert_eq!(&receipt_proof[2..2 + tx_proof.len()], tx_proof);
    let mut bad = receipt_proof;
    bad[2] ^= 1;
    assert!(settlement.verify_receipt(&bad, id, 0).is_err());
    signed
}

fn proposal(signed: &SignedTx<'_>) -> Proposal {
    assert_eq!(signed.tags(), &[50]);
    // The archived posting is lane-zero Master, with neither an initial rule
    // nor a sponsor. Its sole action follows the 103-byte common core fields.
    let mut wire = Reader::new(&signed.core[103..]);
    assert_eq!(VarU64::decode(&mut wire).unwrap().0, 1);
    assert_eq!(u8::decode(&mut wire).unwrap(), 50);
    let proposal = Proposal::decode(&mut wire).unwrap();
    assert_eq!(wire.remaining_bytes(), &[0]); // Empty memo.
    proposal
}

#[test]
fn prepared_definition_and_posted_bridge_match_the_mined_fixture() {
    use crate::node::policy1::bridge::{Approval, Definition, Selection};

    let data = fixture();
    let table = ParameterTable::private_tiny();
    let first = header(&data["first"], &table);
    commitments(&data["first"], &first);
    let (bundle, _) = genesis(&data, &table, &first);

    let branch = &data["cases"]["prepared"];
    let post = &branch["post"];
    let posted = header(post, &table);
    commitments(post, &posted);
    let tx_proof = bytes(&post["tx"]);
    assert_eq!(&tx_proof[..2], &[2, 0]);
    let signed = proof(post, &posted, &table, &tx_proof);
    assert_eq!(&signed.wire[..4], &[1, 0, 1, 0]);
    let proposal = proposal(&signed);
    proposal
        .check_posting(
            bundle.rules.hash(),
            posted.fields().height,
            table.upgrade_terms(),
        )
        .unwrap();

    let next: RuleSet = object(&data, 41, proposal.successor);
    proposal.check_successor(&next).unwrap();
    let params: ParameterTable = object(&data, 32, next.parameters);
    table.check_outcome_enablement(&params).unwrap();
    let bridge: ExamBridge = object(&data, 73, next.bridge.unwrap());
    let report = object_bytes(&data, 43, bridge.evidence);
    assert_eq!(bridge.prior, bundle.rules.hash());
    assert_eq!(bridge.pool, next.pool);
    assert_eq!(bridge.hash(), next.bridge.unwrap());
    assert_eq!(h(HashContext::UpgradeSpec, &report), bridge.evidence);
    assert_eq!(
        std::str::from_utf8(&report).unwrap().as_bytes(),
        include_bytes!("../../../../../../reference/traces-node/transitions/report.txt")
    );
    assert!(matches!(
        Selection::from_predecessor(None, None, &proposal, &bundle.rules, &next),
        Err(Failure::Invalid("no approved answer credit activation"))
    ));

    let registry = launch_registry();
    let catalog = tiny_genesis::objects();
    let suite = catalog.get("Suites", &bundle.rules.guards).unwrap().wire();
    let pool = catalog.get("Pool", &bundle.rules.pool).unwrap().wire();
    let successor_pool = object_bytes(&data, 30, next.pool);
    PoolCommitments::from_raw(pool, suite)
        .unwrap()
        .check_outcome_enablement(
            &PoolCommitments::from_policy1_raw(&successor_pool, suite, &registry).unwrap(),
        )
        .unwrap();
    let approval = Approval {
        prior_pool: bundle.rules.pool,
        pool: next.pool,
        spec: proposal.spec,
        evidence: bridge.evidence,
        prior_parameters: table.hash(),
        parameters: params.hash(),
        registry,
    };
    let mut pins = Vec::new();
    for digest in [
        approval.prior_pool,
        approval.pool,
        approval.evidence,
        approval.spec,
        approval.prior_parameters,
        approval.parameters,
    ] {
        pins.push(
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
    }
    assert!(
        std::str::from_utf8(&bytes(&data["definition_10"]))
            .unwrap()
            .lines()
            .any(|line| line == pins.join(" "))
    );
    let definition = Definition {
        formats: bundle.rules.formats,
        approvals: vec![approval],
        family_definitions: BTreeSet::new(),
    };
    assert!(
        Selection::from_predecessor(Some(&definition), None, &proposal, &bundle.rules, &next)
            .unwrap()
            .approval
            .is_some()
    );

    let review = &branch["review"];
    assert_eq!(hash(&review["proposal"]), proposal.hash());
    assert!(number(&review["height"]) >= posted.fields().height + UPGRADE_WINDOW);
    assert!(number(&review["height"]) < proposal.start);
    assert_eq!(number(&review["status"]), 0);
    assert!(number(&review["checked_visits"]) > 16);

    let signal = &branch["signal"];
    let voted = header(signal, &table);
    commitments(signal, &voted);
    let hdr = voted.fields();
    let raw = bytes(&signal["body"]);
    let rules = Rules::new(&table).unwrap();
    let limits = rules.order.capacity().wire_limits(Default::default(), []);
    let body = body::Body::read(&raw, hdr, &rules, &BTreeMap::new(), limits, 1).unwrap();
    let improvement = body.improvement.unwrap();
    let [accepted] = improvement.edits.as_slice() else {
        panic!("one checked signaling edit");
    };
    assert_eq!(accepted.opening.signals, 1 << proposal.bit);
    assert_eq!(hdr.gain, accepted.gain);
    assert_eq!(hdr.model, accepted.after);
    let (quality, _, guards, quality_pass) = items::statistics(&body.items, &rules.order).unwrap();
    assert_eq!(quality, i128::from(accepted.quality));
    assert!(guards && quality_pass);
    let ids: Vec<_> = body
        .items
        .iter()
        .map(|item| item.digest_models(improvement.draw, bundle.genesis.zero_model, accepted.after))
        .collect();
    assert_eq!(hdr.item_root, merkle_root(&ids));
    assert_eq!(number(&signal["yes"]), accepted.gain);
    assert_eq!(number(&signal["total"]), accepted.gain);
    assert_eq!(improvement.trial.start, proposal.start + 1);
    assert!(hdr.height < proposal.timeout);
    assert_eq!(hdr.item_count, 1544);
    let lock = &branch["lock"];
    assert_eq!(number(&lock["height"]) + 1, proposal.timeout);
    assert_eq!(number(&lock["lock"]), proposal.timeout);
    assert_eq!(
        number(&lock["activation"]),
        proposal.timeout + UPGRADE_WINDOW
    );
    assert_eq!(number(&branch["refund"]["height"]), proposal.timeout);
    let started = ProposalState {
        id: proposal.hash(),
        bit: proposal.bit,
        status: ProposalStatus::Started,
        window_start: proposal.start,
        yes: u128::from(accepted.gain),
        total: u128::from(accepted.gain),
        streak: 0,
        lock: None,
        activation: None,
        refunded: false,
    };
    assert!(started.lock_qualifies() && started.refund_qualifies());
    let upgrade = |row: ProposalState| UpgradeState::new(proposal.base, vec![row]).unwrap().hash();
    let state = |name| {
        State::decode_exact(&bytes(&branch[name]["state"]))
            .unwrap()
            .upgrade
    };
    assert_eq!(state("signal"), upgrade(started.clone()));
    assert_eq!(
        state("post"),
        upgrade(ProposalState {
            status: ProposalStatus::Defined,
            yes: 0,
            total: 0,
            ..started.clone()
        })
    );
    let locked = upgrade(ProposalState {
        status: ProposalStatus::LockedIn,
        yes: 0,
        total: 0,
        streak: 1,
        lock: Some(proposal.timeout),
        activation: Some(proposal.timeout + UPGRADE_WINDOW),
        refunded: true,
        ..started
    });
    for boundary in ["lock", "refund", "parent"] {
        assert_eq!(state(boundary), locked);
    }
}

fn launch_registry() -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = true;
    }
    Registry::new(families).unwrap()
}

fn installed_rules(
    data: &Value,
    prior: &ParameterTable,
    documents: &GenesisDocuments,
    header: &BlockHeader,
) -> Arc<Rules> {
    let definition: RuleSet = object(data, 41, header.rules);
    let table: ParameterTable = object(data, 32, definition.parameters);
    assert!(matches!(
        OrderParameters::from_table(&table),
        Err(Error::InvalidValue("no approved answer credit activation"))
    ));
    let raw = object_bytes(data, 30, definition.pool);
    let suites = tiny_genesis::objects()
        .get("Suites", &definition.guards)
        .unwrap();
    let pool = PoolCommitments::from_policy1_raw(&raw, suites.wire(), &launch_registry()).unwrap();
    let formats = documents.formats();
    let order = OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: header.rules,
        rules: &definition,
        formats,
        prepared_pin: formats.hash(),
        table: &table,
        pool,
    })
    .unwrap();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let mut rules = Rules::project(prior, Some(terms)).unwrap();
    rules.order = order;
    rules.table = table;
    rules.documents = Some((definition, formats.clone()));
    Arc::new(rules)
}

#[test]
fn mined_outcomes_select_their_body_and_proof_columns() {
    use crate::node::policy1::transition::DecodePath;

    let data = fixture();
    let prior = ParameterTable::private_tiny();
    let prepared = &data["cases"]["prepared"];
    let drift = &data["cases"]["drift"];
    let (_, documents) = genesis(&data, &prior, &header(&data["first"], &prior));
    let active = header(&prepared["active"], &prior);
    let active_rules = installed_rules(&data, &prior, &documents, active.fields());
    let prior_rules = Arc::new(Rules::new(&prior).unwrap());
    for (branch, name, outcome) in [
        (prepared, "active", TransitionOutcome::Active),
        (drift, "failed", TransitionOutcome::Failed),
        (prepared, "rejected", TransitionOutcome::Rejected),
    ] {
        let row = &branch[name];
        let before = header(&branch["parent"], &prior);
        let activation = header(row, &prior);
        commitments(row, &activation);
        let hdr = activation.fields();
        let parent = before.fields();
        assert_eq!(hdr.parent, before.id());
        assert_eq!(hdr.height, parent.height + 1);
        assert_eq!(hdr.height, number(&branch["lock"]["activation"]));
        assert_eq!(hash(&row["work_key"]), hash(&branch["parent"]["work_key"]));

        let transition = Transition::decode_exact(&bytes(&row["transition"])).unwrap();
        let parent_state = State::decode_exact(&bytes(&branch["parent"]["state"])).unwrap();
        let closed = State::decode_exact(&bytes(&row["state"])).unwrap();
        assert_eq!(closed.upgrade, UpgradeState::genesis(hdr.rules).hash());
        assert_eq!(transition.outcome, outcome);
        assert_eq!(transition.model, parent.model);
        assert_eq!(transition.minimum, parent_state.minimum);
        assert_eq!(closed.minimum, parent_state.minimum);
        assert_eq!(hdr.model, parent.model);
        assert_eq!(hdr.last_target, parent.last_target);
        assert_eq!(hdr.improvements, parent.improvements);
        assert_eq!((hdr.gain, hdr.item_count, hdr.bond), (0, 0, 0));
        let active = outcome == TransitionOutcome::Active;
        let version = if active {
            BlockVersion::Active
        } else {
            BlockVersion::Prepared
        };
        assert_eq!(activation.version(), version);
        let rules = if active {
            Arc::clone(&active_rules)
        } else {
            Arc::clone(&prior_rules)
        };
        let path = DecodePath {
            active: ActiveRules {
                fork: hdr.fork,
                rules: hdr.rules,
                parameters: rules.order.clone(),
                pool: hdr.pool,
                guards: hdr.guards,
            },
            rules,
            migration: false,
        };
        let live = path
            .active
            .parameters
            .capacity()
            .wire_limits(Default::default(), []);
        let bounds = body::BodyBounds {
            live,
            landing: None,
            max_edits: 0,
            migration: false,
        };
        let raw = bytes(&row["body"]);
        path.check_body_bounds(&raw, &activation, live).unwrap();
        let body = path
            .read_body(&raw, &activation, &BTreeMap::new(), bounds)
            .unwrap();
        assert!(
            body.registrations.is_empty() && body.improvement.is_none() && body.items.is_empty()
        );
        path.confirm(Some(&transition), body.transition).unwrap();
        let tx_proof = bytes(&row["tx"]);
        assert_eq!(&tx_proof[..2], if active { &[3, 0] } else { &[2, 0] });
        assert_eq!(
            proof(row, &activation, &path.rules.table, &tx_proof).wire,
            body.txs[0].wire
        );

        match outcome {
            TransitionOutcome::Active => {
                assert_ne!(parent.rules, hdr.rules);
                assert_eq!(hdr.fork, parent.fork);
                let mut old = raw;
                old[0] = 6;
                let mut rebound = hdr.clone();
                rebound.body_id = h(HashContext::BlockBody, &old);
                rebound.part_root = merkle_root(&[&old]);
                let rebound = HeaderEnvelope::new(BlockVersion::Active, rebound);
                rebound.fields().verify_body_id(&old).unwrap();
                rebound.verify_work(&hash(&row["work_key"])).unwrap();
                assert!(matches!(
                    path.check_body_bounds(&old, &rebound, live),
                    Err(Failure::Encoding(Error::UnsupportedVersion {
                        expected: 7,
                        actual: 6
                    }))
                ));
            }
            TransitionOutcome::Failed => {
                let post = &branch["post"];
                let posting = header(post, &prior);
                let tx = bytes(&post["tx"]);
                let attempted = proposal(&proof(post, &posting, &prior, &tx));
                assert_eq!(transition.proposal, attempted.hash());
                let next: RuleSet = object(&data, 41, attempted.successor);
                let tightened: ParameterTable = object(&data, 32, next.parameters);
                assert_eq!(tightened.value(7, "BaseMax"), Some(1));
                assert_eq!(parent_state.base_rate, 2);
                assert_eq!((hdr.rules, hdr.fork), (parent.rules, parent.fork));
            }
            TransitionOutcome::Rejected => {
                assert_eq!(hdr.rules, parent.rules);
                let mut preimage = vec![1, 0];
                hdr.network.encode(&mut preimage);
                parent.fork.encode(&mut preimage);
                hdr.height.encode(&mut preimage);
                transition.proposal.encode(&mut preimage);
                0u32.encode(&mut preimage);
                let digest = h(HashContext::ForkId, &preimage);
                assert_eq!(hdr.fork.to_le_bytes(), digest[..4]);
                assert_ne!(hdr.fork, parent.fork);
            }
        }
    }

    let zero = &prepared["zero_scale"];
    let next = header(zero, &prior);
    commitments(zero, &next);
    assert_eq!(next.fields().parent, active.id());
    assert_eq!(next.version(), BlockVersion::Active);
    let raw = bytes(&zero["body"]);
    assert_eq!(raw, [7, 0, 0, 0, 0, 0, 0]);
    let fields = active.fields();
    let installed = ActiveRules {
        fork: fields.fork,
        rules: fields.rules,
        parameters: active_rules.order.clone(),
        pool: fields.pool,
        guards: fields.guards,
    };
    let path =
        DecodePath::select::<Fixture>(&next, &installed, &active_rules, None, fields.fork).unwrap();
    let live = installed
        .parameters
        .capacity()
        .wire_limits(Default::default(), []);
    let bounds = body::BodyBounds {
        live,
        landing: None,
        max_edits: 0,
        migration: false,
    };
    let empty = path
        .read_body(&raw, &next, &BTreeMap::new(), bounds)
        .unwrap();
    assert!(empty.txs.is_empty() && empty.items.is_empty() && empty.improvement.is_none());
    path.confirm(None, empty.transition).unwrap();
    assert_eq!(
        Plan::decode_exact(&bytes(&zero["plan"]), &launch_registry()).unwrap(),
        Plan::initial(&launch_registry())
    );

    let ancestry = bytes(&prepared["active"]["ancestry"]);
    let mut reader = Reader::new(&ancestry);
    assert_eq!(u16::decode(&mut reader).unwrap(), 7);
    let parent = header(&prepared["parent"], &prior);
    assert_eq!(Hash::decode(&mut reader).unwrap(), parent.fields().parent);
    assert_eq!(VarU64::decode(&mut reader).unwrap().0, 2);
    for expected in [parent, active] {
        assert_eq!(
            reader.take(expected.fields().encoded_len()).unwrap(),
            expected.encode_to_vec()
        );
    }
    assert_eq!(reader.remaining(), 0);
}

/// An ordinary active child with the checked policy-1 domains installed.
/// A prospective read anchors there and needs no scored landing.
fn prospective_child(dir: &Temp) -> (Node, Hash, Registry) {
    let data = fixture();
    let prior = ParameterTable::private_tiny();
    let (_, documents) = genesis(&data, &prior, &header(&data["first"], &prior));
    let active = header(&data["cases"]["prepared"]["active"], &prior);
    let next = active.fields();

    let mut node = dir.current_node();
    let origin = parent_id(&node);
    let child = advance(&mut node, origin, 2, 1);
    node.follow([]).unwrap();

    let entry = node.nodes.get_mut(&child).unwrap();
    assert!(!entry.block.as_ref().unwrap().scheduled_transition());
    let state = Arc::make_mut(&mut entry.state);
    state.rules = installed_rules(&data, &prior, &documents, next);
    let catalog = state.exams.active();
    let pins = nacre_exam::CatalogPins {
        pool: next.pool,
        ..catalog.pins()
    };
    let raw = object_bytes(&data, 30, next.pool);
    let suites = tiny_genesis::objects().get("Suites", &next.guards).unwrap();
    let registry = launch_registry();
    let policy = nacre_exam::Policy1::new(Arc::new(registry.clone()), Arc::default());
    let catalog = catalog
        .rebind_policy1(pins, &raw, suites.wire(), policy)
        .unwrap();
    state.exams = nacre_exam::ExamHistory::new(catalog);
    (node, child, registry)
}

/// Install the anchor's checked outcome clock, as replay leaves it through
/// the anchor height, with `plan` as its current Plan.
fn install_clock(node: &mut Node, anchor: Hash, registry: &Registry, plan: Plan) {
    use crate::node::policy1::close::{Measurement, OutcomeClock};

    let entry = node.nodes.get_mut(&anchor).unwrap();
    let height = entry.state.release.point.height;
    let state = Arc::make_mut(&mut entry.state);
    let measurement =
        Measurement::new(&state.rules.table, state.rules.documents.as_ref(), registry).unwrap();
    let difficulty = nacre_rules::outcome::Difficulty::new(plan, 0);
    state
        .upgrades
        .set_test_outcome(OutcomeClock::test_state(measurement, difficulty, height));
}

#[test]
fn prospective_plan_survives_an_ordinary_active_child() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, child, registry) = prospective_child(&dir);
    install_clock(&mut node, child, &registry, Plan::initial(&registry));

    let plan = node.read(Select::Head).unwrap().exam_plan(3, None).unwrap();
    assert_eq!(
        plan.state,
        crate::node::coordinator::read::ExamTrialState::Prospective
    );
    assert_eq!(plan.deadline.anchor, child);
    assert_eq!(plan.plan, Some(Plan::initial(&registry).encode_to_vec()));
    assert_eq!(plan.rows, 1544);
}

/// The exam/plan-view rows describe the same terms as exam/plan. Every family of the anchor's registry follows in
/// order with its enabled flag, generator version, class, weight, level,
/// factor and quota, then each scheduled band with its caps. Policy 0 has
/// the header alone.
#[test]
fn plan_rows_follow_the_terms_of_exam_plan() {
    use crate::node::policy1::exam_plan::{FAMILY_FIELDS, Metric, plan_rows};

    let _work = crate::work::test_work();
    let header = |anchor: i128, start: i128, scale: i128, rows: i128, families, enabled, next| {
        [
            ("plan/anchor", anchor, "height"),
            ("plan/start", start, "height"),
            ("plan/scale", scale, "scale"),
            ("plan/rows", rows, "rows"),
            ("plan/families", families, "families"),
            ("plan/enabled", enabled, "families"),
            ("plan/next_update", next, "height"),
        ]
        .map(|(name, value, unit)| Metric {
            name: name.into(),
            value,
            unit,
        })
    };
    {
        let dir = Temp::new();
        let prepared = dir.current_node();
        let genesis = prepared.read(Select::Head).unwrap();
        assert!(!genesis.exam_plan(1, None).unwrap().enabled);
        assert_eq!(
            genesis.exam_plan_rows(1).unwrap(),
            header(0, 1, 0, 1544, 0, 0, -1)
        );
        assert!(matches!(genesis.exam_plan_rows(0), Err(Failure::NotFound)));
        assert!(matches!(genesis.exam_plan_rows(2), Err(Failure::NotFound)));
    }

    let dir = Temp::new();
    let (mut node, child, registry) = prospective_child(&dir);
    // Without checked terms for the anchor the view is unverified, as the plan.
    assert!(matches!(
        node.read(Select::Head).unwrap().exam_plan_rows(3),
        Err(Failure::Unverified)
    ));
    let mut levels = vec![0; registry.families().len()];
    levels[0] = 3;
    levels[5] = 1;
    let raised = Plan::new(&registry, 2, levels).unwrap();
    let schedule = raised.schedule(&registry).unwrap();
    install_clock(&mut node, child, &registry, raised.clone());
    let pin = node.read(Select::Head).unwrap();
    let plan = pin.exam_plan(3, None).unwrap();
    let rows = pin.exam_plan_rows(3).unwrap();
    assert_eq!(rows, plan_rows(Some((&registry, &raised, &schedule)), 3));
    let bands: usize = plan.families.iter().map(|family| family.bands.len()).sum();
    assert_eq!(
        rows.len(),
        7 + FAMILY_FIELDS.len() * plan.families.len() + 5 * bands
    );
    assert_eq!(
        rows[..7],
        header(
            2,
            3,
            2,
            i128::from(plan.rows),
            registry.families().len() as i128,
            registry.enabled_count() as i128,
            168,
        )
    );
    // Registry order, disabled entries included, each family before its bands.
    let mut next = rows[7..].iter();
    let mut take = |name: String, unit: &str| {
        let row = next.next().unwrap();
        assert_eq!((row.name.as_str(), row.unit), (name.as_str(), unit));
        row.value
    };
    for family in &plan.families {
        let prefix = format!("family/{}", family.family.id);
        let factor = nacre_rules::outcome::FACTORS[usize::from(family.level)];
        let quota = family
            .bands
            .iter()
            .map(|band| i128::from(band.quota()))
            .sum();
        let fields = [
            ("enabled", "flag", i128::from(family.family.enabled)),
            ("generator", "version", family.family.generator.into()),
            (
                "class",
                "class",
                i128::from(family.family.class == nacre_rules::outcome::FamilyClass::Retrieval),
            ),
            ("weight_numerator", "weight", family.weight.0.into()),
            ("weight_denominator", "weight", family.weight.1.into()),
            ("level", "level", family.level.into()),
            ("factor", "factor", factor.into()),
            ("rows", "rows", quota),
            ("quota", "jobs", quota),
            (
                "input_ids",
                "ids",
                family.family.class.input_ids(factor) as i128,
            ),
            ("generation_ids", "ids", i128::from(128 * factor)),
        ];
        for (name, unit, value) in fields {
            assert_eq!(
                take(format!("{prefix}/{name}"), unit),
                value,
                "{prefix}/{name}"
            );
        }
        for band in &family.bands {
            let prefix = format!("{prefix}/e{}", band.level());
            for (name, unit, value) in [
                ("factor", "factor", i128::from(band.factor())),
                ("quota", "jobs", band.quota().into()),
                ("first", "position", band.first().into()),
                ("input_ids", "ids", band.input_ids() as i128),
                ("generation_ids", "ids", band.output_ids() as i128),
            ] {
                assert_eq!(
                    take(format!("{prefix}/{name}"), unit),
                    value,
                    "{prefix}/{name}"
                );
            }
        }
    }
    assert!(next.next().is_none());
    // Two raised families have scheduled bands. The launch registry enables
    // every family. The plan view tests also check that the row builder
    // includes disabled entries.
    assert!(bands >= 2);
}

/// The prospective read takes the
/// anchor's current checked Plan from its outcome clock, including an
/// update at the anchor height. It never falls back to the initial Plan or
/// re-derives one from an older frozen window. An active anchor without
/// checked terms cannot be verified.
#[test]
fn prospective_plan_reads_the_anchor_outcome_clock() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, child, registry) = prospective_child(&dir);
    assert!(matches!(
        node.read(Select::Head).unwrap().exam_plan(3, None),
        Err(Failure::Unverified)
    ));

    let raised = Plan::new(&registry, 2, vec![1; registry.families().len()]).unwrap();
    let schedule = raised.schedule(&registry).unwrap();
    assert_ne!(schedule.rows(), 1544);
    install_clock(&mut node, child, &registry, raised.clone());
    let plan = node.read(Select::Head).unwrap().exam_plan(3, None).unwrap();
    assert_eq!(plan.deadline.anchor, child);
    assert_eq!(plan.plan, Some(raised.encode_to_vec()));
    assert_eq!((plan.scale, plan.rows), (2, schedule.rows()));
    assert!(plan.families.iter().all(|family| family.level == 1));

    // A clock for another registry than the anchor's catalog carries no
    // checked terms for it.
    let mut fewer = registry.families().to_vec();
    fewer[3].enabled = false;
    let fewer = Registry::new(fewer).unwrap();
    install_clock(&mut node, child, &fewer, Plan::initial(&fewer));
    assert!(matches!(
        node.read(Select::Head).unwrap().exam_plan(3, None),
        Err(Failure::Unverified)
    ));
}
