use super::super::*;
use crate::{BlockVersion, HeaderEnvelope};
use nacre_codec::{BoundedString, SortedSet, merkle_root};
use nacre_ledger::{AccountSigningContext, ProposalClose, ScoreTemplate};
use nacre_rules::{
    ARTIFACTS, DEFINITION_FILES, GenesisBundle, GenesisDocuments, PoolCommitments, Proposal,
    ProposalKind, ProposalStatus, RuleSet, ScorerBundle, TransitionOutcome,
    outcome::{ExamBridge, Registry},
};

#[test]
fn each_migration_work_ceiling_is_inclusive() {
    use crate::node::policy1::transition::MigrationPreflight;
    use nacre_rules::capacity::POSITION_COST;

    let charge = nacre_store::Charge {
        destinations: 4095,
        bytes: 4095 * 262_144 * 2,
        ..Default::default()
    };
    let positions = 4095 * POSITION_COST;
    let limit = 300_000_000_000_000;
    for (one_unit, forward_room, expected) in [
        (limit, limit + 1, "one-unit migration work"),
        (limit + 1, limit, "forward capacity"),
    ] {
        let preflight = MigrationPreflight {
            charge,
            one_unit,
            forward_room,
        };
        for work in [limit - 1, limit] {
            assert_eq!(preflight.check_pair(work - positions).unwrap(), work);
        }
        assert!(matches!(
            preflight.check_pair(limit + 1 - positions),
            Err(Failure::Invalid(reason)) if reason == expected
        ));
    }
}

fn activated_table(prior: &ParameterTable) -> ParameterTable {
    ParameterTable::new(
        prior
            .rows()
            .iter()
            .cloned()
            .map(|mut row| {
                match (row.file, row.name.as_str()) {
                    (5, "OutcomeEnabled") => row.value = 1,
                    (6, "Version") => (row.low, row.value, row.high) = (7, 7, 7),
                    _ => {}
                }
                row
            })
            .collect(),
    )
    .unwrap()
}

/// The fixture's isolated test network: number 4, fork zero. The reference decodes version 7 only on such a network.
pub(super) fn isolated() -> Net {
    Net::new(4, 0).unwrap()
}

pub(super) fn bridge_fixture(
    dir: &Temp,
) -> (
    Coordinator<impl CatalogSource + Clone, Fixture>,
    Proposal,
    Hash,
) {
    use crate::node::policy1::bridge::Approval;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let prior = ParameterTable::private_tiny();
    let active = activated_table(&prior);
    let origin = tiny_genesis::genesis(&prior);
    let data = tiny_genesis::objects();
    let pool = data.get("Pool", &origin.rules.pool).unwrap().wire();
    let suites = data.get("Suites", &origin.rules.guards).unwrap().wire();
    let mut families = Registry::launch().families().to_vec();
    families[0].enabled = true;
    families[3].enabled = true;
    let registry = Registry::new(families).unwrap();
    let mut pool3 = pool.to_vec();
    pool3[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    pool3.extend(registry.encode_extension().unwrap());
    let pool_key = ObjectKey::from_wire(nacre_exam::ObjectKind::Pool, &pool3);
    let evidence_raw = b"Isolated outcome evidence.";
    let spec_raw = b"Isolated successor definition and sourcing.";
    let evidence = h(HashContext::UpgradeSpec, evidence_raw);
    let spec = h(HashContext::UpgradeSpec, spec_raw);
    let mut definitions = DEFINITION_FILES.map(|name| std::fs::read(root.join(name)).unwrap());
    for id in [
        origin.rules.pool,
        pool_key.id,
        evidence,
        spec,
        prior.hash(),
        active.hash(),
    ] {
        definitions[10].push(b'\n');
        definitions[10].extend(id.iter().flat_map(|b| format!("{b:02x}").into_bytes()));
    }
    let decisions = std::fs::read(root.join("README.md")).unwrap();
    let documents =
        GenesisDocuments::from_raw(&decisions, definitions.each_ref().map(Vec::as_slice)).unwrap();
    let bundle = GenesisBundle::build(
        nacre_codec::Network::from_id(isolated().network_id()).unwrap(),
        origin.genesis.time_ms,
        nacre_model::Profile::NacreTiny,
        &documents,
        &prior,
        PoolCommitments::from_raw(pool, suites).unwrap(),
    )
    .unwrap();
    let source = move |key, max| {
        if key == pool_key {
            Ok((pool3.len() <= max).then(|| pool3.clone()))
        } else {
            Source.fetch(key, max)
        }
    };
    let mut node = fund_amount(
        Coordinator::fixture(&dir.0, &bundle.genesis, &prior, source, vec![]).unwrap(),
        50_000_000_000,
    );
    let local =
        PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer"));
    for pin in ARTIFACTS {
        std::fs::copy(local.join(pin.name), dir.0.join("upgrades").join(pin.name)).unwrap();
    }

    let base = bundle.rules;
    let bridge = ExamBridge {
        prior: base.hash(),
        pool: pool_key.id,
        evidence,
    };
    let successor = RuleSet {
        predecessor: base.hash(),
        parameters: active.hash(),
        pool: pool_key.id,
        spec_hash: spec,
        bridge: Some(bridge.hash()),
        ..base.clone()
    };
    for (kind, id, raw) in [
        (41, base.hash(), base.encode_to_vec()),
        (41, successor.hash(), successor.encode_to_vec()),
        (42, base.formats, documents.formats().encode_to_vec()),
        (32, active.hash(), active.encode_to_vec()),
        (43, spec, spec_raw.to_vec()),
        (43, evidence, evidence_raw.to_vec()),
        (73, bridge.hash(), bridge.encode_to_vec()),
    ] {
        node.stage_upgrade_object(kind, id, &raw).unwrap();
    }
    for (entry, raw) in documents.formats().catalog().iter().zip(&definitions) {
        node.stage_upgrade_object(44, entry.definition, raw)
            .unwrap();
    }
    for (kind, name, id) in [
        (33, "RewardTable", base.reward_table),
        (34, "Tokenizer", base.tokenizer),
        (36, "Scorer", base.scorer),
        (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
        (
            38,
            "InverseRoot",
            ScorerBundle::pinned().unwrap().inverse_root_id(),
        ),
    ] {
        node.stage_upgrade_object(kind, id, data.get(name, &id).unwrap().wire())
            .unwrap();
    }
    let id = parent_id(&node);
    let state = Arc::make_mut(&mut node.nodes.get_mut(&id).unwrap().state);
    assert_eq!(state.rules.terms.block_version(), 6);
    let guard = state.exams.active().entry(24, 0).unwrap().entry.family;
    state.upgrades.set_test_exam_approval(
        base.formats,
        Approval {
            prior_pool: base.pool,
            pool: pool_key.id,
            spec,
            evidence,
            prior_parameters: prior.hash(),
            parameters: active.hash(),
            registry,
        },
        [guard].into(),
    );
    node.published.tip = Arc::clone(&node.nodes[&id].state);
    let mut roots = vec![
        successor.hash(),
        successor.pool,
        successor.guards,
        successor.formats,
        successor.parameters,
        successor.scorer,
        successor.tokenizer,
        successor.reward_table,
        spec,
        bridge.hash(),
    ];
    roots.sort_unstable();
    let proposal = Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new("activate isolated outcome rules".into()).unwrap(),
        spec,
        base: base.hash(),
        successor: successor.hash(),
        artifact: None,
        roots: SortedSet::new(roots).unwrap(),
        bit: 0,
        start: 4033,
        timeout: 6049,
        activation_delay: 1,
    };
    (node, proposal, evidence)
}

pub(super) fn active_transfer(
    parent: &Snapshot<Fixture>,
    rules: &Rules,
    net: Net,
    height: u64,
) -> Vec<u8> {
    let nonce = parent
        .ledger
        .ledger()
        .account(SENDER)
        .unwrap()
        .unwrap()
        .lanes[0];
    let mut core = vec![2, 0];
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    SENDER.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    parent.ledger.state().base_rate.encode(&mut core);
    0u128.encode(&mut core);
    1_500_000u64.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1, 0]);
    [44u8; 32].encode(&mut core);
    [0u8; 32].encode(&mut core);
    200_000u128.encode(&mut core);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let context = AccountSigningContext::from_transaction_core(
        net,
        purpose,
        purpose.signer_role(),
        SENDER,
        &core,
        rules.terms.authority_policy(),
    )
    .unwrap();
    let mut wire = vec![2, 0];
    wire.extend(core);
    Proof::new(vec![key().sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    wire
}

pub(crate) fn recalculate_body(
    input: &mut BlockInput,
    order: &BlockHistory,
    version: BlockVersion,
) {
    let mut header = HeaderEnvelope::decode_bounded(&input.header, &order.active().parameters)
        .unwrap()
        .fields()
        .clone();
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    header.part_root = merkle_root(&[&input.body]);
    let key = order.next_work_key().unwrap();
    header.nonce = 0;
    loop {
        match header.verify_work_for(version, &key) {
            Ok(()) => break,
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("fixture work: {error}"),
        }
    }
    input.header = HeaderEnvelope::new(version, header).encode_to_vec();
}

#[test]
fn a_supported_bridge_replays_v7_transactions_and_cancels_the_old_starts() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    activated(&dir);
}

/// The staged policy-1 activation at height 5 on the bridge fixture, after
/// it passes the replay checks. The caller holds the test work guard. Returns
/// the node and the active block.
pub(crate) fn activated(dir: &Temp) -> (Coordinator<impl CatalogSource + Clone, Fixture>, Hash) {
    let (node, active, _) = activated_with(dir, None);
    (node, active)
}

/// The two signed inputs of the activation fixture. Signing is randomized,
/// so a fresh store replays the recorded bytes of an earlier run.
#[derive(Clone)]
pub(super) struct Recorded {
    posting: BlockInput,
    activation: BlockInput,
}

pub(super) fn activated_with(
    dir: &Temp,
    recorded: Option<&Recorded>,
) -> (
    Coordinator<impl CatalogSource + Clone, Fixture>,
    Hash,
    Recorded,
) {
    use crate::node::replay::{TemplateFields, preview_template};

    let (mut node, proposal, evidence) = bridge_fixture(dir);
    let id = proposal.hash();
    let mut action = vec![50];
    proposal.encode(&mut action);
    let prior_id = parent_id(&node);
    let input = recorded.map_or_else(
        || ordinary(&node, prior_id, 1, &[signed_at(isolated(), 2, 0, &action)]).unwrap(),
        |recorded| recorded.posting.clone(),
    );
    let posting = input.clone();
    let posted = node.stage(input).unwrap();
    let parent = &node.nodes[&posted].state;
    assert_eq!(parent.receipts[0].outcome, Outcome::Success);
    let mut locked = parent.upgrades.clone();
    locked.starts(proposal.start);
    let closing = locked
        .finish(
            proposal.timeout - 1,
            [(1 << proposal.bit, 100)],
            parent.ledger.ledger(),
        )
        .unwrap();
    let row = &locked.live[&proposal.bit].row;
    assert_eq!(row.status, ProposalStatus::LockedIn);
    assert_eq!(row.lock, Some(proposal.timeout));
    assert_eq!(
        row.activation,
        Some(proposal.timeout + nacre_rules::UPGRADE_WINDOW)
    );
    assert!(row.refunded);
    assert!(matches!(
        closing.as_slice(),
        [ProposalClose::Schedule { id: refund_id, refund: true }] if *refund_id == id
    ));

    // Pay the refund and inject the checked lock at a compact local boundary.
    // The full-window historical governance test exercises vote and lock timing.
    let order = &node.cursors[&posted];
    let producer = [1; 32];
    let mut refund = parent
        .ledger
        .begin_height(
            &parent.rules.terms,
            BlockContext {
                net: isolated(),
                genesis: order.genesis_id(),
                parent: posted,
                pool: order.active().pool,
                kind: BlockKind::Ordinary(attempt(isolated(), order.opening().unwrap().0)),
            },
        )
        .unwrap();
    refund.defer_proposal_closing(closing);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
        upgrade: parent.upgrades.commitment(proposal.base).unwrap(),
        producer,
    };
    let input = ordinary(&node, posted, 1, &[]).unwrap();
    let mut score =
        ScoreTemplate::decode_exact(&input.header[..crate::HEADER_PREFIX_BYTES]).unwrap();
    score.state = refund.preview_state(close).unwrap().hash();
    let refunded = refund.close(close, &score, None, 0).unwrap().settled;
    let scheduled = node.stage(input).unwrap();
    Arc::make_mut(&mut node.nodes.get_mut(&scheduled).unwrap().state).ledger = refunded;
    let pre_activation = advance(&mut node, scheduled, 4, 1);
    let mut parent = (*node.nodes[&pre_activation].state).clone();
    parent.upgrades = locked;
    let lock = &mut parent.upgrades.live.get_mut(&proposal.bit).unwrap().row;
    (lock.lock, lock.activation) = (Some(4), Some(5));
    assert_eq!(
        parent
            .ledger
            .ledger()
            .proposal(id)
            .unwrap()
            .unwrap()
            .principal,
        0
    );
    assert!(!parent.windows.is_empty());
    let order = &node.cursors[&pre_activation];
    let mut source = node.source.clone();
    let prepare = |source: &mut _| {
        node.env
            .prepare_activation(order, &parent, isolated(), source)
    };
    let prepared = prepare(&mut source).unwrap().unwrap();
    let transition = prepared.success().unwrap();
    assert_eq!(transition.outcome, TransitionOutcome::Active);
    let successor = prepared.successor.unwrap();
    let mut active = order.active().clone();
    active.rules = successor.definition.hash();
    active.pool = successor.definition.pool;
    active.parameters = successor.rules.order.clone();
    let mut journal = parent
        .ledger
        .begin_staggered_height_with_upgrades(
            &successor.rules.terms,
            BlockContext {
                net: isolated(),
                genesis: order.genesis_id(),
                parent: pre_activation,
                pool: active.pool,
                kind: BlockKind::Activation { migration: false },
            },
            None,
            Some(id),
            parent.upgrades.retiring(),
        )
        .unwrap();
    let wire = active_transfer(&parent, &successor.rules, isolated(), 5);
    let tx = SignedTx::read(
        &mut Reader::new(&wire),
        successor.rules.terms.authority_policy(),
    )
    .unwrap();
    journal
        .include_transaction(&tx.request(isolated(), parent.ledger.state().base_rate))
        .unwrap();
    journal.execute_actions().unwrap();
    assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
    let mut book = parent.upgrades.clone();
    book.starts(5);
    book.activate(parent.upgrades.due(5).unwrap(), 5, 0);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: transition.model,
        minimum: transition.minimum,
        upgrade: book.commitment(active.rules).unwrap(),
        producer,
    };
    let mut input = BlockInput::default();
    input.body.extend([7, 0, 0, 1]);
    input.body.extend(wire);
    Some(transition.hash()).encode(&mut input.body);
    input.body.extend([0, 0]);
    input.header = preview_template(
        order,
        &journal,
        close,
        TemplateFields {
            active: &active,
            time_ms: order.median_at(order.height()).unwrap() + 1,
            parameters: active.parameters.hash(),
            items: None,
            improving: false,
            parent_improvements: parent.ledger.improvements(),
            body: &input.body,
            package_bytes: input.body.len() as u64,
            part_root: merkle_root(&[&input.body]),
            bond: 0,
            grant: None,
        },
    )
    .unwrap()
    .encode_to_vec();
    input.header.extend([0; 17]); // No score authority and initial nonce.
    recalculate_body(&mut input, order, BlockVersion::Active);
    if let Some(recorded) = recorded {
        input = recorded.activation.clone();
    }
    let recorded = Recorded {
        posting,
        activation: input.clone(),
    };
    let run = |input: &BlockInput| {
        node.env.replay(
            &node.service_branch(order),
            &parent,
            input,
            &mut node.source.clone(),
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
    };
    let mut wrong = BlockInput {
        header: input.header.clone(),
        body: input.body.clone(),
        payloads: BTreeMap::new(),
    };
    wrong.body[0] = 6;
    assert!(matches!(run(&wrong), Err(Failure::Pending)));
    recalculate_body(&mut wrong, order, BlockVersion::Active);
    assert!(matches!(
        run(&wrong),
        Err(Failure::Encoding(Error::UnsupportedVersion {
            expected: 7,
            actual: 6
        }))
    ));
    wrong.body[0] = 7;
    recalculate_body(&mut wrong, order, BlockVersion::Prepared);
    assert!(matches!(
        run(&wrong),
        Err(Failure::Encoding(Error::UnsupportedVersion {
            expected: 7,
            actual: 6
        }))
    ));

    let evidence_name: String = evidence.iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.0.join("upgrades").join(format!("43-{evidence_name}"));
    let saved = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(run(&input), Err(Failure::Pending)));
    let mut split_preimage = vec![1, 0];
    order.network().encode(&mut split_preimage);
    0u32.encode(&mut split_preimage);
    5u64.encode(&mut split_preimage);
    id.encode(&mut split_preimage);
    0u32.encode(&mut split_preimage);
    let digest = h(HashContext::ForkId, &split_preimage);
    let split = crate::Rejection {
        activation: 5,
        parent: pre_activation,
        proposal: id,
        artifact: None,
        digest,
    };
    let mut rejecting = order.clone();
    rejecting.splits = [split].into();
    let (domain, rejection) = node.env.domain(&rejecting, &parent).unwrap();
    assert_ne!(domain, isolated());
    let rejected = node
        .env
        .prepare_activation(&rejecting, &parent, domain, &mut source)
        .unwrap()
        .unwrap();
    assert_eq!(rejected.prior.outcome, TransitionOutcome::Rejected);
    assert_eq!(rejection, Some(rejected.prior.hash()));
    assert_eq!(rejected.prior.rules, proposal.base);
    assert!(rejected.successor.is_none() && rejected.comparison.is_none());

    node.stage_upgrade_object(43, evidence, &saved).unwrap();
    let checked = run(&input).unwrap();
    assert_eq!(checked.block.version(), BlockVersion::Active);
    assert_eq!(checked.state.rules.terms.block_version(), 7);
    assert_eq!(checked.state.receipts[0].outcome, Outcome::Success);
    assert_eq!(
        checked.state.ledger.ledger().spendable([44; 32]).unwrap(),
        200_000
    );
    assert_eq!(
        checked.state.capacity.exponents(),
        parent.capacity.exponents()
    );
    assert_eq!(
        checked.state.ledger.improvements(),
        parent.ledger.improvements()
    );
    assert!(checked.state.windows.is_empty() && checked.state.trial_exams.is_empty());
    assert!(checked.state.upgrades.live.is_empty());
    assert!(!parent.windows.is_empty() && parent.upgrades.due(5).is_some());
    let active_id = checked.block.id();
    let mut order = order.clone();
    order.push_checked(checked.block).unwrap();
    assert_eq!(order.opening().unwrap().0.heights.j, 0);
    node.nodes.get_mut(&pre_activation).unwrap().state = Arc::new(parent);
    assert_eq!(node.stage(input).unwrap(), active_id);
    (node, active_id, recorded)
}
