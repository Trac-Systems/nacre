use super::*;
use crate::node::ActivityOutcome;
use nacre_codec::{BoundedString, ListProof, SortedSet, merkle_root};
use nacre_rules::{
    DEFINITION_PATHS, GenesisDocuments, Migration, PROPOSAL_PRINCIPAL, Proposal, ProposalKind,
    RuleSet, Transition, TransitionOutcome,
};

#[test]
fn invalid_proposal_dependencies_precede_missing_objects() {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let node = dir.current_node();
    let prior = node.tip();
    let base = bundle.genesis.rules;
    node.stage_upgrade_object(41, base, &bundle.rules.encode_to_vec())
        .unwrap();
    let mut next = bundle.rules;
    next.predecessor = base;
    next.spec_hash = h(HashContext::UpgradeSpec, b"unavailable document");
    let check = |next: &RuleSet| {
        let successor = next.hash();
        let mut roots = vec![
            successor,
            next.spec_hash,
            next.formats,
            next.parameters,
            next.tokenizer,
            next.scorer,
            next.pool,
            next.guards,
            next.reward_table,
        ];
        roots.sort();
        let proposal = Proposal {
            kind: ProposalKind::Rules,
            title: BoundedString::new(String::new()).unwrap(),
            spec: next.spec_hash,
            base,
            successor,
            artifact: None,
            roots: SortedSet::new(roots).unwrap(),
            bit: 1,
            start: 4033,
            timeout: 6049,
            activation_delay: 1,
        };
        node.stage_upgrade_object(41, successor, &next.encode_to_vec())
            .unwrap();
        node.env.stage_proposal(
            &prior,
            &proposal,
            &mut Source,
            &mut upgrade::Attempted::new(&prior.rules.order),
        )
    };
    let bad_pool = RuleSet {
        guards: [0x67; 32],
        ..next.clone()
    };
    assert!(matches!(
        check(&bad_pool),
        Err(Failure::Invalid("pool suites"))
    ));

    let empty_table = [1, 0, 0];
    next.parameters = h(HashContext::Parameters, &empty_table);
    node.stage_upgrade_object(32, next.parameters, &empty_table)
        .unwrap();
    assert!(matches!(
        check(&next),
        Err(Failure::Encoding(Error::InvalidValue(
            "parameter row count"
        )))
    ));

    next.parameters = prior.rules.table.hash();
    for (kind, name, id) in [
        (33, "RewardTable", next.reward_table),
        (34, "Tokenizer", next.tokenizer),
        (36, "Scorer", next.scorer),
    ] {
        node.stage_upgrade_object(
            kind,
            id,
            tiny_genesis::objects().get(name, &id).unwrap().wire(),
        )
        .unwrap();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let decisions = std::fs::read(root.join("README.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| std::fs::read(root.join(name)).unwrap());
    let docs =
        GenesisDocuments::from_raw(&decisions, definitions.each_ref().map(Vec::as_slice)).unwrap();
    node.stage_upgrade_object(42, next.formats, &docs.formats().encode_to_vec())
        .unwrap();
    let oversized = vec![b'x'; 1_048_577];
    next.spec_hash = h(HashContext::UpgradeSpec, &oversized);
    assert!(matches!(check(&next), Err(Failure::Pending)));
    node.stage_upgrade_object(43, next.spec_hash, &oversized)
        .unwrap();
    let result = check(&next);
    assert!(
        matches!(result, Err(Failure::Invalid("staged object length"))),
        "{:?}",
        result.err()
    );
}

pub(super) fn stage_predecessor<S: CatalogSource>(
    node: &Coordinator<S, Fixture>,
    bundle: &nacre_rules::GenesisBundle,
    path: &Path,
    local: &Path,
) {
    for pin in nacre_rules::ARTIFACTS {
        std::fs::copy(local.join(pin.name), path.join("upgrades").join(pin.name)).unwrap();
    }
    node.stage_upgrade_object(41, bundle.genesis.rules, &bundle.rules.encode_to_vec())
        .unwrap();
    let next = &bundle.rules;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let decisions = std::fs::read(root.join("README.md")).unwrap();
    let definitions = DEFINITION_PATHS.map(|name| std::fs::read(root.join(name)).unwrap());
    let docs =
        GenesisDocuments::from_raw(&decisions, definitions.each_ref().map(Vec::as_slice)).unwrap();
    let format = docs.formats().encode_to_vec();
    for (entry, raw) in docs.formats().catalog().iter().zip(&definitions) {
        node.stage_upgrade_object(44, entry.definition, raw)
            .unwrap();
    }
    node.stage_upgrade_object(42, next.formats, &format)
        .unwrap();
    let scorer = nacre_rules::ScorerBundle::pinned().unwrap();
    for (kind, name, id) in [
        (33, "RewardTable", next.reward_table),
        (34, "Tokenizer", next.tokenizer),
        (36, "Scorer", next.scorer),
        (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
        (38, "InverseRoot", scorer.inverse_root_id()),
    ] {
        node.stage_upgrade_object(
            kind,
            id,
            tiny_genesis::objects().get(name, &id).unwrap().wire(),
        )
        .unwrap();
    }
}

pub(super) fn proposal_action(proposal: &Proposal) -> Vec<u8> {
    let mut action = vec![50];
    proposal.encode(&mut action);
    action
}

fn rules_proposal<S: CatalogSource>(
    node: &Coordinator<S, Fixture>,
    predecessor: &RuleSet,
    next: &RuleSet,
    title: &str,
    bit: u8,
    start: u64,
    timeout: u64,
) -> Proposal {
    let mut next = next.clone();
    next.predecessor = predecessor.hash();
    next.spec_hash = h(HashContext::UpgradeSpec, title.as_bytes());
    let successor = next.hash();
    let mut roots = vec![
        successor,
        next.spec_hash,
        next.formats,
        next.parameters,
        next.tokenizer,
        next.scorer,
        next.pool,
        next.guards,
        next.reward_table,
    ];
    roots.sort_unstable();
    roots.dedup();
    node.stage_upgrade_object(41, successor, &next.encode_to_vec())
        .unwrap();
    node.stage_upgrade_object(43, next.spec_hash, title.as_bytes())
        .unwrap();
    Proposal {
        kind: ProposalKind::Rules,
        title: BoundedString::new(title.into()).unwrap(),
        spec: next.spec_hash,
        base: next.predecessor,
        successor,
        artifact: None,
        roots: SortedSet::new(roots).unwrap(),
        bit,
        start,
        timeout,
        activation_delay: 1,
    }
}

#[test]
fn upgrade_producer_reopens_checked_rule_documents() {
    use nacre_rules::ProposalStatus;

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        std::path::PathBuf::from,
    );
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let next_table = table
        .with_values(&[
            (7, "CommitBase", table.value(7, "CommitBase").unwrap() + 1),
            (7, "BaseMax", 1),
        ])
        .unwrap();
    let signed_post = OnceLock::new();
    let boundary = |dir: &Temp| {
        let mut node = fund_amount(dir.current_node(), 50_000_000_000);
        stage_predecessor(&node, &bundle, &dir.0, &tokenizer);
        let next_def = RuleSet {
            parameters: next_table.hash(),
            ..bundle.rules.clone()
        };
        node.stage_upgrade_object(32, next_table.hash(), &next_table.encode_to_vec())
            .unwrap();
        let proposal = rules_proposal(
            &node,
            &bundle.rules,
            &next_def,
            "Change CommitBase",
            0,
            4033,
            8065,
        );
        let post = signed_post.get_or_init(|| {
            let pin = node.read(Select::Head).unwrap();
            let time = pin.order.median_at(0).unwrap() + 1_200_000;
            let tx = signed_at(net(), 2, 0, &proposal_action(&proposal));
            let template = node
                .prepare_transaction_block(pin.snapshot(), [1; 32], time, [], [&tx[..]])
                .unwrap();
            assert_eq!(template.transactions.receipts[0].outcome, Outcome::Success);
            super::founding_network::mine(template.input, &template.work_key)
        });
        let id = node.stage(post.clone()).unwrap();
        node.follow([]).unwrap();
        let parent = node.tip();
        assert_eq!(parent.receipts[0].outcome, Outcome::Success);
        let order = &node.cursors[&id];
        let context = |anchor: &BlockHistory| BlockContext {
            net: net(),
            genesis: bundle.genesis.hash(),
            parent: anchor.tip_id(),
            pool: bundle.genesis.pool,
            kind: BlockKind::Ordinary(attempt(net(), anchor.opening().unwrap().0)),
        };
        let mut refund = parent
            .ledger
            .begin_height(&parent.rules.terms, context(order))
            .unwrap();
        refund.defer_proposal_closing([nacre_ledger::ProposalClose::Schedule {
            id: proposal.hash(),
            refund: true,
        }]);
        let close = HeightClose {
            accepted: &[],
            gain: 0,
            model: parent.release.point.model,
            minimum: parent.ledger.state().minimum,
            upgrade: parent.upgrades.commitment(bundle.rules.hash()).unwrap(),
            producer: [1; 32],
        };
        let input = ordinary(&node, id, 1, &[]).unwrap();
        let mut header =
            nacre_ledger::ScoreTemplate::decode_exact(&input.header[..crate::HEADER_PREFIX_BYTES])
                .unwrap();
        header.state = refund.preview_state(close).unwrap().hash();
        let refunded = refund.close(close, &header, None, 0).unwrap().settled;
        let scheduled = node.stage(input).unwrap();
        Arc::make_mut(&mut node.nodes.get_mut(&scheduled).unwrap().state).ledger = refunded;
        let id = advance(&mut node, scheduled, 4, 1);
        node.follow([]).unwrap();

        // Install the paid lock at the fixture boundary to exercise activation and replay.
        let mut parent = node.tip().as_ref().clone();
        let row = &mut parent.upgrades.live.get_mut(&0).unwrap().row;
        row.status = ProposalStatus::LockedIn;
        row.refunded = true;
        row.lock = Some(3);
        row.activation = Some(5);
        let parent = Arc::new(parent);
        node.nodes.get_mut(&id).unwrap().state = parent.clone();
        node.published.tip = parent;
        node
    };
    let mut node = boundary(&dir);
    let prior = node.tip();
    let id = prior.release.block_id;
    assert!(
        node.read(Select::Head)
            .unwrap()
            .upgraded_rule_documents()
            .is_none()
    );
    let produce = |node: &Node| {
        let pin = node.read(Select::Head).unwrap();
        let time = pin.order.median_at(0).unwrap() + 3_000_000;
        let (input, _, key) = node
            .prepare_empty_block(pin.snapshot(), SENDER, time)
            .unwrap();
        super::founding_network::mine(input, &key)
    };
    let input = produce(&node);
    let applied = node.stage(input.clone()).unwrap();
    node.follow([]).unwrap();

    // Exercise both retained-rules outcomes on the same scheduled fixture.
    for expected in [TransitionOutcome::Failed, TransitionOutcome::Rejected] {
        let path = Temp::new();
        let mut alternate = boundary(&path);
        let prior = alternate.tip();
        let live = prior.upgrades.due(5).unwrap();
        let pid = live.row.id;
        let base = alternate.published_order.active().rules;
        let mut fork = net().fork_id();
        if expected == TransitionOutcome::Rejected {
            let mut raw = 1u16.encode_to_vec();
            net().network_id().encode(&mut raw);
            fork.encode(&mut raw);
            5u64.encode(&mut raw);
            pid.encode(&mut raw);
            0u32.encode(&mut raw);
            let digest = h(HashContext::ForkId, &raw);
            fork = u32::from_le_bytes(digest[..4].try_into().unwrap());
            let mut origin = alternate.published_order.clone();
            origin.truncate(0).unwrap();
            let selected = origin
                .with_rejections(vec![Rejection {
                    activation: 5,
                    parent: prior.release.block_id,
                    proposal: pid,
                    digest,
                    artifact: None,
                }])
                .unwrap();
            alternate.split_id = selected.split_id();
            alternate.published_order.splits = selected.splits.clone();
            alternate
                .cursors
                .get_mut(&prior.release.block_id)
                .unwrap()
                .splits = selected.splits;
        } else {
            // A checked parent rate above the successor's ceiling is drift.
            let mut changed = prior.as_ref().clone();
            let mut state = changed.ledger.state().clone();
            state.base_rate = 2;
            changed.ledger = SettledLedger::from_state(
                changed.ledger.height(),
                changed.ledger.improvements(),
                state,
                changed.ledger.ledger().clone(),
            )
            .unwrap();
            let changed = Arc::new(changed);
            alternate
                .nodes
                .get_mut(&prior.release.block_id)
                .unwrap()
                .state = changed.clone();
            alternate.published.tip = changed;
        }
        let block = produce(&alternate);
        let header = HeaderEnvelope::decode_framed(&block.header).unwrap();
        assert_eq!(header.fields().rules, base);
        assert_eq!(header.fields().fork, fork);
        assert_eq!(header.fields().item_count, 0);
        let transition = Transition {
            proposal: pid,
            artifact: None,
            outcome: expected,
            rules: base,
            model: prior.release.point.model,
            minimum: prior.ledger.state().minimum,
        };
        assert_eq!(&block.body[5..37], &transition.hash());
        alternate.stage(block).unwrap();
        alternate.follow([]).unwrap();
        let pin = alternate.read(Select::Head).unwrap();
        assert_eq!(pin.at().height, 5);
        assert!(pin.upgrade_proposal(pid).unwrap().is_none());
        // The checked outcome, not the retained rules, labels the block.
        let activity = pin.activity_block(5, &mut u64::MAX.clone()).unwrap();
        assert!(activity.scheduled_transition && activity.targets.is_empty());
        assert_eq!(
            activity.outcome,
            if expected == TransitionOutcome::Failed {
                ActivityOutcome::Failed
            } else {
                ActivityOutcome::Rejected
            }
        );
        let payment = pin.activity_block(4, &mut u64::MAX.clone()).unwrap();
        assert_eq!(payment.outcome, ActivityOutcome::Ordinary);
        let receipt = pin.upgrade_signal_window(pid).unwrap().receipt.unwrap();
        assert_eq!(
            receipt.outcome,
            if expected == TransitionOutcome::Failed {
                1
            } else {
                3
            }
        );
        assert!(receipt.refunded);
    }

    let check = |node: &Node| {
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, applied);
        assert_eq!(
            pin.activity_block(5, &mut u64::MAX.clone())
                .unwrap()
                .outcome,
            ActivityOutcome::Active
        );
        let (rules, formats) = pin.upgraded_rule_documents().unwrap();
        assert_eq!(rules.hash(), pin.header().unwrap().rules);
        assert_eq!(rules.formats, formats.hash());
        assert_eq!(rules.parameters, pin.parameters().hash());
        assert_eq!(
            pin.parameters().value(7, "CommitBase"),
            next_table.value(7, "CommitBase")
        );
    };
    check(&node);

    // A fresh follower assembles the supported activation from peer copies
    // under the locked successor's rules, then replays and publishes it.
    let follower_dir = Temp::new();
    let mut follower = boundary(&follower_dir);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let mut read_bytes = u64::MAX;
    let received = follower
        .assemble_package(
            id,
            applied,
            &mut read_bytes,
            u64::MAX,
            u64::MAX,
            |kind, key| match kind {
                HashContext::BlockHeader if key == applied => Ok(input.header.as_slice()),
                HashContext::BlockBody if key == header.body_id => Ok(input.body.as_slice()),
                _ => panic!("unexpected package owner {kind:?}"),
            },
        )
        .unwrap();
    assert_eq!(
        (&received.header, &received.body, received.payloads.len()),
        (&input.header, &input.body, 0)
    );
    assert_eq!(follower.stage(received).unwrap(), applied);
    follower.follow([]).unwrap();
    check(&follower);
    drop(follower);

    drop(node);
    let fresh = Temp::new();
    let mut reopened = boundary(&fresh);
    let mut archive = Archive::open(&dir.0, &reopened.cursors[&id], Check::Sample).unwrap();
    loop {
        if let Record::Head(head, _) = archive.read_next(&reopened.env.rules).unwrap().unwrap()
            && head == id
        {
            break;
        }
    }
    reopened.archive = archive;
    reopened.recover(None).unwrap();
    check(&reopened);
}

#[test]
fn bounty_settlement_filing_respects_the_origin_limit_and_signed_cap() {
    let table = ParameterTable::private_tiny();
    let schedule = |target| {
        OrderParameters::from_table(
            &table
                .with_values(&[(7, "FeeTarget", target), (7, "FeeLimit", 2 * target)])
                .unwrap(),
        )
        .unwrap()
    };
    let origin = schedule(109_896);
    for (target, fits) in [(109_895, false), (109_896, true), (109_897, true)] {
        assert_eq!(bounty::settlement_fits(&origin, &schedule(target)), fits);
    }
    for (bytes, fits) in [
        (65_535, true),
        (65_536, true),
        (65_537, false),
        (u128::MAX, false),
    ] {
        assert_eq!(
            upgrade::filing_fits(&origin, "SignedTxBytes", bytes, 219_792),
            fits,
            "{bytes} signed bytes with a 65536-byte ceiling"
        );
    }
}

#[test]
fn upgrades_preserve_outstanding_bounty_settlement_filings() {
    use nacre_ledger::{
        BountySequence, BountyTerms, BountyTest, CreationCounter, ObjectSpace, ProposalClose,
    };
    use nacre_rules::ProposalStatus;

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        eprintln!("pinned tokenizer files are required for this staging vector");
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = fund_amount(dir.current_node(), 100_000_000_000);
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let envelope = 5_732_176;
    assert_eq!(bounty::SETTLEMENT_FILING_UNITS, envelope);
    let targets = [envelope / 2 - 1, envelope / 2, envelope / 2 + 1];
    let proposals = targets.map(|target| {
        let successor = table
            .with_values(&[(7, "FeeTarget", target), (7, "FeeLimit", 2 * target)])
            .unwrap();
        node.stage_upgrade_object(32, successor.hash(), &successor.encode_to_vec())
            .unwrap();
        let next = RuleSet {
            parameters: successor.hash(),
            ..bundle.rules.clone()
        };
        let proposal =
            |title: &str, bit| rules_proposal(&node, &bundle.rules, &next, title, bit, 4033, 8065);
        let index = (target - targets[0]) as u8;
        (
            proposal(&format!("activation {target}"), index),
            proposal(&format!("posting {target}"), index + 3),
        )
    });
    let low = table
        .with_values(&[(7, "FeeTarget", 1024), (7, "FeeLimit", 2048)])
        .unwrap();
    node.stage_upgrade_object(32, low.hash(), &low.encode_to_vec())
        .unwrap();
    let next = RuleSet {
        parameters: low.hash(),
        ..bundle.rules.clone()
    };
    let small = proposal_action(&rules_proposal(
        &node,
        &bundle.rules,
        &next,
        "small fee limit",
        6,
        4033,
        8065,
    ));

    let activation_actions = proposals.each_ref().map(|(p, _)| proposal_action(p));
    let posting = signed_actions_at_with_limit(
        net(),
        2,
        0,
        &activation_actions.each_ref().map(Vec::as_slice),
        8_000_000,
    );
    let posted = node
        .stage(ordinary(&node, parent_id(&node), 1, &[posting]).unwrap())
        .unwrap();
    assert_eq!(
        node.nodes[&posted].state.receipts[0].outcome,
        Outcome::Success
    );
    assert_eq!(node.nodes[&posted].state.upgrades.live.len(), 3);

    let test = BountyTest(
        nacre_codec::List::new(vec![BountySequence {
            ids: nacre_codec::List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let openings = [24, 22].map(|reveal_by| {
        let mut action = vec![22];
        BountyTerms {
            amount: 100_000,
            test_commitment: test.hash(),
            test_cost_units: 7,
            min_gain: 1,
            open_until: 21,
            reveal_by,
        }
        .encode(&mut action);
        action
    });
    let opening = signed_actions_at(net(), 3, 1, &openings.each_ref().map(Vec::as_slice));
    let tx = SignedTx::read(
        &mut Reader::new(&opening),
        node.nodes[&posted].state.rules.terms.authority_policy(),
    )
    .unwrap();
    let tx_id = h(HashContext::Tx, tx.core);
    let ids = [0, 1].map(|index| {
        CreationCounter::new(tx_id, index)
            .allocate_object(ObjectSpace::Bounty, |_, _| false)
            .unwrap()
    });
    let opened = node
        .stage(ordinary(&node, posted, 1, &[opening]).unwrap())
        .unwrap();
    let at22 = advance(&mut node, opened, 22, 1);
    let mut reveal = vec![23];
    ids[0].encode(&mut reveal);
    test.encode(&mut reveal);
    let combined = signed_actions_at_with_limit(net(), 23, 2, &[&reveal, &small], 8_000_000);
    let reverted = node
        .stage(ordinary(&node, at22, 1, &[combined]).unwrap())
        .unwrap();
    let state = &node.nodes[&reverted].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Reverted(1));
    assert_eq!(state.upgrades.live.len(), 3);
    assert_eq!(state.ledger.ledger().outstanding_bounty_settlements(), 2);
    assert_eq!(state.ledger.ledger().promised_bounty_work(24).unwrap(), 7);
    assert!(
        !state
            .ledger
            .ledger()
            .bounty(ids[0])
            .unwrap()
            .unwrap()
            .revealed
    );
    let published = node
        .stage(ordinary(&node, at22, 2, &[signed_at(net(), 23, 2, &reveal)]).unwrap())
        .unwrap();
    assert_eq!(
        node.nodes[&published].state.receipts[0].outcome,
        Outcome::Success
    );
    let at24 = advance(&mut node, published, 24, 1);
    let settlements = ids.map(|id| {
        let mut action = vec![24];
        id.encode(&mut action);
        action
    });
    for (limit, expected) in [
        (219_790, Outcome::Exhausted(0)),
        (219_792, Outcome::Success),
        (219_794, Outcome::Success),
    ] {
        let call = signed_actions_at_with_limit(net(), 25, 3, &[&settlements[0]], limit);
        assert_eq!(call.len(), 3516);
        let input = ordinary(&node, at24, 1, &[call]).unwrap();
        let child = node.stage(input).unwrap();
        let receipt = &node.nodes[&child].state.receipts[0];
        assert_eq!(receipt.outcome, expected);
        assert_eq!(receipt.units, limit.min(219_792));
    }

    for (remaining, label) in [
        ([true, false], "revealed"),
        ([false, true], "overdue"),
        ([true, true], "mixed"),
        ([false, false], "settled"),
    ] {
        let actions: Vec<_> = settlements
            .iter()
            .zip(remaining)
            .filter_map(|(action, keep)| (!keep).then_some(action.as_slice()))
            .collect();
        let mut nonce = 3;
        let calls = if actions.is_empty() {
            vec![]
        } else {
            nonce += 1;
            vec![signed_actions_at(net(), 25, 3, &actions)]
        };
        let parent = node
            .stage(ordinary(&node, at24, 3, &calls).unwrap())
            .unwrap();
        let prior = &node.nodes[&parent].state;
        assert!(prior.receipts.iter().all(|r| r.outcome == Outcome::Success));
        let ledger = prior.ledger.ledger();
        assert_eq!(
            ledger.outstanding_bounty_settlements(),
            remaining.into_iter().filter(|&keep| keep).count(),
            "{label}"
        );
        for (index, id) in ids.into_iter().enumerate() {
            assert_eq!(
                ledger.bounty(id).unwrap().map(|r| r.revealed),
                remaining[index].then_some(index == 0),
                "{label}"
            );
        }
        assert_eq!(ledger.promised_bounty_work(26).unwrap(), 0, "{label}");

        for (target, (_, proposal)) in targets.into_iter().zip(&proposals) {
            let accepted = target * 2 >= envelope || label == "settled";
            let call = signed_actions_at_with_limit(
                net(),
                26,
                nonce,
                &[&proposal_action(proposal)],
                8_000_000,
            );
            let child = node
                .stage(ordinary(&node, parent, 1, &[call]).unwrap())
                .unwrap();
            let state = &node.nodes[&child].state;
            let expected = if accepted {
                Outcome::Success
            } else {
                Outcome::Reverted(0)
            };
            assert_eq!(
                state.receipts[0].outcome, expected,
                "posting {label}, {target}"
            );
            assert_eq!(state.upgrades.live.contains_key(&proposal.bit), accepted);
        }
        if label == "revealed" {
            let call = signed_actions_at_with_limit(
                net(),
                26,
                nonce,
                &[&settlements[0], &small],
                8_000_000,
            );
            let child = node
                .stage(ordinary(&node, parent, 1, &[call]).unwrap())
                .unwrap();
            let state = &node.nodes[&child].state;
            assert_eq!(state.receipts[0].outcome, Outcome::Success);
            assert!(state.upgrades.live.contains_key(&6));
            assert_eq!(state.ledger.ledger().outstanding_bounty_settlements(), 0);
        }

        // The candidates were posted before the bounties opened. Arrange the
        // paid lock on each parent without advancing through the voting windows.
        let input = ordinary(&node, parent, 1, &[]).unwrap();
        let mut template =
            nacre_ledger::ScoreTemplate::decode_exact(&input.header[..crate::HEADER_PREFIX_BYTES])
                .unwrap();
        let order = node.prefix(parent).unwrap();
        let prior = &node.nodes[&parent].state;
        let mut journal = prior
            .ledger
            .begin_height(
                &prior.rules.terms,
                BlockContext {
                    net: net(),
                    genesis: order.genesis_id(),
                    parent,
                    pool: order.active().pool,
                    kind: BlockKind::Ordinary(attempt(net(), order.opening().unwrap().0)),
                },
            )
            .unwrap();
        journal.defer_proposal_closing(proposals.iter().map(|(p, _)| ProposalClose::Schedule {
            id: p.hash(),
            refund: true,
        }));
        let close = HeightClose {
            accepted: &[],
            gain: 0,
            model: prior.release.point.model,
            minimum: prior.ledger.state().minimum,
            upgrade: prior.upgrades.commitment(bundle.rules.hash()).unwrap(),
            producer: template.producer,
        };
        template.state = journal.preview_state(close).unwrap().hash();
        let refund_due = journal.close(close, &template, None, 0).unwrap().settled;
        let scheduled = node.stage(input).unwrap();
        let mut snapshot = node.nodes[&scheduled].state.as_ref().clone();
        snapshot.ledger = refund_due;
        node.nodes.get_mut(&scheduled).unwrap().state = Arc::new(snapshot);
        let paid = advance(&mut node, scheduled, 27, 1);
        let order = node.prefix(paid).unwrap();
        let header =
            BlockHeader::decode_exact(&ordinary(&node, paid, 1, &[]).unwrap().header).unwrap();
        let prior = &node.nodes[&paid].state;
        for (target, (proposal, _)) in targets.into_iter().zip(&proposals) {
            let mut snapshot = prior.as_ref().clone();
            let row = &mut snapshot.upgrades.live.get_mut(&proposal.bit).unwrap().row;
            row.status = ProposalStatus::LockedIn;
            row.refunded = true;
            row.lock = Some(27);
            row.activation = Some(28);
            let activation = node
                .env
                .activation(&order, &snapshot, net(), &header, &mut vec![], &mut Source)
                .unwrap()
                .unwrap();
            let expected = if target * 2 >= envelope || label == "settled" {
                TransitionOutcome::Active
            } else {
                TransitionOutcome::Failed
            };
            assert_eq!(
                activation.transition.outcome, expected,
                "activation {label}, {target}"
            );
            assert_eq!(
                activation.selected.is_some(),
                expected == TransitionOutcome::Active
            );
            assert!(activation.panel.is_none());
            assert_eq!(activation.charge, Default::default());
        }
    }
}

#[derive(Clone, Default)]
struct CatalogPublisher(BTreeMap<ObjectKey, Vec<u8>>);

impl CatalogSource for CatalogPublisher {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if let Some(raw) = self.0.get(&key) {
            return Ok((raw.len() <= max).then(|| raw.clone()));
        }
        Source.fetch(key, max)
    }
}

impl CatalogPublisher {
    fn publish(&mut self, kind: nacre_exam::ObjectKind, raw: Vec<u8>) -> Hash {
        let key = ObjectKey::from_wire(kind, &raw);
        self.0.insert(key, raw);
        key.id
    }
}

fn replace_pool(source: &mut CatalogPublisher, rules: &RuleSet, from_end: usize) -> Hash {
    use nacre_exam::{ObjectKind, Pool, Shard};
    let mut pool = Pool::decode_exact(
        tiny_genesis::objects()
            .get("Pool", &rules.pool)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let mut loss = pool.loss.into_inner();
    let bucket = &mut loss[0];
    let mut shard = Shard::decode_exact(
        tiny_genesis::objects()
            .get("Shard", &bucket.shards.as_slice()[0])
            .unwrap()
            .wire(),
    )
    .unwrap();
    let mut entries = shard.entries.into_inner();
    entries.remove(entries.len() - from_end);
    bucket.count -= 1;
    shard.entries = nacre_codec::List::new(entries).unwrap();
    let shard = source.publish(ObjectKind::Shard, shard.encode_to_vec());
    bucket.shards = nacre_codec::List::new(vec![shard]).unwrap();
    pool.loss = nacre_codec::List::new(loss).unwrap();
    source.publish(ObjectKind::Pool, pool.encode_to_vec())
}

fn hex_id(id: Hash) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn detached_file(dir: &Temp, kind: u8, id: Hash) -> PathBuf {
    dir.0
        .join("upgrades")
        .join(format!("{kind}-{}", hex_id(id)))
}

fn failed_transfer() -> Vec<u8> {
    let mut action = vec![0];
    [11u8; 32].encode(&mut action);
    [0u8; 32].encode(&mut action);
    0u128.encode(&mut action);
    action
}

fn source_tree(path: &Path) -> BTreeMap<PathBuf, Option<Hash>> {
    fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Option<Hash>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let digest = path
                .is_file()
                .then(|| h(HashContext::UpgradeSpec, &std::fs::read(&path).unwrap()));
            entries.insert(path.strip_prefix(root).unwrap().to_owned(), digest);
            if path.is_dir() {
                walk(root, &path, entries);
            }
        }
    }
    let mut entries = BTreeMap::new();
    walk(path, path, &mut entries);
    entries
}

fn write_mutable_fixture(path: &Path, contents: &[u8]) {
    #[cfg(not(windows))]
    std::fs::write(path, contents).unwrap();
    #[cfg(windows)]
    {
        let directory = archive::windows::Directory::open_private(path.parent().unwrap()).unwrap();
        let name = archive::windows::leaf(path).unwrap();
        let file = directory.open_mutable(&name).unwrap();
        file.io().set_len(0).unwrap();
        file.io().write_all_at(0, contents).unwrap();
        file.io().flush().unwrap();
    }
}

fn staged_files(path: &Path) -> (u64, u64) {
    std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name() != ".publish-lease")
        .map(|entry| entry.metadata().unwrap())
        .filter(std::fs::Metadata::is_file)
        .fold((0, 0), |(bytes, count), file| {
            (bytes + file.len(), count + 1)
        })
}

#[cfg(windows)]
#[test]
fn win_upgrade_cold_conflict_is_local_to_completed_object() {
    use archive::windows;
    use nacre_host::windows::commit::{Barrier, Operation};
    use upgrade::{Objects, with_upgrade_publish_cut};

    let good = b"first";
    let bad = b"other";
    let id = h(HashContext::UpgradeSpec, good);
    for (replacement, unfinished) in [(good, false), (bad, false), (bad, true)] {
        let dir = Temp::new();
        let objects = Objects::open(&dir.0).unwrap();
        let target = detached_file(&dir, 43, id);
        if unfinished {
            let cut = Barrier::Before(Operation::Rename);
            assert!(with_upgrade_publish_cut(cut, || objects.put(43, id, good)).is_err());
        } else {
            objects.put(43, id, good).unwrap();
        }
        drop(objects);
        let held = dir.0.join("held");
        let when = if unfinished {
            None
        } else {
            std::fs::rename(&target, &held).unwrap();
            Some(std::fs::metadata(&held).unwrap().modified().unwrap())
        };
        let directory = windows::Directory::open_private(target.parent().unwrap()).unwrap();
        let foreign = directory
            .create_file(&windows::leaf(&target).unwrap())
            .unwrap();
        let foreign_id = foreign.identity();
        foreign.io().write_all_at(0, replacement).unwrap();
        foreign.io().flush().unwrap();
        drop(foreign);
        if let Some(when) = when {
            let times = std::fs::FileTimes::new().set_modified(when);
            std::fs::File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_times(times)
                .unwrap();
            assert_eq!(target.metadata().unwrap().modified().unwrap(), when);
        }
        let table = ParameterTable::private_tiny();
        let bundle = tiny_genesis::genesis(&table);
        let reopened = Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]);
        if unfinished {
            assert!(reopened.is_err());
        } else {
            let node = reopened.unwrap();
            assert_eq!(node.tip().release.point.height, 0);
            let detached = Objects::inspect(&dir.0);
            let read = detached.read((43, id), |_| Ok(()));
            if replacement == good {
                assert_eq!(read.unwrap(), good);
            } else {
                assert!(matches!(read, Err(Failure::Pending)));
            }
            let refused = node.stage_upgrade_object(43, id, good).unwrap_err();
            assert!(
                matches!(refused, Failure::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists)
            );
        }
        assert_eq!(std::fs::read(&target).unwrap(), replacement);
        assert_eq!(
            directory
                .probe(&windows::leaf(&target).unwrap())
                .unwrap()
                .unwrap()
                .identity,
            foreign_id
        );
    }
}

#[cfg(windows)]
#[test]
fn win_archive_commit_link_allocation() {
    use nacre_host::windows::capacity::{allocated_bytes, allocated_bytes_once};
    use std::os::windows::io::AsHandle;

    let dir = Temp::new();
    archive::private_dir(&dir.0).unwrap();
    let data = dir.0.join("data");
    let alias = dir.0.join("alias");
    let distinct = dir.0.join("distinct");
    std::fs::write(&data, [3; 8192]).unwrap();
    std::fs::hard_link(&data, &alias).unwrap();
    std::fs::write(&distinct, [3; 8192]).unwrap();
    let data = std::fs::File::open(data).unwrap();
    let alias = std::fs::File::open(alias).unwrap();
    let distinct = std::fs::File::open(distinct).unwrap();
    let original_bytes = allocated_bytes(data.as_handle()).unwrap();
    let distinct_bytes = allocated_bytes(distinct.as_handle()).unwrap();
    assert!(original_bytes > 0 && distinct_bytes > 0);
    let expected = original_bytes + distinct_bytes;
    let observed =
        allocated_bytes_once([data.as_handle(), alias.as_handle(), distinct.as_handle()]).unwrap();
    println!(
        "three names and two file identities: expected {expected} allocated bytes, observed {observed}"
    );
    assert_eq!(observed, expected);
}

#[derive(Clone, Copy)]
struct OfflineCatalog;

impl CatalogSource for OfflineCatalog {
    fn fetch(&mut self, _: ObjectKey, _: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn retain(&mut self, _: nacre_exam::StagedObject, _: &[u8]) -> nacre_exam::Result<()> {
        Err(nacre_exam::Error::Storage("publisher offline".into()))
    }
}

#[test]
fn reached_proposal_can_prepare_after_speculative_definition_reads_run_out() {
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let node = dir.current_node();
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let proposal = rules_proposal(&node, rules, rules, "reached proposal", 1, 4033, 6049);
    let prior = node.tip();
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);

    let checked = upgrade::with_prefetch_bytes(0, || {
        node.env
            .stage_proposal(&prior, &proposal, &mut Source, &mut attempted)
    })
    .unwrap();
    assert_eq!(checked.catalog.pins(), prior.exams.active().pins());
    assert_eq!(
        checked.visits().collect::<BTreeMap<_, _>>(),
        *attempted.lengths()
    );
}

struct TranscriptVolume(u128);

impl capacity::Source for TranscriptVolume {
    fn disk(&self, _: &Path) -> Option<u128> {
        None
    }

    fn filesystem(&self, path: &Path) -> Option<capacity::FilesystemCapacity> {
        let mut measured = capacity::Host.filesystem(path)?;
        measured.pool = None;
        measured.quota = None;
        measured.available.bytes = Some(u128::MAX);
        if path.ends_with("upgrades") {
            measured.volume = "transcripts".to_owned();
            measured.mount = measured.volume.clone();
            measured.available.bytes = Some(self.0);
        }
        Some(measured)
    }

    fn memory(&self) -> Option<u128> {
        Some(u128::MAX)
    }
}

#[test]
fn proposal_admission_measures_the_transcript_destination() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    assert!(local.is_dir(), "pinned tokenizer inputs");
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let mut node = Coordinator::fixture(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogPublisher::default(),
        vec![],
    )
    .unwrap();
    let common = node
        .stage(payment(&node, parent_id(&node), SENDER, &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();

    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let pool = replace_pool(node.source.publisher_mut(), rules, 1);
    let proposal = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool,
            ..rules.clone()
        },
        "measured transcript",
        1,
        4033,
        6049,
    );
    let post = signed_at(net(), 2, 0, &proposal_action(&proposal));
    let input = payment(&node, common, SENDER, &[post]).unwrap();
    let upgrades = dir.0.join("upgrades");
    let transcript = std::fs::read_dir(&upgrades)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("catalog-")
        })
        .unwrap();
    let expected = std::fs::read(&transcript).unwrap();
    std::fs::remove_file(&transcript).unwrap();
    let unit = u128::from(
        capacity::Source::filesystem(&capacity::Host, &upgrades)
            .unwrap()
            .allocation_unit
            .unwrap()
            .get(),
    );
    let required = (expected.len() as u128).div_ceil(unit) * unit;
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(TranscriptVolume(required - unit));
    let Err(Failure::CapacityPending(report)) = node.stage(input.clone()) else {
        panic!("one allocation unit short must wait");
    };
    assert_eq!(archive_sizes(&dir.0), before);
    let destination = report
        .filesystems
        .iter()
        .find(|row| row.id == "transcripts")
        .unwrap();
    assert_eq!(destination.required, required);
    assert_eq!(destination.shortfall, Some(unit));
    node.env.capacity_source = Arc::new(TranscriptVolume(required));
    let posted = node.stage(input).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, posted);
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
    assert_eq!(std::fs::read(transcript).unwrap(), expected);
}

#[test]
fn returning_to_a_proposal_waits_for_nested_staging_capacity() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let mut node = Coordinator::fixture(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogPublisher::default(),
        vec![],
    )
    .unwrap();
    let common = node
        .stage(payment(&node, parent_id(&node), SENDER, &[]).unwrap())
        .unwrap();
    let old = node
        .stage(payment(&node, common, [17; 32], &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();

    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let pool = replace_pool(node.source.publisher_mut(), rules, 1);
    let proposal = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool,
            ..rules.clone()
        },
        "capacity on replay",
        1,
        4033,
        6049,
    );
    let post = signed_at(net(), 2, 0, &proposal_action(&proposal));
    let input = payment(&node, common, SENDER, &[post]).unwrap();
    let proposed = node.stage(input).unwrap();
    let receipt = node.nodes[&proposed].state.receipts[0].clone();
    assert_eq!(receipt.outcome, Outcome::Success);
    let winner = node
        .stage(payment(&node, proposed, SENDER, &[]).unwrap())
        .unwrap();
    let remove_transcript = || {
        let transcripts = std::fs::read_dir(dir.0.join("upgrades"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("catalog-")
            })
            .collect::<Vec<_>>();
        assert!(!transcripts.is_empty());
        for path in transcripts {
            std::fs::remove_file(&path).unwrap();
        }
    };
    let publisher = node.source.publisher_mut().clone();
    drop(node);
    remove_transcript();
    let Err(Failure::CapacityPending(report)) = Coordinator::fixture_with_access(
        &dir.0,
        &bundle.genesis,
        &table,
        publisher.clone(),
        vec![],
        ArchiveAccess::Measured(Check::Sample, Arc::new(TranscriptVolume(0))),
    ) else {
        panic!("ordinary recovery needs its nested proposal capacity");
    };
    assert!(report.categories[&capacity::Category::StagedPools].additional_disk > 0);

    let mut node =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, publisher.clone(), vec![]).unwrap();
    let pinned = node.tip();
    assert_eq!(pinned.release.block_id, old);
    remove_transcript();
    let before = archive_sizes(&dir.0);
    // Let the Head, inventory and catalog marker fit on every filesystem.
    // Only the proposal's missing transcript should exhaust its destination.
    node.env.capacity_source = Arc::new(TranscriptVolume(0));
    let Err(Failure::CapacityPending(report)) = node.follow([]) else {
        panic!("attached proposal replay needs its nested capacity");
    };
    assert!(
        report.categories[&capacity::Category::StagedPools].additional_disk > 0,
        "{:?}",
        report.categories
    );
    let destination = report
        .filesystems
        .iter()
        .find(|row| row.id == "transcripts")
        .unwrap();
    assert!(destination.required > 0);
    assert_eq!(destination.shortfall, Some(destination.required));
    assert!(Arc::ptr_eq(&pinned, &node.tip()));
    assert_eq!(archive_sizes(&dir.0), before);

    node.env.capacity_source = fixed_capacity(u128::MAX);
    let change = node.follow([]).unwrap();
    assert_eq!(change.detach, [old]);
    assert_eq!(change.attach, [proposed, winner]);
    let pin = node.checkpoint();
    drop(node);
    let recovered =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, publisher, vec![]).unwrap();
    assert_eq!(recovered.tip().release.block_id, winner);
    assert_eq!(recovered.checkpoint(), pin);
    assert_eq!(recovered.nodes[&proposed].state.receipts, [receipt]);
}

#[test]
fn cold_replay_prepares_only_reached_catalog_after_prefetch_exhaustion() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let node = Coordinator::fixture(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogPublisher::default(),
        vec![],
    )
    .unwrap();
    let (mut node, scored, payout) = tiny_genesis::backed_candidate_from(node, &table);
    let scored_header = BlockHeader::decode_exact(&scored.header).unwrap();
    let parent = node.stage(scored).unwrap();
    assert_eq!(payout, SENDER);
    node.follow([]).unwrap();

    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let p_pool = replace_pool(node.source.publisher_mut(), rules, 2);
    let q_pool = replace_pool(node.source.publisher_mut(), rules, 1);
    let p = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool: p_pool,
            ..rules.clone()
        },
        "deferred P",
        1,
        4033,
        6049,
    );
    let q = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool: q_pool,
            ..rules.clone()
        },
        "selected Q",
        2,
        4033,
        6049,
    );
    let p_path = detached_file(&dir, 41, p.successor);
    let p_definition = std::fs::read(&p_path).unwrap();
    std::fs::remove_file(p_path).unwrap();
    let expiry = scored_header.height + 1;
    let skipped = signed_actions_at(
        net(),
        expiry,
        1,
        &[&failed_transfer(), &proposal_action(&p)],
    );
    let mut transfer = failed_transfer();
    transfer[65..].copy_from_slice(&200_000u128.to_le_bytes());
    let reached = signed_actions_at_with_limit(
        net(),
        expiry,
        2,
        &[&transfer, &proposal_action(&q)],
        800_000 + nacre_ledger::NEW_ACCOUNT_WORK,
    );
    let input = payment(&node, parent, payout, &[skipped, reached]).unwrap();
    // One replacement catalog fits. After both Pool definitions are
    // retained, their two traversals exceed this speculative allowance.
    let allowance = 4_000_000;
    let posted = upgrade::with_prefetch_bytes(allowance, || node.stage(input)).unwrap();
    assert!(!node.detached.contains((41, p.successor)));
    let head = node
        .stage(payment(&node, posted, payout, &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    let receipts = node.nodes[&posted].state.receipts.clone();
    let upgrade = node.tip().ledger.state().upgrade;
    assert_eq!(receipts[0].outcome, Outcome::Reverted(0));
    assert_eq!(receipts[1].outcome, Outcome::Success);

    node.stage_upgrade_object(41, p.successor, &p_definition)
        .unwrap();
    let sibling = payment(
        &node,
        parent,
        payout,
        &[signed_at(net(), expiry, 1, &proposal_action(&p))],
    )
    .unwrap();
    let sibling = node.stage(sibling).unwrap();
    assert_eq!(
        node.nodes[&sibling].state.receipts[0].outcome,
        Outcome::Success
    );
    assert!(node.detached.contains((41, p.successor)));
    drop(node);

    for entry in std::fs::read_dir(dir.0.join("upgrades")).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("catalog-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    let plan = dir
        .0
        .join(format!("chain/{}.sample", hex_id(scored_header.id())));
    assert!(plan.exists());
    // The plan is a redo publication on Windows: the damage goes
    // through its journal so the reader meets it in the plan grammar.
    archive::write_journal_fixture(&plan, b"damaged plan");
    let before = source_tree(&dir.0);
    let scratch = Temp::new();
    let check_tip = |node: &Coordinator<OfflineCatalog, Fixture>| {
        assert_eq!(node.tip().release.block_id, head);
        assert_eq!(node.checkpoint(), pin);
        assert_eq!(node.nodes[&posted].state.receipts, receipts);
        assert_eq!(node.tip().ledger.state().upgrade, upgrade);
        assert_eq!(node.tip().upgrades.live.len(), 1);
        assert_eq!(node.tip().upgrades.live[&2].row.id, q.hash());
    };
    let inspected = upgrade::with_prefetch_bytes(allowance, || {
        Coordinator::fixture_with_access(
            &dir.0,
            &bundle.genesis,
            &table,
            OfflineCatalog,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
            },
        )
    })
    .unwrap();
    assert!(!inspected.inspection_incomplete());
    check_tip(&inspected);
    assert!(matches!(
        inspected.inspected_plans.get(&scored_header.id()),
        Some(items::CheckPlan::All)
    ));
    assert_eq!(source_tree(&dir.0), before);
    drop(inspected);

    let writer = upgrade::with_prefetch_bytes(allowance, || {
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, OfflineCatalog, vec![])
    })
    .unwrap();
    check_tip(&writer);
    assert!(matches!(
        writer.archive.read_plan(&scored_header).unwrap(),
        Some(items::CheckPlan::All)
    ));
}

#[test]
fn publication_and_child_replay_require_reached_detached_documents() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let open = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let mut node = open();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let rollback = rules_proposal(
        &node,
        rules,
        rules,
        "reached but rolled back",
        1,
        4033,
        6049,
    );
    let posting = rules_proposal(&node, rules, rules, "live and needed", 2, 4033, 6049);
    let mut invalid = rules_proposal(&node, rules, rules, "invalid and needed", 3, 4033, 6049);
    let invalid_raw = vec![b'x'; 1_048_577];
    let invalid_spec = h(HashContext::UpgradeSpec, &invalid_raw);
    let old_spec = invalid.spec;
    let old_rule = invalid.successor;
    let mut invalid_rule =
        RuleSet::decode_exact(&std::fs::read(detached_file(&dir, 41, old_rule)).unwrap()).unwrap();
    invalid_rule.spec_hash = invalid_spec;
    invalid.spec = invalid_spec;
    invalid.successor = invalid_rule.hash();
    let mut roots = invalid.roots.into_inner();
    roots.retain(|id| *id != old_spec && *id != old_rule);
    roots.extend([invalid_spec, invalid.successor]);
    roots.sort_unstable();
    invalid.roots = SortedSet::new(roots).unwrap();
    node.stage_upgrade_object(41, invalid.successor, &invalid_rule.encode_to_vec())
        .unwrap();
    node.stage_upgrade_object(43, invalid.spec, &invalid_raw)
        .unwrap();

    let reverted = signed_actions_at(
        net(),
        2,
        0,
        &[&proposal_action(&rollback), &failed_transfer()],
    );
    let rejected = signed_at(net(), 2, 1, &proposal_action(&invalid));
    let success = signed_at(net(), 2, 2, &proposal_action(&posting));
    let candidate = node
        .stage(ordinary(&node, parent, 1, &[reverted, rejected, success]).unwrap())
        .unwrap();
    let child = ordinary(&node, candidate, 1, &[]).unwrap();
    #[cfg(windows)]
    let independent = ordinary(&node, origin, 2, &[]).unwrap();
    let receipts = node.nodes[&candidate].state.receipts.clone();
    assert_eq!(receipts[0].outcome, Outcome::Reverted(1));
    assert_eq!(receipts[1].outcome, Outcome::Reverted(0));
    assert_eq!(receipts[2].outcome, Outcome::Success);
    for id in [rollback.spec, invalid.spec, posting.spec] {
        let path = detached_file(&dir, 43, id);
        let raw = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(node.follow([]), Err(Failure::Pending)));
        assert_eq!(parent_id(&node), parent);
        assert!(matches!(node.stage(child.clone()), Err(Failure::Pending)));
        // A same-length replacement must be authenticated again.
        let wrong = vec![0; raw.len()];
        std::fs::write(&path, &wrong).unwrap();
        assert!(matches!(node.follow([]), Err(Failure::Pending)));
        #[cfg(windows)]
        {
            use nacre_host::windows::commit::{PublishError, RecoveryState};

            let failure = node.stage_upgrade_object(43, id, &raw).unwrap_err();
            let Failure::Io(error) = failure else {
                panic!("expected a local destination error, got {failure:?}");
            };
            let publication = error
                .get_ref()
                .and_then(|error| error.downcast_ref::<PublishError>())
                .unwrap();
            assert_eq!(
                publication.recovery_state(),
                RecoveryState::DestinationOccupied
            );
            assert_eq!(std::fs::read(&path).unwrap(), wrong);
            assert!(matches!(node.stage(child.clone()), Err(Failure::Pending)));
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
            // The unrelated fork extends genesis without using any of the
            // detached objects from the candidate's posting attempts.
            node.stage(independent.clone()).unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        node.stage_upgrade_object(43, id, &raw).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), raw);
    }
    let head = node.stage(child).unwrap();
    node.follow([]).unwrap();
    drop(node);
    let reopened = open();
    assert_eq!(parent_id(&reopened), head);
    assert_eq!(reopened.nodes[&candidate].state.receipts, receipts);
}

#[test]
fn authenticated_oversized_suites_fail_before_missing_pool_and_survive_reopen() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let mut node = Coordinator::fixture(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogPublisher::default(),
        vec![],
    )
    .unwrap();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.stage_upgrade_object(41, bundle.genesis.rules, &bundle.rules.encode_to_vec())
        .unwrap();
    let rules = &bundle.rules;
    let missing_pool = [0x42; 32];
    let prior = node.nodes[&parent].state.clone();
    let mut copies = Vec::new();
    let mut transactions = Vec::new();
    for (nonce, (size, parts)) in [
        (1_048_577, 2),
        (2_097_152, 2),
        (2_097_153, 3),
        (5 * 1_048_576 + 1, 6),
    ]
    .into_iter()
    .enumerate()
    {
        let suites = vec![0x51; size];
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Suites, &suites);
        let proposal = rules_proposal(
            &node,
            rules,
            &RuleSet {
                pool: missing_pool,
                guards: key.id,
                ..rules.clone()
            },
            "oversized suites",
            1,
            4033,
            6049,
        );
        let mut attempted = upgrade::Attempted::new(&prior.rules.order);
        node.source.publisher_mut().0.insert(key, vec![0; size]);
        let check = node
            .env
            .stage_proposal(&prior, &proposal, &mut node.source, &mut attempted);
        assert!(
            matches!(check, Err(Failure::Pending)),
            "wrong copy at {size} bytes"
        );
        assert!(!attempted.lengths().contains_key(&(29, key.id)));
        node.source.publisher_mut().0.insert(key, suites.clone());
        let check = node
            .env
            .stage_proposal(&prior, &proposal, &mut node.source, &mut attempted);
        assert!(
            matches!(check, Err(Failure::Invalid("catalog structure"))),
            "{size} bytes: {:?}",
            check.err()
        );
        let len = attempted.lengths()[&(29, key.id)];
        assert_eq!((len, len.div_ceil(1_048_576)), (size as u64, parts));
        assert!(!attempted.lengths().contains_key(&(30, missing_pool)));
        transactions.push(signed_at(
            net(),
            2,
            nonce as u64,
            &proposal_action(&proposal),
        ));
        copies.push((key, suites));
    }
    let input = ordinary(&node, parent, 1, &transactions).unwrap();
    let id = node.stage(input).unwrap();
    node.follow([]).unwrap();
    let receipts = node.tip().receipts.clone();
    assert_eq!(receipts.len(), copies.len());
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.outcome == Outcome::Reverted(0))
    );
    drop(node);
    let mut reopened =
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, |_, _| Ok(None), vec![]).unwrap();
    assert_eq!(parent_id(&reopened), id);
    assert_eq!(reopened.tip().receipts, receipts);
    for (key, suites) in copies {
        assert_eq!(
            reopened.source.fetch(key, suites.len()).unwrap().unwrap(),
            suites
        );
    }
}

#[test]
fn growing_catalog_transcript_reclaims_space_on_switch_and_reopen() {
    let _work = crate::work::test_work();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    for free in [162, 163] {
        let dir = Temp::new();
        let mut node = Coordinator::fixture(
            &dir.0,
            &bundle.genesis,
            &table,
            CatalogPublisher::default(),
            vec![],
        )
        .unwrap();
        let origin = parent_id(&node);
        let parent = advance(&mut node, origin, 1, 1);
        let first = node
            .stage(ordinary(&node, parent, 1, &[]).unwrap())
            .unwrap();
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), first);
        stage_predecessor(&node, &bundle, &dir.0, &local);
        let rules = &bundle.rules;
        let pool = replace_pool(node.source.publisher_mut(), rules, 1);
        let posting = rules_proposal(
            &node,
            rules,
            &RuleSet {
                pool,
                ..rules.clone()
            },
            "replacement pool",
            1,
            4033,
            6049,
        );
        let posted = node
            .stage(
                ordinary(
                    &node,
                    parent,
                    2,
                    &[signed_at(net(), 2, 0, &proposal_action(&posting))],
                )
                .unwrap(),
            )
            .unwrap();
        let head = node
            .stage(ordinary(&node, posted, 2, &[]).unwrap())
            .unwrap();
        let receipts = node.nodes[&posted].state.receipts.clone();
        assert_eq!(receipts[0].outcome, Outcome::Success);

        let upgrades = dir.0.join("upgrades");
        let old = upgrades.join(format!("catalog-{}", "f".repeat(192)));
        let prepare_pressure = || {
            for entry in std::fs::read_dir(&upgrades)
                .unwrap()
                .map(|entry| entry.unwrap())
            {
                if entry.file_name().to_string_lossy().starts_with("catalog-") {
                    std::fs::remove_file(entry.path()).unwrap();
                }
            }
            // A disposable transcript left by another branch or an older writer.
            std::fs::File::create(&old)
                .unwrap()
                .set_len(16 << 20)
                .unwrap();
            let (bytes, _) = staged_files(&upgrades);
            bytes + free
        };
        node.env
            .upgrade_objects
            .set_limits(prepare_pressure(), 2_000_000);
        let switch = node
            .follow([])
            .unwrap_or_else(|error| panic!("{free} bytes free: {error:?}"));
        assert_eq!(switch.detach, vec![first]);
        assert_eq!(switch.attach, vec![posted, head]);
        assert!(!old.exists());
        let state = node.tip().ledger.state().clone();
        let pin = node.checkpoint();
        drop(node);

        let reopened = upgrade::with_staging_bytes(prepare_pressure(), || {
            Coordinator::fixture(&dir.0, &bundle.genesis, &table, OfflineCatalog, vec![])
        })
        .unwrap_or_else(|error| panic!("cold reopen with {free} bytes free: {error:?}"));
        assert_eq!(parent_id(&reopened), head);
        assert_eq!(reopened.checkpoint(), pin);
        assert_eq!(reopened.nodes[&posted].state.receipts, receipts);
        assert_eq!(reopened.tip().ledger.state(), &state);
        assert_eq!(reopened.tip().upgrades.live[&1].row.id, posting.hash());
        assert!(!old.exists());
    }
}

#[test]
fn unreachable_catalog_failure_leaves_the_last_transcript_slot_free() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = fund_amount(
        Coordinator::fixture(
            &dir.0,
            &bundle.genesis,
            &table,
            CatalogPublisher::default(),
            vec![],
        )
        .unwrap(),
        50_000_000_000,
    );
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let missing = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool: [81; 32],
            guards: [82; 32],
            ..rules.clone()
        },
        "missing unreachable suites",
        1,
        4033,
        6049,
    );
    let pool = replace_pool(node.source.publisher_mut(), rules, 1);
    let good = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool,
            ..rules.clone()
        },
        "needs the final slot",
        2,
        4033,
        6049,
    );
    let (_, files) = staged_files(&dir.0.join("upgrades"));
    node.env.upgrade_objects.set_limits(8 << 30, files + 1);
    let parent = parent_id(&node);
    let skipped = signed_actions_at(
        net(),
        2,
        0,
        &[&failed_transfer(), &proposal_action(&missing)],
    );
    let id = node
        .stage(ordinary(&node, parent, 1, &[skipped]).unwrap())
        .unwrap();
    assert_eq!(
        node.nodes[&id].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );
    assert_eq!(node.env.upgrade_objects.usage().1, files);
    let posted = signed_at(net(), 2, 0, &proposal_action(&good));
    let input = ordinary(&node, parent, 2, &[posted]).unwrap();
    // The fixture payment path has already produced the derived transcript.
    let mut transcripts = std::fs::read_dir(dir.0.join("upgrades"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("catalog-"));
    std::fs::remove_file(transcripts.next().unwrap().path()).unwrap();
    assert!(transcripts.next().is_none());
    drop(transcripts);
    node.env.upgrade_objects.set_limits(u64::MAX, files);
    let reached = node.stage(input.clone());
    assert!(
        matches!(
            reached,
            Err(Failure::StagingCapacity("upgrade staging allowance"))
        ),
        "{reached:?}"
    );
    assert_eq!(node.env.upgrade_objects.usage().1, files);
    assert_eq!(parent_id(&node), parent);
    println!(
        "reached write with {files} retained entries and a {files}-entry allowance: {reached:?}"
    );

    let legacy = dir
        .0
        .join("upgrades")
        .join(format!("catalog-{}", "f".repeat(192)));
    let mut old_failure = Vec::new();
    1u16.encode(&mut old_failure);
    old_failure.extend([0; 5 * 32]);
    old_failure.extend([3, 0]);
    std::fs::write(&legacy, old_failure).unwrap();
    node.env.upgrade_objects.set_limits(8 << 30, files + 1);

    let id = node.stage(input).unwrap();
    assert_eq!(node.nodes[&id].state.receipts[0].outcome, Outcome::Success);
    assert_eq!(node.env.upgrade_objects.usage().1, files + 1);
    assert!(!legacy.exists());
}

#[test]
fn catalog_read_meter_charges_discarded_legacy_and_publisher_copies() {
    use nacre_exam::{CatalogReadBudget, ObjectKind};
    let dir = Temp::new();
    let legacy = dir.0.join("upgrades");
    archive::private_dir(&legacy).unwrap();
    let good = b"publisher copy";
    let key = ObjectKey::from_wire(ObjectKind::Blob, good);
    let corrupt = [0x61; 127];
    std::fs::write(detached_file(&dir, 24, key.id), corrupt).unwrap();

    for reply in [good.as_slice(), b"wrong publisher copy"] {
        let publisher = |_, _| Ok(Some(reply.to_vec()));
        let mut archive = CatalogArchive::new(&dir.0, publisher, false, false).unwrap();
        let mut meter = upgrade::StagingReads::default();
        let before = meter.limit(usize::MAX).unwrap();
        let result = archive.fetch_metered(key, key.kind.max_bytes(), &mut meter);
        assert_eq!(
            before - meter.limit(usize::MAX).unwrap(),
            corrupt.len() + reply.len()
        );
        if reply == good {
            assert_eq!(result.unwrap().unwrap(), good);
        } else {
            assert!(matches!(result, Err(nacre_exam::Error::WrongCopy(actual)) if actual == key));
        }
    }
}

#[test]
fn replay_from_local_catalog_does_not_need_publisher_retention() {
    let dir = Temp::new();
    let original = dir.current_node();
    let head = original.tip().release;
    drop(original);

    let table = ParameterTable::private_tiny();
    let recovered = Coordinator::fixture(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        OfflineCatalog,
        vec![],
    )
    .unwrap();
    assert_eq!(recovered.tip().release, head);
}

#[test]
fn catalog_frontiers_and_rollback_replay_from_retained_objects() {
    use nacre_exam::{ObjectKind, Pool, Shard};
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = fund_amount(
        Coordinator::fixture(
            &dir.0,
            &bundle.genesis,
            &table,
            CatalogPublisher::default(),
            vec![],
        )
        .unwrap(),
        50_000_000_000,
    );
    stage_predecessor(&node, &bundle, &dir.0, &local);
    // The test inserts funding directly into the parent ledger. Open the
    // inspection environment before any journal records depend on that funding.
    let scratch = Temp::new();
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &bundle.genesis,
        &table,
        |_, _| Ok(None),
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
        },
    )
    .unwrap();
    let parent = parent_id(&node);
    let prior = &node.nodes[&parent].state;
    let rules = &bundle.rules;
    let raw = tiny_genesis::objects()
        .get("Pool", &rules.pool)
        .unwrap()
        .wire();
    let mut pool = Pool::decode_exact(raw).unwrap();
    let mut loss = pool.loss.into_inner();
    let bucket = &mut loss[0];
    let raw = tiny_genesis::objects()
        .get("Shard", &bucket.shards.as_slice()[0])
        .unwrap()
        .wire();
    let mut shard = Shard::decode_exact(raw).unwrap();
    let mut entries = shard.entries.into_inner();
    let removed = entries.pop().unwrap();
    bucket.count -= 1;
    shard.entries = nacre_codec::List::new(entries.clone()).unwrap();
    let good_shard = node
        .source
        .publisher_mut()
        .publish(ObjectKind::Shard, shard.encode_to_vec());
    bucket.shards = nacre_codec::List::new(vec![good_shard]).unwrap();
    pool.loss = nacre_codec::List::new(loss.clone()).unwrap();
    let good_pool = node
        .source
        .publisher_mut()
        .publish(ObjectKind::Pool, pool.encode_to_vec());
    let mut good = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool: good_pool,
            ..rules.clone()
        },
        "test",
        1,
        4033,
        6049,
    );
    good.kind = ProposalKind::RuleData;
    let mut bad_problem = tiny_genesis::objects()
        .get("Problem", &entries[0].problem)
        .unwrap()
        .wire()
        .to_vec();
    bad_problem[0] = 1;
    let bad_problem = node
        .source
        .publisher_mut()
        .publish(ObjectKind::Problem, bad_problem);
    entries[0].problem = bad_problem;
    shard.entries = nacre_codec::List::new(entries).unwrap();
    let bad_shard = node
        .source
        .publisher_mut()
        .publish(ObjectKind::Shard, shard.encode_to_vec());
    loss[0].shards = nacre_codec::List::new(vec![bad_shard]).unwrap();
    pool.loss = nacre_codec::List::new(loss).unwrap();
    let bad_pool = node
        .source
        .publisher_mut()
        .publish(ObjectKind::Pool, pool.encode_to_vec());
    let bad = rules_proposal(
        &node,
        rules,
        &RuleSet {
            pool: bad_pool,
            ..rules.clone()
        },
        "two ordered faults",
        2,
        4033,
        6049,
    );
    let mut pins = nacre_rules::ARTIFACTS;
    pins.sort_by_key(|pin| pin.sha256);
    let file = dir.0.join("upgrades").join(pins[1].name);
    let held = file.with_extension("held");
    std::fs::rename(&file, &held).unwrap();
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let check = node
        .env
        .stage_proposal(prior, &bad, &mut node.source, &mut attempted);
    assert!(matches!(check, Err(Failure::Pending)));
    assert_eq!(attempted.lengths()[&(35, pins[0].sha256)], pins[0].length);
    assert!(!attempted.lengths().contains_key(&(35, pins[1].sha256)));
    assert!(!attempted.lengths().contains_key(&(27, bad_problem)));
    let mut failed_transfer = vec![0];
    [11u8; 32].encode(&mut failed_transfer);
    [0u8; 32].encode(&mut failed_transfer);
    0u128.encode(&mut failed_transfer);
    let skipped = signed_actions_at(net(), 2, 0, &[&failed_transfer, &proposal_action(&bad)]);
    let id = node
        .stage(ordinary(&node, parent, 1, &[skipped]).unwrap())
        .unwrap();
    assert_eq!(
        node.nodes[&id].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );

    std::fs::rename(held, file).unwrap();
    let prior = &node.nodes[&parent].state;
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let check = node
        .env
        .stage_proposal(prior, &bad, &mut node.source, &mut attempted);
    assert!(matches!(check, Err(Failure::Invalid("catalog structure"))));
    assert_eq!(
        attempted.lengths()[&(27, bad_problem)],
        u64::try_from(
            node.source.publisher_mut().0[&ObjectKey::new(ObjectKind::Problem, bad_problem)].len()
        )
        .unwrap()
    );
    assert!(
        attempted
            .lengths()
            .keys()
            .all(|(kind, _)| !(24..=26).contains(kind))
    );

    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let staged = node
        .env
        .stage_proposal(prior, &good, &mut node.source, &mut attempted)
        .unwrap();
    assert_eq!(
        prior
            .exams
            .active()
            .difference(&staged.catalog)
            .collect::<Vec<_>>(),
        vec![(
            removed.family,
            Some(nacre_exam::Member {
                kind: 0,
                problem: removed.problem
            }),
            None
        )]
    );
    let mut visits = Vec::new();
    for ((kind, id), bytes) in staged.visits() {
        kind.encode(&mut visits);
        id.encode(&mut visits);
        bytes.encode(&mut visits);
    }
    assert_eq!(
        h(HashContext::UpgradeSpec, &visits),
        parse_hash("90ec4acd548f0e6f1324057d1b5dc995b88253c5bb70620f243d0b2b61fd240e").unwrap(),
    );

    let action = proposal_action(&good);
    let reverted = signed_actions_at(net(), 2, 0, &[&action, &failed_transfer]);
    let posted = signed_at(net(), 2, 1, &action);
    let block = ordinary(&node, parent, 1, &[reverted, posted]).unwrap();
    static CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static MEASUREMENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    use std::sync::atomic::Ordering;
    let mut counted = prior.as_ref().clone();
    counted.catalog_stage = |pins, env, source| {
        let counter = if env.store.measuring_replay() {
            &MEASUREMENTS
        } else {
            &CHECKS
        };
        counter.fetch_add(1, Ordering::Relaxed);
        upgrade::fixture_catalog(pins, env, source)
    };
    node.nodes.get_mut(&parent).unwrap().state = Arc::new(counted);
    let id = node.stage(block.clone()).unwrap();
    assert_eq!(MEASUREMENTS.load(Ordering::Relaxed), 1);
    assert_eq!(CHECKS.swap(0, Ordering::Relaxed), 1);
    let checked = &node.nodes[&id].state;
    assert_eq!(checked.receipts[0].outcome, Outcome::Reverted(1));
    assert_eq!(checked.receipts[1].outcome, Outcome::Success);
    assert_eq!(checked.upgrades.live[&1].row.id, good.hash());

    // The branch can rebuild its checked catalog from retained typed bytes.
    // The proposal publisher and the derived staging files are gone.
    node.source.publisher_mut().0.clear();
    for entry in std::fs::read_dir(dir.0.join("upgrades")).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("catalog-") {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
    let order = node.prefix(parent).unwrap();
    let history = ServiceBranch {
        provisional: None,
        lookback: None,
        order: &order,
        nodes: &node.nodes,
    };
    let mut originals = CatalogArchive::new(&dir.0, |_, _| Ok(None), false, true).unwrap();
    let inspected = reader
        .env
        .replay(
            &history,
            &node.nodes[&parent].state,
            &block,
            &mut originals,
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    assert_eq!(CHECKS.swap(0, Ordering::Relaxed), 1);
    assert_eq!(inspected.state.ledger.state(), checked.ledger.state());
    assert_eq!(inspected.state.receipts, checked.receipts);
    assert!(
        std::fs::read_dir(dir.0.join("upgrades"))
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("catalog-"))
    );

    let replayed = node
        .env
        .replay(
            &history,
            &node.nodes[&parent].state,
            &block,
            &mut node.source,
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    assert_eq!(CHECKS.load(Ordering::Relaxed), 1);
    assert_eq!(replayed.state.ledger.state(), checked.ledger.state());
    assert_eq!(replayed.state.receipts, checked.receipts);
}

#[test]
fn migration_wrapper_loss_and_repair_at_the_storage_ceiling() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let open = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let mut node = open();
    let origin = parent_id(&node);
    let funded = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), funded);
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let mut proposal = rules_proposal(
        &node,
        &bundle.rules,
        &bundle.rules,
        "transaction conformance",
        1,
        6049,
        8065,
    );
    let zero = &bundle.zero_model;
    let elements = zero.tensors()[0].geometry().chunk_elements(0).unwrap();
    let mut payload = vec![0; elements * 4];
    payload[..4].copy_from_slice(&1f32.to_le_bytes());
    let chunk = nacre_store::Chunk::new(payload).unwrap();
    let digest = chunk.digest();
    let wrapper = chunk.encode().unwrap();
    let candidate = Manifest::build(zero.config().clone(), |tensor, geometry, ordinal| {
        if tensor.name == "embed_tokens.weight" && ordinal == 0 {
            Ok(digest)
        } else {
            nacre_store::zero_hash(geometry.chunk_elements(ordinal)?)
        }
    })
    .unwrap();
    let manifest = candidate.encode().unwrap();
    assert_eq!(
        candidate.model_hash(),
        parse_hash("fe1fe0cf5ee076a767373b19d926c9b90600faecdbe5af2f3cb7c9db564ebc85").unwrap(),
    );
    assert_eq!((manifest.len(), wrapper.len()), (24202, 262149));
    let mut field = digest.to_vec();
    (4 * elements as u32).encode(&mut field);
    let transform = b"mapping zero";
    let transform_id = h(HashContext::MigrationTransform, transform);
    let migration = Migration {
        old_rules: bundle.genesis.rules,
        candidate: candidate.model_hash(),
        transform: transform_id,
        comparison: bundle.genesis.rules,
        inventory: merkle_root(&[field]),
        staging_bytes: (manifest.len() + wrapper.len()) as u64,
        staging_parts: 2,
        mapping: 0,
    };
    let raw = migration.encode_to_vec();
    let artifact = h(HashContext::Migration, &raw);
    node.stage_upgrade_object(45, artifact, &raw).unwrap();
    node.stage_upgrade_object(46, transform_id, transform)
        .unwrap();
    node.stage_upgrade_object(17, migration.candidate, &manifest)
        .unwrap();
    node.stage_upgrade_object(16, digest, &wrapper).unwrap();
    let mut roots = proposal.roots.into_inner();
    roots.push(artifact);
    roots.sort_unstable();
    proposal.roots = SortedSet::new(roots).unwrap();
    proposal.kind = ProposalKind::Migration;
    proposal.artifact = Some(artifact);
    let action = proposal_action(&proposal);
    let parent = parent_id(&node);
    let input = ordinary(&node, parent, 1, &[signed_at(net(), 2, 0, &action)]).unwrap();
    let path = detached_file(&dir, 16, digest);
    let (bytes, count) = staged_files(&dir.0.join("upgrades"));
    node.env.upgrade_objects.set_limits(bytes, count);
    assert_eq!(node.env.upgrade_objects.usage(), (bytes, count));
    let truncate = || write_mutable_fixture(&path, &[1, 0, 4, b'x']);
    truncate();
    assert!(matches!(node.stage(input.clone()), Err(Failure::Pending)));
    let prior = &node.nodes[&parent].state;
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let stage = node
        .env
        .stage_proposal(prior, &proposal, &mut Source, &mut attempted);
    assert!(matches!(stage, Err(Failure::Pending)));
    assert!(!attempted.lengths().contains_key(&(16, digest)));
    assert!(attempted.lengths().contains_key(&(46, transform_id)));
    assert!(
        attempted
            .lengths()
            .keys()
            .all(|(kind, _)| !(24..=27).contains(kind))
    );
    node.stage_upgrade_object(16, digest, &wrapper).unwrap();
    let checked = node
        .env
        .stage_proposal(prior, &proposal, &mut Source, &mut attempted)
        .unwrap();
    assert_eq!(attempted.lengths()[&(16, digest)], wrapper.len() as u64);
    assert_eq!(checked.candidate.unwrap().model_hash(), migration.candidate);
    let selected = node.stage(input).unwrap();
    let old_model = node.model().unwrap();
    let staged = node.nodes[&selected].state.clone();
    let live = staged.upgrades.live.values().next().unwrap();
    let mut plan = capacity::Plan::default();
    node.plan_activation(
        &mut plan,
        live,
        old_model.manifest(),
        false,
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let report = plan.report(node.env.capacity_source.as_ref()).unwrap();
    let base = staged.exams.active();
    let (result, observed) = input_allocations::measure_heap(|| -> Result<_> {
        let draw = base.migration_draw([0x61; 32])?;
        (0..nacre_exam::DRAW_ROWS)
            .map(|pos| {
                scoring::Job::load_from(&draw, pos, &mut node.source, |kind, ordinal, source| {
                    base.load_problem(kind, ordinal, source)
                })
            })
            .collect::<Result<Vec<_>>>()
    });
    let jobs = result.unwrap();
    assert_eq!(jobs.len(), nacre_exam::DRAW_ROWS);
    let layouts = capacity::manifest_memory(old_model.manifest())
        + capacity::manifest_memory(&candidate)
        + capacity::model_pin_memory(&candidate, node.env.store.root());
    let reserved = report.categories[&capacity::Category::Migration].additional_memory;
    assert!(
        observed.peak <= reserved.saturating_sub(layouts),
        "migration jobs peaked at {} bytes with {} reserved beside the layouts",
        observed.peak,
        reserved.saturating_sub(layouts),
    );
    eprintln!(
        "migration draw peak {} bytes with {} reserved beside the layouts",
        observed.peak,
        reserved - layouts,
    );
    assert_eq!(old_model.manifest(), zero);
    drop(jobs);
    let receipt = node.nodes[&selected].state.receipts[0].clone();
    assert_eq!(receipt.outcome, Outcome::Success);
    let child = ordinary(&node, selected, 1, &[]).unwrap();
    truncate();
    assert!(matches!(node.stage(child.clone()), Err(Failure::Pending)));
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert_eq!(parent_id(&node), parent);

    node.stage_upgrade_object(16, digest, &wrapper).unwrap();
    assert_eq!(std::fs::read(path).unwrap(), wrapper);
    assert_eq!(node.env.upgrade_objects.usage(), (bytes, count));
    assert_eq!(node.follow([]).unwrap().attach, vec![selected]);
    let head = node.stage(child).unwrap();
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    let state = node.tip().ledger.state().clone();
    drop(node);

    let reopened = open();
    assert_eq!(parent_id(&reopened), head);
    assert_eq!(reopened.checkpoint(), pin);
    assert_eq!(reopened.tip().ledger.state(), &state);
    assert_eq!(reopened.nodes[&selected].state.receipts[0], receipt);
    assert_eq!(reopened.env.upgrade_objects.usage(), (bytes, count));
}

#[test]
fn signed_windows_close_paid_and_unpaid_proposals() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let rules = &bundle.rules;
    let genesis = &bundle.genesis;
    let mut node = fund_amount(
        Coordinator::fixture(&dir.0, genesis, &table, Source, vec![]).unwrap(),
        100_000_000_000,
    );
    node.env.capacity_source = single_volume_capacity(&dir.0);
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let successor = table.with_values(&[(7, "BaseMax", 1)]).unwrap();
    node.stage_upgrade_object(32, successor.hash(), &successor.encode_to_vec())
        .unwrap();
    let next = RuleSet {
        parameters: successor.hash(),
        ..rules.clone()
    };
    let actions = [
        rules_proposal(&node, rules, rules, "paid timeout", 0, 4033, 8065),
        rules_proposal(&node, rules, &next, "winner", 1, 6049, 10081),
        rules_proposal(&node, rules, rules, "paid supersession", 2, 4033, 14113),
        rules_proposal(&node, rules, rules, "unpaid supersession", 3, 6049, 14113),
    ];
    let ids = actions.each_ref().map(Proposal::hash);
    let raw = actions.each_ref().map(proposal_action);
    let call =
        signed_actions_at_with_limit(net(), 2, 0, &raw.each_ref().map(Vec::as_slice), 8_000_000);
    let posted = node
        .stage(ordinary(&node, parent_id(&node), 1, &[call]).unwrap())
        .unwrap();
    let state = &node.nodes[&posted].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Success);
    let deposits = ids.map(|id| state.ledger.ledger().proposal(id).unwrap().unwrap().deposit);
    let owner = key();

    let reveal = |node: &mut Node, parent, height: u64, column, signals, extra: Option<&[u8]>| {
        let anchor = advance(node, parent, height - 18, 1);
        let before = node.nodes[&anchor].state.release.point.model;
        let model = node.env.store.read_manifest(before).unwrap();
        let edit = tiny_genesis::model_edit(&model, column, 1.0, false);
        let (registered, mut training) =
            tiny_genesis::register_for(node, anchor, &owner, &edit, None, None);
        let prior = advance(node, registered, height - 1, 1);
        if height == 4033 {
            training.set_signals(1);
            let stale =
                tiny_genesis::score_block(node, prior, &training, &owner, SENDER, None, false);
            assert!(matches!(
                node.stage(stale),
                Err(Failure::Invalid("inactive proposal signals"))
            ));
        }
        training.set_signals(signals);
        let input = tiny_genesis::score_block_with_posting(
            node, prior, &training, &owner, SENDER, None, false, extra,
        );
        let landed = node.stage(input).unwrap();
        assert_ne!(node.nodes[&landed].state.release.point.model, before);
        (prior, landed)
    };

    let (_, abstained) = reveal(&mut node, posted, 4033, 0, 0, None);
    let row = &node.nodes[&abstained].state.upgrades.live[&0].row;
    assert_eq!(row.yes, 0);
    assert!(row.total > 0);
    let (_, refunded) = reveal(&mut node, abstained, 6048, 1, 0b0101, None);
    let state = &node.nodes[&refunded].state;
    assert_eq!(
        state
            .upgrades
            .live
            .values()
            .filter(|l| l.row.refunded)
            .count(),
        2
    );
    let paid = advance(&mut node, refunded, 6049, 1);
    let ledger = |node: &Node, id: Hash| node.nodes[&id].state.ledger.ledger().clone();
    let balance = |node: &Node, id| ledger(node, id).spendable(SENDER).unwrap();
    assert_eq!(
        balance(&node, paid) - balance(&node, refunded),
        2 * PROPOSAL_PRINCIPAL
    );
    let before_timeout = advance(&mut node, paid, 8063, 1);
    let timed_out = advance(&mut node, before_timeout, 8064, 1);
    assert!(ledger(&node, timed_out).proposal(ids[0]).unwrap().is_none());
    assert_eq!(
        balance(&node, timed_out) - balance(&node, before_timeout),
        deposits[0]
    );

    let later = rules_proposal(
        &node,
        rules,
        rules,
        "defined in deciding block",
        4,
        16129,
        18145,
    );
    let later_id = later.hash();
    let call = signed_at(net(), 10080, 1, &proposal_action(&later));
    let (before, decided) = reveal(&mut node, timed_out, 10080, 2, 0b0010, Some(&call));
    let state = &node.nodes[&decided].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Success);
    assert_eq!(state.upgrades.live.len(), 1);
    assert_eq!(state.upgrades.live[&1].row.activation, Some(12097));
    let closed = ledger(&node, decided);
    assert!(closed.proposal(ids[2]).unwrap().is_none());
    let later_deposit = closed.proposal(later_id).unwrap().unwrap().deposit;
    let fee = nacre_rewards::base_fee(
        node.nodes[&before].state.ledger.state().base_rate,
        state.receipts[0].units,
    )
    .unwrap();
    assert_eq!(
        balance(&node, decided),
        balance(&node, before) + deposits[2] - PROPOSAL_PRINCIPAL - later_deposit - fee
    );
    let paid = advance(&mut node, decided, 10081, 1);
    assert_eq!(
        balance(&node, paid) - balance(&node, decided),
        3 * PROPOSAL_PRINCIPAL + deposits[3] + later_deposit
    );
    assert!(ledger(&node, paid).proposal(ids[3]).unwrap().is_none());
    assert!(ledger(&node, paid).proposal(later_id).unwrap().is_none());
    assert_eq!(
        ledger(&node, paid)
            .proposal(ids[1])
            .unwrap()
            .unwrap()
            .principal,
        0
    );

    let before_drift = advance(&mut node, paid, 12095, 1);
    let nonce = ledger(&node, before_drift)
        .account(SENDER)
        .unwrap()
        .unwrap()
        .lanes[0];
    let mut transfer = vec![0];
    [1u8; 32].encode(&mut transfer);
    [0u8; 32].encode(&mut transfer);
    1u128.encode(&mut transfer);
    let calls: Vec<_> = (nonce..nonce + 45)
        .map(|nonce| signed_at(net(), 12096, nonce, &transfer))
        .collect();
    let drifted = node
        .stage(ordinary(&node, before_drift, 1, &calls).unwrap())
        .unwrap();
    let prior = &node.nodes[&drifted].state;
    assert_eq!(prior.ledger.state().base_rate, 2);
    let prepared = node
        .env
        .prepare_activation(&node.cursors[&drifted], prior, net(), &mut Source)
        .unwrap()
        .unwrap();
    assert!(prepared.comparison.is_none());
    assert_eq!(prepared.prior.outcome, TransitionOutcome::Failed);
    let fresh = rules_proposal(
        &node,
        rules,
        rules,
        "fresh ID on freed bit",
        4,
        16129,
        18145,
    );
    let calls = [later, fresh.clone()].each_ref().map(proposal_action);
    let nonce = nonce + 45;
    let calls = [
        signed_actions_at_with_fee(net(), 12097, nonce, &[&calls[0]], 500_000, 2),
        signed_actions_at_with_fee(net(), 12097, nonce + 1, &[&calls[1]], 500_000, 2),
    ];
    let input =
        payment_with_failed_transition(&node, drifted, SENDER, &calls, Some(prepared.prior))
            .unwrap();
    let failed = node.stage(input).unwrap();
    let child = &node.nodes[&failed].state;
    assert_eq!(child.receipts[0].outcome, Outcome::Reverted(0));
    assert_eq!(child.receipts[1].outcome, Outcome::Success);
    assert_eq!(child.upgrades.live[&4].row.id, fresh.hash());
    assert!(ledger(&node, failed).proposal(ids[1]).unwrap().is_none());
}

#[test]
fn signed_proposal_locks_and_activates_branch_parameters() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        eprintln!("pinned tokenizer files are required for this staging vector");
        return;
    }
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let g = bundle.genesis.clone();
    let mut node = fund_amount(
        Coordinator::fixture(&dir.0, &g, &table, Source, vec![]).unwrap(),
        50_000_000_000,
    );
    node.env.capacity_source = single_volume_capacity(&dir.0);
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let mut next = bundle.rules;
    let table = table
        .with_values(&[
            (7, "Maturity", 50),
            (7, "BaseMax", 1),
            (6, "SampleNumerator", 2),
        ])
        .unwrap();
    next.parameters = table.hash();
    next.predecessor = g.rules;
    let spec = b"maturity fifty";
    next.spec_hash = h(HashContext::UpgradeSpec, spec);
    let next_id = next.hash();
    node.stage_upgrade_object(32, next.parameters, &table.encode_to_vec())
        .unwrap();
    node.stage_upgrade_object(41, next_id, &next.encode_to_vec())
        .unwrap();
    let zero = bundle.zero_model;
    let mut oracle = parity_section(4);
    Hash::decode(&mut oracle).unwrap();
    conformance::blob(&mut oracle); // Production manifest grammar vector.
    let manifest = conformance::blob(&mut oracle);
    let candidate = Manifest::decode(manifest).unwrap();
    let coefficients = u128::from(u64::decode(&mut oracle).unwrap());
    let count = VarU64::decode(&mut oracle).unwrap().0;
    let transform = b"mapping zero with unchanged model layout";
    let transform_id = h(HashContext::MigrationTransform, transform);
    let mut inventory = Vec::new();
    let mut staging_bytes = manifest.len().try_into().unwrap();
    let mut staging_parts = 1;
    for _ in 0..count {
        let id = Hash::decode(&mut oracle).unwrap();
        let elements = u32::decode(&mut oracle).unwrap() as usize;
        let offset = u32::decode(&mut oracle).unwrap() as usize;
        let mut field = vec![0; elements * 4];
        field[4 * offset..4 * (offset + 1)].copy_from_slice(oracle.take(4).unwrap());
        let chunk = nacre_store::Chunk::new(field).unwrap();
        assert_eq!(chunk.digest(), id);
        let wire = chunk.encode().unwrap();
        let mut entry = id.to_vec();
        (chunk.data().len() as u32).encode(&mut entry);
        inventory.push(entry);
        staging_bytes += wire.len() as u64;
        staging_parts += wire.len().div_ceil(1 << 20) as u64;
        node.stage_upgrade_object(16, id, &wire).unwrap();
    }
    assert_eq!(oracle.remaining(), 0);
    let migration = Migration {
        old_rules: g.rules,
        candidate: candidate.model_hash(),
        transform: transform_id,
        comparison: g.rules,
        inventory: merkle_root(&inventory),
        staging_bytes,
        staging_parts,
        mapping: 0,
    };
    let migration_bytes = migration.encode_to_vec();
    let artifact = h(HashContext::Migration, &migration_bytes);
    node.stage_upgrade_object(17, candidate.model_hash(), manifest)
        .unwrap();
    node.stage_upgrade_object(45, artifact, &migration_bytes)
        .unwrap();
    node.stage_upgrade_object(46, transform_id, transform)
        .unwrap();
    let mut roots = vec![
        next_id,
        next.spec_hash,
        next.formats,
        next.parameters,
        next.tokenizer,
        next.scorer,
        next.pool,
        next.guards,
        next.reward_table,
        artifact,
    ];
    roots.sort();
    let proposal = Proposal {
        kind: ProposalKind::Migration,
        title: BoundedString::new(String::new()).unwrap(),
        spec: next.spec_hash,
        base: g.rules,
        successor: next_id,
        artifact: Some(artifact),
        roots: SortedSet::new(roots).unwrap(),
        bit: 0,
        start: 6049,
        timeout: 8065,
        activation_delay: 1,
    };
    let pid = proposal.hash();
    let mut action = vec![50];
    proposal.encode(&mut action);
    let p = parent_id(&node);
    let common = advance(&mut node, p, 2980, 1);
    let p = advance(&mut node, common, 2998, 1);
    let miner = tiny_genesis::mining_key();
    let mut setup = vec![42];
    setup.extend(miner.public_key().unwrap().to_nbe());
    let grant_limit = 100_000_000u128;
    grant_limit.encode(&mut setup);
    let p = node
        .stage(ordinary(&node, p, 1, &[signed_at(net(), 2999, 0, &setup)]).unwrap())
        .unwrap();
    let grant = node.nodes[&p]
        .state
        .ledger
        .ledger()
        .mining_grant(SENDER)
        .unwrap()
        .unwrap()
        .id;
    let call = signed_at(net(), 3000, 1, &action);
    let mut pending = ordinary(&node, p, 1, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&pending.header).unwrap();
    pending.body = [&[6, 0, 0, 1][..], &call, &[0, 0, 0]].concat();
    header.body_id = h(HashContext::BlockBody, &pending.body);
    header.package_bytes = pending.body.len() as u64;
    header.part_root = merkle_root(&[&pending.body]);
    header.tx_count = 1;
    // Body decoding must reach the staged dependency check before checking the
    // claimed receipt roots and the final State.
    header.tx_root = [7; 32];
    header.witness_root = [8; 32];
    header.receipt_root = [9; 32];
    let cursor = &node.cursors[&p];
    pending.header =
        crate::work::mine_for_test(header, &cursor.next_work_key().unwrap()).encode_to_vec();
    assert!(matches!(node.stage(pending), Err(Failure::Pending)));
    node.stage_upgrade_object(43, next.spec_hash, spec).unwrap();
    let prior = &node.nodes[&p].state;
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let mut catalogs = upgrade::Catalogs::new(&prior.rules.order);
    node.env.prepare_catalog(
        &proposal,
        &mut Source,
        &mut catalogs,
        &prior.upgrades,
        prior.exams.active(),
        prior.catalog_stage,
    );
    node.env
        .consume_proposal(prior, &proposal, &mut Source, &mut attempted, &catalogs)
        .unwrap();
    let mut cached = prior.as_ref().clone();
    cached.catalog_stage = |_, _, _| panic!("completed catalog was staged on a repeat posting");
    let mut repeat = proposal.clone();
    repeat.title = BoundedString::new("Same catalog in a different proposal".into()).unwrap();
    node.env.prepare_catalog(
        &repeat,
        &mut Source,
        &mut catalogs,
        &cached.upgrades,
        cached.exams.active(),
        cached.catalog_stage,
    );
    node.env
        .consume_proposal(&cached, &repeat, &mut Source, &mut attempted, &catalogs)
        .unwrap();

    let mut invalid_payment = vec![0];
    [11u8; 32].encode(&mut invalid_payment);
    [0u8; 32].encode(&mut invalid_payment);
    0u128.encode(&mut invalid_payment);
    let reverted = signed_actions_at(net(), 3000, 1, &[&action, &invalid_payment]);
    let reverted = node
        .stage(ordinary(&node, p, 1, &[reverted]).unwrap())
        .unwrap();
    let reverted = &node.nodes[&reverted].state;
    assert_eq!(
        reverted.receipts[0].outcome,
        nacre_ledger::Outcome::Reverted(1)
    );
    assert!(reverted.upgrades.live.is_empty());
    assert!(reverted.ledger.ledger().proposal(pid).unwrap().is_none());
    let proposal_units = reverted.receipts[0].units;

    // Use a sibling with a checked bounty opening and a tagged regular edit.
    let test = nacre_ledger::BountyTest(
        nacre_codec::List::new(vec![nacre_ledger::BountySequence {
            ids: nacre_codec::List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let terms = nacre_ledger::BountyTerms {
        amount: 100_000,
        test_commitment: test.hash(),
        test_cost_units: 72_000_000_000_000,
        min_gain: 1,
        open_until: 2999,
        reveal_by: 3015,
    };
    let mut open = vec![22];
    terms.encode(&mut open);
    let opening = signed_at(net(), 2981, 0, &open);
    let tx = SignedTx::read(
        &mut Reader::new(&opening),
        node.env.rules.terms.authority_policy(),
    )
    .unwrap();
    let bounty_id = nacre_ledger::CreationCounter::new(h(HashContext::Tx, tx.core), 0)
        .allocate_object(nacre_ledger::ObjectSpace::Bounty, |_, _| false)
        .unwrap();
    let opened = node
        .stage(ordinary(&node, common, 1, &[opening]).unwrap())
        .unwrap();
    let master = key();
    let (a, registration) = tiny_genesis::register_for(
        &mut node,
        opened,
        &master,
        &tiny_genesis::model_edit(&zero, 0, 1.0, false),
        None,
        Some(bounty_id),
    );
    let before_landing = advance(&mut node, a, 2998, 1);
    let tagged = tiny_genesis::score_block(
        &node,
        before_landing,
        &registration,
        &master,
        SENDER,
        None,
        false,
    );
    let tagged = node.stage(tagged).unwrap();
    let record = node.nodes[&tagged]
        .state
        .ledger
        .ledger()
        .bounty(bounty_id)
        .unwrap()
        .unwrap();
    assert_eq!(record.tags.as_slice().len(), 1);

    let mut reveal = vec![23];
    bounty_id.encode(&mut reveal);
    test.encode(&mut reveal);
    let mixed = signed_actions_at(net(), 3000, 1, &[&action, &reveal, &invalid_payment]);
    let mixed = node
        .stage(ordinary(&node, tagged, 1, &[mixed]).unwrap())
        .unwrap();
    let mixed = &node.nodes[&mixed].state;
    assert_eq!(
        mixed.receipts[0].outcome,
        nacre_ledger::Outcome::Reverted(2)
    );
    assert!(mixed.receipts[0].units > proposal_units + 16 * reveal.len() as u64 + 1000);
    assert!(mixed.budget.auxiliary_work > 0);
    assert!(mixed.upgrades.live.is_empty());
    assert!(mixed.ledger.ledger().proposal(pid).unwrap().is_none());
    assert_eq!(
        mixed.ledger.ledger().bounty(bounty_id).unwrap(),
        Some(record)
    );

    let posted = node.stage(ordinary(&node, p, 1, &[call]).unwrap()).unwrap();
    let state = &node.nodes[&posted].state;
    assert_eq!(state.receipts[0].outcome, nacre_ledger::Outcome::Success);
    assert_eq!(state.upgrades.live[&0].row.id, pid);
    let entry = state.ledger.ledger().proposal(pid).unwrap().unwrap();
    assert_eq!(entry.principal, PROPOSAL_PRINCIPAL);
    assert!(
        state
            .ledger
            .ledger()
            .account(SENDER)
            .unwrap()
            .unwrap()
            .locked_deposit
            >= entry.deposit
    );

    // Advance the actual checked branch through proposal start. Supply the
    // two accepted gains directly at the journal boundary to isolate tally
    // arithmetic from the independent regular scoring vectors.
    let before_vote = advance(&mut node, posted, 8063, 1);
    let boundary_input = ordinary(&node, before_vote, 1, &[]).unwrap();
    let mut template = nacre_ledger::ScoreTemplate::decode_exact(
        &boundary_input.header[..crate::HEADER_PREFIX_BYTES],
    )
    .unwrap();
    let voting = node.stage(boundary_input).unwrap();
    let old = &node.nodes[&before_vote].state;
    let cursor = node.prefix(before_vote).unwrap();
    let mut journal = old
        .ledger
        .begin_height(
            &old.rules.terms,
            BlockContext {
                net: net(),
                genesis: g.hash(),
                parent: before_vote,
                pool: g.pool,
                kind: BlockKind::Ordinary(attempt(net(), cursor.opening().unwrap().0)),
            },
        )
        .unwrap();
    let mut book = old.upgrades.clone();
    let before_close = journal.ledger().root();
    let closing = book
        .finish(8064, [(1, 90000), (0, 10000)], journal.ledger())
        .unwrap();
    journal.defer_proposal_closing(closing);
    assert_eq!(journal.ledger().root(), before_close);
    assert_eq!(book.live[&0].row.lock, Some(8065));
    assert_eq!(book.live[&0].row.activation, Some(10081));
    let terms = nacre_ledger::BountyTerms {
        amount: 400_000,
        test_commitment: [9; 32],
        test_cost_units: 100_000_000_000_000,
        min_gain: 1,
        open_until: 10078,
        reveal_by: 10082,
    };
    assert!(terms.test_cost_units <= 2 * old.rules.order.capacity().score_unit / 10);
    bounty::check_schedule(&book, &terms, &cursor).unwrap();
    for (changes, compatible) in [
        (&[(8, "ScoreDeposit", 100_001)][..], true),
        (&[(7, "FeeTarget", 1024), (7, "FeeLimit", 2048)][..], false),
    ] {
        let changed_table = table.with_values(changes).unwrap();
        let changed = RuleSet {
            parameters: changed_table.hash(),
            ..next.clone()
        };
        let mut alternative = Proposal {
            successor: changed.hash(),
            ..proposal.clone()
        };
        let mut roots = proposal.roots.as_slice().to_vec();
        roots.retain(|id| *id != next_id && *id != table.hash());
        roots.extend([alternative.successor, changed_table.hash()]);
        roots.sort_unstable();
        alternative.roots = SortedSet::new(roots).unwrap();
        node.stage_upgrade_object(32, changed_table.hash(), &changed_table.encode_to_vec())
            .unwrap();
        node.stage_upgrade_object(41, changed.hash(), &changed.encode_to_vec())
            .unwrap();
        let mut schedule = upgrade::Book::default();
        let staged = node
            .env
            .stage_proposal(
                old,
                &alternative,
                &mut Source,
                &mut upgrade::Attempted::new(&old.rules.order),
            )
            .unwrap();
        schedule
            .post(&alternative, staged, &old.rules.order)
            .unwrap();
        schedule.live.get_mut(&0).unwrap().row.activation = Some(10081);
        assert_eq!(
            bounty::check_schedule(&schedule, &terms, &cursor).is_ok(),
            compatible
        );
        assert!(
            bounty::check_schedule(
                &schedule,
                &nacre_ledger::BountyTerms {
                    reveal_by: 10080,
                    ..terms
                },
                &cursor,
            )
            .is_ok()
        );
    }
    let event = LedgerKey::Proposal(pid).due_key(8065).unwrap();
    assert!(journal.ledger().get(&event).unwrap().is_none());
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: old.release.point.model,
        minimum: old.ledger.state().minimum,
        upgrade: book.commitment(g.rules).unwrap(),
        producer: template.producer,
    };
    template.state = journal.preview_state(close).unwrap().hash();
    let closed = journal.close(close, &template, None, 0).unwrap();
    assert!(closed.settled.ledger().get(&event).unwrap().is_some());
    let mut snapshot = node.nodes[&voting].state.as_ref().clone();
    snapshot.ledger = closed.settled;
    snapshot.upgrades = book;
    node.nodes.get_mut(&voting).unwrap().state = Arc::new(snapshot);

    let paid = advance(&mut node, voting, 8065, 1);
    assert_eq!(
        node.nodes[&paid]
            .state
            .ledger
            .ledger()
            .proposal(pid)
            .unwrap()
            .unwrap()
            .principal,
        0
    );
    let fork_parent = advance(&mut node, paid, 10079, 1);
    let parent = advance(&mut node, fork_parent, 10080, 1);
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, parent);
    let time = pin.order.median_at(0).unwrap() + 600_000 * 10081;
    let (produced, _, _) = node
        .prepare_empty_block(pin.snapshot(), SENDER, time)
        .unwrap();
    let envelope = HeaderEnvelope::decode_framed(&produced.header).unwrap();
    let measured = envelope.fields();
    assert_eq!(measured.item_count, nacre_exam::DRAW_ROWS as u64);
    let outcome = if measured.rules == next_id {
        assert_eq!(measured.model, candidate.model_hash());
        TransitionOutcome::Active
    } else {
        assert_eq!(measured.rules, g.rules);
        assert_eq!(measured.model, zero.model_hash());
        TransitionOutcome::Failed
    };
    let transition = Transition {
        proposal: pid,
        artifact: Some(artifact),
        outcome,
        rules: measured.rules,
        model: measured.model,
        minimum: pin
            .ledger()
            .state()
            .minimum
            .min(if outcome == TransitionOutcome::Active {
                candidate.stats().parameters
            } else {
                u128::MAX
            }),
    };
    assert_eq!(&produced.body[5..37], &transition.hash());

    let parent_state = &node.nodes[&parent].state;
    let mut input = ordinary(&node, parent, 1, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let transition = Transition {
        proposal: pid,
        artifact: Some(artifact),
        outcome: TransitionOutcome::Active,
        rules: next_id,
        model: candidate.model_hash(),
        minimum: parent_state.ledger.state().minimum,
    };
    assert!(matches!(
        node.stage(input.clone()),
        Err(Failure::Invalid("migration row count"))
    ));
    let parent_state = &node.nodes[&parent].state;
    let order = &node.cursors[&parent];
    let mut drifted = parent_state.as_ref().clone();
    let mut state = drifted.ledger.state().clone();
    state.base_rate = 2;
    drifted.ledger =
        SettledLedger::from_state(10080, 0, state, drifted.ledger.ledger().clone()).unwrap();
    let failed = node
        .env
        .activation(order, &drifted, net(), &header, &mut vec![], &mut Source)
        .unwrap()
        .unwrap();
    assert_eq!(failed.transition.outcome, TransitionOutcome::Failed);
    assert_eq!(failed.transition.rules, g.rules);
    assert!(failed.panel.is_none() && failed.selected.is_none());

    let mut retained = parent_state.as_ref().clone();
    retained.catalog_stage = |_, _, _| panic!("completed catalog was staged again at activation");
    let prepared = node
        .env
        .prepare_activation(order, &retained, net(), &mut Source)
        .unwrap()
        .unwrap();
    let comparison = prepared.comparison.unwrap();
    let draw = comparison.draw;
    let endpoint = scoring::Endpoint::load(&node.env.store, &zero).unwrap();
    let mut results = Vec::new();
    let mut item_ids = Vec::new();
    for (pos, (row, job)) in draw.items().iter().zip(comparison.jobs).enumerate() {
        let (baseline, generated) = job.run_with_history(&endpoint, row.row.kind, None).unwrap();
        let item = body::Item {
            comparison: 0,
            position: pos as u16,
            kind: row.row.kind,
            ordinal: row.ordinal,
            child: body::Score {
                value: baseline.value,
                checks: baseline.checks.clone(),
            },
            baseline,
            histories: (row.row.kind >= 17).then(|| {
                let ids = nacre_codec::List::new(generated).unwrap();
                [ids.clone(), ids]
            }),
        };
        item_ids.push(item.digest(draw.hash(), &zero, &candidate));
        results.push(item);
    }
    header.rules = next_id;
    header.parameters = table.hash();
    header.model = transition.model;
    header.item_root = merkle_root(&item_ids);
    header.item_count = results.len() as u64;
    input.body = [&[6, 0, 0, 0, 1][..], &transition.hash(), &[0]].concat();
    VarU64(results.len() as u64).encode(&mut input.body);
    for row in &results {
        row.encode(&mut input.body);
    }
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    header.part_root = merkle_root(&[&input.body]);
    header.producer = SENDER;
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let j = parent_state
        .ledger
        .begin_height_with_upgrades(
            &terms,
            BlockContext {
                net: net(),
                genesis: g.hash(),
                parent,
                pool: g.pool,
                kind: BlockKind::Activation { migration: true },
            },
            Some(pid),
            &[],
        )
        .unwrap();
    header.bond = j.score_bond(SENDER).unwrap();
    let bond = header.bond;
    assert!(bond > 0);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: transition.model,
        minimum: transition.minimum,
        upgrade: nacre_rules::UpgradeState::genesis(next_id).hash(),
        producer: SENDER,
    };
    header.state = j
        .preview_state_with_mining(close, Some(grant))
        .unwrap()
        .hash();
    let mut core = header.encode_to_vec();
    core.truncate(crate::HEADER_PREFIX_BYTES);
    core.extend(grant);
    let purpose = SigningPurpose::ScoreAttest;
    let message = nacre_crypto::SigningMessage::from_digest(
        net(),
        purpose,
        &purpose.hash_unsigned_core(&core),
    );
    let mut proof = grant.to_vec();
    proof.extend(miner.sign(&message).unwrap().to_nbe().unwrap());
    header.score_auth = Some(crate::ScoreAuthority::new(proof).unwrap());
    input.header =
        crate::work::mine_for_test(header, &order.next_work_key().unwrap()).encode_to_vec();
    let mut evidence = vec![2, 0];
    h(HashContext::BlockHeader, &input.header).encode(&mut evidence);
    results[0].encode(&mut evidence);
    ListProof::build(&item_ids, 0)
        .unwrap()
        .encode(&mut evidence);
    filing::Claim::read(
        &node.env,
        order,
        parent_state,
        &input,
        &evidence,
        &mut Source,
        true,
    )
    .unwrap();
    let mut ancestry = vec![6, 0];
    parent.encode(&mut ancestry);
    ancestry.push(1);
    ancestry.extend(&input.header);
    let active = BlockHeader::decode_exact(&input.header).unwrap().id();
    assert!(matches!(
        node.verify_ancestry(&ancestry, active),
        Err(Failure::Pending)
    ));
    let parent_input = node.retained_input(parent).unwrap();
    let parent_order = node.cursors.remove(&parent).unwrap();
    let parent_entry = node.nodes.remove(&parent).unwrap();
    let parent_rank = (parent_entry.state.chainwork, Reverse(parent));
    assert!(node.ranked.remove(&parent_rank));
    let mut before_missing = parent_order.clone();
    before_missing.truncate(10079).unwrap();
    assert!(node.cursors.insert(fork_parent, before_missing).is_none());
    let before = archive_sizes(&dir.0);
    let admission = node
        .plan_snapshot_capacity(0, 0, &[parent_input, input.clone()], Some((active, 10081)))
        .unwrap();
    assert_eq!(admission.report.fit(), capacity::Fit::Fits);
    let preview = admission.target.unwrap().state;
    drop(admission.store);
    assert_eq!(preview.rules.order.value(7, "Maturity"), 50);
    assert_eq!(preview.release.point.model, candidate.model_hash());
    assert_eq!(archive_sizes(&dir.0), before);
    node.cursors.remove(&fork_parent).unwrap();
    node.nodes.insert(parent, parent_entry);
    node.cursors.insert(parent, parent_order);
    node.ranked.insert(parent_rank);

    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    let Err(Failure::CapacityPending(report)) = node.stage(input.clone()) else {
        panic!("migration must wait before activation");
    };
    assert!(report.categories[&capacity::Category::Migration].logical > 0);
    assert_eq!(
        report.categories[&capacity::Category::Migration].additional_disk,
        0
    );
    assert_eq!(archive_sizes(&dir.0), before);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let order = node.history_containing(parent, header.height - 1).unwrap();
    let (plan, _) = node
        .plan_stage_capacity(
            &node.nodes[&parent].state,
            order,
            &header,
            &input,
            true,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    let report = plan.report(node.env.capacity_source.as_ref()).unwrap();
    let bound = report.additional_memory;
    assert!(report.categories[&capacity::Category::Migration].additional_memory > 0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(bound - 1),
        disk: Some(u128::MAX),
    });
    let retry_input = input.clone();
    assert!(matches!(
        node.stage(retry_input),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);

    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(bound),
        disk: Some(u128::MAX),
    });
    let (staged, usage) = input_allocations::measure_heap(|| node.stage(input));
    assert_eq!(staged.unwrap(), active);
    assert!(usage.peak <= bound);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    node.verify_ancestry(&ancestry, active).unwrap();
    let child = ordinary(&node, active, 1, &[]).unwrap();
    let child_id = BlockHeader::decode_exact(&child.header).unwrap().id();
    ancestry[34] = 2;
    ancestry.extend(&child.header);
    node.verify_ancestry(&ancestry, child_id).unwrap();
    let state = &node.nodes[&active].state;
    assert_eq!(preview.ledger.state(), state.ledger.state());
    assert_eq!(preview.receipts, state.receipts);
    assert_eq!(state.delivery, Delivery::default());
    assert_eq!(state.parent_delivery.coefficients, coefficients);
    let mining = state.ledger.ledger().mining_grant(SENDER).unwrap().unwrap();
    assert_eq!(mining.locked, bond);
    assert_eq!(state.rules.order.value(7, "Maturity"), 50);
    assert!(state.ledger.ledger().proposal(pid).unwrap().is_none());

    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), active);
    let before = node.read(Select::Height(10080)).unwrap();
    assert!(matches!(
        before.training_wire(10081),
        Err(Failure::NotFound)
    ));
    let after = node.read(Select::Head).unwrap();
    assert!(matches!(after.training_wire(10081), Err(Failure::NotFound)));
    let next_training = after.training_wire(10082).unwrap();
    assert_eq!(next_training.attempt.anchor, active);
    assert_eq!(next_training.attempt.trial, 0);
    assert_eq!(
        next_training.authority,
        nacre_ledger::AuthorityPolicy::from_table(&table).unwrap()
    );
    let report = node.budget_status(Some(active)).unwrap();
    assert_eq!(report.endpoint_work.len(), 2);
    let checks = report.checks.unwrap();
    assert_eq!(checks.sampled_classes, Some([59, 4, 32, 2]));
    assert_eq!(checks.checked_rows, Some(97));
    assert_eq!(report.selected.checked_package_parts, 1);
    assert_eq!(report.available_package_parts, Some(1));
    assert_eq!(report.selected.regular_work, 0);
    let entry = &node.nodes[&active];
    assert!(report.operation_delivery.is_empty());
    assert_eq!(
        report.selected.auxiliary_work,
        report.endpoint_work.iter().sum()
    );
    assert_eq!(
        report.selected.position_work,
        report.selected.positions * nacre_rules::capacity::POSITION_COST
    );
    assert_eq!(report.selected.total_work(), entry.state.score_work);
    let full = BudgetChecks::for_panel(
        entry.panel.as_ref().unwrap(),
        entry.header().unwrap(),
        &entry.state.rules.order,
        123,
        Some(&items::CheckPlan::All),
    )
    .unwrap();
    assert_eq!(full.local_work, Some(report.selected.total_work() + 123));
    assert_eq!(full.checked_rows, Some(nacre_exam::DRAW_ROWS as u64));
    let nonce = node.nodes[&fork_parent]
        .state
        .ledger
        .ledger()
        .account(SENDER)
        .unwrap()
        .unwrap()
        .lanes[0];
    let mut transfer = vec![0];
    [1u8; 32].encode(&mut transfer);
    [0u8; 32].encode(&mut transfer);
    1u128.encode(&mut transfer);
    let calls: Vec<_> = (nonce..nonce + 45)
        .map(|nonce| signed_at(net(), 10080, nonce, &transfer))
        .collect();
    let rival = node
        .stage(ordinary(&node, fork_parent, 2, &calls).unwrap())
        .unwrap();
    let prior = &node.nodes[&rival].state;
    let order = &node.cursors[&rival];
    assert_eq!(prior.ledger.state().base_rate, 2);
    let drift = node
        .env
        .prepare_activation(order, prior, net(), &mut Source)
        .unwrap()
        .unwrap();
    assert!(drift.comparison.is_none());
    assert_eq!(drift.prior.outcome, TransitionOutcome::Failed);
    let mut input = ordinary(&node, rival, 2, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let journal = prior
        .ledger
        .begin_height_with_upgrades(
            &prior.rules.terms,
            BlockContext {
                net: net(),
                genesis: g.hash(),
                parent: rival,
                pool: g.pool,
                kind: BlockKind::Activation { migration: false },
            },
            Some(pid),
            &[],
        )
        .unwrap();
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: prior.release.point.model,
        minimum: prior.ledger.state().minimum,
        upgrade: nacre_rules::UpgradeState::genesis(g.rules).hash(),
        producer: header.producer,
    };
    header.state = journal.preview_state(close).unwrap().hash();
    input.body = [&[6, 0, 0, 0, 1][..], &drift.prior.hash(), &[0, 0]].concat();
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    header.part_root = merkle_root(&[&input.body]);
    input.header =
        crate::work::mine_for_test(header, &order.next_work_key().unwrap()).encode_to_vec();
    let rival_input = node.retained_input(rival).unwrap();
    let rival_order = node.cursors.remove(&rival).unwrap();
    let rival_entry = node.nodes.remove(&rival).unwrap();
    let rank = (rival_entry.state.chainwork, Reverse(rival));
    assert!(node.ranked.remove(&rank));
    let before = archive_sizes(&dir.0);
    // The first missing height raises the base rate. The second runs the
    // scheduled activation under that new state and retains the old rules.
    let report = node
        .snapshot_capacity(0, &[rival_input, input.clone()])
        .unwrap();
    assert_eq!(report.fit(), capacity::Fit::Fits);
    assert_eq!(archive_sizes(&dir.0), before);
    node.nodes.insert(rival, rival_entry);
    node.cursors.insert(rival, rival_order);
    node.ranked.insert(rank);
    let failed = node.stage(input).unwrap();
    let ahead = advance(&mut node, failed, 10082, 2);
    let change = node.follow([]).unwrap();
    assert_eq!(change.common_height, 10079);
    assert_eq!(change.detach, [active, parent]);
    assert_eq!(change.attach, [rival, failed, ahead]);
    let tip = node.tip();
    assert_eq!(tip.release.point.model, zero.model_hash());
    assert_eq!(tip.rules.order.value(7, "Maturity"), 100);
    assert!(tip.ledger.ledger().proposal(pid).unwrap().is_none());
    let restored = tip.ledger.ledger().mining_grant(SENDER).unwrap().unwrap();
    assert_eq!((restored.free, restored.locked), (grant_limit, 0));
    assert_eq!(node.nodes[&failed].state.score_work, 0);

    let tip = advance(&mut node, active, 10104, 1);
    assert_eq!(
        node.nodes[&tip].state.parent_delivery.coefficients,
        coefficients
    );
    assert_eq!(node.cursors[&tip].finalized_from(10080).unwrap(), 10080);
    let tip = advance(&mut node, tip, 10105, 1);
    assert_eq!(node.cursors[&tip].finalized_from(10080).unwrap(), 10081);
    let tip = advance(&mut node, tip, 10106, 1);
    let returned = node.nodes[&tip]
        .state
        .ledger
        .ledger()
        .mining_grant(SENDER)
        .unwrap()
        .unwrap();
    assert_eq!((returned.free, returned.locked), (grant_limit, 0));

    // Connect the installed embedding with a final norm gain and rewrite
    // the migrated head in the first regular improvement.
    let mut edit = tiny_genesis::model_edit(&candidate, 0, 0.25, false);
    edit.operations.remove(0);
    let (a, registration) = tiny_genesis::register_for(&mut node, tip, &master, &edit, None, None);
    let before_landing = advance(&mut node, a, 10123, 1);
    let regular = tiny_genesis::score_block(
        &node,
        before_landing,
        &registration,
        &master,
        SENDER,
        None,
        false,
    );
    let landed = node.stage(regular).unwrap();
    let state = &node.nodes[&landed].state;
    let delivery = state.delivery;
    assert!(delivery.draw_positions > 0);
    assert_eq!(
        delivery.score_work,
        (coefficients + state.parent_delivery.coefficients) * delivery.draw_positions
    );
    assert_eq!(delivery.bytes, 8);
    assert_eq!(delivery.positions, 2);
    assert_eq!(delivery.registrations, 1);
    assert_eq!(delivery.productive_destinations, 2);
    assert_eq!(delivery.productive_bytes, 8);
    assert!(state.budget.points[0] < nacre_rules::capacity::FULL_POINTS);
}

#[test]
fn stale_signal_cannot_follow_a_reused_bit() {
    assert_eq!(
        upgrade::signal_mask(
            &BTreeMap::from([(0, [1; 32])]),
            &BTreeMap::from([(0, [2; 32])])
        ),
        0
    );
}

#[test]
fn unscheduled_transition_cannot_earn_work() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let p = node.tip();
    let parent = p.release.block_id;
    let mut input = ordinary(&node, parent, 1, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let transition = Transition {
        proposal: [0; 32],
        artifact: Some([0; 32]),
        outcome: TransitionOutcome::Active,
        rules: [7; 32],
        model: p.release.point.model,
        minimum: p.ledger.state().minimum,
    };
    header.rules = transition.rules;
    input.body = [&[6, 0, 0, 0, 1][..], &transition.hash(), &[0, 0]].concat();
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    header.part_root = merkle_root(&[&input.body]);
    input.header = mine(header);
    assert!(matches!(
        node.stage(input),
        Err(Failure::Invalid("activation schedule"))
    ));
    assert_eq!(node.tip().release.block_id, parent);
    assert_eq!(node.tip().chainwork, 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_retained_proposal_inputs() {
    use crate::node::descriptor_tests::{at, check, child};

    let name = concat!(
        module_path!(),
        "::descriptor_shortage_in_retained_proposal_inputs"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    for reached in [true, false] {
        let dir = Temp::new();
        let reopen = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]);
        let mut node = reopen().unwrap();
        let origin = parent_id(&node);
        let parent = advance(&mut node, origin, 1, 1);
        node.follow([]).unwrap();
        let rules = &bundle.rules;
        if local.is_dir() {
            stage_predecessor(&node, &bundle, &dir.0, &local);
        } else if reached {
            // The successful fixture posting needs the three pinned artifacts.
            continue;
        } else {
            node.stage_upgrade_object(41, rules.hash(), &rules.encode_to_vec())
                .unwrap();
        }
        let posting = rules_proposal(&node, rules, rules, "retained rules", 1, 4033, 6049);
        let action = proposal_action(&posting);
        let (call, outcome, steps): (_, _, &[_]) = if reached {
            (
                signed_at(net(), 2, 0, &action),
                Outcome::Success,
                &[
                    "detached open",
                    "refresh open",
                    "refresh clone",
                    "refresh sync",
                ],
            )
        } else {
            (
                signed_actions_at(net(), 2, 0, &[&failed_transfer(), &action]),
                Outcome::Reverted(0),
                &["detached open"],
            )
        };
        let head = node
            .stage(ordinary(&node, parent, 1, &[call]).unwrap())
            .unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.tip().receipts[0].outcome, outcome);
        drop(node);
        for &stage in steps {
            for free in 0..=2 {
                let result = at(stage, free, reopen);
                let name = if reached {
                    stage
                } else {
                    "skipped speculative open"
                };
                if let Some(recovered) = check(name, free, usize::from(reached), result) {
                    assert_eq!(recovered.tip().release.block_id, head);
                    assert_eq!(recovered.tip().receipts[0].outcome, outcome);
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn running_exam_and_proposal_reservations_retry_after_disk_shortage() {
    use super::super::{archive::with_disk_sample, upgrade::StagingReads};
    use nacre_exam::ObjectKind;

    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    with_disk_sample(
        |_, bytes| Ok(u128::from(bytes)),
        || {
            let dir = Temp::new();
            let mut node = Coordinator::fixture(
                &dir.0,
                &bundle.genesis,
                &table,
                CatalogPublisher::default(),
                vec![],
            )
            .unwrap();
            let marker = dir.0.join("exam/length.v1");
            let length = dir.0.join("exam/objects.v1");
            for (index, delta) in [-1, 0, 1].into_iter().enumerate() {
                for size in [4, ObjectKind::Suites.max_bytes() + 1] {
                    let raw = vec![index as u8; size];
                    let id = node.source.publisher_mut().publish(ObjectKind::Suites, raw);
                    let key = ObjectKey::new(ObjectKind::Suites, id);
                    let before = std::fs::metadata(&length).unwrap().len();
                    let mut append = || {
                        node.source
                            .stage_copy_metered(key, size, &mut StagingReads::default())
                            .map_err(|error| node.env.input_error(error.into()))
                    };
                    let added = tiny_genesis::disk_boundary("exam", delta, &mut append);
                    if delta < 0 {
                        assert!(matches!(
                            added,
                            Err(Failure::DiskShortage { required, available })
                                if available + 1 == required
                        ));
                        assert_eq!(std::fs::metadata(&length).unwrap().len(), before);
                        assert!(append().unwrap().is_some());
                    } else {
                        assert!(added.unwrap().is_some());
                    }

                    let before = std::fs::read(&marker).unwrap();
                    let result = tiny_genesis::disk_boundary("exam", delta, || node.follow([]));
                    if delta < 0 {
                        assert!(matches!(
                            result,
                            Err(Failure::DiskShortage {
                                required: 8,
                                available: 7
                            })
                        ));
                        assert_eq!(std::fs::read(&marker).unwrap(), before);
                        node.follow([]).unwrap();
                    } else {
                        result.unwrap();
                    }
                    assert_ne!(std::fs::read(&marker).unwrap(), before);
                }
            }

            let origin = parent_id(&node);
            let parent = advance(&mut node, origin, 1, 1);
            node.stage_upgrade_object(41, bundle.genesis.rules, &bundle.rules.encode_to_vec())
                .unwrap();
            let guards = node.source.publisher_mut().publish(
                ObjectKind::Suites,
                vec![0x51; ObjectKind::Suites.max_bytes() + 1],
            );
            let proposal = rules_proposal(
                &node,
                &bundle.rules,
                &RuleSet {
                    pool: [0x42; 32],
                    guards,
                    ..bundle.rules.clone()
                },
                "oversized suites",
                1,
                4033,
                6049,
            );
            let call = signed_at(net(), 2, 0, &proposal_action(&proposal));
            for (producer, delta) in (1..).zip([-1, 0, 1]) {
                let input = ordinary(&node, parent, producer, std::slice::from_ref(&call)).unwrap();
                let id = BlockHeader::decode_exact(&input.header).unwrap().id();
                let staged =
                    tiny_genesis::disk_boundary("upgrades", delta, || node.stage(input.clone()));
                if delta < 0 {
                    assert!(matches!(staged, Err(Failure::DiskShortage { .. })));
                    assert!(!node.nodes.contains_key(&id));
                    assert!(!dir.0.join("upgrades/pending").exists());
                    assert_eq!(node.stage(input).unwrap(), id);
                } else {
                    assert_eq!(staged.unwrap(), id);
                }
                assert_eq!(
                    node.nodes[&id].state.receipts[0].outcome,
                    Outcome::Reverted(0)
                );
            }
        },
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn staged_objects_and_proposal_transcripts_retry_on_the_running_node() {
    use crate::node::descriptor_tests::{at, child, fail_sync};
    use std::fs;

    let name = concat!(
        module_path!(),
        "::staged_objects_and_proposal_transcripts_retry_on_the_running_node"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);

    #[derive(Clone, Copy, Debug)]
    enum Row {
        Descriptors(usize),
        Sync(&'static str, i32, bool),
    }
    impl Row {
        fn run<T>(self, operation: impl FnOnce() -> T) -> T {
            match self {
                Self::Descriptors(free) => at("upgrade publication", free, operation),
                Self::Sync(stage, errno, complete) => fail_sync(stage, errno, complete, operation),
            }
        }

        fn errno(self) -> Option<i32> {
            match self {
                Self::Descriptors(0 | 1) => Some(24),
                Self::Descriptors(_) => None,
                Self::Sync(_, errno, _) => Some(errno),
            }
        }

        fn published(self) -> bool {
            matches!(
                self,
                Self::Descriptors(2..) | Self::Sync("staged directory", _, _)
            )
        }

        fn check<T>(self, result: Result<T>) {
            match (self.errno(), result.err()) {
                (Some(expected), Some(Failure::Io(error))) => {
                    assert_eq!(error.raw_os_error(), Some(expected), "{self:?}");
                }
                (None, None) => {}
                (_, error) => panic!("{self:?}: {error:?}"),
            }
        }

        fn retry<T>(self, operation: impl FnOnce() -> T) -> T {
            if self.published() {
                // Publication already has its space. A failed measurement
                // cannot stop an identical retry from confirming the name.
                archive::with_disk_sample(
                    |path, _| {
                        assert!(!path.ends_with("upgrades"), "remeasured staged bytes");
                        nacre_store::disk_preflight(path)
                    },
                    operation,
                )
            } else {
                operation()
            }
        }
    }

    for row in [
        Row::Descriptors(0),
        Row::Descriptors(1),
        Row::Descriptors(2),
        Row::Descriptors(3),
        Row::Sync("staged file", 28, false),
        Row::Sync("staged directory", 5, false),
        Row::Sync("staged directory", 28, true),
    ] {
        let dir = Temp::new();
        let mut node = Coordinator::fixture(
            &dir.0,
            &bundle.genesis,
            &table,
            CatalogPublisher::default(),
            vec![],
        )
        .unwrap();
        let upgrades = dir.0.join("upgrades");
        let raw = b"staged upgrade document";
        let document = h(HashContext::UpgradeSpec, raw);
        let object = detached_file(&dir, 43, document);
        let put = || node.stage_upgrade_object(43, document, raw);

        row.check(row.run(put));
        assert_eq!(object.exists(), row.published(), "{row:?}");
        assert!(!upgrades.join("pending").exists());
        row.retry(put).unwrap();
        assert_eq!(fs::read(&object).unwrap(), raw);
        assert_eq!(node.env.upgrade_objects.usage(), (raw.len() as u64, 1));
        println!(
            "detached object {row:?}: errno={:?}, visible={}, retry=true",
            row.errno(),
            row.published()
        );

        if !local.is_dir() {
            continue;
        }
        let origin = parent_id(&node);
        let parent = advance(&mut node, origin, 1, 1);
        stage_predecessor(&node, &bundle, &dir.0, &local);
        let pool = replace_pool(node.source.publisher_mut(), &bundle.rules, 1);
        let proposal = rules_proposal(
            &node,
            &bundle.rules,
            &RuleSet {
                pool,
                ..bundle.rules.clone()
            },
            "retry catalog publication",
            1,
            4033,
            6049,
        );
        let call = signed_at(net(), 2, 0, &proposal_action(&proposal));
        let input = ordinary(&node, parent, 1, &[call]).unwrap();
        let id = BlockHeader::decode_exact(&input.header).unwrap().id();
        let transcripts = || {
            fs::read_dir(&upgrades)
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| {
                    entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(b"catalog-")
                })
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        };

        // The fixture builder stages the proposal while constructing its
        // witness. Start the publication test with no derived transcript.
        let built = transcripts();
        assert_eq!(built.len(), 1);
        fs::remove_file(&built[0]).unwrap();

        row.check(row.run(|| node.stage(input.clone())));
        assert_eq!(transcripts().len(), usize::from(row.published()), "{row:?}");
        assert_eq!(node.nodes.contains_key(&id), row.errno().is_none());
        assert!(!upgrades.join("pending").exists());
        let published = row.published().then(|| {
            let path = &transcripts()[0];
            (fs::read(path).unwrap(), fs::metadata(path).unwrap())
        });
        assert_eq!(row.retry(|| node.stage(input)).unwrap(), id);
        let paths = transcripts();
        assert_eq!(paths.len(), 1);
        if let Some((bytes, metadata)) = published {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::read(&paths[0]).unwrap(), bytes);
            assert_eq!(fs::metadata(&paths[0]).unwrap().ino(), metadata.ino());
        }
        assert_eq!(node.nodes[&id].state.receipts[0].outcome, Outcome::Success);
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), id);
        assert!(!upgrades.join("pending").exists());
        println!(
            "proposal transcript {row:?}: errno={:?}, visible={}, retry=true",
            row.errno(),
            row.published()
        );
    }
}

#[test]
fn live_proposal_callback_retries() {
    use replay::callback_tests::READ_FAILURES;

    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let _work = crate::work::test_work();
    let _funds = fixture_funds(50_000_000_000);
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let proposal = rules_proposal(&node, rules, rules, "callback rules", 1, 4033, 6049);
    let txs = [signed_at(net(), 2, 0, &proposal_action(&proposal))];

    let input = ordinary(&node, parent, 0x51, &txs).unwrap();
    let id = BlockHeader::decode_exact(&input.header).unwrap().id();
    let document = detached_file(&dir, 43, proposal.spec);
    let bytes = std::fs::read(&document).unwrap();
    std::fs::remove_file(&document).unwrap();
    let missing = node.stage(input.clone());
    println!("proposal document missing: {missing:?}");
    assert!(matches!(missing, Err(Failure::Pending)));
    assert!(!node.nodes.contains_key(&id));
    node.stage_upgrade_object(43, proposal.spec, &bytes)
        .unwrap();
    assert_eq!(node.stage(input).unwrap(), id);
    assert_eq!(node.nodes[&id].state.receipts[0].outcome, Outcome::Success);

    for (index, failure) in READ_FAILURES.into_iter().enumerate() {
        let producer = index as u8;
        failure.check("proposal model pin", || {
            ordinary(&node, parent, producer, &txs)
        });
        let input = ordinary(&node, parent, producer, &txs).unwrap();
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        let id = header.id();
        let records = std::fs::read_dir(dir.0.join("chain")).unwrap().count();
        failure.check("proposal model pin", || node.stage(input.clone()));
        assert_eq!(node.tip().release.block_id, parent);
        assert!(!node.nodes.contains_key(&id));
        assert!(!node.inputs.contains_key(&id));
        assert_eq!(
            std::fs::read_dir(dir.0.join("chain")).unwrap().count(),
            records
        );
        assert!(node.tip().upgrades.live.is_empty());
        assert_eq!(node.stage(input).unwrap(), id);
        let state = &node.nodes[&id].state;
        assert_eq!(state.receipts[0].outcome, Outcome::Success);
        assert_eq!(state.ledger.state().hash(), header.state);
        assert_eq!(state.upgrades.live[&1].row.id, proposal.hash());
        println!("proposal {failure:?}: retry matched the clean posting");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn rejected_proposal_precedes_later_catalog_sync_failure() {
    use crate::node::descriptor_tests::fail_sync;

    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    if !local.is_dir() {
        return;
    }
    let _work = crate::work::test_work();
    let _funds = fixture_funds(50_000_000_000);
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = Coordinator::fixture(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogPublisher::default(),
        vec![],
    )
    .unwrap();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    stage_predecessor(&node, &bundle, &dir.0, &local);
    let rules = &bundle.rules;
    let invalid_table = [1, 0, 0];
    let parameters = h(HashContext::Parameters, &invalid_table);
    node.stage_upgrade_object(32, parameters, &invalid_table)
        .unwrap();
    let pool = replace_pool(node.source.publisher_mut(), rules, 1);
    let next = RuleSet {
        parameters,
        pool,
        ..rules.clone()
    };
    let proposal = rules_proposal(&node, rules, &next, "invalid parameters", 1, 4033, 6049);
    let txs = [signed_at(net(), 2, 0, &proposal_action(&proposal))];

    let clean = ordinary(&node, parent, 1, &txs).unwrap();
    let result = fail_sync("staged file", 5, false, || node.stage(clean));
    println!("invalid parameters with catalog sync failure: {result:?}");
    let id = result.unwrap();
    let state = &node.nodes[&id].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Reverted(0));
    assert!(state.upgrades.live.is_empty());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn invalid_filing_and_skipped_proposal_keep_their_verdicts() {
    use crate::node::descriptor_tests::{at, child};

    let name = concat!(
        module_path!(),
        "::invalid_filing_and_skipped_proposal_keep_their_verdicts"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let _funds = fixture_funds(50_000_000_000);
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    let rules = &bundle.rules;
    node.stage_upgrade_object(41, rules.hash(), &rules.encode_to_vec())
        .unwrap();
    let proposal = rules_proposal(&node, rules, rules, "skipped rules", 1, 4033, 6049);
    let skipped = signed_actions_at(
        net(),
        2,
        1,
        &[&failed_transfer(), &proposal_action(&proposal)],
    );

    let mut filing = vec![55, 2, 0];
    let target = [0x51; 32];
    target.encode(&mut filing);
    let score = || body::Score {
        value: 0,
        checks: nacre_codec::List::new(vec![]).unwrap(),
    };
    body::Item {
        comparison: 1,
        position: 1544,
        kind: 17,
        ordinal: 0,
        baseline: score(),
        child: score(),
        histories: Some([
            nacre_codec::List::new(vec![0; 64]).unwrap(),
            nacre_codec::List::new(vec![0; 64]).unwrap(),
        ]),
    }
    .encode(&mut filing);
    ListProof::new(0, 1544, vec![[0; 32]; 11])
        .unwrap()
        .encode(&mut filing);
    let (_, item, proof) = filing::read_proof(&filing[1..]).unwrap();
    assert!(!filing::evidence_bounds(&item, &proof));
    let txs = [signed_at(net(), 2, 0, &filing), skipped];
    let control = ordinary(&node, parent, 1, &txs).unwrap();
    let with_pressure = at("detached open", 0, || ordinary(&node, parent, 1, &txs)).unwrap();
    assert_eq!(with_pressure.header, control.header);
    let id = at("detached open", 0, || node.stage(with_pressure)).unwrap();
    let state = &node.nodes[&id].state;
    assert_eq!(
        state.receipts.iter().map(|r| r.outcome).collect::<Vec<_>>(),
        [Outcome::Reverted(0), Outcome::Reverted(0)]
    );
    assert!(node.verdict(target, 0).is_none());
    assert!(state.upgrades.live.is_empty());
    println!(
        "skipped proposal and invalid filing: {:?}",
        state.receipts.iter().map(|r| r.outcome).collect::<Vec<_>>()
    );
}

#[test]
fn live_replay_adapters_keep_native_and_measured_failures() {
    use std::io;

    let dir = Temp::new();
    let node = dir.current_node();
    let env = &node.env;
    assert!(!env.recovering);
    for errno in [5, 13, 23, 24, 28] {
        let native = || io::Error::from_raw_os_error(errno);
        for result in [
            env.store_error(nacre_store::Error::Io(native())),
            env.edit_error(nacre_edit::Error::Io(native())),
            env.edit_error(nacre_edit::Error::Store(nacre_store::Error::Io(native()))),
            env.input_error(Failure::Io(native())),
        ] {
            assert!(matches!(result, Failure::Io(error) if error.raw_os_error() == Some(errno)));
        }
    }
    assert!(matches!(
        env.store_error(nacre_store::Error::Unavailable([0; 32])),
        Failure::Pending
    ));
    assert!(matches!(
        env.input_error(Failure::Io(io::Error::from(io::ErrorKind::NotFound))),
        Failure::Pending
    ));
    let measured = || nacre_store::Error::Capacity {
        required: 2,
        available: 1,
    };
    for result in [
        env.store_error(measured()),
        env.edit_error(nacre_edit::Error::Store(measured())),
        env.input_error(measured().into()),
    ] {
        assert!(matches!(
            result,
            Failure::DiskShortage {
                required: 2,
                available: 1
            }
        ));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_proposal_catalog_replay() {
    use crate::node::descriptor_tests::{RESERVATION_DESCRIPTORS, at, check, child};

    let name = concat!(
        module_path!(),
        "::descriptor_shortage_in_proposal_catalog_replay"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let _funds = fixture_funds(50_000_000_000);
    let open = |publisher| Coordinator::fixture(&dir.0, &bundle.genesis, &table, publisher, vec![]);
    let mut node = open(CatalogPublisher::default()).unwrap();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.stage_upgrade_object(41, bundle.genesis.rules, &bundle.rules.encode_to_vec())
        .unwrap();

    let exam = dir.0.join("exam");
    let marker_path = exam.join("length.v1");
    let marker = std::fs::read(&marker_path).unwrap();
    let data = exam.join("objects.v1");
    let length = std::fs::metadata(&data).unwrap().len();
    let suites = vec![0x51; 1_048_577];
    let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Suites, &suites);
    let proposal = rules_proposal(
        &node,
        &bundle.rules,
        &RuleSet {
            pool: [0x42; 32],
            guards: key.id,
            ..bundle.rules.clone()
        },
        "oversized suites",
        1,
        4033,
        6049,
    );
    node.source.publisher_mut().0.insert(key, suites.clone());
    let call = signed_at(net(), 2, 0, &proposal_action(&proposal));
    let head = node
        .stage(ordinary(&node, parent, 1, &[call]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Reverted(0));
    drop(node);
    for (stage, limit) in [
        ("catalog transcript", 1),
        ("oversized exam append", RESERVATION_DESCRIPTORS),
        ("legacy open", 1),
    ] {
        for free in [limit - 1, limit, limit + 1] {
            std::fs::write(&marker_path, &marker).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&data)
                .unwrap()
                .set_len(length)
                .unwrap();
            let mut publisher = CatalogPublisher::default();
            if stage == "legacy open" {
                std::fs::write(detached_file(&dir, key.kind as u8, key.id), &suites).unwrap();
            } else {
                publisher.0.insert(key, suites.clone());
            }
            let result = at(stage, free, || open(publisher));
            if let Some(recovered) = check(stage, free, limit, result) {
                assert_eq!(recovered.tip().release.block_id, head);
                assert_eq!(recovered.tip().receipts[0].outcome, Outcome::Reverted(0));
            }
        }
    }

    // The existing journal forces startup to revisit proposal staging.
    // Measured shortages must survive the retained completion and replay's
    // transaction callback, including on an already published branch.
    for delta in [-1, 0, 1] {
        let before = std::fs::read_dir(dir.0.join("chain")).unwrap().count();
        std::fs::write(&marker_path, &marker).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&data)
            .unwrap()
            .set_len(length)
            .unwrap();
        let targeted = std::rc::Rc::new(std::cell::Cell::new(None));
        let required = targeted.clone();
        let recovered = super::super::archive::with_disk_sample(
            move |path, bytes| {
                if path.ends_with("upgrades") && targeted.get().is_none() {
                    targeted.set(Some(bytes));
                    Ok(u128::from(bytes.checked_add_signed(delta).unwrap()))
                } else {
                    nacre_store::disk_preflight(path)
                }
            },
            || open(CatalogPublisher::default()),
        );
        let bytes = u128::from(required.get().expect("proposal transcript was reserved"));
        if delta < 0 {
            let error = recovered.err().expect("proposal shortage must stop replay");
            let measurement = match error {
                Failure::Io(error) => error.downcast::<Failure>().unwrap(),
                error => error,
            };
            assert!(matches!(
                measurement,
                Failure::DiskShortage { required, available }
                    if required == bytes && available == bytes - 1
            ));
            assert_eq!(std::fs::read(&marker_path).unwrap(), marker);
            assert_eq!(
                std::fs::read_dir(dir.0.join("chain")).unwrap().count(),
                before
            );
            assert!(!dir.0.join("upgrades/pending").exists());
        } else {
            assert_eq!(recovered.unwrap().tip().release.block_id, head);
        }
        println!(
            "proposal transcript delta={delta}: required={bytes}, admitted={}",
            delta >= 0
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_legacy_pool_fetch_and_exam_append() {
    use crate::node::descriptor_tests::{RESERVATION_DESCRIPTORS, at, check, child};

    let name = concat!(
        module_path!(),
        "::descriptor_shortage_in_legacy_pool_fetch_and_exam_append"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    use nacre_exam::ObjectKind;
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let key = ObjectKey::new(ObjectKind::Pool, bundle.genesis.pool);
    let raw = Source.fetch(key, usize::MAX).unwrap().unwrap();
    for free in 0..=2 {
        let dir = Temp::new();
        std::fs::create_dir_all(dir.0.join("upgrades")).unwrap();
        std::fs::write(detached_file(&dir, key.kind as u8, key.id), &raw).unwrap();
        let other = |requested, size| {
            if requested == key {
                Ok(None)
            } else {
                Source.fetch(requested, size)
            }
        };
        let result = at("legacy open", free, || {
            Coordinator::fixture(&dir.0, &bundle.genesis, &table, other, vec![])
        });
        if let Some(node) = check("legacy Pool fetch", free, 1, result) {
            assert_eq!(node.tip().release.block_id, bundle.genesis.hash());
        }
    }

    for errno in [None, Some(23), Some(24)] {
        let dir = Temp::new();
        let publisher = |requested, size| {
            if requested != key {
                return Source.fetch(requested, size);
            }
            match errno {
                Some(errno) => Err(archive::catalog_io(std::io::Error::from_raw_os_error(
                    errno,
                ))),
                None => Ok(None),
            }
        };
        let result = Coordinator::fixture(&dir.0, &bundle.genesis, &table, publisher, vec![]);
        match (errno, result.err()) {
            (Some(errno), Some(Failure::Io(error))) => {
                assert_eq!(error.raw_os_error(), Some(errno))
            }
            (None, Some(Failure::Pending)) => {}
            (_, other) => panic!("missing legacy copy or typed publisher error: {other:?}"),
        }
    }

    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    for free in [
        RESERVATION_DESCRIPTORS - 1,
        RESERVATION_DESCRIPTORS,
        RESERVATION_DESCRIPTORS + 1,
    ] {
        let case = Temp::new();
        std::fs::create_dir(&case.0).unwrap();
        let mut publisher = CatalogPublisher::default();
        let id = publisher.publish(ObjectKind::Blob, b"catalog probe".to_vec());
        let key = ObjectKey::new(ObjectKind::Blob, id);
        let mut archive = CatalogArchive::new(&case.0, publisher, true, false).unwrap();
        let mut reads = upgrade::StagingReads::default();
        let result = at("ordinary exam append", free, || {
            archive.stage_copy_metered(key, key.kind.max_bytes(), &mut reads)
        });
        if let Some(copy) = check(
            "ordinary exam append",
            free,
            RESERVATION_DESCRIPTORS,
            result.map_err(Failure::from),
        ) {
            assert!(copy.is_some());
        }
    }
}

/// Stage a mapping-zero migration closure and return its proposal.
pub(super) fn migration_proposal<S: CatalogSource>(
    node: &Coordinator<S, Fixture>,
    bundle: &nacre_rules::GenesisBundle,
    title: &str,
    bit: u8,
) -> (Proposal, Hash) {
    let mut proposal = rules_proposal(node, &bundle.rules, &bundle.rules, title, bit, 6049, 8065);
    let zero = &bundle.zero_model;
    let elements = zero.tensors()[0].geometry().chunk_elements(0).unwrap();
    let mut payload = vec![0; elements * 4];
    payload[..4].copy_from_slice(&1f32.to_le_bytes());
    let chunk = nacre_store::Chunk::new(payload).unwrap();
    let digest = chunk.digest();
    let wrapper = chunk.encode().unwrap();
    let candidate = Manifest::build(zero.config().clone(), |tensor, geometry, ordinal| {
        if tensor.name == "embed_tokens.weight" && ordinal == 0 {
            Ok(digest)
        } else {
            nacre_store::zero_hash(geometry.chunk_elements(ordinal)?)
        }
    })
    .unwrap();
    let manifest = candidate.encode().unwrap();
    let mut field = digest.to_vec();
    (4 * elements as u32).encode(&mut field);
    let transform = b"mapping zero";
    let transform_id = h(HashContext::MigrationTransform, transform);
    let migration = Migration {
        old_rules: bundle.genesis.rules,
        candidate: candidate.model_hash(),
        transform: transform_id,
        comparison: bundle.genesis.rules,
        inventory: merkle_root(&[field]),
        staging_bytes: (manifest.len() + wrapper.len()) as u64,
        staging_parts: 2,
        mapping: 0,
    };
    let raw = migration.encode_to_vec();
    let artifact = h(HashContext::Migration, &raw);
    node.stage_upgrade_object(45, artifact, &raw).unwrap();
    node.stage_upgrade_object(46, transform_id, transform)
        .unwrap();
    node.stage_upgrade_object(17, migration.candidate, &manifest)
        .unwrap();
    node.stage_upgrade_object(16, digest, &wrapper).unwrap();
    let mut roots = proposal.roots.into_inner();
    roots.push(artifact);
    roots.sort_unstable();
    proposal.roots = SortedSet::new(roots).unwrap();
    proposal.kind = ProposalKind::Migration;
    proposal.artifact = Some(artifact);
    (proposal, transform_id)
}

/// Check local admission for tag 50 on the published tip.
#[test]
fn proposal_stage() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer");
    assert!(
        local.is_dir(),
        "proposal_stage needs the pinned tokenizer at .local/inputs/tokenizer"
    );
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let rules = &bundle.rules;
    // Durable fixture funding, so the posted block replays after a restart.
    let _funds = fixture_funds(100_000_000_000);
    let open = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
    let mut node = open();
    let origin = parent_id(&node);
    let funded = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), funded);
    stage_predecessor(&node, &bundle, &dir.0, &local);

    // All three kinds pass with their complete staged closure.
    let rules_kind = rules_proposal(&node, rules, rules, "stage rules", 0, 6049, 8065);
    let mut data_kind = rules_proposal(&node, rules, rules, "stage rule data", 1, 6049, 8065);
    data_kind.kind = ProposalKind::RuleData;
    let later_rules = rules_proposal(&node, rules, rules, "stage after restart", 3, 6049, 8065);
    let (migration_kind, transform) = migration_proposal(&node, &bundle, "stage migration", 2);
    for proposal in [&rules_kind, &data_kind, &migration_kind, &later_rules] {
        let staged = node.check_proposal_staging(proposal, SENDER).unwrap();
        assert_eq!(staged.id, proposal.hash());
        assert!(staged.objects > 0 && staged.bytes > 0, "{staged:?}");
        assert!(staged.supported);
    }

    // A missing closure object is reported as pending data, not admitted.
    let spec = detached_file(&dir, 43, data_kind.spec);
    let saved = std::fs::read(&spec).unwrap();
    std::fs::remove_file(&spec).unwrap();
    assert!(matches!(
        node.check_proposal_staging(&data_kind, SENDER),
        Err(Failure::Pending)
    ));
    let unstaged = Proposal {
        successor: [7; 32],
        roots: SortedSet::new({
            let mut roots = rules_kind.roots.clone().into_inner();
            roots.retain(|root| *root != rules_kind.successor);
            roots.push([7; 32]);
            roots.sort_unstable();
            roots
        })
        .unwrap(),
        bit: 4,
        ..rules_kind.clone()
    };
    assert!(matches!(
        node.check_proposal_staging(&unstaged, SENDER),
        Err(Failure::Pending)
    ));
    node.stage_upgrade_object(43, data_kind.spec, &saved)
        .unwrap();

    // An account that cannot cover the principal is refused before staging.
    assert!(matches!(
        node.check_proposal_staging(&data_kind, [7; 32]),
        Err(Failure::Invalid("proposal principal"))
    ));

    // A posted ID is never admitted again, and its bit is reserved.
    let action = proposal_action(&rules_kind);
    let parent = parent_id(&node);
    let input = ordinary(&node, parent, 1, &[signed_at(net(), 2, 0, &action)]).unwrap();
    let posted = node.stage(input).unwrap();
    assert_eq!(
        node.nodes[&posted].state.receipts[0].outcome,
        Outcome::Success
    );
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), posted);
    {
        let pin = node.read(Select::Head).unwrap();
        let live = pin.upgrade_proposals().unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].state.id, rules_kind.hash());
        assert_eq!(live[0].entry.principal, PROPOSAL_PRINCIPAL);
        assert!(pin.proposal_seen(rules_kind.hash()));
    }
    assert!(matches!(
        node.check_proposal_staging(&rules_kind, SENDER),
        Err(Failure::Invalid("repeated proposal"))
    ));
    let same_bit = Proposal {
        bit: 0,
        ..data_kind.clone()
    };
    assert!(matches!(
        node.check_proposal_staging(&same_bit, SENDER),
        Err(Failure::Invalid("proposal bit in use"))
    ));

    // Restart: verified staged bytes of every kind are restored from the
    // staging store, and the posted ID stays seen on the branch.
    drop(node);
    let node = open();
    assert_eq!(parent_id(&node), posted);
    for proposal in [&data_kind, &migration_kind, &later_rules] {
        node.check_proposal_staging(proposal, SENDER).unwrap();
    }
    assert!(matches!(
        node.check_proposal_staging(&rules_kind, SENDER),
        Err(Failure::Invalid("repeated proposal"))
    ));

    // A staged object that no longer matches its digest is not restored.
    drop(node);
    write_mutable_fixture(&detached_file(&dir, 46, transform), b"altered transform");
    let node = open();
    assert!(
        node.check_proposal_staging(&migration_kind, SENDER)
            .is_err()
    );
    node.check_proposal_staging(&data_kind, SENDER).unwrap();
}
