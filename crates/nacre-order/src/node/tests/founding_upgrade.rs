//! Upgrade proposals on a disposable founding network (10, 16 Founding
//! catalog): an ordinary rules change stages, posts, activates and replays
//! under the founding catalog; no proposal can change a founding term.

use super::founding_network::*;
use super::upgrades::proposal_action;
use super::*;
use crate::BlockVersion;
use nacre_codec::{BoundedString, SortedSet};
use nacre_rules::{FoundingBundle, Proposal, ProposalKind, RuleSet};

/// Stage the installed founding RuleSet and its typed dependencies on
/// `node` under the founding network's `dir`.
pub(super) fn stage_founding_predecessor(node: &FoundingNode, bundle: &FoundingBundle, dir: &Path) {
    let local = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    for pin in nacre_rules::ARTIFACTS {
        std::fs::copy(local.join(pin.name), dir.join("upgrades").join(pin.name)).unwrap();
    }
    let rules = &bundle.rules;
    node.stage_upgrade_object(41, bundle.genesis.rules, &rules.encode_to_vec())
        .unwrap();
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
    let definitions =
        nacre_rules::DEFINITION_PATHS.map(|name| std::fs::read(spec.join(name)).unwrap());
    for (entry, raw) in bundle.formats().catalog().iter().zip(&definitions) {
        node.stage_upgrade_object(44, entry.definition, raw)
            .unwrap();
    }
    node.stage_upgrade_object(42, rules.formats, &bundle.formats().encode_to_vec())
        .unwrap();
    let scorer = nacre_rules::ScorerBundle::pinned().unwrap();
    for (kind, name, id) in [
        (33, "RewardTable", rules.reward_table),
        (34, "Tokenizer", rules.tokenizer),
        (36, "Scorer", rules.scorer),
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

/// A Rules proposal from the installed founding RuleSet to `table`.
pub(super) fn founding_proposal(
    node: &FoundingNode,
    bundle: &FoundingBundle,
    table: &ParameterTable,
    title: &str,
) -> Proposal {
    let mut next = RuleSet {
        parameters: table.hash(),
        ..bundle.rules.clone()
    };
    next.predecessor = bundle.genesis.rules;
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
    node.stage_upgrade_object(32, table.hash(), &table.encode_to_vec())
        .unwrap();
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
        bit: 0,
        start: 4033,
        timeout: 8065,
        activation_delay: 1,
    }
}

#[test]
fn founding_rules_proposal_stages_on_the_founding_catalog() {
    let _work = crate::work::test_work();
    let chain = FoundingNet::new();
    let (bundle, mut source) = founding_bundle(&chain.table);
    stage_founding_predecessor(&chain.a, &bundle, &chain.dirs[0].0);
    let base = chain.table.value(7, "CommitBase").unwrap();
    let next = chain
        .table
        .with_values(&[(7, "CommitBase", base + 1)])
        .unwrap();
    assert!(next.is_founding());
    let proposal = founding_proposal(&chain.a, &bundle, &next, "Change CommitBase");
    let prior = chain.a.tip();
    let staged = chain.a.env.stage_proposal(
        &prior,
        &proposal,
        &mut source,
        &mut upgrade::Attempted::new(&prior.rules.order),
    );
    let staged = staged.unwrap();
    staged.check_support().unwrap();
}

/// Produce every block from genesis, including a signed vote and the
/// scheduled child. A peer and a restarted node derive the same state.
#[test]
fn upgrade_producer_replays_a_founding_rules_activation_from_genesis() {
    const POST: u64 = 3000;
    const START: u64 = 6049;
    const LOCK: u64 = 8065;
    const ACTIVATION: u64 = 10081;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(30_000_000_000);
    let mut chain = FoundingNet::new();
    let capacity = single_volume_capacity(&chain.dirs[0].0);
    chain.a.env.capacity_source = capacity.clone();
    chain.b.env.capacity_source = capacity.clone();
    let (bundle, _) = founding_bundle(&chain.table);
    let base = chain.table.value(7, "CommitBase").unwrap();
    let next = chain
        .table
        .with_values(&[(7, "CommitBase", base + 1)])
        .unwrap();
    // A changed fixed founding date: a valid founding table, but an
    // immutable term no proposal may change.
    let fixed = chain
        .table
        .with_values(&[(7, "Maturity", 101), (6, "Retain", 200)])
        .unwrap();
    let proposals: Vec<_> = [&chain.a, &chain.b]
        .into_iter()
        .zip(&chain.dirs)
        .map(|(node, dir)| {
            stage_founding_predecessor(node, &bundle, &dir.0);
            let mut proposal = founding_proposal(node, &bundle, &next, "Change CommitBase");
            proposal.start = START;
            proposal.timeout = LOCK;
            let mut refused = founding_proposal(node, &bundle, &fixed, "Change Maturity");
            refused.start = START;
            refused.timeout = LOCK;
            (proposal, refused)
        })
        .collect();
    let (proposal, refused) = &proposals[0];
    assert_eq!(proposals[0], proposals[1]);

    // Record every block. Between milestones, buffer journal commits,
    // advance the producer's read head with the recovery publication path
    // and let the follower stage a batch.
    let advance_to = |chain: &mut FoundingNet, height| {
        #[cfg(not(windows))]
        for archive in [&mut chain.a.archive, &mut chain.b.archive] {
            archive.buffer_fixture_commits(true);
        }
        while chain.a.tip().ledger.height() < height {
            let (input, _) = produce(&chain.a, [0x73; 32], &[]);
            let id = chain.a.stage(input.clone()).unwrap();
            assert_eq!(chain.b.stage(input).unwrap(), id);
            let order = &chain.a.cursors[&id];
            let depth = order.finalized_from(chain.a.published.pin.0).unwrap();
            let pin = (depth, order.id_at(depth).unwrap());
            chain.a.switch(id, Some(pin)).unwrap();
            assert_eq!(
                chain.a.tip().ledger.state(),
                chain.b.nodes[&id].state.ledger.state()
            );
        }
        #[cfg(not(windows))]
        for archive in [&mut chain.a.archive, &mut chain.b.archive] {
            archive.buffer_fixture_commits(false);
        }
    };
    advance_to(&mut chain, POST - 1);
    let post = signed_tx3(&chain.a, 0, POST, 500_000, &[&proposal_action(proposal)]);
    let id = tx_id(&chain.a, &post);
    let (_, posted) = chain.advance(&[post]);
    assert_eq!(posted.included, [id]);
    assert_eq!(posted.receipts[0].outcome, Outcome::Success);
    let live = |node: &FoundingNode| {
        node.read(Select::Head)
            .unwrap()
            .upgrade_proposal(proposal.hash())
            .unwrap()
            .unwrap()
    };
    assert_eq!(live(&chain.a).0.principal, nacre_rules::PROPOSAL_PRINCIPAL);

    let invalid = signed_tx3(&chain.a, 1, POST + 1, 500_000, &[&proposal_action(refused)]);
    let (_, omitted) = chain.advance(&[invalid]);
    assert!(omitted.included.is_empty());
    assert_eq!(
        omitted.omitted,
        [(0, super::super::producer::transactions::Omission::Inclusion)]
    );
    assert!(
        !chain
            .a
            .read(Select::Head)
            .unwrap()
            .proposal_seen(refused.hash())
    );

    advance_to(&mut chain, START);
    let edit = PledgedEdit::new(&chain.a);
    chain.register(&edit);
    let order = &chain.a.published_order;
    let before_landing = order.trial_at(edit.start).unwrap().heights.b - 1;
    advance_to(&mut chain, before_landing);
    let mut inputs = chain.landing(&edit);
    assert_eq!(
        chain
            .a
            .read(Select::Head)
            .unwrap()
            .training_signal_mask(edit.start)
            .unwrap(),
        1
    );
    inputs.reveal = pledged_reveal_with_signals(&chain.a, &edit, inputs.draw, 1);
    chain.land(&edit, &inputs);
    let window = live(&chain.a).1.unwrap();
    assert!(window.yes > 0);
    assert_eq!(window.yes, window.total);

    advance_to(&mut chain, LOCK - 1);
    let window = live(&chain.a).1.unwrap();
    assert_eq!(window.status, nacre_rules::ProposalStatus::LockedIn);
    assert_eq!(window.lock, Some(LOCK));
    assert_eq!(window.activation, Some(ACTIVATION));
    advance_to(&mut chain, LOCK);
    assert_eq!(live(&chain.a).0.principal, 0);
    advance_to(&mut chain, ACTIVATION - 1);

    // Check that the normal mining entry point issues activation work bound
    // to the predecessor's work key and the successor's header rules.
    let pin = chain.a.read(Select::Head).unwrap();
    let time = pin.order.median_at(0).unwrap() + 600_000 * ACTIVATION;
    let payout = [0x73; 32];
    let transfer = signed_tx3(
        &chain.a,
        1,
        ACTIVATION,
        500_000,
        &[&transfer([0x12; 32], 1)],
    );
    let template = crate::CheckedWorkTemplate::prepare(
        &chain.a,
        pin.snapshot(),
        payout,
        time,
        crate::CheckedWorkRequest::Transactions {
            registrations: &[],
            transactions: &[&transfer],
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(template.header().rules, proposal.successor);
    assert_eq!(template.header().item_count, 0);
    assert_eq!(
        template.transactions().included,
        [tx_id(&chain.a, &transfer)]
    );
    let activation = super::founding_network::mine(
        template.test_input().clone(),
        &template.binding().1.ancestor_id(),
    );
    chain.stage(activation);
    for node in [&chain.a, &chain.b] {
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().height, ACTIVATION);
        assert_eq!(pin.block_version(), BlockVersion::Founding);
        assert_eq!(pin.header().unwrap().rules, proposal.successor);
        assert_eq!(pin.parameters().hash(), next.hash());
        assert_eq!(
            pin.parameters().founding_terms(),
            chain.table.founding_terms()
        );
        assert_eq!(
            pin.upgraded_rule_documents().unwrap().0.hash(),
            proposal.successor
        );
        assert!(pin.upgrade_proposal(proposal.hash()).unwrap().is_none());
    }
    let (input, _) = chain.advance(&[]);
    let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(header.version(), BlockVersion::Founding);
    assert_eq!(header.fields().rules, proposal.successor);

    let FoundingNet {
        a,
        b,
        dirs,
        table,
        tokenizer,
        ..
    } = chain;
    let tip = a.tip();
    drop((a, b));
    let (bundle, source) = founding_bundle(&table);
    let genesis = &bundle.genesis;
    let restarted = Coordinator::open_staged(
        &dirs[0].0,
        genesis,
        &table,
        None,
        source,
        Some(tokenizer),
        upgrade::fixture_catalog,
        |recording| {
            Catalog::stage_fixture(
                pins(genesis),
                genesis.network,
                genesis.zero_model,
                recording,
            )
        },
        vec![],
        ArchiveAccess::Measured(Check::Sample, capacity),
    )
    .unwrap();
    let replayed = restarted.tip();
    assert_eq!(replayed.release, tip.release);
    assert_eq!(replayed.ledger.state(), tip.ledger.state());
    assert_eq!(
        replayed.upgrades.commitment(proposal.successor).unwrap(),
        tip.upgrades.commitment(proposal.successor).unwrap()
    );
    assert!(
        restarted
            .read(Select::Head)
            .unwrap()
            .proposal_seen(proposal.hash())
    );
}
