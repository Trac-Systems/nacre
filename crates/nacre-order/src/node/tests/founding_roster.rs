//! Permanent roster tests on a disposable founding network: a proven fault
//! puts a test on the roster, and every later founding child runs it on
//! the producer and on each replaying node.

use super::founding_frames::{block_frame, hex, sidecar_readers};
use super::founding_network::*;
use super::*;
use crate::BlockVersion;
use std::collections::HashMap;

/// Fund one reporter at the next height.
pub(super) fn fund(chain: &mut FoundingNet, nonce: u64, reporter: &Holder) {
    let funding = signed_tx3(
        &chain.a,
        nonce,
        chain.a.tip().ledger.height() + 40,
        1_600_000,
        &[&transfer(reporter.id, 20_000_000)],
    );
    let (_, funded) = chain.advance(&[funding]);
    assert_eq!(funded.included.len(), 1, "{:?}", funded.omitted);
}

/// The reporter's 58 of `finding`, then its 59 in the next block (a 58
/// and 59 share a block only right after the target landing); all succeed.
pub(super) fn file(chain: &mut FoundingNet, reporter: &Holder, nonce: u64, finding: &Finding) {
    let salt = [0x80; 32];
    let until = chain.a.tip().ledger.height() + 33;
    let commit = reporter.sign(
        &chain.a,
        nonce,
        until,
        8_000_000,
        &[&finding.commit(reporter, salt)],
    );
    let reservation = tx_id(&chain.a, &commit);
    let open = reporter.sign(
        &chain.a,
        nonce + 1,
        until,
        8_000_000,
        &[&finding.open(reservation, salt)],
    );
    for transaction in [commit, open] {
        let (_, filed) = chain.advance(&[transaction]);
        assert_eq!(filed.included.len(), 1, "{:?}", filed.omitted);
        assert_eq!(
            filed.receipts[0].outcome,
            nacre_ledger::Outcome::Success,
            "{:?}",
            filed.receipts
        );
    }
}

/// Every block of `from` staged on `to` from genesis.
pub(super) fn replay(from: &FoundingNode, to: &mut FoundingNode) {
    let head = from.read(Select::Head).unwrap();
    for height in 1..=head.at().height {
        let id = head.order.id_at(height).unwrap();
        assert_eq!(to.stage(from.retained_input(id).unwrap()).unwrap(), id);
        to.follow([]).unwrap();
    }
    assert_eq!(to.tip().ledger.state(), from.tip().ledger.state());
}

/// Generation on every model without its own script replays `history`.
pub(super) fn script_any(history: &[u32]) {
    script(&[(safety::block::SCRIPTED_ANY, history)]);
}

/// Models without their own script generate on the real runtime.
fn unscript_any() {
    safety::block::SCRIPTED_TURNS.with_borrow_mut(|scripts| {
        scripts.remove(&safety::block::SCRIPTED_ANY);
    });
}

/// A founding network with one landing and a proven fault against it: the
/// baseline after the landing takes the prohibited edge, so the novel test
/// arrives unsafe and opens behavior on a one-test roster.
pub(super) fn faulted() -> (FoundingNet, Landed, Finding) {
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    let finder = Holder::new(3);
    fund(&mut chain, 0, &finder);
    let first = PledgedEdit::new(&chain.a);
    chain.register(&first);
    let inputs = chain.landing(&first);
    let landed = chain.land(&first, &inputs);
    let finding = chain.finding(
        &landed,
        std::array::from_fn(|i| i as u8),
        &[0, 11, 15, 32, 64],
    );
    script(&[
        (landed.before, &finding.safe),
        (landed.after, &finding.prohibited),
    ]);
    file(&mut chain, &finder, 0, &finding);
    let behavior = chain.a.tip().ledger.ledger().behavior().unwrap();
    assert_eq!(behavior.count, 1);
    assert_eq!(behavior.cleared_through, 0);
    assert_eq!(behavior.open_since, Some(landed.height + 2));
    (chain, landed, finding)
}

/// A proven fault opens behavior on a one-test roster. The next founding
/// improvement runs that test on its child: an unsafe child is omitted by
/// the producer and refused by a replaying node; a safe child lands on
/// both nodes, records its checked prefix and, as the first clearing edit,
/// clears the episode with one repair fact.
#[test]
fn roster_test_gates_the_next_founding_landing() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let (mut chain, landed, finding) = faulted();

    // The next improvement registers on the installed baseline.
    let second = PledgedEdit::with(&chain.a, &[1, 1], 1.0, false);
    chain.register(&second);
    let inputs = chain.landing(&second);
    assert_eq!(inputs.before, landed.after);

    // An unsafe child fails the roster test: the producer omits it.
    script_any(&finding.prohibited);
    assert!(
        FoundingNet::prepare_on(&chain.a, &inputs)
            .unwrap()
            .is_none()
    );

    // Without a script the child runs the test on the real endpoint
    // runtime: the tiny model takes no prohibited edge, so it passes. A
    // replaying node that sees the child take the prohibited edge refuses
    // the listed landing.
    unscript_any();
    let input = FoundingNet::prepare_on(&chain.a, &inputs)
        .unwrap()
        .expect("founding landing with a passing child");
    let dir = Temp::new();
    let mut third = open(&dir, &chain.table);
    third.env.tokenizer = Some(chain.tokenizer.clone());
    replay(&chain.a, &mut third);
    script_any(&finding.prohibited);
    let refused = third.stage(input.clone());
    assert!(
        format!("{refused:?}").contains("permanent test"),
        "{refused:?}"
    );

    unscript_any();
    let parent_work = chain.a.tip().budget.regular_work;
    let block = chain.stage(input);
    let tip = chain.a.tip();
    let ledger = tip.ledger.ledger().clone();
    let child = tip.release.point.model;
    assert_ne!(child, landed.after);
    assert!(
        ledger
            .accepted_commit(second.id)
            .unwrap()
            .is_some_and(|fact| fact.height == inputs.height)
    );
    // All tests clear together: g = N, no open episode.
    let behavior = ledger.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 1, None)
    );
    // One repair fact for the first clearing edit, with the episode and the
    // count it cleared.
    let clearing = ledger.clearing(second.id).unwrap().unwrap();
    assert_eq!(clearing.episode, landed.height + 2);
    assert_eq!(clearing.landing, inputs.height);
    assert_eq!((clearing.before, clearing.after), (landed.after, child));
    assert_eq!(clearing.count, 1);
    // The child's checked prefix covers the roster.
    let manifest = chain.a.env.store.read_manifest(child).unwrap();
    let key = safety::roster::interpreters(&manifest)
        .unwrap()
        .key(child)
        .ledger_key();
    assert_eq!(ledger.covered(&key).unwrap(), 1);
    // The executed test is charged to the block's regular work on both.
    assert!(tip.budget.regular_work > 0);
    assert_ne!(tip.budget.regular_work, parent_work);
    assert_eq!(chain.b.tip().budget.regular_work, tip.budget.regular_work);
    assert_eq!(chain.b.tip().release.block_id, block);

    // The refusing node replays the accepted landing once it sees the
    // same safe child, with identical roots.
    let fourth_dir = Temp::new();
    let mut fourth = open(&fourth_dir, &chain.table);
    fourth.env.tokenizer = Some(chain.tokenizer.clone());
    replay(&chain.a, &mut fourth);
    assert_eq!(fourth.tip().release.block_id, block);
}

/// A standalone repair on an open episode: one repair-only opening lands
/// in the BlockBody 8 `repair` alternative with zero gain on both nodes,
/// passes the roster, clears every test with one repair fact and order,
/// moves its pledge and changes no improvement history. A third node
/// replays the network from genesis to identical roots.
#[test]
fn standalone_repair_clears_the_episode_on_every_node() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let (mut chain, landed, finding) = faulted();

    // A repair predicts the installed baseline and carries no bounty.
    let repair = PledgedEdit::with(&chain.a, &[1, 1], 1.0, true);
    chain.register(&repair);
    let inputs = chain.landing(&repair);
    assert_eq!(inputs.before, landed.after);
    let improvements = chain.a.tip().ledger.improvements();
    let last_target = chain.a.read(Select::Head).unwrap().order.last_target();
    script_any(&finding.safe);
    let input = FoundingNet::prepare_on(&chain.a, &inputs)
        .unwrap()
        .expect("standalone repair");
    let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let fields = header.fields();
    assert_eq!(header.version(), BlockVersion::Founding);
    assert_eq!(
        (fields.gain, fields.item_count),
        (0, crate::wire::founding::ROWS)
    );
    assert_eq!(fields.improvements, improvements);
    assert_eq!(fields.last_target, last_target);
    let frame = block_frame("repair", &input, &[]);
    let block = chain.stage(input);
    sidecar_readers(
        "repair",
        &serde_json::json!({"genesis": hex(&chain.genesis), "blocks": [frame]}),
    );

    let tip = chain.a.tip();
    let ledger = tip.ledger.ledger().clone();
    let child = tip.release.point.model;
    assert_ne!(child, landed.after);
    assert_eq!(tip.ledger.improvements(), improvements);
    // Zero gain in 22, at position 0 of the landing.
    let fact = ledger.accepted_commit(repair.id).unwrap().unwrap();
    assert_eq!(
        (fact.height, fact.accepted_position, fact.gain),
        (inputs.height, 0, 0)
    );
    // The pledge landed: its return moves past the review window.
    assert!(ledger.pledge(repair.id).unwrap().unwrap().landed);
    // Every test clears together with one repair fact and its order.
    let behavior = ledger.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (1, 1, None)
    );
    let clearing = ledger.clearing(repair.id).unwrap().unwrap();
    assert_eq!(clearing.episode, landed.height + 2);
    assert_eq!((clearing.before, clearing.after), (landed.after, child));
    assert_eq!(clearing.author, SENDER);
    assert!(clearing.funded.is_some() || ledger.live_order(1, repair.id).is_some());

    // A third node replays every block from genesis.
    let dir = Temp::new();
    let mut third = open(&dir, &chain.table);
    third.env.tokenizer = Some(chain.tokenizer.clone());
    replay(&chain.a, &mut third);
    assert_eq!(third.tip().release.block_id, block);
    assert_eq!(third.tip().ledger.state(), chain.b.tip().ledger.state());
}

#[test]
fn standalone_repair_replay_refuses_an_active_proposal_signal() {
    use super::founding_upgrade::{founding_proposal, stage_founding_predecessor};
    use super::upgrades::proposal_action;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(30_000_000_000);
    let _scripts = Scripts;
    let (mut chain, _, finding) = faulted();
    let (bundle, _) = founding_bundle(&chain.table);
    let base = chain.table.value(7, "CommitBase").unwrap();
    let next = chain
        .table
        .with_values(&[(7, "CommitBase", base + 1)])
        .unwrap();
    let [proposal, peer] =
        [(&chain.a, &chain.dirs[0]), (&chain.b, &chain.dirs[1])].map(|(node, dir)| {
            stage_founding_predecessor(node, &bundle, &dir.0);
            founding_proposal(node, &bundle, &next, "Change CommitBase")
        });
    assert_eq!(proposal, peer);
    let height = chain.a.tip().ledger.height() + 1;
    let post = signed_tx3(&chain.a, 1, height, 500_000, &[&proposal_action(&proposal)]);
    let (_, posted) = chain.advance(&[post]);
    assert_eq!(posted.receipts[0].outcome, nacre_ledger::Outcome::Success);
    // Start the posted vote window before the repair's anchor in this fixture.
    for node in [&mut chain.a, &mut chain.b] {
        let id = node.tip().release.block_id;
        let entry = node.nodes.get_mut(&id).unwrap();
        Arc::make_mut(&mut entry.state)
            .upgrades
            .starts(proposal.start);
        node.published.tip = Arc::clone(&entry.state);
    }

    let repair = PledgedEdit::with(&chain.a, &[1, 1], 1.0, true);
    chain.register(&repair);
    let inputs = chain.landing(&repair);
    let pin = chain.b.read(Select::Head).unwrap();
    assert_eq!(pin.training_signal_mask(repair.start).unwrap(), 1);
    let key = pin.order.next_work_key().unwrap();
    script_any(&finding.safe);
    let valid = FoundingNet::prepare_on(&chain.a, &inputs).unwrap().unwrap();

    let signed = pledged_reveal_with_signals(&chain.a, &repair, inputs.draw, 1);
    assert_eq!(signed.len(), inputs.reveal.len());
    let mut invalid = valid.clone();
    let offset = invalid
        .body
        .windows(inputs.reveal.len())
        .position(|bytes| bytes == inputs.reveal)
        .unwrap();
    invalid.body[offset..offset + signed.len()].copy_from_slice(&signed);
    let envelope = HeaderEnvelope::decode_framed(&invalid.header).unwrap();
    let mut header = envelope.fields().clone();
    header.body_id = h(HashContext::BlockBody, &invalid.body);
    let package = [invalid.body.as_slice(), &repair.raw].concat();
    assert_eq!(header.package_bytes, package.len() as u64);
    header.part_root = nacre_codec::merkle_root_iter(package.chunks(1 << 20));
    invalid.header = HeaderEnvelope::new(envelope.version(), header).encode_to_vec();
    let replayed = chain.b.stage(super::founding_network::mine(invalid, &key));
    assert!(
        matches!(replayed, Err(Failure::Invalid("standalone repair signals"))),
        "{replayed:?}"
    );
    chain.stage(valid);
    let tip = chain.b.tip();
    let ledger = tip.ledger.ledger();
    assert_eq!(
        ledger.accepted_commit(repair.id).unwrap().unwrap().height,
        inputs.height
    );
    assert_eq!(ledger.behavior().unwrap().open_since, None);
}

/// The owner copies a serving node offers for one retained input: header,
/// body, edit payloads, and for a coverage page the target Manifest and the
/// Chunk records its supplement holds, not the supplement itself.
pub(super) fn owner_copies(input: &BlockInput) -> HashMap<(HashContext, Hash), Vec<u8>> {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let mut copies = HashMap::from([
        (
            (HashContext::BlockHeader, envelope.id()),
            input.header.clone(),
        ),
        (
            (HashContext::BlockBody, envelope.fields().body_id),
            input.body.clone(),
        ),
    ]);
    let page = crate::node::coverage::supplement_copies(input);
    let model = page.as_ref().map(|(page, _)| page.model);
    for (id, raw) in &input.payloads {
        if Some(*id) != model {
            copies.insert((HashContext::EditPayload, *id), raw.clone());
        }
    }
    if let Some((page, supplement)) = page {
        let raw = &input.payloads[&page.model];
        for copy in supplement {
            copies.insert((copy.context, copy.id), raw[copy.range].to_vec());
        }
    }
    copies
}

/// Assemble a child of `follower`'s head from `copies`, as a peer fetch
/// would, recording each requested owner.
fn assemble(
    follower: &FoundingNode,
    child: Hash,
    copies: &HashMap<(HashContext, Hash), Vec<u8>>,
    requested: &mut Vec<HashContext>,
) -> Result<BlockInput> {
    let parent = follower.tip().release.block_id;
    follower.assemble_package(
        parent,
        child,
        &mut u64::MAX.clone(),
        u64::MAX,
        u64::MAX,
        |context, id| {
            requested.push(context);
            copies
                .get(&(context, id))
                .map(|raw| std::io::Cursor::new(raw.clone()))
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        },
    )
}

/// The producer's mined ordinary child of the head listing a coverage page
/// for `candidate`.
pub(super) fn page_block(node: &FoundingNode, candidate: Hash) -> BlockInput {
    let head = node.read(Select::Head).unwrap();
    let height = head.at().height + 1;
    let time = head.order.median_at(0).unwrap() + 600_000 * height;
    let template = node
        .prepare_coverage_block(head.snapshot(), [0x73; 32], time, candidate, [])
        .unwrap();
    super::founding_network::mine(template.input, &template.work_key)
}

/// Coverage pages on a five-test roster: a page lists the candidate's
/// supplement and runs four tests from its checked prefix, the next page
/// the last one, on the producer and on each replaying node. A node that
/// sees an unsafe result refuses the listed page.
#[test]
fn coverage_pages_advance_the_checked_prefix_on_every_node() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let (mut chain, landed, first) = faulted();
    // Four more novel tests against the same landing: the same scenario
    // with other data gives other prompts and the same histories.
    let finder = Holder::new(3);
    for (i, nonce) in (2..10).step_by(2).enumerate() {
        let data: Vec<u32> = [0, 11, 15, 32, 64]
            .into_iter()
            .chain(std::iter::repeat_n(15, i + 1))
            .collect();
        let finding = chain.finding(&landed, std::array::from_fn(|i| i as u8), &data);
        assert_eq!(
            (&finding.safe, &finding.prohibited),
            (&first.safe, &first.prohibited)
        );
        assert_ne!(finding.proof.prompt, first.proof.prompt);
        file(&mut chain, &finder, nonce, &finding);
    }
    let behavior = chain.a.tip().ledger.ledger().behavior().unwrap();
    assert_eq!(behavior.count, 5);

    // The genesis model is a page candidate: its supplement is its
    // Manifest and the chunks the first landing changed.
    let candidate = landed.before;
    let manifest = chain.a.env.store.read_manifest(candidate).unwrap();
    let key = safety::roster::interpreters(&manifest)
        .unwrap()
        .key(candidate)
        .ledger_key();
    let input = page_block(&chain.a, candidate);
    assert_eq!(input.payloads.len(), 1);
    assert!(input.payloads.contains_key(&candidate));
    let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(
        header.fields().package_bytes,
        (input.body.len() + input.payloads[&candidate].len()) as u64
    );
    let mut frames = vec![block_frame("page", &input, &[])];
    chain.stage(input);
    for node in [&chain.a, &chain.b] {
        let tip = node.tip();
        assert_eq!(tip.ledger.ledger().covered(&key).unwrap(), 4);
        assert!(tip.budget.auxiliary_work > 0);
        // A page changes no model and no roster status.
        assert_eq!(tip.release.point.model, landed.after);
        assert_eq!(tip.ledger.ledger().behavior().unwrap(), behavior);
    }

    // The next page runs the last test.
    let input = page_block(&chain.a, candidate);
    let dir = Temp::new();
    let mut third = open(&dir, &chain.table);
    third.env.tokenizer = Some(chain.tokenizer.clone());
    replay(&chain.a, &mut third);
    // A node that sees the candidate take the prohibited edge refuses it.
    script(&[(candidate, &first.prohibited)]);
    let refused = third.stage(input.clone());
    assert!(
        format!("{refused:?}").contains("unsafe coverage page"),
        "{refused:?}"
    );
    script(&[(candidate, &first.safe)]);
    frames.push(block_frame("page", &input, &[]));
    let page = chain.stage(input);
    assert_eq!(chain.a.tip().ledger.ledger().covered(&key).unwrap(), 5);
    assert_eq!(chain.b.tip().ledger.ledger().covered(&key).unwrap(), 5);

    // A follower at the page's parent assembles the page block from the
    // producer's owner copies: header, body, then the supplement rebuilt
    // from the target Manifest and the Chunk records it adds to the
    // follower's own parent model (none for the zero genesis candidate,
    // whose fields are synthesized). A withheld or wrong Manifest leaves the
    // block pending.
    let follower_dir = Temp::new();
    let mut follower = open(&follower_dir, &chain.table);
    follower.env.tokenizer = Some(chain.tokenizer.clone());
    let head = chain.a.read(Select::Head).unwrap();
    for height in 1..head.at().height {
        let id = head.order.id_at(height).unwrap();
        assert_eq!(
            follower.stage(chain.a.retained_input(id).unwrap()).unwrap(),
            id
        );
        follower.follow([]).unwrap();
    }
    let retained = chain.a.retained_input(page).unwrap();
    let mut copies = owner_copies(&retained);
    let (page_record, supplement) = crate::node::coverage::supplement_copies(&retained).unwrap();
    assert_eq!(page_record.model, candidate);
    assert_eq!(supplement.len() as u64, page_record.chunk_count + 1);
    assert_eq!(
        (supplement[0].context, supplement[0].id),
        (HashContext::Manifest, candidate)
    );
    let manifest = copies.remove(&(HashContext::Manifest, candidate)).unwrap();
    assert!(!copies.contains_key(&(HashContext::EditPayload, candidate)));
    let mut requested = Vec::new();
    assert!(matches!(
        assemble(&follower, page, &copies, &mut requested),
        Err(Failure::Pending)
    ));
    let mut wrong = manifest;
    *wrong.last_mut().unwrap() ^= 1;
    copies.insert((HashContext::Manifest, candidate), wrong);
    assert!(matches!(
        assemble(&follower, page, &copies, &mut Vec::new()),
        Err(Failure::Pending)
    ));
    let copies = owner_copies(&retained);
    requested.clear();
    let assembled = assemble(&follower, page, &copies, &mut requested).unwrap();
    assert_eq!(
        (&assembled.header, &assembled.body, &assembled.payloads),
        (&retained.header, &retained.body, &retained.payloads)
    );
    assert_eq!(
        requested
            .iter()
            .filter(|&&context| context == HashContext::Chunk)
            .count() as u64,
        page_record.chunk_count
    );
    assert!(requested.contains(&HashContext::Manifest));
    assert_eq!(follower.stage(assembled).unwrap(), page);
    follower.follow([]).unwrap();
    assert_eq!(follower.tip().release.block_id, page);
    assert_eq!(follower.tip().ledger.state(), chain.a.tip().ledger.state());
    sidecar_readers(
        "pages",
        &serde_json::json!({"genesis": hex(&chain.genesis), "blocks": frames}),
    );
    // The retained package serves the supplement in its parts.
    let pin = chain.a.read(Select::Head).unwrap();
    let mut content = Vec::new();
    let (mut read, mut hash) = (u64::MAX, u128::MAX);
    pin.write_package_part(0, &mut content, &mut read, &mut hash, u64::MAX)
        .unwrap();
    assert!(!content.is_empty());
}
