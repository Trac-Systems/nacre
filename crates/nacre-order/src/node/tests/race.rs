//! Filing and recovery races around a funded, bonded improvement whose
//! first scored row disagrees with local replay.
use super::{super::super::scoring, *};

const REJECTION_HEIGHT: u64 = 500;

fn rejection(height: u64, parent: Hash) -> Rejection {
    let proposal = [1; 32];
    let mut raw = vec![1, 0];
    net().network_id().encode(&mut raw);
    net().fork_id().encode(&mut raw);
    height.encode(&mut raw);
    proposal.encode(&mut raw);
    0u32.encode(&mut raw);
    Rejection {
        activation: height,
        parent,
        proposal,
        digest: h(HashContext::ForkId, &raw),
        artifact: None,
    }
}

fn bonded_case(dir: &Temp) -> (Node, Hash, BlockInput, Vec<u8>) {
    let (node, prior, block, proof, _) = bonded_training_case(dir);
    (node, prior, block, proof)
}

/// The registration and mining grant that score the bonded block.
type Scoring = (&'static tiny_genesis::TrainingCase, Hash);

/// `bonded_case` with what another branch needs to score its own copy.
fn bonded_training_case(dir: &Temp) -> (Node, Hash, BlockInput, Vec<u8>, Scoring) {
    let mut node = funded(dir);
    node.mode = Check::MissFirst;
    let start = parent_id(&node);
    let grant_height = REJECTION_HEIGHT - 1;
    let prior = advance(&mut node, start, grant_height - 1, 1);
    // Reuse signed ancestors so every node stages the same parent IDs.
    static GRANT_SETUP: OnceLock<BlockInput> = OnceLock::new();
    let setup = GRANT_SETUP.get_or_init(|| {
        let tx = signed_at(
            net(),
            grant_height,
            0,
            &tiny_genesis::mining_grant_action(tiny_genesis::FIRST_SCORE_BOND),
        );
        ordinary(&node, prior, 1, &[tx]).unwrap()
    });
    let id = node.stage(setup.clone()).unwrap();
    let grant = mining_grant(&node, id);
    // Bind this synthetic checkpoint to the selected rejection history.
    configure(&mut node, id, rejection(REJECTION_HEIGHT, id));
    let anchor = advance(&mut node, id, REJECTION_HEIGHT, 1);
    let opening = node.prefix(anchor).unwrap().opening().unwrap().0;
    let scored = input(Stage::MainOne, traces().height(Stage::MainOne), None);
    let payloads = &scored.payloads;
    let master = key();
    static REGISTRATION: OnceLock<(BlockInput, tiny_genesis::TrainingCase)> = OnceLock::new();
    let (signed, registration) = REGISTRATION.get_or_init(|| {
        let limits = &node.nodes[&anchor].state.rules.limits;
        let (_, raw) = payloads.first_key_value().unwrap();
        let edit = nacre_edit::EditPayload::decode(raw, limits).unwrap();
        let (first, trained) =
            tiny_genesis::register_for(&mut node, anchor, &master, &edit, None, None);
        (node.inputs[&first].clone(), trained)
    });
    let first = node.stage(signed.clone()).unwrap();
    let prior = advance(&mut node, first, opening.heights.b - 1, 1);

    static CASE: OnceLock<(BlockInput, Vec<u8>)> = OnceLock::new();
    let (block, proof) = CASE
        .get_or_init(|| {
            let block = tiny_genesis::score_block(
                &node,
                prior,
                registration,
                &master,
                SENDER,
                Some(grant),
                true,
            );
            let (header, proof) = tiny_genesis::item_evidence(&node, prior, &block);
            assert!(header.bond > 0);
            let model = traces().manifest(Stage::MainOne).unwrap();
            assert_eq!(header.model, model.model_hash());
            assert_eq!(&block.payloads, payloads);
            let improvement = tiny_genesis::score_body(&node, &header, &block)
                .improvement
                .unwrap();
            let parent = &node.nodes[&prior].state;
            let view = parent.trial_exams[&opening.heights.a]
                .view(exam_trial(opening))
                .unwrap();
            let draw = view.draw(improvement.trial.seed).unwrap();
            let (_, row, _) = filing::read_proof(&proof).unwrap();
            assert_eq!(row.position, 0);
            let job =
                scoring::Job::load(&draw, view, usize::from(row.position), &mut Source).unwrap();
            let endpoint = scoring::Endpoint::load(&node.env.store, &model).unwrap();
            let mut scored = job.run(&endpoint, row.kind, None).unwrap();
            scored.value += 1;
            assert_eq!(row.child, scored);
            (block, proof)
        })
        .clone();
    (node, prior, block, proof, (registration, grant))
}

fn mining_grant(node: &Node, at: Hash) -> Hash {
    node.nodes[&at]
        .state
        .ledger
        .ledger()
        .mining_grant(SENDER)
        .unwrap()
        .unwrap()
        .id
}

fn filing_tx(header: &BlockHeader, proof: &[u8]) -> Vec<u8> {
    let domain = Net::new(header.network, header.fork).unwrap();
    // The miner and reporter share the funded account. Grant setup uses nonce 0.
    signed_at(domain, header.height, 1, &[&[55][..], proof].concat())
}

#[test]
fn paid_filing_excludes_contested_suffix() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, proof) = bonded_case(&dir);
    let target = node.stage(contested).unwrap();
    let height = node.nodes[&target].header().unwrap().height;
    let descendant = advance(&mut node, target, height + 1, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), descendant);

    let header = node.nodes[&target].header().unwrap();
    let tx = filing_tx(header, &proof);
    let replacement = ordinary(&node, prior, 2, &[tx]).unwrap();
    let id = node.stage(replacement).unwrap();
    assert!(node.verdict(target, 0).unwrap().upheld);
    assert_eq!(node.evidence().next().unwrap(), proof);
    assert!(node.excluded.contains(&target));
    assert!(node.excluded.contains(&descendant));
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), id);
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
    assert_eq!(node.tip().receipts[0].units, 212_272);
    assert_eq!(node.tip().receipts[0].fee_burned, 1);
}

#[test]
fn pinned_reads_reject_excluded_suffix_before_publication() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, proof) = bonded_case(&dir);
    let target = node.stage(contested).unwrap();
    let height = node.nodes[&target].header().unwrap().height;
    let descendant = advance(&mut node, target, height + 1, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), descendant);
    let old = node.read(Select::Head).unwrap().snapshot();
    let ancestor = node.read(Select::Height(height - 1)).unwrap().at();
    assert_eq!(ancestor.block_id, prior);

    let tx = filing_tx(node.nodes[&target].header().unwrap(), &proof);
    let replacement = ordinary(&node, prior, 2, &[tx]).unwrap();
    let id = node.stage(replacement).unwrap();
    assert!(node.verdict(target, 0).unwrap().upheld);
    assert!(node.excluded.contains(&target));
    assert!(node.excluded.contains(&descendant));
    let affected = [
        node.read(Select::Head),
        node.read(Select::Height(height)),
        node.read(Select::At(old.head)),
        node.read_on(old, Select::At(old.head)),
    ];
    let errors = affected
        .iter()
        .map(|read| read.as_ref().err().map(|error| format!("{error:?}")))
        .collect::<Vec<_>>();
    assert_eq!(
        affected.map(|read| matches!(read, Err(Failure::WrongBranch))),
        [true; 4],
        "head, target height, descendant point and reopened snapshot: {errors:?}"
    );
    assert_eq!(node.read(Select::At(ancestor)).unwrap().at(), ancestor);
    assert_eq!(
        node.read_on(old, Select::At(ancestor)).unwrap().at(),
        ancestor
    );

    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, id);
    assert!(matches!(
        node.read_on(old, Select::At(old.head)),
        Err(Failure::WrongBranch)
    ));
}

#[test]
fn snapshot_rejects_another_split_before_and_after_activation() {
    let _work = crate::work::test_work();
    let (a, b) = (Temp::new(), Temp::new());
    let mut original = a.current_node();
    let zero = parent_id(&original);
    let common = advance(&mut original, zero, 2, 1);
    original.follow([]).unwrap();
    let snapshot = original.read(Select::Head).unwrap().snapshot();

    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut split =
        Coordinator::fixture(&b.0, &genesis, &table, Source, vec![rejection(3, common)]).unwrap();
    for height in 1..=2 {
        let pin = original.read(Select::Height(height)).unwrap();
        split.stage(pin.inputs().unwrap().clone()).unwrap();
    }
    split.follow([]).unwrap();
    let split_snapshot = split.read(Select::Head).unwrap().snapshot();
    assert_eq!(split_snapshot.head, snapshot.head);
    assert_eq!(split_snapshot.revision, snapshot.revision);
    let before = split.read_on(snapshot, Select::Head).map(|pin| pin.at());

    let transition = advance(&mut split, common, 3, 1);
    split.follow([]).unwrap();
    let tip = split.read(Select::Head).unwrap().at();
    assert_eq!(tip.block_id, transition);
    assert_ne!(tip.fork, snapshot.head.fork);
    let after = split.read_on(snapshot, Select::Head).map(|pin| pin.at());
    assert!(
        matches!(before, Err(Failure::WrongBranch)) && matches!(after, Err(Failure::WrongBranch)),
        "before transition: {before:?}, after transition: {after:?}"
    );
    assert_eq!(
        split.read_on(split_snapshot, Select::Head).unwrap().at(),
        split_snapshot.head
    );
}

#[test]
fn historical_receipts_survive_a_split_transition() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = funded(&dir);
    let parent = parent_id(&node);
    let tx = signed_at(net(), 2, 0, &tiny_genesis::mining_grant_action(1_000_000));
    let input = ordinary(&node, parent, 1, &[tx]).unwrap();
    let historical = node.stage(input.clone()).unwrap();
    node.follow([]).unwrap();
    configure(&mut node, historical, rejection(3, historical));
    let prior = node.tip();
    assert_eq!(prior.receipts.len(), 1);
    assert_eq!(prior.receipts[0].outcome, Outcome::Success);
    let snapshot = node.read(Select::Head).unwrap().snapshot();
    let at = At::from(prior.release);

    let transition = advance(&mut node, historical, 3, 1);
    let later = advance(&mut node, transition, 4, 1);
    node.follow([]).unwrap();
    let current = node.read(Select::Head).unwrap();
    assert_eq!(current.at().block_id, later);
    assert_ne!(current.at().fork, at.fork);
    assert!(current.receipts().is_empty());

    for pin in [
        node.read(Select::Height(at.height)).unwrap(),
        node.read(Select::At(at)).unwrap(),
        node.read_on(snapshot, Select::At(at)).unwrap(),
    ] {
        assert_eq!(pin.release(), prior.release);
        assert_eq!(pin.ledger().state(), prior.ledger.state());
        assert_eq!(pin.receipts(), prior.receipts);
        assert_eq!(pin.inputs().unwrap().header, input.header);
        assert_eq!(pin.inputs().unwrap().body, input.body);
    }
}

#[test]
fn filing_retries_wrong_copies_in_any_order() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, proof) = bonded_case(&dir);
    let header = BlockHeader::decode_exact(&contested.header).unwrap();
    let target = header.id();
    let tx = filing_tx(&header, &proof);
    node.retain_sibling(contested.clone()).unwrap();
    let replacement = ordinary(&node, prior, 2, &[tx]).unwrap();
    let expected = node.stage(replacement.clone()).unwrap();
    node.follow([]).unwrap();
    let receipts = node.tip().receipts.clone();
    let state = node.tip().ledger.state().clone();

    for copies_first in [true, false] {
        let dir = Temp::new();
        let (mut node, _, _, _) = bonded_case(&dir);
        assert!(matches!(
            node.stage(replacement.clone()),
            Err(Failure::Pending)
        ));
        let mut partial = contested.clone();
        partial.payloads.clear();
        let mut wrong_body = contested.clone();
        wrong_body.body.push(b'!');
        let mut wrong_payload = contested.clone();
        wrong_payload
            .payloads
            .values_mut()
            .next()
            .unwrap()
            .push(b'!');
        if !copies_first {
            assert_eq!(node.retain_sibling(contested.clone()).unwrap(), target);
        }
        for copy in [wrong_body, wrong_payload] {
            assert!(matches!(node.retain_sibling(copy), Err(Failure::Pending)));
            if copies_first {
                assert!(matches!(
                    node.stage(replacement.clone()),
                    Err(Failure::Pending)
                ));
            }
        }
        assert_eq!(node.retain_sibling(partial).unwrap(), target);
        if copies_first {
            assert!(matches!(
                node.stage(replacement.clone()),
                Err(Failure::Pending)
            ));
            assert_eq!(node.retain_sibling(contested.clone()).unwrap(), target);
        }
        assert_eq!(node.stage(replacement.clone()).unwrap(), expected);
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), expected);
        assert_eq!(node.tip().receipts, receipts);
        assert_eq!(node.tip().ledger.state(), &state);
    }
}

#[test]
fn filing_rejects_authenticated_pair_of_wrong_length() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, mut contested, mut proof) = bonded_case(&dir);
    let mut header = BlockHeader::decode_exact(&contested.header).unwrap();
    let body = tiny_genesis::score_body(&node, &header, &contested);
    let start = contested.body.len() - body.item_wire_len
        + VarU64(header.item_count).encode_to_vec().len()
        + body.items[0].encode_to_vec().len();
    let original_row = body.items[1].encode_to_vec();
    let end = start + original_row.len();
    assert_eq!(contested.body[start..end], original_row);
    let mut rows = body.items;
    let mut checks = rows[1].child.checks.as_slice().to_vec();
    checks.push(0);
    rows[1].child.checks = nacre_codec::List::new(checks).unwrap();
    contested.body.splice(start..end, rows[1].encode_to_vec());
    header.body_id = h(HashContext::BlockBody, &contested.body);
    let payload = contested.payloads.values().next().unwrap();
    header.package_bytes = (contested.body.len() + payload.len()) as u64;
    header.part_root = nacre_codec::merkle_root(&[&[&contested.body[..], payload].concat()]);
    tiny_genesis::attest_score(&mut header, mining_grant(&node, prior));
    let work_key = node.prefix(prior).unwrap().next_work_key().unwrap();
    contested.header = crate::work::mine_for_test(header, &work_key).encode_to_vec();
    let header = BlockHeader::decode_exact(&contested.header).unwrap();
    let target = header.id();
    proof[2..34].copy_from_slice(&target);

    let retention = node.retain_sibling(contested.clone());
    assert!(
        matches!(
            retention,
            Err(Failure::Invalid(
                "item count/length" | "item order or check count"
            ))
        ),
        "unexpected retention result: {retention:?}"
    );
    // A copy of the same bytes recorded before a restart is refused by recovery
    // too, and never becomes a verified input that a filing could name.
    let location = node
        .archive
        .sibling(&contested, &[], &capacity::Host)
        .unwrap();
    let recovered = RecoveredInput {
        location,
        proof: None,
        checked: None,
        models: Some(vec![]),
    };
    let recovery = node.save_sibling(contested.clone(), Some(recovered), None);
    assert!(
        matches!(
            recovery,
            Err(Failure::Invalid(
                "item count/length" | "item order or check count"
            ))
        ),
        "unexpected recovery result: {recovery:?}"
    );
    assert!(node.inputs.record(&target).is_none());

    // The filing reader refuses the authenticated pair on its own as well.
    let order = node.prefix(prior).unwrap();
    let claim = super::super::filing::Claim::read(
        &node.env,
        &order,
        &node.nodes[&prior].state,
        &contested,
        &proof,
        &mut node.source,
        false,
    );
    assert!(
        matches!(
            claim,
            Err(Failure::Invalid(
                "item count/length" | "item order or check count"
            ))
        ),
        "unexpected filing result: {:?}",
        claim.err()
    );
    assert!(node.verdict(target, 0).is_none());
}

fn read_filing(node: &mut Node, prior: Hash, input: &BlockInput, proof: &[u8]) -> Result<()> {
    let order = node.prefix(prior).unwrap();
    super::super::filing::Claim::read(
        &node.env,
        &order,
        &node.nodes[&prior].state,
        input,
        proof,
        &mut node.source,
        false,
    )
    .map(|_| ())
}

/// 08 §6.5 byte mutation case: the mined header signs a part root over a
/// changed body and leaves its body ID stale. That package proves a defect
/// of the mined block, so the filing fails before the body's semantic roots
/// (here the registration root) are read. A copy that matches neither root,
/// or one without its payload, proves nothing and stays pending.
#[test]
fn filing_rejects_body_id_that_disagrees_with_the_signed_package() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, mut contested, mut proof) = bonded_case(&dir);
    let mut header = BlockHeader::decode_exact(&contested.header).unwrap();
    let root = tiny_genesis::score_body(&node, &header, &contested)
        .improvement
        .unwrap()
        .root;
    let found: Vec<_> = contested
        .body
        .windows(root.len())
        .enumerate()
        .filter(|(_, window)| *window == root)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(found.len(), 1);
    let at = found[0];
    contested.body[at] ^= 1;
    assert_ne!(h(HashContext::BlockBody, &contested.body), header.body_id);
    assert_eq!(contested.payloads.len(), 1);
    let payload = contested.payloads.values().next().unwrap();
    header.part_root = nacre_codec::merkle_root(&[&[&contested.body[..], payload].concat()]);
    tiny_genesis::attest_score(&mut header, mining_grant(&node, prior));
    let work_key = node.prefix(prior).unwrap().next_work_key().unwrap();
    contested.header = crate::work::mine_for_test(header, &work_key).encode_to_vec();
    let target = BlockHeader::decode_exact(&contested.header).unwrap().id();
    proof[2..34].copy_from_slice(&target);
    let mut unauthenticated = contested.clone();
    unauthenticated.body[at] ^= 2;
    let mut missing = contested.clone();
    missing.payloads.clear();

    for (name, input) in [("unauthenticated", &unauthenticated), ("missing", &missing)] {
        let filing = read_filing(&mut node, prior, input, &proof);
        assert!(
            matches!(filing, Err(Failure::Pending)),
            "{name} filing: {filing:?}"
        );
        let retention = node.retain_sibling(input.clone());
        assert!(
            matches!(retention, Err(Failure::Pending)),
            "{name} retention: {retention:?}"
        );
    }
    let filing = read_filing(&mut node, prior, &contested, &proof);
    assert!(
        matches!(filing, Err(Failure::Invalid("sibling body ID"))),
        "authenticated filing: {filing:?}"
    );
    assert_eq!(node.retain_sibling(contested.clone()).unwrap(), target);
    let archived = node.inputs.load(&target).unwrap();
    assert_eq!(archived.body, contested.body);
    assert_eq!(archived.payloads, contested.payloads);
    let location = node.inputs.record(&target).unwrap();
    node.inputs = retained::RetainedInputs::default();
    node.inputs
        .bind_directory(node.archive.directory().canonicalize().unwrap());
    let recovered = RecoveredInput {
        location,
        proof: None,
        checked: None,
        models: Some(Vec::new()),
    };
    assert_eq!(
        node.save_sibling(archived, Some(recovered), None).unwrap(),
        target
    );
    let archived = node.inputs.load(&target).unwrap();
    assert!(matches!(
        read_filing(&mut node, prior, &archived, &proof),
        Err(Failure::Invalid("sibling body ID"))
    ));
    // A filing resolved only from the archived copy no longer waits.
    let dispute = node.dispute([7; 32], &proof);
    assert!(
        matches!(dispute, Err(Failure::Invalid("sibling body ID"))),
        "archived dispute: {dispute:?}"
    );
    assert!(node.verdict(target, 0).is_none());
}

#[test]
fn sibling_package_copies() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, original, proof) = bonded_case(&dir);
    let work_key = node.prefix(prior).unwrap().next_work_key().unwrap();
    let grant = mining_grant(&node, prior);
    let header = BlockHeader::decode_exact(&original.header).unwrap();

    let mut joined = original.clone();
    joined.body.extend(joined.payloads.pop_first().unwrap().1);
    let joined_result = read_filing(&mut node, prior, &joined, &proof);

    let mut results = Vec::new();
    for change_body in [true, false] {
        let mut input = original.clone();
        let mut header = header.clone();
        let mut evidence = proof.clone();
        if change_body {
            let body = tiny_genesis::score_body(&node, &header, &input);
            let last = body.items.last().unwrap().encode_to_vec();
            let at = input.body.len() - last.len();
            assert_eq!(u16::from_le_bytes(last[8..10].try_into().unwrap()), 1543);
            let draw = body.improvement.as_ref().unwrap().draw;
            let before = node.nodes[&prior].state.release.point.model;
            let mut rows = body.items;
            input.body[at + 8] ^= 1;
            rows.last_mut().unwrap().position = 1542;
            let ids: Vec<_> = rows
                .iter()
                .map(|row| row.digest_models(draw, before, header.model))
                .collect();
            header.item_root = nacre_codec::merkle_root(&ids);
            evidence.truncate(34 + rows[0].encode_to_vec().len());
            nacre_codec::ListProof::build(&ids, 0)
                .unwrap()
                .encode(&mut evidence);
        } else {
            input.payloads.first_entry().unwrap().get_mut()[0] ^= 1;
        }
        let payload = input.payloads.first_key_value().unwrap().1;
        header.part_root = nacre_codec::merkle_root(&[&[&input.body[..], payload].concat()]);
        tiny_genesis::attest_score(&mut header, grant);
        let header = crate::work::mine_for_test(header, &work_key);
        input.header = header.encode_to_vec();
        evidence[2..34].copy_from_slice(&header.id());
        results.push(read_filing(&mut node, prior, &input, &evidence));
        input.payloads.clear();
        assert!(matches!(
            read_filing(&mut node, prior, &input, &evidence),
            Err(Failure::Pending)
        ));
    }
    assert!(
        matches!(joined_result, Err(Failure::Pending))
            && matches!(
                results.as_slice(),
                [
                    Err(Failure::Invalid("sibling body ID")),
                    Err(Failure::Invalid("sibling payload ID"))
                ]
            ),
        "joined: {joined_result:?}, authenticated mutations: {results:?}"
    );
}

#[test]
fn sibling_payload_copy_preserves_the_body() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, original, mut proof) = bonded_case(&dir);
    let mut input = original.clone();
    input.payloads.first_entry().unwrap().get_mut()[0] ^= 1;
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    assert!(matches!(
        node.retain_sibling(input.clone()),
        Err(Failure::Pending)
    ));
    let archived = node.inputs.load(&header.id()).unwrap();
    assert_eq!(archived.body, input.body);
    assert!(archived.payloads.is_empty());
    assert_eq!(node.retain_sibling(original).unwrap(), header.id());
    assert_eq!(node.inputs.load(&header.id()).unwrap().payloads.len(), 1);

    let payload = input.payloads.values().next().unwrap();
    header.part_root = nacre_codec::merkle_root(&[&[&input.body[..], payload].concat()]);
    tiny_genesis::attest_score(&mut header, mining_grant(&node, prior));
    let work_key = node.prefix(prior).unwrap().next_work_key().unwrap();
    let header = crate::work::mine_for_test(header, &work_key);
    let target = header.id();
    input.header = header.encode_to_vec();
    proof[2..34].copy_from_slice(&target);
    assert_eq!(node.retain_sibling(input.clone()).unwrap(), target);
    input.payloads.clear();
    assert_eq!(node.retain_sibling(input).unwrap(), target);
    let archived = node.inputs.load(&target).unwrap();
    assert!(matches!(
        read_filing(&mut node, prior, &archived, &proof),
        Err(Failure::Invalid("sibling payload ID"))
    ));
    let dispute = node.dispute([7; 32], &proof);
    assert!(
        matches!(dispute, Err(Failure::Invalid("sibling payload ID"))),
        "archived dispute: {dispute:?}"
    );
}

#[test]
fn filing_ignores_signed_gain() {
    let _work = crate::work::test_work();
    super::tiny_genesis::check_named_sibling_prefix_with_gain(Some(0));
}

#[test]
fn keyless_filing_checks_liability() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (node, prior, input, _) = bonded_case(&dir);
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let parent = &node.nodes[&prior].state;
    header.bond = 0;
    let check = |tips| {
        filing::verify_filing_score(
            &parent.ledger,
            &input.header,
            net(),
            &header,
            parent.rules.terms,
            nacre_rules::grants::ScoreRows::regular(crate::shape::STORED_ROWS, 1),
            tips,
            false,
        )
    };
    assert!(matches!(check(0), Ok(None)));
    assert!(matches!(
        check(1 << 127),
        Err(Failure::Invalid("filing liability"))
    ));
}

#[test]
fn filing_uses_only_the_named_sibling_prefix() {
    let _work = crate::work::test_work();
    super::tiny_genesis::check_named_sibling_prefix();
}

#[test]
fn same_proof_before_and_at_the_pinning_boundary() {
    let _work = crate::work::test_work();
    for case in 0..3 {
        let dir = Temp::new();
        let (mut node, prior, bad, proof) = bonded_case(&dir);
        let parent = &node.nodes[&prior].state;
        let parent_height = parent.ledger.height();
        let parent_supply = parent.ledger.state().supply;
        let finality = parent.rules.order.get("Finality");
        let target = node.stage(bad.clone()).unwrap();
        let height = parent_height + 1;
        let pin_tip = height + finality;
        let tip = advance(&mut node, target, pin_tip - 1, 1);
        node.follow([]).unwrap();
        assert_eq!(node.checkpoint().0, parent_height);
        let old = node.tip();
        assert_eq!(old.ledger.improvements(), 1);
        if case > 0 {
            advance(&mut node, tip, pin_tip, 1);
        }
        if case == 2 {
            node.follow([]).unwrap();
            assert_eq!(node.checkpoint(), (height, target));
            node.archive.interrupt_at(archive::CommitPhase::FileSync);
            assert!(matches!(
                node.follow([([3; 32], proof.as_slice())]),
                Err(Failure::Pending)
            ));
            let conflict = Conflict::ProvenError {
                height,
                block_id: target,
            };
            assert_eq!(node.conflict(), Some(conflict));
            assert!(matches!(node.stage(bad), Err(Failure::Conflict(found)) if found == conflict));
            let followed = node.follow([]);
            assert!(
                matches!(followed, Err(Failure::Conflict(found)) if found == conflict),
                "{:?}",
                followed.err()
            );
            assert_eq!(node.tip().ledger.height(), pin_tip);
            let status = node.read_status().unwrap();
            assert_eq!(status.snapshot().head.height, pin_tip);
            assert_eq!(status.finalized().unwrap().block_id, target);
            assert_eq!(status.at().block_id, prior);
            assert_eq!(status.ledger().improvements(), 0);
            assert!(status.chainwork() < node.tip().chainwork);
        } else {
            let undo = node.follow([([3; 32], proof.as_slice())]).unwrap();
            assert_eq!(
                (undo.common_height, undo.detach.len() as u64),
                (parent_height, finality)
            );
            assert_eq!(parent_id(&node), prior);
            assert_eq!(node.tip().ledger.improvements(), 0);
            assert_ne!(old.release.point.model, node.tip().release.point.model);
            assert_eq!(node.tip().ledger.state().supply, parent_supply);
            assert!(matches!(node.stage(bad), Err(Failure::Mismatch(_))));
            assert!(node.excluded.contains(&tip));
        }
        assert_eq!(node.evidence().next().unwrap(), proof);
    }
}

#[test]
fn selected_split_10081_ancestry_older_pin_and_registration() {
    let _work = crate::work::test_work();
    let (a, b) = (Temp::new(), Temp::new());
    let mut original = fund(a.current_node());
    original.env.capacity_source = single_volume_capacity(&a.0);
    let g = parent_id(&original);
    let parent = advance(&mut original, g, 10080, 2);
    let split = rejection(10081, parent);
    let fork = u32::from_le_bytes(split.digest[..4].try_into().unwrap());
    let mut collision = split.clone();
    collision.digest[31] ^= 1;
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let empty = BlockHistory::new(&genesis, &OrderParameters::from_table(&table).unwrap()).unwrap();
    assert!(empty.with_rejections(vec![collision]).is_err());
    let mut node = fund(Coordinator::fixture(&b.0, &genesis, &table, Source, vec![split]).unwrap());
    node.env.capacity_source = single_volume_capacity(&b.0);
    let old = &original.cursors[&parent];
    for h in 2..=10080 {
        let input = original.inputs[&old.id_at(h).unwrap()].clone();
        node.stage(input).unwrap();
    }
    let prefix = node.cursors[&parent].clone();
    assert!(prefix.common_ancestor(old).is_err());
    node.follow([]).unwrap();
    let id = advance(&mut node, parent, 10081, 2);
    let domain = Net::new(net().network_id(), fork).unwrap();
    let model = node
        .env
        .store
        .read_manifest(node.nodes[&id].state.release.point.model)
        .unwrap();
    let edit = tiny_genesis::model_edit(&model, 0, 1.0, false);
    let (end, _) = tiny_genesis::register_for(&mut node, id, &key(), &edit, None, None);
    assert_eq!(
        node.nodes[&end]
            .state
            .windows
            .values()
            .next()
            .unwrap()
            .registrations(),
        1
    );
    let mut page = vec![6, 0];
    old.id_at(10079).unwrap().encode(&mut page);
    page.push(3);
    for block in [parent, id, end] {
        page.extend(&node.inputs[&block].header);
    }
    node.verify_ancestry(&page, end).unwrap();
    assert!(original.verify_ancestry(&page, end).is_err());
    assert_eq!(prefix.common_ancestor(&node.cursors[&end]).unwrap(), 10080);
    node.follow([]).unwrap();
    let pin = node.export_checkpoint().unwrap();
    assert_eq!((pin.height, pin.fork), (10058, 0));
    assert_eq!(node.tip().release.fork, domain.fork_id());
    let mut old_domain = node.inputs[&end].clone();
    let mut header = BlockHeader::decode_exact(&old_domain.header).unwrap();
    header.fork = 0;
    let key = node.prefix(id).unwrap().next_work_key().unwrap();
    old_domain.header = crate::work::mine_for_test(header, &key).encode_to_vec();
    assert!(matches!(
        node.stage(old_domain),
        Err(Failure::Invalid("wrong-branch"))
    ));
}

fn configure(node: &mut Node, tip: Hash, choice: Rejection) {
    let order = node.cursors.get_mut(&tip).unwrap();
    let mut empty = order.clone();
    empty.truncate(0).unwrap();
    let configured = empty.with_rejections(vec![choice]).unwrap();
    node.split_id = configured.split_id();
    order.splits = configured.splits;
}

// Restore the same synthetic funded boundary, then replay all subsequent
// records through the production recovery path with a fresh model store.
fn reopen_funded(dir: &Temp, fresh: &Temp, choice: Rejection) -> Node {
    recover_funded(dir, fresh, choice, false)
}

fn recover_funded(dir: &Temp, fresh: &Temp, choice: Rejection, inspect: bool) -> Node {
    let mut node = funded(fresh);
    let id = parent_id(&node);
    let order = &node.cursors[&id];
    let mut archive = if inspect {
        Archive::inspect(&dir.0, order, Some(u128::MAX)).unwrap().0
    } else {
        Archive::open(&dir.0, order, Check::Sample).unwrap()
    };
    let Some(Record::Block(input, None, summary)) = archive.read_next(&node.env.rules).unwrap()
    else {
        panic!("missing boundary input")
    };
    assert_eq!(input.header, node.inputs[&id].header);
    let state = &node.nodes[&id].state;
    let expected =
        archive::RegistrationSummary::checked(state.release.point.height, id, &state.registered);
    assert!(summary == Some(expected), "checked boundary registrations");
    let Some(Record::Head(head, pin)) = archive.read_next(&node.env.rules).unwrap() else {
        panic!("missing boundary head")
    };
    assert_eq!((head, pin), (id, node.checkpoint()));
    node.archive = archive;
    configure(&mut node, id, choice);
    node.recover(None).unwrap();
    node
}

#[test]
fn restart_between_verdict_and_head_restores_the_common_snapshot() {
    let _work = crate::work::test_work();
    let (dir, fresh) = (Temp::new(), Temp::new());
    let (mut node, prior, bad, proof) = bonded_case(&dir);
    let choice = node.cursors[&prior].splits[0].clone();
    let expected = node.nodes[&prior].state.clone();
    let parent_height = expected.ledger.height();
    let before_pin = parent_height + expected.rules.order.get("Finality");
    let accepted = node.stage(bad.clone()).unwrap();
    advance(&mut node, accepted, before_pin, 1);
    node.follow([]).unwrap();
    let old = node.tip();
    assert!(node.admit([3; 32], &proof).unwrap());
    assert_eq!(old.ledger.height(), before_pin);
    drop(node);
    let inspection = Temp::new();
    let inspected = recover_funded(&dir, &inspection, choice.clone(), true);
    assert!(matches!(
        inspected.read(Select::Head),
        Err(Failure::Unverified)
    ));
    assert!(inspected.inspection_needs_head_repair());
    drop(inspected);
    let mut node = reopen_funded(&dir, &fresh, choice.clone());
    assert_eq!(node.checkpoint(), (parent_height, prior));
    assert_eq!(node.tip().ledger.state(), expected.ledger.state());
    assert_eq!(node.tip().chainwork, expected.chainwork);
    assert_eq!(node.tip().release, expected.release);
    assert_eq!(node.model().unwrap().release(), &expected.release);
    assert_eq!(old.ledger.improvements(), 1);
    assert!(matches!(node.stage(bad), Err(Failure::Mismatch(_))));
    assert_eq!(node.evidence().next().unwrap(), proof);
    drop(node);
    let inspected = recover_funded(&dir, &Temp::new(), choice, true);
    assert!(!inspected.inspection_needs_head_repair());
    assert_eq!(
        inspected.read(Select::Head).unwrap().release(),
        expected.release
    );
}

#[test]
fn competing_verdict_rejects_stale_suffix_across_restart_without_stopping_the_pin() {
    let _work = crate::work::test_work();
    let (dir, fresh) = (Temp::new(), Temp::new());
    let (mut node, prior, bad, proof) = bonded_case(&dir);
    let choice = node.cursors[&prior].splits[0].clone();
    let parent = &node.nodes[&prior].state;
    let height = parent.ledger.height() + 1;
    let pin_tip = height + parent.rules.order.get("Finality");
    let target = node.stage(bad.clone()).unwrap();
    let child = advance(&mut node, target, height + 1, 1);
    let stale = node.inputs[&child].clone();
    let extension = ordinary(&node, child, 1, &[]).unwrap();
    let other = advance(&mut node, prior, pin_tip, 2);
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    assert_eq!(pin.0, height);
    assert_ne!(pin.1, target);
    assert!(node.dispute([4; 32], &proof).unwrap());
    assert_eq!(node.conflict(), None);
    assert!(node.excluded.contains(&child));
    drop(node);
    let mut node = reopen_funded(&dir, &fresh, choice);
    assert!(node.verdict(target, 0).unwrap().upheld);
    for input in [bad, stale, extension] {
        assert!(matches!(node.stage(input), Err(Failure::Mismatch(_))));
    }
    assert!(node.follow([]).unwrap().detach.is_empty());
    assert_eq!(parent_id(&node), other);
    assert_eq!(node.checkpoint(), pin);
    assert!(node.conflict().is_none());
}

/// Local proofs admitted together are processed before one reselection
/// (06, Finality and recovery).
/// Branch A ends in a selected block with an unsampled row fault. Branch B
/// forks just below it with its own faulty copy and reaches Finality blocks
/// past that copy, so selecting B pins it. Reselecting inside the first
/// adjudication selected B, and the second proof then stopped advancement
/// as a proven error at the checkpoint. Processing both first excludes both
/// faults and selects one of their parents.
#[test]
fn admitted_proofs_are_processed_before_one_reselection() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, bad, proof, (trained, grant)) = bonded_training_case(&dir);
    let fork = node.nodes[&prior].header().unwrap().parent;
    let height = node.nodes[&prior].state.ledger.height() + 1;
    let finality = node.nodes[&prior].state.rules.order.get("Finality");
    let target_a = node.stage(bad).unwrap();
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), target_a);
    let pin = node.checkpoint();
    assert!(pin.0 < height);

    let prior_b = node.stage(ordinary(&node, fork, 2, &[]).unwrap()).unwrap();
    let bad_b =
        tiny_genesis::score_block(&node, prior_b, trained, &key(), SENDER, Some(grant), true);
    let (_, proof_b) = tiny_genesis::item_evidence(&node, prior_b, &bad_b);
    let target_b = node.stage(bad_b).unwrap();
    let tip_b = advance(&mut node, target_b, height + finality, 2);
    // Staging selects nothing. While relays wait the daemon selects nothing.
    assert_eq!(parent_id(&node), target_a);

    let principal = [9; 32];
    assert!(node.submit_item_dispute(principal, &proof).unwrap());
    assert_eq!(
        node.checkpoint(),
        pin,
        "the first proof moved the checkpoint"
    );
    assert!(node.submit_item_dispute(principal, &proof_b).unwrap());
    assert_eq!(node.conflict(), None);
    assert!(node.excluded.contains(&tip_b));

    assert!(node.reselect_excluded().unwrap());
    assert!(!node.reselect_excluded().unwrap());
    assert!([prior, prior_b].contains(&parent_id(&node)));
    assert_eq!(node.conflict(), None);
}

#[test]
fn bonded_local_disagreement_survives_retry_and_restart() {
    let _work = crate::work::test_work();
    let (dir, fresh) = (Temp::new(), Temp::new());
    let (mut node, prior, bad, proof) = bonded_case(&dir);
    let choice = node.cursors[&prior].splits[0].clone();
    let target = h(HashContext::BlockHeader, &bad.header);
    node.mode = Check::All;
    assert!(matches!(node.stage(bad.clone()), Err(Failure::Mismatch(id)) if id == target));
    assert!(node.verdict(target, 0).unwrap().local);
    assert!(!node.cursors.contains_key(&target));
    node.mode = Check::MissFirst;
    assert!(matches!(node.stage(bad.clone()), Err(Failure::Mismatch(_))));
    assert!(node.dispute([1; 32], &proof).unwrap());
    let correct = node.nodes[&target]
        .panel
        .as_ref()
        .unwrap()
        .proof(target, 1)
        .unwrap();
    assert!(!node.dispute([1; 32], &correct).unwrap());
    drop(node);
    let mut node = reopen_funded(&dir, &fresh, choice);
    node.mode = Check::MissFirst;
    assert!(matches!(node.stage(bad), Err(Failure::Mismatch(_))));
    let budget = node.env.rules.limits.score_budget;
    node.meters.charge([1; 32], target, budget, budget).unwrap();
    assert!(!node.dispute([1; 32], &correct).unwrap());
    let uncached = node.nodes[&target]
        .panel
        .as_ref()
        .unwrap()
        .proof(target, 2)
        .unwrap();
    assert!(matches!(
        node.dispute([2; 32], &uncached),
        Err(Failure::RateLimited)
    ));
    assert!(node.verdict(target, 2).is_none());
    let mut incorrect_path = correct;
    *incorrect_path.last_mut().unwrap() ^= 1;
    assert!(node.dispute([1; 32], &incorrect_path).is_err());
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), prior);
    assert_eq!(node.evidence().collect::<Vec<_>>(), [proof]);
}

/// A head pin borrows the published order. Both scored paths take
/// `read(Select::Head)`, so `order.landing()` is the published parent's.
#[test]
fn head_pin_uses_the_published_order_beside_an_unpublished_child() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = funded(&dir);
    let pin = node.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let landing = pin.order.landing().unwrap().map(|(trial, _)| trial);
    let child = advance(&mut node, parent.head.block_id, parent.head.height + 1, 1);
    assert_eq!(
        node.nodes[&child].state.release.point.height,
        parent.head.height + 1
    );
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.snapshot(), parent);
    assert_eq!(
        (pin.order.height(), pin.order.tip_id()),
        (parent.head.height, parent.head.block_id)
    );
    assert_eq!(
        pin.order.landing().unwrap().map(|(trial, _)| trial),
        landing
    );
}

/// Capacity planning measures headroom with this process's light work
/// memory already held (12 §6). `MemoryAllowance::sample` is the same
/// sample that diagnostics and `admit_dispute_models` compare against, so a
/// held work reservation is never available to them twice.
#[test]
fn held_work_memory_is_outside_the_sampled_headroom() {
    struct Held(u128);
    use super::super::super::capacity::{self, Source};
    impl Source for Held {
        fn disk(&self, _: &std::path::Path) -> Option<u128> {
            Some(u128::MAX)
        }
        fn memory(&self) -> Option<u128> {
            Some(self.0)
        }
        fn held_work_memory(&self) -> Option<u128> {
            Some(1 << 30)
        }
    }
    let models = 64 << 20;
    for (free, fits) in [(models - 1, false), (models, true)] {
        let source = Held(free);
        let sampled = capacity::MemoryAllowance::sample(&source).unwrap();
        assert_eq!(sampled.remaining(), source.try_memory().unwrap());
        assert_eq!(sampled.check(models).is_ok(), fits);
        assert_eq!(
            capacity::check_planning_memory(models, source.try_memory().unwrap()).is_ok(),
            fits
        );
    }
}

/// The node authenticates both endpoints before running the disputed job
/// (08 §6.5). A child field that is not
/// available must leave the filing pending before the baseline is scored.
#[test]
fn dispute_loads_both_endpoints_before_scoring() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, input, proof) = bonded_case(&dir);
    let order = node.prefix(prior).unwrap();
    let (claim, _) = super::super::filing::Claim::read(
        &node.env,
        &order,
        &node.nodes[&prior].state,
        &input,
        &proof,
        &mut node.source,
        false,
    )
    .unwrap();
    drop(order);
    let store = &node.env.store;
    let before = store
        .read_manifest(node.nodes[&prior].state.release.point.model)
        .unwrap();
    let after = store
        .read_manifest(BlockHeader::decode_exact(&input.header).unwrap().model)
        .unwrap();
    let (&digest, _) = after
        .fields()
        .iter()
        .find(|(digest, _)| {
            !before.fields().contains_key(*digest) && store.chunk_path(**digest).is_file()
        })
        .expect("a stored field unique to the child");
    let path = store.chunk_path(digest);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    node.env.scoring = Arc::new(scoring::backend::NodeScoring::new());
    let checked = claim.check(&node.env);
    let workers = node.env.scoring.status().workers;
    std::fs::write(&path, bytes).unwrap();
    assert!(checked.is_err(), "missing child field: {checked:?}");
    assert_eq!(
        workers, 0,
        "baseline scored before the child loaded: {checked:?}"
    );
    assert!(claim.check(&node.env).is_ok());
    assert!(node.env.scoring.status().workers > 0);
}

/// A cloned window owns its service-history vector and tree nodes even when
/// every entry is shared.
#[test]
fn cloned_window_charges_its_private_storage() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (node, prior, _, _) = bonded_case(&dir);
    use super::super::super::regular::Window;
    let alone = size_of::<Window>() as u128;
    let window = node.nodes[&prior]
        .state
        .windows
        .values()
        .find(|window| window.capacity_bytes(&mut std::collections::HashSet::new()) > alone)
        .expect("a window with registered entries");
    let clone = Arc::new(Window::clone(window));
    let mut seen = std::collections::HashSet::new();
    let first = window.capacity_bytes(&mut seen);
    let second = clone.capacity_bytes(&mut seen);
    assert!(first > second);
    assert!(
        second > alone,
        "clone charged {second} bytes, the window header alone is {alone}"
    );
}

/// Re-sign `contested` after `edit` changes its rows. Rebuild the item root,
/// the first row's path, the body ID, package length, part root, score
/// authority and work, so only the edited rows differ.
fn resign_rows(
    node: &Node,
    prior: Hash,
    contested: &BlockInput,
    edit: impl FnOnce(&mut [super::super::body::Item]),
) -> (BlockHeader, BlockInput, Vec<u8>) {
    let mut header = BlockHeader::decode_exact(&contested.header).unwrap();
    let body = tiny_genesis::score_body(node, &header, contested);
    let start = contested.body.len() - body.item_wire_len;
    let draw = body.improvement.as_ref().unwrap().draw;
    let mut rows = body.items;
    edit(&mut rows);
    let mut input = contested.clone();
    input.body.truncate(start);
    VarU64(rows.len() as u64).encode(&mut input.body);
    for row in &rows {
        row.encode(&mut input.body);
    }
    let before = node.nodes[&prior].state.release.point.model;
    let ids: Vec<_> = rows
        .iter()
        .map(|row| row.digest_models(draw, before, header.model))
        .collect();
    header.item_root = nacre_codec::merkle_root(&ids);
    header.body_id = h(HashContext::BlockBody, &input.body);
    let payload = input.payloads.values().next().unwrap();
    header.package_bytes = (input.body.len() + payload.len()) as u64;
    header.part_root = nacre_codec::merkle_root(&[&[&input.body[..], payload].concat()]);
    tiny_genesis::attest_score(&mut header, mining_grant(node, prior));
    let work_key = node.prefix(prior).unwrap().next_work_key().unwrap();
    let header = crate::work::mine_for_test(header, &work_key);
    input.header = header.encode_to_vec();
    let mut evidence = vec![2, 0];
    header.id().encode(&mut evidence);
    rows[0].encode(&mut evidence);
    nacre_codec::ListProof::build(&ids, 0)
        .unwrap()
        .encode(&mut evidence);
    (header, input, evidence)
}

/// A v6 sibling frames every row as the 05 kind at its
/// position (08 §6.5 step 1). Position 1448 starts kind 16 with two checks
/// per side. Tagging it kind 7 with no checks is a framing defect of the
/// mined block even though only row 0 is disputed and scored.
#[test]
fn sibling_row_kind_follows_its_position() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, _) = bonded_case(&dir);
    let (header, input, evidence) = resign_rows(&node, prior, &contested, |rows| {
        let row = &mut rows[1448];
        assert_eq!((row.kind, row.baseline.checks.as_slice().len()), (16, 2));
        row.kind = 7;
        row.baseline.checks = nacre_codec::List::new(vec![]).unwrap();
        row.child.checks = nacre_codec::List::new(vec![]).unwrap();
    });
    let filing = read_filing(&mut node, prior, &input, &evidence);
    assert!(
        matches!(filing, Err(Failure::Invalid("item order or check count"))),
        "filing: {filing:?}"
    );
    let retention = node.retain_sibling(input);
    assert!(
        matches!(
            retention,
            Err(Failure::Invalid("item order or check count"))
        ),
        "retention: {retention:?}"
    );
    assert!(node.inputs.record(&header.id()).is_none());
}

/// A history ID outside the vocabulary in another guard
/// row is an unrelated row semantic. The sibling still frames and the
/// named first-row mismatch collects. The disputed row keeps its ID range.
#[test]
fn unrelated_history_id_does_not_suppress_collection() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, _) = bonded_case(&dir);
    let mut mutated = Vec::new();
    let (header, input, evidence) = resign_rows(&node, prior, &contested, |rows| {
        let row = &mut rows[1513];
        assert_eq!(row.kind, 17);
        let histories = row.histories.as_mut().unwrap();
        let mut ids = histories[0].as_slice().to_vec();
        ids[0] = u32::MAX;
        histories[0] = nacre_codec::List::new(ids).unwrap();
        mutated = row.encode_to_vec();
    });
    // The same row is no row of a regular block.
    assert!(matches!(
        super::super::body::Item::decode_exact(&mutated),
        Err(nacre_codec::Error::InvalidValue("generated history domain"))
    ));
    read_filing(&mut node, prior, &input, &evidence).unwrap();
    let target = header.id();
    assert_eq!(node.retain_sibling(input).unwrap(), target);
    let replacement = ordinary(&node, prior, 2, &[filing_tx(&header, &evidence)]).unwrap();
    node.stage(replacement).unwrap();
    assert!(node.verdict(target, 0).unwrap().upheld);
    node.follow([]).unwrap();
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
}

/// Another scoring job finishes while the staged block's private check
/// samples the shared host account. The busy reading leaves staging
/// pending. The next sample admits the check and the block stages.
#[test]
fn private_check_waits_out_a_busy_scoring_account() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, _) = bonded_case(&dir);
    let account = scoring::allowance::BusyAccount::new(
        nacre_host::available_parallelism().unwrap(),
        1 << 40,
        None,
    );
    node.env.scoring = Arc::new(scoring::backend::NodeScoring::with_budget(Arc::clone(
        &account.budget,
    )));
    account.release_during_next_reading();
    let before = account.readings();
    let target = node.stage(contested).unwrap();
    assert!(account.released());
    assert!(account.readings() - before >= 2);
    assert_eq!(node.nodes[&target].header().unwrap().parent, prior);
    assert!(node.env.scoring.status().workers > 0);
}

/// The private check from `stage_or_check` gives the same verdict when
/// scored outside the node lock as it does inline. A full check returns
/// the disagreeing row, after which the node retains the local verdict
/// and excludes the block.
#[test]
fn deferred_private_check_records_the_inline_verdict() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, bad, _) = bonded_case(&dir);
    let target = h(HashContext::BlockHeader, &bad.header);
    node.mode = Check::All;
    let Staging::Check(check) = node.stage_or_check(bad).unwrap() else {
        panic!("a scored block hands its private check back");
    };
    assert_eq!(check.id(), target);
    assert!(!node.staged(target));
    assert!(node.verdict(target, 0).is_none());
    assert!(node.inputs.record(&target).is_none());
    assert!(!node.cursors.contains_key(&target));
    let rows = check.run();
    assert_eq!(rows.id(), target);
    assert!(matches!(
        node.stage_checked(rows),
        Err(Failure::Mismatch(id)) if id == target
    ));
    assert!(node.verdict(target, 0).unwrap().local);
    assert!(!node.cursors.contains_key(&target));
    assert_eq!(node.nodes[&target].header().unwrap().parent, prior);
}

/// Rows scored for one check never stand for another. The
/// recorded sample misses the disagreeing row and passes. Its plan is then
/// replaced by a full check before the second pass: that pass hands back the
/// new check instead of using the passing rows, and the full check's rows
/// exclude the block.
#[test]
fn scored_rows_of_another_plan_are_not_used() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, _, bad, _) = bonded_case(&dir);
    let target = h(HashContext::BlockHeader, &bad.header);
    let header = HeaderEnvelope::decode_framed(&bad.header)
        .unwrap()
        .fields()
        .clone();
    assert_eq!(node.mode, Check::MissFirst);
    let Staging::Check(sampled) = node.stage_or_check(bad).unwrap() else {
        panic!("a scored block hands its private check back");
    };
    let passing = sampled.run();
    node.archive
        .write_plan(&header, &items::CheckPlan::All)
        .unwrap();
    let Staging::Check(full) = node.stage_checked(passing).unwrap() else {
        panic!("rows of the sampled check stood for the full check");
    };
    assert_eq!(full.id(), target);
    assert!(!node.staged(target));
    assert!(matches!(
        node.stage_checked(full.run()),
        Err(Failure::Mismatch(id)) if id == target
    ));
    assert!(node.verdict(target, 0).unwrap().local);
}

/// A check that passes stages the block as `stage` does,
/// with the same retained record and no proof.
#[test]
fn deferred_private_check_stages_a_passing_block() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, prior, contested, _) = bonded_case(&dir);
    let target = h(HashContext::BlockHeader, &contested.header);
    let Staging::Check(check) = node.stage_or_check(contested).unwrap() else {
        panic!("a scored block hands its private check back");
    };
    let Staging::Staged(id) = node.stage_checked(check.run()).unwrap() else {
        panic!("the same check's rows were not used");
    };
    assert_eq!(id, target);
    assert!(node.staged(target));
    assert_eq!(node.nodes[&target].header().unwrap().parent, prior);
    assert!(node.inputs.record(&target).is_some());
    assert!(
        node.inputs
            .repairs(&target)
            .all(|record| record.proof.is_none())
    );
    assert!(node.verdict(target, 0).is_none());
    assert!(node.cursors.contains_key(&target));
}
