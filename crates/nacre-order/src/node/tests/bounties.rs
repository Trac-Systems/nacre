use super::*;
use nacre_ledger::{BountyTest, Outcome, SignedTx};

const PARITY: &[u8] = include_bytes!("../../../tests/fixtures/bounty-parity.nbe");

fn blob(r: &mut Reader<'_>) -> Vec<u8> {
    nacre_codec::BoundedBytes::<65_536>::decode(r)
        .unwrap()
        .into_inner()
}

fn fixture_parent(height: u64, minimum: u128, ledger: Ledger) -> SettledLedger {
    let state = SettlementState {
        ledger: ledger.root(),
        minimum,
        supply: ledger.outstanding().unwrap(),
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: [0; 32],
    };
    SettledLedger::from_state(height, 0, state, ledger).unwrap()
}

fn funded_account() -> Ledger {
    let mut ledger = Ledger::new();
    let mut account = Account::with_balance(20_000_000);
    account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(SENDER),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    ledger
}

fn ordinary_context(node: &Node, height: u64) -> BlockContext {
    let genesis = node.tip().release.block_id;
    let net = net();
    let anchor = [0x73; 32];
    BlockContext {
        net,
        genesis,
        parent: anchor,
        pool: node.prefix(genesis).unwrap().active().pool,
        kind: BlockKind::Ordinary(TrainingAttempt {
            net,
            start: height,
            trial: 0,
            anchor,
        }),
    }
}

#[test]
fn bounty_500() {
    let dir = Temp::new();
    let node = dir.current_node();
    let origin = node.tip();
    let rules = &origin.rules;
    let minimum = origin.ledger.state().minimum;
    let policy = rules.terms.authority_policy();
    let vector = blob(&mut Reader::new(PARITY));
    let r = &mut Reader::new(&vector);

    let funded = fixture_parent(499, minimum, funded_account());
    let mut opening = funded
        .begin_height(&rules.terms, ordinary_context(&node, 500))
        .unwrap();
    let wire = blob(r);
    let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
    let id = nacre_ledger::CreationCounter::new(h(HashContext::Tx, tx.core), 0)
        .allocate_object(nacre_ledger::ObjectSpace::Bounty, |_, _| false)
        .unwrap();
    opening.include_transaction(&tx.request(net(), 1)).unwrap();
    opening.execute_actions().unwrap();
    assert_eq!(opening.receipts()[0].outcome, Outcome::Success);
    assert_eq!(opening.receipts()[0].encode_to_vec(), blob(r));
    assert_eq!(opening.ledger().root(), Hash::decode(r).unwrap());

    let parent = fixture_parent(518, minimum, opening.ledger().clone());
    let mut journal = parent
        .begin_height(&rules.terms, ordinary_context(&node, 519))
        .unwrap();
    let bounty = parent.ledger().bounty(id).unwrap().unwrap();
    let balance = parent.ledger().spendable(SENDER).unwrap();
    let wire = blob(r);
    let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
    journal.include_transaction(&tx.request(net(), 1)).unwrap();
    journal
        .execute_actions_with_context(
            |_, _| unreachable!(),
            |_, _: &BountyTest| panic!("the empty test must fail preflight"),
            rules.limits.score_budget,
        )
        .unwrap();
    let receipt = &journal.receipts()[0];
    assert_eq!(receipt.outcome, Outcome::Reverted(0));
    assert_eq!(receipt.units, 2000 + 16 * wire.len() as u64);
    assert_eq!(receipt.encode_to_vec(), blob(r));
    assert_eq!(journal.ledger().root(), Hash::decode(r).unwrap());
    assert_eq!(
        journal.ledger().account(SENDER).unwrap().unwrap().lanes[0],
        2
    );
    assert_eq!(
        journal.ledger().spendable(SENDER).unwrap(),
        balance - nacre_rewards::base_fee(1, receipt.units).unwrap()
    );
    assert_eq!(journal.ledger().bounty(id).unwrap(), Some(bounty));
    assert_eq!(r.remaining(), 0);
}

#[test]
fn bounty_opening_deadlines_follow_active_trial_length() {
    let dir = Temp::new();
    let node = dir.current_node();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "TrialBlocks", 20)])
        .unwrap();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    let funded = fixture_parent(499, node.tip().ledger.state().minimum, funded_account());
    let block = ordinary_context(&node, 500);
    let r = &mut Reader::new(PARITY);
    blob(r);
    let vector = blob(r);
    let r = &mut Reader::new(&vector);
    for expected in [Outcome::Reverted(0), Outcome::Success] {
        let wire = blob(r);
        let tx = SignedTx::read(&mut Reader::new(&wire), terms.authority_policy()).unwrap();
        let mut opening = funded.begin_height(&terms, block).unwrap();
        opening.include_transaction(&tx.request(net(), 1)).unwrap();
        opening.execute_actions().unwrap();
        assert_eq!(opening.receipts()[0].outcome, expected);
        assert_eq!(opening.receipts()[0].encode_to_vec(), blob(r));
        assert_eq!(opening.ledger().root(), Hash::decode(r).unwrap());
    }
    assert_eq!(r.remaining(), 0);
}

#[test]
fn bounty_admission_tags_and_scoring_match_python() {
    check_bounty_parity(1, &[0]);
}

#[test]
fn two_bounty_tags_at_one_landing_match_python() {
    check_bounty_parity(2, &[3]);
}

#[test]
fn bounty_reveal_write_exhaustion_bills_scoring_work() {
    check_bounty_parity(1, &[1, 2]);
}

fn check_bounty_parity(tag_count: usize, reveal_cases: &[usize]) {
    use crate::TrialHeights;
    use nacre_codec::VarU64;
    use nacre_ledger::{AcceptedAward, AuthorityContent, LedgerKey, LedgerLeaf};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let origin = node.tip().clone();
    let net = Net::new(origin.release.network.id(), origin.release.fork).unwrap();
    let rules = origin.rules.clone();
    let policy = rules.terms.authority_policy();
    let r = &mut Reader::new(PARITY);
    blob(r);
    blob(r);
    let hash = |r: &mut Reader<'_>| Hash::decode(r).unwrap();
    let mut before = Ledger::new();
    for _ in 0..VarU64::decode(r).unwrap().0 {
        let key = LedgerKey::decode_exact(&blob(r)).unwrap();
        before
            .insert(key, LedgerLeaf::decode_exact_for(&key, &blob(r)).unwrap())
            .unwrap();
    }
    assert_eq!(before.outstanding().unwrap(), u128::decode(r).unwrap());
    assert_eq!(before.root(), hash(r));
    let anchor = hash(r);
    let seed = hash(r);
    let bounty_id = hash(r);
    let heights = TrialHeights::new(&rules.order, 0, 19).unwrap();
    let trial = Trial { heights, anchor };
    assert_eq!((heights.a, heights.b), (19, 36));

    // The test ledger is independent of the checked order history. Both use the same bootstrap history.
    let minimum = origin.ledger.state().minimum;
    let pre = fixture_parent(17, minimum, before);
    let before_landing = advance(&mut node, origin.release.block_id, heights.b - 1, 1);
    let landed = advance(&mut node, before_landing, heights.b, 1);
    let order = node.prefix(before_landing).unwrap();
    let mut block = BlockContext {
        net,
        genesis: origin.release.block_id,
        parent: anchor,
        pool: order.active().pool,
        kind: BlockKind::Ordinary(TrainingAttempt {
            net,
            start: 18,
            trial: 0,
            anchor,
        }),
    };
    let mut snapshot = None;
    for outcome in [Outcome::Reverted(0), Outcome::Success] {
        let mut funding = pre.begin_height(&rules.terms, block).unwrap();
        let wire = blob(r);
        let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
        funding.include_transaction(&tx.request(net, 1)).unwrap();
        funding.execute_actions().unwrap();
        assert_eq!(funding.receipts()[0].outcome, outcome);
        assert_eq!(funding.receipts()[0].encode_to_vec(), blob(r));
        assert_eq!(funding.ledger().root(), hash(r));
        if outcome == Outcome::Success {
            snapshot = Some(funding.ledger().clone());
        }
    }
    let snapshot = snapshot.unwrap();
    let admitted = hash(r);
    let ignored = hash(r);

    block.kind = BlockKind::Improvement {
        attempt: attempt(net, trial),
        start_root: snapshot.root(),
    };
    let funded = fixture_parent(heights.b - 1, minimum, snapshot.clone());
    let mut tagged = funded.begin_height(&rules.terms, block).unwrap();

    let store = &node.env.store;
    let anchor_release = Release {
        block_id: anchor,
        ..node.nodes[&order.id_at(heights.a - 1).unwrap()]
            .state
            .release
    };
    let pinned = store.pin(&anchor_release, |_| Ok(())).unwrap();
    let edit_trial = nacre_edit::TrialContext {
        anchor: anchor_release,
        rules: order.active().rules,
        start: heights.a,
        trial: heights.j,
        first_inclusion: heights.b,
        last_inclusion: heights.b,
    };
    let mut limits = rules.limits;
    limits.edits = 2;
    let mut locks = nacre_edit::AdmissionLocks::new(edit_trial, limits).unwrap();
    let mut prefix =
        nacre_edit::Prefix::new(&pinned, edit_trial, heights.b, limits, minimum).unwrap();
    let mut models = vec![prefix.manifest().clone()];
    let mut openings = Vec::new();
    let mut awards = Vec::new();
    assert_eq!(VarU64::decode(r).unwrap().0, 2);
    for position in 0..2 {
        let registration = blob(r);
        let reveal = blob(r);
        let payload = blob(r);
        let context = nacre_rules::trials::decode_context(&mut Reader::new(&registration)).unwrap();
        let start = nacre_rules::admission::RegistrationStart {
            context,
            heights: nacre_rules::trials::TrialHeights {
                start: heights.a,
                close: heights.c,
                draw_input: heights.s,
                buried: heights.f - 1,
                first_use: heights.f,
                landing: heights.b,
            },
            frozen: Exponents::default(),
        };
        let parsed = body::Registration::read(
            &mut Reader::new(&registration),
            &rules,
            &BTreeMap::from([(heights.a, start)]),
        )
        .unwrap();
        assert_eq!(parsed.parsed.bounty, Some(bounty_id));
        let authority = AuthorityContent::from_content(parsed.authority, policy.caps).unwrap();
        let sponsor = parsed
            .sponsor
            .map(|wire| AuthorityContent::from_content(wire, policy.caps).unwrap());
        let signed = nacre_ledger::verify_commitment(
            &snapshot,
            attempt(net, trial),
            parsed.core,
            &authority,
            sponsor.as_ref(),
            policy,
        )
        .unwrap();
        let (core, auth) = reveal.split_at(nacre_rules::trials::RevealCore::BYTES);
        let opening = nacre_rules::trials::RevealCore::decode_exact(core).unwrap();
        assert_eq!(opening.draw, seed);
        let auth =
            AuthorityContent::from_content(&blob(&mut Reader::new(auth)), policy.caps).unwrap();
        let checked = parsed
            .declaration
            .check(&pinned, edit_trial, &limits)
            .unwrap();
        let admitted = locks.admit(checked).unwrap().unwrap();
        let edit = nacre_edit::EditPayload::decode(&payload, &limits).unwrap();
        let candidate = prefix
            .apply_revealed(&admitted, &edit, opening.payload, opening.length)
            .unwrap();
        for (&id, bytes) in candidate.fields() {
            assert_eq!(store.put_field(bytes).unwrap(), id);
        }
        store.put_manifest(candidate.manifest()).unwrap();
        prefix.accept(candidate, 1).unwrap();
        models.push(prefix.manifest().clone());
        awards.push(AcceptedAward {
            commit: signed.id(),
            author: signed.author(),
            bounty: signed.bounty(),
            gain: 1,
        });
        if position < tag_count {
            openings.push((signed, core.to_vec(), auth));
        }
    }
    assert_eq!(
        nacre_codec::merkle_root(&awards.iter().map(|award| award.commit).collect::<Vec<_>>()),
        admitted
    );
    assert_eq!(nacre_codec::merkle_root(&[] as &[Hash]), ignored);
    for (signed, core, auth) in openings {
        tagged
            .verify_enrolled_opening(&signed, &core, &auth)
            .unwrap();
    }

    let tag_roots = [hash(r), hash(r)];
    let ceiling = u128::decode(r).unwrap();
    for manifest in &models {
        assert_eq!(manifest.model_hash(), hash(r));
    }
    assert_eq!(models[0].model_hash(), origin.release.point.model);
    let endpoint = |manifest| {
        bounty::price(
            manifest,
            &[nacre_scorer::cost::WorkItem::Loss { length: 4096 }],
        )
        .unwrap()
    };
    assert_eq!(
        endpoint(&models[0]) + 2 * endpoint(&models[1]) + endpoint(&models[2]),
        ceiling
    );
    bounty::post_tags(
        &node.env,
        &order,
        &upgrade::Book::default(),
        &awards[..tag_count],
        &models[..=tag_count],
        &mut tagged,
    )
    .unwrap();
    assert_eq!(tagged.ledger().root(), tag_roots[tag_count - 1]);

    let funded = fixture_parent(heights.b, minimum, tagged.ledger().clone());
    let order = node.prefix(landed).unwrap();
    block.parent = landed;
    block.kind = BlockKind::Ordinary(attempt(net, order.opening().unwrap().0));
    for case in 0..4 {
        let wire = blob(r);
        let expected_receipt = blob(r);
        let expected_work = u128::decode(r).unwrap();
        let expected_root = hash(r);
        if !reveal_cases.contains(&case) {
            continue;
        }
        let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
        let mut scoring = funded.begin_height(&rules.terms, block).unwrap();
        let mut checks = bounty::Checks {
            env: &node.env,
            order: &order,
            budget: rules.limits.score_budget,
            work: 0,
            local: 0,
            local_failure: None,
        };
        scoring.include_transaction(&tx.request(net, 1)).unwrap();
        let mut revealed = None;
        scoring
            .execute_actions_with_context(
                |_, _| unreachable!(),
                |contract, test| {
                    revealed = Some((contract.clone(), test.clone()));
                    checks.evaluate(contract, test)
                },
                rules.limits.score_budget,
            )
            .unwrap();
        assert_eq!(checks.work, expected_work);
        assert_eq!(scoring.ledger().root(), expected_root);
        assert_eq!(scoring.receipts()[0].encode_to_vec(), expected_receipt);

        if case == 1 {
            let mut short = funded.begin_height(&rules.terms, block).unwrap();
            short.include_transaction(&tx.request(net, 1)).unwrap();
            checks.budget = expected_work - 1;
            checks.work = 0;
            checks.local = 0;
            assert!(
                short
                    .execute_actions_with_context(
                        |_, _| unreachable!(),
                        |contract, test| checks.evaluate(contract, test),
                        rules.limits.score_budget,
                    )
                    .is_err()
            );
            assert!(short.receipts().is_empty());
        }
        if case == 0 {
            // A read reconstructing these gains admits the copied jobs,
            // retained manifests and serial endpoint before loading weights.
            let (record, test) = revealed.take().unwrap();
            let gains = bounty::historical_gains(&node.env, &order, &record, &test).unwrap();
            assert_eq!(gains.len(), tag_count);
            let peak = models[..=tag_count]
                .iter()
                .map(|manifest| {
                    let (endpoint, scratch) = scoring::endpoint_memory(manifest, true).unwrap();
                    endpoint + scratch
                })
                .max()
                .unwrap();
            let held = std::mem::replace(
                &mut node.env.capacity_source,
                Arc::new(CapacityFixture {
                    disk: Some(u128::MAX),
                    memory: Some(peak),
                }),
            );
            assert!(matches!(
                bounty::historical_gains(&node.env, &order, &record, &test),
                Err(Failure::CapacityPending(_))
            ));
            node.env.capacity_source = held;
        }
    }
    assert_eq!(r.remaining(), 0);
}
