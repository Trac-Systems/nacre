//! Tests for the isolated policy-1 profile and bounty resource accounting.
use super::*;
use crate::BlockVersion;
use crate::node::{
    policy1::close::OutcomeClock,
    regular::Window,
    replay::{TemplateFields, preview_template},
};
use nacre_codec::merkle_root;
use nacre_ledger::score_signing_message;

/// An empty keyless v7 ordinary child of `parent_id`, closed as replay
/// closes it.
fn active_ordinary<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent_id: Hash,
) -> BlockInput {
    let order = node.prefix(parent_id).unwrap();
    let parent = &node.nodes[&parent_id].state;
    let (net, rejection) = node.env.domain(&order, parent).unwrap();
    assert!(rejection.is_none());
    let (trial, _) = order.opening().unwrap();
    let journal = parent
        .ledger
        .begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: parent_id,
                pool: order.active().pool,
                kind: BlockKind::Ordinary(attempt(net, trial)),
            },
            Some(attempt(net, trial)),
            None,
            parent.upgrades.retiring(),
        )
        .unwrap();
    let mut book = parent.upgrades.clone();
    book.starts(order.height() + 1);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
        upgrade: book.commitment(order.active().rules).unwrap(),
        producer: [1; 32],
    };
    let mut input = BlockInput::default();
    // Version 7, no registrations, Tx, transition or improvement, no rows.
    input.body.extend([7, 0, 0, 0, 0, 0, 0]);
    input.header = preview_template(
        &order,
        &journal,
        close,
        TemplateFields {
            active: order.active(),
            time_ms: order.median_at(order.height()).unwrap() + 1,
            parameters: order.active().parameters.hash(),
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
    super::suite::transition_selection::recalculate_body(&mut input, &order, BlockVersion::Active);
    input
}

/// After a policy-1 enablement the next ordinary height
/// opens a start whose window carries the registry, Plan and anchor terms
/// frozen on its checked parent (06 "Policy 1 trial terms"). Without
/// them a landing at b has no schedule ("active landing schedule"). A parent
/// without its checked terms makes the opening wait.
#[test]
fn policy1_opening_freezes_the_checked_parent_terms() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, enabled) = super::suite::transition_selection::activated(&dir);
    let parent = Arc::clone(&node.nodes[&enabled].state);
    let order = node.prefix(enabled).unwrap();
    let (net, _) = node.env.domain(&order, &parent).unwrap();
    let (trial, start) = order.opening().unwrap();
    let child = node.stage(active_ordinary(&node, enabled)).unwrap();
    let (registry, plan) = parent
        .upgrades
        .outcome()
        .terms()
        .expect("installed policy-1 terms");
    let window = &node.nodes[&child].state.windows[&trial.heights.a];
    let frozen = window
        .outcome()
        .expect("a policy-1 window carries its frozen terms");
    assert_eq!(frozen.plan(), plan);
    assert_eq!(frozen.registry(), registry);
    assert!(frozen.binds(order.active().rules, order.active().pool));
    assert_eq!(frozen.context(), start.context);
    assert_eq!(frozen.heights(), start.heights);
    assert_eq!(frozen.capacity(), start.frozen);
    assert_eq!(window.attempt, attempt(net, trial));

    let mut bare = (*parent).clone();
    bare.upgrades.set_test_outcome(OutcomeClock::default());
    let opened = Window::open(&order, &bare, net, trial, start, parent.ledger.ledger());
    assert!(
        matches!(opened, Err(Failure::Pending)),
        "{:?}",
        opened.err()
    );
}

const PRODUCER: Hash = [73; 32];
const ANCHOR: Hash = [75; 32];

fn active_terms() -> SettlementParameters {
    SettlementParameters::from_checked_table(&ParameterTable::active().encode_to_vec()).unwrap()
}

fn context(height: u64) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: [76; 32],
        parent: ANCHOR,
        pool: [0; 32],
        kind: BlockKind::Ordinary(nacre_ledger::TrainingAttempt {
            net: net(),
            anchor: ANCHOR,
            start: height,
            trial: 0,
        }),
    }
}

/// A native v2 transaction of PRODUCER under active terms.
fn native_tx(terms: SettlementParameters, action: &[u8], height: u64) -> Vec<u8> {
    let mut core = vec![2, 0];
    net().network_id().encode(&mut core);
    net().fork_id().encode(&mut core);
    PRODUCER.encode(&mut core);
    0u16.encode(&mut core);
    0u64.encode(&mut core);
    core.extend([0, 0]);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1]);
    core.extend(action);
    core.push(0);
    let purpose = SigningPurpose::Tx;
    let signer = nacre_ledger::AccountSigningContext::from_transaction_core(
        net(),
        purpose,
        purpose.signer_role(),
        PRODUCER,
        &core,
        terms.authority_policy(),
    )
    .unwrap();
    let mut signed = vec![2, 0];
    signed.extend(core);
    Proof::new(vec![key().sign(signer.message()).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    signed
}

/// An active parent at `height` whose PRODUCER holds a funded mining grant.
fn granted_parent(height: u64) -> SettledLedger {
    let mut ledger = Ledger::new();
    let mut account = Account::with_balance(100_000_000);
    account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(PRODUCER),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let mut state = nacre_ledger::SettlementState {
        ledger: ledger.root(),
        supply: ledger.outstanding().unwrap(),
        minimum: 1,
        upgrade: [0; 32],
        base_rate: 1,
        epoch_supply: 0,
        tail: false,
    };
    let terms = active_terms();
    let before = SettledLedger::from_state(height - 1, 1, state.clone(), ledger).unwrap();
    let mut setup = before.begin_height(&terms, context(height)).unwrap();
    let tx = native_tx(
        terms,
        &tiny_genesis::mining_grant_action(tiny_genesis::FIRST_SCORE_BOND),
        height,
    );
    let tx = SignedTx::read(&mut Reader::new(&tx), terms.authority_policy()).unwrap();
    setup.include_transaction(&tx.request(net(), 1)).unwrap();
    setup.execute_mining_grant().unwrap();
    assert_eq!(setup.receipts()[0].outcome, Outcome::Success);
    let ledger = setup.ledger().clone();
    state.ledger = ledger.root();
    state.supply = ledger.outstanding().unwrap();
    SettledLedger::from_state(height, 1, state, ledger).unwrap()
}

/// A bonded executed migration on an active branch signs
/// one comparison at R = 1544 (06 "Activation and migration", 10 §6). The
/// template entry point refuses active terms, so replay verifies the
/// mining proof in the row context of its checked journal.
#[test]
fn bonded_active_migration_verifies_in_its_row_context() {
    use crate::HeaderEnvelope;
    use nacre_ledger::verify_mining_score_rows;
    use nacre_rules::grants::ScoreRows;

    let terms = active_terms();
    let policy = terms.authority_policy();
    let parent = granted_parent(100);
    let grant = parent.ledger().mining_grant(PRODUCER).unwrap().unwrap().id;
    let rows = vec![[0; 32]; 1544];
    let empty = merkle_root(&[] as &[Hash]);
    let header = BlockHeader {
        network: net().network_id(),
        fork: net().fork_id(),
        genesis: [76; 32],
        height: 101,
        parent: ANCHOR,
        time_ms: 202_000,
        work: 1,
        producer: PRODUCER,
        rules: [0; 32],
        parameters: terms.hash(),
        pool: [0; 32],
        guards: [0; 32],
        model: [79; 32],
        state: [0; 32],
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: 1544,
        item_root: merkle_root(&rows),
        gain: 0,
        last_target: 17180,
        improvements: 0,
        body_id: [0; 32],
        package_bytes: 800_000,
        part_root: [0; 32],
        bond: terms.mining.required(0, 0).unwrap(),
        score_auth: None,
        nonce: 7,
    };
    let envelope = HeaderEnvelope::new(BlockVersion::Active, header.clone());
    let raw = envelope.encode_to_vec();
    let prefix = &raw[..crate::HEADER_PREFIX_BYTES];
    let message =
        score_signing_message(net(), prefix, &grant, policy, ScoreRows::MIGRATION).unwrap();
    let mut proof = grant.to_vec();
    proof.extend(
        tiny_genesis::mining_key()
            .sign(&message)
            .unwrap()
            .to_nbe()
            .unwrap(),
    );
    let ledger = parent.ledger();
    // Replay opens an executed migration as Activation { migration: true }
    // and takes R from that journal, not from the header.
    let journal = |kind| {
        parent
            .begin_height(
                &terms,
                BlockContext {
                    kind,
                    ..context(101)
                },
            )
            .unwrap()
    };
    let migration = journal(BlockKind::Activation { migration: true });
    let rows = migration.score_rows(crate::shape::STORED_ROWS).unwrap();
    assert_eq!(rows, ScoreRows::MIGRATION);
    let post = migration.ledger();

    // The template entry point, which derives R from the header.
    assert!(matches!(
        nacre_ledger::verify_mining_score(ledger, post, net(), prefix, &proof, policy),
        Err(Error::InvalidValue("active score rows need trusted R"))
    ));
    let score =
        verify_mining_score_rows(ledger, post, net(), prefix, &proof, policy, rows).unwrap();
    let mut mined = header.clone();
    mined.score_auth = Some(crate::ScoreAuthority::new(proof.clone()).unwrap());
    assert_eq!(
        score.block_id(header.nonce),
        HeaderEnvelope::new(BlockVersion::Active, mined).id()
    );
    // The checked rows gate the template: an unexecuted transition has no
    // comparison to sign, and a policy-1 landing's R (1544 + N_total) does
    // not cover these 1544 rows. The signature itself binds only the prefix.
    let failed = journal(BlockKind::Activation { migration: false });
    let none = failed.score_rows(crate::shape::STORED_ROWS).unwrap();
    assert_eq!(none, ScoreRows::NONE);
    for other in [none, ScoreRows::regular(crate::shape::STORED_ROWS + 8, 1)] {
        assert!(matches!(
            verify_mining_score_rows(ledger, post, net(), prefix, &proof, policy, other),
            Err(Error::InvalidValue(
                "mining score rows" | "mining score template"
            ))
        ));
    }
    let mut wrong = proof.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert!(verify_mining_score_rows(ledger, post, net(), prefix, &wrong, policy, rows).is_err());
}
