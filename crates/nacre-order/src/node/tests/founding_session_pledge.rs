//! Unattended filing on a disposable founding network. After one Master
//! grant of session permissions 47, 48 and 49, the author's session alone
//! signs the Commitment 8, its pledge and the Reveal 8 opening, and the edit
//! lands on both nodes. The pledge and the fee count against the session's
//! daily limit. Once the main key revokes the session, an edit it already
//! pledged cannot land and its pledge returns on omission.

use super::founding_network::*;
use super::*;
use nacre_codec::{List, SortedSet};
use nacre_ledger::{AssetLimit, AuthorityAction, SessionGrant, Signer};

/// Session permissions 47 (pledge), 48 (commitment) and 49 (opening).
const AUTOMATION: u64 = (1 << 47) | (1 << 48) | (1 << 49);

fn add_session(key: &HybridSecretKey, limit: u128) -> Vec<u8> {
    AuthorityAction::AddSessionKey(Box::new(SessionGrant {
        key: Box::new(key.public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![]).unwrap()),
        actions: AUTOMATION,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }))
    .encode_to_vec()
}

/// The automation session's edit of the head's next start.
fn session_edit(
    node: &FoundingNode,
    key: &HybridSecretKey,
    author: Hash,
    at: &[u32],
) -> PledgedEdit {
    let sign = |purpose, core: &[u8]| {
        counted_authority(node, key, Signer::Session { key_id: 0 }, purpose, core)
    };
    PledgedEdit::by_with(node, author, at, 1.0, false, &sign)
}

/// The automation session's opening of `edit` on `draw`.
fn session_reveal(
    node: &FoundingNode,
    key: &HybridSecretKey,
    author: Hash,
    edit: &PledgedEdit,
    draw: Hash,
) -> Vec<u8> {
    let sign = |purpose, core: &[u8]| {
        counted_authority(node, key, Signer::Session { key_id: 0 }, purpose, core)
    };
    pledged_reveal_with(node, author, edit, draw, 0, &sign)
}

fn remaining(node: &FoundingNode, author: Hash) -> u128 {
    let tip = node.tip();
    tip.ledger
        .ledger()
        .session(author, 0)
        .unwrap()
        .unwrap()
        .remaining(tip.ledger.height(), [0; 32])
        .unwrap()
}

#[test]
fn automation_session_files_pledges_and_opens_until_revoked() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let pledge = nacre_ledger::SafetyTerms::FOUNDING.author_pledge;
    let limit = 3 * pledge;
    let author = Holder::new(71);
    let automation = HybridSecretKey::from_seeds(&[73; 32], &[74; 32]).unwrap();
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    let funding = signed_tx3(
        &chain.a,
        0,
        80,
        1_600_000,
        &[&transfer(author.id, 10 * pledge)],
    );
    let (_, funded) = chain.advance(&[funding]);
    assert_eq!(funded.included.len(), 1, "{:?}", funded.omitted);
    // The person's one Master step: reveal the rule and grant the key.
    let grant = author.sign(
        &chain.a,
        0,
        80,
        3_000_000,
        &[&add_session(&automation, limit)],
    );
    let (_, granted) = chain.advance(&[grant]);
    assert_eq!(granted.included.len(), 1, "{:?}", granted.omitted);
    assert_eq!(remaining(&chain.a, author.id), limit);

    // The session alone signs the commitment and the pledge.
    let edit = session_edit(&chain.a, &automation, author.id, &[]);
    let before = chain.a.tip().ledger.ledger().spendable(author.id).unwrap();
    chain.register(&edit);
    for node in [&chain.a, &chain.b] {
        let ledger = node.tip().ledger.ledger().clone();
        assert_eq!(ledger.pledge(edit.id).unwrap().unwrap().principal, pledge);
        assert_eq!(
            before - ledger.spendable(author.id).unwrap(),
            pledge + edit.fee
        );
        assert_eq!(remaining(node, author.id), limit - pledge - edit.fee);
    }

    // ... and the opening, and the edit lands on both nodes.
    let mut inputs = chain.landing(&edit);
    inputs.reveal = session_reveal(&chain.a, &automation, author.id, &edit, inputs.draw);
    let landed = chain.land(&edit, &inputs);
    for node in [&chain.a, &chain.b] {
        assert!(
            node.tip()
                .ledger
                .ledger()
                .accepted_commit(edit.id)
                .unwrap()
                .is_some_and(|fact| fact.height == landed.height)
        );
    }

    // The main key revokes the session after it pledged a second edit.
    let second = session_edit(&chain.a, &automation, author.id, &[1]);
    chain.register(&second);
    let height = chain.a.tip().ledger.height();
    let revoke = author.sign(
        &chain.a,
        1,
        height + 20,
        3_000_000,
        &[&AuthorityAction::RevokeSessionKey {
            account: author.id,
            key_id: 0,
        }
        .encode_to_vec()],
    );
    let (_, revoked) = chain.advance(&[revoke]);
    assert_eq!(revoked.included.len(), 1, "{:?}", revoked.omitted);
    assert!(
        chain
            .a
            .tip()
            .ledger
            .ledger()
            .session(author.id, 0)
            .unwrap()
            .is_none()
    );
    let mut inputs = chain.landing(&second);
    inputs.reveal = session_reveal(&chain.a, &automation, author.id, &second, inputs.draw);
    assert!(!matches!(
        FoundingNet::prepare_on(&chain.a, &inputs),
        Ok(Some(_))
    ));
    // The landing passes without it and the pledge returns at b + 1.
    chain.advance(&[]);
    let held = chain.a.tip().ledger.ledger().spendable(author.id).unwrap();
    chain.advance(&[]);
    for node in [&chain.a, &chain.b] {
        let ledger = node.tip().ledger.ledger().clone();
        assert!(ledger.accepted_commit(second.id).unwrap().is_none());
        assert_eq!(ledger.spendable(author.id).unwrap(), held + pledge);
    }
}
