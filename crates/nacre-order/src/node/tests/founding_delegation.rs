//! Work-only training delegation on a disposable founding network. The
//! initial primary's grant signs `training-delegate (8:u16,...)`: with it a
//! delegated Commitment 8 registers, opens and lands on both nodes, while
//! the same attempt under a version 7 grant is refused at registration and
//! at the opening. A restarted node replays the same state.

use super::founding_network::*;
use super::*;
use nacre_crypto::{Key, Sig, SigningMessage};
use nacre_ledger::{AccountSigningContext, AuthorityContent, Signer, training_delegation_core};

/// A fresh author with an initial `Single(Hybrid)` rule and the holder of
/// its work-only delegation.
struct Delegation {
    primary: HybridSecretKey,
    delegate: HybridSecretKey,
    initial: AuthRule,
    author: Hash,
}

impl Delegation {
    fn new() -> Self {
        let primary = HybridSecretKey::from_seeds(&[61; 32], &[62; 32]).unwrap();
        let delegate = HybridSecretKey::from_seeds(&[63; 32], &[64; 32]).unwrap();
        let initial = AuthRule::Single(Box::new(primary.public_key().unwrap()));
        Self {
            author: h(HashContext::Account, &initial.encode_to_vec()),
            primary,
            delegate,
            initial,
        }
    }

    fn key(&self, caps: nacre_ledger::AuthorityCaps) -> Key {
        Key::new(self.delegate.public_key().unwrap(), caps.key_bytes).unwrap()
    }

    /// The `TrainingDelegate` signer of the start at the head's next height
    /// with the grant over the delegation tuple of `version`.
    fn signer(&self, node: &FoundingNode, version: u16) -> Signer {
        let pin = node.read(Select::Head).unwrap();
        let start = pin.at().height + 1;
        let wire = pin.training_wire(start).unwrap();
        let policy = wire.authority;
        let key = self.key(policy.caps);
        let message = if version == policy.training_wire_version() {
            let context = AccountSigningContext::from_training_delegation(
                wire.attempt,
                self.author,
                &key,
                policy,
            )
            .unwrap();
            // The node's founding tuple helper hashes the same core.
            let tuple = crate::wire::founding::TrialTuple {
                network: wire.attempt.net.network_id(),
                fork: wire.attempt.net.fork_id(),
                anchor: wire.attempt.anchor,
                start: wire.attempt.start,
                trial: wire.attempt.trial,
            };
            let digest = crate::wire::founding::training_delegate(
                tuple,
                &self.author,
                &key.to_nbe(policy.caps.key_bytes).unwrap(),
            );
            let bytes = context.message().as_bytes();
            assert_eq!(bytes[bytes.len() - 32..], digest);
            context.message().clone()
        } else {
            let core =
                training_delegation_core(version, wire.attempt, self.author, &key, policy.caps)
                    .unwrap();
            SigningMessage::from_core_version(
                wire.attempt.net,
                SigningPurpose::TrainingDelegate,
                version,
                &core,
            )
            .unwrap()
        };
        Signer::TrainingDelegate {
            delegate: Box::new(key),
            grant: Box::new(
                Sig::new(self.primary.sign(&message).unwrap(), policy.caps.sig_bytes).unwrap(),
            ),
        }
    }

    /// A work-only Commitment 8 of the zero model for the next start: the
    /// delegate signs commit-sign under `signer` and the initial primary
    /// signs the separate Master safety pledge.
    fn edit(&self, node: &FoundingNode, signer: &Signer) -> PledgedEdit {
        use nacre_rules::PledgedCore;

        let mut edit = PledgedEdit::new(node);
        let pin = node.read(Select::Head).unwrap();
        let parent = &pin.entry.state;
        let (_, start) = pin.order.opening().unwrap();
        assert_eq!(start.context.start, edit.start);
        let manifest = node
            .env
            .store
            .read_manifest(parent.release.point.model)
            .unwrap();
        let limits = Window::opening_limits(&parent.rules, start, parent).unwrap();
        let declaration = nacre_edit::EditPayload::decode(&edit.raw, &limits)
            .unwrap()
            .declaration(pin.at().height, &limits)
            .unwrap();
        let (fee, bits) = parent
            .rules
            .registrations
            .terms(start.context, declaration.uses.len() as u128, false)
            .unwrap();
        let declaration = declaration.encode(&limits).unwrap();
        // A delegation exists only for a work-only trial.
        assert_eq!(fee, 0);
        let tuple = crate::wire::founding::TrialTuple {
            network: start.context.net.0,
            fork: start.context.net.1,
            anchor: start.context.anchor,
            start: start.context.start,
            trial: start.context.trial,
        };
        let mut core = PledgedCore {
            context: start.context,
            rules: pin.order.active().rules,
            pool: pin.order.active().pool,
            author: self.author,
            payer: self.author,
            hidden: crate::wire::founding::commit_hide(
                tuple,
                &self.author,
                &edit.salt,
                &edit.payload,
            ),
            bounty: None,
            expected: Some(manifest.model_hash()),
            declaration: &declaration,
            fee,
            deposit: nacre_ledger::SafetyTerms::FOUNDING.author_pledge,
            repair_only: false,
            stamp: 0,
        };
        let wire = loop {
            let wire = core.wire();
            if nacre_rules::admission::stamp_passes(&wire, bits) {
                break wire;
            }
            core.stamp += 1;
        };
        let caps = parent.rules.terms.authority_policy().caps;
        let sign = |key: &HybridSecretKey, purpose: SigningPurpose, signer: Signer| {
            let message = SigningMessage::from_core_version(net(), purpose, 8, &wire).unwrap();
            AuthorityContent {
                signer,
                initial: Some(self.initial.clone()),
                proof: Proof::new(vec![key.sign(&message).unwrap()]).unwrap(),
            }
            .to_nbe(caps)
            .unwrap()
        };
        let mut signed = wire.clone();
        signed.extend(sign(
            &self.delegate,
            SigningPurpose::CommitSign,
            signer.clone(),
        ));
        signed.push(0);
        signed.extend(sign(
            &self.primary,
            SigningPurpose::SafetyPledge,
            Signer::Master,
        ));
        edit.id = h(HashContext::Commit, &signed);
        edit.signed = signed;
        edit.fee = fee;
        edit
    }

    /// The delegate's Reveal 8 opening of `edit` on `draw` under `signer`.
    fn reveal(
        &self,
        node: &FoundingNode,
        edit: &PledgedEdit,
        draw: Hash,
        signer: &Signer,
    ) -> Vec<u8> {
        let pin = node.read(Select::Head).unwrap();
        let (_, start) = pin.order.landing().unwrap().unwrap();
        let mut reveal = nacre_rules::pledged_reveal_wire(nacre_rules::trials::RevealCore {
            context: start.context,
            commit: edit.id,
            author: self.author,
            draw,
            salt: edit.salt,
            payload: edit.payload,
            length: edit.raw.len() as u64,
            signals: 0,
        });
        let message =
            SigningMessage::from_core_version(net(), SigningPurpose::RevealSign, 8, &reveal)
                .unwrap();
        let caps = pin.entry.state.rules.terms.authority_policy().caps;
        reveal.extend(
            AuthorityContent {
                signer: signer.clone(),
                initial: Some(self.initial.clone()),
                proof: Proof::new(vec![self.delegate.sign(&message).unwrap()]).unwrap(),
            }
            .to_nbe(caps)
            .unwrap(),
        );
        reveal
    }
}

#[test]
fn founding_delegation_lands_only_under_the_version_8_grant() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = Scripts;
    let pledge = nacre_ledger::SafetyTerms::FOUNDING.author_pledge;
    let delegation = Delegation::new();
    let mut chain = FoundingNet::new();
    assert_eq!(
        chain
            .a
            .tip()
            .rules
            .terms
            .authority_policy()
            .training_wire_version(),
        8
    );
    chain.advance(&[]);
    // The author account exists with funds but no installed rule.
    let funding = signed_tx3(
        &chain.a,
        0,
        80,
        1_600_000,
        &[&transfer(delegation.author, pledge)],
    );
    let (_, funded) = chain.advance(&[funding]);
    assert_eq!(funded.included.len(), 1, "{:?}", funded.omitted);
    let account = chain
        .a
        .tip()
        .ledger
        .ledger()
        .account(delegation.author)
        .unwrap();
    assert!(account.is_some_and(|account| account.auth.is_none()));

    // Both records carry the same attempt; only the grant's tuple differs.
    let earlier = delegation.signer(&chain.a, 7);
    let founding = delegation.signer(&chain.a, 8);
    let refused = delegation.edit(&chain.a, &earlier);
    let edit = delegation.edit(&chain.a, &founding);
    assert_ne!(refused.id, edit.id);
    let (input, registered) = produce_registering(&chain.a, &[&refused.signed, &edit.signed], &[]);
    assert_eq!(registered, [edit.id]);
    chain.stage(input);
    for node in [&chain.a, &chain.b] {
        let ledger = node.tip().ledger.ledger().clone();
        assert_eq!(ledger.pledge(edit.id).unwrap().unwrap().principal, pledge);
        assert!(ledger.pledge(refused.id).unwrap().is_none());
        assert_eq!(ledger.spendable(delegation.author).unwrap(), 0);
        assert!(
            ledger
                .account(delegation.author)
                .unwrap()
                .unwrap()
                .auth
                .is_none()
        );
    }

    // The opening must carry the commitment's own version 8 grant.
    let mut inputs = chain.landing(&edit);
    let opening = delegation.reveal(&chain.a, &edit, inputs.draw, &founding);
    inputs.reveal = delegation.reveal(&chain.a, &edit, inputs.draw, &earlier);
    assert!(!matches!(
        FoundingNet::prepare_on(&chain.a, &inputs),
        Ok(Some(_))
    ));
    inputs.reveal = opening;
    let landed = chain.land(&edit, &inputs);
    let tip = chain.a.tip();
    assert!(
        tip.ledger
            .ledger()
            .accepted_commit(edit.id)
            .unwrap()
            .is_some_and(|fact| fact.height == landed.height)
    );
    assert!(
        tip.ledger
            .ledger()
            .account(delegation.author)
            .unwrap()
            .unwrap()
            .auth
            .is_none()
    );
    let (block, state, receipts) = (
        tip.release.block_id,
        tip.ledger.state().clone(),
        tip.receipts.clone(),
    );

    // A restarted node replays its archive to the same head and state.
    let FoundingNet {
        a,
        b,
        tokenizer,
        table,
        dirs,
        ..
    } = chain;
    drop(a);
    let (bundle, source) = founding_bundle(&table);
    let restarted =
        Coordinator::fixture_with_tokenizer(&dirs[0].0, &bundle.genesis, &table, source, tokenizer)
            .unwrap();
    for node in [&restarted, &b] {
        let tip = node.tip();
        assert_eq!(tip.release.block_id, block);
        assert_eq!(tip.release.block_id, landed.block);
        assert_eq!(tip.ledger.state(), &state);
        assert_eq!(tip.receipts, receipts);
        assert!(
            tip.ledger
                .ledger()
                .accepted_commit(edit.id)
                .unwrap()
                .is_some()
        );
    }
}
