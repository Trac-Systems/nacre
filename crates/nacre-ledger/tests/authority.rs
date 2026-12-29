//! Independent Python authority fixtures and checks for signer roles and witness slots.
use std::cell::Cell;

use SignerRole::*;
use SigningPurpose::*;
use nacre_codec::{Decode, Encode, Hash, HashContext, List, h};
use nacre_crypto::{
    HybridSecretKey, HybridSlhSecretKey, Key, Net, PublicKey, Sig, SignerRole, SigningPurpose,
    Witness,
    wallet::{CoSigningRequest, HybridCoSigner, PasskeyCredential},
};
use nacre_ledger::{
    Account, AccountSigningContext, AuthRule, AuthorityCaps, AuthorityContent, Ledger, LedgerKey,
    LedgerLeaf, Proof, ResolvedSigningKey, SessionKeys, Signer, SigningContext,
    TrainingDelegationScope, WeightedKey,
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/authority/", $name, ".bin"))
    };
}

fn net() -> Net {
    Net::new(1, 0).unwrap()
}

fn key(bytes: &[u8]) -> PublicKey {
    PublicKey::from_nbe(bytes).unwrap()
}
fn witness(bytes: &[u8]) -> Witness {
    Witness::from_nbe(bytes).unwrap()
}
fn proof(bytes: &[u8]) -> Proof {
    let decoded = Proof::decode_exact(bytes).unwrap();
    assert_eq!(decoded.encode_to_vec(), bytes);
    assert_eq!(decoded.encoded_len(), bytes.len());
    decoded
}
fn rule(bytes: &[u8]) -> AuthRule {
    AuthRule::decode_exact(bytes).unwrap()
}
fn single(bytes: &[u8]) -> AuthRule {
    AuthRule::Single(Box::new(key(bytes)))
}
fn install(ledger: &mut Ledger, id: Hash, auth: AuthRule) {
    let mut account = Account::with_balance(600_000);
    account.auth = Some(auth);
    ledger
        .insert(
            LedgerKey::Account(id),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
}
fn context(purpose: SigningPurpose, account: Hash, core: &[u8]) -> AccountSigningContext {
    AccountSigningContext::from_core(net(), purpose, purpose.signer_role(), account, core).unwrap()
}
fn authority(bytes: &[u8]) -> AuthorityContent {
    let decoded = AuthorityContent::from_nbe(bytes, AuthorityCaps::default()).unwrap();
    assert_eq!(decoded.to_nbe(AuthorityCaps::default()).unwrap(), bytes);
    decoded
}

#[test]
fn mixed_authority_and_header_sizes_match_python() {
    let slh = rule(fixture!("size-slh-rule"));
    let ml = rule(fixture!("size-ml-rule"));
    let recovery = rule(fixture!("size-recovery-rule"));
    assert_eq!(slh.encoded_len(), 205);
    assert_eq!(ml.encoded_len(), 5965);
    assert_eq!(recovery.encoded_len(), 6175);
    assert_eq!(recovery.encode_to_vec(), fixture!("size-recovery-rule"));
    let auth = authority(fixture!("size-authority"));
    let caps = AuthorityCaps::default();
    assert_eq!(auth.initial.as_ref(), Some(&recovery));
    assert_eq!(auth.proof.encoded_len(), 1 + 23763);
    assert_eq!(auth.to_content(caps).unwrap().len(), 29943);
    assert_eq!(recovery.maximum_master_authority_len().unwrap(), 29943);
    let header = fixture!("size-header");
    assert_eq!(header.len(), 30493);
    let auth_start = 531;
    assert_eq!(
        &header[auth_start..auth_start + fixture!("size-authority").len()],
        fixture!("size-authority")
    );
    assert_eq!(
        header.len(),
        auth_start + auth.to_nbe(caps).unwrap().len() + 16
    );
    assert_eq!((recovery.encoded_len() - 1986) * 1000, 4189000);
    // The Python size-only keys deliberately use raw placeholder bytes.
    assert!(recovery.validate_keys().is_err());
    let reverse = AuthRule::Recovery {
        primary: Box::new(ml),
        recovery: Box::new(slh),
        delay: 1,
    };
    assert_eq!(reverse.maximum_master_authority_len().unwrap(), 16302);
    let exact = AuthorityCaps {
        authority_bytes: 29943,
        ..caps
    };
    assert_eq!(auth.to_nbe(exact).unwrap(), fixture!("size-authority"));
    let too_small = AuthorityCaps {
        authority_bytes: 29942,
        ..caps
    };
    assert!(auth.to_nbe(too_small).is_err());
    assert!(AuthorityContent::from_nbe(fixture!("size-authority"), too_small).is_err());

    let valid = rule(fixture!("mixed-rule"));
    let content = valid.maximum_master_authority_len().unwrap();
    // ML + SLH + P-256 (max 512 and 1024 byte assertion fields).
    assert_eq!(content, 4 + valid.encoded_len() + 1 + 3374 + 7921 + 1605);
    let header_len = 547 + 2 + content;
    let exact = AuthorityCaps {
        authority_bytes: content,
        ..caps
    };
    valid.validate_master_capacity(exact, header_len).unwrap();
    assert!(
        valid
            .validate_master_capacity(exact, header_len - 1)
            .is_err()
    );
    assert!(
        valid
            .validate_master_capacity(
                AuthorityCaps {
                    authority_bytes: content - 1,
                    ..caps
                },
                header_len
            )
            .is_err()
    );
    // No counted Sig field is present in a score header.
    let ml_only = AuthorityCaps {
        sig_bytes: 4096,
        ..exact
    };
    valid.validate_master_capacity(ml_only, header_len).unwrap();
}

#[test]
fn signed_maximum_mixed_recovery_commitment_matches_python() {
    let core = fixture!("large-commit-core");
    let policy = nacre_ledger::AuthorityPolicy {
        caps: AuthorityCaps {
            authority_bytes: 29943,
            ..AuthorityCaps::default()
        },
        ..Default::default()
    };
    let author = authority(fixture!("large-commit-authority"));
    let sponsor = authority(fixture!("large-commit-sponsor"));
    let rule = author.initial.as_ref().unwrap();
    assert_eq!(rule.encoded_len(), 6175);
    assert_eq!(rule.maximum_master_authority_len().unwrap(), 29943);

    let mut ledger = Ledger::new();
    ledger
        .insert(
            LedgerKey::Account(*fixture!("c-account")),
            LedgerLeaf::Account(Box::new(Account::with_balance(2000))),
        )
        .unwrap();
    let root = ledger.root();
    let attempt = nacre_ledger::TrainingAttempt {
        net: net(),
        anchor: [31; 32],
        start: 7,
        trial: 3,
    };
    let verified =
        nacre_ledger::verify_commitment(&ledger, attempt, core, &author, Some(&sponsor), policy)
            .unwrap();
    assert_eq!(
        verified.author(),
        h(HashContext::Account, &rule.encode_to_vec())
    );
    let tight = nacre_ledger::AuthorityPolicy {
        caps: AuthorityCaps {
            authority_bytes: 29942,
            ..policy.caps
        },
        ..policy
    };
    assert!(
        nacre_ledger::verify_commitment(&ledger, attempt, core, &author, Some(&sponsor), tight)
            .is_err()
    );
    assert_eq!(ledger.root(), root);
}

#[test]
fn python_transaction_and_sponsor_proofs_bind_core_and_account() {
    let a = *fixture!("a-account");
    let b = *fixture!("b-account");
    let c = *fixture!("c-account");
    let mut ledger = Ledger::new();
    for (account, key) in [
        (a, fixture!("a-key").as_slice()),
        (b, fixture!("b-key")),
        (c, fixture!("c-key")),
    ] {
        let rule = single(key);
        assert_eq!(h(HashContext::Account, &rule.encode_to_vec()), account);
        install(&mut ledger, account, rule);
    }
    let root = ledger.root();
    let core = fixture!("tx-core");
    let tx_proof = proof(fixture!("tx-proof"));
    let mut signed = vec![1, 0];
    signed.extend_from_slice(core);
    tx_proof.encode(&mut signed);
    signed.push(0);
    assert_eq!(signed, fixture!("tx-signed"));
    assert_eq!((core.len(), signed.len()), (186, 3564));
    let tx = context(Tx, a, core);
    tx.verify_rule_slots(&ledger, &Signer::Master, None, &tx_proof)
        .unwrap();
    assert!(
        context(Tx, b, core)
            .verify_rule_slots(&ledger, &Signer::Master, None, &tx_proof)
            .is_err()
    );
    assert!(
        tx.verify_rule_slots(
            &ledger,
            &Signer::Master,
            Some(&single(fixture!("a-key"))),
            &tx_proof
        )
        .is_err()
    );
    assert!(
        tx.verify_rule_slots(&ledger, &Signer::Recovery, None, &tx_proof)
            .is_err()
    );
    assert!(
        tx.verify_rule_slots(
            &ledger,
            &Signer::Master,
            None,
            &Proof::new(vec![Witness::Absent]).unwrap()
        )
        .is_err()
    );
    let mut bad = core.to_vec();
    bad[100] ^= 1;
    assert!(
        context(Tx, a, &bad)
            .verify_rule_slots(&ledger, &Signer::Master, None, &tx_proof)
            .is_err()
    );
    assert!(AccountSigningContext::from_core(net(), Tx, TxPayerPrimary, a, core).is_err());
    for wrong_net in [Net::new(2, 0).unwrap(), Net::new(1, 1).unwrap()] {
        assert!(AccountSigningContext::from_core(wrong_net, Tx, TxSender, a, core).is_err());
        let mut changed = core.to_vec();
        changed[2..6].copy_from_slice(&wrong_net.network_id().to_le_bytes());
        changed[6..10].copy_from_slice(&wrong_net.fork_id().to_le_bytes());
        let context =
            AccountSigningContext::from_core(wrong_net, Tx, TxSender, a, &changed).unwrap();
        assert!(
            context
                .verify_rule_slots(&ledger, &Signer::Master, None, &tx_proof)
                .is_err()
        );
    }

    let core = fixture!("sponsored-core");
    let sender = proof(fixture!("sponsored-proof"));
    let payer = proof(fixture!("sponsored-payer-proof"));
    let mut signed = vec![1, 0];
    signed.extend_from_slice(core);
    sender.encode(&mut signed);
    Some(payer.clone()).encode(&mut signed);
    assert_eq!(signed, fixture!("sponsored-signed"));
    assert_eq!(signed.len(), 6982);
    let sender_context = context(Tx, a, core);
    let payer_context = context(TxSponsor, c, core);
    sender_context
        .verify_rule_slots(&ledger, &Signer::Master, None, &sender)
        .unwrap();
    payer_context
        .verify_rule_slots(&ledger, &Signer::Master, None, &payer)
        .unwrap();
    assert!(
        sender_context
            .verify_rule_slots(&ledger, &Signer::Master, None, &payer)
            .is_err()
    );
    assert!(
        payer_context
            .verify_rule_slots(&ledger, &Signer::Master, None, &sender)
            .is_err()
    );
    // Even resolving the same key into the other role cannot reuse a proof.
    assert!(
        context(TxSponsor, a, core)
            .verify_rule_slots(&ledger, &Signer::Master, None, &sender)
            .is_err()
    );
    assert_eq!(ledger.root(), root);
}

#[test]
fn python_master_and_direct_signing_key_bind_roles_and_caps() {
    let caps = AuthorityCaps::default();
    let a = *fixture!("a-account");
    let core = fixture!("master-commit-core");
    let first = authority(fixture!("master-commit-first"));
    let installed = authority(fixture!("master-commit-installed"));
    let master = context(CommitSign, a, core);
    let mut ledger = Ledger::new();
    let empty_root = ledger.root();
    master
        .verify_master_authority(&ledger, &first, caps)
        .unwrap();
    assert_eq!(ledger.root(), empty_root);
    assert!(
        master
            .verify_master_authority(&ledger, &installed, caps)
            .is_err()
    );
    assert!(
        context(CommitSign, *fixture!("b-account"), core)
            .verify_master_authority(&ledger, &first, caps)
            .is_err()
    );
    install(&mut ledger, a, single(fixture!("b-key")));
    let root = ledger.root();
    master
        .verify_master_authority(&ledger, &installed, caps)
        .unwrap();
    assert!(
        master
            .verify_master_authority(&ledger, &first, caps)
            .is_err()
    );
    assert_eq!(ledger.root(), root);
    assert_eq!(
        h(
            HashContext::Account,
            &single(fixture!("slh-key")).encode_to_vec()
        ),
        *fixture!("slh-account")
    );
    let key = Key::new(key(fixture!("slh-key")), caps.key_bytes).unwrap();
    let sig = Sig::from_nbe(fixture!("tab-sig"), caps.sig_bytes).unwrap();
    let tab =
        SigningContext::from_core(net(), TabTotal, TabTotalKey, fixture!("tab-core")).unwrap();
    let resolved = ResolvedSigningKey {
        role: TabTotalKey,
        key: &key,
    };
    tab.verify_key(resolved, &sig, caps).unwrap();
    assert!(
        tab.verify_key(
            ResolvedSigningKey {
                role: ProviderEpochKey,
                ..resolved
            },
            &sig,
            caps
        )
        .is_err()
    );
    assert!(
        tab.verify_key(
            ResolvedSigningKey {
                key: &Key::new(self::key(fixture!("a-key")), caps.key_bytes).unwrap(),
                ..resolved
            },
            &sig,
            caps
        )
        .is_err()
    );
    assert!(
        tab.verify_key(
            resolved,
            &sig,
            AuthorityCaps {
                sig_bytes: 7920,
                ..caps
            }
        )
        .is_err()
    );
    assert!(
        tab.verify_key(
            resolved,
            &sig,
            AuthorityCaps {
                key_bytes: 64,
                ..caps
            }
        )
        .is_err()
    );
    assert!(SigningContext::from_core(net(), TabTotal, MiningGrantKey, core).is_err());
    let score_core = fixture!("mining-score-core");
    assert!(
        AccountSigningContext::from_core(net(), ScoreAttest, MiningGrantKey, a, score_core)
            .is_err()
    );
    assert!(
        SigningContext::from_core(net(), ScoreAttest, MiningGrantKey, score_core)
            .unwrap()
            .verify_key(resolved, &sig, caps)
            .is_err()
    );
    assert!(
        AccountSigningContext::from_core(net(), TabTotal, TabTotalKey, a, fixture!("tab-core"))
            .is_err()
    );
    let bytes = fixture!("master-commit-first");
    assert!(AuthorityContent::from_nbe(&bytes[..bytes.len() - 1], caps).is_err());
    assert!(AuthorityContent::from_nbe(&[bytes.as_slice(), &[0]].concat(), caps).is_err());
    let mut nonminimal = bytes.to_vec();
    nonminimal[1] |= 0x80;
    nonminimal.insert(2, 0);
    assert!(AuthorityContent::from_nbe(&nonminimal, caps).is_err());
    let mut trailing = first.to_content(caps).unwrap();
    trailing.push(0);
    assert!(AuthorityContent::from_content(&trailing, caps).is_err());
    let mut wrong_version = first.to_content(caps).unwrap();
    wrong_version[0] = 2;
    assert!(AuthorityContent::from_content(&wrong_version, caps).is_err());
}

#[test]
fn mixed_threshold_slots_and_invalid_key_replacement() {
    let account = *fixture!("mixed-account");
    let mut ledger = Ledger::new();
    ledger
        .insert(
            LedgerKey::Account(account),
            LedgerLeaf::Account(Box::new(Account::with_balance(600_000))),
        )
        .unwrap();
    let ctx = context(Tx, account, fixture!("mixed-core"));
    let rule = rule(fixture!("mixed-rule"));
    assert_eq!(h(HashContext::Account, &rule.encode_to_vec()), account);
    rule.validate_keys().unwrap();
    let all = proof(fixture!("mixed-proof"));
    assert!(
        ctx.verify_rule_slots(&Ledger::new(), &Signer::Master, Some(&rule), &all)
            .is_err()
    );
    let [ml, slh, passkey] = all.as_slice() else {
        panic!("expected three slots")
    };
    let verify = |slots| {
        ctx.verify_rule_slots(
            &ledger,
            &Signer::Master,
            Some(&rule),
            &Proof::new(slots).unwrap(),
        )
    };
    verify(all.as_slice().to_vec()).unwrap();
    verify(vec![ml.clone(), Witness::Absent, passkey.clone()]).unwrap();
    verify(vec![Witness::Absent, slh.clone(), passkey.clone()]).unwrap();
    verify(vec![ml.clone(), slh.clone(), Witness::Absent]).unwrap();
    for slots in [
        vec![Witness::Absent, Witness::Absent, passkey.clone()],
        vec![passkey.clone()],
        vec![passkey.clone(), slh.clone(), ml.clone()],
        vec![slh.clone(), ml.clone(), passkey.clone()],
        vec![ml.clone(), slh.clone()],
        vec![ml.clone(), slh.clone(), passkey.clone(), Witness::Absent],
    ] {
        assert!(verify(slots).is_err());
    }
    // A present but wrong signature is rejected even when the other two meet threshold.
    let mut altered = passkey.clone();
    if let Witness::Passkey { sig, .. } = &mut altered {
        sig[0] ^= 1;
    }
    assert!(verify(vec![ml.clone(), slh.clone(), altered]).is_err());

    // Correctly signed origin/RP changes are still consensus-valid; the
    // local wallet policy tests below enforce the pins.
    for bytes in [
        fixture!("assertion-wrong-rp").as_slice(),
        fixture!("assertion-wrong-origin"),
    ] {
        verify(vec![ml.clone(), slh.clone(), witness(bytes)]).unwrap();
    }
    let AuthRule::Threshold { threshold, keys } = rule else {
        panic!()
    };
    let mut entries = keys.into_inner();
    *entries[2].key = PublicKey::Passkey { p256: [0; 33] };
    let invalid = AuthRule::Threshold {
        threshold,
        keys: List::new(entries).unwrap(),
    };
    assert!(invalid.validate().is_ok());
    assert!(invalid.validate_keys().is_err());
    assert!(
        invalid
            .validate_master_capacity(AuthorityCaps::default(), 65536)
            .is_err()
    );
    let mut ledger = Ledger::new();
    install(&mut ledger, account, invalid);
    let only_hybrids = Proof::new(vec![ml.clone(), slh.clone(), Witness::Absent]).unwrap();
    assert!(
        ctx.verify_rule_slots(&ledger, &Signer::Master, None, &only_hybrids)
            .is_err()
    );
    let passkey = self::key(fixture!("passkey"));
    assert!(
        AuthRule::Single(Box::new(passkey.clone()))
            .validate_keys()
            .is_err()
    );
    assert!(
        AuthRule::Threshold {
            threshold: 1,
            keys: List::new(vec![WeightedKey {
                key: Box::new(passkey),
                weight: 1
            }])
            .unwrap()
        }
        .validate_keys()
        .is_err()
    );
}

#[test]
fn session_slots_require_the_resolved_grant_and_hybrid_then_passkey() {
    let mut ledger = Ledger::new();
    let account = *fixture!("a-account");
    install(&mut ledger, account, single(fixture!("a-key")));
    let hybrid = key(fixture!("a-key"));
    let passkey = key(fixture!("passkey"));
    let session = SessionKeys {
        account,
        key_id: 9,
        key: &passkey,
        co_key: Some(&hybrid),
    };
    session.validate().unwrap();
    let core = fixture!("session-core");
    let ctx = context(Tx, account, core);
    let signer = Signer::Session { key_id: 9 };
    let pair = proof(fixture!("session-proof"));
    let verify = |grant: &SessionKeys<'_>, proof: &Proof| {
        ctx.verify_session_slots(&ledger, &signer, None, grant, proof)
    };
    verify(&session, &pair).unwrap();
    let [co, pass] = pair.as_slice() else {
        panic!()
    };
    for bad in [
        vec![pass.clone()],
        vec![pass.clone(), co.clone()],
        vec![Witness::Absent, pass.clone()],
        vec![co.clone(), Witness::Absent],
        vec![co.clone(), pass.clone(), Witness::Absent],
    ] {
        assert!(verify(&session, &Proof::new(bad).unwrap()).is_err());
    }
    let different_co_key = key(fixture!("b-key"));
    for bad in [
        SessionKeys {
            co_key: None,
            ..session
        },
        SessionKeys {
            co_key: Some(&passkey),
            ..session
        },
        SessionKeys {
            co_key: Some(&different_co_key),
            ..session
        },
        SessionKeys {
            key_id: 8,
            ..session
        },
        SessionKeys {
            account: *fixture!("b-account"),
            ..session
        },
    ] {
        assert!(verify(&bad, &pair).is_err());
    }
    assert!(
        ctx.verify_session_slots(&ledger, &Signer::Master, None, &session, &pair)
            .is_err()
    );
    assert!(
        ctx.verify_session_slots(
            &ledger,
            &signer,
            Some(&single(fixture!("a-key"))),
            &session,
            &pair
        )
        .is_err()
    );
    assert!(
        ctx.verify_session_slots(&Ledger::new(), &signer, None, &session, &pair)
            .is_err()
    );
    assert!(
        context(TxSponsor, account, core)
            .verify_session_slots(&ledger, &signer, None, &session, &pair)
            .is_err()
    );
    let hybrid_session = SessionKeys {
        key: &hybrid,
        co_key: None,
        ..session
    };
    hybrid_session.validate().unwrap();
    verify(&hybrid_session, &proof(fixture!("session-hybrid-proof"))).unwrap();
    assert!(verify(&hybrid_session, &pair).is_err());
    assert!(verify(&hybrid_session, &Proof::new(vec![Witness::Absent]).unwrap()).is_err());
    assert!(
        SessionKeys {
            co_key: Some(&hybrid),
            ..hybrid_session
        }
        .validate()
        .is_err()
    );
    let caps = AuthorityCaps::default();
    let authority = authority(fixture!("session-commit-authority"));
    let commit = context(CommitSign, account, fixture!("delegate-commit-core"));
    let grant = SessionKeys {
        key: &different_co_key,
        ..hybrid_session
    };
    commit
        .verify_session_authority(&ledger, &authority, &grant, caps)
        .unwrap();
    assert!(
        commit
            .verify_session_authority(
                &ledger,
                &authority,
                &grant,
                AuthorityCaps {
                    authority_bytes: 10,
                    ..caps
                }
            )
            .is_err()
    );
    assert!(
        commit
            .verify_master_authority(&ledger, &authority, caps)
            .is_err()
    );
    assert!(
        context(CommitPay, account, fixture!("delegate-commit-core"))
            .verify_session_authority(&ledger, &authority, &grant, caps)
            .is_err()
    );
}

#[test]
fn recovery_selects_only_its_child_and_only_for_sender_role() {
    let rule = rule(fixture!("recovery-rule"));
    let account = *fixture!("recovery-account");
    assert_eq!(h(HashContext::Account, &rule.encode_to_vec()), account);
    let mut ledger = Ledger::new();
    install(&mut ledger, account, rule);
    let proof = proof(fixture!("recovery-proof"));
    let core = fixture!("recovery-core");
    let ctx = context(Tx, account, core);
    ctx.verify_rule_slots(&ledger, &Signer::Recovery, None, &proof)
        .unwrap();
    assert!(
        ctx.verify_rule_slots(&ledger, &Signer::Master, None, &proof)
            .is_err()
    );
    for purpose in [TxSponsor, CommitSign, CommitPay, RevealSign, KemAnnounce] {
        assert!(
            context(
                purpose,
                account,
                match purpose {
                    CommitSign | CommitPay | RevealSign =>
                        fixture!("delegate-commit-core").as_slice(),
                    _ => core,
                }
            )
            .verify_rule_slots(&ledger, &Signer::Recovery, None, &proof)
            .is_err()
        );
    }
}

#[test]
fn training_delegation_has_distinct_grant_and_author_slots() {
    let account = *fixture!("a-account");
    let scope = TrainingDelegationScope {
        anchor: [31; 32],
        start: 7,
        trial: 3,
        payer: account,
        fee: 0,
        sponsored: false,
    };
    let caps = AuthorityCaps::default();
    let ledger = Ledger::new();
    let commit = authority(fixture!("delegate-commit-authority"));
    let reveal = authority(fixture!("delegate-reveal-authority"));
    assert_eq!(commit.signer, reveal.signer);
    assert_eq!(commit.initial, reveal.initial);
    let grant = Sig::from_nbe(fixture!("grant-sig"), caps.sig_bytes).unwrap();
    let grant_ctx = context(TrainingDelegate, account, fixture!("grant-core"));
    grant_ctx
        .verify_rule_slots(
            &ledger,
            &Signer::Master,
            commit.initial.as_ref(),
            &Proof::new(vec![grant.as_witness().clone()]).unwrap(),
        )
        .unwrap();
    let commit_ctx = context(CommitSign, account, fixture!("delegate-commit-core"));
    let reveal_ctx = context(RevealSign, account, fixture!("delegate-reveal-core"));
    commit_ctx
        .verify_training_delegate_slots(&ledger, &commit, scope, caps)
        .unwrap();
    reveal_ctx
        .verify_training_delegate_slots(&ledger, &reveal, scope, caps)
        .unwrap();
    assert!(
        commit_ctx
            .verify_training_delegate_slots(&ledger, &reveal, scope, caps)
            .is_err()
    );
    assert!(
        reveal_ctx
            .verify_training_delegate_slots(&ledger, &commit, scope, caps)
            .is_err()
    );
    for bad in [
        TrainingDelegationScope {
            anchor: [0; 32],
            ..scope
        },
        TrainingDelegationScope { start: 8, ..scope },
        TrainingDelegationScope { trial: 4, ..scope },
        TrainingDelegationScope {
            payer: *fixture!("b-account"),
            ..scope
        },
        TrainingDelegationScope { fee: 1, ..scope },
        TrainingDelegationScope {
            sponsored: true,
            ..scope
        },
    ] {
        assert!(
            commit_ctx
                .verify_training_delegate_slots(&ledger, &commit, bad, caps)
                .is_err()
        );
    }
    let mut wrong = commit.clone();
    wrong.proof = Proof::new(vec![grant.as_witness().clone()]).unwrap();
    assert!(
        commit_ctx
            .verify_training_delegate_slots(&ledger, &wrong, scope, caps)
            .is_err()
    );
    wrong = commit.clone();
    if let Signer::TrainingDelegate { delegate, .. } = &mut wrong.signer {
        **delegate = Key::new(key(fixture!("c-key")), caps.key_bytes).unwrap();
    }
    assert!(
        commit_ctx
            .verify_training_delegate_slots(&ledger, &wrong, scope, caps)
            .is_err()
    );
    assert!(
        context(Tx, account, fixture!("tx-core"))
            .verify_training_delegate_slots(&ledger, &commit, scope, caps)
            .is_err()
    );
    assert!(
        commit_ctx
            .verify_master_authority(&ledger, &commit, caps)
            .is_err()
    );
    let mut installed = Ledger::new();
    install(&mut installed, account, single(fixture!("a-key")));
    assert!(
        commit_ctx
            .verify_training_delegate_slots(&installed, &commit, scope, caps)
            .is_err()
    );
    let key_cap = AuthorityCaps {
        key_bytes: 64,
        ..caps
    };
    let sig_cap = AuthorityCaps {
        sig_bytes: 3373,
        ..caps
    };
    for cap in [key_cap, sig_cap] {
        assert!(AuthorityContent::from_nbe(fixture!("delegate-commit-authority"), cap).is_err());
        assert!(
            commit_ctx
                .verify_training_delegate_slots(&ledger, &commit, scope, cap)
                .is_err()
        );
    }
    assert_eq!(ledger.root(), Ledger::new().root());
}

/// Python-signed work-only delegations of a policy 1 trial (Commitment 7)
/// and of a founding trial (Commitment 8 with the author's Master pledge).
/// Each verifies only with the grant over its own record version: the
/// founding network refuses the version 7 grant and the policy 1 network
/// the version 8 grant.
#[test]
fn later_delegations_verify_only_under_their_record_version() {
    use nacre_ledger::{
        AuthorityPolicy, TrainingAttempt, training_delegation_core, verify_commitment,
        verify_pledged_commitment, verify_reveal,
    };
    use nacre_rules::trials::TrainingVersion;

    let author = *fixture!("a-account");
    let primary = key(fixture!("a-key"));
    let delegate = Key::new(key(fixture!("slh-key")), AuthorityCaps::default().key_bytes).unwrap();
    let attempt = TrainingAttempt {
        net: net(),
        anchor: [31; 32],
        start: 7,
        trial: 3,
    };
    let active = AuthorityPolicy {
        training_version: TrainingVersion::Active,
        ..AuthorityPolicy::default()
    };
    let founding = AuthorityPolicy {
        safety: true,
        ..active
    };
    let mut funded = Ledger::new();
    let mut account = Account::with_balance(4_000_000);
    account.auth = None;
    funded
        .insert(
            LedgerKey::Account(author),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let with_grant = |authority: &AuthorityContent, grant: &[u8]| {
        let mut changed = authority.clone();
        let Signer::TrainingDelegate { grant: slot, .. } = &mut changed.signer else {
            panic!("delegated authority");
        };
        **slot = Sig::from_nbe(grant, AuthorityCaps::default().sig_bytes).unwrap();
        changed
    };
    for (version, policy) in [(7u16, active), (8, founding)] {
        assert_eq!(policy.training_wire_version(), version);
        let (grant_core, grant, other, core, auth, id, reveal, reveal_auth) = match version {
            7 => (
                fixture!("delegate-7-grant-core").as_slice(),
                fixture!("delegate-7-grant-sig").as_slice(),
                fixture!("delegate-7-other-grant-sig").as_slice(),
                fixture!("delegate-7-commit-core").as_slice(),
                authority(fixture!("delegate-7-commit-authority")),
                fixture!("delegate-7-commit-id"),
                fixture!("delegate-7-reveal-core").as_slice(),
                authority(fixture!("delegate-7-reveal-authority")),
            ),
            _ => (
                fixture!("delegate-8-grant-core").as_slice(),
                fixture!("delegate-8-grant-sig").as_slice(),
                fixture!("delegate-8-other-grant-sig").as_slice(),
                fixture!("delegate-8-commit-core").as_slice(),
                authority(fixture!("delegate-8-commit-authority")),
                fixture!("delegate-8-commit-id"),
                fixture!("delegate-8-reveal-core").as_slice(),
                authority(fixture!("delegate-8-reveal-authority")),
            ),
        };
        // Byte-for-byte the Python core: the version 6 tuple with the
        // trial's record version substituted.
        let built = training_delegation_core(
            version,
            attempt,
            author,
            &delegate,
            AuthorityCaps::default(),
        )
        .unwrap();
        assert_eq!(built, grant_core);
        assert_eq!(&built[..2], &version.to_le_bytes());
        assert_eq!(built[2..], fixture!("grant-core")[2..]);
        let grant_context =
            AccountSigningContext::from_training_delegation(attempt, author, &delegate, policy)
                .unwrap();
        assert_eq!(
            grant_context.message(),
            &nacre_crypto::SigningMessage::from_core_version(
                net(),
                TrainingDelegate,
                version,
                grant_core
            )
            .unwrap()
        );
        let sig = Sig::from_nbe(grant, AuthorityCaps::default().sig_bytes).unwrap();
        primary
            .verify(grant_context.message(), sig.as_witness())
            .unwrap();
        let other_sig = Sig::from_nbe(other, AuthorityCaps::default().sig_bytes).unwrap();
        assert!(
            primary
                .verify(grant_context.message(), other_sig.as_witness())
                .is_err()
        );
        let Signer::TrainingDelegate { grant: carried, .. } = &auth.signer else {
            panic!("delegated authority");
        };
        assert_eq!(**carried, sig);

        let verify = |ledger: &Ledger, auth: &AuthorityContent| {
            if policy.safety {
                let risk = authority(fixture!("delegate-8-commit-risk"));
                verify_pledged_commitment(ledger, attempt, core, auth, None, &risk, policy)
            } else {
                verify_commitment(ledger, attempt, core, auth, None, policy)
            }
        };
        let commit = verify(&funded, &auth).unwrap();
        assert_eq!(&commit.id(), id);
        assert_eq!(
            (commit.author(), commit.payer(), commit.fee()),
            (author, author, 0)
        );
        assert_eq!(
            commit.deposit(),
            policy.safety.then_some(4_000_000),
            "version {version}"
        );
        verify_reveal(&funded, 9, &commit, reveal, &reveal_auth, policy).unwrap();
        // The other version's grant is refused at commitment and opening.
        let refused = with_grant(&auth, other);
        assert!(verify(&funded, &refused).is_err());
        assert!(
            verify_reveal(
                &funded,
                9,
                &commit,
                reveal,
                &with_grant(&reveal_auth, other),
                policy
            )
            .is_err()
        );
        // Under the other network's rules the record itself is refused.
        let other_policy = if policy.safety { active } else { founding };
        let refused_elsewhere = if other_policy.safety {
            verify_pledged_commitment(
                &funded,
                attempt,
                core,
                &auth,
                None,
                &authority(fixture!("delegate-8-commit-risk")),
                other_policy,
            )
        } else {
            verify_commitment(&funded, attempt, core, &auth, None, other_policy)
        };
        assert!(refused_elsewhere.is_err());
    }
    // Version 6 keeps its earlier tuple.
    assert_eq!(
        training_delegation_core(6, attempt, author, &delegate, AuthorityCaps::default()).unwrap(),
        fixture!("grant-core")
    );
    let prepared = AccountSigningContext::from_training_delegation(
        attempt,
        author,
        &delegate,
        AuthorityPolicy::default(),
    )
    .unwrap();
    primary
        .verify(
            prepared.message(),
            Sig::from_nbe(fixture!("grant-sig"), AuthorityCaps::default().sig_bytes)
                .unwrap()
                .as_witness(),
        )
        .unwrap();
}

#[test]
fn wallet_checks_pins_and_approval_before_actual_hybrid_cosigning() {
    let passkey = key(fixture!("passkey"));
    let hybrid = key(fixture!("a-key"));
    let secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    assert_eq!(secret.public_key().unwrap(), hybrid);
    let credential = PasskeyCredential::new(
        passkey.clone(),
        *fixture!("rp"),
        "https://wallet.example".to_owned(),
    )
    .unwrap();
    let request = CoSigningRequest {
        net: net(),
        purpose: Tx,
        role: TxSender,
        core: fixture!("session-core"),
        passkey: &passkey,
        co_key: &hybrid,
    };
    let assertion = witness(fixture!("session-assertion"));
    let called = Cell::new(false);
    assert!(
        credential
            .co_sign(
                &request,
                &assertion,
                HybridCoSigner::Hybrid(&secret),
                |_, _| {
                    called.set(true);
                    false
                }
            )
            .is_err()
    );
    assert!(called.get());
    called.set(false);
    let pair = credential
        .co_sign(
            &request,
            &assertion,
            HybridCoSigner::Hybrid(&secret),
            |shown, message| {
                assert_eq!(shown.core, fixture!("session-core"));
                assert_eq!(shown.role, TxSender);
                assert_eq!(
                    message,
                    context(Tx, *fixture!("a-account"), shown.core).message()
                );
                called.set(true);
                true
            },
        )
        .unwrap();
    assert!(called.get());
    assert_eq!(pair[1], assertion);
    let mut ledger = Ledger::new();
    let account = *fixture!("a-account");
    install(&mut ledger, account, single(fixture!("a-key")));
    let session = SessionKeys {
        account,
        key_id: 9,
        key: &passkey,
        co_key: Some(&hybrid),
    };
    context(Tx, account, request.core)
        .verify_session_slots(
            &ledger,
            &Signer::Session { key_id: 9 },
            None,
            &session,
            &Proof::new(pair.into()).unwrap(),
        )
        .unwrap();

    let mixed = CoSigningRequest {
        core: fixture!("mixed-core"),
        ..request
    };
    let valid = witness(fixture!("assertion"));
    let msg = context(Tx, *fixture!("mixed-account"), mixed.core);
    credential.verify_assertion(msg.message(), &valid).unwrap();
    credential
        .verify_assertion(
            msg.message(),
            &witness(fixture!("assertion-escaped-origin")),
        )
        .unwrap();
    for bytes in [
        fixture!("assertion-wrong-rp").as_slice(),
        fixture!("assertion-wrong-origin"),
        fixture!("assertion-missing-origin"),
        fixture!("assertion-number-origin"),
        fixture!("assertion-nested-origin"),
    ] {
        let invalid = witness(bytes);
        passkey.verify(msg.message(), &invalid).unwrap();
        assert!(
            credential
                .verify_assertion(msg.message(), &invalid)
                .is_err()
        );
        assert!(
            credential
                .co_sign(
                    &mixed,
                    &invalid,
                    HybridCoSigner::Hybrid(&secret),
                    |_, _| panic!("invalid assertion reached approval")
                )
                .is_err()
        );
    }
    let other_wallet = PasskeyCredential::new(
        passkey.clone(),
        *fixture!("rp"),
        "https://other.example".to_owned(),
    )
    .unwrap();
    assert!(
        other_wallet
            .co_sign(
                &mixed,
                &valid,
                HybridCoSigner::Hybrid(&secret),
                |_, _| panic!("wrong wallet")
            )
            .is_err()
    );
    let other_passkey = key(fixture!("other-passkey"));
    other_passkey
        .verify(msg.message(), &witness(fixture!("assertion-other-wallet")))
        .unwrap();
    for bytes in [
        fixture!("assertion-other-wallet").as_slice(),
        fixture!("assertion-duplicate-origin"),
        fixture!("assertion-high-s"),
    ] {
        let invalid = witness(bytes);
        assert!(passkey.verify(msg.message(), &invalid).is_err());
        assert!(
            credential
                .co_sign(
                    &mixed,
                    &invalid,
                    HybridCoSigner::Hybrid(&secret),
                    |_, _| panic!("invalid signature reached approval")
                )
                .is_err()
        );
    }
    let other_hybrid = key(fixture!("b-key"));
    let mut changed = mixed.core.to_vec();
    changed[100] ^= 1;
    for bad in [
        CoSigningRequest {
            core: &changed,
            ..mixed
        },
        CoSigningRequest {
            purpose: TxSponsor,
            role: TxPayerPrimary,
            ..mixed
        },
        CoSigningRequest {
            role: MiningGrantKey,
            ..mixed
        },
        CoSigningRequest {
            net: Net::new(1, 1).unwrap(),
            ..mixed
        },
        CoSigningRequest {
            co_key: &other_hybrid,
            ..mixed
        },
        CoSigningRequest {
            passkey: &other_passkey,
            ..mixed
        },
    ] {
        assert!(
            credential
                .co_sign(
                    &bad,
                    &valid,
                    HybridCoSigner::Hybrid(&secret),
                    |_, _| panic!("bad request reached approval")
                )
                .is_err()
        );
    }
    let slh = key(fixture!("slh-key"));
    let slh_secret = HybridSlhSecretKey::from_seeds(&[3; 48], &[4; 32]);
    let slh_request = CoSigningRequest {
        co_key: &slh,
        ..mixed
    };
    let [hybrid_witness, passkey_witness] = credential
        .co_sign(
            &slh_request,
            &valid,
            HybridCoSigner::HybridSlh(&slh_secret),
            |_, _| true,
        )
        .unwrap();
    let initial = rule(fixture!("mixed-rule"));
    let mut first_use = Ledger::new();
    first_use
        .insert(
            LedgerKey::Account(*fixture!("mixed-account")),
            LedgerLeaf::Account(Box::new(Account::with_balance(600_000))),
        )
        .unwrap();
    msg.verify_rule_slots(
        &first_use,
        &Signer::Master,
        Some(&initial),
        &Proof::new(vec![Witness::Absent, hybrid_witness, passkey_witness]).unwrap(),
    )
    .unwrap();
}

#[test]
fn proof_framing_rejects_bad_counts_and_fields() {
    let bytes = fixture!("mixed-proof");
    for end in [0, 1, 3374, 3375, bytes.len() - 1] {
        assert!(Proof::decode_exact(&bytes[..end]).is_err());
    }
    assert!(Proof::decode_exact(&[bytes.as_slice(), &[3]].concat()).is_err());
    assert!(Proof::decode_exact(&[0x83, 0, 3, 3, 3]).is_err());
    assert!(Proof::decode_exact(&[17]).is_err());
    assert!(Proof::decode_exact(&[1, 4]).is_err());
    assert!(Proof::decode_exact(&[1, 2, 0x81, 4]).is_err()); // authenticator_data 513
    assert!(Proof::new(vec![Witness::Absent; 17]).is_err());
    let too_large = Witness::Passkey {
        authenticator_data: vec![0; 513],
        client_data_json: vec![],
        sig: [0; 64],
    };
    assert!(Proof::new(vec![too_large]).is_err());
}

#[test]
fn training_framing_rejects_reserved_rules_and_passkey_delegates() {
    let caps = AuthorityCaps::default();
    let mut contract = vec![1, 0, 0, 1, 3];
    contract.extend([0; 32]);
    contract.push(0);
    assert!(AuthorityContent::check_training_framing(&contract, caps).is_err());

    let mut passkey = vec![1, 0, 3, 34];
    passkey.extend_from_slice(fixture!("passkey"));
    passkey.extend_from_slice(fixture!("grant-sig"));
    passkey.extend([0, 0]);
    assert!(AuthorityContent::check_training_framing(&passkey, caps).is_err());
}

#[test]
fn python_sibling_routes_size_and_nested_signature_caps() {
    use nacre_codec::Reader;
    use nacre_ledger::{AuthorityPolicy, SignedTx};

    let policy = AuthorityPolicy::default();
    for (wire, allowed) in [
        (fixture!("sibling-score-dispute").as_slice(), true),
        (fixture!("sibling-low-unit").as_slice(), true),
        (fixture!("sibling-recovery-transfer").as_slice(), false),
        (fixture!("sibling-same-sponsor").as_slice(), false),
        (fixture!("sibling-seal-session").as_slice(), false),
    ] {
        let mut reader = Reader::new(wire);
        let signed = SignedTx::read(&mut reader, policy).unwrap();
        assert_eq!(reader.remaining(), 0);
        assert_eq!(signed.sibling_frame(net(), 5).is_ok(), allowed);
    }

    let mut reader = Reader::new(fixture!("sibling-low-unit"));
    let signed = SignedTx::read(&mut reader, policy).unwrap();
    // Spec 08 §5.1 requires the inclusion work limit to cover intrinsic work.
    assert!(matches!(
        signed
            .request(net(), 1)
            .prepare_inclusion(&Ledger::new(), 5, policy),
        Err(nacre_codec::Error::InvalidValue(
            "transaction work limit too low"
        ))
    ));

    for (sig_bytes, allowed) in [(7920, false), (7921, true)] {
        let policy = AuthorityPolicy {
            caps: AuthorityCaps {
                sig_bytes,
                ..policy.caps
            },
            ..policy
        };
        let mut reader = Reader::new(fixture!("sibling-tab-slh"));
        assert_eq!(SignedTx::read(&mut reader, policy).is_ok(), allowed);
    }
}
