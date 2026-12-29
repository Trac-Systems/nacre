//! Independent funded-authority, grant and coupled-role vectors.
use crate::fixture_table::parameters;
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, List, SortedSet, h};
use nacre_crypto::{
    HybridSecretKey, HybridSlhSecretKey, Net, PublicKey, SigningMessage, SigningPurpose,
};
use nacre_ledger::*;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../fixtures/authority/", $name, ".bin"))
    };
}
const A: Hash = *fixture!("a-account");
const B: Hash = *fixture!("b-account");
const C: Hash = *fixture!("c-account");
const Z: Hash = [0; 32];

fn net() -> Net {
    Net::new(1, 0).unwrap()
}
fn policy() -> AuthorityPolicy {
    AuthorityPolicy::default()
}
fn key(bytes: &[u8]) -> PublicKey {
    PublicKey::from_nbe(bytes).unwrap()
}
fn rule(bytes: &[u8]) -> AuthRule {
    AuthRule::decode_exact(bytes).unwrap()
}
fn single(bytes: &[u8]) -> AuthRule {
    AuthRule::Single(Box::new(key(bytes)))
}
fn proof(bytes: &[u8]) -> Proof {
    Proof::decode_exact(bytes).unwrap()
}
fn auth(bytes: &[u8]) -> AuthorityContent {
    AuthorityContent::from_nbe(bytes, policy().caps).unwrap()
}
fn secret(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}
fn sign(seed: u8, purpose: SigningPurpose, core: &[u8]) -> Proof {
    let ctx = SigningContext::from_core(net(), purpose, purpose.signer_role(), core).unwrap();
    let message = ctx.message();
    Proof::new(vec![secret(seed).sign(message).unwrap()]).unwrap()
}
fn ml_threshold(purpose: SigningPurpose, core: &[u8]) -> Proof {
    let mut keys = [1u8, 3, 5].map(secret);
    keys.sort_by_cached_key(|key| key.public_key().unwrap().to_nbe());
    let message = SigningMessage::from_core(net(), purpose, core).unwrap();
    Proof::new(keys.iter().map(|key| key.sign(&message).unwrap()).collect()).unwrap()
}
fn add(ledger: &mut Ledger, id: Hash, balance: u128, auth: Option<AuthRule>) {
    let mut account = Account::with_balance(balance);
    if let Some(rule) = &auth
        && rule.encoded_len() > 1986
    {
        account.auth_rate = policy().deposit_rate;
        account.auth_deposit = (rule.encoded_len() - 1986) as u128 * account.auth_rate;
        account.locked_deposit = account.auth_deposit;
    }
    account.auth = auth;
    ledger
        .insert(
            LedgerKey::Account(id),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
}
fn funded() -> Ledger {
    let mut ledger = Ledger::new();
    for (account, key) in [
        (A, fixture!("a-key").as_slice()),
        (B, fixture!("b-key")),
        (C, fixture!("c-key")),
    ] {
        add(&mut ledger, account, 100_000_000, Some(single(key)));
    }
    ledger
}
fn snapshot(ledger: Ledger, height: u64) -> SettledLedger {
    SettledLedger::from_state(
        height,
        1,
        SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.holdings().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: Z,
        },
        ledger,
    )
    .unwrap()
}

struct TxCase {
    sender: Hash,
    lane: u16,
    nonce: u64,
    signer: Signer,
    initial: Option<AuthRule>,
    sponsor: Option<TxParticipant>,
    action: Vec<u8>,
    unit_limit: u64,
}
impl TxCase {
    fn master(sender: Hash, nonce: u64, action: AuthorityAction) -> Self {
        Self {
            sender,
            lane: 0,
            nonce,
            signer: Signer::Master,
            initial: None,
            sponsor: None,
            action: action.encode_to_vec(),
            unit_limit: 400_000,
        }
    }
    fn session(nonce: u64, key_id: u32) -> Self {
        let mut action = vec![0];
        C.encode(&mut action);
        Z.encode(&mut action);
        200u128.encode(&mut action);
        Self {
            sender: A,
            lane: 3,
            nonce,
            signer: Signer::Session { key_id },
            initial: None,
            sponsor: None,
            action,
            unit_limit: 400_000,
        }
    }
    fn signed(&self, seed: u8, payer_seed: Option<u8>) -> SignedRequest {
        let mut core = vec![1, 0];
        1u32.encode(&mut core);
        0u32.encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: self.sender,
                lane: self.lane,
                nonce: self.nonce,
                initial: self.initial.clone(),
            },
            signer: self.signer.clone(),
        }
        .encode_with_caps(policy().caps, &mut core)
        .unwrap();
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        self.unit_limit.encode(&mut core);
        1000u64.encode(&mut core);
        self.sponsor.encode(&mut core);
        1u8.encode(&mut core);
        core.extend_from_slice(&self.action);
        0u8.encode(&mut core);
        let sender_proof = sign(seed, SigningPurpose::Tx, &core);
        let payer_proof = payer_seed.map(|s| sign(s, SigningPurpose::TxSponsor, &core));
        SignedRequest {
            core,
            sender_proof,
            payer_proof,
        }
    }
}
struct SignedRequest {
    core: Vec<u8>,
    sender_proof: Proof,
    payer_proof: Option<Proof>,
}
impl SignedRequest {
    fn request(&self) -> TransactionRequest<'_> {
        TransactionRequest {
            net: net(),
            core: &self.core,
            sender_proof: &self.sender_proof,
            payer_proof: self.payer_proof.as_ref(),

            base_rate: 1,
        }
    }
}
fn grant() -> SessionGrant {
    SessionGrant::decode_exact(fixture!("session-grant")).unwrap()
}
fn action(ledger: &Ledger, height: u64, case: &TxCase, seed: u8) -> Result<Ledger, Error> {
    let signed = case.signed(seed, None);
    let (mut included, tx) = signed
        .request()
        .prepare_inclusion(ledger, height, policy())?;
    apply_authority_action(&mut included, &tx, policy())?;
    Ok(included)
}

#[test]
fn first_use_rule_deposit_includes_sender_and_sponsor_on_revert() {
    let make_rule = |seeds: [u8; 2]| {
        let mut keys = seeds.map(secret);
        keys.sort_by_cached_key(|key| key.public_key().unwrap().to_nbe());
        let rule = AuthRule::Threshold {
            threshold: 2,
            keys: List::new(
                keys.iter()
                    .map(|key| WeightedKey {
                        key: Box::new(key.public_key().unwrap()),
                        weight: 1,
                    })
                    .collect(),
            )
            .unwrap(),
        };
        (h(HashContext::Account, &rule.encode_to_vec()), rule, keys)
    };
    let (sender, sender_rule, sender_keys) = make_rule([1, 3]);
    let (payer, payer_rule, payer_keys) = make_rule([5, 7]);
    for (sponsored, amount, outcome) in [
        (false, 100, Outcome::Success),
        (true, 0, Outcome::Reverted(0)),
    ] {
        let mut ledger = funded();
        add(&mut ledger, sender, 100_000_000, None);
        add(&mut ledger, payer, 100_000_000, None);
        let parent = snapshot(ledger, 100);
        let mut journal = parent.begin_height(&parameters(&[]), block(101)).unwrap();
        let mut case = TxCase::session(0, 0);
        case.sender = sender;
        case.lane = 0;
        case.signer = Signer::Master;
        case.initial = Some(sender_rule.clone());
        case.sponsor = sponsored.then(|| TxParticipant {
            account: payer,
            nonce: 0,
            lane: 0,
            initial: Some(payer_rule.clone()),
        });
        case.unit_limit = 2_000_000;
        case.action.truncate(65);
        (amount as u128).encode(&mut case.action);
        let mut tx = case.signed(1, None);
        let proof = |keys: &[HybridSecretKey; 2], purpose| {
            let message = SigningMessage::from_core(net(), purpose, &tx.core).unwrap();
            Proof::new(keys.iter().map(|key| key.sign(&message).unwrap()).collect()).unwrap()
        };
        tx.sender_proof = proof(&sender_keys, SigningPurpose::Tx);
        tx.payer_proof = sponsored.then(|| proof(&payer_keys, SigningPurpose::TxSponsor));
        let included = journal.include_transaction(&tx.request()).unwrap();
        journal.execute_actions().unwrap();
        let closed = super::blocks::close(&parent, journal);
        assert_eq!(closed.receipts[0].outcome, outcome);
        let events: Vec<_> = closed
            .wallet_events
            .iter()
            .filter(|row| row.kind == WalletKind::Deposit)
            .collect();
        let expected = if sponsored {
            &[sender, payer][..]
        } else {
            &[sender][..]
        };
        assert_eq!(events.len(), expected.len());
        for &account in expected {
            let locked = closed
                .settled
                .ledger()
                .account(account)
                .unwrap()
                .unwrap()
                .locked_deposit;
            assert!(locked > 0);
            let event = events.iter().find(|row| row.account == account).unwrap();
            assert_eq!(event.amount, locked);
            assert_eq!(event.id, Some(included.id()));
        }
    }
}

#[test]
fn python_first_use_deposit_and_both_rotation_paths() {
    let recovery = rule(fixture!("funded-recovery-rule"));
    assert_eq!(recovery.encoded_len(), 6175);
    let id = h(HashContext::Account, &recovery.encode_to_vec());
    let sender_proof = proof(fixture!("funded-recovery-proof"));
    let request = TransactionRequest {
        net: net(),
        core: fixture!("funded-recovery-core"),
        sender_proof: &sender_proof,
        payer_proof: None,

        base_rate: 1,
    };
    let mut ledger = Ledger::new();
    let required = 4_189_000 + 400_011;
    add(&mut ledger, id, required - 1, None);
    let root = ledger.root();
    assert!(request.prepare_inclusion(&ledger, 101, policy()).is_err());
    assert_eq!(root, ledger.root());
    ledger
        .update_account(id, Account::with_balance(required))
        .unwrap();
    let (included, tx) = request.prepare_inclusion(&ledger, 101, policy()).unwrap();
    assert_eq!(tx.fee_reserve(), 400_011);
    let account = included.account(id).unwrap().unwrap();
    assert_eq!(account.auth, Some(recovery.clone()));
    assert_eq!(
        (
            account.balance,
            account.auth_rate,
            account.auth_deposit,
            account.locked_deposit
        ),
        (400_011, 1000, 4_189_000, 4_189_000)
    );
    assert_eq!(account.lanes[0], 1);
    assert_eq!(included.holdings().unwrap(), ledger.holdings().unwrap());
    assert!(ledger.account(id).unwrap().unwrap().auth.is_none());
    assert!(request.prepare_inclusion(&included, 101, policy()).is_err());

    let AuthRule::Recovery {
        primary,
        recovery: child,
        delay,
    } = recovery.clone()
    else {
        panic!()
    };
    let reverse = AuthRule::Recovery {
        primary: child,
        recovery: primary,
        delay,
    };
    for rule in [&recovery, &reverse] {
        policy().validate_rule(rule).unwrap();
        let too_small = AuthorityPolicy {
            signed_tx_bytes: 32_000,
            ..policy()
        };
        assert!(too_small.validate_rule(rule).is_err());
    }
    let mixed = AuthorityPolicy {
        caps: AuthorityCaps {
            authority_bytes: 29_942,
            ..policy().caps
        },
        ..policy()
    };
    assert!(mixed.validate_rule(&reverse).is_err());
}

#[test]
fn python_sponsored_transaction_keeps_independent_lanes() {
    let ledger = funded();
    let sender = proof(fixture!("sponsored-proof"));
    let payer = proof(fixture!("sponsored-payer-proof"));
    let req = TransactionRequest {
        net: net(),
        core: fixture!("sponsored-core"),
        sender_proof: &sender,
        payer_proof: Some(&payer),

        base_rate: 1,
    };
    let (included, checked) = req.prepare_inclusion(&ledger, 101, policy()).unwrap();
    assert_eq!(
        (checked.sender(), checked.payer(), checked.fee_reserve()),
        (A, C, 400_011)
    );
    assert_eq!(included.account(A).unwrap().unwrap().lanes[0], 1);
    assert_eq!(included.account(C).unwrap().unwrap().lanes[0], 1);
    assert_eq!(included.account(B).unwrap().unwrap().lanes[0], 0);
    assert!(req.prepare_inclusion(&ledger, 102, policy()).is_err());
    assert!(
        TransactionRequest {
            payer_proof: Some(&sender),
            ..req
        }
        .prepare_inclusion(&ledger, 101, policy())
        .is_err()
    );
    assert_eq!(checked.action_tags(), &[0]);
    assert!(
        TransactionRequest {
            net: Net::new(1, 1).unwrap(),
            ..req
        }
        .prepare_inclusion(&ledger, 101, policy())
        .is_err()
    );
}

#[test]
fn ring_matches_python_and_zero_debit_is_byte_identical() {
    let mut ring = Ring::default();
    ring.debit(144, 7, 9).unwrap();
    ring.debit(144, 2, 9).unwrap();
    assert_eq!(ring.encode_to_vec(), fixture!("session-ring"));
    assert_eq!(Ring::decode_exact(fixture!("session-ring")).unwrap(), ring);
    assert_eq!(ring.used(287).unwrap(), 9);
    let old = ring.clone();
    assert!(ring.debit(287, 1, 9).is_err());
    assert_eq!(ring, old);
    assert_eq!(ring.used(288).unwrap(), 0);
    ring.debit(288, 0, 9).unwrap();
    assert_eq!(ring, old);
    ring.debit(288, 1, 9).unwrap();
    assert_eq!(
        ring.slots()[0],
        RingSlot {
            height: 288,
            amount: 1
        }
    );
}

#[test]
fn funded_grant_session_fees_and_epoch_reclamation() {
    let parent = snapshot(funded(), 143);
    let params = parameters(&[]);
    let mut journal = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    let grant = grant();
    assert_eq!(grant.encode_to_vec(), fixture!("session-grant"));
    let add = TxCase::master(
        A,
        0,
        AuthorityAction::AddSessionKey(Box::new(grant.clone())),
    )
    .signed(1, None);
    journal.include_transaction(&add.request()).unwrap();
    journal.execute_authority_action(100_000).unwrap();
    assert!(journal.execute_authority_action(100_000).is_err());
    journal.finish_work(100_000).unwrap();
    let entry = journal.ledger().session(A, 0).unwrap().unwrap();
    let session_key = LedgerKey::Session {
        account: A,
        key_id: 0,
    };
    assert_eq!(
        session_key.state_key(),
        nacre_replay::parse_hash(
            "ff25fe361e7a674b3272cac1af4a7332e198c75e12937170f1ea8a46235814ec"
        )
        .unwrap()
    );
    let leaf = LedgerLeaf::Session(Box::new(entry.clone()));
    assert_eq!(
        leaf.encode_for(&session_key).unwrap(),
        fixture!("session-entry")
    );
    assert_eq!(
        LedgerLeaf::decode_exact_for(&session_key, fixture!("session-entry")).unwrap(),
        leaf
    );
    assert_eq!(
        entry.deposit,
        (32 + fixture!("session-entry").len()) as u128 * 1000
    );
    let membership = journal.ledger().prove(&session_key).unwrap();
    assert_eq!(
        membership
            .verify(
                &journal.ledger().root(),
                &session_key.state_key(),
                |key, reader| LedgerLeaf::decode_proven(&session_key, key, reader)
            )
            .unwrap(),
        Some(leaf)
    );
    let owner = journal.ledger().account(A).unwrap().unwrap();
    assert_eq!(
        (
            owner.session_count,
            owner.session_key_next_id,
            owner.locked_deposit
        ),
        (1, 1, entry.deposit)
    );
    assert_eq!(owner.balance, 100_000_000 - 100_000 - entry.deposit);

    let mut wrong_lane = TxCase::session(0, 0);
    wrong_lane.lane = 4;
    assert!(
        journal
            .include_transaction(&wrong_lane.signed(3, None).request())
            .is_err()
    );
    let mut prohibited = TxCase::master(A, 0, AuthorityAction::SetAuth(single(fixture!("b-key"))));
    prohibited.signer = Signer::Session { key_id: 0 };
    prohibited.lane = 3;
    assert!(
        journal
            .include_transaction(&prohibited.signed(3, None).request())
            .is_err()
    );
    let mut excessive_fee = TxCase::session(0, 0);
    excessive_fee.unit_limit = 1_000_001;
    assert!(
        journal
            .include_transaction(&excessive_fee.signed(3, None).request())
            .is_err()
    );

    let session = TxCase::session(0, 0).signed(3, None);
    journal.include_transaction(&session.request()).unwrap();
    let included_root = journal.ledger().root();
    for (recipient, debit) in [(B, 1), (C, 600_001)] {
        assert!(
            journal
                .apply_transaction_effects(100_000, |ledger, tx, policy| tx.charge_action(
                    ledger,
                    policy,
                    0,
                    &[recipient],
                    &[(Z, debit)]
                ))
                .is_err()
        );
        assert_eq!(journal.ledger().root(), included_root);
    }
    assert!(
        journal
            .apply_transaction_effects(100_000, |ledger, tx, policy| {
                tx.charge_action(ledger, policy, 0, &[C], &[(Z, 5)])?;
                Err(Error::InvalidValue("later action reverted"))
            })
            .is_err()
    );
    assert_eq!(journal.ledger().root(), included_root);
    journal.finish_work(100_000).unwrap();
    let after_revert = journal.ledger().session(A, 0).unwrap().unwrap();
    assert_eq!(after_revert.remaining(144, Z).unwrap(), 900_000);
    assert_eq!(journal.ledger().account(A).unwrap().unwrap().lanes[3], 1);

    let mut sponsored_case = TxCase::session(1, 0);
    sponsored_case.sponsor = Some(TxParticipant {
        account: C,
        lane: 0,
        nonce: 0,
        initial: None,
    });
    let sponsored = sponsored_case.signed(3, Some(5));
    journal.include_transaction(&sponsored.request()).unwrap();
    journal.finish_work(120_000).unwrap();
    assert_eq!(
        journal.ledger().session(A, 0).unwrap().unwrap(),
        after_revert
    );
    assert_eq!(journal.ledger().account(C).unwrap().unwrap().lanes[0], 1);

    let success = TxCase::session(2, 0).signed(3, None);
    journal.include_transaction(&success.request()).unwrap();
    journal
        .apply_transaction_effects(120_000, |ledger, tx, policy| {
            tx.charge_action(ledger, policy, 0, &[C], &[(Z, 200)])?;
            let mut a = ledger.account(A)?.unwrap();
            let mut c = ledger.account(C)?.unwrap();
            a.balance -= 200;
            c.balance += 200;
            ledger.update_account(A, a)?;
            ledger.update_account(C, c)
        })
        .unwrap();
    journal.finish_work(120_000).unwrap();
    assert_eq!(
        journal
            .ledger()
            .session(A, 0)
            .unwrap()
            .unwrap()
            .remaining(144, Z)
            .unwrap(),
        779_800
    );

    // Lane zero follows lane three only in the next block.
    let rotate =
        TxCase::master(A, 1, AuthorityAction::SetAuth(single(fixture!("c-key")))).signed(1, None);
    assert!(journal.include_transaction(&rotate.request()).is_err());
    let rotated_parent = snapshot(journal.ledger().clone(), 144);
    let mut journal = rotated_parent.begin_height(&params, block(145)).unwrap();
    journal.include_transaction(&rotate.request()).unwrap();
    journal.execute_authority_action(100_000).unwrap();
    journal.finish_work(100_000).unwrap();
    let rotated = journal.ledger().account(A).unwrap().unwrap();
    assert_eq!(
        (
            rotated.auth_epoch,
            rotated.session_count,
            rotated.session_key_next_id,
            rotated.lanes[3]
        ),
        (1, 0, 1, 3)
    );
    assert!(
        journal
            .include_transaction(&TxCase::session(3, 0).signed(3, None).request())
            .is_err()
    );
    let reclaim = TxCase::master(
        C,
        1,
        AuthorityAction::RevokeSessionKey {
            account: A,
            key_id: 0,
        },
    )
    .signed(5, None);
    journal.include_transaction(&reclaim.request()).unwrap();
    journal.execute_authority_action(100_000).unwrap();
    journal.finish_work(100_000).unwrap();
    assert!(journal.ledger().session(A, 0).unwrap().is_none());
    let reclaimed = journal.ledger().account(A).unwrap().unwrap();
    assert_eq!(reclaimed.balance, rotated.balance + entry.deposit);
    assert_eq!((reclaimed.session_count, reclaimed.locked_deposit), (0, 0));
    assert_eq!(parent.ledger().account(A).unwrap().unwrap().lanes[0], 0);
}

#[test]
fn recovery_exclusive_roles_cancellation_and_completion() {
    let mut ledger = funded();
    let recovery = rule(fixture!("recovery-rule"));
    let owner = *fixture!("recovery-account");
    add(&mut ledger, owner, 30_000_000, Some(recovery));
    let start_policy = policy();
    let initial = ledger.account(owner).unwrap().unwrap();
    let mut start = TxCase::master(
        owner,
        0,
        AuthorityAction::StartRecovery(single(fixture!("c-key"))),
    );
    assert!(action(&ledger, 144, &start, 1).is_err());
    start.signer = Signer::Recovery;
    assert!(action(&ledger, 144, &start, 1).is_err());
    let mut forbidden = TxCase::master(
        owner,
        0,
        AuthorityAction::SetAuth(single(fixture!("c-key"))),
    );
    forbidden.signer = Signer::Recovery;
    assert!(action(&ledger, 144, &forbidden, 3).is_err());
    let started = action(&ledger, 144, &start, 3).unwrap();
    let pending = started.account(owner).unwrap().unwrap();
    assert_eq!(pending.pending_recovery.as_ref().unwrap().finish, 145);
    assert_eq!(pending.pending_deposit, 1994 * start_policy.deposit_rate);
    assert_eq!(pending.balance, initial.balance - pending.pending_deposit);
    let finish = TxCase::master(C, 0, AuthorityAction::FinishRecovery { account: owner });
    assert!(action(&started, 144, &finish, 5).is_err());
    let complete = action(&started, 145, &finish, 5).unwrap();
    let body = complete.account(owner).unwrap().unwrap();
    assert_eq!(body.auth, Some(single(fixture!("c-key"))));
    assert_eq!(
        (
            body.auth_epoch,
            body.auth_rate,
            body.auth_deposit,
            body.pending_deposit,
            body.locked_deposit
        ),
        (1, 1000, 0, 0, 0)
    );
    assert_eq!(body.balance, initial.balance + initial.auth_deposit);
    assert_eq!(body.lanes[0], 1);
    assert!(body.pending_recovery.is_none());
    assert_eq!(complete.holdings().unwrap(), ledger.holdings().unwrap());

    let cancel = TxCase::master(owner, 1, AuthorityAction::CancelRecovery);
    let cancelled = action(&started, 146, &cancel, 1).unwrap();
    let restored = cancelled.account(owner).unwrap().unwrap();
    assert_eq!(
        (
            restored.balance,
            restored.auth_deposit,
            restored.pending_deposit,
            restored.auth_epoch
        ),
        (initial.balance, initial.auth_deposit, 0, 0)
    );
    assert!(restored.pending_recovery.is_none());
}

#[test]
fn mixed_rotation_refunds_and_retains_rate_across_epochs() {
    let ledger = funded();
    let mixed = rule(fixture!("funded-recovery-rule"));
    let up = TxCase::master(A, 0, AuthorityAction::SetAuth(mixed.clone()));
    let rotated = action(&ledger, 144, &up, 1).unwrap();
    let body = rotated.account(A).unwrap().unwrap();
    assert_eq!(
        (
            body.balance,
            body.auth_epoch,
            body.auth_rate,
            body.auth_deposit
        ),
        (100_000_000 - 4_189_000, 1, 1000, 4_189_000)
    );
    let mut down =
        TxCase::master(A, 1, AuthorityAction::SetAuth(single(fixture!("a-key")))).signed(1, None);
    down.sender_proof = ml_threshold(SigningPurpose::Tx, &down.core);
    let (mut included, tx) = down
        .request()
        .prepare_inclusion(&rotated, 144, policy())
        .unwrap();
    apply_authority_action(&mut included, &tx, policy()).unwrap();
    let body = included.account(A).unwrap().unwrap();
    assert_eq!(
        (
            body.balance,
            body.auth_epoch,
            body.auth_rate,
            body.auth_deposit
        ),
        (100_000_000, 2, 1000, 0)
    );
    let up = TxCase::master(A, 2, AuthorityAction::SetAuth(mixed)).signed(1, None);
    let changed_rate = AuthorityPolicy {
        deposit_rate: 2000,
        ..policy()
    };
    let (mut included, tx) = up
        .request()
        .prepare_inclusion(&included, 144, changed_rate)
        .unwrap();
    apply_authority_action(&mut included, &tx, changed_rate).unwrap();
    let body = included.account(A).unwrap().unwrap();
    assert_eq!(
        (
            body.auth_rate,
            body.auth_deposit,
            body.auth_epoch,
            body.lanes[0]
        ),
        (1000, 4_189_000, 3, 3)
    );
}

#[test]
fn grant_exclusive_expiry_permissions_and_current_epoch_limit() {
    let mut grant = grant();
    grant.max_per_day = List::new(Vec::new()).unwrap();
    let mut ledger = funded();
    for nonce in 0..16 {
        ledger = action(
            &ledger,
            100,
            &TxCase::master(
                A,
                nonce,
                AuthorityAction::AddSessionKey(Box::new(grant.clone())),
            ),
            1,
        )
        .unwrap();
    }
    let root = ledger.root();
    let mut next = grant.clone();
    next.expiry_height = 400;
    let add = TxCase::master(
        A,
        16,
        AuthorityAction::AddSessionKey(Box::new(next.clone())),
    );
    assert!(action(&ledger, 300, &add, 1).is_err());
    assert_eq!(ledger.root(), root);
    let reclaim = TxCase::master(
        C,
        0,
        AuthorityAction::RevokeSessionKey {
            account: A,
            key_id: 0,
        },
    );
    assert!(action(&ledger, 299, &reclaim, 5).is_err());
    ledger = action(&ledger, 300, &reclaim, 5).unwrap();
    assert_eq!(ledger.account(A).unwrap().unwrap().session_count, 15);
    ledger = action(&ledger, 300, &add, 1).unwrap();
    let owner = ledger.account(A).unwrap().unwrap();
    assert_eq!((owner.session_count, owner.session_key_next_id), (16, 17));
    assert!(ledger.session(A, 0).unwrap().is_none());
    assert!(ledger.session(A, 16).unwrap().is_some());
    assert!(
        TxCase::session(0, 1)
            .signed(3, None)
            .request()
            .prepare_inclusion(&ledger, 300, policy())
            .is_err()
    );
    assert!(grant.validate(300, policy()).is_err());
    grant.actions = 1 << 41;
    assert!(grant.validate(100, policy()).is_err());
    grant.actions = 1 << 2;
    assert!(grant.validate(100, policy()).is_err());
    grant.actions = 1 << 48;
    *grant.key = key(fixture!("passkey"));
    assert!(grant.validate(100, policy()).is_err());
    grant.co_key = Some(Box::new(key(fixture!("slh-key"))));
    grant.validate(100, policy()).unwrap();
    for (authority_bytes, fits) in [(8192, false), (9534, false), (9535, true)] {
        let sized = AuthorityPolicy {
            caps: AuthorityCaps {
                authority_bytes,
                ..policy().caps
            },
            ..policy()
        };
        assert_eq!(grant.validate(100, sized).is_ok(), fits);
    }
    grant.recipients = Some(SortedSet::new(vec![]).unwrap());
    assert!(grant.permits_recipient(A, A));
    assert!(!grant.permits_recipient(A, B));
}

fn block(start: u64) -> BlockContext {
    BlockContext {
        net: net(),
        genesis: Z,
        parent: [31; 32],
        pool: [33; 32],
        kind: BlockKind::Ordinary(attempt(start, 0)),
    }
}

fn carrying(attempt: TrainingAttempt, start_root: Hash) -> BlockContext {
    BlockContext {
        kind: BlockKind::Improvement {
            attempt,
            start_root,
        },
        ..block(attempt.start)
    }
}

fn attempt(start: u64, trial: u64) -> TrainingAttempt {
    TrainingAttempt {
        net: net(),
        anchor: [31; 32],
        start,
        trial,
    }
}

#[test]
fn delegate_pair_is_bound_to_signed_id_parent_net_and_trial() {
    let ledger = Ledger::new();
    let root = ledger.root();
    let attempt = attempt(7, 3);
    let commit = auth(fixture!("delegate-commit-authority"));
    let verified = verify_commitment(
        &ledger,
        attempt,
        fixture!("delegate-commit-core"),
        &commit,
        None,
        policy(),
    )
    .unwrap();
    assert_eq!(verified.author(), A);
    assert_eq!(&verified.id(), fixture!("delegate-commit-id"));
    let reveal = auth(fixture!("bound-delegate-reveal-authority"));
    verify_reveal(
        &ledger,
        14,
        &verified,
        fixture!("bound-delegate-reveal-core"),
        &reveal,
        policy(),
    )
    .unwrap();
    assert!(
        verify_reveal(
            &ledger,
            14,
            &verified,
            fixture!("delegate-reveal-core"),
            &auth(fixture!("delegate-reveal-authority")),
            policy()
        )
        .is_err()
    );
    let mut mismatched = reveal.clone();
    mismatched.signer = Signer::Master;
    assert!(
        verify_reveal(
            &ledger,
            14,
            &verified,
            fixture!("bound-delegate-reveal-core"),
            &mismatched,
            policy()
        )
        .is_err()
    );
    for wrong in [
        TrainingAttempt {
            trial: 4,
            ..attempt
        },
        TrainingAttempt {
            start: 8,
            ..attempt
        },
        TrainingAttempt {
            anchor: Z,
            ..attempt
        },
        TrainingAttempt {
            net: Net::new(1, 1).unwrap(),
            ..attempt
        },
    ] {
        assert!(
            verify_commitment(
                &ledger,
                wrong,
                fixture!("delegate-commit-core"),
                &commit,
                None,
                policy()
            )
            .is_err()
        );
    }
    // The delegate may sign a new trial's ordinary author core, but the
    // original primary grant still authenticates only the original trial.
    let mut other_core = fixture!("delegate-commit-core").to_vec();
    other_core[50..58].copy_from_slice(&4u64.to_le_bytes());
    let message =
        SigningMessage::from_core(net(), SigningPurpose::CommitSign, &other_core).unwrap();
    let delegate = HybridSlhSecretKey::from_seeds(&[3; 48], &[4; 32]);
    let other = AuthorityContent {
        proof: Proof::new(vec![delegate.sign(&message).unwrap()]).unwrap(),
        ..commit.clone()
    };
    assert!(
        verify_commitment(
            &ledger,
            TrainingAttempt {
                trial: 4,
                ..attempt
            },
            &other_core,
            &other,
            None,
            policy()
        )
        .is_err()
    );
    assert!(
        verify_commitment(
            &funded(),
            attempt,
            fixture!("delegate-commit-core"),
            &commit,
            None,
            policy()
        )
        .is_err()
    );
    assert_eq!(ledger.root(), root);
}

fn training_core(attempt: TrainingAttempt, payer: Hash, fee: u128) -> Vec<u8> {
    nacre_rules::admission::CommitmentCore {
        context: nacre_rules::trials::TrainingContext {
            net: (attempt.net.network_id(), attempt.net.fork_id()),
            anchor: attempt.anchor,
            start: attempt.start,
            trial: attempt.trial,
        },
        rules: Z,
        pool: [33; 32],
        author: A,
        payer,
        hidden: Z,
        bounty: None,
        expected: None,
        declaration: &[],
        fee,
        stamp: 0,
    }
    .wire()
}

#[test]
fn paid_registration_and_reveal_use_parent_session_once() {
    let mut grant = grant();
    grant.expiry_height = 145;
    let ledger = action(
        &funded(),
        100,
        &TxCase::master(
            A,
            0,
            AuthorityAction::AddSessionKey(Box::new(grant.clone())),
        ),
        1,
    )
    .unwrap();
    let before = snapshot(ledger, 126);
    let attempt = attempt(127, 0);
    let core = training_core(attempt, A, 1100);
    let authority = AuthorityContent {
        signer: Signer::Session { key_id: 0 },
        initial: None,
        proof: sign(3, SigningPurpose::CommitSign, &core),
    };
    let params = parameters(&[]);
    let mut registration = before.begin_height(&params, block(attempt.start)).unwrap();
    let verified = crate::blocks::enroll_one_use(&mut registration, attempt, &core, &authority);
    let registered = crate::blocks::close(&before, registration);
    assert_eq!(registered.burned, 1100);
    assert_eq!(
        registered.settled.state().supply,
        before.state().supply + 100000 - 1100
    );
    let session = |ledger: &Ledger| ledger.session(A, 0).unwrap().unwrap();
    let spending = session(registered.settled.ledger()).spent;
    assert_eq!(
        spending.as_slice()[0].slots()[127],
        RingSlot {
            height: 127,
            amount: 1100
        }
    );
    assert_eq!(
        session(before.ledger()).remaining(127, Z).unwrap(),
        1_000_000
    );
    assert_eq!(
        session(registered.settled.ledger())
            .remaining(127, Z)
            .unwrap(),
        998_900
    );
    let paid = before.ledger().spendable(A).unwrap() - 1100;
    assert_eq!(registered.settled.ledger().spendable(A).unwrap(), paid);
    let mut parent = registered.settled;
    while parent.height() < 143 {
        parent = crate::blocks::close(
            &parent,
            parent.begin_height(&params, block(attempt.start)).unwrap(),
        )
        .settled;
    }
    let opening_core = nacre_rules::trials::RevealCore {
        context: nacre_rules::trials::TrainingContext {
            net: (1, 0),
            anchor: attempt.anchor,
            start: attempt.start,
            trial: attempt.trial,
        },
        commit: verified.id(),
        author: A,
        draw: Z,
        salt: Z,
        payload: Z,
        length: 1,
        signals: 0,
    }
    .wire();
    let reveal = AuthorityContent {
        proof: sign(3, SigningPurpose::RevealSign, &opening_core),
        ..authority.clone()
    };
    verify_reveal(
        parent.ledger(),
        144,
        &verified,
        &opening_core,
        &reveal,
        policy(),
    )
    .unwrap();
    let mut journal = parent
        .begin_height(&params, carrying(attempt, verified.start_root()))
        .unwrap();
    journal
        .verify_enrolled_opening(&verified, &opening_core, &reveal)
        .unwrap();
    assert!(
        journal
            .verify_enrolled_opening(&verified, &opening_core, &reveal)
            .is_err()
    );
    assert_eq!(journal.ledger().spendable(A).unwrap(), paid);
    assert_eq!(session(journal.ledger()).spent, spending);
    // Revocation since enrollment invalidates the opening.
    let revoked = action(
        parent.ledger(),
        140,
        &TxCase::master(
            A,
            1,
            AuthorityAction::RevokeSessionKey {
                account: A,
                key_id: 0,
            },
        ),
        1,
    )
    .unwrap();
    let changed = snapshot(revoked, 143);
    let mut skipped = changed
        .begin_height(&params, carrying(attempt, verified.start_root()))
        .unwrap();
    assert!(
        skipped
            .verify_enrolled_opening(&verified, &opening_core, &reveal)
            .is_err()
    );
    assert_eq!(skipped.ledger().root(), changed.ledger().root());
    assert!(
        verify_reveal(
            parent.ledger(),
            145,
            &verified,
            &opening_core,
            &reveal,
            policy()
        )
        .is_err()
    );
    // Omission still carries the registration's settled balance and allowance.
    let fallback = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    let fallback = crate::blocks::close(&parent, fallback);
    assert_eq!(fallback.burned, 0);
    assert_eq!(fallback.settled.ledger().spendable(A).unwrap(), paid);
    assert_eq!(session(fallback.settled.ledger()).spent, spending);

    let expired = TrainingAttempt {
        start: 145,
        ..attempt
    };
    let expired_core = training_core(expired, A, 1100);
    let expired_auth = AuthorityContent {
        proof: sign(3, SigningPurpose::CommitSign, &expired_core),
        ..authority.clone()
    };
    assert!(
        verify_commitment(
            parent.ledger(),
            expired,
            &expired_core,
            &expired_auth,
            None,
            policy()
        )
        .is_err()
    );

    let fallback_attempt = TrainingAttempt {
        trial: 3,
        ..attempt
    };
    let free_core = training_core(fallback_attempt, A, 0);
    let free_auth = AuthorityContent {
        proof: sign(3, SigningPurpose::CommitSign, &free_core),
        ..authority.clone()
    };
    let free = verify_commitment(
        parent.ledger(),
        fallback_attempt,
        &free_core,
        &free_auth,
        None,
        policy(),
    )
    .unwrap();
    let mut budget = parent.ledger().clone();
    free.reserve_fee(&mut budget, policy()).unwrap();
    assert_eq!(budget.root(), parent.ledger().root());

    let sponsored_core = training_core(attempt, C, 1100);
    let sponsored_author = AuthorityContent {
        proof: sign(3, SigningPurpose::CommitSign, &sponsored_core),
        ..authority
    };
    let sponsor = AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: sign(5, SigningPurpose::CommitPay, &sponsored_core),
    };
    let sponsored = verify_commitment(
        parent.ledger(),
        attempt,
        &sponsored_core,
        &sponsored_author,
        Some(&sponsor),
        policy(),
    )
    .unwrap();
    let mut sponsor_budget = parent.ledger().clone();
    sponsored
        .reserve_fee(&mut sponsor_budget, policy())
        .unwrap();
    assert_eq!(
        sponsor_budget.session(A, 0).unwrap(),
        parent.ledger().session(A, 0).unwrap()
    );
    assert_eq!(
        sponsor_budget.spendable(C).unwrap(),
        parent.ledger().spendable(C).unwrap() - 1100
    );
    let wrong_sponsor = AuthorityContent {
        signer: Signer::Session { key_id: 0 },
        ..sponsor.clone()
    };
    assert!(
        verify_commitment(
            parent.ledger(),
            attempt,
            &sponsored_core,
            &sponsored_author,
            Some(&wrong_sponsor),
            policy()
        )
        .is_err()
    );
    assert!(
        verify_commitment(
            parent.ledger(),
            attempt,
            &sponsored_core,
            &sponsored_author,
            None,
            policy()
        )
        .is_err()
    );
}

#[test]
fn mining_score_binds_both_snapshots_and_rejects_the_archival_master() {
    let empty = Ledger::new();
    let old_core = fixture!("score-core");
    let old_master = auth(fixture!("score-first"));
    assert!(verify_score(&empty, &empty, net(), old_core, &old_master, policy()).is_err());
    let prefix = &fixture!("mining-score-core")[..574];
    let proof = fixture!("mining-score-proof");
    let mut parent = funded();
    let grant = proof[..32].try_into().unwrap();
    parent
        .open_mining_grant(A, grant, &key(fixture!("b-key")), 1_000_000, 1000)
        .unwrap();
    let check = |before: &Ledger, current: &Ledger| {
        verify_mining_score(before, current, net(), prefix, proof, policy())
    };
    let score = check(&parent, &parent).unwrap();
    assert_eq!(score.template().height, 9);
    assert_eq!(score.template().producer, A);
    assert_eq!(score.template().encode_to_vec(), prefix);
    assert_eq!(&score.block_id(0), fixture!("mining-score-block-0"));
    assert_eq!(&score.block_id(1), fixture!("mining-score-block-1"));

    assert!(check(&parent, &funded()).is_err());
    assert!(check(&funded(), &parent).is_err());
    let mut stale = parent.clone();
    let mut owner = stale.account(A).unwrap().unwrap();
    owner.auth_epoch = 1;
    stale.update_account(A, owner).unwrap();
    assert!(check(&parent, &stale).is_err());
    assert!(check(&stale, &parent).is_err());

    let short = AuthorityPolicy {
        header_bytes: 3996,
        ..policy()
    };
    assert!(verify_mining_score(&parent, &parent, net(), prefix, proof, short).is_err());
    let mut incorrect = *proof;
    incorrect[33] ^= 1;
    assert!(verify_mining_score(&parent, &parent, net(), prefix, &incorrect, policy()).is_err());
}

#[test]
fn effective_parent_includes_due_maturity_without_installing_authority() {
    let mut ledger = Ledger::new();
    ledger.schedule_credit(101, A, 1200).unwrap();
    let parent = snapshot(ledger, 100);
    let params = parameters(&[]);
    let mut journal = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    let attempt = attempt(101, 0);
    let core = training_core(attempt, A, 1100);
    let authority = AuthorityContent {
        signer: Signer::Master,
        initial: Some(single(fixture!("a-key"))),
        proof: sign(1, SigningPurpose::CommitSign, &core),
    };
    assert!(
        verify_commitment(parent.ledger(), attempt, &core, &authority, None, policy()).is_err()
    );
    crate::blocks::enroll_one_use(&mut journal, attempt, &core, &authority);
    assert_eq!(
        journal.ledger().account(A).unwrap(),
        Some(Account::with_balance(100))
    );
    assert_eq!(
        journal.effective_parent().account(A).unwrap(),
        Some(Account::with_balance(1200))
    );
    assert!(parent.ledger().account(A).unwrap().is_none());
}

#[test]
fn passkey_session_is_resolved_from_its_persisted_grant() {
    let mut ledger = funded();
    let mut owner = ledger.account(A).unwrap().unwrap();
    owner.session_key_next_id = 9;
    ledger.update_account(A, owner).unwrap();
    let mut grant = grant();
    *grant.key = key(fixture!("passkey"));
    grant.co_key = Some(Box::new(key(fixture!("a-key"))));
    grant.lane = 0;
    grant.expiry_height = 102;
    let mut add = TxCase::master(A, 0, AuthorityAction::AddSessionKey(Box::new(grant)));
    add.lane = 1;
    ledger = action(&ledger, 100, &add, 1).unwrap();
    let pair = proof(fixture!("session-proof"));
    let request = TransactionRequest {
        net: net(),
        core: fixture!("session-core"),
        sender_proof: &pair,
        payer_proof: None,

        base_rate: 1,
    };
    let (included, tx) = request.prepare_inclusion(&ledger, 101, policy()).unwrap();
    assert_eq!(tx.session_id(), Some(9));
    assert_eq!(included.account(A).unwrap().unwrap().lanes[..2], [1, 1]);
    assert!(request.prepare_inclusion(&ledger, 102, policy()).is_err());
    assert!(
        TransactionRequest {
            sender_proof: &proof(fixture!("session-hybrid-proof")),
            ..request
        }
        .prepare_inclusion(&ledger, 101, policy())
        .is_err()
    );
}

#[test]
fn first_use_is_retained_on_revert_and_close_sweeps_fee_return() {
    let mut ledger = Ledger::new();
    add(&mut ledger, A, 1_000_000, None);
    add(&mut ledger, C, 100, Some(single(fixture!("c-key"))));
    let parent = snapshot(ledger, 143);
    let params = parameters(&[]);
    let mut journal = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    let mut failed = TxCase::session(0, 0);
    failed.signer = Signer::Master;
    failed.lane = 0;
    failed.initial = Some(single(fixture!("a-key")));
    let failed = failed.signed(1, None);
    journal.include_transaction(&failed.request()).unwrap();
    assert!(
        journal
            .apply_transaction_effects(100_000, |_, _, _| Err(Error::InvalidValue("action failed")))
            .is_err()
    );
    journal.finish_work(100_000).unwrap();
    let installed = journal.ledger().account(A).unwrap().unwrap();
    assert_eq!(installed.auth, Some(single(fixture!("a-key"))));
    assert_eq!((installed.balance, installed.lanes[0]), (900_000, 1));
    let close = TxCase::master(A, 1, AuthorityAction::CloseAccount { to: C }).signed(1, None);
    journal.include_transaction(&close.request()).unwrap();
    journal.execute_authority_action(100_000).unwrap();
    assert!(journal.finish_work(99_999).is_err());
    journal.finish_work(100_000).unwrap();
    let closed = journal.ledger().account(A).unwrap().unwrap();
    assert_eq!(
        (closed.balance, closed.lanes[0], closed.auth),
        (0, 2, installed.auth)
    );
    assert_eq!(journal.ledger().spendable(C).unwrap(), 800_100);
    assert_eq!(
        parent.ledger().account(A).unwrap(),
        Some(Account::with_balance(1_000_000))
    );
}

#[test]
fn first_use_sponsor_funds_its_rule_and_fee_separately() {
    let rule = rule(fixture!("funded-recovery-rule"));
    let payer = h(HashContext::Account, &rule.encode_to_vec());
    let mut ledger = Ledger::new();
    add(&mut ledger, B, 100, None);
    add(&mut ledger, payer, 4_189_000 + 400_000 - 1, None);
    let mut case = TxCase::session(0, 0);
    case.sender = B;
    case.lane = 2;
    case.signer = Signer::Master;
    case.initial = Some(single(fixture!("b-key")));
    case.sponsor = Some(TxParticipant {
        account: payer,
        lane: 7,
        nonce: 0,
        initial: Some(rule.clone()),
    });
    let mut signed = case.signed(3, None);
    signed.payer_proof = Some(ml_threshold(SigningPurpose::TxSponsor, &signed.core));
    assert!(
        signed
            .request()
            .prepare_inclusion(&ledger, 144, policy())
            .is_err()
    );
    ledger
        .update_account(payer, Account::with_balance(4_189_000 + 400_000))
        .unwrap();
    let parent = snapshot(ledger, 143);
    let params = parameters(&[]);
    let mut journal = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    journal.include_transaction(&signed.request()).unwrap();
    journal.finish_work(390_000).unwrap(); // included action reverted
    let sponsor = journal.ledger().account(payer).unwrap().unwrap();
    assert_eq!(sponsor.auth, Some(rule));
    assert_eq!(
        (sponsor.balance, sponsor.auth_deposit, sponsor.lanes[7]),
        (10_000, 4_189_000, 1)
    );
    let sender = journal.ledger().account(B).unwrap().unwrap();
    assert_eq!(sender.auth, Some(single(fixture!("b-key"))));
    assert_eq!(
        (sender.balance, sender.auth_deposit, sender.lanes[2]),
        (100, 0, 1)
    );
}

#[test]
fn cancelling_pending_recovery_prefunds_rotation_on_the_action_copy() {
    let mut ledger = funded();
    let recovery = rule(fixture!("recovery-rule"));
    let owner = *fixture!("recovery-account");
    add(&mut ledger, owner, 2_994_000, Some(recovery));
    let parent = snapshot(ledger, 143);
    let params = parameters(&[]);
    let mut journal = parent
        .begin_height(&params, block(parent.height() + 1))
        .unwrap();
    let mut start = TxCase::master(
        owner,
        0,
        AuthorityAction::StartRecovery(single(fixture!("c-key"))),
    );
    start.signer = Signer::Recovery;
    journal
        .include_transaction(&start.signed(3, None).request())
        .unwrap();
    journal.execute_authority_action(100_000).unwrap();
    journal.finish_work(100_000).unwrap();
    let pending = journal.ledger().account(owner).unwrap().unwrap();
    assert_eq!(
        (
            pending.balance,
            pending.auth_deposit,
            pending.pending_deposit
        ),
        (900_000, 1_991_000, 1_994_000)
    );
    let rotation = TxCase::master(
        owner,
        1,
        AuthorityAction::SetAuth(rule(fixture!("funded-recovery-rule"))),
    )
    .signed(1, None);
    journal.include_transaction(&rotation.request()).unwrap();
    // The increase is 2,198,000, so the 500,000 post-fee-reserve balance
    // must use the exact prior cancellation refund to finance rotation.
    journal.execute_authority_action(200_000).unwrap();
    journal.finish_work(200_000).unwrap();
    let rotated = journal.ledger().account(owner).unwrap().unwrap();
    assert_eq!(
        (
            rotated.balance,
            rotated.auth_deposit,
            rotated.auth_epoch,
            rotated.pending_deposit
        ),
        (496_000, 4_189_000, 1, 0)
    );
    assert!(rotated.pending_recovery.is_none());
}
