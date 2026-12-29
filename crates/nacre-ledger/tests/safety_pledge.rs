//! The author pledge authority of Commitment 8 under the safety profile.

use nacre_codec::{Encode, Error, Hash, List, SortedSet, h_fixture_unchecked};
use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose};
use nacre_ledger::{
    Account, AccountSigningContext, AssetLimit, AuthRule, AuthorityContent, AuthorityPolicy,
    Ledger, LedgerKey, LedgerLeaf, Proof, Ring, SessionEntry, SessionGrant, Signer,
    TRAINING_PLEDGE, TrainingAttempt, training_delegation_core, verify_pledged_commitment,
    verify_reveal,
};
use nacre_rules::{
    PledgedCore, pledged_reveal_wire,
    trials::{RevealCore, TrainingContext, TrainingVersion},
};

const PLEDGE: u128 = 4_000_000;
const FEE: u128 = 1_100;

fn policy() -> AuthorityPolicy {
    AuthorityPolicy {
        training_version: TrainingVersion::Active,
        safety: true,
        ..AuthorityPolicy::default()
    }
}

fn net() -> Net {
    Net::new(3, 0).unwrap()
}

fn attempt() -> (TrainingAttempt, TrainingContext) {
    (
        TrainingAttempt {
            net: net(),
            anchor: [7; 32],
            start: 183,
            trial: 0,
        },
        TrainingContext {
            net: (3, 0),
            anchor: [7; 32],
            start: 183,
            trial: 0,
        },
    )
}

fn rule(key: &HybridSecretKey) -> AuthRule {
    AuthRule::Single(Box::new(key.public_key().unwrap()))
}

fn account(rule: &AuthRule) -> Hash {
    h_fixture_unchecked("account", &rule.encode_to_vec())
}

fn install(ledger: &mut Ledger, id: Hash, balance: u128, auth: Option<AuthRule>) {
    let mut account = Account::with_balance(balance);
    account.auth = auth;
    ledger
        .insert(
            LedgerKey::Account(id),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
}

fn message(purpose: SigningPurpose, core: &[u8]) -> SigningMessage {
    SigningMessage::from_core_version(net(), purpose, 8, core).unwrap()
}

fn signed(
    key: &HybridSecretKey,
    purpose: SigningPurpose,
    core: &[u8],
    signer: Signer,
    initial: Option<AuthRule>,
) -> AuthorityContent {
    AuthorityContent {
        signer,
        initial,
        proof: Proof::new(vec![key.sign(&message(purpose, core)).unwrap()]).unwrap(),
    }
}

fn core<'a>(author: Hash, payer: Hash, fee: u128, declaration: &'a [u8]) -> PledgedCore<'a> {
    PledgedCore {
        context: attempt().1,
        rules: [4; 32],
        pool: [5; 32],
        author,
        payer,
        hidden: [6; 32],
        bounty: None,
        expected: None,
        declaration,
        fee,
        deposit: PLEDGE,
        repair_only: false,
        stamp: 0,
    }
}

/// Without a session holding the training pledge permission only the
/// author's own Master rule can pledge. A session the account never
/// granted, a training delegate, a fee sponsor or the commit-sign authority
/// itself cannot.
#[test]
fn delegate_cannot_pledge() {
    let policy = policy();
    let (attempt, _) = attempt();
    let author_key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let payer_key = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let author_rule = rule(&author_key);
    let payer_rule = rule(&payer_key);
    let a = account(&author_rule);
    let b = account(&payer_rule);
    let mut ledger = Ledger::new();
    install(&mut ledger, a, PLEDGE, Some(author_rule));
    install(&mut ledger, b, FEE, Some(payer_rule));

    let declaration = [2, 0, 9, 9];
    let l = declaration.len();
    let terms = core(a, b, FEE, &declaration);
    let wire = terms.wire();
    assert_eq!(wire.len(), 261 + l);
    let master = |key, purpose| signed(key, purpose, &wire, Signer::Master, None);
    let author_auth = master(&author_key, SigningPurpose::CommitSign);
    let sponsor = master(&payer_key, SigningPurpose::CommitPay);
    let risk = master(&author_key, SigningPurpose::SafetyPledge);
    let verify = |risk: &AuthorityContent| {
        verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            Some(&sponsor),
            risk,
            policy,
        )
    };

    let commit = verify(&risk).unwrap();
    assert_eq!(commit.deposit(), Some(PLEDGE));
    assert_eq!(commit.repair_only(), Some(false));
    assert_eq!((commit.author(), commit.payer(), commit.fee()), (a, b, FEE));
    // Single Master authorities are 3381 bytes each, counted independently.
    let one = author_auth.to_nbe(policy.caps).unwrap().len();
    assert_eq!(one, 3381);
    assert_eq!(
        wire.len() + one + 1 + risk.to_nbe(policy.caps).unwrap().len(),
        7024 + l
    );
    assert_eq!(sponsor.to_nbe(policy.caps).unwrap().len(), 3381);

    let refused = Error::InvalidValue("Master authority role");
    let session = signed(
        &author_key,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Session { key_id: 0 },
        None,
    );
    assert_eq!(
        verify(&session).unwrap_err(),
        Error::InvalidValue("missing session grant")
    );
    let delegate = Key::new(payer_key.public_key().unwrap(), policy.caps.key_bytes).unwrap();
    let grant = Sig::new(
        author_key
            .sign(&message(SigningPurpose::SafetyPledge, &wire))
            .unwrap(),
        policy.caps.sig_bytes,
    )
    .unwrap();
    let delegated = signed(
        &payer_key,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::TrainingDelegate {
            delegate: Box::new(delegate),
            grant: Box::new(grant),
        },
        None,
    );
    assert_eq!(verify(&delegated).unwrap_err(), refused);
    let recovery = signed(
        &author_key,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Recovery,
        None,
    );
    assert!(verify(&recovery).is_err());
    // The fee sponsor's Master key cannot pledge for the author.
    assert!(verify(&master(&payer_key, SigningPurpose::SafetyPledge)).is_err());
    // Neither the commit-sign nor the commit-pay signature doubles as the pledge.
    assert!(verify(&author_auth).is_err());
    assert!(verify(&master(&author_key, SigningPurpose::CommitPay)).is_err());

    // A changed repair bit with the old proofs is a semantic miss.
    let changed = PledgedCore {
        repair_only: true,
        ..terms
    }
    .wire();
    assert!(
        verify_pledged_commitment(
            &ledger,
            attempt,
            &changed,
            &author_auth,
            Some(&sponsor),
            &risk,
            policy
        )
        .is_err()
    );
}

/// A delegated work-only attempt needs the matching author initial rule and
/// grant, plus the explicit Master pledge by the initial primary. The grant
/// signs the version 8 delegation tuple; one over the version 7 tuple of the
/// same trial is refused at commitment and opening.
#[test]
fn delegated_work_only_attempt_still_needs_master_pledge() {
    let policy = policy();
    let (attempt, context) = attempt();
    let primary = HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
    let delegate = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
    let initial = rule(&primary);
    let author = account(&initial);
    let mut ledger = Ledger::new();
    install(&mut ledger, author, PLEDGE, None);

    let declaration = [2, 0];
    let wire = core(author, author, 0, &declaration).wire();
    let key = Key::new(delegate.public_key().unwrap(), policy.caps.key_bytes).unwrap();
    let grant =
        AccountSigningContext::from_training_delegation(attempt, author, &key, policy).unwrap();
    // The 09 tuple under 8:u16: Net, anchor, start, trial, author, Key.
    let mut grant_core = Vec::new();
    8u16.encode(&mut grant_core);
    let mut active_core = Vec::new();
    nacre_rules::trials::encode_context(context, TrainingVersion::Active, &mut active_core);
    author.encode(&mut active_core);
    active_core.extend_from_slice(&key.to_nbe(policy.caps.key_bytes).unwrap());
    grant_core.extend_from_slice(&active_core[2..]);
    assert_eq!(
        training_delegation_core(8, attempt, author, &key, policy.caps).unwrap(),
        grant_core
    );
    assert_eq!(
        grant.message(),
        &message(SigningPurpose::TrainingDelegate, &grant_core)
    );
    let with_grant = |message: &SigningMessage| Signer::TrainingDelegate {
        delegate: Box::new(key.clone()),
        grant: Box::new(Sig::new(primary.sign(message).unwrap(), policy.caps.sig_bytes).unwrap()),
    };
    let signer = with_grant(grant.message());
    let active_signer = with_grant(
        &SigningMessage::from_core_version(
            net(),
            SigningPurpose::TrainingDelegate,
            7,
            &active_core,
        )
        .unwrap(),
    );
    let author_auth = signed(
        &delegate,
        SigningPurpose::CommitSign,
        &wire,
        signer.clone(),
        Some(initial.clone()),
    );
    let risk = signed(
        &primary,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        Some(initial.clone()),
    );
    let commit =
        verify_pledged_commitment(&ledger, attempt, &wire, &author_auth, None, &risk, policy)
            .unwrap();
    assert_eq!((commit.fee(), commit.deposit()), (0, Some(PLEDGE)));
    // The version 7 grant of the same trial is refused on this network.
    let active_auth = signed(
        &delegate,
        SigningPurpose::CommitSign,
        &wire,
        active_signer.clone(),
        Some(initial.clone()),
    );
    assert!(
        verify_pledged_commitment(&ledger, attempt, &wire, &active_auth, None, &risk, policy)
            .is_err()
    );

    // The delegate key cannot sign the pledge, even as a Master selector.
    let by_delegate = signed(
        &delegate,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        Some(initial.clone()),
    );
    assert!(
        verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            None,
            &by_delegate,
            policy
        )
        .is_err()
    );
    // The pledge must use the same initial rule as the attempt.
    let other = rule(&delegate);
    let mismatched = signed(
        &primary,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        Some(other),
    );
    assert!(
        verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            None,
            &mismatched,
            policy
        )
        .is_err()
    );
    // One unit short of the principal skips, even with zero fee.
    let mut short = Ledger::new();
    install(&mut short, author, PLEDGE - 1, None);
    assert_eq!(
        verify_pledged_commitment(&short, attempt, &wire, &author_auth, None, &risk, policy)
            .unwrap_err(),
        Error::InvalidValue("commitment spendable funds")
    );

    // The Reveal 8 opening rechecks the pledge without a second debit.
    let open = pledged_reveal_wire(RevealCore {
        context,
        commit: commit.id(),
        author,
        draw: [9; 32],
        salt: [10; 32],
        payload: [11; 32],
        length: 76,
        signals: 1,
    });
    assert_eq!((open.len(), open[..2].to_vec()), (230, vec![8, 0]));
    let active_reveal = signed(
        &delegate,
        SigningPurpose::RevealSign,
        &open,
        active_signer,
        Some(initial.clone()),
    );
    assert!(verify_reveal(&ledger, 200, &commit, &open, &active_reveal, policy).is_err());
    let reveal = signed(
        &delegate,
        SigningPurpose::RevealSign,
        &open,
        signer,
        Some(initial),
    );
    verify_reveal(&ledger, 200, &commit, &open, &reveal, policy).unwrap();
    // After the principal moved to the pledge the opening still verifies.
    verify_reveal(&Ledger::new(), 200, &commit, &open, &reveal, policy).unwrap();
}

/// The author funds the principal, a distinct payer only the fee.
#[test]
fn payer_cannot_fund_the_principal() {
    let policy = policy();
    let (attempt, _) = attempt();
    let author_key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let payer_key = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let a = account(&rule(&author_key));
    let b = account(&rule(&payer_key));
    let declaration = [2, 0];
    let wire = core(a, b, FEE, &declaration).wire();
    let master = |key, purpose| signed(key, purpose, &wire, Signer::Master, None);
    let author_auth = master(&author_key, SigningPurpose::CommitSign);
    let sponsor = master(&payer_key, SigningPurpose::CommitPay);
    let risk = master(&author_key, SigningPurpose::SafetyPledge);
    for (author_balance, payer_balance, ok) in [
        (PLEDGE, FEE, true),
        (PLEDGE - 1, u128::MAX / 4, false),
        (PLEDGE + FEE, FEE - 1, false),
    ] {
        let mut ledger = Ledger::new();
        install(&mut ledger, a, author_balance, Some(rule(&author_key)));
        install(&mut ledger, b, payer_balance, Some(rule(&payer_key)));
        let result = verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            Some(&sponsor),
            &risk,
            policy,
        );
        assert_eq!(result.is_ok(), ok, "{author_balance} {payer_balance}");
        if let Ok(commit) = result {
            let mut budget = ledger.clone();
            commit.reserve_fee(&mut budget, policy).unwrap();
            assert_eq!(budget.spendable(a).unwrap(), 0);
            assert_eq!(budget.spendable(b).unwrap(), 0);
        }
    }
    // Without the safety profile Commitment 8 does not verify.
    let mut ledger = Ledger::new();
    install(&mut ledger, a, PLEDGE, Some(rule(&author_key)));
    install(&mut ledger, b, FEE, Some(rule(&payer_key)));
    let legacy = AuthorityPolicy {
        safety: false,
        ..policy
    };
    assert!(
        verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            Some(&sponsor),
            &risk,
            legacy
        )
        .is_err()
    );
}

/// The automation authority: one session key holding the training pledge,
/// commitment and reveal permissions.
const AUTOMATION: u64 = (1 << TRAINING_PLEDGE) | (1 << 48) | (1 << 49);

fn session_grant(key: &HybridSecretKey, actions: u64, expiry: u64, limit: u128) -> SessionGrant {
    SessionGrant {
        key: Box::new(key.public_key().unwrap()),
        co_key: None,
        expiry_height: expiry,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit,
        }])
        .unwrap(),
        recipients: None,
        actions,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }
}

/// Install `author` under its Master `rule` at authority `epoch`, with
/// `grant` as session key 0 of epoch 0 when given. Without a grant the key
/// ID stays issued, as after its revocation.
fn install_with_session(
    ledger: &mut Ledger,
    author: Hash,
    rule: &AuthRule,
    balance: u128,
    epoch: u64,
    grant: Option<SessionGrant>,
) {
    let mut body = Account::with_balance(balance);
    body.auth = Some(rule.clone());
    body.auth_epoch = epoch;
    body.session_key_next_id = 1;
    body.session_count = u8::from(grant.is_some());
    ledger
        .insert(
            LedgerKey::Account(author),
            LedgerLeaf::Account(Box::new(body)),
        )
        .unwrap();
    if let Some(grant) = grant {
        let mut entry = SessionEntry {
            depositor: author,
            rate: 1,
            deposit: 0,
            epoch: 0,
            grant,
            spent: List::new(vec![Ring::default()]).unwrap(),
        };
        entry.deposit = entry.required_deposit().unwrap();
        ledger.fixture_write_session(author, 0, entry).unwrap();
    }
}

fn session_remaining(ledger: &Ledger, author: Hash, height: u64) -> u128 {
    ledger
        .session(author, 0)
        .unwrap()
        .unwrap()
        .remaining(height, [0; 32])
        .unwrap()
}

/// After the one Master grant, the automation session signs the
/// commitment, the pledge and the opening. The pledge stays the author's
/// own principal, and a session pledge posts it with the self-paid fee as a
/// gross debit on that session's ring. A Master pledge still works and
/// never enters a ring.
#[test]
fn automation_session_fills_the_pledge_commitment_and_opening() {
    let policy = policy();
    let (attempt, context) = attempt();
    let main = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let automation = HybridSecretKey::from_seeds(&[21; 32], &[22; 32]).unwrap();
    let main_rule = rule(&main);
    let author = account(&main_rule);
    let limit = 3 * PLEDGE;
    let mut ledger = Ledger::new();
    install_with_session(
        &mut ledger,
        author,
        &main_rule,
        PLEDGE + FEE,
        0,
        Some(session_grant(&automation, AUTOMATION, 1000, limit)),
    );
    let declaration = [2, 0];
    let wire = core(author, author, FEE, &declaration).wire();
    let session = Signer::Session { key_id: 0 };
    let author_auth = signed(
        &automation,
        SigningPurpose::CommitSign,
        &wire,
        session.clone(),
        None,
    );
    let risk = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &wire,
        session.clone(),
        None,
    );
    let commit =
        verify_pledged_commitment(&ledger, attempt, &wire, &author_auth, None, &risk, policy)
            .unwrap();
    assert_eq!(
        (
            commit.author(),
            commit.payer(),
            commit.fee(),
            commit.deposit()
        ),
        (author, author, FEE, Some(PLEDGE))
    );
    let mut budget = ledger.clone();
    commit.reserve_fee(&mut budget, policy).unwrap();
    assert_eq!(budget.spendable(author).unwrap(), 0);
    assert_eq!(
        session_remaining(&budget, author, attempt.start),
        limit - PLEDGE - FEE
    );

    // The same session opens the edit under reveal-sign at the landing
    // recheck, without a second debit.
    let open = pledged_reveal_wire(RevealCore {
        context,
        commit: commit.id(),
        author,
        draw: [9; 32],
        salt: [10; 32],
        payload: [11; 32],
        length: 76,
        signals: 0,
    });
    let reveal = signed(
        &automation,
        SigningPurpose::RevealSign,
        &open,
        session.clone(),
        None,
    );
    verify_reveal(&budget, 200, &commit, &open, &reveal, policy).unwrap();
    // The pledge signature does not double as the opening, nor the reverse.
    let as_pledge = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &open,
        session.clone(),
        None,
    );
    assert!(verify_reveal(&budget, 200, &commit, &open, &as_pledge, policy).is_err());
    assert!(
        verify_pledged_commitment(
            &ledger,
            attempt,
            &wire,
            &author_auth,
            None,
            &author_auth,
            policy
        )
        .is_err()
    );

    // The main key still pledges, next to a session commitment or alone.
    let master_risk = signed(
        &main,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        None,
    );
    let mixed = verify_pledged_commitment(
        &ledger,
        attempt,
        &wire,
        &author_auth,
        None,
        &master_risk,
        policy,
    )
    .unwrap();
    let mut budget = ledger.clone();
    mixed.reserve_fee(&mut budget, policy).unwrap();
    assert_eq!(
        session_remaining(&budget, author, attempt.start),
        limit - FEE
    );
    let master_auth = signed(
        &main,
        SigningPurpose::CommitSign,
        &wire,
        Signer::Master,
        None,
    );
    let manual = verify_pledged_commitment(
        &ledger,
        attempt,
        &wire,
        &master_auth,
        None,
        &master_risk,
        policy,
    )
    .unwrap();
    let mut budget = ledger.clone();
    manual.reserve_fee(&mut budget, policy).unwrap();
    assert_eq!(budget.spendable(author).unwrap(), 0);
    assert_eq!(session_remaining(&budget, author, attempt.start), limit);
    // A session pledge next to a Master commitment posts the principal only.
    let pledged_only =
        verify_pledged_commitment(&ledger, attempt, &wire, &master_auth, None, &risk, policy)
            .unwrap();
    let mut budget = ledger.clone();
    pledged_only.reserve_fee(&mut budget, policy).unwrap();
    assert_eq!(
        session_remaining(&budget, author, attempt.start),
        limit - PLEDGE
    );
}

/// The main key ends the automation authority at any time: a revoked
/// session, one past its expiry or one of an earlier authority epoch can
/// neither pledge nor open an edit it pledged.
#[test]
fn revoked_expired_or_stale_automation_session_is_refused() {
    let policy = policy();
    let (attempt, context) = attempt();
    let main = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let automation = HybridSecretKey::from_seeds(&[21; 32], &[22; 32]).unwrap();
    let main_rule = rule(&main);
    let author = account(&main_rule);
    let declaration = [2, 0];
    let wire = core(author, author, FEE, &declaration).wire();
    let session = Signer::Session { key_id: 0 };
    let sign = |purpose, bytes: &[u8]| signed(&automation, purpose, bytes, session.clone(), None);
    let author_auth = sign(SigningPurpose::CommitSign, &wire);
    let risk = sign(SigningPurpose::SafetyPledge, &wire);
    // A Master commitment isolates the pledge slot.
    let master_auth = signed(
        &main,
        SigningPurpose::CommitSign,
        &wire,
        Signer::Master,
        None,
    );
    let ledger_with = |epoch: u64, expiry: Option<u64>| {
        let mut ledger = Ledger::new();
        install_with_session(
            &mut ledger,
            author,
            &main_rule,
            PLEDGE + FEE,
            epoch,
            expiry.map(|expiry| session_grant(&automation, AUTOMATION, expiry, 3 * PLEDGE)),
        );
        ledger
    };
    let verify = |ledger: &Ledger, authority: &AuthorityContent| {
        verify_pledged_commitment(ledger, attempt, &wire, authority, None, &risk, policy)
    };

    let live = ledger_with(0, Some(190));
    let commit = verify(&live, &author_auth).unwrap();
    let revoked = ledger_with(0, None);
    let expired = ledger_with(0, Some(attempt.start));
    let rotated = ledger_with(1, Some(190));
    for authority in [&author_auth, &master_auth] {
        assert_eq!(
            verify(&revoked, authority).unwrap_err(),
            Error::InvalidValue("missing session grant")
        );
        assert_eq!(
            verify(&expired, authority).unwrap_err(),
            Error::InvalidValue("session expired")
        );
        assert_eq!(
            verify(&rotated, authority).unwrap_err(),
            Error::InvalidValue("stale session epoch")
        );
    }

    // The landing recheck refuses the opening once the pledge session ended,
    // even though the opening itself is signed by the main key.
    let opening = |commit: Hash| {
        pledged_reveal_wire(RevealCore {
            context,
            commit,
            author,
            draw: [9; 32],
            salt: [10; 32],
            payload: [11; 32],
            length: 76,
            signals: 0,
        })
    };
    let open = opening(commit.id());
    let reveal = sign(SigningPurpose::RevealSign, &open);
    verify_reveal(&live, 189, &commit, &open, &reveal, policy).unwrap();
    assert!(verify_reveal(&live, 190, &commit, &open, &reveal, policy).is_err());
    let pledged = verify(&live, &master_auth).unwrap();
    let open = opening(pledged.id());
    let main_reveal = signed(
        &main,
        SigningPurpose::RevealSign,
        &open,
        Signer::Master,
        None,
    );
    verify_reveal(&live, 189, &pledged, &open, &main_reveal, policy).unwrap();
    for ended in [&revoked, &rotated] {
        assert!(verify_reveal(ended, 189, &pledged, &open, &main_reveal, policy).is_err());
    }
    assert!(verify_reveal(&live, 190, &pledged, &open, &main_reveal, policy).is_err());
}

/// A session without the pledge permission, a session whose daily limit
/// cannot carry the pledge, an unissued key ID and a mismatched key or
/// selector still cannot pledge. The permission exists only under the
/// founding profile.
#[test]
fn other_keys_and_sessions_still_cannot_pledge() {
    let policy = policy();
    let (attempt, _) = attempt();
    let main = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let automation = HybridSecretKey::from_seeds(&[21; 32], &[22; 32]).unwrap();
    let main_rule = rule(&main);
    let author = account(&main_rule);
    let declaration = [2, 0];
    let wire = core(author, author, FEE, &declaration).wire();
    let session = Signer::Session { key_id: 0 };
    let session_auth = signed(
        &automation,
        SigningPurpose::CommitSign,
        &wire,
        session.clone(),
        None,
    );
    let master_auth = signed(
        &main,
        SigningPurpose::CommitSign,
        &wire,
        Signer::Master,
        None,
    );
    let risk = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &wire,
        session.clone(),
        None,
    );
    let ledger_for = |actions: u64, limit: u128| {
        let mut ledger = Ledger::new();
        install_with_session(
            &mut ledger,
            author,
            &main_rule,
            PLEDGE + FEE,
            0,
            Some(session_grant(&automation, actions, 1000, limit)),
        );
        ledger
    };
    let verify = |ledger: &Ledger, authority: &AuthorityContent, risk: &AuthorityContent| {
        verify_pledged_commitment(ledger, attempt, &wire, authority, None, risk, policy)
    };

    // Commitment and reveal permissions alone do not pledge.
    let plain = ledger_for((1 << 48) | (1 << 49), 3 * PLEDGE);
    assert_eq!(
        verify(&plain, &session_auth, &risk).unwrap_err(),
        Error::InvalidValue("session pledge permission")
    );
    let master_risk = signed(
        &main,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        None,
    );
    verify(&plain, &session_auth, &master_risk).unwrap();
    // The pledge alone does not sign the commitment.
    let pledge_only = ledger_for(1 << TRAINING_PLEDGE, 3 * PLEDGE);
    verify(&pledge_only, &master_auth, &risk).unwrap();
    assert!(verify(&pledge_only, &session_auth, &risk).is_err());

    // The person's daily limit bounds the pledge and the fee the same
    // session pays; nothing else bounds it.
    let exact = ledger_for(AUTOMATION, PLEDGE + FEE);
    verify(&exact, &session_auth, &risk).unwrap();
    let short = ledger_for(AUTOMATION, PLEDGE + FEE - 1);
    assert_eq!(
        verify(&short, &session_auth, &risk).unwrap_err(),
        Error::InvalidValue("session pledge allowance")
    );
    let pledge_limit = ledger_for(AUTOMATION, PLEDGE);
    verify(&pledge_limit, &master_auth, &risk).unwrap();
    let below = ledger_for(AUTOMATION, PLEDGE - 1);
    assert_eq!(
        verify(&below, &master_auth, &risk).unwrap_err(),
        Error::InvalidValue("session pledge allowance")
    );

    let live = ledger_for(AUTOMATION, 3 * PLEDGE);
    // The session key under a Master selector, the main key under the
    // session selector, and an unissued key ID.
    let as_master = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Master,
        None,
    );
    assert!(verify(&live, &master_auth, &as_master).is_err());
    let main_as_session = signed(
        &main,
        SigningPurpose::SafetyPledge,
        &wire,
        session.clone(),
        None,
    );
    assert!(verify(&live, &master_auth, &main_as_session).is_err());
    let unissued = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &wire,
        Signer::Session { key_id: 1 },
        None,
    );
    assert!(verify(&live, &master_auth, &unissued).is_err());
    // A session pledge carries no initial rule.
    let with_initial = signed(
        &automation,
        SigningPurpose::SafetyPledge,
        &wire,
        session,
        Some(main_rule.clone()),
    );
    assert!(verify(&live, &master_auth, &with_initial).is_err());
    verify(&live, &master_auth, &risk).unwrap();

    // Only the founding profile grants the pledge permission.
    let grant = session_grant(&automation, AUTOMATION, 1000, 3 * PLEDGE);
    grant.validate(100, policy).unwrap();
    let legacy = AuthorityPolicy {
        safety: false,
        ..policy
    };
    assert_eq!(
        grant.validate(100, legacy).unwrap_err(),
        Error::InvalidValue("session grant constraints")
    );
    session_grant(&automation, (1 << 48) | (1 << 49), 1000, 3 * PLEDGE)
        .validate(100, legacy)
        .unwrap();
    assert!(
        session_grant(&automation, AUTOMATION | (1 << 46), 1000, 3 * PLEDGE)
            .validate(100, policy)
            .is_err()
    );
}
