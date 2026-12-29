//! The author pledge authority of Commitment 8 under the safety profile.

use nacre_codec::{Encode, Error, Hash, h_fixture_unchecked};
use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose};
use nacre_ledger::{
    Account, AccountSigningContext, AuthRule, AuthorityContent, AuthorityPolicy, Ledger, LedgerKey,
    LedgerLeaf, Proof, Signer, TrainingAttempt, training_delegation_core,
    verify_pledged_commitment, verify_reveal,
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

/// Only the author's own Master rule can pledge. A session, a training
/// delegate, a fee sponsor or the commit-sign authority itself cannot.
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
    assert_eq!(verify(&session).unwrap_err(), refused);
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
