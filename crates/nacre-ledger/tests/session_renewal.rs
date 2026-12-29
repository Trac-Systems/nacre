//! Founding-profile session renewal of an account KEM announcement: an
//! eligible session of the same account at its current authority epoch
//! holding permission 45 signs the kem-announce core. Every other signer,
//! grant or profile is refused.

use nacre_codec::{Encode, Error, Hash, HashContext, List, SortedSet, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_ledger::{
    ANNOUNCE_RENEWAL, Account, AccountSigningContext, AssetLimit, AuthRule, AuthorityContent,
    AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, Proof, Ring, SessionEntry, SessionGrant,
    Signer,
};

const EPOCH: u64 = 7;
const HEIGHT: u64 = 500;

fn key(seed: u8) -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap()
}

fn net() -> Net {
    Net::new(1, 0).unwrap()
}

fn rule() -> AuthRule {
    AuthRule::Single(Box::new(key(1).public_key().unwrap()))
}

fn account() -> Hash {
    h(HashContext::Account, &rule().encode_to_vec())
}

fn founding() -> AuthorityPolicy {
    AuthorityPolicy {
        safety: true,
        ..AuthorityPolicy::default()
    }
}

fn grant(actions: u64, expiry: u64) -> SessionGrant {
    SessionGrant {
        key: Box::new(key(9).public_key().unwrap()),
        co_key: None,
        expiry_height: expiry,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 1000,
        }])
        .unwrap(),
        recipients: None,
        actions,
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    }
}

/// The account under its Master rule at EPOCH with session key 0 issued
/// at `session_epoch` under `grant`.
fn ledger(grant: SessionGrant, session_epoch: u64) -> Ledger {
    let mut ledger = Ledger::new();
    let mut body = Account::with_balance(1_000_000);
    body.auth = Some(rule());
    body.auth_epoch = EPOCH;
    body.session_key_next_id = 1;
    body.session_count = 1;
    ledger
        .insert(
            LedgerKey::Account(account()),
            LedgerLeaf::Account(Box::new(body)),
        )
        .unwrap();
    let mut entry = SessionEntry {
        depositor: account(),
        rate: 1,
        deposit: 0,
        epoch: session_epoch,
        grant,
        spent: List::new(vec![Ring::default()]).unwrap(),
    };
    entry.deposit = entry.required_deposit().unwrap();
    ledger.fixture_write_session(account(), 0, entry).unwrap();
    ledger
}

/// The kem-announce core: v, Net, account, epoch, kem and valid_until.
fn core(valid_until: u64) -> Vec<u8> {
    let mut core = 1u16.encode_to_vec();
    1u32.encode(&mut core);
    0u32.encode(&mut core);
    account().encode(&mut core);
    EPOCH.encode(&mut core);
    core.extend([7; 1216]);
    valid_until.encode(&mut core);
    core
}

fn signed(core: &[u8], signer: Signer, seed: u8) -> (AccountSigningContext, AuthorityContent) {
    let purpose = SigningPurpose::KemAnnounce;
    let context =
        AccountSigningContext::from_core(net(), purpose, purpose.signer_role(), account(), core)
            .unwrap();
    let proof = Proof::new(vec![key(seed).sign(context.message()).unwrap()]).unwrap();
    let authority = AuthorityContent {
        signer,
        initial: None,
        proof,
    };
    (context, authority)
}

fn session() -> Signer {
    Signer::Session { key_id: 0 }
}

#[test]
fn a_founding_session_with_the_bit_renews_the_announcement() {
    let ledger = ledger(grant(1 << ANNOUNCE_RENEWAL, HEIGHT + 10), EPOCH);
    let (context, authority) = signed(&core(HEIGHT + 1000), session(), 9);
    context
        .verify_session_renewal(&ledger, &authority, HEIGHT, founding())
        .unwrap();
    // The account Master keeps its own path, never this one.
    let (context, master) = signed(&core(HEIGHT + 1000), Signer::Master, 1);
    context
        .verify_master_authority(&ledger, &master, founding().caps)
        .unwrap();
    assert_eq!(
        context
            .verify_session_renewal(&ledger, &master, HEIGHT, founding())
            .unwrap_err(),
        Error::InvalidValue("session signer role or grant")
    );
    // A session can never pass as Master.
    let (context, authority) = signed(&core(HEIGHT + 1000), session(), 9);
    assert!(
        context
            .verify_master_authority(&ledger, &authority, founding().caps)
            .is_err()
    );
}

#[test]
fn renewal_needs_the_bit_a_live_session_and_the_founding_profile() {
    let renewal = 1 << ANNOUNCE_RENEWAL;
    let (context, authority) = signed(&core(HEIGHT + 1000), session(), 9);
    // Without the bit.
    let without = ledger(grant(1 << 0, HEIGHT + 10), EPOCH);
    assert_eq!(
        context
            .verify_session_renewal(&without, &authority, HEIGHT, founding())
            .unwrap_err(),
        Error::InvalidValue("session renewal permission")
    );
    // Expired at its exclusive expiry height.
    let expired = ledger(grant(renewal, HEIGHT), EPOCH);
    assert_eq!(
        context
            .verify_session_renewal(&expired, &authority, HEIGHT, founding())
            .unwrap_err(),
        Error::InvalidValue("session expired")
    );
    // Issued under an earlier authority epoch.
    let stale = ledger(grant(renewal, HEIGHT + 10), EPOCH - 1);
    assert_eq!(
        context
            .verify_session_renewal(&stale, &authority, HEIGHT, founding())
            .unwrap_err(),
        Error::InvalidValue("stale session epoch")
    );
    // Revoked: the entry is gone.
    let mut revoked = Ledger::new();
    let mut body = Account::with_balance(1_000_000);
    body.auth = Some(rule());
    body.auth_epoch = EPOCH;
    body.session_key_next_id = 1;
    revoked
        .insert(
            LedgerKey::Account(account()),
            LedgerLeaf::Account(Box::new(body)),
        )
        .unwrap();
    assert_eq!(
        context
            .verify_session_renewal(&revoked, &authority, HEIGHT, founding())
            .unwrap_err(),
        Error::InvalidValue("missing session grant")
    );
    // Any other profile refuses the renewal.
    let live = ledger(grant(renewal, HEIGHT + 10), EPOCH);
    assert_eq!(
        context
            .verify_session_renewal(&live, &authority, HEIGHT, AuthorityPolicy::default())
            .unwrap_err(),
        Error::InvalidValue("session renewal role")
    );
    // A signature by another key fails.
    let (context, forged) = signed(&core(HEIGHT + 1000), session(), 11);
    assert!(
        context
            .verify_session_renewal(&live, &forged, HEIGHT, founding())
            .is_err()
    );
}
