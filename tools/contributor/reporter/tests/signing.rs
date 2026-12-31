//! The Master signer signs only its own sole, self-paid 58 at c and the
//! matching 59 inside c+1..=c+32, and refuses every other use.

mod common;

use common::*;
use nacre_codec::{BoundedBytes, Encode, Reader};
use nacre_ledger::{
    SignedTx,
    evidence::{SafetyAction, SafetyCommit, SafetyOpen},
};
use nacre_reporter::{
    Error,
    signer::{Expect, tx_id},
};

const C: u64 = 50;

fn commit_action() -> Vec<u8> {
    SafetyAction::Commit(Box::new(SafetyCommit {
        target: target([0x03; 32]),
        landing: BoundedBytes::new(b"landing witness".to_vec()).unwrap(),
        hidden: proof([0x03; 32]).seal(signer(1_000).account(), [0x77; 32]),
    }))
    .encode_to_vec()
}

fn open_action(reservation: [u8; 32]) -> Vec<u8> {
    SafetyAction::Open(Box::new(SafetyOpen {
        reservation,
        salt: [0x77; 32],
        proof: proof([0x03; 32]),
    }))
    .encode_to_vec()
}

fn transfer_action() -> Vec<u8> {
    let mut action = vec![0];
    [0x99u8; 32].encode(&mut action);
    [0u8; 32].encode(&mut action);
    10u128.encode(&mut action);
    action
}

fn refused(result: Result<Vec<u8>, Error>) -> &'static str {
    match result {
        Err(Error::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn signs_the_commit_at_c_and_the_open_inside_its_window() {
    let signer = signer(1_000);
    let terms = fee_terms();
    let commit = signer.core(0, C, true, terms.commit_units, &commit_action());
    let commit_id = tx_id(&commit);
    let signed = signer
        .sign_safety(&commit, Expect::Commit { c: C, nonce: 0 })
        .unwrap();
    let tx = SignedTx::read(&mut Reader::new(&signed), policy()).unwrap();
    assert_eq!(tx.identity(), (commit_id, signer.account()));
    assert_eq!(tx.tags(), [58]);
    assert_eq!(tx.framed_domain().unwrap(), (NETWORK, FORK));

    for valid_until in [C + 1, C + 2, C + 32] {
        let open = signer.core(
            1,
            valid_until,
            false,
            terms.open_units,
            &open_action(commit_id),
        );
        let signed = signer
            .sign_safety(
                &open,
                Expect::Open {
                    c: C,
                    nonce: 1,
                    reservation: commit_id,
                },
            )
            .unwrap();
        let tx = SignedTx::read(&mut Reader::new(&signed), policy()).unwrap();
        assert_eq!(tx.tags(), [59]);
        assert_eq!(tx.identity().0, tx_id(&open));
    }
}

#[test]
fn deadlines_c_c_plus_33_and_expiry_are_refused() {
    let signer = signer(1_000);
    let terms = fee_terms();
    let commit =
        |valid_until| signer.core(0, valid_until, false, terms.commit_units, &commit_action());
    for valid_until in [C - 1, C + 1] {
        let why =
            refused(signer.sign_safety(&commit(valid_until), Expect::Commit { c: C, nonce: 0 }));
        assert_eq!(why, "commit deadline");
    }
    let reservation = tx_id(&commit(C));
    let open = |valid_until| {
        signer.core(
            1,
            valid_until,
            false,
            terms.open_units,
            &open_action(reservation),
        )
    };
    let expect = Expect::Open {
        c: C,
        nonce: 1,
        reservation,
    };
    for valid_until in [C - 1, C, C + 33, C + 100] {
        assert_eq!(
            refused(signer.sign_safety(&open(valid_until), expect)),
            "open deadline"
        );
    }
    // The authority expiry bounds both actions.
    let short = common::signer(C + 10);
    let open = short.core(
        1,
        C + 11,
        false,
        terms.open_units,
        &open_action(reservation),
    );
    assert_eq!(refused(short.sign_safety(&open, expect)), "open deadline");
    let open = short.core(
        1,
        C + 10,
        false,
        terms.open_units,
        &open_action(reservation),
    );
    short.sign_safety(&open, expect).unwrap();
    let late = common::signer(C - 1);
    let commit = late.core(0, C, false, terms.commit_units, &commit_action());
    assert_eq!(
        refused(late.sign_safety(&commit, Expect::Commit { c: C, nonce: 0 })),
        "commit deadline"
    );
}

#[test]
fn every_other_use_is_refused() {
    let signer = signer(1_000);
    let account = signer.account();
    let terms = fee_terms();
    let commit = Expect::Commit { c: C, nonce: 0 };
    let raw = |actions| Raw::new(account, terms.commit_units, C, actions);

    // The canonical sole 58 built by hand is accepted.
    signer
        .sign_safety(&raw(vec![commit_action()]).core(), commit)
        .unwrap();

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "transfer",
            raw(vec![transfer_action()]).core(),
            "transfer or authority action",
        ),
        (
            "batch of 58 and transfer",
            raw(vec![commit_action(), transfer_action()]).core(),
            "",
        ),
        (
            "batch of two 58",
            raw(vec![commit_action(), commit_action()]).core(),
            "",
        ),
        (
            "59 when 58 is expected",
            raw(vec![open_action([1; 32])]).core(),
            "",
        ),
        ("no action", raw(vec![]).core(), ""),
        (
            "another account",
            {
                let mut other = raw(vec![commit_action()]);
                other.account = [0x99; 32];
                other.core()
            },
            "another sender",
        ),
        (
            "another lane",
            {
                let mut other = raw(vec![commit_action()]);
                other.lane = LANE + 1;
                other.core()
            },
            "lane",
        ),
        (
            "another network",
            {
                let mut other = raw(vec![commit_action()]);
                other.net = (NETWORK + 1, FORK);
                other.core()
            },
            "network or fork",
        ),
        (
            "session signer",
            {
                let mut other = raw(vec![commit_action()]);
                other.signer = {
                    let mut signer = vec![1];
                    0u32.encode(&mut signer);
                    signer
                };
                other.core()
            },
            "",
        ),
        (
            "sponsorship",
            {
                let mut other = raw(vec![commit_action()]);
                other.sponsor = Some(([0x98; 32], 0, 0));
                other.core()
            },
            "",
        ),
        (
            "changed fee terms",
            {
                let mut other = raw(vec![commit_action()]);
                other.max_base_fee += 1;
                other.core()
            },
            "fee terms",
        ),
        (
            "changed tip",
            {
                let mut other = raw(vec![commit_action()]);
                other.tip += 1;
                other.core()
            },
            "fee terms",
        ),
        (
            "another nonce",
            {
                let mut other = raw(vec![commit_action()]);
                other.nonce = 7;
                other.core()
            },
            "nonce",
        ),
        (
            "trailing byte",
            {
                let mut core = raw(vec![commit_action()]).core();
                core.push(0);
                core
            },
            "not a canonical transaction",
        ),
        (
            "arbitrary message",
            b"sign this generic message".to_vec(),
            "not a canonical transaction",
        ),
        ("empty input", Vec::new(), "not a canonical transaction"),
    ];
    for (name, core, why) in cases {
        let refusal = refused(signer.sign_safety(&core, commit));
        if !why.is_empty() {
            assert_eq!(refusal, why, "{name}");
        }
    }

    // A 59 naming another reservation, or with another nonce.
    let reservation = tx_id(&signer.core(0, C, false, terms.commit_units, &commit_action()));
    let open = signer.core(1, C + 1, false, terms.open_units, &open_action([0x42; 32]));
    let expect = Expect::Open {
        c: C,
        nonce: 1,
        reservation,
    };
    assert_eq!(
        refused(signer.sign_safety(&open, expect)),
        "another reservation"
    );
    let open = signer.core(2, C + 1, false, terms.open_units, &open_action(reservation));
    assert_eq!(refused(signer.sign_safety(&open, expect)), "nonce");
}

#[test]
fn the_key_never_leaves_the_signer() {
    let signer = signer(1_000);
    let text = format!("{signer:?}");
    assert!(text.contains("[REDACTED]"));
    assert!(!text.contains(&nacre_reporter::hex(&SEEDS[..32])));
}

#[test]
fn the_signature_verifies_under_the_revealed_rule() {
    use nacre_codec::Decode;
    use nacre_crypto::SigningPurpose;
    use nacre_ledger::{AccountSigningContext, AuthRule, Proof};

    let signer = signer(1_000);
    let terms = fee_terms();
    let core = signer.core(0, C, true, terms.commit_units, &commit_action());
    let signed = signer
        .sign_safety(&core, Expect::Commit { c: C, nonce: 0 })
        .unwrap();
    // SignedTx = version, core, sender proof, absent payer proof.
    assert_eq!(&signed[2..2 + core.len()], core.as_slice());
    let mut reader = Reader::new(&signed[2 + core.len()..]);
    let proof = Proof::decode(&mut reader).unwrap();
    assert_eq!(reader.remaining_bytes(), [0]);

    let tx = nacre_ledger::UnsignedTx::read(&core, policy()).unwrap();
    let rule: &AuthRule = tx.sender().participant.initial.as_ref().unwrap();
    assert_eq!(nacre_reporter::signer::account_of(rule), signer.account());
    let AuthRule::Single(key) = rule else {
        panic!("single-key Master rule")
    };
    let [witness] = proof.as_slice() else {
        panic!("one witness")
    };
    let context = AccountSigningContext::from_transaction_core(
        nacre_crypto::Net::new(NETWORK, FORK).unwrap(),
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        signer.account(),
        &core,
        policy(),
    )
    .unwrap();
    key.verify(context.message(), witness).unwrap();
    // The same proof does not cover another core.
    let other = signer.core(0, C, true, terms.commit_units + 1, &commit_action());
    let context = AccountSigningContext::from_transaction_core(
        nacre_crypto::Net::new(NETWORK, FORK).unwrap(),
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        signer.account(),
        &other,
        policy(),
    )
    .unwrap();
    assert!(key.verify(context.message(), witness).is_err());
}
