use SigningPurpose::*;
use nacre_crypto::{
    HybridSecretKey, HybridSlhSecretKey, Net, PublicKey, SignerRole, SigningMessage,
    SigningPurpose, Witness,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

fn message(network: u32, fork: u32, purpose: SigningPurpose) -> SigningMessage {
    SigningMessage::from_digest(Net::new(network, fork).unwrap(), purpose, &[0xa5; 32])
}

#[test]
fn signing_message_exact_bytes() {
    let m = message(0x0403_0201, 0x0807_0605, Tx);
    let mut expected = b"NACRE\x01\x01\x02\x03\x04\x05\x06\x07\x08\x02tx".to_vec();
    expected.extend_from_slice(&[0xa5; 32]);
    assert_eq!(m.as_bytes(), expected);
    assert_eq!(m.context(), b"nacre/v1/tx");
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    assert_eq!(
        m.webauthn_challenge(),
        URL_SAFE_NO_PAD.encode(blake3::derive_key("nacre/v1/webauthn-challenge", &expected))
    );
    for invalid in [
        "TX",
        "assemble",
        "block-sign",
        "micro-sign",
        "score-core",
        "\0",
        "tx\0",
        "unknown",
        "é",
        "",
        &"x".repeat(33),
        &"x".repeat(130),
        &"x".repeat(246),
    ] {
        assert!(SigningPurpose::try_from(invalid).is_err());
    }
    assert!(Net::new(0, 0).is_err());
}

#[test]
fn all_registered_domains_match_python() {
    // Python crypto.message and signing_input, spec 09 registry.
    let registry: Vec<_> = include_str!("../../../spec/09-crypto.md")
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` | `H(\""))
        .map(|(name, hash)| (name, hash.split_once('"').unwrap().0))
        .collect();
    // 09 §2 lists the safety profile registry: every purpose in ALL plus the pledge.
    let pledge = (SafetyPledge.as_str(), SafetyPledge.core_hash_tag());
    assert_eq!(
        registry
            .iter()
            .copied()
            .filter(|row| *row != pledge)
            .collect::<Vec<_>>(),
        SigningPurpose::ALL.map(|purpose| (purpose.as_str(), purpose.core_hash_tag()))
    );
    assert_eq!(registry.len(), SigningPurpose::SAFETY.len());
    assert!(registry.contains(&pledge));
    let net = Net::new(0x0403_0201, 0x0807_0605).unwrap();
    let domain = Net::new(1, 0).unwrap();
    // test_authority.py also exercises the raw hash with v1 || digest.
    // Only the checked core includes Net and the purpose-specific version.
    let mut synthetic = vec![1, 0];
    synthetic.extend_from_slice(&[0xa5; 32]);
    let mut core = vec![1, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    core.extend_from_slice(&[0xa5; 32]);
    let rows = include_str!("fixtures/signing-domains.txt");
    assert_eq!(rows.lines().count(), SigningPurpose::ALL.len());
    for (row, purpose) in rows.lines().zip(SigningPurpose::ALL) {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        let [
            name,
            expected_m,
            expected_ctx,
            expected_synthetic,
            expected_core,
        ] = fields.as_slice()
        else {
            panic!("invalid fixture row");
        };
        assert_eq!(SigningPurpose::try_from(*name).unwrap(), purpose);
        let m = SigningMessage::from_digest(net, purpose, &[0xa5; 32]);
        assert_eq!(m.as_bytes(), hex::decode(expected_m).unwrap());
        assert_eq!(m.context(), hex::decode(expected_ctx).unwrap());
        assert_eq!(m.net(), net);
        assert_eq!(m.purpose(), purpose);
        let m =
            SigningMessage::from_digest(domain, purpose, &purpose.hash_unsigned_core(&synthetic));
        assert_eq!(m.as_bytes(), hex::decode(expected_synthetic).unwrap());
        core[0] = match purpose {
            CommitSign | CommitPay | RevealSign | TrainingDelegate | ScoreAttest => 6,
            _ => 1,
        };
        let checked = SigningMessage::from_core(domain, purpose, &core).unwrap();
        assert_eq!(checked.as_bytes(), hex::decode(expected_core).unwrap());
        assert_eq!(checked.context(), hex::decode(expected_ctx).unwrap());
        assert!(SigningMessage::from_core(domain, purpose, &core[..9]).is_err());
        assert!(SigningMessage::from_core(net, purpose, &core).is_err());
        assert!(SigningMessage::from_core(Net::new(2, 0).unwrap(), purpose, &core).is_err());
        assert!(SigningMessage::from_core(Net::new(1, 1).unwrap(), purpose, &core).is_err());
        for version in [0u16, 1, 2, 3, 4, 5, 6, 0x101, 0x106] {
            if version == u16::from(core[0]) {
                continue;
            }
            let mut wrong = core.clone();
            wrong[..2].copy_from_slice(&version.to_le_bytes());
            assert!(SigningMessage::from_core(domain, purpose, &wrong).is_err());
        }
    }
}

#[test]
fn core_and_signer_role_binding() {
    use SignerRole::*;
    assert_eq!(Tx.signer_role(), TxSender);
    assert_eq!(TxSponsor.signer_role(), TxPayerPrimary);
    assert_eq!(CommitSign.signer_role(), CommitmentAuthor);
    assert_eq!(CommitPay.signer_role(), CommitmentPayerPrimary);
    assert_eq!(RevealSign.signer_role(), RevealAuthor);
    assert_eq!(TrainingDelegate.signer_role(), InitialTrainingPrimary);
    assert_eq!(ScoreAttest.signer_role(), MiningGrantKey);
    assert_eq!(ProviderAnnounce.signer_role(), ProviderEpochKey);
    assert_eq!(ProviderResponse.signer_role(), ProviderEpochKey);
    assert_eq!(TabTotal.signer_role(), TabTotalKey);
    assert_eq!(KemAnnounce.signer_role(), KemAccountPrimary);

    let secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let key = secret.public_key().unwrap();
    let net = Net::new(1, 0).unwrap();
    let commit =
        include_bytes!("../../nacre-ledger/tests/fixtures/authority/delegate-commit-core.bin");
    let reveal =
        include_bytes!("../../nacre-ledger/tests/fixtures/authority/delegate-reveal-core.bin");
    let grant = include_bytes!("fixtures/training-delegation-core.bin");
    let tx = include_bytes!("../../nacre-ledger/tests/fixtures/authority/tx-core.bin");
    for (purpose, different_role, core) in [
        (Tx, TxSponsor, tx.as_slice()),
        (CommitSign, CommitPay, commit),
        (CommitPay, CommitSign, commit),
        (RevealSign, CommitSign, reveal),
        (TrainingDelegate, CommitSign, grant),
    ] {
        let m = SigningMessage::from_core(net, purpose, core).unwrap();
        let witness = secret.sign(&m).unwrap();
        key.verify(&m, &witness).unwrap();
        let changed_role = SigningMessage::from_core(net, different_role, core).unwrap();
        assert!(key.verify(&changed_role, &witness).is_err());
        // The training domains all include anchor, start and trial.
        for offset in [10, 42, 50] {
            let mut changed_core = core.to_vec();
            changed_core[offset] ^= 1;
            let changed = SigningMessage::from_core(net, purpose, &changed_core).unwrap();
            assert!(key.verify(&changed, &witness).is_err());
        }
        let mut changed_core = core.to_vec();
        changed_core[6] = 1;
        let changed =
            SigningMessage::from_core(Net::new(1, 1).unwrap(), purpose, &changed_core).unwrap();
        assert!(key.verify(&changed, &witness).is_err());
    }
}

// Shared independent Python vectors from the ledger's authority generator.
macro_rules! authority_fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../nacre-ledger/tests/fixtures/authority/",
            $name,
            ".bin"
        ))
    };
}

const SCORE_CORE: &[u8; 606] = authority_fixture!("mining-score-core");

#[test]
fn score_attestation_binds_template_and_grant_but_excludes_nonce() {
    let net = Net::new(1, 0).unwrap();
    let proof = authority_fixture!("mining-score-proof");
    let key = PublicKey::from_nbe(authority_fixture!("b-key")).unwrap();
    let witness = Witness::from_nbe(&proof[32..]).unwrap();
    let m = SigningMessage::from_core(net, ScoreAttest, SCORE_CORE).unwrap();
    key.verify(&m, &witness).unwrap();
    assert_eq!(
        &ScoreAttest.hash_unsigned_core(SCORE_CORE),
        authority_fixture!("mining-score-hash"),
    );
    assert_eq!(&SCORE_CORE[574..], &proof[..32]);
    assert!(SigningMessage::from_core(net, ScoreAttest, authority_fixture!("score-core")).is_err());
    // Parent, producer, item root, body ID, bond, and grant ID.
    for offset in [50, 98, 430, 486, 558, 573, 574, 605] {
        let mut changed = *SCORE_CORE;
        changed[offset] ^= 1;
        let message = SigningMessage::from_core(net, ScoreAttest, &changed).unwrap();
        assert!(key.verify(&message, &witness).is_err());
    }
    for (nonce, id) in [
        (0u128, authority_fixture!("mining-score-block-0")),
        (1, authority_fixture!("mining-score-block-1")),
    ] {
        let mut header = SCORE_CORE[..574].to_vec();
        header.push(1);
        header.extend_from_slice(proof);
        header.extend_from_slice(&nonce.to_le_bytes());
        assert_eq!(header.len(), 3997);
        let core = [&header[..574], &header[575..607]].concat();
        let message = SigningMessage::from_core(net, ScoreAttest, &core).unwrap();
        key.verify(&message, &witness).unwrap();
        assert_eq!(&blake3::derive_key("nacre/v1/block-header", &header), id);
    }
}

#[test]
fn training_delegation_core_author_binding() {
    // Python NBE: v6, Net, anchor, start, trial, author, counted delegate Key.
    let core = include_bytes!("fixtures/training-delegation-core.bin");
    assert_eq!(core.len(), 2077);
    assert_eq!(&core[..2], &[6, 0]);
    assert_eq!(&core[10..42], &[0x12; 32]);
    assert_eq!(&core[42..50], &101u64.to_le_bytes());
    assert_eq!(&core[50..58], &7u64.to_le_bytes());
    assert_eq!(&core[58..90], include_bytes!("fixtures/account-ml.bin"));
    let net = Net::new(1, 0).unwrap();
    let m = SigningMessage::from_core(net, TrainingDelegate, core).unwrap();
    assert_eq!(
        m.as_bytes(),
        include_bytes!("fixtures/training-delegation-message.bin")
    );
    assert_eq!(
        m.purpose().signer_role(),
        SignerRole::InitialTrainingPrimary
    );
    let author_secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let author = author_secret.public_key().unwrap();
    let delegate =
        nacre_crypto::Key::from_nbe(&core[90..], nacre_crypto::DEFAULT_KEY_BYTES).unwrap();
    let witness = author_secret.sign(&m).unwrap();
    author.verify(&m, &witness).unwrap();
    assert!(delegate.as_public_key().verify(&m, &witness).is_err());
    for offset in [58, core.len() - 1] {
        let mut changed = *core;
        changed[offset] ^= 1;
        let m = SigningMessage::from_core(net, TrainingDelegate, &changed).unwrap();
        assert!(author.verify(&m, &witness).is_err());
    }
}

#[test]
fn founding_training_delegation_core_and_message() {
    // Python NBE: the version 6 tuple with 8:u16 substituted (spec 16).
    let earlier = include_bytes!("fixtures/training-delegation-core.bin");
    let core = include_bytes!("fixtures/training-delegation-core-8.bin");
    assert_eq!(core.len(), earlier.len());
    assert_eq!(&core[..2], &[8, 0]);
    assert_eq!(core[2..], earlier[2..]);
    assert_eq!(TrainingDelegate.safety_core_version(), Some(8));
    let net = Net::new(1, 0).unwrap();
    let m = SigningMessage::from_core_version(net, TrainingDelegate, 8, core).unwrap();
    assert_eq!(
        m.as_bytes(),
        include_bytes!("fixtures/training-delegation-message-8.bin")
    );
    assert_eq!(m.context(), b"nacre/v1/training-delegate");
    let digest = TrainingDelegate.hash_unsigned_core(core);
    assert_eq!(m.as_bytes()[m.as_bytes().len() - 32..], digest);
    assert_eq!(
        digest,
        blake3::derive_key("nacre/v1/training-delegation", core)
    );
    // The leading version must equal the one the caller selects.
    assert!(SigningMessage::from_core(net, TrainingDelegate, core).is_err());
    for version in [6, 7, 9] {
        assert!(SigningMessage::from_core_version(net, TrainingDelegate, version, core).is_err());
    }
    // A grant over one record version never verifies under another.
    let earlier_message = SigningMessage::from_core(net, TrainingDelegate, earlier).unwrap();
    let mut active = *earlier;
    active[0] = 7;
    let active_message =
        SigningMessage::from_core_version(net, TrainingDelegate, 7, &active).unwrap();
    let author_secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let author = author_secret.public_key().unwrap();
    let witness = author_secret.sign(&m).unwrap();
    author.verify(&m, &witness).unwrap();
    for other in [&earlier_message, &active_message] {
        assert_ne!(other.as_bytes(), m.as_bytes());
        assert!(author.verify(other, &witness).is_err());
        assert!(
            author
                .verify(&m, &author_secret.sign(other).unwrap())
                .is_err()
        );
    }
}

fn check_replay_protection(key: &PublicKey, witness: &Witness) {
    for changed in [
        message(2, 0, Tx),
        message(1, 1, Tx),
        message(1, 0, TxSponsor),
        SigningMessage::from_digest(Net::new(1, 0).unwrap(), Tx, &[0x33; 32]),
    ] {
        assert!(key.verify(&changed, witness).is_err());
    }
}

fn check_hybrid(key: &PublicKey, witness: &Witness, pq_len: usize, every_byte: bool) {
    let m = message(1, 0, Tx);
    assert_eq!(&PublicKey::from_nbe(&key.to_nbe()).unwrap(), key);
    let encoded = witness.to_nbe().unwrap();
    assert_eq!(encoded.len(), 1 + pq_len + 64);
    let decoded = Witness::from_nbe(&encoded).unwrap();
    assert_eq!(&decoded, witness);
    key.verify(&m, &decoded).unwrap();
    check_replay_protection(key, witness);
    assert!(key.verify(&m, &Witness::Absent).is_err());

    // Both halves are fixed-length and neither can be omitted.
    assert!(Witness::from_nbe(&encoded[..1 + pq_len]).is_err());
    let mut missing_pq = vec![encoded[0]];
    missing_pq.extend_from_slice(&encoded[1 + pq_len..]);
    assert!(Witness::from_nbe(&missing_pq).is_err());
    for range in [1..1 + pq_len, 1 + pq_len..encoded.len()] {
        let mut missing = encoded.clone();
        missing[range].fill(0);
        assert!(
            key.verify(&m, &Witness::from_nbe(&missing).unwrap())
                .is_err()
        );
    }

    // Flip one bit in every byte of both signature halves, in turn. A sampled
    // sweep keeps slow schemes (SLH-DSA verifies take ~20 ms in CI debug
    // builds) affordable: both ends of each half plus every 61st byte. The
    // full sweep for those runs as an ignored test in release.
    let end = encoded.len();
    let sampled = |index: usize| {
        index <= 64
            || (index + 64 > 1 + pq_len && index <= 1 + pq_len + 64)
            || index + 16 >= end
            || index.is_multiple_of(61)
    };
    let mut changed = encoded;
    for index in 1..end {
        if !every_byte && !sampled(index) {
            continue;
        }
        changed[index] ^= 1;
        assert!(
            key.verify(&m, &Witness::from_nbe(&changed).unwrap())
                .is_err(),
            "accepted mutation at byte {index}"
        );
        changed[index] ^= 1;
    }
}

#[test]
fn hybrid_roundtrip_and_all_signature_bytes() {
    let secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let key = secret.public_key().unwrap();
    let m = message(1, 0, Tx);
    let witness = secret.sign(&m).unwrap();
    let second = secret.sign(&m).unwrap();
    assert_ne!(witness, second, "ML-DSA production signing must be hedged");
    key.verify(&m, &second).unwrap();
    key.verify(&m, &witness).unwrap();
    let fixed = Witness::from_nbe(include_bytes!("fixtures/fixed-ml.bin")).unwrap();
    check_hybrid(&key, &fixed, 3309, true);
}

#[test]
fn slh_roundtrip_and_sampled_signature_bytes() {
    let secret = HybridSlhSecretKey::from_seeds(&[3; 48], &[4; 32]);
    let key = secret.public_key();
    let witness = secret.sign(&message(1, 0, Tx)).unwrap();
    let second = secret.sign(&message(1, 0, Tx)).unwrap();
    assert_ne!(witness, second, "SLH-DSA production signing must be hedged");
    key.verify(&message(1, 0, Tx), &witness).unwrap();
    key.verify(&message(1, 0, Tx), &second).unwrap();
    let fixed = Witness::from_nbe(include_bytes!("fixtures/fixed-slh.bin")).unwrap();
    check_hybrid(&key, &fixed, 7856, false);
}

/// Run with `cargo test --release -p nacre-crypto --test signatures -- --ignored`.
#[test]
#[ignore = "every-byte SLH-DSA sweep: about 8,000 verifications, release builds only"]
fn slh_every_signature_byte() {
    let secret = HybridSlhSecretKey::from_seeds(&[3; 48], &[4; 32]);
    let key = secret.public_key();
    let fixed = Witness::from_nbe(include_bytes!("fixtures/fixed-slh.bin")).unwrap();
    check_hybrid(&key, &fixed, 7856, true);
}

fn assertion(
    secret: &SigningKey,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
) -> Witness {
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature: Signature = secret.sign(&signed);
    Witness::Passkey {
        authenticator_data,
        client_data_json,
        sig: signature.normalize_s().to_bytes().into(),
    }
}

#[test]
fn wallet_rejects_mining_score_before_approval() {
    use nacre_crypto::wallet::{CoSigningRequest, HybridCoSigner, PasskeyCredential};

    let passkey = SigningKey::from_slice(&[7; 32]).unwrap();
    let origin = "https://wallet.example";
    let credential = PasskeyCredential::new(
        PublicKey::Passkey {
            p256: passkey
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap(),
        },
        [0x42; 32],
        origin.into(),
    )
    .unwrap();
    let secret = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let hybrid = secret.public_key().unwrap();
    let net = Net::new(1, 0).unwrap();
    let request = CoSigningRequest {
        net,
        purpose: ScoreAttest,
        role: SignerRole::MiningGrantKey,
        core: SCORE_CORE,
        passkey: credential.key(),
        co_key: &hybrid,
    };
    let m = SigningMessage::from_core(net, ScoreAttest, SCORE_CORE).unwrap();
    let client = serde_json::json!({
        "type":"webauthn.get", "challenge":m.webauthn_challenge(), "origin":origin
    });
    let mut auth = vec![0x42; 37];
    auth[32] = 1;
    let proof = assertion(&passkey, auth, serde_json::to_vec(&client).unwrap());
    assert!(m.purpose() == ScoreAttest);
    assert!(matches!(
        credential.co_sign(
            &request,
            &proof,
            HybridCoSigner::Hybrid(&secret),
            |_, _| panic!("mining score reached approval"),
        ),
        Err(nacre_crypto::Error::InvalidPurpose)
    ));
}

#[test]
fn passkey_roundtrip_and_policy() {
    let secret = SigningKey::from_slice(&[7; 32]).unwrap();
    let key = PublicKey::Passkey {
        p256: secret
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap(),
    };
    let m = message(1, 0, Tx);
    let challenge = m.webauthn_challenge();
    let json = serde_json::json!({"type":"webauthn.get", "challenge":challenge, "origin":"https://wallet.example"});
    let client = serde_json::to_vec(&json).unwrap();
    let mut auth = vec![0x42; 37];
    auth[32] = 1;
    let witness = assertion(&secret, auth.clone(), client.clone());
    key.verify(&m, &witness).unwrap();
    key.verify(&m, &Witness::from_nbe(&witness.to_nbe().unwrap()).unwrap())
        .unwrap();
    assert_eq!(PublicKey::from_nbe(&key.to_nbe()).unwrap(), key);
    check_replay_protection(&key, &witness);
    assert!(key.verify(&m, &Witness::Absent).is_err());

    let signed_but_invalid_clients = [
        format!(r#"{{"type":"webauthn.create","challenge":"{challenge}"}}"#),
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}="}}"#),
        format!(r#"{{"type":"webauthn.get","type":"webauthn.get","challenge":"{challenge}"}}"#),
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","challenge":"{challenge}"}}"#),
        r#"{"type":"webauthn.get","challenge":"wrong"}"#.to_owned(),
        "not JSON".to_owned(),
    ];
    for bad in signed_but_invalid_clients {
        assert!(
            key.verify(&m, &assertion(&secret, auth.clone(), bad.into_bytes()))
                .is_err()
        );
    }
    let mut oversized_client = client.clone();
    oversized_client.resize(1025, b' ');
    assert!(
        key.verify(&m, &assertion(&secret, auth.clone(), oversized_client))
            .is_err()
    );
    let mut oversized_auth = auth.clone();
    oversized_auth.resize(513, 0);
    assert!(
        key.verify(&m, &assertion(&secret, oversized_auth, client.clone()))
            .is_err()
    );
    let short = auth[..33].to_vec();
    assert!(
        key.verify(&m, &assertion(&secret, short, client.clone()))
            .is_err()
    );
    let mut no_presence = auth.clone();
    no_presence[32] = 4; // user verification alone is insufficient
    assert!(
        key.verify(&m, &assertion(&secret, no_presence, client.clone()))
            .is_err()
    );

    let Witness::Passkey { sig, .. } = witness else {
        panic!("expected passkey witness")
    };
    let low = Signature::from_slice(&sig).unwrap();
    let high = Signature::from_scalars(low.r(), -low.s()).unwrap();
    assert_ne!(high.normalize_s(), high);
    assert!(
        key.verify(
            &m,
            &Witness::Passkey {
                authenticator_data: auth.clone(),
                client_data_json: client.clone(),
                sig: high.to_bytes().into()
            }
        )
        .is_err()
    );
    for index in 0..sig.len() {
        let mut modified = sig;
        modified[index] ^= 1;
        assert!(
            key.verify(
                &m,
                &Witness::Passkey {
                    authenticator_data: auth.clone(),
                    client_data_json: client.clone(),
                    sig: modified
                }
            )
            .is_err()
        );
    }

    let mut changed_auth = auth;
    changed_auth[0] ^= 1;
    assert!(
        key.verify(
            &m,
            &Witness::Passkey {
                authenticator_data: changed_auth,
                client_data_json: client,
                sig
            }
        )
        .is_err()
    );
}

#[test]
fn signed_client_data_vectors_and_full_json_grammar() {
    let secret = SigningKey::from_slice(&[7; 32]).unwrap();
    let key = PublicKey::Passkey {
        p256: secret
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap(),
    };
    key.validate().unwrap();
    let m = message(1, 0, Tx);
    let mut auth = vec![0x42; 37];
    auth[32] = 1;
    let verify = |client: &[u8], auth: &[u8]| {
        key.verify(&m, &assertion(&secret, auth.to_vec(), client.to_vec()))
            .is_ok()
    };
    let accepted: Vec<_> = include_str!("fixtures/client-data-accepted.jsonl")
        .lines()
        .collect();
    let rejected: Vec<_> = include_str!("fixtures/client-data-rejected.jsonl")
        .lines()
        .collect();
    assert_eq!(accepted.len(), 2);
    assert_eq!(rejected.len(), 5);
    let rows = std::iter::once(accepted[0])
        .chain(rejected)
        .chain(std::iter::once(accepted[1]));
    let decisions = [true, false, false, false, false, false, true];
    for (row, valid) in rows.zip(decisions) {
        assert_eq!(verify(row.as_bytes(), &auth), valid);
    }

    let challenge = m.webauthn_challenge();
    let base = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}"}}"#);
    let with_extra = |extra: &str| format!("{},\"extra\":{extra}}}", &base[..base.len() - 1]);
    for extra in [
        r#""\q""#,
        r#""\uD800""#,
        r#""\uDC00""#,
        r#"[{"a":1,"\u0061":2}]"#,
        r#"{"a":1,}"#,
        "[null,]",
        "01",
        "-01",
        "1.",
        "1e",
        "1e+-1",
        "+1",
        "NaN",
        "Infinity",
        "truefalse",
    ] {
        assert!(!verify(with_extra(extra).as_bytes(), &auth));
    }
    for extra in [
        r#""\uD83D\uDE00""#,
        r#"[[],[{},[true,false,null]],-0,1.25e-2,1e1000000]"#,
        "1234567890123456789012345678901234567890",
    ] {
        assert!(verify(with_extra(extra).as_bytes(), &auth));
    }
    assert!(!verify(format!("\u{feff}{base}").as_bytes(), &auth));
    assert!(verify(format!("{base} \t\n\r").as_bytes(), &auth));
    assert!(!verify(format!("{base} null").as_bytes(), &auth));
    let mut invalid_utf8 = base.as_bytes().to_vec();
    invalid_utf8[2] = 0xff;
    assert!(!verify(&invalid_utf8, &auth));

    // Legal deeply nested objects and arrays fit the wire limit and have no
    // arbitrary parser recursion threshold.
    let deep_object = format!("{}null{}", "{\"a\":".repeat(140), "}".repeat(140));
    let deep_array = format!("{}null{}", "[".repeat(450), "]".repeat(450));
    for extra in [deep_object, deep_array] {
        let client = with_extra(&extra);
        assert!(client.len() <= 1024);
        assert!(verify(client.as_bytes(), &auth));
    }

    for len in [36, 37, 512, 513] {
        let mut data = vec![0; len];
        data[32] = 1;
        assert_eq!(verify(base.as_bytes(), &data), (37..=512).contains(&len));
    }
    for len in [1024, 1025] {
        let mut client = base.as_bytes().to_vec();
        client.resize(len, b' ');
        assert_eq!(verify(&client, &auth), len == 1024);
    }
}

#[test]
fn nested_nbe_rejects_noncanonical_data() {
    let absent = Witness::Absent;
    assert_eq!(absent.to_nbe().unwrap(), vec![3]);
    assert!(Witness::from_nbe(&[3, 0]).is_err());
    assert!(Witness::from_nbe(&[4]).is_err());
    assert!(PublicKey::from_nbe(&[3]).is_err());
    assert!(PublicKey::from_nbe(&[2; 35]).is_err());

    let witness = Witness::Passkey {
        authenticator_data: vec![1; 512],
        client_data_json: vec![2; 1024],
        sig: [3; 64],
    };
    let encoded = witness.to_nbe().unwrap();
    assert_eq!(Witness::from_nbe(&encoded).unwrap(), witness);
    assert_eq!(&encoded[..3], &[2, 0x80, 0x04]);
    assert_eq!(&encoded[515..517], &[0x80, 0x08]);
    let mut trailing = encoded;
    trailing.push(0);
    assert!(Witness::from_nbe(&trailing).is_err());
    let mut overflowing = vec![2];
    overflowing.extend_from_slice(&[0xff; 10]);
    assert!(Witness::from_nbe(&overflowing).is_err());
    assert!(Witness::from_nbe(&[2, 0x81, 0]).is_err());
    assert!(
        Witness::Passkey {
            authenticator_data: vec![0; 513],
            client_data_json: vec![],
            sig: [0; 64]
        }
        .to_nbe()
        .is_err()
    );
}

#[test]
fn current_v6_signing_cores_accept_only_current_prefix() {
    let net = Net::new(1, 0).unwrap();
    let mut core = [6, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    for purpose in [
        CommitSign,
        CommitPay,
        RevealSign,
        TrainingDelegate,
        ScoreAttest,
    ] {
        assert!(SigningMessage::from_core(net, purpose, &core).is_ok());
        core[0] = 2;
        assert!(SigningMessage::from_core(net, purpose, &core).is_err());
        core[0] = 6;
    }
}
