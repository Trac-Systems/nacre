//! Independent Python conformance fixtures for 09 §1–2 and 06 Authority.
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey};
use nacre_crypto::{
    DEFAULT_KEY_BYTES, DEFAULT_SIG_BYTES, HybridSecretKey, HybridSlhSecretKey, Key, Net, PublicKey,
    Sig, SigningMessage, SigningPurpose, Witness,
};
use slh_dsa::{Shake128s, SigningKey as SlhSigningKey};

struct Fixture {
    key: &'static [u8],
    sig: &'static [u8],
    account: &'static [u8],
    counted_key: &'static [u8],
    counted_sig: &'static [u8],
}

const ML: Fixture = Fixture {
    key: include_bytes!("fixtures/key-ml.bin"),
    sig: include_bytes!("fixtures/fixed-ml.bin"),
    account: include_bytes!("fixtures/account-ml.bin"),
    counted_key: include_bytes!("fixtures/counted-key-ml.bin"),
    counted_sig: include_bytes!("fixtures/counted-sig-ml.bin"),
};
const SLH: Fixture = Fixture {
    key: include_bytes!("fixtures/key-slh.bin"),
    sig: include_bytes!("fixtures/fixed-slh.bin"),
    account: include_bytes!("fixtures/account-slh.bin"),
    counted_key: include_bytes!("fixtures/counted-key-slh.bin"),
    counted_sig: include_bytes!("fixtures/counted-sig-slh.bin"),
};

fn message() -> SigningMessage {
    SigningMessage::from_digest(Net::new(1, 0).unwrap(), SigningPurpose::Tx, &[0xa5; 32])
}

#[test]
fn known_public_keys_account_ids_and_fixed_signatures() {
    let ml = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let slh = HybridSlhSecretKey::from_seeds(&[3; 48], &[4; 32]);
    let m = message();
    // These are the public test seeds and all-zero FIPS additional randomness
    // specified by 09. No production signing method accepts fixed coins.
    let ml_fixed = MlSigningKey::<MlDsa65>::from_seed(&[1; 32].into())
        .expanded_key()
        .sign_deterministic(m.as_bytes(), m.context())
        .unwrap();
    let slh_fixed = SlhSigningKey::<Shake128s>::slh_keygen_internal(&[3; 16], &[3; 16], &[3; 16])
        .try_sign_with_context(m.as_bytes(), m.context(), Some(&[0; 16]))
        .unwrap();
    let ml_witness = Witness::Hybrid {
        ml_dsa: ml_fixed.encode().into(),
        ed25519: EdSigningKey::from_bytes(&[2; 32])
            .sign(m.as_bytes())
            .to_bytes(),
    };
    let slh_witness = Witness::HybridSlh {
        slh: slh_fixed.to_bytes().into(),
        ed25519: EdSigningKey::from_bytes(&[4; 32])
            .sign(m.as_bytes())
            .to_bytes(),
    };
    for (fixture, key, witness) in [
        (ML, ml.public_key().unwrap(), ml_witness),
        (SLH, slh.public_key(), slh_witness),
    ] {
        key.validate().unwrap();
        assert_eq!(key.to_nbe(), fixture.key);
        assert_eq!(PublicKey::from_nbe(fixture.key).unwrap(), key);
        assert_eq!(witness.to_nbe().unwrap(), fixture.sig);
        let expected = Witness::from_nbe(fixture.sig).unwrap();
        assert_eq!(expected, witness);
        key.verify(&m, &expected).unwrap();
        let mut rule = vec![0]; // 08 Single(PublicKey)
        rule.extend_from_slice(fixture.key);
        assert_eq!(
            blake3::derive_key("nacre/v1/account", &rule).as_slice(),
            fixture.account
        );
    }
}

fn counted(content: &[u8]) -> Vec<u8> {
    let mut len = content.len();
    let mut out = Vec::new();
    while len >= 128 {
        out.push((len as u8 & 0x7f) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(content);
    out
}

#[test]
fn counted_fields_match_python_and_enforce_caps_and_exact_framing() {
    let m = message();
    for f in [ML, SLH] {
        let key = Key::from_nbe(f.counted_key, DEFAULT_KEY_BYTES).unwrap();
        let sig = Sig::from_nbe(f.counted_sig, DEFAULT_SIG_BYTES).unwrap();
        assert_eq!(key.to_nbe(DEFAULT_KEY_BYTES).unwrap(), f.counted_key);
        assert_eq!(sig.to_nbe(DEFAULT_SIG_BYTES).unwrap(), f.counted_sig);
        assert_eq!(key.as_public_key().to_nbe(), f.key);
        assert_eq!(sig.as_witness().to_nbe().unwrap(), f.sig);
        assert_eq!(Key::from_content(f.key, f.key.len()).unwrap(), key);
        assert_eq!(Sig::from_content(f.sig, f.sig.len()).unwrap(), sig);
        assert_eq!(Key::from_nbe(f.counted_key, f.key.len()).unwrap(), key);
        assert_eq!(Sig::from_nbe(f.counted_sig, f.sig.len()).unwrap(), sig);
        key.verify(&m, &sig).unwrap();

        assert!(Key::from_nbe(f.counted_key, f.key.len() - 1).is_err());
        assert!(Sig::from_nbe(f.counted_sig, f.sig.len() - 1).is_err());
        assert!(key.to_nbe(f.key.len() - 1).is_err());
        assert!(sig.to_nbe(f.sig.len() - 1).is_err());
        assert!(Key::new(key.as_public_key().clone(), f.key.len() - 1).is_err());
        assert!(Sig::new(sig.as_witness().clone(), f.sig.len() - 1).is_err());
        assert!(Key::from_content(f.key, f.key.len() - 1).is_err());
        assert!(Sig::from_content(f.sig, f.sig.len() - 1).is_err());

        for (content, envelope, max, is_key) in [
            (f.key, f.counted_key, DEFAULT_KEY_BYTES, true),
            (f.sig, f.counted_sig, DEFAULT_SIG_BYTES, false),
        ] {
            let accepts = |bytes: &[u8]| {
                if is_key {
                    Key::from_nbe(bytes, max).is_ok()
                } else {
                    Sig::from_nbe(bytes, max).is_ok()
                }
            };
            assert!(!accepts(content)); // bare tag, no count
            let mut wrong_tag = content.to_vec();
            wrong_tag[0] = 4;
            assert!(!accepts(&counted(&wrong_tag)));
            let mut inner_version = vec![1, 0];
            inner_version.extend_from_slice(content);
            assert!(!accepts(&counted(&inner_version)));
            let mut inner_trailing = content.to_vec();
            inner_trailing.push(0);
            assert!(!accepts(&counted(&inner_trailing)));
            let mut outer_trailing = envelope.to_vec();
            outer_trailing.push(0);
            assert!(!accepts(&outer_trailing));
            assert!(!accepts(&envelope[..envelope.len() - 1]));
            let mut nonminimal = envelope.to_vec();
            let count_end = envelope.len() - content.len();
            nonminimal[count_end - 1] |= 0x80;
            nonminimal.insert(count_end, 0);
            assert!(!accepts(&nonminimal));
            assert!(!accepts(&counted(&vec![0; max + 1])));
            assert!(!accepts(&[0xff; 10]));
        }
        assert!(Sig::from_nbe(&counted(&f.sig[..f.sig.len() - 64]), DEFAULT_SIG_BYTES).is_err());
        let mut missing_pq = vec![f.sig[0]];
        missing_pq.extend_from_slice(&f.sig[f.sig.len() - 64..]);
        assert!(Sig::from_nbe(&counted(&missing_pq), DEFAULT_SIG_BYTES).is_err());
    }
    let key = Key::from_nbe(ML.counted_key, DEFAULT_KEY_BYTES).unwrap();
    let sig = Sig::from_nbe(SLH.counted_sig, DEFAULT_SIG_BYTES).unwrap();
    assert!(key.verify(&m, &sig).is_err());
    let key = Key::from_nbe(SLH.counted_key, DEFAULT_KEY_BYTES).unwrap();
    let sig = Sig::from_nbe(ML.counted_sig, DEFAULT_SIG_BYTES).unwrap();
    assert!(key.verify(&m, &sig).is_err());
}

#[test]
fn structural_decoding_and_validated_enrollment() {
    let m = message();
    for f in [ML, SLH] {
        let witness = Witness::from_nbe(f.sig).unwrap();
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut negative_zero = identity;
        negative_zero[31] = 0x80;
        for invalid in [[0; 32], identity, negative_zero, [0xff; 32]] {
            let mut bad = f.key.to_vec();
            let begin = bad.len() - 32;
            bad[begin..].copy_from_slice(&invalid);
            let structural = PublicKey::from_nbe(&bad).unwrap();
            assert!(structural.validate().is_err());
            assert!(structural.verify(&m, &witness).is_err());
            assert!(Key::from_nbe(&counted(&bad), DEFAULT_KEY_BYTES).is_err());
        }
        let key = Key::from_nbe(f.counted_key, DEFAULT_KEY_BYTES).unwrap();
        let mut bad = f.sig.to_vec();
        let s = bad.len() - 32;
        bad[s..].fill(0xff);
        assert!(
            key.verify(&m, &Sig::from_content(&bad, DEFAULT_SIG_BYTES).unwrap())
                .is_err()
        );
        let r = bad.len() - 64;
        bad.copy_from_slice(f.sig);
        bad[r..s].copy_from_slice(&identity);
        assert!(
            key.verify(&m, &Sig::from_content(&bad, DEFAULT_SIG_BYTES).unwrap())
                .is_err()
        );
    }
    let passkey = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let valid = PublicKey::Passkey {
        p256: passkey
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap(),
    };
    valid.validate().unwrap();
    assert!(Key::new(valid.clone(), DEFAULT_KEY_BYTES).is_err());
    assert!(Key::from_nbe(&counted(&valid.to_nbe()), DEFAULT_KEY_BYTES).is_err());
    let invalid = PublicKey::Passkey { p256: [0; 33] };
    assert!(
        PublicKey::from_nbe(&invalid.to_nbe())
            .unwrap()
            .validate()
            .is_err()
    );
    let witness = Witness::Passkey {
        authenticator_data: vec![0; 37],
        client_data_json: vec![],
        sig: [0; 64],
    };
    assert!(Sig::new(witness.clone(), DEFAULT_SIG_BYTES).is_err());
    assert!(Sig::from_nbe(&counted(&witness.to_nbe().unwrap()), DEFAULT_SIG_BYTES).is_err());
    assert!(Sig::new(Witness::Absent, DEFAULT_SIG_BYTES).is_err());
    assert!(Sig::from_nbe(&counted(&[3]), DEFAULT_SIG_BYTES).is_err());
}
