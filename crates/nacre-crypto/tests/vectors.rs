use aws_lc_rs::{
    agreement,
    signature::{Ed25519KeyPair, KeyPair},
};
use ml_dsa::{MlDsa65, SigningKey, signature::Keypair as _};
use ml_kem::{DecapsulationKey768, KeyExport};
use nacre_crypto::{PublicKey, RecoverySeed};
use slh_dsa::{Shake128s, SigningKey as SlhSigningKey};
use zeroize::Zeroizing;

const PHRASE: &str = concat!(
    "abandon abandon abandon abandon abandon abandon abandon abandon ",
    "abandon abandon abandon abandon abandon abandon abandon abandon ",
    "abandon abandon abandon abandon abandon abandon abandon art"
);
const PASSPHRASE: &str = "TREZOR";

// Published BIP-39 vector for the all-zero 256-bit entropy phrase and TREZOR.
const BIP39_SEED: &str = concat!(
    "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd309717",
    "0af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
);

struct Vector {
    account: u32,
    slot: u16,
    // Raw BLAKE3-256 of ML-DSA, Ed25519, SLH-DSA, ML-KEM and X25519 public keys, in that order.
    hashes: [&'static str; 5],
}

const VECTORS: [Vector; 2] = [
    Vector {
        account: 0,
        slot: 0,
        hashes: [
            "5e80e41b05c589d961253d08d6d98a32cb7367a10878c870179500207796a37d",
            "0c89ae507a1cfc2b54ae386b61c6be34d93a7ef7df67f3446692a44efa78bf5b",
            "33197e42a4d7eb206c459e327592cfdf1e134377b2b13bac497109847441062f",
            "4f929535e2361b70f3df13035776134359d9b74d1cee23aaabc789659d73bad2",
            "dbb236b6f097a9bd727d2bb9bda0f26f09a5be2264690e6a79f34482d683350e",
        ],
    },
    Vector {
        account: 0x0403_0201,
        slot: 0x0605,
        hashes: [
            "ca737acda08e44121ff09c81306ccecb8f5b62c0535663138ec32dce0e232c20",
            "288b2d2e075bf1aaf0c8cf21a057ce010811afe1905b87cd68dee98c03af388e",
            "5097df990fa7b13db06f9433136a7ee78cd4bb3da4fa0f0554ecf67d2ab8c778",
            "aa01f1b0a870969c1d4855523a8b1622748a20f1ef507bcb16fc106dc99931ff",
            "fe3e60aadf74ee34cc66605c8f16dec56330061d0779840f076ec146473bd37e",
        ],
    },
];

struct Publics {
    ml_dsa: [u8; 1952],
    ed25519: [u8; 32],
    slh: [u8; 32],
    ml_kem: [u8; 1184],
    x25519: [u8; 32],
}

impl Publics {
    fn hashes(&self) -> [String; 5] {
        [
            self.ml_dsa.as_slice(),
            &self.ed25519,
            &self.slh,
            &self.ml_kem,
            &self.x25519,
        ]
        .map(|bytes| blake3::hash(bytes).to_hex().to_string())
    }
}

fn wallet_publics(seed: &RecoverySeed, account: u32, slot: u16) -> Publics {
    let PublicKey::Hybrid { ml_dsa_65, ed25519 } = seed
        .derive_hybrid(account, slot)
        .unwrap()
        .public_key()
        .unwrap()
    else {
        panic!("expected hybrid key")
    };
    let PublicKey::HybridSlh {
        slh_dsa_shake_128s,
        ed25519: slh_ed25519,
    } = seed.derive_hybrid_slh(account, slot).public_key()
    else {
        panic!("expected SLH hybrid key")
    };
    assert_eq!(ed25519, slh_ed25519);
    let kem = seed.derive_kem(account).unwrap();
    Publics {
        ml_dsa: ml_dsa_65,
        ed25519,
        slh: slh_dsa_shake_128s,
        ml_kem: kem.public_key().ml_kem_768,
        x25519: kem.public_key().x25519,
    }
}

struct ReferenceSeeds {
    ml_dsa: Zeroizing<[u8; 32]>,
    ed25519: Zeroizing<[u8; 32]>,
    slh: Zeroizing<[u8; 48]>,
    kem: Zeroizing<[u8; 96]>,
}

fn reference_seeds(account: u32, slot: u16) -> ReferenceSeeds {
    // Start with the independently published BIP-39 seed, concatenate the
    // documented fields explicitly, and use BLAKE3's one-shot/XOF APIs.
    let mut material = Zeroizing::new(Vec::with_capacity(70));
    material.extend_from_slice(&Zeroizing::new(hex::decode(BIP39_SEED).unwrap()));
    material.extend_from_slice(&account.to_le_bytes());
    material.extend_from_slice(&slot.to_le_bytes());
    let ml_dsa = Zeroizing::new(blake3::derive_key(
        "nacre/v1/wallet/ml-dsa-65",
        material.as_ref(),
    ));
    let ed25519 = Zeroizing::new(blake3::derive_key(
        "nacre/v1/wallet/ed25519",
        material.as_ref(),
    ));
    let xof = |context: &str, data: &[u8], out: &mut [u8]| {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(context));
        hasher.update(data);
        Zeroizing::new(hasher.finalize_xof()).fill(out);
    };
    let mut slh = Zeroizing::new([0; 48]);
    xof(
        "nacre/v1/wallet/slh-dsa-shake-128s",
        material.as_ref(),
        slh.as_mut(),
    );
    material.truncate(68);
    let mut kem = Zeroizing::new([0; 96]);
    xof("nacre/v1/wallet/kem", material.as_ref(), kem.as_mut());
    ReferenceSeeds {
        ml_dsa,
        ed25519,
        slh,
        kem,
    }
}

#[test]
fn pinned_derivation_vectors() {
    let seed = RecoverySeed::from_phrase(PHRASE, PASSPHRASE).unwrap();
    let restored = RecoverySeed::from_entropy(&[0; 32], PASSPHRASE).unwrap();
    for vector in &VECTORS {
        let actual = wallet_publics(&seed, vector.account, vector.slot);
        let hashes = actual.hashes();
        assert_eq!(hashes, vector.hashes);
        // Check key generation against independent APIs for the same seeds.
        let reference = reference_seeds(vector.account, vector.slot);
        let rc = SigningKey::<MlDsa65>::from_seed(&(*reference.ml_dsa).into());
        assert_eq!(actual.ml_dsa, rc.verifying_key().encode().as_slice());
        let aws_ed = Ed25519KeyPair::from_seed_unchecked(reference.ed25519.as_ref()).unwrap();
        assert_eq!(actual.ed25519, aws_ed.public_key().as_ref());
        let rc_slh = SlhSigningKey::<Shake128s>::slh_keygen_internal(
            &reference.slh[..16],
            &reference.slh[16..32],
            &reference.slh[32..],
        );
        assert_eq!(actual.slh, rc_slh.verifying_key().to_bytes().as_slice());
        let rc_kem =
            DecapsulationKey768::from_seed(ml_kem::Seed::try_from(&reference.kem[..64]).unwrap());
        assert_eq!(
            actual.ml_kem,
            rc_kem.encapsulation_key().to_bytes().as_slice()
        );
        let aws_x =
            agreement::PrivateKey::from_private_key(&agreement::X25519, &reference.kem[64..])
                .unwrap();
        assert_eq!(actual.x25519, aws_x.compute_public_key().unwrap().as_ref());
        assert_eq!(
            wallet_publics(&restored, vector.account, vector.slot).hashes(),
            hashes
        );
    }
}

#[test]
fn mnemonic_validation_and_passphrase() {
    assert!(RecoverySeed::from_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "").is_err());
    assert!(RecoverySeed::from_phrase(&PHRASE.replace("art", "abandon"), "").is_err());
    assert!(RecoverySeed::from_phrase(&PHRASE.replace("art", "invalidword"), "").is_err());
    for noncanonical in [
        PHRASE.replacen(' ', "  ", 1),
        PHRASE.replacen(' ', "\t", 1),
        PHRASE.replacen(' ', "\n", 1),
        format!(" {PHRASE}"),
        format!("{PHRASE} "),
        PHRASE.replacen("abandon", "Abandon", 1),
    ] {
        assert!(RecoverySeed::from_phrase(&noncanonical, "").is_err());
    }
    let first = RecoverySeed::from_phrase(PHRASE, "é").unwrap();
    let second = RecoverySeed::from_phrase(PHRASE, "e\u{301}").unwrap();
    let third = RecoverySeed::from_phrase(PHRASE, "").unwrap();
    assert_eq!(
        first.derive_hybrid(0, 0).unwrap().public_key().unwrap(),
        second.derive_hybrid(0, 0).unwrap().public_key().unwrap()
    );
    assert_ne!(
        first.derive_hybrid(0, 0).unwrap().public_key().unwrap(),
        third.derive_hybrid(0, 0).unwrap().public_key().unwrap()
    );
    assert_ne!(
        first.derive_hybrid(0, 0).unwrap().public_key().unwrap(),
        first.derive_hybrid(0, 1).unwrap().public_key().unwrap()
    );
    assert_ne!(
        first.derive_hybrid(0, 0).unwrap().public_key().unwrap(),
        first.derive_hybrid(1, 0).unwrap().public_key().unwrap()
    );
}

// Optional extra reference implementation. The regular vectors have no
// external executable dependency. Run with OpenSSL 4.x to repeat the independent
// SLH-DSA and ML-KEM key-generation check (the AWS-LC Rust API lacks these seed APIs),
// and the contextual SLH-DSA verification check.
#[test]
#[ignore = "requires the OpenSSL command-line tool with PQ seed support"]
fn openssl_pq_reference() {
    use nacre_crypto::{Net, SigningMessage, SigningPurpose};
    use std::{
        fs,
        io::Write,
        path::Path,
        process::{Command, Stdio},
    };

    fn openssl_public(algorithm: &str, seed: &[u8]) -> Vec<u8> {
        // Only the fixed, public test-vector seeds are passed to this reference tool.
        let hex_seed = Zeroizing::new(hex::encode(seed));
        let seed_option = Zeroizing::new(format!("hexseed:{}", hex_seed.as_str()));
        let generated = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                algorithm,
                "-pkeyopt",
                &seed_option,
                "-outform",
                "DER",
            ])
            .output()
            .expect("run OpenSSL key generation");
        let private_der = Zeroizing::new(generated.stdout);
        let _diagnostics = Zeroizing::new(generated.stderr);
        assert!(
            generated.status.success(),
            "OpenSSL seeded key generation failed"
        );
        let mut child = Command::new("openssl")
            .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run OpenSSL public key export");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(private_der.as_ref())
            .unwrap();
        let exported = child.wait_with_output().unwrap();
        assert!(
            exported.status.success(),
            "OpenSSL public key export failed"
        );
        exported.stdout
    }

    fn openssl_verify(public: &Path, signature: &Path, message: &Path, context: &[u8]) -> bool {
        Command::new("openssl")
            .args([
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
            ])
            .arg(public)
            .arg("-sigfile")
            .arg(signature)
            .arg("-in")
            .arg(message)
            .arg("-pkeyopt")
            .arg(format!("hexcontext-string:{}", hex::encode(context)))
            .output()
            .expect("run OpenSSL SLH-DSA verification")
            .status
            .success()
    }

    let mut random = [0; 16];
    getrandom::fill(&mut random).unwrap();
    let directory =
        std::env::temp_dir().join(format!("nacre-pq-reference-{}", hex::encode(random)));
    fs::create_dir(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let public_file = directory.join("public.der");
    let signature_file = directory.join("signature.bin");
    let message_file = directory.join("message.bin");

    let seed = RecoverySeed::from_phrase(PHRASE, PASSPHRASE).unwrap();
    for vector in &VECTORS {
        let actual = wallet_publics(&seed, vector.account, vector.slot);
        let reference = reference_seeds(vector.account, vector.slot);
        // Each SubjectPublicKeyInfo encoding ends with the raw public key.
        let ml_dsa = openssl_public("ML-DSA-65", reference.ml_dsa.as_ref());
        assert_eq!(actual.ml_dsa.as_slice(), &ml_dsa[ml_dsa.len() - 1952..]);
        let slh = openssl_public("SLH-DSA-SHAKE-128s", reference.slh.as_ref());
        assert_eq!(actual.slh.as_slice(), &slh[slh.len() - 32..]);
        let ml_kem = openssl_public("ML-KEM-768", &reference.kem[..64]);
        assert_eq!(actual.ml_kem.as_slice(), &ml_kem[ml_kem.len() - 1184..]);

        // Verify a RustCrypto signature in both implementations with the v1 context.
        // Only public material is written to the temporary files.
        let key = SlhSigningKey::<Shake128s>::slh_keygen_internal(
            &reference.slh[..16],
            &reference.slh[16..32],
            &reference.slh[32..],
        );
        let message =
            SigningMessage::from_digest(Net::new(1, 0).unwrap(), SigningPurpose::Tx, &[0x42; 32]);
        let signature = key
            .try_sign_with_context(message.as_bytes(), message.context(), None)
            .unwrap();
        let verifier = key.verifying_key();
        fs::write(&public_file, slh).unwrap();
        fs::write(&signature_file, signature.to_bytes()).unwrap();
        fs::write(&message_file, message.as_bytes()).unwrap();
        assert!(
            verifier
                .try_verify_with_context(message.as_bytes(), message.context(), &signature)
                .is_ok()
        );
        assert!(openssl_verify(
            &public_file,
            &signature_file,
            &message_file,
            message.context()
        ));
        assert!(
            verifier
                .try_verify_with_context(message.as_bytes(), b"nacre/v1/tx-sponsor", &signature)
                .is_err()
        );
        assert!(!openssl_verify(
            &public_file,
            &signature_file,
            &message_file,
            b"nacre/v1/tx-sponsor"
        ));
        let mut changed = signature.to_bytes();
        changed[0] ^= 1;
        let parsed = slh_dsa::Signature::<Shake128s>::try_from(changed.as_slice()).unwrap();
        fs::write(&signature_file, changed).unwrap();
        assert!(
            verifier
                .try_verify_with_context(message.as_bytes(), message.context(), &parsed)
                .is_err()
        );
        assert!(!openssl_verify(
            &public_file,
            &signature_file,
            &message_file,
            message.context()
        ));
    }
}
