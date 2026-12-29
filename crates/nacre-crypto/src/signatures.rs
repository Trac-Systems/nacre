use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey, signature::Verifier as _,
};
use sha2::{Digest, Sha256};
use slh_dsa::{
    Shake128s, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use zeroize::ZeroizeOnDrop;

use crate::{
    Error, PublicKey, Result, SigningMessage, Witness,
    client_data::ClientData,
    random_bytes,
    types::{AUTHENTICATOR_DATA_MAX, CLIENT_DATA_JSON_MAX},
};

/// ML-DSA-65 and Ed25519 signing keys. Both underlying keys are cleared on drop.
pub struct HybridSecretKey {
    ml_dsa: PqdsaKeyPair,
    ed25519: EdSigningKey,
}

// AWS-LC frees its private key through OPENSSL_free (which cleanses the allocation).
// Dalek zeroizes the Ed25519 signing key when dropped.
impl ZeroizeOnDrop for HybridSecretKey {}

impl HybridSecretKey {
    /// Import the FIPS 204 KeyGen_internal seed and RFC 8032 seed.
    pub fn from_seeds(ml_dsa_seed: &[u8; 32], ed25519_seed: &[u8; 32]) -> Result<Self> {
        let ml_dsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_dsa_seed)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            ml_dsa,
            ed25519: EdSigningKey::from_bytes(ed25519_seed),
        })
    }

    pub fn public_key(&self) -> Result<PublicKey> {
        Ok(PublicKey::Hybrid {
            ml_dsa_65: self
                .ml_dsa
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| Error::Crypto)?,
            ed25519: self.ed25519.verifying_key().to_bytes(),
        })
    }

    pub fn sign(&self, message: &SigningMessage) -> Result<Witness> {
        let mut ml_dsa = [0; 3309];
        let size = self
            .ml_dsa
            .sign_with_context(message.as_bytes(), message.context(), &mut ml_dsa)
            .map_err(|_| Error::Crypto)?;
        if size != ml_dsa.len() {
            return Err(Error::Crypto);
        }
        Ok(Witness::Hybrid {
            ml_dsa,
            ed25519: self.ed25519.sign(message.as_bytes()).to_bytes(),
        })
    }
}

/// SLH-DSA-SHAKE-128s and Ed25519 signing keys, with zeroizing drop.
pub struct HybridSlhSecretKey {
    slh: SlhSigningKey<Shake128s>,
    ed25519: EdSigningKey,
}

impl ZeroizeOnDrop for HybridSlhSecretKey {}

impl HybridSlhSecretKey {
    /// Import SK.seed, SK.prf and PK.seed in FIPS 205 order, followed by the Ed25519 seed.
    pub fn from_seeds(slh_seeds: &[u8; 48], ed25519_seed: &[u8; 32]) -> Self {
        Self {
            slh: SlhSigningKey::slh_keygen_internal(
                &slh_seeds[..16],
                &slh_seeds[16..32],
                &slh_seeds[32..],
            ),
            ed25519: EdSigningKey::from_bytes(ed25519_seed),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        use slh_dsa::signature::Keypair as _;
        PublicKey::HybridSlh {
            slh_dsa_shake_128s: self.slh.verifying_key().to_bytes().into(),
            ed25519: self.ed25519.verifying_key().to_bytes(),
        }
    }

    pub fn sign(&self, message: &SigningMessage) -> Result<Witness> {
        let randomizer = random_bytes::<16>()?;
        let slh = self
            .slh
            .try_sign_with_context(
                message.as_bytes(),
                message.context(),
                Some(randomizer.as_ref()),
            )
            .map_err(|_| Error::Crypto)?;
        Ok(Witness::HybridSlh {
            slh: slh.to_bytes().into(),
            ed25519: self.ed25519.sign(message.as_bytes()).to_bytes(),
        })
    }
}

fn parse_ed25519(key_bytes: &[u8; 32]) -> Result<EdVerifyingKey> {
    let key = EdVerifyingKey::from_bytes(key_bytes).map_err(|_| Error::InvalidKey)?;
    // Dalek accepts ZIP-215 public-key encodings on parsing. Nacre also
    // requires canonical public keys, so check the point's re-encoding.
    if key.to_edwards().compress().to_bytes() != *key_bytes || key.is_weak() {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

fn verify_ed25519(key_bytes: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    // Strict verification checks canonical S and decoded, non-small-order R,
    // comparing the canonical encoding of the uncofactored result to R.
    parse_ed25519(key_bytes)?
        .verify_strict(message, &EdSignature::from_bytes(signature))
        .map_err(|_| Error::InvalidSignature)
}

fn parse_ml_dsa(bytes: &[u8; 1952]) -> Result<PqdsaVerifier> {
    // FIPS 204 pkEncode consists of 32 raw seed bytes and packed 10-bit
    // coefficients occupying every bit of the remaining fixed-width field.
    // Every such encoding is canonical. AWS-LC checks the raw key format.
    let key = ParsedPublicKey::new(&ML_DSA_65, bytes).map_err(|_| Error::InvalidKey)?;
    PqdsaVerifier::new(&key).map_err(|_| Error::InvalidKey)
}

fn parse_slh(bytes: &[u8; 32]) -> Result<SlhVerifyingKey<Shake128s>> {
    let key =
        SlhVerifyingKey::<Shake128s>::try_from(bytes.as_slice()).map_err(|_| Error::InvalidKey)?;
    if key.to_bytes().as_slice() != bytes {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

fn parse_passkey(bytes: &[u8; 33]) -> Result<P256VerifyingKey> {
    let key = P256VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::InvalidKey)?;
    if key.to_sec1_point(true).as_bytes() != bytes {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}

impl PublicKey {
    /// Validate one structurally decoded 08 public key before enrollment.
    /// Authority rules and passkey enrollment policy are checked by the consumer.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Hybrid { ml_dsa_65, ed25519 } => {
                parse_ed25519(ed25519)?;
                parse_ml_dsa(ml_dsa_65)?;
            }
            Self::HybridSlh {
                slh_dsa_shake_128s,
                ed25519,
            } => {
                parse_ed25519(ed25519)?;
                parse_slh(slh_dsa_shake_128s)?;
            }
            Self::Passkey { p256 } => {
                parse_passkey(p256)?;
            }
        }
        Ok(())
    }

    /// Verify a witness for this exact signing message. Hybrid witnesses require both halves.
    /// The caller applies authorization rules for the key type (spec 08 §3).
    pub fn verify(&self, message: &SigningMessage, witness: &Witness) -> Result<()> {
        match (self, witness) {
            (
                Self::Hybrid { ml_dsa_65, ed25519 },
                Witness::Hybrid {
                    ml_dsa,
                    ed25519: ed_sig,
                },
            ) => {
                verify_ed25519(ed25519, message.as_bytes(), ed_sig)?;
                parse_ml_dsa(ml_dsa_65)?
                    .verify_with_context(message.as_bytes(), message.context(), ml_dsa)
                    .map_err(|_| Error::InvalidSignature)
            }
            (
                Self::HybridSlh {
                    slh_dsa_shake_128s,
                    ed25519,
                },
                Witness::HybridSlh {
                    slh,
                    ed25519: ed_sig,
                },
            ) => {
                verify_ed25519(ed25519, message.as_bytes(), ed_sig)?;
                let key = parse_slh(slh_dsa_shake_128s)?;
                let sig = SlhSignature::<Shake128s>::try_from(slh.as_slice())
                    .map_err(|_| Error::InvalidSignature)?;
                key.try_verify_with_context(message.as_bytes(), message.context(), &sig)
                    .map_err(|_| Error::InvalidSignature)
            }
            (
                Self::Passkey { p256 },
                Witness::Passkey {
                    authenticator_data,
                    client_data_json,
                    sig,
                },
            ) => verify_passkey(p256, message, authenticator_data, client_data_json, sig),
            _ => Err(Error::InvalidSignature),
        }
    }
}

fn verify_passkey(
    public_key: &[u8; 33],
    message: &SigningMessage,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    // 32-byte RP ID hash, flags byte, then four-byte sign count.
    if !(37..=AUTHENTICATOR_DATA_MAX).contains(&authenticator_data.len())
        || client_data_json.len() > CLIENT_DATA_JSON_MAX
        || authenticator_data[32] & 1 == 0
    {
        return Err(Error::InvalidSignature);
    }
    let client_data = ClientData::parse(client_data_json)?;
    if client_data.kind != "webauthn.get" || client_data.challenge != message.webauthn_challenge() {
        return Err(Error::InvalidSignature);
    }
    let key = parse_passkey(public_key)?;
    let signature = P256Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
    if signature.normalize_s() != signature {
        return Err(Error::InvalidSignature);
    }
    let mut signed = authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    key.verify(&signed, &signature)
        .map_err(|_| Error::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rfc8032_verification() {
        // RFC 8032 §7.1, TEST 1 (empty message).
        let public: [u8; 32] =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap()
                .try_into()
                .unwrap();
        let signature: [u8; 64] = hex::decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
        .unwrap()
        .try_into()
        .unwrap();
        verify_ed25519(&public, b"", &signature).unwrap();

        // Replace S with S + L: the equation would hold for a verifier reducing S mod L.
        let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap();
        let mut malleated = signature;
        let mut carry = 0u16;
        for (byte, modulus_byte) in malleated[32..].iter_mut().zip(order) {
            let sum = u16::from(*byte) + u16::from(modulus_byte) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert!(verify_ed25519(&public, b"", &malleated).is_err());

        // Canonical identity, noncanonical y = p + 1, and negative zero sign bit.
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xee;
        noncanonical[31] = 0x7f;
        let mut negative_zero = identity;
        negative_zero[31] = 0x80;
        for invalid in [identity, noncanonical, negative_zero, [0; 32]] {
            assert!(verify_ed25519(&invalid, b"", &signature).is_err());
            let mut bad_r = signature;
            bad_r[..32].copy_from_slice(&invalid);
            assert!(verify_ed25519(&public, b"", &bad_r).is_err());
        }

        // y = p + 3 is a noncanonical encoding of a non-small-order point.
        // The parsing API accepts it under ZIP-215, so the explicit re-encoding
        // check must reject it even before the signature equation is checked.
        let mut noncanonical_nonweak = noncanonical;
        noncanonical_nonweak[0] = 0xf0;
        let parsed = EdVerifyingKey::from_bytes(&noncanonical_nonweak).unwrap();
        assert!(!parsed.is_weak());
        assert_eq!(
            verify_ed25519(&noncanonical_nonweak, b"", &signature),
            Err(Error::InvalidKey)
        );

        // The identity key and identity R with S = 0 would pass a permissive equation.
        let mut forged = [0; 64];
        forged[0] = 1;
        assert!(verify_ed25519(&identity, b"any message", &forged).is_err());
    }
}
