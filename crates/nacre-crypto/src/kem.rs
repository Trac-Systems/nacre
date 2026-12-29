//! Hybrid X25519 + ML-KEM-768 for private traffic (spec 09 §5).

use aws_lc_rs::kem::{self, ML_KEM_768};
use ml_kem::{DecapsulationKey768, KeyExport};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result, Secret, derive_bytes, random_bytes, symmetric};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KemPublicKey {
    pub x25519: [u8; 32],
    pub ml_kem_768: [u8; 1184],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KemCiphertext {
    pub x25519: [u8; 32],
    pub ml_kem_768: [u8; 1088],
}

/// A recipient key pair. Both private keys are cleared on drop.
pub struct KemSecretKey {
    x25519: StaticSecret,
    ml_kem: kem::DecapsulationKey,
    public_key: KemPublicKey,
}

// AWS-LC's decapsulation key is freed through its cleansing allocator, and
// x25519-dalek clears the scalar on drop.
impl ZeroizeOnDrop for KemSecretKey {}

/// A KEM ciphertext plus an authenticated, encrypted payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedBox {
    pub kem: KemCiphertext,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl KemSecretKey {
    /// Import 96 bytes in d, z, X25519 scalar order as specified in §3.
    pub fn from_seeds(seeds: &[u8; 96]) -> Result<Self> {
        // AWS-LC's safe KEM API imports expanded keys, not deterministic seeds.
        // Expand d || z using FIPS 203, then import into AWS-LC for decapsulation.
        let seed =
            Zeroizing::new(ml_kem::Seed::try_from(&seeds[..64]).map_err(|_| Error::InvalidKey)?);
        let rustcrypto = DecapsulationKey768::from_seed(*seed);
        let ml_public = rustcrypto.encapsulation_key().to_bytes().into();
        #[allow(deprecated)]
        let expanded = {
            use ml_kem::ExpandedKeyEncoding as _;
            Zeroizing::new(rustcrypto.to_expanded_bytes())
        };
        let ml_kem = kem::DecapsulationKey::new(&ML_KEM_768, expanded.as_ref())
            .map_err(|_| Error::InvalidKey)?;
        let scalar =
            Zeroizing::new(<[u8; 32]>::try_from(&seeds[64..]).map_err(|_| Error::InvalidKey)?);
        let x25519 = StaticSecret::from(*scalar);
        let public_key = KemPublicKey {
            x25519: X25519PublicKey::from(&x25519).to_bytes(),
            ml_kem_768: ml_public,
        };
        Ok(Self {
            x25519,
            ml_kem,
            public_key,
        })
    }

    pub fn public_key(&self) -> &KemPublicKey {
        &self.public_key
    }

    /// ML-KEM uses implicit rejection. A modified ML-KEM ciphertext yields a
    /// different shared secret; the sealed-box AEAD detects the modification.
    pub fn decapsulate(&self, ciphertext: &KemCiphertext) -> Result<Secret<[u8; 32]>> {
        let ss_x = self
            .x25519
            .diffie_hellman(&X25519PublicKey::from(ciphertext.x25519));
        if !ss_x.was_contributory() {
            return Err(Error::InvalidKey);
        }
        let ss_ml = self
            .ml_kem
            .decapsulate(kem::Ciphertext::from(ciphertext.ml_kem_768.as_slice()))
            .map_err(|_| Error::Crypto)?;
        Ok(combine(
            ss_ml.as_ref(),
            ss_x.as_bytes(),
            ciphertext,
            &self.public_key,
        ))
    }

    /// Decrypt and authenticate a sealed box for the specified purpose.
    pub fn open(&self, purpose: &str, sealed: &SealedBox) -> Result<Secret<Vec<u8>>> {
        if purpose.is_empty() {
            return Err(Error::InvalidPurpose);
        }
        let shared = self.decapsulate(&sealed.kem)?;
        symmetric::decrypt(
            shared.expose(),
            &sealed.nonce,
            purpose.as_bytes(),
            &sealed.ciphertext,
        )
    }
}

impl KemPublicKey {
    /// Validate the two public components of an advertised 09 §5 key.
    pub fn from_bytes(bytes: &[u8; 1216]) -> Result<Self> {
        let (x25519, ml_kem_768) = bytes.split_at(32);
        let x25519: [u8; 32] = x25519.try_into().expect("X25519 public key width");
        let mut modulus = [255; 32];
        modulus[0] = 237;
        modulus[31] = 127;
        let fixed = StaticSecret::from([0; 32]);
        if !x25519.iter().rev().cmp(modulus.iter().rev()).is_lt()
            || !fixed
                .diffie_hellman(&X25519PublicKey::from(x25519))
                .was_contributory()
        {
            return Err(Error::InvalidKey);
        }
        let coefficients = &ml_kem_768[..1152];
        for &[a, b, c] in coefficients.as_chunks::<3>().0 {
            let word = u32::from_le_bytes([a, b, c, 0]);
            if word & 4095 >= 3329 || word >> 12 >= 3329 {
                return Err(Error::InvalidKey);
            }
        }
        Ok(Self {
            x25519,
            ml_kem_768: ml_kem_768.try_into().expect("ML-KEM public key width"),
        })
    }

    /// Encapsulate using a fresh X25519 scalar and AWS-LC's ML-KEM-768 randomness.
    pub fn encapsulate(&self) -> Result<(KemCiphertext, Secret<[u8; 32]>)> {
        let scalar = random_bytes::<32>()?;
        let ephemeral = StaticSecret::from(*scalar);
        let ss_x = ephemeral.diffie_hellman(&X25519PublicKey::from(self.x25519));
        if !ss_x.was_contributory() {
            return Err(Error::InvalidKey);
        }
        let ml_key = kem::EncapsulationKey::new(&ML_KEM_768, &self.ml_kem_768)
            .map_err(|_| Error::InvalidKey)?;
        let (ct_ml, ss_ml) = ml_key.encapsulate().map_err(|_| Error::Crypto)?;
        let ciphertext = KemCiphertext {
            x25519: X25519PublicKey::from(&ephemeral).to_bytes(),
            ml_kem_768: ct_ml.as_ref().try_into().map_err(|_| Error::Crypto)?,
        };
        let shared = combine(ss_ml.as_ref(), ss_x.as_bytes(), &ciphertext, self);
        Ok((ciphertext, shared))
    }

    /// Encrypt with a fresh shared key and 24-byte nonce, binding the purpose bytes as AAD.
    pub fn seal(&self, purpose: &str, payload: &[u8]) -> Result<SealedBox> {
        if purpose.is_empty() {
            return Err(Error::InvalidPurpose);
        }
        let (kem, shared) = self.encapsulate()?;
        let nonce = *random_bytes::<24>()?;
        let ciphertext = symmetric::encrypt(shared.expose(), &nonce, purpose.as_bytes(), payload)?;
        Ok(SealedBox {
            kem,
            nonce,
            ciphertext,
        })
    }
}

fn combine(
    ss_ml: &[u8],
    ss_x: &[u8; 32],
    ciphertext: &KemCiphertext,
    public_key: &KemPublicKey,
) -> Secret<[u8; 32]> {
    Secret(derive_bytes(
        "nacre/v1/hybrid-kem",
        &[
            ss_ml,
            ss_x,
            &ciphertext.ml_kem_768,
            &ciphertext.x25519,
            &public_key.ml_kem_768,
            &public_key.x25519,
        ],
    ))
}
