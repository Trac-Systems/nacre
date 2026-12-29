//! Nacre v1 cryptographic primitives and wallet key derivation.
#![forbid(unsafe_code)]

mod client_data;
mod derivation;
mod domains;
mod kem;
pub mod keystore;
mod nbe_min;
mod signatures;
mod symmetric;
mod types;
pub mod wallet;

pub use derivation::RecoverySeed;
pub use domains::{
    Net, SAFETY_TRAINING_VERSION, SAFETY_TX_VERSION, SafetyDomain, SignerRole, SigningMessage,
    SigningPurpose,
};
pub use kem::{KemCiphertext, KemPublicKey, KemSecretKey, SealedBox};
pub use signatures::{HybridSecretKey, HybridSlhSecretKey};
pub use symmetric::LocalSealingKey;
pub use types::{DEFAULT_KEY_BYTES, DEFAULT_SIG_BYTES, Key, PublicKey, Sig, Witness};

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Errors contain no input values or underlying library messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidEncoding,
    InvalidPurpose,
    InvalidMnemonic,
    InvalidKey,
    InvalidSignature,
    InvalidKeystore,
    Authentication,
    Randomness,
    Crypto,
    Io,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "invalid encoding",
            Self::InvalidPurpose => "invalid signing purpose",
            Self::InvalidMnemonic => "invalid 24-word BIP-39 English recovery phrase",
            Self::InvalidKey => "invalid key",
            Self::InvalidSignature => "invalid signature",
            Self::InvalidKeystore => "invalid keystore format or parameters",
            Self::Authentication => "authentication failed",
            Self::Randomness => "system randomness unavailable",
            Self::Crypto => "cryptographic operation failed",
            Self::Io => "keystore I/O failed",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// An owned secret that is zeroized on drop. Access to its bytes is explicit.
pub struct Secret<T: Zeroize>(Zeroizing<T>);

impl<T: Zeroize> Secret<T> {
    pub fn from_owned(value: T) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(bytes)
}

/// BLAKE3 derive-key mode, extended to the requested length by its XOF.
fn derive_bytes<const N: usize>(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(context));
    for part in parts {
        hasher.update(part);
    }
    let mut reader = Zeroizing::new(hasher.finalize_xof());
    let mut bytes = Zeroizing::new([0; N]);
    reader.fill(bytes.as_mut());
    bytes
}

/// Fresh private randomness for a verifier's bounded draws (06).
pub fn private_sample_word() -> Result<u64> {
    Ok(u64::from_le_bytes(*random_bytes::<8>()?))
}
