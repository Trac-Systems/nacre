use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInOut, KeyInit},
};
use zeroize::Zeroizing;

use crate::{Error, Result, Secret, random_bytes};

/// Key for a private local store using XChaCha20-Poly1305. The store owns
/// key persistence and supplies associated data for each sealed record.
pub struct LocalSealingKey(Secret<[u8; 32]>);

impl LocalSealingKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(Secret(random_bytes()?)))
    }

    pub fn read(mut source: impl std::io::Read) -> std::io::Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        source.read_exact(bytes.as_mut())?;
        if source.read(&mut [0])? != 0 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(Self(Secret(bytes)))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        self.0.expose()
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<([u8; 24], Vec<u8>)> {
        let nonce = *random_bytes()?;
        Ok((nonce, encrypt(self.bytes(), &nonce, aad, plaintext)?))
    }

    pub fn open(&self, aad: &[u8], nonce: &[u8; 24], payload: &[u8]) -> Result<Secret<Vec<u8>>> {
        decrypt(self.bytes(), nonce, aad, payload)
    }
}

pub(crate) const TAG_LEN: usize = 16;

pub(crate) fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let capacity = plaintext.len().checked_add(TAG_LEN).ok_or(Error::Crypto)?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
    buffer.extend_from_slice(plaintext);
    cipher
        .encrypt_in_place(&(*nonce).into(), aad, &mut *buffer)
        .map_err(|_| Error::Crypto)?;
    Ok(std::mem::take(&mut *buffer))
}

pub(crate) fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Secret<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(&(*nonce).into(), aad, &mut *buffer)
        .map_err(|_| Error::Authentication)?;
    Ok(Secret(buffer))
}
