//! Version 1 encrypted wallet file (spec 09 §4).
//!
//! The payload is supplied as NBE wallet-secret bytes. The wallet schema and
//! CLI access policy are the responsibility of the wallet layer.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use std::{fs, io::Read, path::Path};
use zeroize::Zeroizing;

use crate::{
    Error, Result, Secret,
    nbe_min::{self, Reader},
    random_bytes, symmetric,
};

const VERSION: u16 = 1;
pub const MAX_FILE_BYTES: usize = 16_777_216;
const HEADER_LEN: usize = 2 + 3 * 4 + 16 + 24;
const PRODUCTION_PARAMS: KdfParams = KdfParams {
    m_kib: 262_144,
    t: 3,
    p: 1,
};

#[derive(Clone, Copy)]
struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl KdfParams {
    fn key(self, password: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        #[cfg(test)]
        KDF_CALLS.with(|calls| calls.set(calls.get() + 1));
        let params = Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|_| Error::InvalidKeystore)?;
        let mut key = Zeroizing::new([0; 32]);
        // Argon2's internally allocated Blocks are deallocated without wiping.
        // Supply zeroizing memory, including on early errors.
        let mut blocks = Zeroizing::new(Vec::new());
        blocks
            .try_reserve_exact(params.block_count())
            .map_err(|_| Error::Crypto)?;
        blocks.resize(params.block_count(), Block::new());
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                salt,
                key.as_mut(),
                blocks.as_mut_slice(),
            )
            .map_err(|_| Error::Crypto)?;
        Ok(key)
    }

    fn header(self, salt: &[u8; 16], nonce: &[u8; 24]) -> Vec<u8> {
        let mut header = Vec::with_capacity(HEADER_LEN);
        nbe_min::put_u16(&mut header, VERSION);
        nbe_min::put_u32(&mut header, self.m_kib);
        nbe_min::put_u32(&mut header, self.t);
        nbe_min::put_u32(&mut header, self.p);
        nbe_min::put_fixed(&mut header, salt);
        nbe_min::put_fixed(&mut header, nonce);
        header
    }
}

/// Encrypt an NBE wallet payload using the production Argon2id parameters.
/// The password is used as the entered UTF-8 bytes.
pub fn encrypt(password: &str, wallet_nbe: &[u8]) -> Result<Vec<u8>> {
    encrypt_with(password, wallet_nbe, |_| Ok(()))
}

/// Encrypt with a work checkpoint before each expensive operation. The
/// authentication checkpoint runs after the key derivation completes.
pub fn encrypt_with<E: From<Error>>(
    password: &str,
    wallet_nbe: &[u8],
    charge: impl FnMut(Work) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    encrypt_checked(password, wallet_nbe, PRODUCTION_PARAMS, charge)
}

/// Decrypt a canonical v1 file. The returned payload is cleared on drop.
pub fn decrypt(password: &str, file: &[u8]) -> Result<Secret<Vec<u8>>> {
    decrypt_with_params(password, file, PRODUCTION_PARAMS)
}

#[cfg(test)]
fn encrypt_with_params(password: &str, wallet_nbe: &[u8], params: KdfParams) -> Result<Vec<u8>> {
    encrypt_checked(password, wallet_nbe, params, |_| Ok(()))
}

fn encrypt_checked<E: From<Error>>(
    password: &str,
    wallet_nbe: &[u8],
    params: KdfParams,
    mut charge: impl FnMut(Work) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    let (ciphertext_len, _) = sizes(wallet_nbe.len())?;
    let salt = *random_bytes::<16>()?;
    let nonce = *random_bytes::<24>()?;
    charge(Work::Argon2)?;
    let key = params.key(password, &salt)?;
    charge(Work::Authenticate(ciphertext_len))?;
    let mut file = params.header(&salt, &nonce);
    let ciphertext = symmetric::encrypt(&key, &nonce, &file, wallet_nbe)?;
    nbe_min::put_bytes(&mut file, &ciphertext);
    Ok(file)
}

/// Return the canonical encrypted file length, including framing and tag.
pub fn file_size(payload: usize) -> Result<usize> {
    sizes(payload).map(|(_, file_len)| file_len)
}

fn sizes(payload: usize) -> Result<(usize, usize)> {
    let ciphertext_len = payload
        .checked_add(symmetric::TAG_LEN)
        .ok_or(Error::InvalidKeystore)?;
    let count_len = ((usize::BITS - ciphertext_len.leading_zeros()).div_ceil(7)).max(1) as usize;
    let file_len = HEADER_LEN
        .checked_add(count_len)
        .and_then(|len| len.checked_add(ciphertext_len))
        .filter(|&len| len <= MAX_FILE_BYTES)
        .ok_or(Error::InvalidKeystore)?;
    Ok((ciphertext_len, file_len))
}

fn decrypt_with_params(password: &str, file: &[u8], params: KdfParams) -> Result<Secret<Vec<u8>>> {
    decrypt_checked(password, file, params, |_| Ok(()))
}

/// Authenticate with the production parameters, reserving work only after framing
/// is valid. The callback runs immediately before the KDF and authentication.
pub fn decrypt_with<E: From<Error>>(
    password: &str,
    file: &[u8],
    charge: impl FnMut(Work) -> std::result::Result<(), E>,
) -> std::result::Result<Secret<Vec<u8>>, E> {
    decrypt_checked(password, file, PRODUCTION_PARAMS, charge)
}

pub enum Work {
    Argon2,
    Authenticate(usize),
}

/// Check the canonical v1 framing before adopting a standalone file.
/// Authentication still requires decryption with the password.
pub fn check_framing(file: &[u8]) -> Result<()> {
    framing(file, PRODUCTION_PARAMS).map(drop)
}

fn decrypt_checked<E: From<Error>>(
    password: &str,
    file: &[u8],
    params: KdfParams,
    mut charge: impl FnMut(Work) -> std::result::Result<(), E>,
) -> std::result::Result<Secret<Vec<u8>>, E> {
    let (header, salt, nonce, ciphertext) = framing(file, params)?;
    charge(Work::Argon2)?;
    let key = params.key(password, &salt)?;
    charge(Work::Authenticate(ciphertext.len()))?;
    Ok(symmetric::decrypt(&key, &nonce, header, ciphertext)?)
}

type Frame<'a> = (&'a [u8], [u8; 16], [u8; 24], &'a [u8]);

fn framing(file: &[u8], params: KdfParams) -> Result<Frame<'_>> {
    if file.len() > MAX_FILE_BYTES {
        return Err(Error::InvalidKeystore);
    }
    let (header, payload) = file
        .split_at_checked(HEADER_LEN)
        .ok_or(Error::InvalidKeystore)?;
    let mut reader = Reader::new(header);
    let version = reader.u16()?;
    let m_kib = reader.u32()?;
    let t = reader.u32()?;
    let p = reader.u32()?;
    if version != VERSION || m_kib != params.m_kib || t != params.t || p != params.p {
        return Err(Error::InvalidKeystore);
    }
    let salt = reader.fixed::<16>()?;
    let nonce = reader.fixed::<24>()?;
    reader.finish()?;
    let mut reader = Reader::new(payload);
    let ciphertext = reader.bytes(MAX_FILE_BYTES)?;
    reader.finish()?;
    if ciphertext.len() < symmetric::TAG_LEN {
        return Err(Error::InvalidKeystore);
    }
    Ok((header, salt, nonce, ciphertext))
}

/// Encrypt, fsync and atomically replace a wallet keystore with a mode-0600 file.
#[cfg(unix)]
pub fn write(path: &Path, password: &str, wallet_nbe: &[u8]) -> Result<()> {
    write_with(path, password, wallet_nbe, |_| Ok(()))
}

/// Save with checkpoints for storage accounting. An error at Staged leaves the
/// original destination intact. Published means the namespace changed, even if the
/// final directory sync later fails.
#[cfg(unix)]
pub enum SaveStage<'a> {
    Work(Work),
    Staged(&'a fs::Metadata),
    Published,
}

#[cfg(unix)]
pub fn write_with<E: From<Error>>(
    path: &Path,
    password: &str,
    wallet_nbe: &[u8],
    checkpoint: impl FnMut(SaveStage<'_>) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    save(path, password, wallet_nbe, SaveMode::Replace, checkpoint)
}

/// Publish a new keystore exclusively, even if a destination appears during staging.
#[cfg(unix)]
pub fn write_new_with<E: From<Error>>(
    path: &Path,
    password: &str,
    wallet_nbe: &[u8],
    checkpoint: impl FnMut(SaveStage<'_>) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    save(path, password, wallet_nbe, SaveMode::New, checkpoint)
}

#[cfg(unix)]
fn save<E: From<Error>>(
    path: &Path,
    password: &str,
    wallet_nbe: &[u8],
    mode: SaveMode,
    mut checkpoint: impl FnMut(SaveStage<'_>) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let ciphertext = encrypt_with(password, wallet_nbe, |work| {
        checkpoint(SaveStage::Work(work))
    })?;
    atomic_write(path, &ciphertext, mode, checkpoint, |parent| {
        fs::File::open(parent)?.sync_all()
    })
}

/// Read and decrypt a wallet file.
pub fn read(path: &Path, password: &str) -> Result<Secret<Vec<u8>>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| Error::Io)?
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    decrypt(password, &bytes)
}

#[cfg(unix)]
enum SaveMode {
    New,
    Replace,
}

#[cfg(unix)]
fn atomic_write<E: From<Error>>(
    path: &Path,
    ciphertext: &[u8],
    mode: SaveMode,
    mut checkpoint: impl FnMut(SaveStage<'_>) -> std::result::Result<(), E>,
    sync_directory: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::result::Result<(), E> {
    use std::{
        fs::{OpenOptions, Permissions},
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // A random same-directory name and create_new prevent following a pre-existing link.
    let suffix = u128::from_le_bytes(*random_bytes::<16>()?);
    let temp_path = parent.join(format!(".nacre-keystore-{suffix:032x}.tmp"));
    let mut temp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|_| Error::Io)?;

    struct RemoveStaging<'a>(Option<&'a Path>);
    impl Drop for RemoveStaging<'_> {
        fn drop(&mut self) {
            if let Some(path) = self.0 {
                let _ = fs::remove_file(path);
            }
        }
    }

    let mut staging = RemoveStaging(Some(&temp_path));
    temp.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| Error::Io)?;
    temp.write_all(ciphertext).map_err(|_| Error::Io)?;
    temp.sync_all().map_err(|_| Error::Io)?;
    checkpoint(SaveStage::Staged(&temp.metadata().map_err(|_| Error::Io)?))?;
    drop(temp);
    let cleanup = match mode {
        SaveMode::New => {
            fs::hard_link(&temp_path, path).map_err(|_| Error::Io)?;
            fs::remove_file(&temp_path)
        }
        SaveMode::Replace => {
            fs::rename(&temp_path, path).map_err(|_| Error::Io)?;
            Ok(())
        }
    };
    if cleanup.is_ok() {
        staging.0 = None;
    }
    let published = checkpoint(SaveStage::Published);
    sync_directory(parent).map_err(|_| Error::Io)?;
    cleanup.map_err(|_| Error::Io)?;
    published
}

#[cfg(test)]
thread_local! {
    static KDF_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only parameters, never accepted by the production decoder.
    const FAST: KdfParams = KdfParams {
        m_kib: 32,
        t: 1,
        p: 1,
    };

    #[test]
    fn cancellation_after_key_derivation_returns_no_ciphertext() {
        let calls = || KDF_CALLS.with(|count| count.get());
        let before = calls();
        let mut checkpoints = 0;
        let result = encrypt_checked("fixture", b"wallet fixture", FAST, |work| {
            checkpoints += 1;
            match work {
                Work::Argon2 => {
                    assert_eq!(calls(), before);
                    Ok(())
                }
                Work::Authenticate(_) => {
                    assert_eq!(calls(), before + 1);
                    Err(Error::Io)
                }
            }
        });
        assert_eq!(result, Err(Error::Io));
        assert_eq!(checkpoints, 2);
    }

    #[cfg(unix)]
    #[test]
    fn new_file_never_replaces_a_late_destination() {
        let suffix = u128::from_le_bytes(*random_bytes::<16>().unwrap());
        let dir = std::env::temp_dir().join(format!("nacre-late-{suffix:032x}"));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("wallet.nbe");
        let staged = encrypt_with_params("fixture", b"new wallet fixture", FAST).unwrap();
        let result = atomic_write(
            &path,
            &staged,
            SaveMode::New,
            |stage| {
                match stage {
                    SaveStage::Staged(_) => fs::write(&path, b"late file").unwrap(),
                    SaveStage::Published => panic!("a late destination was replaced"),
                    SaveStage::Work(_) => unreachable!(),
                }
                Ok(())
            },
            |_| panic!("publication did not occur"),
        );
        assert_eq!(result, Err(Error::Io));
        assert_eq!(fs::read(&path).unwrap(), b"late file");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_error_leaves_complete_replacement() {
        let suffix = u128::from_le_bytes(*random_bytes::<16>().unwrap());
        let dir = std::env::temp_dir().join(format!("nacre-replacement-{suffix:032x}"));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("wallet.nbe");
        let before = encrypt_with_params("fixture", b"before", FAST).unwrap();
        let after = encrypt_with_params("fixture", b"after", FAST).unwrap();
        fs::write(&path, &before).unwrap();
        let result = atomic_write(
            &path,
            &after,
            SaveMode::Replace,
            |_| Ok(()),
            |parent| {
                assert_eq!(parent, dir);
                assert!(fs::read(&path).unwrap() == after);
                Err(std::io::Error::other("directory sync fixture"))
            },
        );
        assert_eq!(result, Err(Error::Io));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(
            decrypt_with_params("fixture", &fs::read(&path).unwrap(), FAST)
                .unwrap()
                .expose()
                == b"after"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn roundtrip_and_every_byte_authenticated() {
        let password = "test password";
        let wallet_nbe = b"fixture wallet payload";
        let file = encrypt_with_params(password, wallet_nbe, FAST).unwrap();
        let decoded = decrypt_with_params(password, &file, FAST).unwrap();
        assert!(decoded.expose() == wallet_nbe);
        assert_eq!(format!("{decoded:?}"), "Secret([REDACTED])");
        assert!(decrypt_with_params("wrong", &file, FAST).is_err());
        assert!(decrypt(password, &file).is_err());
        assert_ne!(
            file,
            encrypt_with_params(password, wallet_nbe, FAST).unwrap()
        );
        for index in 0..file.len() {
            let mut changed = file.clone();
            changed[index] ^= 1;
            assert!(
                decrypt_with_params(password, &changed, FAST).is_err(),
                "accepted mutation at byte {index}"
            );
        }
        for end in 0..file.len() {
            assert!(decrypt_with_params(password, &file[..end], FAST).is_err());
        }
        let mut trailing = file.clone();
        trailing.push(0);
        assert!(decrypt_with_params(password, &trailing, FAST).is_err());
        let mut nonminimal = file;
        nonminimal[HEADER_LEN] |= 0x80;
        nonminimal.insert(HEADER_LEN + 1, 0);
        assert!(decrypt_with_params(password, &nonminimal, FAST).is_err());
    }

    #[test]
    fn canonical_header_is_used_as_associated_data() {
        use chacha20poly1305::{
            XChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };

        let payload = b"NBE fixture";
        let password = "fixture password";
        let file = encrypt_with_params(password, payload, FAST).unwrap();
        // Files start with the little-endian v1 format and the three u32 KDF parameters.
        assert_eq!(&file[..14], &[1, 0, 32, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        let salt = &file[14..30];
        let nonce: [u8; 24] = file[30..54].try_into().unwrap();
        assert_eq!(usize::from(file[54]), payload.len() + 16);
        let params = Params::new(32, 1, 1, Some(32)).unwrap();
        let mut key = Zeroizing::new([0; 32]);
        let mut memory = Zeroizing::new(vec![Block::new(); 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                salt,
                key.as_mut(),
                memory.as_mut_slice(),
            )
            .unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &file[55..],
                        aad: &file[..54],
                    },
                )
                .unwrap(),
        );
        assert!(plaintext.as_slice() == payload);
        assert!(
            cipher
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &file[55..],
                        aad: &file[..55]
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn production_header_requires_exact_kdf_parameters() {
        let header = PRODUCTION_PARAMS.header(&[0; 16], &[0; 24]);
        for (start, name, value) in [
            (2, "Argon2 memory in KiB", PRODUCTION_PARAMS.m_kib),
            (6, "Argon2 passes", PRODUCTION_PARAMS.t),
            (10, "Argon2 lanes", PRODUCTION_PARAMS.p),
        ] {
            for measured in [value - 1, value, value + 1] {
                let mut file = header.clone();
                file[start..start + 4].copy_from_slice(&measured.to_le_bytes());
                nbe_min::put_bytes(&mut file, &[0; symmetric::TAG_LEN]);
                let mut admitted = false;
                let result = decrypt_with("fixture", &file, |work| {
                    assert!(matches!(work, Work::Argon2));
                    admitted = true;
                    Err(Error::Io)
                });
                println!(
                    "{name} {measured}, expected KDF admission {}, observed {admitted}",
                    measured == value,
                );
                assert_eq!(admitted, measured == value);
                assert_eq!(
                    result.err(),
                    Some(if admitted {
                        Error::Io
                    } else {
                        Error::InvalidKeystore
                    })
                );
            }
        }
    }

    #[test]
    fn bounds_and_framing_are_checked_before_kdf() {
        let password = "boundary password";
        let calls = || KDF_CALLS.with(|count| count.get());
        let mut payload = vec![0; 16_777_143];
        let before = calls();
        assert!(matches!(
            encrypt(password, &payload),
            Err(Error::InvalidKeystore)
        ));
        assert_eq!(calls(), before);
        payload.pop();
        let file = encrypt(password, &payload).unwrap();
        assert_eq!(file.len(), MAX_FILE_BYTES);
        assert_eq!(calls(), before + 1);
        assert!(decrypt(password, &file).unwrap().expose() == &payload);
        assert_eq!(calls(), before + 2);

        let before = calls();
        // The extra byte is part of the canonically counted ciphertext.
        // Its tag need never be examined, since the total exceeds the file cap.
        let mut oversized = PRODUCTION_PARAMS.header(&[0; 16], &[0; 24]);
        nbe_min::put_bytes(
            &mut oversized,
            &vec![0; payload.len() + symmetric::TAG_LEN + 1],
        );
        assert_eq!(oversized.len(), MAX_FILE_BYTES + 1);
        assert!(decrypt(password, &oversized).is_err());
        assert_eq!(calls(), before);

        let mut short_tag = FAST.header(&[0; 16], &[0; 24]);
        nbe_min::put_bytes(&mut short_tag, &[0; 15]);
        let mut nonminimal_count = FAST.header(&[0; 16], &[0; 24]);
        nonminimal_count.extend_from_slice(&[0x90, 0]);
        nonminimal_count.extend_from_slice(&[0; 16]);
        let mut huge_count = FAST.header(&[0; 16], &[0; 24]);
        huge_count.extend_from_slice(&[0x81, 0x80, 0x80, 0x08]);
        let mut truncated = FAST.header(&[0; 16], &[0; 24]);
        truncated.push(16);
        truncated.extend_from_slice(&[0; 15]);
        let mut trailing = FAST.header(&[0; 16], &[0; 24]);
        nbe_min::put_bytes(&mut trailing, &[0; 16]);
        trailing.push(0);
        let mut malformed = vec![short_tag, nonminimal_count, huge_count, truncated, trailing];
        for offset in [0, 2, 6, 10] {
            let mut bad = FAST.header(&[0; 16], &[0; 24]);
            bad[offset] ^= 1;
            nbe_min::put_bytes(&mut bad, &[0; 16]);
            malformed.push(bad);
        }
        for bad in malformed {
            assert!(decrypt_with_params(password, &bad, FAST).is_err());
        }
        assert!(decrypt(password, &file[..file.len() - 1]).is_err());
        assert!(decrypt_with_params(password, &file, FAST).is_err());
        assert_eq!(calls(), before);

        let suffix = u128::from_le_bytes(*random_bytes::<16>().unwrap());
        let path = std::env::temp_dir().join(format!("nacre-keystore-limit-{suffix:032x}.nbe"));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        fs::write(&path, &file).unwrap();
        assert!(read(&path, password).unwrap().expose() == &payload);
        assert_eq!(calls(), before + 1);
        fs::write(&path, &oversized).unwrap();
        assert!(read(&path, password).is_err());
        assert_eq!(calls(), before + 1);
    }

    #[test]
    fn password_bytes_are_not_normalized() {
        let file = encrypt_with_params("é", b"public fixture", FAST).unwrap();
        assert!(decrypt_with_params("é", &file, FAST).unwrap().expose() == b"public fixture");
        assert!(decrypt_with_params("e\u{301}", &file, FAST).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_replacement_and_production_roundtrip() {
        use std::os::unix::fs::PermissionsExt;

        let suffix = u128::from_le_bytes(*random_bytes::<16>().unwrap());
        let directory = std::env::temp_dir().join(format!("nacre-keystore-test-{suffix:032x}"));
        fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("wallet.nbe");
        fs::write(&path, b"old content").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write(&path, "test password", b"wallet fixture").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        let encoded = fs::read(&path).unwrap();
        assert_eq!(&encoded[..14], &[1, 0, 0, 0, 4, 0, 3, 0, 0, 0, 1, 0, 0, 0]);
        assert!(read(&path, "test password").unwrap().expose() == b"wallet fixture");
    }
}
