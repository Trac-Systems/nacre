//! OS-protected custody of one small machine secret.
//!
//! A [`Store`] seals a secret under a 32-byte name and opens it again
//! without any typed input. The name binds the secret to what the caller
//! keeps it for, such as one key in one directory. The backends are the
//! login Keychain on macOS, systemd credentials on Linux and the current
//! user's protected storage (DPAPI) on Windows. None of them asks the user:
//! a locked or unavailable store refuses instead.
//!
//! [`Store::seal`] returns the bytes the caller keeps beside its own files.
//! The Keychain holds the secret itself and returns none; the other two
//! return the sealed blob, which only this machine (and, on Windows, this
//! user) can open.

use std::io;

pub use zeroize::Zeroizing;

/// The largest secret a store seals.
pub const MAX_SECRET_BYTES: usize = 256;

/// The largest sealed blob a store returns or accepts.
pub const MAX_SEALED_BYTES: usize = 16 * 1024;

/// Which store sealed a secret. The value is recorded beside the sealed
/// bytes, so a record from another backend is refused, never misread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    /// The macOS login Keychain.
    Keychain,
    /// A systemd credential under the host key.
    SystemCredential,
    /// A systemd credential under the calling user's key.
    UserCredential,
    /// Windows protected storage for the current user.
    ProtectedStorage,
    /// A store that exists only in tests.
    Test,
}

impl Backend {
    pub const fn tag(self) -> u8 {
        match self {
            Self::Keychain => 1,
            Self::SystemCredential => 2,
            Self::UserCredential => 3,
            Self::ProtectedStorage => 4,
            Self::Test => 0xff,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Keychain),
            2 => Some(Self::SystemCredential),
            3 => Some(Self::UserCredential),
            4 => Some(Self::ProtectedStorage),
            0xff => Some(Self::Test),
            _ => None,
        }
    }
}

/// One OS-protected secret store.
pub trait Store: Send + Sync {
    /// The backend that seals and opens.
    fn backend(&self) -> Backend;

    /// Seal `secret` under `name`, replacing an earlier secret of the same
    /// name. The result is what the caller keeps for [`Store::open`].
    fn seal(&self, name: &[u8; 32], secret: &[u8]) -> io::Result<Vec<u8>>;

    /// Open the secret sealed under `name`. `sealed` is what
    /// [`Store::seal`] returned.
    fn open(&self, name: &[u8; 32], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>>;

    /// Forget the secret of `name`, where the store itself holds it.
    fn remove(&self, name: &[u8; 32]) -> io::Result<()>;
}

/// The store of this host. A host without one returns `Unsupported`.
pub fn system() -> io::Result<&'static dyn Store> {
    #[cfg(target_os = "macos")]
    {
        Ok(&keychain::Keychain)
    }
    #[cfg(target_os = "linux")]
    {
        linux::detect()
    }
    #[cfg(windows)]
    {
        Ok(&dpapi::ProtectedStorage)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The lowercase hex text of a name, for stores that key items by text.
pub fn name_text(name: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(64);
    for byte in name {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn check_secret(secret: &[u8]) -> io::Result<()> {
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod keychain {
    //! Generic password items of the login Keychain. The calls never ask
    //! the user: a locked Keychain or an access prompt is a refusal.

    use std::{
        ffi::{c_char, c_void},
        io,
    };

    use zeroize::Zeroizing;

    use super::{Backend, MAX_SECRET_BYTES, Store, check_secret, name_text};

    type OsStatus = i32;
    const NOT_FOUND: OsStatus = -25300;
    const SERVICE: &str = "nacre mining signer";

    #[link(name = "Security", kind = "framework")]
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> OsStatus;
        fn SecKeychainAddGenericPassword(
            keychain: *mut c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            password_length: u32,
            password: *const c_void,
            item: *mut *mut c_void,
        ) -> OsStatus;
        fn SecKeychainFindGenericPassword(
            keychains: *const c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            password_length: *mut u32,
            password: *mut *mut c_void,
            item: *mut *mut c_void,
        ) -> OsStatus;
        fn SecKeychainItemFreeContent(attributes: *mut c_void, data: *mut c_void) -> OsStatus;
        fn SecKeychainItemDelete(item: *mut c_void) -> OsStatus;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn CFRelease(object: *const c_void);
    }

    fn status(code: OsStatus) -> io::Result<()> {
        match code {
            0 => Ok(()),
            NOT_FOUND => Err(io::ErrorKind::NotFound.into()),
            other => Err(io::Error::other(format!("keychain status {other}"))),
        }
    }

    fn no_prompt() -> io::Result<()> {
        // SAFETY: The call takes a plain flag and changes only this
        // process's Keychain prompt policy.
        #[allow(unsafe_code)]
        status(unsafe { SecKeychainSetUserInteractionAllowed(0) })
    }

    fn length(text: &str) -> io::Result<u32> {
        u32::try_from(text.len()).map_err(|_| io::ErrorKind::InvalidInput.into())
    }

    /// Find the item of `account`; `read` also copies its secret.
    #[allow(unsafe_code)]
    fn find(account: &str, read: bool) -> io::Result<(Option<Zeroizing<Vec<u8>>>, *mut c_void)> {
        no_prompt()?;
        let mut size = 0u32;
        let mut data = std::ptr::null_mut();
        let mut item = std::ptr::null_mut();
        // SAFETY: Service and account point at live UTF-8 bytes of the
        // given lengths. The out pointers are valid locals; the secret is
        // requested only when `read` is set.
        let code = unsafe {
            SecKeychainFindGenericPassword(
                std::ptr::null(),
                length(SERVICE)?,
                SERVICE.as_ptr().cast(),
                length(account)?,
                account.as_ptr().cast(),
                if read {
                    &raw mut size
                } else {
                    std::ptr::null_mut()
                },
                if read {
                    &raw mut data
                } else {
                    std::ptr::null_mut()
                },
                &raw mut item,
            )
        };
        status(code)?;
        let secret = if read && !data.is_null() {
            let size = usize::try_from(size).unwrap_or(usize::MAX);
            let copied = (size <= MAX_SECRET_BYTES).then(|| {
                // SAFETY: The Keychain returned `size` readable bytes at
                // `data`, freed below.
                Zeroizing::new(
                    unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size) }.to_vec(),
                )
            });
            // SAFETY: `data` came from this lookup and is freed once.
            unsafe { SecKeychainItemFreeContent(std::ptr::null_mut(), data) };
            Some(copied.ok_or(io::ErrorKind::InvalidData)?)
        } else {
            None
        };
        Ok((secret, item))
    }

    #[allow(unsafe_code)]
    fn release(item: *mut c_void) {
        if !item.is_null() {
            // SAFETY: The lookup returned one owned reference to the item.
            unsafe { CFRelease(item.cast_const()) };
        }
    }

    pub(super) struct Keychain;

    impl Store for Keychain {
        fn backend(&self) -> Backend {
            Backend::Keychain
        }

        #[allow(unsafe_code)]
        fn seal(&self, name: &[u8; 32], secret: &[u8]) -> io::Result<Vec<u8>> {
            check_secret(secret)?;
            self.remove(name)?;
            let account = name_text(name);
            let size = u32::try_from(secret.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            // SAFETY: All pointers refer to live bytes of the given
            // lengths. A null keychain is the default one and no item
            // reference is returned.
            let code = unsafe {
                SecKeychainAddGenericPassword(
                    std::ptr::null_mut(),
                    length(SERVICE)?,
                    SERVICE.as_ptr().cast(),
                    length(&account)?,
                    account.as_ptr().cast(),
                    size,
                    secret.as_ptr().cast(),
                    std::ptr::null_mut(),
                )
            };
            status(code)?;
            Ok(Vec::new())
        }

        fn open(&self, name: &[u8; 32], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
            if !sealed.is_empty() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let (secret, item) = find(&name_text(name), true)?;
            release(item);
            secret.ok_or_else(|| io::ErrorKind::InvalidData.into())
        }

        #[allow(unsafe_code)]
        fn remove(&self, name: &[u8; 32]) -> io::Result<()> {
            let item = match find(&name_text(name), false) {
                Ok((_, item)) => item,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            // SAFETY: The item reference came from the lookup above and is
            // released after the delete.
            let code = unsafe { SecKeychainItemDelete(item) };
            release(item);
            status(code)
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    //! systemd credentials. A service that loads the credential itself
    //! (`LoadCredentialEncrypted=`) finds it in `$CREDENTIALS_DIRECTORY`;
    //! otherwise `systemd-creds` decrypts the sealed blob. Root seals under
    //! the host key; other users under their own user key.

    use std::{
        io::{self, Read, Write},
        path::Path,
        process::{Command, Stdio},
        sync::OnceLock,
    };

    use zeroize::Zeroizing;

    use super::{Backend, MAX_SEALED_BYTES, MAX_SECRET_BYTES, Store, check_secret, name_text};

    const TOOLS: [&str; 2] = ["/usr/bin/systemd-creds", "/bin/systemd-creds"];

    pub(super) struct Credential {
        tool: &'static str,
        backend: Backend,
    }

    static STORE: OnceLock<Option<Credential>> = OnceLock::new();

    pub(super) fn detect() -> io::Result<&'static dyn Store> {
        let store = STORE.get_or_init(|| {
            let tool = TOOLS.into_iter().find(|tool| Path::new(tool).is_file())?;
            // The owner of this process's own entry is its effective user.
            let root = std::fs::metadata("/proc/self")
                .map(|metadata| std::os::unix::fs::MetadataExt::uid(&metadata) == 0)
                .unwrap_or(false);
            let backend = if root {
                Backend::SystemCredential
            } else {
                Backend::UserCredential
            };
            Some(Credential { tool, backend })
        });
        store
            .as_ref()
            .map(|store| store as &dyn Store)
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    /// Credential names are short and printable.
    fn credential_name(name: &[u8; 32]) -> String {
        format!("nacre-mining-{}", &name_text(name)[..32])
    }

    impl Credential {
        fn run(
            &self,
            verb: &str,
            name: &[u8; 32],
            input: &[u8],
            max: usize,
        ) -> io::Result<Zeroizing<Vec<u8>>> {
            let mut command = Command::new(self.tool);
            if self.backend == Backend::UserCredential {
                command.arg("--user");
            }
            let mut child = command
                .arg(verb)
                .arg(format!("--name={}", credential_name(name)))
                .arg("-")
                .arg("-")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let mut stdin = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
            let wrote = stdin.write_all(input);
            drop(stdin);
            let mut output = Zeroizing::new(Vec::new());
            let read = child
                .stdout
                .take()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .take(u64::try_from(max).unwrap_or(u64::MAX) + 1)
                .read_to_end(&mut output);
            let status = child.wait()?;
            wrote?;
            read?;
            if !status.success() {
                return Err(io::Error::other("the credential tool refused"));
            }
            if output.is_empty() || output.len() > max {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(output)
        }
    }

    impl Store for Credential {
        fn backend(&self) -> Backend {
            self.backend
        }

        fn seal(&self, name: &[u8; 32], secret: &[u8]) -> io::Result<Vec<u8>> {
            check_secret(secret)?;
            Ok(self
                .run("encrypt", name, secret, MAX_SEALED_BYTES)?
                .to_vec())
        }

        fn open(&self, name: &[u8; 32], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
            if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
                let path = Path::new(&dir).join(credential_name(name));
                match std::fs::File::open(&path) {
                    Ok(file) => {
                        let mut secret = Zeroizing::new(Vec::new());
                        file.take(u64::try_from(MAX_SECRET_BYTES).unwrap_or(u64::MAX) + 1)
                            .read_to_end(&mut secret)?;
                        check_secret(&secret).map_err(|_| io::ErrorKind::InvalidData)?;
                        return Ok(secret);
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            self.run("decrypt", name, sealed, MAX_SECRET_BYTES)
        }

        fn remove(&self, _: &[u8; 32]) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(windows)]
mod dpapi {
    //! Windows protected storage of the current user. The name is the
    //! optional entropy, so a blob opens only under the name it was sealed
    //! for. No call shows a prompt.

    use std::io;

    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{Backend, MAX_SEALED_BYTES, MAX_SECRET_BYTES, Store, check_secret};

    pub(super) struct ProtectedStorage;

    fn blob(bytes: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    /// Copy and free one output blob of the protection calls.
    #[allow(unsafe_code)]
    fn take(output: CRYPT_INTEGER_BLOB, max: usize, wipe: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        let size = usize::try_from(output.cbData).unwrap_or(usize::MAX);
        let copied = (!output.pbData.is_null() && size <= max).then(|| {
            // SAFETY: The call returned `size` bytes at `pbData`, owned by
            // this process until LocalFree below.
            let bytes = unsafe { std::slice::from_raw_parts_mut(output.pbData, size) };
            let copy = Zeroizing::new(bytes.to_vec());
            if wipe {
                bytes.zeroize();
            }
            copy
        });
        if !output.pbData.is_null() {
            // SAFETY: The buffer was allocated by the call for this process.
            unsafe { LocalFree(output.pbData.cast()) };
        }
        copied.ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    impl Store for ProtectedStorage {
        fn backend(&self) -> Backend {
            Backend::ProtectedStorage
        }

        #[allow(unsafe_code)]
        fn seal(&self, name: &[u8; 32], secret: &[u8]) -> io::Result<Vec<u8>> {
            check_secret(secret)?;
            let input = blob(secret)?;
            let entropy = blob(name)?;
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            // SAFETY: Input and entropy borrow live slices that the call
            // only reads. The output is a valid local filled by the call.
            let done = unsafe {
                CryptProtectData(
                    &raw const input,
                    std::ptr::null(),
                    &raw const entropy,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &raw mut output,
                )
            };
            if done == 0 {
                let error = io::Error::last_os_error();
                let _ = take(output, 0, false);
                return Err(error);
            }
            Ok(take(output, MAX_SEALED_BYTES, false)?.to_vec())
        }

        #[allow(unsafe_code)]
        fn open(&self, name: &[u8; 32], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
            if sealed.is_empty() || sealed.len() > MAX_SEALED_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let input = blob(sealed)?;
            let entropy = blob(name)?;
            let mut output = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            // SAFETY: As in `seal`; no description is requested.
            let done = unsafe {
                CryptUnprotectData(
                    &raw const input,
                    std::ptr::null_mut(),
                    &raw const entropy,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &raw mut output,
                )
            };
            if done == 0 {
                let error = io::Error::last_os_error();
                let _ = take(output, 0, true);
                return Err(error);
            }
            take(output, MAX_SECRET_BYTES, true)
        }

        fn remove(&self, _: &[u8; 32]) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_tags_round_trip() {
        for backend in [
            Backend::Keychain,
            Backend::SystemCredential,
            Backend::UserCredential,
            Backend::ProtectedStorage,
            Backend::Test,
        ] {
            assert_eq!(Backend::from_tag(backend.tag()), Some(backend));
        }
        assert_eq!(Backend::from_tag(0), None);
        assert_eq!(name_text(&[0xab; 32]).len(), 64);
    }

    /// Writes one item to the login Keychain of the user running the test
    /// and removes it again. Run by hand: `--ignored`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "uses the login Keychain of the user running the test"]
    fn the_keychain_seals_opens_and_removes() {
        let store = system().unwrap();
        let name = [0x5a; 32];
        assert!(store.seal(&name, b"one secret").unwrap().is_empty());
        assert_eq!(store.open(&name, &[]).unwrap().as_slice(), b"one secret");
        assert_eq!(
            store
                .seal(&name, b"replaced")
                .map(|sealed| sealed.len())
                .unwrap(),
            0
        );
        assert_eq!(store.open(&name, &[]).unwrap().as_slice(), b"replaced");
        store.remove(&name).unwrap();
        assert_eq!(
            store.open(&name, &[]).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
