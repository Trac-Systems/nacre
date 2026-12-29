//! Opt-in OS-protected custody of the mining-only key (spec 09 §4).
//!
//! `mining key-create` asks once whether this host keeps the key's seeds in
//! its OS-protected store. A yes writes [`RECORD`] into the mining host
//! directory: the store's backend, the name the seeds are sealed under and
//! what the store returned. The name binds the seeds to this data directory
//! and this key, so a copied directory or a replaced key does not open.
//! Without the record no start consults the store; the terminal start asks
//! for the password and an unattended start stays locked. The opened key is
//! the same pinned signer: it signs only score attestations of its grant.

use std::io;

use nacre_codec::Hash;
use nacre_crypto::Secret;
use nacre_host::custody::{Backend, MAX_SEALED_BYTES, Store};

use super::super::{private, roots::Root};

pub(in crate::local) const RECORD: &str = "signer-custody-v1.nbe";
const VERSION: u16 = 1;
const HEADER_BYTES: usize = 2 + 1 + 32 + 4;
const NAME_CONTEXT: &str = "nacre 2026-12 mining signer custody v1";

/// Why the store did not open the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::local) enum Refusal {
    /// No opt-in for this directory.
    Absent,
    /// The record belongs to another directory, key or store.
    Foreign,
    /// The store is missing, locked or refused.
    Unavailable,
}

/// The store name of `key`'s seeds in the data directory `data`.
pub(in crate::local) fn name(data: &Hash, key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(NAME_CONTEXT);
    hasher.update(data);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

/// Seal `seeds` of `key` and record the opt-in in `dir`.
pub(in crate::local) fn seal(
    dir: &Root,
    store: &dyn Store,
    data: &Hash,
    key: &[u8],
    seeds: &[u8],
) -> io::Result<()> {
    let name = name(data, key);
    let sealed = store.seal(&name, seeds)?;
    let length = u32::try_from(sealed.len())
        .ok()
        .filter(|_| sealed.len() <= MAX_SEALED_BYTES)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut record = Vec::with_capacity(HEADER_BYTES + sealed.len());
    record.extend(VERSION.to_le_bytes());
    record.push(store.backend().tag());
    record.extend(name);
    record.extend(length.to_le_bytes());
    record.extend(sealed);
    private::replace_durable(dir, RECORD, &record)
}

/// Remove the opt-in of `dir` and what the store holds for it.
pub(in crate::local) fn forget(
    dir: &Root,
    store: &dyn Store,
    data: &Hash,
    key: &[u8],
) -> io::Result<()> {
    match private::remove(dir, RECORD) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    store.remove(&name(data, key))
}

/// The seeds of `key` from the store, when this directory opted in.
pub(in crate::local) fn open(
    dir: &Root,
    store: &dyn Store,
    data: &Hash,
    key: &[u8],
) -> Result<Secret<Vec<u8>>, Refusal> {
    let max = u64::try_from(HEADER_BYTES + MAX_SEALED_BYTES).unwrap_or(u64::MAX);
    let record = match private::read(dir, RECORD, max) {
        Ok(record) => record,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Refusal::Absent),
        Err(_) => return Err(Refusal::Unavailable),
    };
    let (backend, sealed_name, sealed) = parse(&record).ok_or(Refusal::Foreign)?;
    if backend != store.backend() || sealed_name != name(data, key) {
        return Err(Refusal::Foreign);
    }
    let seeds = store
        .open(&sealed_name, sealed)
        .map_err(|_| Refusal::Unavailable)?;
    Ok(Secret::from_owned(seeds.to_vec()))
}

fn parse(record: &[u8]) -> Option<(Backend, [u8; 32], &[u8])> {
    let (header, sealed) = record.split_at_checked(HEADER_BYTES)?;
    let version = u16::from_le_bytes(header[..2].try_into().ok()?);
    let backend = Backend::from_tag(header[2])?;
    let name = header[3..35].try_into().ok()?;
    let length = u32::from_le_bytes(header[35..].try_into().ok()?);
    (version == VERSION && usize::try_from(length).ok()? == sealed.len())
        .then_some((backend, name, sealed))
}

/// Whether a start may ask the terminal for the stake key's password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::local) enum Unlock {
    /// `mining run` in the foreground terminal.
    Terminal,
    /// The page's control thread and a supervised restart: only the
    /// OS-protected store can open the key.
    Unattended,
}

/// Where the stake key comes from after the store answered.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::local) enum Source<S> {
    Sealed(S),
    /// The terminal asks for the password.
    Ask,
    /// The start mines without its signer and reports it.
    Locked,
}

pub(in crate::local) fn source<S>(unlock: Unlock, stored: Result<S, Refusal>) -> Source<S> {
    match (stored, unlock) {
        (Ok(seeds), _) => Source::Sealed(seeds),
        (Err(_), Unlock::Terminal) => Source::Ask,
        (Err(_), Unlock::Unattended) => Source::Locked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page's control thread never waits for a typed password: only
    /// the store opens a pinned grant's key there. The terminal asks only
    /// when the store did not open it.
    #[test]
    fn only_the_terminal_start_asks_for_the_stake_password() {
        for refusal in [Refusal::Absent, Refusal::Foreign, Refusal::Unavailable] {
            assert_eq!(
                source::<()>(Unlock::Unattended, Err(refusal)),
                Source::Locked
            );
            assert_eq!(source::<()>(Unlock::Terminal, Err(refusal)), Source::Ask);
        }
        assert_eq!(source(Unlock::Unattended, Ok(3)), Source::Sealed(3));
        assert_eq!(source(Unlock::Terminal, Ok(3)), Source::Sealed(3));
    }

    #[cfg(unix)]
    mod record {
        use std::{collections::HashMap, sync::Mutex};

        use nacre_host::custody::Zeroizing;

        use super::*;
        use crate::{
            local::roots::tests::TestTree,
            mining::signer::{LockedIdentity, SEALED_BYTES},
        };

        const PASSWORD: &str = "mining host password";

        /// A store that holds its secrets in memory, as the Keychain holds
        /// them outside the directory.
        struct MemoryStore {
            backend: Backend,
            items: Mutex<HashMap<[u8; 32], Vec<u8>>>,
        }

        impl MemoryStore {
            fn new() -> Self {
                Self {
                    backend: Backend::Test,
                    items: Mutex::default(),
                }
            }
        }

        impl Store for MemoryStore {
            fn backend(&self) -> Backend {
                self.backend
            }

            fn seal(&self, name: &[u8; 32], secret: &[u8]) -> io::Result<Vec<u8>> {
                self.items.lock().unwrap().insert(*name, secret.to_vec());
                Ok(b"sealed".to_vec())
            }

            fn open(&self, name: &[u8; 32], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
                if sealed != b"sealed" {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.items
                    .lock()
                    .unwrap()
                    .get(name)
                    .cloned()
                    .map(Zeroizing::new)
                    .ok_or_else(|| io::ErrorKind::NotFound.into())
            }

            fn remove(&self, name: &[u8; 32]) -> io::Result<()> {
                self.items.lock().unwrap().remove(name);
                Ok(())
            }
        }

        fn host() -> (TestTree, Root, LockedIdentity) {
            let tree = TestTree::new();
            let dir = Root::test_approved(&tree.0);
            (tree, dir, LockedIdentity::generate(PASSWORD).unwrap())
        }

        /// After the opt-in a restart opens the key from the store alone.
        #[test]
        fn a_sealed_stake_key_opens_without_its_password() {
            let (_tree, dir, identity) = host();
            let store = MemoryStore::new();
            let data = [4; 32];
            let seeds = identity.seeds(PASSWORD).unwrap();
            assert_eq!(seeds.expose().len(), SEALED_BYTES);
            seal(&dir, &store, &data, identity.public_key(), seeds.expose()).unwrap();
            drop(seeds);

            let opened = open(&dir, &store, &data, identity.public_key()).unwrap();
            let key = identity.open_seeds(opened.expose()).unwrap();
            assert_eq!(
                key.public_key().unwrap().to_nbe(),
                identity.public_key().to_vec()
            );
            let Source::Sealed(opened) = source(Unlock::Unattended, Ok(opened)) else {
                panic!("the store opens the key");
            };
            assert!(identity.open_seeds(opened.expose()).is_ok());
        }

        /// Without the opt-in no start consults the store, and an
        /// unattended start stays locked.
        #[test]
        fn an_unattended_start_refuses_without_opt_in() {
            let (_tree, dir, identity) = host();
            let store = MemoryStore::new();
            let data = [4; 32];
            // A store item without the directory's record is not an opt-in.
            let name = name(&data, identity.public_key());
            store
                .seal(&name, identity.seeds(PASSWORD).unwrap().expose())
                .unwrap();
            let stored = open(&dir, &store, &data, identity.public_key());
            assert_eq!(stored.as_ref().err(), Some(&Refusal::Absent));
            assert!(matches!(source(Unlock::Unattended, stored), Source::Locked));
        }

        /// The record opens only for its own directory, key and store, and
        /// answering no at key-create removes it.
        #[test]
        fn the_sealed_key_opens_only_where_it_was_sealed() {
            let (_tree, dir, identity) = host();
            let other = LockedIdentity::generate(PASSWORD).unwrap();
            let store = MemoryStore::new();
            let data = [4; 32];
            let seeds = identity.seeds(PASSWORD).unwrap();
            seal(&dir, &store, &data, identity.public_key(), seeds.expose()).unwrap();

            let refused =
                |store: &MemoryStore, data: &Hash, key: &[u8]| open(&dir, store, data, key).err();
            assert_eq!(
                refused(&store, &[5; 32], identity.public_key()),
                Some(Refusal::Foreign),
                "a copied data directory"
            );
            assert_eq!(
                refused(&store, &data, other.public_key()),
                Some(Refusal::Foreign),
                "a replaced key"
            );
            let mut keychain = MemoryStore::new();
            keychain.backend = Backend::Keychain;
            assert_eq!(
                refused(&keychain, &data, identity.public_key()),
                Some(Refusal::Foreign),
                "another backend"
            );
            // Seeds of another key never open this identity.
            let foreign = other.seeds(PASSWORD).unwrap();
            assert!(identity.open_seeds(foreign.expose()).is_err());
            // A store that lost its item refuses.
            store.items.lock().unwrap().clear();
            assert_eq!(
                refused(&store, &data, identity.public_key()),
                Some(Refusal::Unavailable)
            );
            seal(&dir, &store, &data, identity.public_key(), seeds.expose()).unwrap();
            forget(&dir, &store, &data, identity.public_key()).unwrap();
            assert!(store.items.lock().unwrap().is_empty());
            assert_eq!(
                refused(&store, &data, identity.public_key()),
                Some(Refusal::Absent)
            );
            // A damaged record is refused, never misread.
            private::replace_durable(&dir, RECORD, &[1, 0, 0xff]).unwrap();
            assert_eq!(
                refused(&store, &data, identity.public_key()),
                Some(Refusal::Foreign)
            );
        }
    }
}
