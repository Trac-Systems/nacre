//! Public wallet descriptors stored alongside the private keystore.

use super::*;

pub(crate) const WALLET_FILE: &str = "wallet.nbe";
const INDEX: [&str; 2] = ["wallet-accounts.0", "wallet-accounts.1"];
const MAX_BYTES: u64 = 32 + 3 + MAX_ACCOUNTS * (8 + 32 + 1 + 2 + MAX_LABEL as u64);
const MAX_INDEX_BYTES: u64 = MAX_BYTES + 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PublicAccount {
    pub(crate) net: Net,
    pub(crate) id: Hash,
    pub(crate) label: String,
    pub(crate) watch_only: bool,
}

impl From<&Descriptor<'_>> for PublicAccount {
    fn from(record: &Descriptor<'_>) -> Self {
        Self {
            net: record.account.net,
            id: record.account.id,
            label: record.label.as_str().into(),
            watch_only: record.fields.watch_only,
        }
    }
}

#[cfg(unix)]
fn read(directory: &File, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match LockedWallet::open_at(directory, name) {
        Ok(file) => file.0,
        Err(Error::NativeIo {
            kind: std::io::ErrorKind::NotFound,
            ..
        }) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut raw = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut raw)
        .map_err(Error::native_io)?;
    if raw.len() as u64 > limit {
        return Err(Error::InvalidFile);
    }
    Ok(Some(raw))
}

#[cfg(unix)]
fn wallet_digest(directory: &File) -> Result<Option<Hash>> {
    Ok(
        read(directory, WALLET_FILE, keystore::MAX_FILE_BYTES as u64)?
            .map(|bytes| *blake3::hash(&bytes).as_bytes()),
    )
}

/// The digest of the current keystore ciphertext. A Windows keystore is
/// published through its redo journal, so its current bytes are read there.
#[cfg(windows)]
fn wallet_digest(directory: &CustodyDir) -> Result<Option<Hash>> {
    let location = WindowsWallet::in_directory(directory.clone(), WALLET_FILE)?;
    let mut available = Available::unmetered();
    let source = match location.open_read(&mut available) {
        Ok(source) => source,
        Err(Error::NativeIo {
            kind: std::io::ErrorKind::NotFound,
            ..
        }) => return Ok(None),
        Err(error) => return Err(error),
    };
    let bytes = location.read_bytes(&source, &available)?;
    Ok(Some(*blake3::hash(&bytes).as_bytes()))
}

/// A private index or watch file, read whole up to `limit` bytes.
#[cfg(windows)]
fn read(directory: &CustodyDir, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let file =
        match directory.open_read(&Name::text(name).map_err(windows_io)?, ReaderShare::Pinned) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::native_io(error)),
        };
    let length = file
        .stamp()
        .and_then(|stamp| stamp.require_single_link())
        .map_err(Error::native_io)?
        .length;
    if length > limit {
        return Err(Error::InvalidFile);
    }
    let mut raw = vec![0; length as usize];
    file.io()
        .read_exact_at(0, &mut raw)
        .map_err(|error| Error::native_io(error.into()))?;
    Ok(Some(raw))
}

pub(crate) fn account_bytes(records: &[PublicAccount]) -> Result<Vec<u8>> {
    let mut bytes = VarU64(records.len() as u64).encode_to_vec();
    for record in records {
        record.net.network_id().encode(&mut bytes);
        record.net.fork_id().encode(&mut bytes);
        record.id.encode(&mut bytes);
        record.watch_only.encode(&mut bytes);
        Label::new(record.label.clone())?.encode(&mut bytes);
    }
    Ok(bytes)
}

fn decode_accounts(reader: &mut Reader<'_>) -> Result<Vec<PublicAccount>> {
    let count = bounded_count(reader, MAX_ACCOUNTS)?;
    reader.require(count * 42)?;
    let mut records = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    for _ in 0..count {
        let account = decode_account(reader)?;
        let watch_only = bool::decode(reader)?;
        let label = Label::decode(reader)?.as_str().into();
        if !seen.insert((account.net.network_id(), account.net.fork_id(), account.id)) {
            return Err(Error::DuplicateAccount);
        }
        records.push(PublicAccount {
            net: account.net,
            id: account.id,
            label,
            watch_only,
        });
    }
    Ok(records)
}

fn decode_account(reader: &mut Reader<'_>) -> Result<Account> {
    let net = Net::new(u32::decode(reader)?, u32::decode(reader)?)?;
    let id = Hash::decode(reader)?;
    Ok(Account { net, id })
}

fn finish(reader: &Reader<'_>) -> Result<()> {
    if reader.remaining() != 0 {
        return Err(Error::InvalidDescriptor);
    }
    Ok(())
}

fn index(directory: &CustodyDir, digest: Hash) -> Result<Option<(usize, Vec<PublicAccount>)>> {
    for (slot, name) in INDEX.into_iter().enumerate() {
        let raw = match read(directory, name, MAX_INDEX_BYTES) {
            Ok(Some(raw)) => raw,
            Ok(None) | Err(Error::InvalidFile) => continue,
            Err(error) => return Err(error),
        };
        let (bytes, checksum) = raw.split_at(raw.len().saturating_sub(32));
        if blake3::hash(bytes).as_bytes() != checksum {
            continue;
        }
        let Some(accounts) = bytes.strip_prefix(digest.as_slice()) else {
            continue;
        };
        let mut reader = Reader::new(accounts);
        if let Ok(records) = decode_accounts(&mut reader)
            && finish(&reader).is_ok()
        {
            return Ok(Some((slot, records)));
        }
    }
    Ok(None)
}

pub(super) const INDEX_OVERHEAD: usize = 64;

pub(super) fn initial_index_size(label: &Label) -> usize {
    INDEX_OVERHEAD + 1 + 8 + 32 + 1 + count_size(label.as_str().len()) + label.as_str().len()
}

/// Under the custody directory lock, leave the former index available until
/// the keystore rename makes the new ciphertext authoritative.
#[cfg(unix)]
pub(super) fn stage_index<'a>(
    directory: &'a File,
    ciphertext: &[u8],
    accounts: Vec<u8>,
) -> Result<(StagedWallet<'a>, &'static str, bool)> {
    let active = wallet_digest(directory)?
        .map(|digest| index(directory, digest))
        .transpose()?
        .flatten();
    let name = INDEX[active.map_or(0, |(slot, _)| 1 - slot)];
    let new = match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => false,
        Err(rustix::io::Errno::NOENT) => true,
        Err(error) => return Err(Error::native_io(error.into())),
    };
    let bytes = index_bytes(*blake3::hash(ciphertext).as_bytes(), accounts);
    Ok((StagedWallet::write(directory, &bytes)?, name, new))
}

/// The digest of the current keystore, if any, read through its journal.
#[cfg(windows)]
pub(super) fn current_digest(directory: &CustodyDir) -> Result<Option<Hash>> {
    wallet_digest(directory)
}

/// Under the custody lease and before the keystore save, publish the index of
/// the next ciphertext into the slot that does not hold the current keystore's
/// index, which stays valid until the save makes the new ciphertext current.
/// The caller holds no keystore lease, so `current` is read beforehand.
/// As on Unix, the publication is charged to the caller's allowance.
#[cfg(windows)]
pub(super) fn publish_next_index(
    directory: &CustodyDir,
    current: Option<Hash>,
    ciphertext: &[u8],
    accounts: &[PublicAccount],
    available: &mut Available,
) -> Result<()> {
    let active = current
        .map(|digest| index(directory, digest))
        .transpose()?
        .flatten();
    let slot = active.map_or(0, |(slot, _)| 1 - slot);
    let bytes = index_bytes(
        *blake3::hash(ciphertext).as_bytes(),
        account_bytes(accounts)?,
    );
    publish(directory, INDEX[slot], &bytes, Some(available))
}

fn index_bytes(digest: Hash, accounts: Vec<u8>) -> Vec<u8> {
    let mut bytes = digest.to_vec();
    bytes.extend(accounts);
    let checksum = blake3::hash(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    bytes
}

fn write_index(
    directory: &CustodyDir,
    slot: usize,
    digest: Hash,
    accounts: &[PublicAccount],
) -> Result<()> {
    replace(
        directory,
        INDEX[slot],
        &index_bytes(digest, account_bytes(accounts)?),
    )
}

pub(super) fn refresh_index(directory: &CustodyDir, accounts: &[PublicAccount]) -> Result<()> {
    let digest = wallet_digest(directory)?.ok_or(Error::InvalidFile)?;
    match index(directory, digest)? {
        Some((_, saved)) if saved == accounts => {}
        Some((slot, _)) => write_index(directory, slot, digest, accounts)?,
        None => write_index(directory, 0, digest, accounts)?,
    }
    Ok(())
}

/// Whether the directory holds a wallet keystore.
pub(crate) fn exists(directory: &CustodyDir) -> Result<bool> {
    Ok(wallet_digest(directory)?.is_some())
}

pub(crate) fn owned(directory: &CustodyDir) -> Result<Vec<PublicAccount>> {
    let Some(digest) = wallet_digest(directory)? else {
        return Ok(Vec::new());
    };
    index(directory, digest)?
        .map(|(_, accounts)| accounts)
        .ok_or(Error::InvalidFile)
}

#[derive(Default)]
pub(crate) struct WatchList {
    pub(crate) added: Vec<PublicAccount>,
    pub(crate) removed: Vec<Account>,
}

impl WatchList {
    pub(crate) fn len(&self) -> usize {
        self.added.len() + self.removed.len()
    }
}

#[cfg(unix)]
pub(crate) fn has_watch_lists(directory: &File) -> Result<bool> {
    let entries =
        rustix::fs::Dir::read_from(directory).map_err(|error| Error::native_io(error.into()))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::native_io(error.into()))?;
        if entry.file_name().to_bytes().starts_with(b"watch-") {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn watched(directory: &CustodyDir, principal: &str) -> Result<WatchList> {
    let Some(raw) = read(directory, &watch_file(principal), MAX_BYTES)? else {
        return Ok(WatchList::default());
    };
    let mut reader = Reader::new(&raw);
    let added = decode_accounts(&mut reader)?;
    let count = bounded_count(&mut reader, MAX_ACCOUNTS - added.len() as u64)?;
    reader.require(count * 40)?;
    let removed = (0..count)
        .map(|_| decode_account(&mut reader))
        .collect::<Result<_>>()?;
    finish(&reader)?;
    if added.iter().any(|account| !account.watch_only) {
        return Err(Error::InvalidFile);
    }
    Ok(WatchList { added, removed })
}

pub(crate) fn save_watched(
    directory: &CustodyDir,
    principal: &str,
    list: &WatchList,
) -> Result<()> {
    let mut bytes = account_bytes(&list.added)?;
    VarU64(list.removed.len() as u64).encode(&mut bytes);
    for account in &list.removed {
        account.net.network_id().encode(&mut bytes);
        account.net.fork_id().encode(&mut bytes);
        account.id.encode(&mut bytes);
    }
    replace(directory, &watch_file(principal), &bytes)
}

fn watch_file(principal: &str) -> String {
    format!("watch-{}", blake3::hash(principal.as_bytes()).to_hex())
}

#[cfg(unix)]
fn replace(directory: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let mut staged = StagedWallet::write(directory, bytes)?;
    rustix::fs::renameat(directory, staged.name.as_str(), directory, name)
        .map_err(|error| Error::native_io(error.into()))?;
    staged.linked = false;
    save_io(SaveStep::DirectorySync, || directory.sync_all())
}

#[cfg(windows)]
pub(crate) fn has_watch_lists(directory: &CustodyDir) -> Result<bool> {
    let mut found = false;
    directory
        .entries(|entry| {
            found |= entry
                .name
                .to_str()
                .is_some_and(|name| name.starts_with("watch-"));
            Ok(())
        })
        .map_err(Error::native_io)?;
    Ok(found)
}

/// Publish a whole private file in one rename under the directory's
/// publication lease, replacing the checked previous entry if any.
#[cfg(windows)]
fn replace(directory: &CustodyDir, name: &str, bytes: &[u8]) -> Result<()> {
    publish(directory, name, bytes, None)
}

/// [`replace`]. With an allowance, the publication is admitted before it
/// creates any entry and then debited: the file's allocation units, its entry
/// when the name is new, and the writer lease's entry when it is missing.
#[cfg(windows)]
fn publish(
    directory: &CustodyDir,
    name: &str,
    bytes: &[u8],
    available: Option<&mut Available>,
) -> Result<()> {
    use nacre_host::windows::commit::Stage;

    let target = Name::text(name).map_err(windows_io)?;
    let charged = match available {
        Some(available) => {
            let charge = publication_charge(directory, &target, bytes.len() as u64)?;
            available
                .storage_allowance()
                .check(charge)
                .map_err(windows_io)?;
            Some((available, charge))
        }
        None => None,
    };
    let lease = Lease::try_acquire_writer(directory)
        .map_err(windows_io)?
        .ok_or(Error::Busy)?;
    let previous = directory.probe(&target).map_err(windows_io)?;
    let mut stage = Stage::create(directory).map_err(windows_io)?;
    stage.write_at(0, bytes).map_err(windows_io)?;
    match previous {
        Some(previous) => stage
            .replace(directory, &target, previous.identity, &lease, &mut |_| {
                Ok(())
            })
            .map(drop),
        None => stage
            .publish_new(directory, &target, &mut |_| Ok(()))
            .map(drop),
    }
    .map_err(|failure| windows_io(failure.into()))?;
    if let Some((available, charge)) = charged {
        available.debit_storage(charge)?;
    }
    Ok(())
}

/// The caller charge for publishing `length` bytes as `target`, measured
/// before the writer lease is taken. The allocation is rounded up to whole
/// units, as the keystore journal charges its files.
#[cfg(windows)]
fn publication_charge(directory: &CustodyDir, target: &Name, length: u64) -> Result<StorageCharge> {
    let missing = |name: &Name| {
        directory
            .probe(name)
            .map(|entry| entry.is_none())
            .map_err(windows_io)
    };
    let lease = Name::text(PUBLISH_LEASE).map_err(windows_io)?;
    let handle = directory
        .handle()
        .try_clone_to_owned()
        .map_err(windows_io)?;
    let allocation_unit = DiskBudget::new(handle)
        .and_then(|budget| budget.measure())
        .map_err(windows_io)?
        .allocation_unit;
    Ok(StorageCharge {
        allocation_unit,
        allocation_units: length.div_ceil(allocation_unit.get()),
        entries: u64::from(missing(target)?) + u64::from(missing(&lease)?),
    })
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    struct Scratch(std::path::PathBuf, Option<Directory>);

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(self.1.take());
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch() -> Scratch {
        let parent = std::env::temp_dir();
        let name = format!("nacre-custody-{:016x}", getrandom::u64().unwrap());
        let directory = Directory::open(&parent)
            .unwrap()
            .create_private_child(&Name::text(&name).unwrap())
            .unwrap();
        Scratch(parent.join(name), Some(directory))
    }

    #[test]
    fn windows_custody_index_watch_lists_and_lease() {
        let scratch = scratch();
        let custody = scratch.1.as_ref().unwrap();
        let net = Net::new(4, 0).unwrap();
        assert_eq!(owned(custody), Ok(Vec::new()));
        assert_eq!(has_watch_lists(custody), Ok(false));

        let watch = PublicAccount {
            net,
            id: [7; 32],
            label: "watched".into(),
            watch_only: true,
        };
        let list = WatchList {
            added: vec![watch.clone()],
            removed: vec![Account { net, id: [8; 32] }],
        };
        save_watched(custody, "alice", &list).unwrap();
        assert_eq!(has_watch_lists(custody), Ok(true));
        let saved = watched(custody, "alice").unwrap();
        assert_eq!((saved.added, saved.removed), (list.added, list.removed));
        // A second save replaces the checked entry; another principal is apart.
        save_watched(custody, "alice", &WatchList::default()).unwrap();
        assert_eq!(watched(custody, "alice").unwrap().len(), 0);
        assert_eq!(watched(custody, "bob").unwrap().len(), 0);

        // A standalone keystore is read whole for its digest; the index for
        // that digest lists its accounts, and a stale index is not used.
        replace(custody, WALLET_FILE, b"standalone keystore bytes").unwrap();
        assert_eq!(owned(custody), Err(Error::InvalidFile));
        let local = PublicAccount {
            net,
            id: [9; 32],
            label: String::new(),
            watch_only: false,
        };
        let digest = *blake3::hash(b"standalone keystore bytes").as_bytes();
        write_index(custody, 1, [0; 32], &[watch]).unwrap();
        write_index(custody, 0, digest, std::slice::from_ref(&local)).unwrap();
        assert_eq!(owned(custody), Ok(vec![local.clone()]));
        refresh_index(custody, std::slice::from_ref(&local)).unwrap();
        assert_eq!(owned(custody), Ok(vec![local]));

        // The custody lease excludes a second custody writer.
        let held = lock_writer(custody).unwrap();
        assert!(matches!(lock_writer(custody), Err(Error::Busy)));
        drop(held);
        lock_writer(custody).unwrap();
    }
}
