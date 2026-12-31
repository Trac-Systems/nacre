use std::ffi::OsStr;

use nacre_crypto::Secret;
use subtle::ConstantTimeEq;

use super::*;

pub(crate) struct Chain<'a> {
    pub(crate) net: Net,
    pub(crate) used: &'a mut dyn FnMut(Hash) -> Result<bool>,
}

struct DefaultAccount {
    account: Account,
    rule: Vec<u8>,
}

impl DefaultAccount {
    fn derive(
        seed: &RecoverySeed,
        net: Net,
        index: u32,
        available: &mut Available,
    ) -> Result<Self> {
        available.charge(HYBRID_KEY_WORK)?;
        let key = seed.derive_hybrid(index, 0)?.public_key()?;
        let rule = AuthRule::Single(Box::new(key)).encode_to_vec();
        let account = Account {
            net,
            id: h(HashContext::Account, &rule),
        };
        Ok(Self { account, rule })
    }
}

/// Keep scanning through the saved mark and the requested depth, and until
/// the last used or saved index has a full gap after it.
fn discover(
    seed: &RecoverySeed,
    chain: &mut Chain<'_>,
    saved: Option<u32>,
    scan: u32,
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
    mut found: impl FnMut(u32, DefaultAccount, bool) -> Result<()>,
) -> Result<u32> {
    let mut high_water = saved.unwrap_or(0);
    let mut unused = 0;
    for index in 0..=u32::MAX {
        checkpoint(cancelled)?;
        let entry = DefaultAccount::derive(seed, chain.net, index, available)?;
        let used = (chain.used)(entry.account.id)?;
        if used || index == 0 {
            found(index, entry, used)?;
        }
        if used {
            high_water = high_water.max(index);
        }
        if used || saved == Some(index) {
            unused = 0;
        } else {
            unused = (unused + 1).min(GAP_LIMIT);
        }
        if index >= high_water && index >= scan.saturating_sub(1) && unused >= GAP_LIMIT {
            return Ok(high_water);
        }
    }
    Err(Error::IndexExhausted)
}

pub(crate) fn restore_phrase(
    directory: &CustodyDir,
    name: &str,
    chain: &mut Chain<'_>,
    scan: u32,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let target = create_target(directory, name)?;
    let _writer = lock_writer(directory)?;
    target.check()?;
    available.check_memory(0)?;
    let cancelled = terminal.cancellation();
    let phrase = terminal.recovery_phrase()?;
    let entropy = available
        .check_input_memory(0, phrase.len())
        .and_then(|()| {
            RecoverySeed::phrase_entropy_with(phrase, Error::Memory, |units| {
                checkpoint(&cancelled)?;
                available.charge(units)
            })
        });
    terminal.clear_secret();
    let entropy = entropy?;
    let passphrase = terminal.secret(Prompt::RecoveryPassphrase)?;
    let needs_passphrase = !passphrase.is_empty();
    let seed = recovery_seed(entropy.expose(), passphrase, 0, available, &cancelled);
    terminal.clear_secret();
    let seed = seed?;
    let label = Label::new(String::new())?;
    let mut descriptors = Vec::new();
    let mut first = None;
    let high_water = discover(
        &seed,
        chain,
        None,
        scan,
        available,
        &cancelled,
        |index, entry, _| {
            first.get_or_insert(entry.account);
            append_default(&mut descriptors, index, &entry, &label)
        },
    )?;
    let account = first.ok_or(Error::InvalidDescriptor)?;
    terminal.confirm_account(account)?;
    if needs_passphrase {
        let confirm = wallet_seed(entropy.expose(), true, 0, available, terminal)?;
        if DefaultAccount::derive(&confirm, chain.net, 0, available)?.account != account {
            return Err(Error::WrongAccount);
        }
    }
    let wallet = Wallet {
        entropy: Some(entropy.expose()),
        needs_passphrase,
        high_water,
        descriptors: &[],
    };
    let payload = payload(&wallet, &[], &descriptors, high_water)?;
    let password = new_password(terminal)?;
    save(
        directory,
        target.name,
        &password,
        &payload.0,
        available,
        &cancelled,
        SaveKind::Create,
    )?;
    Ok(account)
}

pub(crate) fn add_account(
    directory: &CustodyDir,
    name: &str,
    label: &str,
    chain: &mut Chain<'_>,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<Account> {
    let label = initial_label(label)?;
    let _writer = lock_writer(directory)?;
    let locked = LockedWallet::open_at(directory, name)?;
    let cancelled = terminal.cancellation();
    let (password, plaintext, file_len) = open_wallet(locked, available, terminal)?;
    let wallet = Wallet::parse(plaintext.expose())?;
    let known = wallet.records(None, available, &cancelled)?;
    select_network(&known, chain.net)?;
    if !known
        .iter()
        .any(|record| record.account.net == chain.net && record.fields.has_local)
    {
        return Err(Error::WatchOnly);
    }
    let entropy = wallet.entropy.ok_or(Error::WatchOnly)?;
    let seed = wallet_seed(
        entropy,
        wallet.needs_passphrase,
        file_len,
        available,
        terminal,
    )?;
    wallet.records(Some(&seed), available, &cancelled)?;

    let mut unused = 0;
    for index in (0..=wallet.high_water).rev().take(GAP_LIMIT as usize) {
        checkpoint(&cancelled)?;
        let entry = DefaultAccount::derive(&seed, chain.net, index, available)?;
        if (chain.used)(entry.account.id)? {
            break;
        }
        unused += 1;
    }
    let index = next_account_index(Some(wallet.high_water), unused)?;
    let entry = DefaultAccount::derive(&seed, chain.net, index, available)?;
    if known.iter().any(|record| record.account == entry.account) {
        return Err(Error::DuplicateAccount);
    }
    terminal.confirm_account(entry.account)?;
    let mut added = Vec::new();
    append_default(&mut added, index, &entry, &label)?;
    let payload = payload(&wallet, &known, &added, index)?;
    save(
        directory,
        OsStr::new(name),
        &password,
        &payload.0,
        available,
        &cancelled,
        SaveKind::Replace,
    )?;
    Ok(entry.account)
}

fn select_network(records: &[Descriptor<'_>], net: Net) -> Result<()> {
    if records.iter().any(|record| record.account.net == net) {
        Ok(())
    } else {
        Err(Error::WrongNet)
    }
}

pub(crate) fn restore_backup(
    destination: (&CustodyDir, &str),
    backup: LockedWallet,
    chain: &mut Chain<'_>,
    scan: u32,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<(Account, String, bool)> {
    let (directory, name) = destination;
    let target = create_target(directory, name)?;
    let _writer = lock_writer(directory)?;
    target.check()?;
    let cancelled = terminal.cancellation();
    let (password, plaintext, file_len) = open_wallet(backup, available, terminal)?;
    let wallet = Wallet::parse(plaintext.expose())?;
    let records = wallet.records(None, available, &cancelled)?;
    let selected = records
        .iter()
        .filter(|record| record.account.net == chain.net)
        .min_by_key(|record| record.fields.watch_only)
        .ok_or(Error::WrongNet)?;
    let mut added = Vec::new();
    let mut high_water = wallet.high_water;
    if let Some(entropy) = wallet.entropy {
        let seed = wallet_seed(
            entropy,
            wallet.needs_passphrase,
            file_len,
            available,
            terminal,
        )?;
        wallet.records(Some(&seed), available, &cancelled)?;
        let existing: HashSet<_> = records
            .iter()
            .filter(|record| record.account.net == chain.net)
            .map(|record| record.account.id)
            .collect();
        let label = Label::new(String::new())?;
        high_water = discover(
            &seed,
            chain,
            Some(wallet.high_water),
            scan,
            available,
            &cancelled,
            |index, entry, used| {
                if used && !existing.contains(&entry.account.id) {
                    append_default(&mut added, index, &entry, &label)?;
                }
                Ok(())
            },
        )?;
    }
    warn_credentials(&records, terminal)?;
    terminal.confirm_account(selected.account)?;
    let payload = payload(&wallet, &records, &added, high_water)?;
    save(
        directory,
        target.name,
        &password,
        &payload.0,
        available,
        &cancelled,
        SaveKind::Create,
    )?;
    Ok((
        selected.account,
        selected.label.as_str().into(),
        selected.fields.watch_only,
    ))
}

pub(crate) fn backup(
    source: LockedWallet,
    destination: (&CustodyDir, &str),
    export: Option<Hash>,
    watches: &public::WatchList,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<()> {
    let (directory, name) = destination;
    check_destination(directory)?;
    let target = export_target(directory, name)?;
    target.check()?;
    let cancelled = terminal.cancellation();
    let (password, plaintext, file_len) = open_wallet(source, available, terminal)?;
    let wallet = Wallet::parse(plaintext.expose())?;
    let mut records = wallet.records(None, available, &cancelled)?;
    let selected = match export {
        Some(id) => {
            let mut matches = records.iter().filter(|record| record.account.id == id);
            let record = matches.next().ok_or(Error::WrongAccount)?;
            if matches.next().is_some() {
                return Err(Error::WrongNet);
            }
            if !record.fields.has_local {
                return Err(Error::WatchOnly);
            }
            std::slice::from_ref(record)
        }
        None => records.as_slice(),
    };
    if let Some(entropy) = wallet.entropy {
        let seed = wallet_seed(
            entropy,
            wallet.needs_passphrase,
            file_len,
            available,
            terminal,
        )?;
        wallet.records(Some(&seed), available, &cancelled)?;
    }
    warn_credentials(selected, terminal)?;
    if export.is_some() {
        terminal.warn("This encrypted export contains recovery material for every account derived from this wallet.")?;
        terminal.confirm_account(selected[0].account)?;
        let payload = payload(&wallet, selected, &[], wallet.high_water)?;
        let password = new_password(terminal)?;
        save(
            directory,
            target.name,
            &password,
            &payload.0,
            available,
            &cancelled,
            SaveKind::Export,
        )
    } else {
        let added = merge_watches(&mut records, watches)?;
        let payload = payload(&wallet, &records, &added, wallet.high_water)?;
        save(
            directory,
            target.name,
            &password,
            &payload.0,
            available,
            &cancelled,
            SaveKind::Export,
        )
    }
}

fn merge_watches(
    records: &mut Vec<Descriptor<'_>>,
    watches: &public::WatchList,
) -> Result<Vec<Vec<u8>>> {
    const ACCOUNT_BYTES: usize = 8 + 32;
    let key = |account: Account| (account.net.network_id(), account.net.fork_id(), account.id);
    let mut pending: std::collections::BTreeMap<_, _> = watches
        .added
        .iter()
        .map(|watch| {
            let account = Account {
                net: watch.net,
                id: watch.id,
            };
            Ok((key(account), Label::new(watch.label.clone())?))
        })
        .collect::<Result<_>>()?;
    let mut added = Vec::new();
    records.retain(|record| {
        let watch = pending.remove(&key(record.account));
        if !record.fields.watch_only {
            return true;
        }
        if let Some(watch) = watch {
            let mut bytes = record.bytes[..ACCOUNT_BYTES].to_vec();
            watch.encode(&mut bytes);
            let len = record.label.as_str().len();
            let fields = ACCOUNT_BYTES + count_size(len) + len;
            bytes.extend_from_slice(&record.bytes[fields..]);
            added.push(bytes);
            return false;
        }
        !watches.removed.contains(&record.account)
    });
    for ((network, fork, id), label) in pending {
        let mut bytes = Vec::new();
        network.encode(&mut bytes);
        fork.encode(&mut bytes);
        id.encode(&mut bytes);
        label.encode(&mut bytes);
        bytes.extend([1, 0, 0, 0, 0]); // Watch-only, with no rules or credentials.
        added.push(bytes);
    }
    Ok(added)
}

fn warn_credentials(records: &[Descriptor<'_>], terminal: &mut impl PrivateTerminal) -> Result<()> {
    if records.iter().any(|record| record.fields.external) {
        terminal
            .warn("Recovery may require external credentials. Keep access to those credentials.")?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn unlock<T, Terminal: PrivateTerminal, Clock: Fn() -> Instant>(
    locked: LockedWallet,
    installed: InstalledNet,
    limits: &mut UnlockLimits,
    terminal: &mut Terminal,
    now: Clock,
    run: impl FnOnce(&mut UnlockedPrimary<'_, Clock>, &mut Terminal) -> Result<T>,
) -> Result<T> {
    unlock_indexed(locked, None, installed, limits, terminal, now, run)
}

pub(crate) fn unlock_indexed<T, Terminal: PrivateTerminal, Clock: Fn() -> Instant>(
    locked: LockedWallet,
    directory: Option<&CustodyDir>,
    installed: InstalledNet,
    limits: &mut UnlockLimits,
    terminal: &mut Terminal,
    now: Clock,
    run: impl FnOnce(&mut UnlockedPrimary<'_, Clock>, &mut Terminal) -> Result<T>,
) -> Result<T> {
    let duration = limits.duration()?;
    let available = &mut limits.available;
    let cancelled = terminal.cancellation();
    let (key, net) = {
        let (_, plaintext, file_len) = open_wallet(locked, available, terminal)?;
        let wallet = Wallet::parse(plaintext.expose())?;
        let records = wallet.records(None, available, &cancelled)?;
        let entropy = wallet.entropy.ok_or(Error::WatchOnly)?;
        let (account, index) = records
            .iter()
            .filter_map(|record| record.fields.primary.map(|index| (record.account, index)))
            .next()
            .ok_or(Error::UnsupportedDescriptor)?;
        require_signing_net(account.net, installed)?;
        terminal.confirm_account(account)?;
        let seed = wallet_seed(
            entropy,
            wallet.needs_passphrase,
            file_len,
            available,
            terminal,
        )?;
        let checked = wallet.records(Some(&seed), available, &cancelled);
        if matches!(checked, Err(Error::WrongAccount)) {
            terminal.warn("Check the recovery passphrase and selected account.")?;
        }
        checked?;
        checkpoint(&cancelled)?;
        available.charge(HYBRID_KEY_WORK)?;
        let key = seed.derive_hybrid(index, 0)?;
        if let Some(directory) = directory {
            let accounts: Vec<_> = records.iter().map(public::PublicAccount::from).collect();
            public::refresh_index(directory, &accounts)?;
        }
        (key, account.net)
    };
    timed_primary(key, net, duration, now, |primary| run(primary, terminal))
}

fn wallet_seed(
    entropy: &[u8; 32],
    needs_passphrase: bool,
    file_len: usize,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<RecoverySeed> {
    let cancelled = terminal.cancellation();
    let passphrase = if needs_passphrase {
        terminal.required_passphrase()?
    } else {
        ""
    };
    let seed = if needs_passphrase && passphrase.is_empty() {
        Err(Error::PassphraseRequired)
    } else {
        recovery_seed(entropy, passphrase, file_len, available, &cancelled)
    };
    terminal.clear_secret();
    seed
}

fn read_password(terminal: &mut impl PrivateTerminal, repeat: bool) -> Result<SecretLine> {
    let mut owned = SecretLine::default();
    let input = if repeat {
        terminal.repeat_password()
    } else {
        terminal.secret(Prompt::KeystorePassword)
    };
    let result = input.and_then(|password| {
        if password.is_empty() {
            return Err(Error::PasswordRequired);
        }
        owned
            .0
            .try_reserve_exact(password.len())
            .map_err(|_| Error::Memory)?;
        owned.0.extend_from_slice(password.as_bytes());
        Ok(owned)
    });
    terminal.clear_secret();
    result
}

fn new_password(terminal: &mut impl PrivateTerminal) -> Result<SecretLine> {
    let first = read_password(terminal, false)?;
    let second = read_password(terminal, true)?;
    if !bool::from(first.0.ct_eq(&second.0)) {
        return Err(Error::Authentication);
    }
    Ok(first)
}

fn open_wallet(
    locked: LockedWallet,
    available: &mut Available,
    terminal: &mut impl PrivateTerminal,
) -> Result<(SecretLine, Secret<Vec<u8>>, usize)> {
    let ciphertext = locked.read_bytes(available)?;
    keystore::check_framing(&ciphertext)?;
    let cancelled = terminal.cancellation();
    let password = read_password(terminal, false)?;
    let text = std::str::from_utf8(&password.0).map_err(|_| Error::PasswordRequired)?;
    let plaintext = keystore::decrypt_with(text, &ciphertext, |work| {
        checkpoint(&cancelled)?;
        available.charge(keystore_work(work, text.len()))
    });
    if matches!(plaintext, Err(Error::Authentication)) {
        terminal.warn("Check your wallet password.")?;
    }
    Ok((password, plaintext?, ciphertext.len()))
}

fn append_default(
    descriptors: &mut Vec<Vec<u8>>,
    index: u32,
    entry: &DefaultAccount,
    label: &Label,
) -> Result<()> {
    if descriptors.len() >= MAX_ACCOUNTS as usize {
        return Err(Error::InvalidDescriptor);
    }
    let mut record = Vec::new();
    record
        .try_reserve_exact(initial_payload_size(label))
        .map_err(|_| Error::Memory)?;
    encode_default_descriptor(&mut record, index, entry.account, label, &entry.rule);
    descriptors.try_reserve(1).map_err(|_| Error::Memory)?;
    descriptors.push(record);
    Ok(())
}

fn payload(
    wallet: &Wallet<'_>,
    records: &[Descriptor<'_>],
    added: &[Vec<u8>],
    high_water: u32,
) -> Result<SecretLine> {
    let count = records.len() + added.len();
    if count > MAX_ACCOUNTS as usize {
        return Err(Error::InvalidDescriptor);
    }
    let body = records
        .iter()
        .map(|record| record.bytes)
        .chain(added.iter().map(Vec::as_slice));
    let bytes = 2
        + 1
        + wallet.entropy.map_or(0, |entropy| entropy.len())
        + 1
        + 4
        + count_size(count)
        + body.clone().map(<[u8]>::len).sum::<usize>();
    file_size(bytes)?;
    let mut payload = SecretLine::default();
    let out = &mut payload.0;
    out.try_reserve_exact(bytes).map_err(|_| Error::Memory)?;
    VERSION.encode(out);
    wallet.entropy.is_some().encode(out);
    if wallet.entropy.is_some() {
        out.extend_from_slice(&[0; 32]);
    }
    wallet.needs_passphrase.encode(out);
    high_water.encode(out);
    VarU64(count as u64).encode(out);
    for record in body {
        out.extend_from_slice(record);
    }
    if let Some(entropy) = wallet.entropy {
        out[3..35].copy_from_slice(entropy);
    }
    Ok(payload)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SaveKind {
    Create,
    Replace,
    Export,
}

#[cfg(unix)]
fn save(
    directory: &File,
    name: &OsStr,
    password: &SecretLine,
    payload: &[u8],
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
    kind: SaveKind,
) -> Result<()> {
    let file_len = file_size(payload.len())?;
    available.check_memory(file_len)?;
    let accounts = if kind != SaveKind::Export && name == public::WALLET_FILE {
        let records = Wallet::parse(payload)?.records(None, available, cancelled)?;
        let accounts: Vec<_> = records.iter().map(public::PublicAccount::from).collect();
        Some(public::account_bytes(&accounts)?)
    } else {
        None
    };
    let reserved = available.check_save_files(
        directory,
        file_len,
        accounts
            .as_ref()
            .map(|bytes| bytes.len() + public::INDEX_OVERHEAD),
    )?;
    let text = std::str::from_utf8(&password.0).map_err(|_| Error::PasswordRequired)?;
    let ciphertext = keystore::encrypt_with(text, payload, |work| {
        checkpoint(cancelled)?;
        available.charge(keystore_work(work, text.len()))
    })?;
    let mut staged = StagedWallet::write(directory, &ciphertext)?;
    let index = accounts
        .map(|accounts| public::stage_index(directory, &ciphertext, accounts))
        .transpose()?;
    let allocated = staged.check_allocation(index.as_ref(), reserved)?;
    checkpoint(cancelled)?;
    publish_wallet_index(index, available)?;
    if kind == SaveKind::Replace {
        rustix::fs::renameat(directory, staged.name.as_str(), directory, name)
            .map_err(|error| Error::native_io(error.into()))?;
        staged.linked = false;
        save_io(SaveStep::DirectorySync, || directory.sync_all())?;
    } else {
        staged.publish(name)?;
        staged.finish()?;
        available.disk_inodes -= 1;
    }
    available.disk_bytes -= allocated;
    Ok(())
}

/// A directory the person chose for a new file: on Unix owned by this user
/// and writable by no one else. On Windows every component of the approved
/// backup root already passed the ancestor DACL check (a trusted owner, no
/// untrusted write or delete).
fn check_destination(directory: &CustodyDir) -> Result<()> {
    #[cfg(unix)]
    {
        let metadata = directory.metadata().map_err(Error::native_io)?;
        if !metadata.is_dir()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o022 != 0
        {
            return Err(Error::Io);
        }
    }
    #[cfg(windows)]
    let _ = directory;
    Ok(())
}

/// The file [`save_recovery_phrase`] created, so that a failed creation can
/// remove exactly that file.
pub(crate) struct RecoveryFile {
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(windows)]
    identity: nacre_host::windows::files::FileIdentity,
}

/// Write a new wallet's recovery phrase as the only content of a new
/// owner-only file `name` in a directory the person chose. An existing name
/// is never replaced. Nothing else receives the phrase.
pub(crate) fn save_recovery_phrase(
    directory: &CustodyDir,
    name: &str,
    phrase: &str,
) -> Result<RecoveryFile> {
    check_destination(directory)?;
    let target = export_target(directory, name)?;
    target.check()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let staged = StagedWallet::write(directory, phrase.as_bytes())?;
        let identity = (staged.metadata.dev(), staged.metadata.ino());
        staged.publish(target.name)?;
        staged.finish()?;
        Ok(RecoveryFile { identity })
    }
    #[cfg(windows)]
    export_file(directory, target.name, phrase.as_bytes()).map(|identity| RecoveryFile { identity })
}

/// Remove the recovery phrase file of a creation that did not complete, if
/// `name` still names the file [`save_recovery_phrase`] created.
pub(crate) fn discard_recovery_phrase(
    directory: &CustodyDir,
    name: &str,
    file: RecoveryFile,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let opened = rustix::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| Error::native_io(error.into()))?;
        let metadata = File::from(opened).metadata().map_err(Error::native_io)?;
        if (metadata.dev(), metadata.ino()) != file.identity {
            return Err(Error::Io);
        }
        rustix::fs::unlinkat(directory, name, rustix::fs::AtFlags::empty())
            .map_err(|error| Error::native_io(error.into()))?;
        directory.sync_all().map_err(Error::native_io)
    }
    #[cfg(windows)]
    {
        let name = Name::native(OsStr::new(name)).map_err(windows_io)?;
        match directory.probe(&name).map_err(windows_io)? {
            Some(stamp) if stamp.identity == file.identity => directory
                .remove_matching_entry(&name, stamp)
                .map_err(windows_io),
            _ => Err(Error::Io),
        }
    }
}

/// The new keystore `name` in a private custody directory.
#[cfg(unix)]
fn create_target<'a>(directory: &'a File, name: &'a str) -> Result<CreateTarget<'a>> {
    check_private(directory, true)?;
    export_target(directory, name)
}

/// A new file `name` in a checked directory.
#[cfg(unix)]
fn export_target<'a>(directory: &'a File, name: &'a str) -> Result<CreateTarget<'a>> {
    Ok(CreateTarget {
        directory,
        name: OsStr::new(name),
        parent_path: None,
    })
}

/// A new keystore or export name in an opened Windows directory.
#[cfg(windows)]
struct CreateTarget<'a> {
    directory: &'a Directory,
    name: &'a OsStr,
}

#[cfg(windows)]
impl CreateTarget<'_> {
    /// The name is vacant once any interrupted keystore intent for it is
    /// settled, as the Windows create checks it.
    fn check(&self) -> Result<()> {
        let name = self.name.to_str().ok_or(Error::Io)?;
        let location = WindowsWallet::in_directory(self.directory.clone(), name)?;
        if location.has_journal()? {
            let _writer = location.writer()?;
            location.journal(&mut Available::unmetered(), &mut |_| Ok(()))?;
        }
        location.require_absent()
    }
}

/// The custody directory was opened private (owner-only) on Windows.
#[cfg(windows)]
fn create_target<'a>(directory: &'a Directory, name: &'a str) -> Result<CreateTarget<'a>> {
    export_target(directory, name)
}

#[cfg(windows)]
fn export_target<'a>(directory: &'a Directory, name: &'a str) -> Result<CreateTarget<'a>> {
    Ok(CreateTarget {
        directory,
        name: OsStr::new(name),
    })
}

/// A Windows custody save goes through the keystore journal under the
/// keystore lease. For the default keystore name the next public index is
/// published first, in the slot that keeps the current index valid until the
/// save (the Unix order). An export is a new private file in its directory.
#[cfg(windows)]
fn save(
    directory: &Directory,
    name: &OsStr,
    password: &SecretLine,
    payload: &[u8],
    available: &mut Available,
    cancelled: &impl Fn() -> bool,
    kind: SaveKind,
) -> Result<()> {
    let file_len = file_size(payload.len())?;
    available.check_memory(file_len)?;
    let accounts = if kind != SaveKind::Export && name == public::WALLET_FILE {
        let records = Wallet::parse(payload)?.records(None, available, cancelled)?;
        Some(
            records
                .iter()
                .map(public::PublicAccount::from)
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };
    let text = std::str::from_utf8(&password.0).map_err(|_| Error::PasswordRequired)?;
    if text.is_empty() {
        return Err(Error::PasswordRequired);
    }
    let location = (kind != SaveKind::Export)
        .then(|| WindowsWallet::in_directory(directory.clone(), name.to_str().ok_or(Error::Io)?))
        .transpose()?;
    let current = match (&location, &accounts) {
        (Some(_), Some(_)) => public::current_digest(directory)?,
        _ => None,
    };
    if let Some(location) = &location
        && kind == SaveKind::Create
    {
        let index_len = accounts
            .as_deref()
            .map(|accounts| {
                public::account_bytes(accounts).map(|bytes| bytes.len() + public::INDEX_OVERHEAD)
            })
            .transpose()?;
        let writer = location.writer()?;
        writer.check_create_storage(file_len, index_len, available, location.has_journal()?)?;
    }
    let ciphertext = keystore::encrypt_with(text, payload, |work| {
        checkpoint(cancelled)?;
        available.charge(keystore_work(work, text.len()))
    })?;
    checkpoint(cancelled)?;
    let Some(location) = location else {
        return export(directory, name, &ciphertext);
    };
    if let Some(accounts) = &accounts {
        public::publish_next_index(directory, current, &ciphertext, accounts, available)?;
    }
    let mode = if kind == SaveKind::Replace {
        Save::Replace
    } else {
        Save::Create
    };
    location
        .writer()?
        .save_ciphertext(&ciphertext, available, cancelled, mode, &mut |_| Ok(()))
}

/// Write an encrypted export as a new private file: a staged sibling, flushed
/// and then renamed to the vacant name, so a reader never sees a partial file.
#[cfg(windows)]
fn export(directory: &Directory, name: &OsStr, ciphertext: &[u8]) -> Result<()> {
    export_file(directory, name, ciphertext).map(drop)
}

/// [`export`], returning the identity of the published file.
#[cfg(windows)]
fn export_file(
    directory: &Directory,
    name: &OsStr,
    ciphertext: &[u8],
) -> Result<nacre_host::windows::files::FileIdentity> {
    let target = Name::native(name).map_err(windows_io)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| Error::Crypto)?;
    let stage = Name::text(&format!(
        ".nacre-export-{:032x}",
        u128::from_le_bytes(nonce)
    ))
    .map_err(windows_io)?;
    let file = directory.create_file(&stage).map_err(windows_io)?;
    let identity = file.identity();
    let written = file
        .io()
        .write_all_at(0, ciphertext)
        .map_err(|error| windows_io(error.into()))
        .and_then(|()| file.io().flush().map_err(windows_io));
    drop(file);
    let published = written.and_then(|()| {
        directory
            .rename_matching_entry(&stage, &target, identity)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => Error::AccountExists,
                _ => windows_io(error),
            })
    });
    if let Err(error) = published {
        if let Ok(Some(evidence)) = directory.probe(&stage)
            && evidence.identity == identity
        {
            let _ = directory.remove_matching_entry(&stage, evidence);
        }
        return Err(error);
    }
    nacre_host::publish::sync_directory(directory)
        .map(|_| identity)
        .map_err(windows_io)
}

#[cfg(test)]
#[path = "custody/tests.rs"]
mod tests;
