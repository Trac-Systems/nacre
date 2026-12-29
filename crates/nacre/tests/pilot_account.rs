#![cfg(any(unix, windows))]

#[path = "../src/wallet.rs"]
mod wallet;

use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::{
    fs::{DirBuilder, File},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
};

#[cfg(windows)]
use nacre_host::windows::{
    capacity::DiskBudget,
    files::{Directory, Name},
};

use nacre_codec::{Encode, HashContext, Reader, VarU64, h};
use nacre_crypto::{Net, PublicKey, RecoverySeed, keystore};
use wallet::{Account, Available, Error, LockedWallet, PrivateTerminal, Prompt, UnlockLimits};

const PASSWORD: &str = "temporary encrypted fixture password";
const RECOVERY: &str = "temporary recovery fixture passphrase";
const FIXTURE_ENTROPY: [u8; 32] = [19; 32];
const ROOM: Available = Available {
    memory_bytes: usize::MAX,
    disk_bytes: usize::MAX,
    disk_inodes: u64::MAX,
    work: u64::MAX,
    #[cfg(windows)]
    recovery: Vec::new(),
};
const LIMITS: UnlockLimits = UnlockLimits {
    requested_seconds: 4,
    authorized_seconds: 4,
    available: ROOM,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name = format!("nacre-wallet-fixture-{:032x}", u128::from_le_bytes(random));
        #[cfg(unix)]
        {
            let directory = std::env::temp_dir().join(name);
            DirBuilder::new().mode(0o700).create(&directory).unwrap();
            Self(directory)
        }
        #[cfg(windows)]
        {
            let root = PathBuf::from(
                std::env::var_os("NACRE_TEST_FILE_ROOT").expect("checked local NTFS fixture root"),
            );
            Directory::open(&root)
                .unwrap()
                .create_private_child(&Name::text(&name).unwrap())
                .unwrap();
            Self(root.join(name))
        }
    }

    fn wallet(&self) -> PathBuf {
        self.0.join("wallet.nbe")
    }

    fn wallets(&self) -> usize {
        #[cfg(unix)]
        {
            fs::read_dir(&self.0).unwrap().count()
        }
        #[cfg(windows)]
        {
            fs::read_dir(&self.0)
                .unwrap()
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    let name = name.to_string_lossy();
                    !matches!(name.as_ref(), ".nacre-wallet-lease" | ".publish-lease")
                        && !name.starts_with(".nacre-wallet-redo-")
                })
                .count()
        }
    }

    fn assert_wallet_published(&self) {
        assert!(self.wallet().is_file());
        // The wallet publishes a public account index alongside the encrypted
        // wallet on Unix and Windows.
        assert!(self.0.join("wallet-accounts.0").is_file());
        assert_eq!(self.wallets(), 2);
    }

    fn allocation_unit(&self) -> usize {
        #[cfg(unix)]
        {
            let volume = rustix::fs::fstatvfs(File::open(&self.0).unwrap()).unwrap();
            if volume.f_frsize == 0 {
                volume.f_bsize as usize
            } else {
                volume.f_frsize as usize
            }
        }
        #[cfg(windows)]
        {
            let directory = Directory::open_private(&self.0).unwrap();
            DiskBudget::new(directory.handle().try_clone_to_owned().unwrap())
                .unwrap()
                .measure()
                .unwrap()
                .allocation_unit
                .get() as usize
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove disposable wallet directory");
    }
}

#[cfg(unix)]
fn file_evidence(path: &Path) -> (u64, usize) {
    let metadata = path.metadata().unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    (
        metadata.ino(),
        usize::try_from(metadata.blocks() * 512).unwrap(),
    )
}

#[cfg(windows)]
fn file_evidence(path: &Path) -> (nacre_host::windows::files::FileIdentity, usize) {
    use nacre_host::windows::files::ReaderShare;
    let parent = Directory::open_private(path.parent().unwrap()).unwrap();
    let name = Name::native(path.file_name().unwrap()).unwrap();
    let file = parent.open_read(&name, ReaderShare::Pinned).unwrap();
    let stamp = file.stamp().unwrap();
    (stamp.identity, stamp.allocated.try_into().unwrap())
}

fn new_wallet_entries(_directory: &Path) -> u64 {
    #[cfg(unix)]
    {
        1
    }
    #[cfg(windows)]
    {
        // Workspace and two slots, then one staging entry that becomes the target.
        4 + u64::from(!_directory.join(".publish-lease").exists())
    }
}

fn write_fixture(path: &Path, payload: &[u8]) {
    #[cfg(unix)]
    keystore::write(path, PASSWORD, payload).unwrap();
    #[cfg(windows)]
    {
        let location = wallet::WindowsWallet::open(path).unwrap();
        let writer = location.writer().unwrap();
        let mode = if path.exists() {
            wallet::Save::Replace
        } else {
            wallet::Save::Create
        };
        writer
            .save(
                PASSWORD,
                payload,
                &mut { ROOM },
                &|| false,
                mode,
                &mut |_| Ok(()),
            )
            .unwrap();
        drop(writer);
    }
}

#[derive(Default)]
struct Terminal<'a> {
    passphrase: &'a str,
    repeat: Option<&'a str>,
    password: Option<&'a str>,
    prompts: Vec<Prompt>,
    displays: usize,
    public_key: Option<PublicKey>,
    confirmations: usize,
    decline: bool,
    cancel_display: bool,
    cancelled: Option<Rc<dyn Fn() -> bool>>,
    during_confirm: Option<Box<dyn FnOnce() + 'a>>,
}

impl PrivateTerminal for Terminal<'_> {
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<(), Error> {
        self.displays += 1;
        assert_eq!(self.displays, 1);
        if self.cancel_display {
            return Err(Error::Cancelled);
        }
        assert_eq!(phrase.split(' ').count(), 24);
        assert!(phrase.split(' ').all(|word| !word.is_empty()));
        // Verify the checksum and derive an independent public identity
        // inside the double. Never retain or format the words.
        self.public_key = Some(
            RecoverySeed::from_phrase(phrase, self.passphrase)?
                .derive_hybrid(0, 0)?
                .public_key()?,
        );
        Ok(())
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str, Error> {
        let repeated = self.prompts.contains(&Prompt::RecoveryPassphrase);
        self.prompts.push(prompt);
        Ok(match prompt {
            Prompt::KeystorePassword => self.password.unwrap_or(PASSWORD),
            Prompt::RecoveryPassphrase if repeated => self.repeat.unwrap_or(self.passphrase),
            Prompt::RecoveryPassphrase => self.passphrase,
        })
    }

    fn cancellation(&self) -> impl Fn() -> bool + 'static {
        let cancelled = self.cancelled.clone();
        move || cancelled.as_ref().is_some_and(|poll| poll())
    }

    fn confirm_account(&mut self, known: Account) -> Result<(), Error> {
        self.confirmations += 1;
        if let Some(key) = &self.public_key {
            assert_eq!(known, identity(known.net, key));
        }
        if let Some(callback) = self.during_confirm.take() {
            callback();
        }
        if self.decline {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

fn net() -> Net {
    Net::new(0xB34, 0).unwrap()
}

fn rule(key: &PublicKey) -> Vec<u8> {
    let mut rule = vec![0];
    rule.extend(key.to_nbe());
    rule
}

fn identity(net: Net, key: &PublicKey) -> Account {
    Account {
        net,
        id: h(HashContext::Account, &rule(key)),
    }
}

fn counted(bytes: &[u8], out: &mut Vec<u8>) {
    VarU64(bytes.len() as u64).encode(out);
    out.extend(bytes);
}

fn descriptor_start(account: Account, key: &PublicKey, label: &str, watch: bool) -> Vec<u8> {
    let mut out = account.net.network_id().encode_to_vec();
    account.net.fork_id().encode(&mut out);
    out.extend(account.id);
    counted(label.as_bytes(), &mut out);
    out.extend([u8::from(watch), 1]);
    out.extend(rule(key));
    out
}

fn coordinate(index: u32, slot: u16, key: &PublicKey, session: Option<u32>, out: &mut Vec<u8>) {
    index.encode(out);
    slot.encode(out);
    out.extend(key.to_nbe());
    session.encode(out);
}

fn wallet_payload(
    entropy: Option<&[u8; 32]>,
    required: bool,
    high_water: u32,
    descriptors: &[&[u8]],
) -> Vec<u8> {
    let mut out = 1u16.encode_to_vec();
    entropy.encode(&mut out);
    required.encode(&mut out);
    high_water.encode(&mut out);
    VarU64(descriptors.len() as u64).encode(&mut out);
    for descriptor in descriptors {
        out.extend(*descriptor);
    }
    out
}

fn initial_descriptor(account: Account, key: &PublicKey, label: &str) -> Vec<u8> {
    let mut out = descriptor_start(account, key, label, false);
    out.extend([0, 1]);
    coordinate(0, 0, key, None, &mut out);
    out.push(0);
    out
}

fn unlock(
    path: &Path,
    account: Account,
    mut limits: UnlockLimits,
    terminal: &mut Terminal<'_>,
) -> Result<PublicKey, Error> {
    LockedWallet::open(path, &mut limits.available)?.with_primary(
        account,
        wallet::InstalledNet::new(account.net.network_id(), false),
        &mut limits,
        terminal,
        Instant::now,
        |primary| primary.public_key(),
    )
}

#[track_caller]
fn transition<T: std::fmt::Debug + PartialEq>(
    boundary: &str,
    value: impl std::fmt::Display,
    unit: &str,
    expected: T,
    observed: T,
) {
    println!(
        "Wallet boundary {boundary} {value} {unit}, expected {expected:?}, observed {observed:?}"
    );
    assert_eq!(observed, expected);
}

fn check_creation() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    let label = "disposable account";
    let mut terminal = Terminal {
        passphrase: RECOVERY,
        ..Terminal::default()
    };
    let account = wallet::create(&path, net(), label, &mut { ROOM }, &mut terminal).unwrap();
    let key = terminal.public_key.as_ref().unwrap();
    assert_eq!(account, identity(net(), key));
    assert_eq!(terminal.displays, 1);
    assert_eq!(terminal.confirmations, 1);
    assert_eq!(
        terminal.prompts,
        [
            Prompt::RecoveryPassphrase,
            Prompt::RecoveryPassphrase,
            Prompt::KeystorePassword
        ]
    );
    file_evidence(&path);
    scratch.assert_wallet_published();
    #[cfg(unix)]
    assert_eq!(
        wallet::public::owned(&File::open(&scratch.0).unwrap()).unwrap(),
        [wallet::public::PublicAccount {
            net: account.net,
            id: account.id,
            label: label.into(),
            watch_only: false,
        }]
    );
    let encrypted = fs::read(&path).unwrap();
    assert_eq!(
        &encrypted[..14],
        &[1, 0, 0, 0, 4, 0, 3, 0, 0, 0, 1, 0, 0, 0]
    );
    let plaintext = keystore::read(&path, PASSWORD).unwrap();
    let entropy: &[u8; 32] = plaintext.expose()[3..35].try_into().unwrap();
    assert_eq!(entropy.len(), 32);
    let descriptor = initial_descriptor(account, key, label);
    // Compare the secret field only by deriving its public key. Construct the
    // independent expected tail without copying the fresh entropy.
    let expected_key = RecoverySeed::from_entropy(entropy, RECOVERY)
        .unwrap()
        .derive_hybrid(0, 0)
        .unwrap()
        .public_key()
        .unwrap();
    assert_eq!(&expected_key, key);
    assert!(plaintext.expose()[..3] == [1, 0, 1]);
    let expected = wallet_payload(None, true, 0, &[&descriptor]);
    assert!(plaintext.expose()[35..] == expected[3..]);
    assert_eq!(
        encrypted.len(),
        wallet::file_size(plaintext.expose().len()).unwrap()
    );
    assert!(
        !encrypted
            .windows(RECOVERY.len())
            .any(|window| window == RECOVERY.as_bytes())
    );
    drop(plaintext);

    let mut reopened = Terminal {
        passphrase: RECOVERY,
        ..Terminal::default()
    };
    let locked = LockedWallet::open(&path, &mut { ROOM }).unwrap();
    assert!(reopened.prompts.is_empty());
    let start = Instant::now();
    let now = Cell::new(start);
    locked
        .with_primary(
            account,
            wallet::InstalledNet::new(account.net.network_id(), false),
            &mut { LIMITS },
            &mut reopened,
            || now.get(),
            |primary| {
                assert_eq!(&primary.public_key()?, key);
                for (elapsed, expected) in [
                    (3_999_999_999, Ok(())),
                    (4_000_000_000, Err(Error::Expired)),
                    (4_000_000_001, Err(Error::Expired)),
                ] {
                    now.set(start + Duration::from_nanos(elapsed));
                    transition(
                        "unlock lifetime",
                        elapsed,
                        "ns",
                        expected,
                        primary.public_key().map(|public| assert_eq!(&public, key)),
                    );
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(reopened.displays, 0);
    assert_eq!(
        reopened.prompts,
        [Prompt::KeystorePassword, Prompt::RecoveryPassphrase]
    );
    assert_eq!(reopened.confirmations, 1);

    for (known, passphrase, password, expected) in [
        (account, "", PASSWORD, Error::PassphraseRequired),
        (
            account,
            "another fixture passphrase",
            PASSWORD,
            Error::WrongAccount,
        ),
        (account, RECOVERY, "", Error::PasswordRequired),
        (
            account,
            RECOVERY,
            "wrong local password",
            Error::Authentication,
        ),
        (
            Account {
                id: [0; 32],
                ..account
            },
            RECOVERY,
            PASSWORD,
            Error::WrongAccount,
        ),
        (
            Account {
                net: Net::new(net().network_id(), 1).unwrap(),
                ..account
            },
            RECOVERY,
            PASSWORD,
            Error::WrongNet,
        ),
        (
            Account {
                net: Net::new(net().network_id() + 1, 0).unwrap(),
                ..account
            },
            RECOVERY,
            PASSWORD,
            Error::WrongNet,
        ),
    ] {
        let mut terminal = Terminal {
            passphrase,
            password: Some(password),
            ..Terminal::default()
        };
        assert_eq!(unlock(&path, known, LIMITS, &mut terminal), Err(expected));
        assert_eq!(terminal.displays, 0);
        if matches!(expected, Error::WrongNet) || known.id != account.id {
            assert_eq!(terminal.prompts, [Prompt::KeystorePassword]);
            assert_eq!(terminal.confirmations, 0);
        }
    }
    let mut declined = Terminal {
        decline: true,
        ..Terminal::default()
    };
    assert_eq!(
        unlock(&path, account, LIMITS, &mut declined),
        Err(Error::Cancelled)
    );
    assert_eq!(declined.prompts, [Prompt::KeystorePassword]);

    let mut duplicate = Terminal::default();
    assert_eq!(
        wallet::create(&path, net(), label, &mut { ROOM }, &mut duplicate),
        Err(Error::AccountExists)
    );
    assert!(duplicate.prompts.is_empty());
    assert_eq!(duplicate.displays, 0);
    assert!(fs::read(&path).unwrap() == encrypted);
    assert_eq!(unlock(&path, account, LIMITS, &mut reopened).unwrap(), *key);
}

fn check_cancel_and_save() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    for (decline, repeat, password, expected) in [
        (true, None, None, Error::Cancelled),
        (false, Some(""), None, Error::PassphraseRequired),
        (
            false,
            Some("different fixture passphrase"),
            None,
            Error::WrongAccount,
        ),
        (false, None, Some(""), Error::PasswordRequired),
    ] {
        let mut terminal = Terminal {
            passphrase: RECOVERY,
            decline,
            repeat,
            password,
            ..Terminal::default()
        };
        assert_eq!(
            wallet::create(&path, net(), "", &mut { ROOM }, &mut terminal),
            Err(expected)
        );
        assert_eq!(terminal.displays, 1);
        assert_eq!(scratch.wallets(), 0);
    }

    #[cfg(unix)]
    check_unix_save(&scratch, &path);
}

#[cfg(unix)]
fn check_unix_save(scratch: &Scratch, path: &Path) {
    let moved = scratch.0.with_extension("moved");
    let mut interrupted = Terminal {
        during_confirm: Some(Box::new(|| fs::rename(&scratch.0, &moved).unwrap())),
        ..Terminal::default()
    };
    let save = wallet::create(path, net(), "", &mut { ROOM }, &mut interrupted);
    fs::rename(&moved, &scratch.0).unwrap();
    assert_eq!(save, Err(Error::Io));
    assert_eq!(scratch.wallets(), 0);

    let mut terminal = Terminal {
        during_confirm: Some(Box::new(|| {
            let mut concurrent = Terminal::default();
            assert_eq!(
                wallet::create(path, net(), "", &mut { ROOM }, &mut concurrent),
                Err(Error::Busy)
            );
            assert!(concurrent.prompts.is_empty());
        })),
        ..Terminal::default()
    };
    let account = wallet::create(path, net(), "", &mut { ROOM }, &mut terminal).unwrap();
    assert_eq!(terminal.displays, 1);
    let before = fs::read(path).unwrap();
    let mut prior = File::open(path).unwrap();
    let permissive = fs::Permissions::from_mode(0o644);
    fs::set_permissions(path, permissive).unwrap();
    assert!(matches!(
        LockedWallet::open(path, &mut { ROOM }),
        Err(Error::Io)
    ));
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = scratch.0.join("wallet-link");
    std::os::unix::fs::symlink(path, &link).unwrap();
    assert!(matches!(
        LockedWallet::open(&link, &mut { ROOM }),
        Err(Error::Io)
    ));
    fs::remove_file(link).unwrap();
    let too_large = vec![0; keystore::MAX_FILE_BYTES];
    assert_eq!(
        keystore::write(path, PASSWORD, &too_large),
        Err(nacre_crypto::Error::InvalidKeystore)
    );
    assert!(fs::read(path).unwrap() == before);

    // Cause a real rename failure after encrypted staging in a private
    // directory. The old account and the empty destination both survive.
    let blocked = scratch.0.join("directory-at-destination");
    fs::create_dir(&blocked).unwrap();
    assert_eq!(
        keystore::write(&blocked, PASSWORD, b"inert write fixture"),
        Err(nacre_crypto::Error::Io)
    );
    fs::remove_dir(&blocked).unwrap();
    assert!(fs::read(path).unwrap() == before);
    scratch.assert_wallet_published();
    assert_eq!(
        unlock(path, account, LIMITS, &mut Terminal::default()).unwrap(),
        *terminal.public_key.as_ref().unwrap()
    );

    let payload = keystore::read(path, PASSWORD).unwrap();
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o500)).unwrap();
    let result = keystore::write(path, PASSWORD, payload.expose());
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result, Err(nacre_crypto::Error::Io));
    assert!(fs::read(path).unwrap() == before);
    assert!(unlock(path, account, LIMITS, &mut Terminal::default()).is_ok());

    let result = keystore::write_with(path, PASSWORD, payload.expose(), |stage| {
        if let keystore::SaveStage::Staged(_) = stage {
            return Err(nacre_crypto::Error::Io);
        }
        Ok(())
    });
    assert_eq!(result, Err(nacre_crypto::Error::Io));
    assert!(fs::read(path).unwrap() == before);
    scratch.assert_wallet_published();
    assert!(unlock(path, account, LIMITS, &mut Terminal::default()).is_ok());

    // Move the parent after rename, before the final directory sync opens it.
    let result = keystore::write_with(path, PASSWORD, payload.expose(), |stage| {
        if let keystore::SaveStage::Published = stage {
            fs::rename(&scratch.0, &moved).unwrap();
        }
        Ok(())
    });
    fs::rename(&moved, &scratch.0).unwrap();
    assert_eq!(result, Err(nacre_crypto::Error::Io));
    assert!(fs::read(path).unwrap() != before);
    scratch.assert_wallet_published();
    assert!(unlock(path, account, LIMITS, &mut Terminal::default()).is_ok());

    // Rewrite the same plaintext with the existing atomic writer. The
    // open handle must still see the complete previous inode.
    keystore::write(path, PASSWORD, payload.expose()).unwrap();
    let after = fs::read(path).unwrap();
    assert_eq!(after.len(), before.len());
    assert!(before[14..30] != after[14..30]);
    assert!(before[30..54] != after[30..54]);
    let mut still_open = Vec::new();
    prior.read_to_end(&mut still_open).unwrap();
    assert!(before == still_open);
    assert!(keystore::read(path, PASSWORD).unwrap().expose() == payload.expose());
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    scratch.assert_wallet_published();
}

fn check_descriptors() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    let seed = RecoverySeed::from_entropy(&FIXTURE_ENTROPY, "").unwrap();
    let key = seed.derive_hybrid(0, 0).unwrap().public_key().unwrap();
    let account = identity(net(), &key);
    let label = "é".repeat(64);
    let initial = initial_descriptor(account, &key, &label);
    let mut watch = descriptor_start(account, &key, &label, true);
    watch.extend([0, 0, 0]);
    let mut many_slots = descriptor_start(account, &key, &label, false);
    let slots = [0u16, 1, 2, 998, 999, 1000, 1001, 65534, 65535];
    many_slots.extend([0, slots.len() as u8]);
    for slot in slots {
        let public = seed.derive_hybrid(0, slot).unwrap().public_key().unwrap();
        coordinate(
            0,
            slot,
            &public,
            (slot >= 1000).then_some(u32::from(slot)),
            &mut many_slots,
        );
    }
    many_slots.push(0);
    let mut auxiliary_session = descriptor_start(account, &key, &label, false);
    auxiliary_session.extend([0, 2]);
    coordinate(0, 0, &key, None, &mut auxiliary_session);
    let auxiliary = seed.derive_hybrid(0, 999).unwrap().public_key().unwrap();
    coordinate(0, 999, &auxiliary, Some(1), &mut auxiliary_session);
    auxiliary_session.push(0);

    let mut mismatched_coordinate = many_slots.clone();
    let last_key = mismatched_coordinate.len() - 1 - 5 - 1985;
    mismatched_coordinate[last_key + 1] ^= 1;
    let mut unsupported = initial.clone();
    let rule_tag = 8 + 32 + 2 + label.len() + 1 + 1;
    unsupported[rule_tag] = 3;
    let mut rotations = initial.clone();
    rotations[rule_tag + 1986] = 1;
    let mut credentials = initial.clone();
    *credentials.last_mut().unwrap() = 1;
    let long_label = initial_descriptor(account, &key, &("é".repeat(64) + "a"));
    let non_nfc = initial_descriptor(account, &key, "e\u{301}");
    let mut trailing = wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&initial]);
    trailing.push(0);
    for (payload, expected) in [
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&many_slots]),
            Ok(key.clone()),
        ),
        (
            wallet_payload(None, false, 0, &[&watch]),
            Err(Error::WatchOnly),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&initial, &watch]),
            Err(Error::DuplicateAccount),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&auxiliary_session]),
            Err(Error::InvalidDescriptor),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&mismatched_coordinate]),
            Err(Error::WrongAccount),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&unsupported]),
            Err(Error::UnsupportedDescriptor),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&rotations]),
            Err(Error::InvalidDescriptor),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&credentials]),
            Err(Error::InvalidDescriptor),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&long_label]),
            Err(Error::InvalidDescriptor),
        ),
        (
            wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&non_nfc]),
            Err(Error::InvalidDescriptor),
        ),
        (trailing, Err(Error::InvalidDescriptor)),
    ] {
        write_fixture(&path, &payload);
        let prior = fs::read(&path).unwrap();
        let mut terminal = Terminal::default();
        assert_eq!(unlock(&path, account, LIMITS, &mut terminal), expected);
        assert_eq!(terminal.displays, 0);
        assert_eq!(terminal.prompts, [Prompt::KeystorePassword]);
        assert!(fs::read(&path).unwrap() == prior);
    }
}

fn check_account_counts() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    let seed = RecoverySeed::from_entropy(&FIXTURE_ENTROPY, "").unwrap();
    let key = seed.derive_hybrid(0, 0).unwrap().public_key().unwrap();
    let account = identity(net(), &key);
    let initial = initial_descriptor(account, &key, "");
    let watch: Vec<_> = (0..4096u32)
        .map(|index| {
            let mut out = net().network_id().encode_to_vec();
            net().fork_id().encode(&mut out);
            index.encode(&mut out);
            out.extend([0xff; 28]);
            out.extend([0, 1, 0, 0, 0, 0]); // empty label, watch-only, no initial rule or lists
            out
        })
        .collect();
    for (count, expected) in [
        (4095, Ok(key.clone())),
        (4096, Ok(key.clone())),
        (4097, Err(Error::InvalidDescriptor)),
    ] {
        let mut descriptors = vec![initial.as_slice()];
        descriptors.extend(watch[..count - 1].iter().map(Vec::as_slice));
        let payload = wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &descriptors);
        write_fixture(&path, &payload);
        let observed = unlock(&path, account, LIMITS, &mut Terminal::default());
        transition(
            "account count",
            count,
            "accounts",
            expected.as_ref().map(|_| ()),
            observed.as_ref().map(|_| ()),
        );
        assert_eq!(observed, expected);
    }
}

fn check_budget_and_labels() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    let label = "a".repeat(127);
    let mut first = Terminal::default();
    let result = wallet::create(&path, net(), &label, &mut { ROOM }, &mut first);
    transition("label", label.len(), "bytes", true, result.is_ok());
    let account = result.unwrap();
    let file_len = fs::metadata(&path).unwrap().len() as usize;
    let memory = 262_144 * 1024 + 3 * file_len;
    let retained = fs::read(&path).unwrap();
    for (mem, enough) in [(memory - 1, false), (memory, true), (memory + 1, true)] {
        let mut terminal = Terminal::default();
        let limits = UnlockLimits {
            requested_seconds: if mem == memory {
                1
            } else {
                LIMITS.requested_seconds
            },
            available: Available {
                memory_bytes: mem,
                disk_bytes: 0,
                ..ROOM
            },
            ..LIMITS
        };
        let result = unlock(&path, account, limits, &mut terminal);
        transition("unlock memory", mem, "bytes", enough, result.is_ok());
        if enough {
            assert_eq!(result.unwrap(), *first.public_key.as_ref().unwrap());
        } else {
            assert_eq!(result, Err(Error::Memory));
            assert!(terminal.prompts.is_empty());
        }
    }
    for seconds in [0, 5] {
        let mut terminal = Terminal::default();
        let limits = UnlockLimits {
            requested_seconds: seconds,
            ..LIMITS
        };
        assert_eq!(
            unlock(&path, account, limits, &mut terminal),
            Err(Error::Duration)
        );
        assert!(terminal.prompts.is_empty());
    }

    let mut extra = Terminal::default();
    assert_eq!(
        wallet::create(
            &scratch.0.join("mem-low"),
            net(),
            &label,
            &mut Available {
                memory_bytes: memory - 1,
                ..ROOM
            },
            &mut extra,
        ),
        Err(Error::Memory)
    );
    assert_eq!(
        wallet::create(
            &scratch.0.join("long-label"),
            net(),
            &"a".repeat(129),
            &mut { ROOM },
            &mut extra,
        ),
        Err(Error::InvalidDescriptor)
    );
    assert!(extra.prompts.is_empty());

    assert_eq!(file_len, 4264);
    let allocation = file_evidence(&path).1;
    let unit = scratch.allocation_unit();
    assert_eq!(allocation, file_len.div_ceil(unit) * unit);
    let save_bytes = allocation * if cfg!(windows) { 2 } else { 1 };
    let two = save_bytes * 2;
    for quota in [two - 1, two, two + 1] {
        let mut allowance = Available {
            disk_bytes: quota,
            ..ROOM
        };
        let first = scratch.0.join(format!("first-{quota}"));
        let second = scratch.0.join(format!("second-{quota}"));
        wallet::create(
            &first,
            net(),
            &label,
            &mut allowance,
            &mut Terminal::default(),
        )
        .unwrap();
        assert_eq!(allowance.disk_bytes, quota - save_bytes);
        assert_eq!(file_evidence(&first).1, allocation);
        let mut terminal = Terminal::default();
        let result = wallet::create(&second, net(), &label, &mut allowance, &mut terminal);
        transition(
            "cumulative disk credit",
            quota,
            "bytes",
            quota >= two,
            result.is_ok(),
        );
        if quota < two {
            assert_eq!(result, Err(Error::Disk));
            assert!(terminal.prompts.is_empty());
            assert_eq!(terminal.displays, 0);
            assert!(!second.exists());
        } else {
            assert_ne!(result.unwrap(), account);
            assert_eq!(file_evidence(&second).1, allocation);
            assert_eq!(allowance.disk_bytes, quota - two);
        }
    }
    for quota in [save_bytes - 1, save_bytes, save_bytes + 1] {
        let mut allowance = Available {
            disk_bytes: quota,
            ..ROOM
        };
        let output = scratch.0.join(format!("single-{quota}"));
        let mut terminal = Terminal::default();
        let result = wallet::create(&output, net(), &label, &mut allowance, &mut terminal);
        transition(
            "wallet disk credit",
            quota,
            "bytes",
            quota >= save_bytes,
            result.is_ok(),
        );
        if quota < save_bytes {
            assert_eq!(result, Err(Error::Disk));
            assert!(terminal.prompts.is_empty());
            assert_eq!(terminal.displays, 0);
            assert!(!output.exists());
        } else {
            assert_eq!(allowance.disk_bytes, quota - save_bytes);
        }
    }
    let entries = new_wallet_entries(&scratch.0);
    for inodes in [entries - 1, entries, entries + 1] {
        let mut allowance = Available {
            disk_inodes: inodes,
            ..ROOM
        };
        let output = scratch.0.join(format!("inode-{inodes}"));
        let mut terminal = Terminal::default();
        let result = wallet::create(&output, net(), &label, &mut allowance, &mut terminal);
        transition(
            "wallet entry credit",
            inodes,
            "entries",
            inodes >= entries,
            result.is_ok(),
        );
        if inodes < entries {
            assert_eq!(result, Err(Error::Disk));
            assert!(terminal.prompts.is_empty());
            assert_eq!(terminal.displays, 0);
        } else {
            assert_eq!(allowance.disk_inodes, inodes - entries);
        }
    }
    #[cfg(unix)]
    for free_blocks in [2, 3, 4] {
        transition(
            "volume credit",
            free_blocks,
            "4096-byte blocks",
            if free_blocks < 3 {
                Err(Error::Disk)
            } else {
                Ok(8192)
            },
            ROOM.check_storage(file_len, 4096, free_blocks, Some(99)),
        );
    }
    #[cfg(unix)]
    for free_inodes in [0, 1, 2] {
        transition(
            "volume metadata",
            free_inodes,
            "entries",
            if free_inodes == 0 {
                Err(Error::Disk)
            } else {
                Ok(8192)
            },
            ROOM.check_storage(file_len, 4096, 99, Some(free_inodes)),
        );
    }

    let larger = "a".repeat(128);
    let large_path = scratch.0.join("large");
    assert_eq!(
        wallet::create(
            &large_path,
            net(),
            &larger,
            &mut Available {
                memory_bytes: memory + 1,
                ..ROOM
            },
            &mut extra
        ),
        Err(Error::Memory)
    );
    assert!(extra.prompts.is_empty());
    let bigger = wallet::create(
        &large_path,
        net(),
        &larger,
        &mut Available {
            memory_bytes: memory + 6,
            ..ROOM
        },
        &mut extra,
    )
    .unwrap();
    transition("label", larger.len(), "bytes", true, large_path.exists());
    assert_eq!(
        fs::metadata(&large_path).unwrap().len() as usize,
        file_len + 2
    );
    assert_eq!(
        unlock(&large_path, bigger, LIMITS, &mut Terminal::default()).unwrap(),
        *extra.public_key.as_ref().unwrap()
    );
    assert!(fs::read(path).unwrap() == retained);
}

fn check_recovery_bounds() {
    for length in [31, 32, 33] {
        transition(
            "recovery entropy",
            length,
            "bytes",
            length == 32,
            RecoverySeed::from_entropy(&[0; 33][..length], "").is_ok(),
        );
    }
    let mut words = ["abandon"; 25];
    words[23] = "art";
    for count in [23, 24, 25] {
        transition(
            "recovery phrase",
            count,
            "words",
            count == 24,
            RecoverySeed::from_phrase(&words[..count].join(" "), "").is_ok(),
        );
    }
    // The caller binds the network to the authenticated definition, so
    // creation reaches the private display on public and private IDs alike.
    let scratch = Scratch::new();
    for network in [1, 3, 4, 5] {
        let mut terminal = Terminal {
            cancel_display: true,
            ..Terminal::default()
        };
        let attempt = wallet::create(
            &scratch.wallet(),
            Net::new(network, 0).unwrap(),
            "",
            &mut { ROOM },
            &mut terminal,
        );
        assert_eq!(attempt, Err(Error::Cancelled));
        assert_eq!(terminal.displays, 1);
    }
}

fn check_password_lengths() {
    let scratch = Scratch::new();
    for (password, passphrase) in [("", ""), ("1", "x"), ("12", "xy")] {
        let length = password.len();
        let path = scratch.0.join(format!("password-{length}.nbe"));
        let mut terminal = Terminal {
            password: Some(password),
            passphrase,
            ..Terminal::default()
        };
        let created = wallet::create(&path, net(), "", &mut { ROOM }, &mut terminal);
        transition(
            "keystore password",
            length,
            "bytes",
            length != 0,
            created.is_ok(),
        );
        if length == 0 {
            assert_eq!(created, Err(Error::PasswordRequired));
            assert!(!path.exists());
        } else {
            let account = created.unwrap();
            let expected = terminal.public_key.take().unwrap();
            let observed = unlock(&path, account, LIMITS, &mut terminal);
            assert_eq!(observed, Ok(expected));
        }
    }
}

fn check_passphrase_memory() {
    const FILE_LEN: usize = 4264;
    const BASE: usize = 268_448_248; // 256 MiB KDF scratch plus three file buffers.
    let label = "a".repeat(127);
    for (bytes, cost) in [(3, 268_448_392), (24_576, 269_627_896)] {
        let scratch = Scratch::new();
        let path = scratch.wallet();
        for memory_bytes in [cost - 1, cost, cost + 1] {
            let allowance = Available {
                memory_bytes,
                ..ROOM
            };
            transition(
                "recovery normalization memory",
                memory_bytes,
                "bytes",
                memory_bytes >= cost,
                allowance.check_input_memory(FILE_LEN, bytes).is_ok(),
            );
        }
        let input = "\u{fdfa}".repeat(bytes / 3);
        // Unicode's max 24 decomposed bytes per input byte, with two buffers.
        assert_eq!(input.len(), bytes);
        assert_eq!(cost, BASE + 48 * bytes);
        let mut available = Available {
            memory_bytes: cost - 1,
            ..ROOM
        };
        let mut first = Terminal {
            passphrase: &input,
            ..Terminal::default()
        };
        assert_eq!(
            wallet::create(&path, net(), &label, &mut available, &mut first),
            Err(Error::Memory)
        );
        assert_eq!(first.displays, 0);
        assert_eq!(available.work, ROOM.work);

        let mut confirmation = Terminal {
            passphrase: "x",
            repeat: Some(&input),
            ..Terminal::default()
        };
        assert_eq!(
            wallet::create(&path, net(), &label, &mut available, &mut confirmation),
            Err(Error::Memory)
        );
        assert_eq!(confirmation.displays, 1);
        assert_eq!(confirmation.confirmations, 1);
        assert_eq!(confirmation.prompts, [Prompt::RecoveryPassphrase; 2]);
        assert_eq!(available.disk_inodes, ROOM.disk_inodes);
        assert!(!path.exists());

        for memory_bytes in [cost, cost + 1] {
            let path = scratch.0.join(format!("memory-{memory_bytes}.nbe"));
            let entries = new_wallet_entries(&scratch.0);
            let mut available = Available {
                memory_bytes,
                ..ROOM
            };
            let mut terminal = Terminal {
                passphrase: &input,
                ..Terminal::default()
            };
            let account =
                wallet::create(&path, net(), &label, &mut available, &mut terminal).unwrap();
            assert_eq!(terminal.displays, 1);
            assert_eq!(terminal.confirmations, 1);
            assert_eq!(
                terminal.prompts,
                [
                    Prompt::RecoveryPassphrase,
                    Prompt::RecoveryPassphrase,
                    Prompt::KeystorePassword,
                ]
            );
            assert_eq!(available.disk_inodes, ROOM.disk_inodes - entries);
            assert_eq!(path.metadata().unwrap().len(), FILE_LEN as u64);
            for memory_bytes in [cost - 1, memory_bytes] {
                let mut reopened = Terminal {
                    passphrase: &input,
                    ..Terminal::default()
                };
                let result = unlock(
                    &path,
                    account,
                    UnlockLimits {
                        available: Available {
                            memory_bytes,
                            ..ROOM
                        },
                        ..LIMITS
                    },
                    &mut reopened,
                );
                if memory_bytes < cost {
                    assert_eq!(result.err(), Some(Error::Memory));
                } else {
                    assert!(result.is_ok_and(|key| Some(key) == terminal.public_key));
                }
                assert_eq!(
                    reopened.prompts,
                    [Prompt::KeystorePassword, Prompt::RecoveryPassphrase]
                );
            }
            fs::remove_file(&path).unwrap();
        }
    }
    let synthetic_bytes = 24_420_000;
    let cost = 1_440_608_248;
    for memory_bytes in [cost - 1, cost, cost + 1] {
        let allowance = Available {
            memory_bytes,
            ..ROOM
        };
        transition(
            "synthetic recovery normalization memory",
            memory_bytes,
            "bytes",
            memory_bytes >= cost,
            allowance
                .check_input_memory(FILE_LEN, synthetic_bytes)
                .is_ok(),
        );
    }
    assert_eq!(
        ROOM.check_input_memory(FILE_LEN, usize::MAX),
        Err(Error::Memory)
    );
}

fn check_creation_work() {
    const FILE_LEN: u64 = 4137;
    // Argon2 block passes, password bytes, and authenticated bytes after
    // the 54-byte header and two-byte length prefix.
    const SAVE_WORK: u64 = 262_144 * 3 + PASSWORD.len() as u64 + FILE_LEN - 54 - 2;
    // A recovery entry costs 2048 PBKDF2 rounds and 4096 for the key.
    // U+FDFA adds 6 input bytes across two passes and 33 hashed bytes.
    // The reordered marks add five passes of four bytes, 256 classes,
    // four bytes copied by the sort and four bytes hashed by PBKDF2.
    for (passphrase, entry_cost, create_cost, reopen_cost) in [
        ("", 6144, 796_693, 808_746),
        ("\u{fdfa}", 6183, 802_915, 808_785),
        ("\u{315}\u{300}", 6428, 803_405, 809_030),
    ] {
        let scratch = Scratch::new();
        let path = scratch.wallet();
        let retry_path = scratch.0.join("retry");
        let needs_repeat = !passphrase.is_empty();
        assert_eq!(
            create_cost,
            SAVE_WORK + entry_cost * (1 + u64::from(needs_repeat))
        );

        // Isolate each entry from the keystore work. A terminal refusal after
        // the first derivation and a blank password after the repeat mark success.
        for confirmation in [false, true] {
            if confirmation && !needs_repeat {
                continue;
            }
            let spent_before_entry = if confirmation { entry_cost } else { 0 };
            for work in [0, entry_cost - 1, entry_cost, entry_cost + 1] {
                let enough = work >= entry_cost;
                let mut available = Available {
                    work: spent_before_entry + work,
                    ..ROOM
                };
                let mut terminal = Terminal {
                    passphrase,
                    decline: !confirmation,
                    password: Some(""),
                    ..Terminal::default()
                };
                let expected = match (enough, confirmation) {
                    (false, _) => Error::Work,
                    (true, false) => Error::Cancelled,
                    (true, true) => Error::PasswordRequired,
                };
                transition(
                    "recovery entry work",
                    work,
                    "units",
                    Err(expected),
                    wallet::create(&path, net(), "", &mut available, &mut terminal).map(|_| ()),
                );
                assert_eq!(available.work, work_left(work, entry_cost, 4095));
                assert_eq!(terminal.displays, usize::from(confirmation || enough));
                assert_eq!(terminal.confirmations, terminal.displays);
                assert_eq!(
                    terminal.prompts.len(),
                    1 + usize::from(confirmation) + usize::from(confirmation && enough)
                );
                assert_eq!(available.disk_inodes, ROOM.disk_inodes);
                assert_eq!(available.disk_bytes, ROOM.disk_bytes);
                assert!(!path.exists());
            }
        }

        for work in [0, create_cost - 1, create_cost, create_cost + 1] {
            let path = scratch.0.join(format!("work-{work}.nbe"));
            let entries = new_wallet_entries(&scratch.0);
            let mut available = Available { work, ..ROOM };
            let result = wallet::create(
                &path,
                net(),
                "",
                &mut available,
                &mut Terminal {
                    passphrase,
                    ..Terminal::default()
                },
            );
            transition(
                "create work",
                work,
                "units",
                work >= create_cost,
                result.is_ok(),
            );
            assert_eq!(available.work, work_left(work, create_cost, 4080));
            if work < create_cost {
                assert_eq!(result, Err(Error::Work));
                assert_eq!(available.disk_inodes, ROOM.disk_inodes);
                assert_eq!(available.disk_bytes, ROOM.disk_bytes);
                assert_eq!(scratch.wallets(), 0);
            } else {
                result.unwrap();
                let metadata = path.metadata().unwrap();
                assert_eq!(metadata.len(), FILE_LEN);
                assert_eq!(available.disk_inodes, ROOM.disk_inodes - entries);
                assert_eq!(
                    ROOM.disk_bytes - available.disk_bytes,
                    file_evidence(&path).1 * if cfg!(windows) { 2 } else { 1 }
                );
                fs::remove_file(&path).unwrap();
            }
        }

        let mut available = Available {
            work: 2 * create_cost - 1,
            ..ROOM
        };
        let mut terminal = Terminal {
            passphrase,
            ..Terminal::default()
        };
        let account = wallet::create(&path, net(), "", &mut available, &mut terminal).unwrap();
        let create_again = |available: &mut Available| {
            wallet::create(
                &retry_path,
                net(),
                "",
                available,
                &mut Terminal {
                    passphrase,
                    ..Terminal::default()
                },
            )
        };
        assert_eq!(available.work, create_cost - 1);
        let space_after_first = (available.disk_bytes, available.disk_inodes);
        assert_eq!(create_again(&mut available), Err(Error::Work));
        assert_eq!(available.work, 4080);
        assert_eq!(
            (available.disk_bytes, available.disk_inodes),
            space_after_first
        );
        scratch.assert_wallet_published();
        let retry_entries = new_wallet_entries(&scratch.0);
        available.work = create_cost;
        create_again(&mut available).unwrap();
        assert_eq!(available.work, 0);
        assert_eq!(available.disk_inodes, space_after_first.1 - retry_entries);
        fs::remove_file(&retry_path).unwrap();

        let original = fs::read(&path).unwrap();
        let inode = file_evidence(&path).0;
        let reopen = |limits: &mut UnlockLimits| {
            LockedWallet::open(&path, &mut limits.available)
                .unwrap()
                .with_primary(
                    account,
                    wallet::InstalledNet::new(account.net.network_id(), false),
                    limits,
                    &mut Terminal {
                        passphrase,
                        ..Terminal::default()
                    },
                    Instant::now,
                    |primary| primary.public_key(),
                )
        };
        for work in [0, reopen_cost - 1, reopen_cost, reopen_cost + 1] {
            let mut limits = UnlockLimits {
                available: Available {
                    work,
                    disk_bytes: 0,
                    disk_inodes: 0,
                    ..ROOM
                },
                ..LIMITS
            };
            let result = reopen(&mut limits);
            transition(
                "reopen work",
                work,
                "units",
                work >= reopen_cost,
                result.is_ok(),
            );
            if work < reopen_cost {
                assert_eq!(result.err(), Some(Error::Work));
            } else {
                assert!(result.is_ok_and(|key| Some(key) == terminal.public_key));
            }
            assert_eq!(limits.available.work, work_left(work, reopen_cost, 4095));
            assert_eq!(
                (limits.available.disk_bytes, limits.available.disk_inodes),
                (0, 0)
            );
            assert_eq!(file_evidence(&path).0, inode);
            assert!(fs::read(&path).unwrap() == original);
        }
        let mut limits = UnlockLimits {
            available: Available {
                work: 2 * reopen_cost - 1,
                ..ROOM
            },
            ..LIMITS
        };
        assert!(reopen(&mut limits).is_ok_and(|key| Some(key) == terminal.public_key));
        assert_eq!(limits.available.work, reopen_cost - 1);
        assert_eq!(reopen(&mut limits).err(), Some(Error::Work));
        assert_eq!(limits.available.work, 4095);
        limits.available.work = reopen_cost;
        assert!(reopen(&mut limits).is_ok_and(|key| Some(key) == terminal.public_key));
        assert_eq!(limits.available.work, 0);
        assert_eq!(limits.available.disk_inodes, ROOM.disk_inodes);
        assert_eq!(file_evidence(&path).0, inode);
        assert!(fs::read(&path).unwrap() == original);
        fs::remove_file(&path).unwrap();
    }
}

fn work_left(work: u64, cost: u64, one_short: u64) -> u64 {
    match work {
        0 => 0,
        work if work == cost - 1 => one_short,
        work => work - cost,
    }
}

fn check_verification_work() {
    let scratch = Scratch::new();
    let path = scratch.wallet();
    let passphrase = "\u{fdfa}";
    let seed = RecoverySeed::from_entropy(&FIXTURE_ENTROPY, passphrase).unwrap();
    let public = seed.derive_hybrid(0, 0).unwrap().public_key().unwrap();
    let known = identity(net(), &public);
    let mut coordinates = Vec::new();
    let mut ends = vec![0];
    for slot in 0..4096u16 {
        let key = seed.derive_hybrid(0, slot).unwrap().public_key().unwrap();
        coordinate(
            0,
            slot,
            &key,
            (slot >= 1000).then_some(u32::from(slot)),
            &mut coordinates,
        );
        ends.push(coordinates.len());
    }
    for count in [1, 2, 3, 4095, 4096, 4097] {
        let mut descriptor = descriptor_start(known, &public, "", false);
        descriptor.push(0);
        VarU64(count as u64).encode(&mut descriptor);
        descriptor.extend_from_slice(&coordinates[..ends[count.min(4096)]]);
        if count == 4097 {
            descriptor.extend_from_slice(&coordinates[..ends[1]]);
        }
        descriptor.push(0);
        let payload = wallet_payload(Some(&FIXTURE_ENTROPY), true, 0, &[&descriptor]);
        write_fixture(&path, &payload);
        let run = |budget: u64| {
            let mut limits = UnlockLimits {
                available: Available {
                    work: budget,
                    disk_bytes: 0,
                    disk_inodes: 0,
                    ..ROOM
                },
                ..LIMITS
            };
            let clock = Cell::new(0);
            let result = LockedWallet::open(&path, &mut limits.available)
                .unwrap()
                .with_primary(
                    known,
                    wallet::InstalledNet::new(known.net.network_id(), false),
                    &mut limits,
                    &mut Terminal {
                        passphrase,
                        ..Terminal::default()
                    },
                    || {
                        clock.set(clock.get() + 1);
                        Instant::now()
                    },
                    |primary| primary.public_key(),
                );
            (result, budget - limits.available.work, clock.get())
        };
        let (expected, measured, clocks) = run(u64::MAX);
        let auth = 262_144 * 3 + PASSWORD.len() as u64 + payload.len() as u64 + 16;
        if count == 4097 {
            assert_eq!(expected, Err(Error::InvalidDescriptor));
            assert_eq!(clocks, 0);
            assert_eq!(measured, auth + 1 + 1 + 1985);
            continue;
        }
        assert_eq!(expected, Ok(public.clone()));
        assert_ne!(clocks, 0);
        // Include both authenticated passes, all key re-derivations, and
        // UTF-8 input scans plus the normalized passphrase bytes hashed by PBKDF2.
        assert_eq!(
            measured,
            auth + 1
                + 2 * (1 + 1985 + count as u64 * 1992)
                + 2048
                + 2 * passphrase.len() as u64
                + 33
                + (count as u64 + 1) * 4096
        );
        for budget in [measured - 1, measured, measured + 1] {
            let (result, charged, clocks) = run(budget);
            transition(
                "descriptor verification work",
                budget,
                "units",
                budget >= measured,
                result.is_ok(),
            );
            if budget < measured {
                assert_eq!(result, Err(Error::Work));
                assert_eq!(clocks, 0);
                assert_eq!(charged, measured - 4096);
            } else {
                assert_eq!(result, Ok(public.clone()));
                assert_eq!(charged, measured);
                assert_ne!(clocks, 0);
            }
        }
        if count == 1 {
            let mut limits = LIMITS;
            let result = LockedWallet::open(&path, &mut limits.available)
                .unwrap()
                .with_primary(
                    known,
                    wallet::InstalledNet::new(known.net.network_id(), false),
                    &mut limits,
                    &mut Terminal {
                        password: Some("wrong"),
                        ..Terminal::default()
                    },
                    Instant::now,
                    |_| unreachable!(),
                );
            assert_eq!(result, Err::<(), _>(Error::Authentication));
            assert_eq!(
                ROOM.work - limits.available.work,
                auth - PASSWORD.len() as u64 + 5
            );
        }
    }
}

fn check_numeric_and_file_bounds() {
    assert_eq!(wallet::next_account_index(None, 0), Ok(0));
    assert_eq!(wallet::next_account_index(Some(0), 0), Ok(1));
    for (gap, expected) in [(19, Ok(2)), (20, Err(Error::Gap)), (21, Err(Error::Gap))] {
        transition(
            "recovery gap",
            gap,
            "unused accounts",
            expected,
            wallet::next_account_index(Some(1), gap),
        );
    }
    assert_eq!(
        wallet::next_account_index(Some(u32::MAX - 2), 0),
        Ok(u32::MAX - 1)
    );
    assert_eq!(
        wallet::next_account_index(Some(u32::MAX - 1), 0),
        Ok(u32::MAX)
    );
    assert_eq!(
        wallet::next_account_index(Some(u32::MAX), 0),
        Err(Error::IndexExhausted)
    );

    for (kind, limit, exact) in [
        ("accounts", wallet::MAX_ACCOUNTS, 4096),
        ("rotations", wallet::MAX_ROTATIONS, 256),
        ("coordinates", wallet::MAX_COORDINATES, 4096),
        ("credentials", wallet::MAX_CREDENTIALS, 64),
    ] {
        assert_eq!(limit, exact);
        for count in [0, 1, limit - 1, limit, limit + 1, u64::MAX] {
            let wire = VarU64(count).encode_to_vec();
            transition(
                kind,
                count,
                "entries",
                if count <= limit {
                    Ok(count as usize)
                } else {
                    Err(Error::InvalidDescriptor)
                },
                wallet::bounded_count(&mut Reader::new(&wire), limit),
            );
        }
        for wire in [&[][..], &[0x80, 0][..]] {
            assert_eq!(
                wallet::bounded_count(&mut Reader::new(wire), limit),
                Err(Error::InvalidDescriptor)
            );
        }
    }

    for (requested, authorized, allowed) in [
        (0, 4, false),
        (1, 4, true),
        (2, 4, true),
        (3, 4, true),
        (4, 4, true),
        (5, 4, false),
        (1, 0, false),
        (1, 1, true),
        (1, 2, true),
        (u32::MAX, u32::MAX, true),
    ] {
        let limits = UnlockLimits {
            requested_seconds: requested,
            authorized_seconds: authorized,
            ..LIMITS
        };
        transition(
            "unlock duration",
            format_args!("{requested}/{authorized}"),
            "requested/authorized seconds",
            if allowed {
                Ok(Duration::from_secs(requested.into()))
            } else {
                Err(Error::Duration)
            },
            limits.duration(),
        );
    }

    let max = 16_777_216;
    let largest_payload = max - 54 - 4 - 16;
    for (length, expected) in [
        (max - 1, Ok(max - 1)),
        (max, Ok(max)),
        (max + 1, Err(Error::InvalidFile)),
    ] {
        transition(
            "whole keystore",
            length,
            "bytes",
            expected,
            wallet::file_size(length - 54 - 4 - 16),
        );
    }
    assert_eq!(wallet::file_size(usize::MAX), Err(Error::InvalidFile));
    assert_eq!(wallet::file_size(usize::MAX - 16), Err(Error::InvalidFile));
    assert_eq!(ROOM.check_memory(usize::MAX), Err(Error::Memory));
    assert_eq!(ROOM.check_memory(usize::MAX / 3), Err(Error::Memory));
    let bytes = vec![0; largest_payload + 1];
    assert_eq!(
        keystore::encrypt(PASSWORD, &bytes),
        Err(nacre_crypto::Error::InvalidKeystore)
    );
    for len in [largest_payload - 1, largest_payload] {
        let file = keystore::encrypt(PASSWORD, &bytes[..len]).unwrap();
        assert_eq!(file.len(), wallet::file_size(len).unwrap());
        assert!(keystore::decrypt(PASSWORD, &file).unwrap().expose() == &bytes[..len]);
    }
    let mut oversized = bytes;
    oversized.resize(max + 1, 0);
    assert!(matches!(
        keystore::decrypt(PASSWORD, &oversized),
        Err(nacre_crypto::Error::InvalidKeystore)
    ));

    let header = keystore::encrypt(PASSWORD, b"").unwrap();
    assert_eq!(header.len(), 54 + 1 + 16);
    for size in [53, 54, 55] {
        assert!(keystore::decrypt(PASSWORD, &header[..size]).is_err());
    }
    let mut short_header = header.clone();
    short_header.remove(53);
    transition(
        "header",
        53,
        "bytes",
        false,
        keystore::decrypt(PASSWORD, &short_header).is_ok(),
    );
    transition(
        "header",
        54,
        "bytes",
        true,
        keystore::decrypt(PASSWORD, &header).is_ok(),
    );
    let mut long_header = header.clone();
    long_header.insert(54, 0);
    transition(
        "header",
        55,
        "bytes",
        false,
        keystore::decrypt(PASSWORD, &long_header).is_ok(),
    );
    // A counted 15-byte ciphertext is rejected before authentication.
    // 16 and 17 bytes are the authenticated encodings of zero and one bytes.
    let mut short_tag = header.clone();
    short_tag[54] = 15;
    short_tag.pop();
    transition(
        "minimum tag",
        15,
        "bytes",
        Err(nacre_crypto::Error::InvalidKeystore),
        keystore::decrypt(PASSWORD, &short_tag).map(|_| ()),
    );
    assert_eq!(header[54], 16);
    transition(
        "minimum tag",
        16,
        "bytes",
        Ok(0),
        keystore::decrypt(PASSWORD, &header).map(|plain| plain.expose().len()),
    );
    let one_byte = keystore::encrypt(PASSWORD, &[0]).unwrap();
    assert_eq!(one_byte[54], 17);
    transition(
        "minimum tag",
        17,
        "bytes",
        Ok(1),
        keystore::decrypt(PASSWORD, &one_byte).map(|plain| plain.expose().len()),
    );
}

#[test]
fn wallet_recovery_length_uses_the_file_bound() {
    for (length, expected) in [
        (16_777_215, Ok(16_777_215)),
        (16_777_216, Ok(16_777_216)),
        (16_777_217, Err(Error::InvalidFile)),
    ] {
        transition(
            "wallet recovery length",
            length,
            "bytes",
            expected,
            wallet::checked_file_len(length),
        );
    }
}

#[test]
fn pilot_authority_disposable_account() {
    check_creation();
    check_cancel_and_save();
    check_descriptors();
    check_account_counts();
    check_budget_and_labels();
    check_recovery_bounds();
    check_password_lengths();
    check_passphrase_memory();
    check_creation_work();
    check_verification_work();
    check_numeric_and_file_bounds();
}

fn import_wallet_bytes(path: &Path, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    #[cfg(windows)]
    {
        let directory = Directory::open_private(path.parent().unwrap()).unwrap();
        let name = Name::native(path.file_name().unwrap()).unwrap();
        let file = directory.create_file(&name).unwrap();
        file.io().write_all_at(0, bytes).unwrap();
        file.io().flush().unwrap();
    }
}

#[test]
#[ignore = "requires transfer of disposable files between Unix and Windows"]
fn wallet_file_exchange() {
    let exchange = PathBuf::from(
        std::env::var_os("NACRE_TEST_WALLET_EXCHANGE").expect("private fixture exchange directory"),
    );
    let phase = std::env::var("NACRE_TEST_WALLET_EXCHANGE_PHASE").expect("exchange phase");
    let seed = RecoverySeed::from_entropy(&FIXTURE_ENTROPY, "").unwrap();
    let public = seed.derive_hybrid(0, 0).unwrap().public_key().unwrap();
    let known = identity(net(), &public);
    let descriptor = initial_descriptor(known, &public, "platform exchange");
    let payload = wallet_payload(Some(&FIXTURE_ENTROPY), false, 0, &[&descriptor]);
    let scratch = Scratch::new();
    let path = scratch.wallet();
    match (cfg!(windows), phase.as_str()) {
        (false, "write") => {
            write_fixture(&path, &payload);
            let bytes = fs::read(&path).unwrap();
            import_wallet_bytes(&exchange.join("unix.nbe"), &bytes);
            println!("Exported Unix wallet, {} bytes", bytes.len());
        }
        (true, "exchange") | (false, "read") => {
            let from = if cfg!(windows) {
                "unix.nbe"
            } else {
                "windows.nbe"
            };
            let bytes = fs::read(exchange.join(from)).unwrap();
            import_wallet_bytes(&path, &bytes);
            assert_eq!(
                unlock(&path, known, LIMITS, &mut Terminal::default()),
                Ok(public.clone())
            );
            assert!(keystore::read(&path, PASSWORD).unwrap().expose() == &payload);
            println!(
                "Opened {from}, {} bytes and expected public identity",
                bytes.len()
            );
            if cfg!(windows) {
                write_fixture(&path, &payload);
                let bytes = fs::read(&path).unwrap();
                assert_ne!(bytes, fs::read(exchange.join(from)).unwrap());
                import_wallet_bytes(&exchange.join("windows.nbe"), &bytes);
                println!("Exported Windows wallet, {} bytes", bytes.len());
            }
        }
        _ => panic!("exchange phase must match the platform"),
    }
}

#[cfg(windows)]
#[test]
fn win_wallet_refuses_redirected_approval() {
    use std::{
        env,
        process::{Command, Stdio},
    };
    use wallet::ConsoleTerminal;

    const CHILD: &str = "WALLET_REDIRECTED_APPROVAL_CHILD";
    if env::var_os(CHILD).is_some() {
        assert!(matches!(
            ConsoleTerminal::open(24, Instant::now() + Duration::from_secs(10), None),
            Err(Error::Io)
        ));
        return;
    }
    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "win_wallet_refuses_redirected_approval",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "redirected-stdin child exited {}",
        output.status
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    assert!(output.stderr.is_empty());
    println!("Redirected approval stdin expected refusal, child passed");
}

#[cfg(unix)]
#[test]
fn indexed_wallet_creation_charges_both_files() {
    use std::os::unix::fs::MetadataExt;

    let scratch = Scratch::new();
    let output = scratch.0.join("wallet.nbe");
    let mut allowance = Available {
        disk_inodes: 1,
        ..ROOM
    };
    let mut terminal = Terminal::default();
    assert_eq!(
        wallet::create(&output, net(), "primary", &mut allowance, &mut terminal),
        Err(Error::Disk),
    );
    assert!(terminal.prompts.is_empty());
    assert!(!output.exists());
    let index = scratch.0.join("wallet-accounts.0");
    assert!(!index.exists());

    allowance.disk_inodes = 2;
    let bytes = allowance.disk_bytes;
    wallet::create(&output, net(), "primary", &mut allowance, &mut terminal).unwrap();
    let blocks = output.metadata().unwrap().blocks() + index.metadata().unwrap().blocks();
    assert_eq!(allowance.disk_inodes, 0);
    assert_eq!(bytes - allowance.disk_bytes, blocks as usize * 512);
}
