#![cfg(windows)]

#[path = "../src/wallet.rs"]
mod wallet;

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use nacre_crypto::{Net, keystore};
use nacre_host::windows::{
    capacity::DiskBudget,
    commit::{Barrier, Operation},
    console::cancellation_requested,
    files::{Directory, Name, ReaderShare},
    process::Cancellation,
};
use wallet::{Account, Available, ConsoleTerminal, Error, LockedWallet, PrivateTerminal, Prompt};

const PASSWORD: &str = "disposable encrypted wallet fixture";
const ALLOWANCE: Available = Available {
    memory_bytes: usize::MAX,
    disk_bytes: usize::MAX,
    disk_inodes: u64::MAX,
    work: u64::MAX,
    recovery: Vec::new(),
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = PathBuf::from(
            env::var_os("NACRE_TEST_FILE_ROOT").expect("checked local NTFS fixture root"),
        );
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name = format!("wallet-{:032x}", u128::from_le_bytes(random));
        Directory::open(&root)
            .unwrap()
            .create_private_child(&Name::text(&name).unwrap())
            .unwrap();
        Self(root.join(name))
    }

    fn wallet(&self) -> PathBuf {
        self.0.join("wallet.nbe")
    }

    fn directory(&self) -> Directory {
        Directory::open_private(&self.0).unwrap()
    }

    fn allocation_unit(&self) -> usize {
        DiskBudget::new(self.directory().handle().try_clone_to_owned().unwrap())
            .unwrap()
            .measure()
            .unwrap()
            .allocation_unit
            .get() as usize
    }

    fn import(&self, ciphertext: &[u8]) {
        let file = self
            .directory()
            .create_file(&Name::text("wallet.nbe").unwrap())
            .unwrap();
        file.io().write_all_at(0, ciphertext).unwrap();
        file.io().flush().unwrap();
    }

    fn staged_path(&self) -> PathBuf {
        fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap())
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".nacre-wallet-redo-")
            })
            .expect("wallet redo workspace")
            .path()
            .join("pending-stage")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove disposable wallet directory");
    }
}

#[derive(Default)]
struct Terminal<'a> {
    displays: usize,
    prompts: usize,
    confirm: Option<&'a mut dyn FnMut()>,
}

impl PrivateTerminal for Terminal<'_> {
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<(), Error> {
        self.displays += 1;
        assert_eq!(self.displays, 1);
        assert_eq!(phrase.split(' ').count(), 24);
        Ok(())
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str, Error> {
        self.prompts += 1;
        Ok(match prompt {
            Prompt::KeystorePassword => PASSWORD,
            Prompt::RecoveryPassphrase => "",
        })
    }

    fn confirm_account(&mut self, _: Account) -> Result<(), Error> {
        if let Some(confirm) = self.confirm.as_mut() {
            confirm();
        }
        Ok(())
    }
}

fn net() -> Net {
    Net::new(0xB34, 0).unwrap()
}

fn run_pwsh(program: &str, path: &Path) {
    let output = Command::new("pwsh")
        .args(["-NonInteractive", "-NoProfile", "-Command", program])
        .env("WALLET_TEST_PATH", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "fixture PowerShell exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_owner_acl(path: &Path) {
    run_pwsh(
        r#"$ErrorActionPreference = 'Stop'
        $acl = Get-Acl -LiteralPath $env:WALLET_TEST_PATH
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $rights = [Security.AccessControl.FileSystemRights]'Read,Write,Delete,ChangePermissions,Synchronize'
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
            !$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or
            $rules[0].IdentityReference -ne $sid -or $rules[0].IsInherited -or
            $rules[0].AccessControlType -ne 'Allow' -or
            $rules[0].FileSystemRights -ne $rights) { throw 'wallet ACL differs from owner-only policy' }"#,
        path,
    );
}

#[test]
fn win_wallet_contention_and_parent_pin() {
    let fixture = Fixture::new();
    let path = fixture.wallet();
    let moved = fixture.0.with_extension("moved");
    let mut confirm = || {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut other = Terminal::default();
                    let observed = wallet::create(&path, net(), "", &mut { ALLOWANCE }, &mut other);
                    assert_eq!(observed, Err(Error::Busy));
                    assert_eq!((other.displays, other.prompts), (0, 0));
                    println!(
                        "Concurrent writer expected Busy before prompts, observed {observed:?}"
                    );
                })
                .join()
                .unwrap();
        });
        let result = fs::rename(&fixture.0, &moved);
        assert!(result.is_err(), "pinned parent moved during save");
        println!("Parent move expected refusal, observed {result:?}");
    };
    let mut terminal = Terminal {
        confirm: Some(&mut confirm),
        ..Terminal::default()
    };
    wallet::create(&path, net(), "", &mut { ALLOWANCE }, &mut terminal).unwrap();
    assert_eq!(terminal.displays, 1);
    assert_owner_acl(&path);
    assert!(LockedWallet::open(&path, &mut { ALLOWANCE }).is_ok());
    fs::rename(&fixture.0, &moved).unwrap();
    fs::rename(&moved, &fixture.0).unwrap();
    println!("Parent move after closing wallet handles expected success, observed success");
}

#[test]
fn win_wallet_late_destination() {
    let ciphertext = keystore::encrypt(PASSWORD, &[0x35; 4065]).unwrap();
    assert_eq!(ciphertext.len(), 4137);
    for (operation, expected, bytes) in [
        (Operation::WriteIntent, Error::AccountExists, 16_384),
        (Operation::Rename, Error::DestinationOccupied, 16_384),
        (Operation::Rename, Error::DestinationOccupied, 16_385),
    ] {
        let fixture = Fixture::new();
        let path = fixture.wallet();
        let directory = fixture.directory();
        let name = Name::text("wallet.nbe").unwrap();
        let wallet = wallet::WindowsWallet::open(&path).unwrap();
        let writer = wallet.writer().unwrap();
        let mut available = Available {
            disk_bytes: bytes,
            disk_inodes: 5,
            ..ALLOWANCE
        };
        assert_eq!(fixture.allocation_unit(), 4096);
        let observed = writer.save_ciphertext(
            &ciphertext,
            &mut available,
            &|| false,
            wallet::Save::Create,
            &mut |barrier| {
                if barrier == Barrier::Before(operation) {
                    let late = directory.create_file(&name)?;
                    late.io().write_all_at(0, b"late file")?;
                    late.io().flush()?;
                }
                Ok(())
            },
        );
        assert_eq!(observed, Err(expected));
        assert_eq!(fs::read(&path).unwrap(), b"late file");
        assert!(!fixture.staged_path().exists());
        let retained_redo = if operation == Operation::Rename {
            8192
        } else {
            0
        };
        assert_eq!(
            (available.disk_bytes, available.disk_inodes),
            (bytes - retained_redo, 1)
        );
        assert_eq!(
            available.recovery.len(),
            usize::from(operation == Operation::Rename)
        );
        println!(
            "Late destination before {operation:?} observed {observed:?}, retained {retained_redo} redo bytes and four bootstrap entries"
        );
        drop(writer);
        if operation == Operation::Rename {
            let bytes = available.disk_bytes;
            let entries = available.disk_inodes;
            assert!(matches!(
                LockedWallet::open(&path, &mut available),
                Err(Error::DestinationOccupied)
            ));
            assert_eq!(fs::read(&path).unwrap(), b"late file");
            assert_eq!(
                (available.disk_bytes, available.disk_inodes),
                (bytes, entries)
            );
        }
        fs::remove_file(&path).unwrap();
        if operation == Operation::WriteIntent {
            wallet
                .writer()
                .unwrap()
                .save_ciphertext(
                    &ciphertext,
                    &mut available,
                    &|| false,
                    wallet::Save::Create,
                    &mut |_| Ok(()),
                )
                .unwrap();
        } else {
            // The late file was test-owned. Once it is gone, reopening
            // replays the durable intent without overwriting someone else's file.
            let replay_bytes = available.disk_bytes;
            available.disk_bytes = 8191;
            assert!(matches!(
                LockedWallet::open(&path, &mut available),
                Err(Error::RecoveryRequired)
            ));
            assert!(!path.exists());
            assert_eq!((available.disk_bytes, available.disk_inodes), (8191, 1));
            assert_eq!(available.recovery.len(), 1);
            available.disk_bytes = replay_bytes;
            println!("Replay caller allowance 8191 refused and {replay_bytes} admitted");
            assert!(LockedWallet::open(&path, &mut available).is_ok());
        }
        let remaining = (bytes - 16_384, 0);
        assert!(available.recovery.is_empty());
        assert_eq!((available.disk_bytes, available.disk_inodes), remaining);
        assert!(LockedWallet::open(&path, &mut available).is_ok());
        assert_eq!((available.disk_bytes, available.disk_inodes), remaining);
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
    }
}

#[test]
fn win_wallet_flush_and_replay() {
    let fixture = Fixture::new();
    let path = fixture.wallet();
    let wallet = wallet::WindowsWallet::open(&path).unwrap();
    let mut available = ALLOWANCE;
    let payload = vec![0x31; 4096];
    {
        let writer = wallet.writer().unwrap();
        writer
            .save(
                PASSWORD,
                &payload,
                &mut available,
                &|| false,
                wallet::Save::Create,
                &mut |barrier| {
                    if barrier == Barrier::Before(Operation::FlushStage) {
                        assert_owner_acl(&fixture.staged_path());
                    }
                    if barrier == Barrier::Before(Operation::Rename) {
                        let moved = fixture.0.with_extension("after-flush");
                        let result = fs::rename(&fixture.0, moved);
                        assert!(result.is_err(), "pinned parent moved before publication");
                        println!("Staged parent move expected refusal, observed {result:?}");
                    }
                    Ok(())
                },
            )
            .unwrap();
    }
    assert_owner_acl(&path);
    let original = fs::read(&path).unwrap();
    let replacement = keystore::encrypt(PASSWORD, &vec![0x32; payload.len()]).unwrap();
    let unit = fixture.allocation_unit();
    let charge = 2 * original.len().div_ceil(unit) * unit;
    let quota = (available.disk_bytes, available.disk_inodes);

    let cancelled = std::cell::Cell::new(false);
    let observed = wallet.writer().unwrap().save_ciphertext(
        &replacement,
        &mut available,
        &|| cancelled.get(),
        wallet::Save::Replace,
        &mut |barrier| {
            if barrier == Barrier::After(Operation::WriteStage) {
                cancelled.set(true);
            }
            Ok(())
        },
    );
    assert_eq!(observed, Err(Error::Cancelled));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!fixture.staged_path().exists());
    assert_eq!((available.disk_bytes, available.disk_inodes), quota);
    println!("Cancellation after staged write expected rollback, observed {observed:?}");

    for (operation, failure, after_rename, expected) in [
        (
            Operation::WriteStage,
            io::ErrorKind::WriteZero,
            false,
            Error::Io,
        ),
        (
            Operation::WriteStage,
            io::ErrorKind::StorageFull,
            false,
            Error::Disk,
        ),
        (
            Operation::FlushStage,
            io::ErrorKind::Other,
            false,
            Error::Io,
        ),
        (
            Operation::FlushCompletion,
            io::ErrorKind::Other,
            false,
            Error::RecoveryRequired,
        ),
        (
            Operation::FlushCompletion,
            io::ErrorKind::Other,
            true,
            Error::Published,
        ),
    ] {
        let quota = (available.disk_bytes, available.disk_inodes);
        let mut renamed = false;
        let observed = wallet.writer().unwrap().save_ciphertext(
            &replacement,
            &mut available,
            &|| false,
            wallet::Save::Replace,
            &mut |barrier| {
                renamed |= barrier == Barrier::After(Operation::Rename);
                if barrier == Barrier::Before(operation) && (!after_rename || renamed) {
                    return Err(failure.into());
                }
                Ok(())
            },
        );
        println!(
            "Wallet {operation:?} {failure:?} after new rename={renamed}, expected {expected:?}, observed {observed:?}"
        );
        assert_eq!(observed, Err(expected));
        assert_eq!(renamed, after_rename);
        assert!(!fixture.staged_path().exists());
        if expected != Error::Published {
            assert_eq!(fs::read(&path).unwrap(), original);
        } else {
            assert_eq!(fs::read(&path).unwrap(), replacement);
        }
        assert_eq!(
            (available.disk_bytes, available.disk_inodes),
            if after_rename {
                (quota.0 - charge, quota.1 - 1)
            } else {
                quota
            }
        );
        assert_eq!(available.recovery.len(), usize::from(after_rename));
        if !after_rename {
            assert!(LockedWallet::open(&path, &mut available).is_ok());
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!((available.disk_bytes, available.disk_inodes), quota);
        }
    }
    let directory = fixture.directory();
    let name = Name::text("wallet.nbe").unwrap();
    let identity = directory
        .open_read(&name, ReaderShare::Pinned)
        .unwrap()
        .identity();
    for _ in 0..2 {
        assert!(LockedWallet::open(&path, &mut available).is_ok());
        assert!(available.recovery.is_empty());
        assert_eq!(
            (available.disk_bytes, available.disk_inodes),
            (quota.0 - charge, quota.1 - 1)
        );
        let current = directory
            .open_read(&name, ReaderShare::Pinned)
            .unwrap()
            .identity();
        assert_eq!(current, identity);
        assert_eq!(fs::read(&path).unwrap(), replacement);
    }
    assert_owner_acl(&path);
}

#[test]
fn win_wallet_adopts_and_recovers_standalone_replacement() {
    let old = keystore::encrypt(PASSWORD, b"standalone fixture").unwrap();
    let new = keystore::encrypt(PASSWORD, b"first replacement").unwrap();
    let next = keystore::encrypt(PASSWORD, b"second replacement").unwrap();

    let save =
        |fixture: &Fixture, bytes: &[u8], observe: &mut dyn FnMut(Barrier) -> io::Result<()>| {
            wallet::WindowsWallet::open(&fixture.wallet())
                .unwrap()
                .writer()
                .unwrap()
                .save_ciphertext(
                    bytes,
                    &mut { ALLOWANCE },
                    &|| false,
                    wallet::Save::Replace,
                    &mut |at| observe(at),
                )
        };

    let sample = Fixture::new();
    sample.import(&old);
    let mut trace = Vec::new();
    save(&sample, &new, &mut |at| {
        trace.push(at);
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(sample.wallet()).unwrap(), new);
    let intent = trace
        .iter()
        .position(|&at| at == Barrier::After(Operation::WriteIntent))
        .unwrap();
    let rename = trace
        .iter()
        .position(|&at| at == Barrier::After(Operation::Rename))
        .unwrap();

    for (cut, &barrier) in trace.iter().enumerate() {
        let fixture = Fixture::new();
        fixture.import(&old);
        let path = fixture.wallet();
        let mut reached = 0;
        let interrupted = save(&fixture, &new, &mut |at| {
            if reached == cut + 1 {
                // The interrupted save withdraws its own reset slot.
                assert!(matches!(
                    at,
                    Barrier::Before(Operation::RollbackFlush)
                        | Barrier::After(Operation::RollbackFlush)
                ));
                return Ok(());
            }
            assert_eq!(at, trace[reached]);
            reached += 1;
            if reached == cut + 1 {
                Err(io::Error::other("standalone replacement cut"))
            } else {
                Ok(())
            }
        });
        if cut >= rename {
            assert_eq!(interrupted, Err(Error::Published));
        } else if cut >= intent {
            assert_eq!(interrupted, Err(Error::RecoveryRequired));
        } else {
            assert!(interrupted.is_err());
            assert_ne!(interrupted, Err(Error::Published));
        }
        assert_eq!(reached, cut + 1);
        assert_eq!(
            &fs::read(&path).unwrap(),
            if cut < rename { &old } else { &new }
        );
        let expected = if cut < intent { &old } else { &new };
        for _ in 0..2 {
            assert!(LockedWallet::open(&path, &mut { ALLOWANCE }).is_ok());
            assert_eq!(&fs::read(&path).unwrap(), expected, "cut {cut} {barrier:?}");
        }
        save(&fixture, &next, &mut |_| Ok(())).unwrap();
        assert!(LockedWallet::open(&path, &mut { ALLOWANCE }).is_ok());
        assert_eq!(fs::read(&path).unwrap(), next, "retry after cut {cut}");
        println!("Standalone cut {cut} {barrier:?}, recovered and replaced");
    }

    let foreign = Fixture::new();
    foreign.import(b"private file with no wallet framing");
    assert_eq!(
        save(&foreign, &new, &mut |_| Ok(())),
        Err(Error::InvalidFile)
    );
    assert_eq!(
        fs::read(foreign.wallet()).unwrap(),
        b"private file with no wallet framing"
    );
}

#[test]
fn win_wallet_pinned_reader_requires_an_explicit_retry() {
    let original = keystore::encrypt(PASSWORD, b"pinned reader predecessor").unwrap();
    let replacement = keystore::encrypt(PASSWORD, b"pinned reader replacement").unwrap();
    for managed in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.wallet();
        let wallet = wallet::WindowsWallet::open(&path).unwrap();
        if managed {
            wallet
                .writer()
                .unwrap()
                .save_ciphertext(
                    &original,
                    &mut { ALLOWANCE },
                    &|| false,
                    wallet::Save::Create,
                    &mut |_| Ok(()),
                )
                .unwrap();
        } else {
            fixture.import(&original);
        }
        let directory = fixture.directory();
        let name = Name::text("wallet.nbe").unwrap();
        let reader = directory.open_read(&name, ReaderShare::Pinned).unwrap();
        let identity = reader.identity();
        let mut available = ALLOWANCE;
        let mut began_intent = false;
        let observed = wallet.writer().unwrap().save_ciphertext(
            &replacement,
            &mut available,
            &|| false,
            wallet::Save::Replace,
            &mut |at| {
                began_intent |= at == Barrier::Before(Operation::WriteIntent);
                Ok(())
            },
        );
        assert_eq!(observed, Err(Error::Busy));
        assert!(!began_intent);
        assert!(available.recovery.is_empty());
        assert_eq!(available.disk_bytes, ALLOWANCE.disk_bytes);
        assert_eq!(
            available.disk_inodes,
            ALLOWANCE.disk_inodes - if managed { 0 } else { 4 }
        );
        assert!(!fixture.staged_path().exists());
        let alternate = fixture.staged_path().with_file_name("slot-b");
        assert_eq!(alternate.metadata().unwrap().len(), 0);
        drop(reader);
        assert!(LockedWallet::open(&path, &mut available).is_ok());
        assert_eq!(directory.probe(&name).unwrap().unwrap().identity, identity);
        assert_eq!(fs::read(&path).unwrap(), original);
        wallet
            .writer()
            .unwrap()
            .save_ciphertext(
                &replacement,
                &mut available,
                &|| false,
                wallet::Save::Replace,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), replacement);
    }
}

#[test]
fn win_wallet_disk_failure_preserves_pending_intent() {
    let ciphertext = keystore::encrypt(PASSWORD, &[0x35; 4065]).unwrap();
    for (operation, kind, expected) in [
        (
            Operation::WriteStage,
            io::ErrorKind::StorageFull,
            Error::Disk,
        ),
        (
            Operation::Rename,
            io::ErrorKind::StorageFull,
            Error::RecoveryRequired,
        ),
        (
            Operation::Rename,
            io::ErrorKind::QuotaExceeded,
            Error::RecoveryRequired,
        ),
    ] {
        let fixture = Fixture::new();
        assert_eq!(fixture.allocation_unit(), 4096);
        let path = fixture.wallet();
        let wallet = wallet::WindowsWallet::open(&path).unwrap();
        let mut available = Available {
            disk_bytes: 16_384,
            disk_inodes: 5,
            ..ALLOWANCE
        };
        let observed = wallet.writer().unwrap().save_ciphertext(
            &ciphertext,
            &mut available,
            &|| false,
            wallet::Save::Create,
            &mut |at| {
                if at == Barrier::Before(operation) {
                    return Err(kind.into());
                }
                Ok(())
            },
        );
        assert_eq!(observed, Err(expected));
        assert!(!path.exists());
        assert!(!fixture.staged_path().exists());
        assert_eq!(available.disk_inodes, 1);
        if expected == Error::Disk {
            assert!(available.recovery.is_empty());
            assert_eq!(available.disk_bytes, 16_384);
            assert!(matches!(
                LockedWallet::open(&path, &mut available),
                Err(Error::Io)
            ));
            assert_eq!((available.disk_bytes, available.disk_inodes), (16_384, 1));
            assert!(!path.exists());
        } else {
            assert_eq!(available.recovery.len(), 1);
            assert_eq!(available.disk_bytes, 8192);
            assert!(LockedWallet::open(&path, &mut available).is_ok());
            assert!(available.recovery.is_empty());
            assert_eq!((available.disk_bytes, available.disk_inodes), (0, 0));
            assert_eq!(fs::read(&path).unwrap(), ciphertext);
        }
    }
}

#[test]
fn win_wallet_reuses_paid_stage_after_the_published_name_is_lost() {
    let fixture = Fixture::new();
    assert_eq!(fixture.allocation_unit(), 4096);
    let path = fixture.wallet();
    let wallet = wallet::WindowsWallet::open(&path).unwrap();
    let ciphertext = keystore::encrypt(PASSWORD, &[0x35; 4065]).unwrap();
    let mut available = Available {
        disk_bytes: 16_384,
        disk_inodes: 5,
        ..ALLOWANCE
    };
    assert_eq!(
        wallet.writer().unwrap().save_ciphertext(
            &ciphertext,
            &mut available,
            &|| false,
            wallet::Save::Create,
            &mut |at| {
                if at == Barrier::Before(Operation::FlushCompletion) {
                    return Err(io::Error::other("completion cut"));
                }
                Ok(())
            },
        ),
        Err(Error::Published)
    );
    assert_eq!(fs::read(&path).unwrap(), ciphertext);
    assert_eq!((available.disk_bytes, available.disk_inodes), (0, 0));
    assert_eq!(available.recovery.len(), 1);
    fs::remove_file(&path).unwrap();

    // A regular open with the same numerical remainder cannot fund the stage.
    let mut uncredited = Available {
        disk_bytes: 0,
        disk_inodes: 0,
        ..ALLOWANCE
    };
    assert!(matches!(
        LockedWallet::open(&path, &mut uncredited),
        Err(Error::RecoveryRequired)
    ));
    assert!(!path.exists());
    for _ in 0..2 {
        assert!(LockedWallet::open(&path, &mut available).is_ok());
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
        assert_eq!((available.disk_bytes, available.disk_inodes), (0, 0));
        assert!(available.recovery.is_empty());
    }
    // An allowance holding a superseded receipt can still open the clean file.
    assert!(LockedWallet::open(&path, &mut uncredited).is_ok());
    assert!(uncredited.recovery.is_empty());
}

#[test]
fn win_standalone_wallet_sharing_is_busy() {
    use std::os::windows::fs::OpenOptionsExt;

    let fixture = Fixture::new();
    let path = fixture.wallet();
    let original = Fixture::new();
    let mut original_allowance = ALLOWANCE;
    let account = wallet::create(
        &original.wallet(),
        net(),
        "x",
        &mut original_allowance,
        &mut Terminal::default(),
    )
    .unwrap();
    fixture.import(&fs::read(original.wallet()).unwrap());
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let mut available = ALLOWANCE;
    assert!(matches!(
        LockedWallet::open(&path, &mut available),
        Err(Error::Busy)
    ));
    let mut terminal = Terminal::default();
    assert_eq!(
        wallet::create(&path, net(), "x", &mut available, &mut terminal),
        Err(Error::Busy)
    );
    assert_eq!((terminal.prompts, terminal.displays), (0, 0));
    drop(held);
    let held = fs::File::open(&path).unwrap();
    held.try_lock().unwrap();
    let wallet = LockedWallet::open(&path, &mut available).unwrap();
    let mut limits = wallet::UnlockLimits {
        requested_seconds: 10,
        authorized_seconds: 30,
        available,
    };
    assert_eq!(
        wallet.with_primary(
            account,
            wallet::InstalledNet::new(account.net.network_id(), false),
            &mut limits,
            &mut terminal,
            Instant::now,
            |_| Ok(())
        ),
        Err(Error::Busy)
    );
    assert_eq!((terminal.prompts, terminal.displays), (0, 0));
    drop(held);
    LockedWallet::open(&path, &mut limits.available)
        .unwrap()
        .with_primary(
            account,
            wallet::InstalledNet::new(account.net.network_id(), false),
            &mut limits,
            &mut terminal,
            Instant::now,
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        wallet::create(&path, net(), "x", &mut limits.available, &mut terminal),
        Err(Error::AccountExists)
    );
}

#[test]
#[ignore = "requires a private fixture root on NTFS with 512-byte allocation units"]
fn win_wallet_long_name_storage_before_prompts() {
    for bytes in [9727, 9728, 9729] {
        let fixture = Fixture::new();
        assert_eq!(fixture.allocation_unit(), 512);
        let path = fixture.0.join("a".repeat(240));
        let mut available = Available {
            disk_bytes: bytes,
            disk_inodes: 5,
            ..ALLOWANCE
        };
        let mut terminal = Terminal::default();
        let result = wallet::create(&path, net(), "x", &mut available, &mut terminal);
        if bytes < 9728 {
            assert_eq!(result, Err(Error::Disk));
            assert_eq!(
                (terminal.prompts, terminal.displays, available.disk_bytes),
                (0, 0, bytes)
            );
            assert!(!path.exists());
        } else {
            result.unwrap();
            assert_eq!((terminal.prompts, terminal.displays), (2, 1));
            assert_eq!(
                (available.disk_bytes, available.disk_inodes),
                (bytes - 9728, 0)
            );
            assert_eq!(path.metadata().unwrap().len(), 4138);
        }
    }
}

#[test]
fn win_wallet_caller_allowance() {
    // The production empty-label wallet is 4,137 bytes. Encrypt a disposable
    // payload with the same on-disk length once for all storage trials.
    let ciphertext = keystore::encrypt(PASSWORD, &[0x35; 4065]).unwrap();
    assert_eq!(ciphertext.len(), 4137);
    for (bytes, entries, expected, charged_entries) in [
        (16_383, 5, Err(Error::Disk), 4),
        (16_384, 5, Ok(()), 5),
        (16_385, 5, Ok(()), 5),
        (16_384, 3, Err(Error::Disk), 3),
        (16_384, 4, Err(Error::Disk), 4),
        (16_384, 6, Ok(()), 5),
    ] {
        let fixture = Fixture::new();
        assert_eq!(fixture.allocation_unit(), 4096);
        let path = fixture.wallet();
        let location = wallet::WindowsWallet::open(&path).unwrap();
        let writer = location.writer().unwrap();
        let mut available = Available {
            disk_bytes: bytes,
            disk_inodes: entries,
            ..ALLOWANCE
        };
        let save = |available: &mut Available| {
            writer.save_ciphertext(
                &ciphertext,
                available,
                &|| false,
                wallet::Save::Create,
                &mut |_| Ok(()),
            )
        };
        let observed = save(&mut available);
        println!(
            "Caller allowance {bytes} bytes and {entries} entries expected {expected:?}, observed {observed:?}"
        );
        assert_eq!(observed, expected);
        assert_eq!(available.disk_inodes, entries - charged_entries);
        assert_eq!(
            available.disk_bytes,
            bytes - if expected.is_ok() { 16_384 } else { 0 }
        );
        assert_eq!(path.exists(), expected.is_ok());
        if expected.is_err() {
            // Replenish only the space needed by the missing entries.
            available.disk_bytes = 16_384;
            available.disk_inodes = 5 - charged_entries;
            save(&mut available).unwrap();
            assert_eq!((available.disk_bytes, available.disk_inodes), (0, 0));
        }
        drop(writer);
        let mut no_growth = Available {
            disk_bytes: 0,
            disk_inodes: 0,
            ..ALLOWANCE
        };
        assert!(LockedWallet::open(&path, &mut no_growth).is_ok());
        assert_eq!(fs::read(&path).unwrap(), ciphertext);
    }

    for (bytes, expected) in [
        (16_383, Err(Error::Disk)),
        (16_384, Err(Error::Cancelled)),
        (16_385, Err(Error::Cancelled)),
    ] {
        let fixture = Fixture::new();
        assert_eq!(fixture.allocation_unit(), 4096);
        let path = fixture.wallet();
        let location = wallet::WindowsWallet::open(&path).unwrap();
        let cancelled = std::cell::Cell::new(false);
        let mut available = Available {
            disk_bytes: bytes,
            disk_inodes: 5,
            ..ALLOWANCE
        };
        let observed = location.writer().unwrap().save_ciphertext(
            &ciphertext,
            &mut available,
            &|| cancelled.get(),
            wallet::Save::Create,
            &mut |at| {
                if at == Barrier::Before(Operation::WriteIntent) {
                    cancelled.set(true);
                }
                Ok(())
            },
        );
        assert_eq!(observed, expected);
        assert_eq!((available.disk_bytes, available.disk_inodes), (bytes, 1));
        assert!(available.recovery.is_empty());
        assert!(!fixture.staged_path().exists());
        assert!(matches!(
            LockedWallet::open(&path, &mut available),
            Err(Error::Io)
        ));
        assert!(!path.exists());
        assert_eq!((available.disk_bytes, available.disk_inodes), (bytes, 1));
    }

    // Creating the default name first publishes the 107-byte public account
    // index: one more entry and one more allocation unit, admitted before any
    // prompt. The keystore save then finds the writer lease present.
    let fixture = Fixture::new();
    let path = fixture.wallet();
    let index = fixture.0.join("wallet-accounts.0");
    for (bytes, entries) in [(20_479, 6), (20_480, 5)] {
        let mut short = Available {
            disk_bytes: bytes,
            disk_inodes: entries,
            ..ALLOWANCE
        };
        let mut terminal = Terminal::default();
        assert_eq!(
            wallet::create(&path, net(), "", &mut short, &mut terminal),
            Err(Error::Disk)
        );
        assert_eq!((terminal.prompts, terminal.displays), (0, 0));
        assert_eq!((short.disk_bytes, short.disk_inodes), (bytes, entries));
        assert!(!path.exists());
        assert!(!index.exists());
    }
    let mut exact = Available {
        disk_bytes: 20_480,
        disk_inodes: 6,
        ..ALLOWANCE
    };
    let mut terminal = Terminal::default();
    wallet::create(&path, net(), "", &mut exact, &mut terminal).unwrap();
    assert_eq!(path.metadata().unwrap().len(), 4137);
    assert_eq!(index.metadata().unwrap().len(), 107);
    assert_eq!((exact.disk_bytes, exact.disk_inodes), (0, 0));
    assert_eq!(terminal.displays, 1);
}

#[test]
fn win_wallet_cancellation_after_key_derivation() {
    let fixture = Fixture::new();
    let path = fixture.wallet();
    let location = wallet::WindowsWallet::open(&path).unwrap();
    let writer = location.writer().unwrap();
    let cancelled = Cancellation::new().unwrap();
    assert!(!cancellation_requested(&cancelled).unwrap());
    let mut available = ALLOWANCE;
    let observed = writer.save(
        PASSWORD,
        b"disposable cancellation fixture",
        &mut available,
        &|| cancellation_requested(&cancelled).unwrap(),
        wallet::Save::Create,
        &mut |at| {
            assert_eq!(at, Barrier::Before(Operation::AcquireLease));
            cancelled.cancel()
        },
    );
    assert_eq!(observed, Err(Error::Cancelled));
    assert!(available.work < ALLOWANCE.work);
    assert_eq!(available.disk_bytes, ALLOWANCE.disk_bytes);
    assert_eq!(available.disk_inodes, ALLOWANCE.disk_inodes);
    assert!(!path.exists());
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    println!("Cancellation after key derivation left the storage allowance intact");
}

#[test]
fn win_wallet_rejects_inherited_read_and_junction() {
    let fixture = Fixture::new();
    run_pwsh(
        r#"$ErrorActionPreference = 'Stop'
        # Set-Acl also writes audit rules, which needs an administrator right.
        $directory = [IO.DirectoryInfo]::new($env:WALLET_TEST_PATH)
        $acl = [IO.FileSystemAclExtensions]::GetAccessControl($directory, 'Access')
        $world = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $world, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
        [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl)
        $child = New-Item -ItemType Directory -Path (Join-Path $env:WALLET_TEST_PATH 'inherited')
        $rules = (Get-Acl -LiteralPath $child.FullName).GetAccessRules($false, $true, [Security.Principal.SecurityIdentifier])
        if (!($rules | Where-Object IdentityReference -eq $world)) { throw 'missing inherited read grant' }"#,
        &fixture.0,
    );
    let mut terminal = Terminal::default();
    let observed = wallet::create(
        &fixture.0.join("inherited").join("wallet.nbe"),
        net(),
        "",
        &mut { ALLOWANCE },
        &mut terminal,
    );
    assert_eq!(observed, Err(Error::Io));
    assert_eq!((terminal.displays, terminal.prompts), (0, 0));
    println!("Inherited read grant expected refusal before prompts, observed {observed:?}");

    let fixture = Fixture::new();
    run_pwsh(
        r#"$ErrorActionPreference = 'Stop'
        $target = New-Item -ItemType Directory -Path (Join-Path $env:WALLET_TEST_PATH 'real')
        $null = New-Item -ItemType Junction -Path (Join-Path $env:WALLET_TEST_PATH 'junction') -Target $target.FullName"#,
        &fixture.0,
    );
    let observed = wallet::create(
        &fixture.0.join("junction").join("wallet.nbe"),
        net(),
        "",
        &mut { ALLOWANCE },
        &mut terminal,
    );
    assert_eq!(observed, Err(Error::Io));
    assert_eq!((terminal.displays, terminal.prompts), (0, 0));
    assert!(!fixture.0.join("real").join("wallet.nbe").exists());
    println!("Parent junction expected refusal before prompts, observed {observed:?}");
}

#[test]
#[ignore = "requires a second standard SID and a prepared owner-mismatch fixture"]
fn windows_wallet_rejects_foreign_owner() {
    let path = PathBuf::from(
        env::var_os("NACRE_TEST_WALLET_FOREIGN_FILE").expect("foreign-owned disposable file"),
    );
    run_pwsh(
        r#"$ErrorActionPreference = 'Stop'
        $owner = (Get-Acl -LiteralPath $env:WALLET_TEST_PATH).GetOwner([Security.Principal.SecurityIdentifier])
        if ($owner -eq [Security.Principal.WindowsIdentity]::GetCurrent().User) { throw 'fixture has the current owner' }"#,
        &path,
    );
    let parent = Directory::open_private(path.parent().unwrap()).unwrap();
    assert_eq!(
        parent
            .open_read(
                &Name::native(path.file_name().unwrap()).unwrap(),
                ReaderShare::Pinned,
            )
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let original = fs::read(&path).expect("fixture grants the controller a raw read");
    assert!(matches!(
        LockedWallet::open(&path, &mut { ALLOWANCE }),
        Err(Error::Io)
    ));
    let mut terminal = Terminal::default();
    assert_eq!(
        wallet::create(&path, net(), "", &mut { ALLOWANCE }, &mut terminal),
        Err(Error::Io)
    );
    assert_eq!((terminal.displays, terminal.prompts), (0, 0));
    assert_eq!(fs::read(&path).unwrap(), original);
    println!("Foreign owner expected access refusal before prompts, observed both");
}

#[test]
#[ignore = "requires a disposable full NTFS volume"]
fn windows_wallet_full_volume() {
    check_full_volume("NACRE_TEST_WALLET_FULL_ROOT", false);
}

#[test]
#[ignore = "requires a disposable full NTFS volume with an existing custody lease"]
fn windows_wallet_full_volume_existing_lease() {
    check_full_volume("NACRE_TEST_WALLET_FULL_LEASE_ROOT", true);
}

fn check_full_volume(root: &str, existing_lease: bool) {
    let parent =
        PathBuf::from(env::var_os(root).expect("private parent on a disposable full NTFS volume"));
    assert_eq!(parent.join(".nacre-wallet-lease").exists(), existing_lease);
    let directory = Directory::open_private(&parent).unwrap();
    let space = DiskBudget::new(directory.handle().try_clone_to_owned().unwrap())
        .unwrap()
        .measure()
        .unwrap();
    let unit = space.allocation_unit.get();
    assert!(space.volume_free_bytes < unit);
    let path = parent.join("never-published.nbe");
    assert!(!path.exists());
    let mut terminal = Terminal::default();
    let observed = wallet::create(&path, net(), "", &mut { ALLOWANCE }, &mut terminal);
    assert_eq!(observed, Err(Error::Disk));
    assert_eq!((terminal.displays, terminal.prompts), (0, 0));
    assert!(!path.exists());
    println!(
        "Free bytes {}, allocation unit {unit} bytes, expected Disk, observed {observed:?}",
        space.volume_free_bytes
    );
}

#[test]
#[ignore = "requires a private attached console and a human operator"]
fn windows_wallet_private_console() {
    let fixture = Fixture::new();
    let path = fixture.wallet();
    let mut console =
        ConsoleTerminal::open(256, Instant::now() + Duration::from_secs(180), None).unwrap();
    let account = wallet::create(&path, net(), "", &mut { ALLOWANCE }, &mut console).unwrap();
    LockedWallet::open(&path, &mut { ALLOWANCE })
        .unwrap()
        .with_primary(
            account,
            wallet::InstalledNet::new(account.net.network_id(), false),
            &mut wallet::UnlockLimits {
                requested_seconds: 4,
                authorized_seconds: 4,
                available: ALLOWANCE,
            },
            &mut console,
            Instant::now,
            |primary| primary.public_key(),
        )
        .unwrap();
    println!(
        "Created and unlocked a disposable account on network {}",
        account.net.network_id()
    );
}

#[test]
#[ignore = "requires the ConPTY supervisor in a job-free Windows shell"]
fn windows_wallet_conpty() {
    use std::{
        ffi::OsStr,
        fs::File,
        io::{Read, Write},
        num::NonZeroUsize,
        os::windows::io::OwnedHandle,
        process::Stdio,
        sync::mpsc,
    };

    use nacre_host::{
        Request,
        windows::{
            console::{PrivateConsole, Pseudoconsole},
            process::{ConsoleAttachment, Launch, job_budget},
        },
    };

    const CASE: &str = "windows_wallet_conpty";
    const MODE: &str = "WALLET_CONPTY_FIXTURE_MODE";
    const RECEIPT: &str = "WALLET independent child streams checked";
    const GUARD: Duration = Duration::from_secs(30);

    let phrase = format!("{}art", "abandon ".repeat(23));
    let executable = env::current_exe().unwrap();
    let args = ["--ignored", "--exact", CASE, "--nocapture"];
    match env::var(MODE).as_deref() {
        Ok("console") => {
            let mut console = ConsoleTerminal::open(24, Instant::now() + GUARD, None).unwrap();
            console.show_recovery_phrase(&phrase).unwrap();
            assert!(console.secret(Prompt::KeystorePassword).unwrap() == "fixture-only");
            console.clear_secret();
            println!(r#"{{"fixture":"public result"}}"#);
            eprintln!("public diagnostic");
            return;
        }
        Ok("subprocess") => {
            let output = Command::new(executable)
                .args(args)
                .env(MODE, "console")
                .stdin(Stdio::inherit())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "console subprocess exited {}",
                output.status
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stdout.contains(r#"{"fixture":"public result"}"#));
            assert!(stderr.contains("public diagnostic"));
            for stream in [&stdout, &stderr] {
                assert!(!stream.contains("abandon") && !stream.contains("fixture-only"));
            }
            // The test controller can redirect this process's stdout even
            // though the process has an attached pseudoconsole.
            PrivateConsole::open()
                .unwrap()
                .write_prompt(&format!("\r\n{RECEIPT}\r\n"))
                .unwrap();
            return;
        }
        _ => {}
    }

    fn pipe() -> (File, File) {
        let (reader, writer) = io::pipe().unwrap();
        (
            OwnedHandle::from(reader).into(),
            OwnedHandle::from(writer).into(),
        )
    }

    let (pty_input, mut input) = pipe();
    let (mut output, pty_output) = pipe();
    let (send, receive) = mpsc::channel();
    let display = std::thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let count = output.read(&mut buffer).unwrap();
            if count == 0 || send.send(buffer[..count].to_vec()).is_err() {
                break;
            }
        }
    });
    let pseudoconsole = Pseudoconsole::new(240, 24, pty_input, pty_output).unwrap();
    let args = args.map(OsStr::new);
    let environment = [(OsStr::new(MODE), OsStr::new("subprocess"))];
    let mut launch = Launch::new(&executable);
    launch.console = ConsoleAttachment::Pseudo(&pseudoconsole);
    launch.arguments = &args;
    launch.environment = &environment;
    let child = launch
        .create(
            &job_budget(u64::MAX),
            &Request {
                fixed_bytes: 64 * 1024 * 1024,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            },
        )
        .unwrap()
        .resume()
        .unwrap();

    let mut transcript = Vec::new();
    let deadline = Instant::now() + GUARD;
    let prompt = b"Keystore password: ";
    while !transcript.windows(prompt.len()).any(|part| part == prompt) {
        transcript.extend(
            receive
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap(),
        );
    }
    input.write_all(b"fixture-only\r").unwrap();
    let status = child.wait(deadline, None).unwrap();
    child.wait_empty(deadline).unwrap();
    drop((child, input, pseudoconsole));
    let drain_deadline = Instant::now() + GUARD;
    loop {
        match receive.recv_timeout(drain_deadline.saturating_duration_since(Instant::now())) {
            Ok(chunk) => transcript.extend(chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("ConPTY display did not close"),
        }
    }
    display.join().unwrap();
    assert_eq!(status, 0);
    let transcript = String::from_utf8(transcript).unwrap();
    let displays = transcript.matches(&phrase).count();
    println!("WALLET ConPTY expected one phrase display, observed {displays}");
    assert_eq!(displays, 1);
    assert!(!transcript.contains("fixture-only"));
    let receipts = transcript.matches(RECEIPT).count();
    println!("WALLET ConPTY expected one complete receipt, observed {receipts}");
    assert_eq!(receipts, 1);
}

#[test]
#[ignore = "requires host-controlled process termination or VM power cut at a journal barrier"]
fn windows_wallet_cold_restart() {
    fn wait_for_cut(barrier: &str) -> ! {
        use std::io::Write;
        println!("WALLET CUT {barrier} pid {}", std::process::id());
        io::stdout().flush().unwrap();
        std::thread::park_timeout(Duration::from_secs(120));
        panic!("host did not interrupt the disposable process at {barrier}");
    }

    fn generation(path: &Path) -> u8 {
        if !path.exists() {
            return 0;
        }
        let wallet = keystore::read(path, PASSWORD).unwrap();
        match wallet.expose().as_slice() {
            b"disposable wallet cold seed" => 1,
            b"disposable wallet cold replacement" => 2,
            _ => panic!("unexpected recovered wallet payload"),
        }
    }

    let path = PathBuf::from(
        env::var_os("NACRE_TEST_WALLET_COLD_TARGET").expect("disposable target path"),
    );
    let phase = env::var("NACRE_TEST_WALLET_COLD_PHASE").expect("seed, create, replace or reopen");
    if phase == "reopen" {
        let expected = env::var("NACRE_TEST_WALLET_COLD_EXPECT")
            .unwrap()
            .parse::<u8>()
            .unwrap();
        let parent = Directory::open_private(path.parent().unwrap()).unwrap();
        let name = Name::native(path.file_name().unwrap()).unwrap();
        let mut previous = None;
        for replay in 1..=2 {
            let opened = LockedWallet::open(&path, &mut { ALLOWANCE });
            let observed = generation(&path);
            assert_eq!(opened.is_ok(), expected != 0);
            assert_eq!(observed, expected);
            let identity = parent.probe(&name).unwrap().map(|stamp| stamp.identity);
            if replay == 2 {
                assert_eq!(identity, previous);
            }
            previous = identity;
            println!(
                "WALLET VERIFIED replay {replay}, expected generation {expected}, observed {observed}"
            );
        }
        if expected == 0 {
            let location = wallet::WindowsWallet::open(&path).unwrap();
            location
                .writer()
                .unwrap()
                .save(
                    PASSWORD,
                    b"disposable wallet cold seed",
                    &mut { ALLOWANCE },
                    &|| false,
                    wallet::Save::Create,
                    &mut |_| Ok(()),
                )
                .unwrap();
            assert_eq!(generation(&path), 1);
            println!("Retry after interrupted initialization expected generation 1, observed 1");
        }
        return;
    }

    let location = wallet::WindowsWallet::open(&path).unwrap();
    let writer = location.writer().unwrap();
    let (mode, bytes): (_, &[u8]) = match phase.as_str() {
        "seed" | "create" => (wallet::Save::Create, b"disposable wallet cold seed"),
        "replace" => (wallet::Save::Replace, b"disposable wallet cold replacement"),
        _ => panic!("invalid cold trial phase"),
    };
    let cut = env::var("NACRE_TEST_WALLET_COLD_CUT").unwrap_or_default();
    let barrier = match cut.as_str() {
        "before-stage-flush" => Some(Barrier::Before(Operation::FlushStage)),
        "after-intent-flush" => Some(Barrier::After(Operation::FlushIntent)),
        "after-rename" => Some(Barrier::After(Operation::Rename)),
        "after-completion-flush" => Some(Barrier::After(Operation::FlushCompletion)),
        "ack" => None,
        "" if phase == "seed" => None,
        _ => panic!("invalid cold trial barrier"),
    };
    let mut renamed = false;
    writer
        .save(
            PASSWORD,
            bytes,
            &mut { ALLOWANCE },
            &|| false,
            mode,
            &mut |at| {
                renamed |= at == Barrier::After(Operation::Rename);
                if barrier == Some(at) && (cut != "after-completion-flush" || renamed) {
                    wait_for_cut(&cut);
                }
                Ok(())
            },
        )
        .unwrap();
    println!("WALLET ACK generation {}", generation(&path));
    if cut == "ack" {
        wait_for_cut(&cut);
    }
}

#[test]
fn win_wallet_native_component_boundary() {
    let fixture = Fixture::new();
    let limit = fixture.directory().max_component_units();
    for units in [limit - 1, limit, limit + 1] {
        let path = fixture.0.join("a".repeat(units));
        let result = wallet::WindowsWallet::open(&path);
        let expected = units <= limit;
        println!(
            "Target name {units} UTF-16 units, expected accepted {expected}, observed {}",
            result.is_ok()
        );
        assert_eq!(result.is_ok(), expected);
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
}

#[test]
#[ignore = "provisions a new private directory on a disposable Windows fixture volume"]
fn windows_wallet_prepare_private_parent() {
    let path = PathBuf::from(
        env::var_os("NACRE_TEST_WALLET_DEVICE_ROOT").expect("new disposable private directory"),
    );
    let parent = Directory::open(path.parent().unwrap()).unwrap();
    let name = Name::native(path.file_name().unwrap()).unwrap();
    let child = parent.create_private_child(&name).unwrap();
    assert_eq!(
        Directory::open_private(&path).unwrap().identity(),
        child.identity()
    );
    println!("Prepared private fixture directory");
}
