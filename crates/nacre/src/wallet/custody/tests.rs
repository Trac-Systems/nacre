use std::cell::Cell;
#[cfg(windows)]
use std::fs;

use super::*;

#[cfg(unix)]
#[allow(
    clippy::duplicate_mod,
    reason = "The standalone wallet test crates have no `local` module"
)]
#[path = "../../local/roots/before_exec.rs"]
mod before_exec;

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name = format!("nacre-custody-{:032x}", u128::from_le_bytes(random));
        let path = std::env::temp_dir().join(&name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
        }
        // An owner-only DACL, as the data root's `keys` directory has.
        #[cfg(windows)]
        Directory::open(&std::env::temp_dir())
            .unwrap()
            .create_private_child(&Name::text(&name).unwrap())
            .unwrap();
        Self(path)
    }

    #[cfg(unix)]
    fn open(&self) -> File {
        private_file(&self.0, true).unwrap()
    }

    #[cfg(windows)]
    fn open(&self) -> Directory {
        Directory::open_private(&self.0).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Terminal<'a> {
    phrase: &'a str,
    passphrase: &'a str,
    password: &'a str,
    prompts: usize,
    warnings: Vec<String>,
}

impl PrivateTerminal for Terminal<'_> {
    fn show_recovery_phrase(&mut self, _: &str) -> Result<()> {
        panic!("recovery phrase displayed after creation");
    }

    fn recovery_phrase(&mut self) -> Result<&str> {
        Ok(self.phrase)
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str> {
        self.prompts += 1;
        Ok(match prompt {
            Prompt::KeystorePassword => self.password,
            Prompt::RecoveryPassphrase => self.passphrase,
        })
    }

    fn warn(&mut self, message: &str) -> Result<()> {
        self.warnings.push(message.into());
        Ok(())
    }

    fn confirm_account(&mut self, _: Account) -> Result<()> {
        Ok(())
    }
}

fn room() -> Available {
    Available {
        memory_bytes: 512 * 1024 * 1024,
        disk_bytes: usize::MAX,
        disk_inodes: 100,
        work: u64::MAX,
        #[cfg(windows)]
        recovery: Vec::new(),
    }
}

#[test]
fn account_gap() {
    RecoverySeed::with_new_phrase(|entropy, phrase, _| {
        let net = Net::new(73, 0).unwrap();
        let other_net = Net::new(74, 0).unwrap();
        let passphrase = "throwaway restore passphrase";
        let password = "throwaway wallet password";
        let mut terminal = Terminal {
            phrase,
            passphrase,
            password,
            prompts: 0,
            warnings: Vec::new(),
        };
        let mut available = room();
        let seed = RecoverySeed::from_entropy(entropy, passphrase).unwrap();
        let id = |index| {
            DefaultAccount::derive(&seed, net, index, &mut room())
                .unwrap()
                .account
                .id
        };
        let zero = id(0);
        let visits = Cell::new(0);
        for (used, saved, scan, expected, reads) in [
            (20, None, 0, 20, 41),
            (21, None, 0, 0, 21),
            (21, None, 22, 21, 42),
            (26, Some(25), 0, 26, 47),
        ] {
            visits.set(0);
            let used = id(used);
            let mut chain = Chain {
                net,
                used: &mut |id| {
                    visits.set(visits.get() + 1);
                    Ok(id == zero || id == used)
                },
            };
            let high_water = discover(
                &seed,
                &mut chain,
                saved,
                scan,
                &mut available,
                &|| false,
                |_, _, _| Ok(()),
            );
            assert_eq!(high_water, Ok(expected));
            assert_eq!(visits.get(), reads);
        }

        let scratch = Scratch::new();
        let directory = scratch.open();
        let name = "wallet.nbe";
        let nineteenth = id(19);
        let mut chain = Chain {
            net,
            used: &mut |id| Ok(id == nineteenth),
        };
        let first = restore_phrase(
            &directory,
            name,
            &mut chain,
            0,
            &mut available,
            &mut terminal,
        )
        .unwrap();
        assert_eq!(first, Account { net, id: zero });

        let twentieth = id(20);
        let mut chain = Chain {
            net,
            used: &mut |id| Ok(id == zero),
        };
        let mut absent = Terminal {
            phrase,
            passphrase: "",
            password,
            prompts: 0,
            warnings: Vec::new(),
        };
        assert_eq!(
            add_account(
                &directory,
                name,
                "test",
                &mut chain,
                &mut available,
                &mut absent
            ),
            Err(Error::PassphraseRequired),
        );
        let wrong = add_account(
            &directory,
            name,
            "test",
            &mut Chain {
                net: other_net,
                used: &mut |_| unreachable!(),
            },
            &mut available,
            &mut terminal,
        );
        assert_eq!(wrong, Err(Error::WrongNet));
        let next = add_account(
            &directory,
            name,
            "test",
            &mut chain,
            &mut available,
            &mut terminal,
        )
        .unwrap();
        assert_eq!(next, Account { net, id: twentieth });
        let saved = fs::read(scratch.0.join(name)).unwrap();
        assert_eq!(
            add_account(
                &directory,
                name,
                "test",
                &mut chain,
                &mut available,
                &mut terminal
            ),
            Err(Error::Gap),
        );
        assert!(fs::read(scratch.0.join(name)).unwrap() == saved);
        let (_, plaintext, _) = open_wallet(
            LockedWallet::open_at(&directory, name).unwrap(),
            &mut available,
            &mut terminal,
        )
        .unwrap();
        let wallet = Wallet::parse(plaintext.expose()).unwrap();
        let rows = wallet.records(None, &mut available, &|| false).unwrap();
        assert_eq!(wallet.high_water, 20);
        assert_eq!(rows.last().unwrap().label.as_str(), "test");
        assert!(wallet.needs_passphrase);
    })
    .unwrap();
}

/// A child forked while the custody writer lock is held shares the lock's
/// open file description until its exec. The next writer still gets the
/// lock once the first one is dropped.
#[cfg(unix)]
#[test]
fn dropped_writer_frees_custody_before_a_forked_child_execs() {
    let scratch = Scratch::new();
    let directory = scratch.open();
    let held = lock_writer(&directory).unwrap();
    before_exec::with_child_before_exec(|| {
        assert!(matches!(lock_writer(&directory), Err(Error::Busy)));
        drop(held);
        let next = lock_writer(&directory).unwrap();
        assert!(matches!(lock_writer(&directory), Err(Error::Busy)));
        drop(next);
    });
    lock_writer(&directory).unwrap();
}

#[test]
fn custody_roundtrip() {
    RecoverySeed::with_new_phrase(|entropy, phrase, _| {
        let scratch = Scratch::new();
        let directory = scratch.open();
        let net = Net::new(73, 0).unwrap();
        let password = "throwaway roundtrip password";
        let passphrase = "throwaway roundtrip passphrase";
        let mut terminal = Terminal {
            phrase,
            passphrase,
            password,
            prompts: 0,
            warnings: Vec::new(),
        };
        let mut available = room();
        let seed = RecoverySeed::from_entropy(entropy, passphrase).unwrap();
        let first = DefaultAccount::derive(&seed, net, 0, &mut available).unwrap();
        let rotated = DefaultAccount::derive(&seed, net, 1, &mut available).unwrap();
        let watch = [0x24; 32];
        let label = Label::new("primary".into()).unwrap();
        let mut descriptors = Vec::new();
        append_default(&mut descriptors, 0, &first, &label).unwrap();
        append_default(&mut descriptors, 1, &rotated, &label).unwrap();
        let rotated_bytes = &mut descriptors[1];
        // Two distinct public rules in their recorded rotation order.
        let rotation_offset = 8 + 32 + label.encode_to_vec().len() + 2 + rotated.rule.len();
        let mut rotations = vec![2];
        rotations.extend_from_slice(&first.rule);
        rotations.extend_from_slice(&rotated.rule);
        rotated_bytes.splice(rotation_offset..rotation_offset + 1, rotations);
        // SEC1 encoding of the public P-256 base point.
        let rp_key = blake3::Hash::from_hex(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        )
        .unwrap();
        rotated_bytes.pop();
        rotated_bytes.extend([1, 2, 3]);
        rotated_bytes.extend_from_slice(rp_key.as_bytes());
        BoundedBytes::<1024>::new(vec![1, 2, 3])
            .unwrap()
            .encode(rotated_bytes);
        [0x13; 32].encode(rotated_bytes);
        BoundedString::<512>::new("https://example.invalid".into())
            .unwrap()
            .encode(rotated_bytes);
        let mut watched = Vec::new();
        net.network_id().encode(&mut watched);
        net.fork_id().encode(&mut watched);
        watch.encode(&mut watched);
        Label::new("watched".into()).unwrap().encode(&mut watched);
        watched.extend([1, 0, 0, 0, 0]);
        descriptors.push(watched.clone());

        let wallet = Wallet {
            entropy: Some(entropy),
            needs_passphrase: true,
            high_water: 25,
            descriptors: &[],
        };
        let test_password = || {
            let mut secret = SecretLine::default();
            secret.0.extend_from_slice(password.as_bytes());
            secret
        };
        let write = |name: &str, body: &SecretLine| {
            save(
                &directory,
                OsStr::new(name),
                &test_password(),
                &body.0,
                &mut room(),
                &|| false,
                SaveKind::Create,
            )
            .unwrap();
        };
        let open = |name| LockedWallet::open_at(&directory, name).unwrap();
        let source = payload(&wallet, &[], &descriptors, 25).unwrap();
        write("source", &source);
        backup(
            open("source"),
            (&directory, "backup"),
            None,
            &public::WatchList::default(),
            &mut available,
            &mut terminal,
        )
        .unwrap();
        assert!(
            terminal
                .warnings
                .iter()
                .any(|message| message.contains("external credentials"))
        );

        let backup_bytes = fs::read(scratch.0.join("backup")).unwrap();
        assert!(backup_bytes != fs::read(scratch.0.join("source")).unwrap());
        for secret in [
            phrase.as_bytes(),
            entropy,
            passphrase.as_bytes(),
            password.as_bytes(),
        ] {
            assert!(
                !backup_bytes
                    .windows(secret.len())
                    .any(|bytes| bytes == secret)
            );
        }

        let mut chain = Chain {
            net,
            used: &mut |_| Ok(false),
        };
        let restored = restore_backup(
            (&directory, "restored"),
            open("backup"),
            &mut chain,
            0,
            &mut available,
            &mut terminal,
        )
        .unwrap();
        assert_eq!(restored, (first.account, "primary".into(), false));
        let (_, plaintext, _) =
            open_wallet(open("restored"), &mut available, &mut terminal).unwrap();
        assert!(plaintext.expose() == &source.0);

        let added = public::PublicAccount {
            net,
            id: [0x25; 32],
            label: "new watch".into(),
            watch_only: true,
        };
        public::save_watched(
            &directory,
            "operator",
            &public::WatchList {
                added: vec![added.clone()],
                removed: vec![Account { net, id: watch }],
            },
        )
        .unwrap();
        backup(
            open("source"),
            (&directory, "with-watches"),
            None,
            &public::watched(&directory, "operator").unwrap(),
            &mut available,
            &mut terminal,
        )
        .unwrap();
        let recovered = Scratch::new();
        let recovered = (recovered.open(), recovered);
        restore_backup(
            (&recovered.0, public::WALLET_FILE),
            open("with-watches"),
            &mut chain,
            0,
            &mut available,
            &mut terminal,
        )
        .unwrap();
        let restored = public::owned(&recovered.0).unwrap();
        assert_eq!(restored.len(), 3);
        assert!(restored.contains(&added));
        assert!(restored.iter().all(|account| account.id != watch));

        let mut damaged = backup_bytes;
        *damaged.last_mut().unwrap() ^= 1;
        #[cfg(unix)]
        {
            let corrupt = StagedWallet::write(&directory, &damaged).unwrap();
            corrupt.publish(OsStr::new("damaged")).unwrap();
            corrupt.finish().unwrap();
        }
        #[cfg(windows)]
        {
            let corrupt = directory
                .create_file(&Name::text("damaged").unwrap())
                .unwrap();
            corrupt.io().write_all_at(0, &damaged).unwrap();
            corrupt.io().flush().unwrap();
        }
        assert_eq!(
            restore_backup(
                (&directory, "refused"),
                open("damaged"),
                &mut chain,
                0,
                &mut available,
                &mut terminal,
            ),
            Err(Error::Authentication)
        );
        assert!(!scratch.0.join("refused").exists());
        let mut wrong_chain = Chain {
            net: Net::new(74, 0).unwrap(),
            used: &mut |_| unreachable!(),
        };
        assert_eq!(
            restore_backup(
                (&directory, "refused"),
                open("backup"),
                &mut wrong_chain,
                0,
                &mut available,
                &mut terminal,
            ),
            Err(Error::WrongNet)
        );

        terminal.warnings.clear();
        backup(
            open("restored"),
            (&directory, "export"),
            Some(rotated.account.id),
            &public::WatchList::default(),
            &mut available,
            &mut terminal,
        )
        .unwrap();
        assert!(
            terminal
                .warnings
                .iter()
                .any(|message| message.contains("external credentials"))
        );
        assert!(
            terminal
                .warnings
                .iter()
                .any(|message| message.contains("every account"))
        );
        let (_, exported, _) = open_wallet(open("export"), &mut available, &mut terminal).unwrap();
        let exported_wallet = Wallet::parse(exported.expose()).unwrap();
        let rows = exported_wallet
            .records(Some(&seed), &mut available, &|| false)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].bytes == descriptors[1]);
        assert_eq!(exported_wallet.high_water, 25);
        assert!(exported_wallet.needs_passphrase);

        let watch_only = Wallet {
            entropy: None,
            needs_passphrase: false,
            high_water: 0,
            descriptors: &[],
        };
        let watch_only = payload(&watch_only, &[], &[watched], 0).unwrap();
        write("watch", &watch_only);
        assert_eq!(
            backup(
                open("watch"),
                (&directory, "denied"),
                Some(watch),
                &public::WatchList::default(),
                &mut available,
                &mut terminal
            ),
            Err(Error::WatchOnly)
        );
        assert!(!scratch.0.join("denied").exists());

        let mut limits = UnlockLimits {
            requested_seconds: 2,
            authorized_seconds: 300,
            available,
        };
        let start = Instant::now();
        let now = Cell::new(start);
        unlock(
            open("restored"),
            InstalledNet::new(73, false),
            &mut limits,
            &mut terminal,
            || now.get(),
            |primary, _| {
                assert!(primary.public_key().is_ok());
                now.set(start + Duration::from_secs(2));
                assert!(matches!(primary.public_key(), Err(Error::Expired)));
                now.set(start);
                assert!(matches!(primary.public_key(), Err(Error::Expired)));
                Ok(())
            },
        )
        .unwrap();
        let denied = unlock(
            open("watch"),
            InstalledNet::new(73, false),
            &mut limits,
            &mut terminal,
            Instant::now,
            |_, _| unreachable!(),
        );
        assert_eq!(denied, Err::<(), _>(Error::WatchOnly));
        limits.requested_seconds = 301;
        let prompts = terminal.prompts;
        let denied = unlock(
            open("restored"),
            InstalledNet::new(73, false),
            &mut limits,
            &mut terminal,
            Instant::now,
            |_, _| unreachable!(),
        );
        assert_eq!(denied, Err::<(), _>(Error::Duration));
        assert_eq!(terminal.prompts, prompts);
        for warning in &terminal.warnings {
            assert!(
                serde_json::to_value(warning)
                    .unwrap()
                    .as_str()
                    .is_some_and(|warning| {
                        !warning.contains(phrase)
                            && !warning.contains(passphrase)
                            && !warning.contains(password)
                    })
            );
        }
    })
    .unwrap();
}

#[test]
fn unlock_rebuilds_a_damaged_public_index() {
    RecoverySeed::with_new_phrase(|_, phrase, _| {
        let scratch = Scratch::new();
        let directory = scratch.open();
        let net = Net::new(73, 0).unwrap();
        let mut terminal = Terminal {
            phrase,
            passphrase: "",
            password: "fixture password",
            prompts: 0,
            warnings: Vec::new(),
        };
        let mut chain = Chain {
            net,
            used: &mut |_| Ok(false),
        };
        restore_phrase(
            &directory,
            public::WALLET_FILE,
            &mut chain,
            0,
            &mut room(),
            &mut terminal,
        )
        .unwrap();
        let expected = public::owned(&directory).unwrap();
        let index = scratch.0.join("wallet-accounts.0");
        let original = fs::read(&index).unwrap();
        let mut damaged = original.clone();
        damaged[32 + 1 + 8] ^= 1;
        for bytes in [Some(damaged), Some(vec![0; 31]), None] {
            if let Some(bytes) = bytes {
                fs::write(&index, bytes).unwrap();
            } else {
                fs::remove_file(&index).unwrap();
            }
            assert!(matches!(public::owned(&directory), Err(Error::InvalidFile)));
            unlock_indexed(
                LockedWallet::open_at(&directory, public::WALLET_FILE).unwrap(),
                Some(&directory),
                InstalledNet::new(73, false),
                &mut UnlockLimits {
                    requested_seconds: 1,
                    authorized_seconds: 1,
                    available: room(),
                },
                &mut terminal,
                Instant::now,
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(public::owned(&directory).unwrap(), expected);
        }
    })
    .unwrap();
}

/// Signing takes the network of the definition installed in the home. On
/// the production network 1 only the authenticated founding definition
/// signs; the account's own ID, an earlier definition, another network's
/// definition and the IDs 2 and 3 refuse before any key is derived.
#[test]
fn signing_follows_the_installed_definition() {
    for (account, installed, founding, signs) in [
        (1, 1, true, true),
        (1, 1, false, false),
        (1, 73, true, false),
        (1, 4, true, false),
        (2, 2, true, false),
        (3, 3, true, false),
        (73, 73, false, true),
        (73, 73, true, true),
        (73, 74, false, false),
        (73, 1, true, false),
    ] {
        let net = Net::new(account, 0).unwrap();
        let result = require_signing_net(net, InstalledNet::new(installed, founding));
        assert_eq!(
            result.is_ok(),
            signs,
            "{account} under {installed} founding={founding}"
        );
        if !signs {
            assert_eq!(result, Err(Error::WrongNet));
        }
    }

    RecoverySeed::with_new_phrase(|_, phrase, _| {
        let scratch = Scratch::new();
        let directory = scratch.open();
        let mut terminal = Terminal {
            phrase,
            passphrase: "",
            password: "fixture password",
            prompts: 0,
            warnings: Vec::new(),
        };
        let mut chain = Chain {
            net: Net::new(1, 0).unwrap(),
            used: &mut |_| Ok(false),
        };
        restore_phrase(
            &directory,
            public::WALLET_FILE,
            &mut chain,
            0,
            &mut room(),
            &mut terminal,
        )
        .unwrap();
        let mut unlock_under = |installed| {
            unlock_indexed(
                LockedWallet::open_at(&directory, public::WALLET_FILE).unwrap(),
                Some(&directory),
                installed,
                &mut UnlockLimits {
                    requested_seconds: 1,
                    authorized_seconds: 1,
                    available: room(),
                },
                &mut terminal,
                Instant::now,
                |primary, _| primary.public_key().map(drop),
            )
        };
        assert_eq!(unlock_under(InstalledNet::new(1, true)), Ok(()));
        for refused in [
            InstalledNet::new(1, false),
            InstalledNet::new(4, true),
            InstalledNet::new(2, true),
        ] {
            assert_eq!(unlock_under(refused), Err(Error::WrongNet), "{refused:?}");
        }
    })
    .unwrap();
}
