//! Restore a wallet and add accounts on the human CLI.
//!
//! Restore and account creation are human-only local entries (13:796-798).
//! The test drives the real CLI on a private terminal against checked
//! chains whose ledgers hold chosen derived accounts, then compares the
//! restored roster through the daemon on both listeners, CLI `--json` and
//! the MCP stdio tool. Neither the daemon nor MCP exposes the two entries.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    iter,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    ptr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use nacre_codec::{AccountId, Encode, Hash, HashContext, Network, h};
use nacre_crypto::RecoverySeed;
use nacre_exam::ObjectKey;
use nacre_ledger::AuthRule;
use nacre_order::node::{At, Check, Coordinator, Select};
use nix::libc;
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::traces,
    checked_payments::short_definition,
    clients::{Fixture, Transport, private_dirs},
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start_finalized,
};

const NT1: u32 = u32::from_le_bytes(*b"NT1\0");
const NT2: u32 = u32::from_le_bytes(*b"NT2\0");
const PASSPHRASE: &str = "disposable account gap passphrase";
const WRONG_PASSPHRASE: &str = "a different disposable passphrase";
const PASSWORD: &str = "disposable account gap password";
/// Block pay matures into a ledger account after this many blocks in the
/// short definition, one more than the fixed Finality of 24.
const MATURITY: usize = 25;
/// The producer of the blocks that only mature earlier pay.
const FILLER: Hash = [72; 32];
const SCOPE: &[&str] = &["wallet/accounts"];
/// Each human CLI run first replays and work-checks the stored chain, which
/// takes minutes for a few dozen blocks on a loaded host.
const WAIT: Duration = Duration::from_secs(600);

const PHRASE_PROMPT: &str = "Recovery phrase: ";
const PASSPHRASE_PROMPT: &str = "Recovery passphrase (empty for none): ";
const CONFIRM_PROMPT: &str = "Type yes to confirm. ";
const PASSWORD_PROMPT: &str = "Keystore password: ";
const REPEAT_PROMPT: &str = "Repeat keystore password: ";

/// A fresh recovery phrase and its first default accounts under the
/// required passphrase.
struct Recovery {
    phrase: String,
    ids: Vec<Hash>,
}

impl Recovery {
    fn new() -> Self {
        RecoverySeed::with_new_phrase(|entropy, phrase, _| {
            let seed = RecoverySeed::from_entropy(entropy, PASSPHRASE).unwrap();
            let ids = (0..=42)
                .map(|index| {
                    let key = seed.derive_hybrid(index, 0).unwrap().public_key().unwrap();
                    let rule = AuthRule::Single(Box::new(key));
                    h(HashContext::Account, &rule.encode_to_vec())
                })
                .collect();
            Self {
                phrase: phrase.to_owned(),
                ids,
            }
        })
        .unwrap()
    }

    fn secrets(&self) -> [&[u8]; 4] {
        [
            self.phrase.as_bytes(),
            PASSPHRASE.as_bytes(),
            WRONG_PASSPHRASE.as_bytes(),
            PASSWORD.as_bytes(),
        ]
    }
}

/// A checked chain in the fixture's data root whose ledger holds the
/// `used` accounts, each paid by one block and matured.
fn chain(fixture: &Fixture<'_>, network: u32, used: &[Hash]) -> (At, u64) {
    let data = fixture.data();
    let mut genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    genesis.network = Network::from_id(network).unwrap();
    atomic_write(&data.join("genesis.nbe"), &genesis.encode_to_vec()).unwrap();
    let (bundle, table) = short_definition(&data);
    assert_eq!(table.value(7, "Maturity"), Some(MATURITY as u128));
    let source = |key: ObjectKey, _| {
        Ok(traces()
            .get(nacre_replay::Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    };
    let mut node = Coordinator::open(
        &data,
        &bundle,
        &table,
        Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap();
    let mut parent = node.read(Select::Head).unwrap().at().block_id;
    let fillers = if used.is_empty() { 0 } else { MATURITY + 1 };
    for payout in used.iter().chain(iter::repeat_n(&FILLER, fillers)) {
        parent = node.stage_fixture_payment(parent, *payout).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().network, network);
    for id in used {
        assert!(pin.ledger().ledger().account(*id).unwrap().is_some());
    }
    (pin.at(), pin.finalized().map_or(0, |at| at.height))
}

/// Approve a private backup root beside the data root.
fn approve_backup(fixture: &Fixture<'_>) -> PathBuf {
    let backup = fixture.root().join("backup");
    private_dirs(&backup);
    let approvals = json!({"version": 1, "data": fixture.data(), "backup": backup});
    atomic_write(
        &fixture.config().join("approvals.json"),
        approvals.to_string().as_bytes(),
    )
    .unwrap();
    backup
}

fn wallet_file(fixture: &Fixture<'_>) -> PathBuf {
    fixture.data().join("keys/wallet.nbe")
}

fn cli(fixture: &Fixture<'_>, args: &[&str]) -> Command {
    let mut command = fixture.cli_command();
    command
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args(args);
    command
}

/// The human CLI without any controlling terminal, as an agent runs it.
#[allow(unsafe_code)]
fn detached(fixture: &Fixture<'_>, args: &[&str]) -> Output {
    let mut command = cli(fixture, args);
    // SAFETY: setsid is async-signal-safe and drops any inherited controlling terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.output().unwrap()
}

/// A private terminal: the CLI runs in its own session with the pseudo
/// terminal as controlling terminal, and stdout and stderr stay separate.
pub(super) struct Terminal {
    master: File,
    child: Option<Child>,
    shown: Vec<u8>,
    matched: usize,
}

impl Terminal {
    pub(super) fn start(fixture: &Fixture<'_>, args: &[&str]) -> Self {
        Self::spawn(cli(fixture, args))
    }

    /// Run a prepared CLI command on a fresh private terminal.
    #[allow(unsafe_code)]
    pub(super) fn spawn(mut command: Command) -> Self {
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty receives two writable descriptor slots and uses default settings.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0, "a disposable private terminal is required");
        // SAFETY: both descriptors were just returned to this process alone.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // Children of parallel tests must not keep the terminal open.
        for end in [&master, &slave] {
            rustix::io::fcntl_setfd(end, rustix::io::FdFlags::CLOEXEC).unwrap();
        }
        command
            .stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: setsid and ioctl are async-signal-safe. The child makes its
        // already opened stdin terminal its controlling terminal.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("start the human CLI");
        // Close the parent's copy of the terminal's child end.
        drop(command);
        Self {
            master,
            child: Some(child),
            shown: Vec::new(),
            matched: 0,
        }
    }

    #[allow(unsafe_code)]
    fn byte(&mut self, deadline: Instant) -> Option<u8> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "timed out waiting for the private terminal"
            );
            let mut poll = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            // SAFETY: poll borrows one initialized descriptor that stays open.
            match unsafe { libc::poll(&mut poll, 1, millis) } {
                0 => {}
                ready if ready > 0 => break,
                _ => assert_eq!(
                    io::Error::last_os_error().kind(),
                    io::ErrorKind::Interrupted
                ),
            }
        }
        let mut byte = [0];
        // The closed terminal reads as end of file on macOS, EIO on Linux.
        matches!(self.master.read(&mut byte), Ok(1)).then_some(byte[0])
    }

    /// Read terminal output until it shows `text` after the last match.
    pub(super) fn expect(&mut self, text: &str) {
        let deadline = Instant::now() + WAIT;
        while !self.shown[self.matched..].ends_with(text.as_bytes()) {
            let Some(byte) = self.byte(deadline) else {
                let code = self.finish().code();
                panic!("the human CLI exited ({code}) before showing {text:?}");
            };
            self.shown.push(byte);
        }
        self.matched = self.shown.len();
    }

    pub(super) fn answer(&mut self, prompt: &str, line: &str) {
        self.expect(prompt);
        self.master.write_all(line.as_bytes()).unwrap();
        self.master.write_all(b"\n").unwrap();
    }

    pub(super) fn finish(&mut self) -> Run {
        // A session leader on macOS stays in exit until its terminal output
        // has been read, so keep reading while waiting for the child.
        let mut master = self.master.try_clone().unwrap();
        let drain = thread::spawn(move || {
            let mut rest = Vec::new();
            let mut chunk = [0; 256];
            while let Ok(count @ 1..) = master.read(&mut chunk) {
                rest.extend_from_slice(&chunk[..count]);
            }
            rest
        });
        let output = self.child.take().unwrap().wait_with_output().unwrap();
        self.shown.extend(drain.join().unwrap());
        Run {
            output,
            shown: std::mem::take(&mut self.shown),
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A finished CLI run: its output streams and everything its terminal showed.
pub(super) struct Run {
    output: Output,
    shown: Vec<u8>,
}

impl Run {
    fn detached(output: Output) -> Self {
        Self {
            output,
            shown: Vec::new(),
        }
    }

    fn code(&self) -> String {
        serde_json::from_slice::<Value>(&self.output.stdout)
            .ok()
            .and_then(|value| value["error"]["code"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "no envelope".into())
    }

    /// The one JSON envelope on stdout. No secret reached stdout, stderr or
    /// the terminal, and stderr stays empty. Failure messages show only
    /// public codes.
    pub(super) fn envelope(&self, exit: i32, secrets: &[&[u8]]) -> Value {
        for secret in secrets {
            for (stream, bytes) in [
                ("stdout", &self.output.stdout),
                ("stderr", &self.output.stderr),
                ("terminal", &self.shown),
            ] {
                assert!(
                    !bytes.windows(secret.len()).any(|window| window == *secret),
                    "a secret reached the {stream}"
                );
            }
        }
        assert_eq!(
            self.output.status.code(),
            Some(exit),
            "exit with {}",
            self.code()
        );
        assert!(self.output.stderr.is_empty(), "stderr is not empty");
        assert_eq!(
            self.output
                .stdout
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count(),
            1
        );
        serde_json::from_slice(&self.output.stdout).expect("one JSON envelope")
    }

    pub(super) fn showed(&self, text: &str) -> bool {
        self.shown
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    }
}

/// The CLI's refusal envelope for `code`, with the generic public text only.
fn refusal(code: &str) -> Value {
    let (message, hint) = match code {
        "human-action-required" => ("Human action is required.", "Use the trusted local CLI."),
        "limit-exceeded" => ("An operation limit was exceeded.", ""),
        "wrong-branch" => ("The branch does not match.", ""),
        _ => unreachable!("{code}"),
    };
    json!({"ok":false,"error":{"code":code,"message":message,"hint":hint,"deadline":null}})
}

fn account(id: Hash, label: &str) -> Value {
    let address = AccountId(id)
        .to_address(Network::from_id(NT1).unwrap())
        .unwrap();
    json!({"account":hash_text(id),"label":label,"watch_only":false,"address":address})
}

fn success(data: Value) -> Value {
    json!({"ok":true,"data":data})
}

fn confirmation(id: Hash) -> String {
    let address = AccountId(id)
        .to_address(Network::from_id(NT1).unwrap())
        .unwrap();
    format!("Use account {address} on network {NT1} fork 0?")
}

/// Restore from the phrase. The phrase and passphrase derive the accounts.
/// After the human confirms the first account, the passphrase is asked
/// again and must derive the same account.
fn restore_phrase(fixture: &Fixture<'_>, recovery: &Recovery, args: &[&str], again: &str) -> Run {
    let mut words = vec!["wallet", "restore"];
    words.extend_from_slice(args);
    let mut terminal = Terminal::start(fixture, &words);
    terminal.answer(PHRASE_PROMPT, &recovery.phrase);
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    terminal.answer(CONFIRM_PROMPT, "yes");
    terminal.answer(PASSPHRASE_PROMPT, again);
    if again == PASSPHRASE {
        terminal.answer(PASSWORD_PROMPT, PASSWORD);
        terminal.answer(REPEAT_PROMPT, PASSWORD);
    }
    terminal.finish()
}

fn restore_backup(fixture: &Fixture<'_>, name: &str) -> Run {
    let mut terminal = Terminal::start(fixture, &["wallet", "restore", "--backup", name]);
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    terminal.answer(CONFIRM_PROMPT, "yes");
    terminal.finish()
}

fn create_account(fixture: &Fixture<'_>, label: &str, confirm: bool) -> Run {
    let mut terminal = Terminal::start(fixture, &["wallet", "create-account", "--label", label]);
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    if confirm {
        terminal.answer(CONFIRM_PROMPT, "yes");
    }
    terminal.finish()
}

fn backup(fixture: &Fixture<'_>, name: &str) -> Run {
    let mut terminal = Terminal::start(fixture, &["wallet", "backup", "--path", name]);
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    terminal.finish()
}

/// Only the password is asked before the wallet's network is compared.
fn password_only(fixture: &Fixture<'_>, args: &[&str]) -> Run {
    let mut terminal = Terminal::start(fixture, args);
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    terminal.finish()
}

/// Read the restored roster through the daemon on both listeners, the CLI
/// and the MCP tool, refuse it outside the grant, and keep restore and
/// account creation off the daemon and MCP. Returns false when the host
/// denies a local listener bind.
fn roster(fixture: &Fixture<'_>, head: (At, u64), expected: &[Value]) -> bool {
    fixture.grants(&["chain/head", "wallet/accounts"], SCOPE);
    let Some((node, endpoints)) = start_finalized(fixture, head.0, head.1) else {
        return false;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let mut items = expected.to_vec();
    items.sort_by(|a, b| a["account"].as_str().cmp(&b["account"].as_str()));
    assert_eq!(
        clients.same("wallet/accounts", &[], json!({})),
        success(json!({"items":items,"next_cursor":null}))
    );
    for operation in ["wallet/restore", "wallet/create-account"] {
        let path = format!("/v1/{operation}");
        for transport in [Transport::Unix, Transport::Tcp] {
            for handle in [&clients.allowed, &clients.denied] {
                assert_eq!(
                    clients.endpoints.post(transport, &path, handle, "{}", 404),
                    error("not-found"),
                    "{operation}"
                );
            }
        }
        assert_eq!(
            clients.tool(operation, &json!({})),
            error("not-found"),
            "{operation}"
        );
    }
    clients.refused(&[("wallet/accounts", &[], json!({}))]);
    clients.mcp.close();
    drop(node);
    true
}

fn moved_aside(fixture: &Fixture<'_>, name: &str) {
    let data = fixture.data();
    fs::rename(data.join("keys"), data.join(name)).unwrap();
}

fn copy_into(from: &Path, to: &Path, name: &str) {
    fs::copy(from.join(name), to.join(name)).unwrap();
}

#[test]
fn account_gap() {
    let recovery = Recovery::new();
    let ids = &recovery.ids;
    let secrets = recovery.secrets();

    // Indices 1-19 are unused before 20, 21-40 before 41.
    let fixture = Fixture::new(binaries());
    let backups = approve_backup(&fixture);
    let head = chain(&fixture, NT1, &[ids[0], ids[20], ids[41]]);

    // An agent without a private terminal is sent to the human CLI.
    for args in [
        &["wallet", "restore"][..],
        &["wallet", "create-account", "--label", "agent"],
    ] {
        let refused = Run::detached(detached(&fixture, args)).envelope(3, &secrets);
        assert_eq!(refused, refusal("human-action-required"));
    }
    assert!(!wallet_file(&fixture).exists());

    // The repeated passphrase must derive the confirmed account.
    let mismatch = restore_phrase(&fixture, &recovery, &[], WRONG_PASSPHRASE);
    assert!(mismatch.showed(&confirmation(ids[0])));
    assert_eq!(mismatch.envelope(3, &secrets), refusal("wrong-branch"));
    assert!(!wallet_file(&fixture).exists());

    // Default discovery continues past 19 unused indices to 20 and stops
    // after 20 unused indices, before 41.
    let restored = restore_phrase(&fixture, &recovery, &[], PASSPHRASE);
    assert!(restored.showed(&confirmation(ids[0])));
    let first = success(account(ids[0], ""));
    assert_eq!(restored.envelope(0, &secrets), first);
    let ack = success(json!({"accepted":true}));
    assert_eq!(
        backup(&fixture, "saved-20.backup").envelope(0, &secrets),
        ack
    );

    // The wallet requires its passphrase. Refusals leave it unchanged.
    let saved = fs::read(wallet_file(&fixture)).unwrap();
    let mut empty = Terminal::start(&fixture, &["wallet", "create-account", "--label", "x"]);
    empty.answer(PASSWORD_PROMPT, PASSWORD);
    empty.answer(PASSPHRASE_PROMPT, "");
    assert_eq!(
        empty.finish().envelope(3, &secrets),
        refusal("human-action-required")
    );
    assert!(fs::read(wallet_file(&fixture)).unwrap() == saved);

    // The next account follows the saved high-water mark 20.
    let added = create_account(&fixture, "contributor", true);
    assert!(added.showed(&confirmation(ids[21])));
    assert_eq!(
        added.envelope(0, &secrets),
        success(account(ids[21], "contributor"))
    );
    assert_eq!(
        backup(&fixture, "saved-21.backup").envelope(0, &secrets),
        ack
    );
    let default_scan = [
        account(ids[0], ""),
        account(ids[20], ""),
        account(ids[21], "contributor"),
    ];
    if !roster(&fixture, head, &default_scan) {
        return;
    }

    // Restoring the backup scans 20 indices past its saved mark 21 and
    // finds 41 without a wider scan.
    moved_aside(&fixture, "keys-default");
    assert_eq!(
        restore_backup(&fixture, "saved-21.backup").envelope(0, &secrets),
        first
    );
    let mut saved_scan = default_scan.to_vec();
    saved_scan.push(account(ids[41], ""));
    assert!(roster(&fixture, head, &saved_scan));

    // A wider human scan from the phrase alone also reaches 41.
    moved_aside(&fixture, "keys-saved");
    let wider = restore_phrase(&fixture, &recovery, &["--scan", "42"], PASSPHRASE);
    assert_eq!(wider.envelope(0, &secrets), first);
    let wider_scan = [
        account(ids[0], ""),
        account(ids[20], ""),
        account(ids[41], ""),
    ];
    assert!(roster(&fixture, head, &wider_scan));

    // On another chain only index 1 is used. The restored mark 20 leaves
    // 19 unused indices before account 21, then 20 unused refuse a new one.
    let other = Fixture::new(binaries());
    let other_backups = approve_backup(&other);
    chain(&other, NT1, &[ids[1]]);
    copy_into(&backups, &other_backups, "saved-20.backup");
    assert_eq!(
        restore_backup(&other, "saved-20.backup").envelope(0, &secrets),
        first
    );
    let nineteen = create_account(&other, "nineteen", true);
    assert_eq!(
        nineteen.envelope(0, &secrets),
        success(account(ids[21], "nineteen"))
    );
    let saved = fs::read(wallet_file(&other)).unwrap();
    assert_eq!(
        create_account(&other, "twenty", false).envelope(3, &secrets),
        refusal("limit-exceeded")
    );
    assert!(fs::read(wallet_file(&other)).unwrap() == saved);

    // A wallet of another network is refused after the password, before
    // any recovery secret is asked, and nothing secret is shown.
    let foreign = Fixture::new(binaries());
    let foreign_backups = approve_backup(&foreign);
    chain(&foreign, NT2, &[]);
    copy_into(&backups, &foreign_backups, "saved-20.backup");
    let refused = password_only(
        &foreign,
        &["wallet", "restore", "--backup", "saved-20.backup"],
    );
    assert!(!refused.showed(PASSPHRASE_PROMPT));
    assert_eq!(refused.envelope(3, &secrets), refusal("wrong-branch"));
    assert!(!wallet_file(&foreign).exists());
    let keys = foreign.data().join("keys");
    private_dirs(&keys);
    let copied = fs::read(wallet_file(&fixture)).unwrap();
    atomic_write(&wallet_file(&foreign), &copied).unwrap();
    let refused = password_only(
        &foreign,
        &["wallet", "create-account", "--label", "foreign"],
    );
    assert!(!refused.showed(PASSPHRASE_PROMPT));
    assert_eq!(refused.envelope(3, &secrets), refusal("wrong-branch"));
    assert!(fs::read(wallet_file(&foreign)).unwrap() == copied);
}

#[test]
fn wallet_secrets_stay_off_json_logs_and_errors() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    fn check_logs(directory: &Path) {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                check_logs(&entry.path());
            } else if kind.is_file() && entry.path().extension().is_some_and(|ext| ext == "log") {
                assert!(
                    fs::read(entry.path()).unwrap().is_empty(),
                    "unexpected wallet log"
                );
            }
        }
    }

    let fixture = Fixture::new(binaries());
    let backups = approve_backup(&fixture);
    chain(&fixture, NT1, &[]);

    let mut terminal = Terminal::start(
        &fixture,
        &["wallet", "create", "--recovery-file", "recovery.txt"],
    );
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    terminal.answer(CONFIRM_PROMPT, "yes");
    terminal.answer(PASSPHRASE_PROMPT, PASSPHRASE);
    terminal.answer(PASSWORD_PROMPT, PASSWORD);
    let created = terminal.finish();

    // JSON wallet creation writes the phrase only to the recovery file.
    // Decode the entire file to require exactly one complete phrase.
    let phrase = fs::read_to_string(backups.join("recovery.txt")).unwrap();
    let seed = RecoverySeed::from_phrase(&phrase, PASSPHRASE)
        .expect("exactly one recovery phrase in the file");
    let public = seed.derive_hybrid(0, 0).unwrap().public_key().unwrap();
    let rule = AuthRule::Single(Box::new(public));
    let id = h(HashContext::Account, &rule.encode_to_vec());
    let recovery = Recovery {
        phrase,
        ids: vec![id],
    };
    let entropy = RecoverySeed::phrase_entropy_with(
        &recovery.phrase,
        nacre_crypto::Error::Crypto,
        |_| Ok(()),
    )
    .unwrap();
    let hex = hash_text(*entropy.expose());
    let encoded = URL_SAFE_NO_PAD.encode(entropy.expose());
    let mut secrets = recovery.secrets().to_vec();
    secrets.extend([
        entropy.expose().as_slice(),
        hex.as_bytes(),
        encoded.as_bytes(),
    ]);

    // The public fields account for every byte, including the final newline.
    // This also excludes private keys hidden behind duplicate JSON fields.
    let check = |run: Run, exit, expected: &Value| {
        assert_eq!(run.output.stdout.len(), expected.to_string().len() + 1);
        assert!(
            run.envelope(exit, &secrets) == *expected,
            "unexpected wallet output"
        );
        check_logs(fixture.root());
    };
    let first = success(account(id, ""));
    // The JSON reply, private terminal and logs carry no recovery material.
    check(created, 0, &first);
    check(
        backup(&fixture, "saved.backup"),
        0,
        &success(json!({"accepted":true})),
    );
    assert!(backups.join("saved.backup").is_file());
    moved_aside(&fixture, "created");
    check(
        restore_phrase(&fixture, &recovery, &[], WRONG_PASSPHRASE),
        3,
        &refusal("wrong-branch"),
    );
    assert!(!wallet_file(&fixture).exists());
    // Restoring the phrase from the recovery file returns the same account.
    check(
        restore_phrase(&fixture, &recovery, &[], PASSPHRASE),
        0,
        &first,
    );
    moved_aside(&fixture, "restored");
    check(restore_backup(&fixture, "saved.backup"), 0, &first);
}
