#![cfg(unix)]

#[path = "../src/training.rs"]
#[allow(
    dead_code,
    reason = "The human fixture uses the checked grant entry points"
)]
mod training;
#[path = "../src/wallet.rs"]
#[allow(
    dead_code,
    reason = "The human fixture uses only initial wallet custody"
)]
mod wallet;

#[path = "pilot_human/claim_edges.rs"]
mod claim_edges;

use std::{
    cell::Cell,
    fs::{self, DirBuilder, File},
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{AccountId, Decode, Encode, Hash, Network, Reader, VarU64};
use nacre_crypto::{
    DEFAULT_KEY_BYTES, HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose, keystore,
};
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_ledger::AuthRule;
use nacre_model::Profile;
use nacre_order::node::{At, Check, Coordinator, Select};
use nacre_order::{OrderParameters, TrialHeights};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable};
use serde_json::{Value, json};
use wallet::{Account, Available, Error, LockedWallet, PrivateTerminal, Prompt, UnlockLimits};

const PASSWORD: &[u8] = b"disposable test wallet password";
const TIME: u64 = 1_800_000_000_000;
const PRODUCER: Hash = [72; 32];
const NETWORK: u32 = u32::from_le_bytes(*b"NT1\0");
const ROOM: Available = Available {
    memory_bytes: usize::MAX,
    disk_bytes: usize::MAX,
    disk_inodes: u64::MAX,
    work: u64::MAX,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "nacre-pilot-human-{:016x}",
            getrandom::u64().unwrap()
        ));
        private_dir(&path);
        Self(path)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    fn ciphertext(&self) -> PathBuf {
        self.data().join("keys/wallet.nbe")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nacre"));
        command
            .args(args)
            .env("HOME", self.home())
            .env("TMPDIR", &self.0);
        command
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove disposable human fixture");
    }
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn prepare_home(scratch: &Scratch, genesis: &nacre_rules::Genesis) {
    private_dir(&scratch.home());
    private_dir(&scratch.data());
    let config = scratch.home().join(".nacre");
    private_dir(&config);
    let approvals = config.join("approvals.json");
    fs::write(
        &approvals,
        json!({"version": 1, "data": scratch.data()}).to_string(),
    )
    .unwrap();
    fs::set_permissions(&approvals, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(scratch.data().join("genesis.nbe"), genesis.encode_to_vec()).unwrap();
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

#[allow(unsafe_code)]
fn detached(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = scratch.command(args);
    // SAFETY: setsid is async-signal-safe and removes any inherited controlling terminal.
    unsafe {
        command.pre_exec(|| {
            if nix::libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.output().unwrap()
}

fn envelope(output: &Output, exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    serde_json::from_slice(&output.stdout).expect("one public JSON envelope")
}

fn expect_error(output: &Output, exit: i32, code: &str) {
    let result = envelope(output, exit);
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], code);
    assert_eq!(result["error"]["deadline"], Value::Null);
    assert!(result.get("data").is_none());
}

fn expect_root_denied(output: &Output) {
    let result = envelope(output, 3);
    assert_eq!(
        result,
        json!({"ok": false, "error": {
            "code": "permission-denied",
            "message": "The inspection data directory is not approved.",
            "hint": "Check the launcher approvals. To approve a data root, run nacre approve-dir --data PATH.",
            "deadline": null
        }})
    );
}

struct TerminalDouble {
    master: File,
    child: Option<Child>,
    phrase_displays: usize,
    /// Every byte the child wrote to its terminal, kept only where no
    /// recovery material may appear there.
    transcript: Option<Vec<u8>>,
}

impl TerminalDouble {
    #[allow(unsafe_code)]
    fn start(scratch: &Scratch, args: &[&str]) -> Self {
        use nix::libc;

        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty receives writable descriptor slots and uses default settings.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "a disposable private terminal is required"
        );
        // SAFETY: Both descriptors have been returned to our exclusive ownership.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
        let mut command = scratch.command(args);
        command
            .stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: The child operates on its own session and its already opened stdin.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("start the isolated human CLI");
        drop(command);
        Self {
            master,
            child: Some(child),
            phrase_displays: 0,
            transcript: None,
        }
    }

    /// A terminal whose whole output is kept for inspection.
    fn recorded(scratch: &Scratch, args: &[&str]) -> Self {
        let mut terminal = Self::start(scratch, args);
        terminal.transcript = Some(Vec::new());
        terminal
    }

    fn expect(&mut self, suffix: &[u8]) {
        let mut tail = [0; 128];
        assert!(suffix.len() <= tail.len());
        let marker = b"Record this recovery phrase";
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            tail.rotate_left(1);
            tail[127] = self.read_byte(deadline);
            if tail.ends_with(marker) {
                self.phrase_displays += 1;
            }
            if tail.ends_with(suffix) {
                break;
            }
        }
        // Terminal-only recovery material is never retained in the test result.
        tail.fill(0);
    }

    #[allow(unsafe_code)]
    fn read_byte(&mut self, deadline: Instant) -> u8 {
        let time = deadline.saturating_duration_since(Instant::now());
        assert!(
            !time.is_zero(),
            "timed out waiting for protected terminal output"
        );
        let mut poll = nix::libc::pollfd {
            fd: self.master.as_raw_fd(),
            events: nix::libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one initialized descriptor while master remains open.
        assert!(unsafe { nix::libc::poll(&mut poll, 1, time.as_millis() as i32) } > 0);
        let mut byte = [0];
        self.master
            .read_exact(&mut byte)
            .unwrap_or_else(|error| panic!("read protected terminal output: {error}"));
        if let Some(transcript) = &mut self.transcript {
            transcript.push(byte[0]);
        }
        byte[0]
    }

    fn type_line(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
        self.master.write_all(b"\n").unwrap();
    }

    /// The new account's prompts. A JSON caller or a recovery file never
    /// shows the phrase on the terminal.
    fn account_prompt(&mut self, displayed: bool) {
        self.expect(b"Recovery passphrase (empty for none): ");
        self.type_line(b"");
        if !displayed {
            self.expect(b"Type yes to confirm. ");
            assert_eq!(self.phrase_displays, 0);
            return;
        }
        self.expect(b"Record this recovery phrase and retain any recovery passphrase privately.");
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.read_byte(deadline) != b'\n' {}
        let mut words = 0;
        let mut in_word = false;
        loop {
            match self.read_byte(deadline) {
                b'\n' => break,
                b'a'..=b'z' => {
                    words += usize::from(!in_word);
                    in_word = true;
                }
                b' ' | b'\r' => in_word = false,
                _ => panic!("unexpected recovery phrase character"),
            }
        }
        assert_eq!(words, 24);
        self.expect(b"Type yes to confirm. ");
        assert_eq!(self.phrase_displays, 1);
    }

    fn finish(self) -> Output {
        self.finish_recorded().0
    }

    /// The child's output and, for a recorded terminal, everything it wrote
    /// to the terminal.
    fn finish_recorded(mut self) -> (Output, Vec<u8>) {
        // A session leader on macOS stays in exit until its terminal output
        // has been read, so discard the rest while waiting for the child.
        let mut master = self.master.try_clone().unwrap();
        let keep = self.transcript.is_some();
        let drain = std::thread::spawn(move || {
            let mut rest = [0; 256];
            let mut kept = Vec::new();
            // The closed terminal reads as end of file on macOS, EIO on Linux.
            while let Ok(count @ 1..) = master.read(&mut rest) {
                if keep {
                    kept.extend_from_slice(&rest[..count]);
                }
            }
            rest.fill(0);
            kept
        });
        let output = self.child.take().unwrap().wait_with_output().unwrap();
        let rest = drain.join().unwrap();
        let mut transcript = self.transcript.take().unwrap_or_default();
        transcript.extend(rest);
        (output, transcript)
    }
}

impl Drop for TerminalDouble {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn create_via_cli(scratch: &Scratch) -> Account {
    let data = scratch.data();
    let args = [
        "--data",
        data.to_str().unwrap(),
        "wallet",
        "create",
        "--json",
    ];
    expect_error(&detached(scratch, &args), 3, "human-action-required");
    assert!(!data.join("keys").exists());

    let other = scratch.home();
    let unapproved = [
        "--data",
        other.to_str().unwrap(),
        "wallet",
        "create",
        "--json",
    ];
    expect_root_denied(&TerminalDouble::start(scratch, &unapproved).finish());
    assert!(!other.join("keys").exists());
    assert!(!data.join("keys").exists());
    // Creation binds to the definition the pinned documents rebuild: this
    // genesis with a public network ID and the private model is none.
    let genesis_path = data.join("genesis.nbe");
    let raw = fs::read(&genesis_path).unwrap();
    let mut genesis = nacre_rules::Genesis::decode_exact(&raw).unwrap();
    genesis.network = Network::Mainnet;
    fs::write(&genesis_path, genesis.encode_to_vec()).unwrap();
    expect_error(
        &TerminalDouble::start(scratch, &args).finish(),
        3,
        "unverified",
    );
    fs::write(&genesis_path, raw).unwrap();
    assert!(!data.join("keys").exists());

    let custody = data.join("keys");
    std::os::unix::fs::symlink(&other, &custody).unwrap();
    expect_error(
        &TerminalDouble::start(scratch, &args).finish(),
        3,
        "permission-denied",
    );
    fs::remove_file(&custody).unwrap();

    // The human CLI shows the phrase once on its private terminal.
    let human = &args[..args.len() - 1];
    let mut cancelled = TerminalDouble::start(scratch, human);
    cancelled.account_prompt(true);
    cancelled.type_line(b"no");
    let output = cancelled.finish();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!scratch.ciphertext().exists());
    let mut cancelled = TerminalDouble::start(scratch, &args);
    cancelled.account_prompt(false);
    cancelled.type_line(b"no");
    expect_error(&cancelled.finish(), 3, "cancelled");
    assert!(!scratch.ciphertext().exists());

    let mut failed = TerminalDouble::start(scratch, &args);
    failed.account_prompt(false);
    failed.type_line(b"yes");
    failed.expect(b"Keystore password: ");
    fs::set_permissions(&custody, fs::Permissions::from_mode(0o500)).unwrap();
    failed.type_line(PASSWORD);
    let failure = failed.finish();
    fs::set_permissions(&custody, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        envelope(&failure, 3),
        json!({"ok": false, "error": {
            "code": "permission-denied",
            "message": "Permission denied.",
            "hint": "Check host file access and permissions.",
            "deadline": null
        }})
    );
    assert_eq!(fs::read_dir(&custody).unwrap().count(), 0);

    let mut created = TerminalDouble::start(scratch, &args);
    created.account_prompt(false);
    created.type_line(b"yes");
    created.expect(b"Keystore password: ");
    created.type_line(PASSWORD);
    let output = created.finish();
    let result = envelope(&output, 0);
    let data = &result["data"];
    let id = parse_hash(data["account"].as_str().unwrap()).unwrap();
    let address = AccountId(id)
        .to_address(Network::from_id(NETWORK).unwrap())
        .unwrap();
    assert_eq!(
        result,
        json!({"ok": true, "data": {
            "account": hex(id), "address": address, "label": "", "watch_only": false
        }})
    );
    let ciphertext = fs::read(scratch.ciphertext()).unwrap();
    assert!(keystore::check_framing(&ciphertext).is_ok());
    assert_eq!(
        fs::metadata(scratch.ciphertext())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let duplicate = TerminalDouble::start(scratch, &args);
    expect_error(&duplicate.finish(), 3, "busy");
    assert!(fs::read(scratch.ciphertext()).unwrap() == ciphertext);
    Account {
        net: Net::new(NETWORK, 0).unwrap(),
        id,
    }
}

fn cli_fields(scratch: &Scratch, holder: &Key) {
    let hash = hex([11; 32]);
    let delegate = URL_SAFE_NO_PAD.encode(holder.to_nbe(DEFAULT_KEY_BYTES).unwrap());
    let flags = ["--anchor", "--start", "--trial", "--author", "--delegate"];
    let fields = [hash.as_str(), "1", "0", hash.as_str(), &delegate];
    let command = ["--json", "wallet", "training-grant"];
    let test = |index, value: &str, occurrences, exit, code| {
        let mut args = command.to_vec();
        for (i, flag) in flags.iter().enumerate() {
            if i == index {
                for _ in 0..occurrences {
                    args.extend([flag, value]);
                }
            } else {
                args.extend([flag, fields[i]]);
            }
        }
        expect_error(&detached(scratch, &args), exit, code);
    };
    for (i, value) in fields.into_iter().enumerate() {
        test(i, value, 0, 1, "invalid-argument");
        test(i, value, 1, 3, "human-action-required");
        test(i, value, 2, 1, "invalid-argument");
    }
    for i in [0, 3] {
        for invalid in [
            &hash[..63],
            &format!("{hash}a"),
            &"A".repeat(64),
            &"g".repeat(64),
        ] {
            test(i, invalid, 1, 1, "invalid-argument");
        }
    }
    for i in [1, 2] {
        for valid in ["0", "1", "18446744073709551614", "18446744073709551615"] {
            test(i, valid, 1, 3, "human-action-required");
        }
        for invalid in [
            "00",
            "01",
            "-1",
            "+0",
            "-0",
            "1e0",
            " 1",
            "18446744073709551616",
        ] {
            test(i, invalid, 1, 1, "invalid-argument");
        }
    }
    let raw = holder.to_nbe(DEFAULT_KEY_BYTES).unwrap();
    for invalid in [
        URL_SAFE_NO_PAD.encode(&raw[..raw.len() - 1]),
        URL_SAFE_NO_PAD.encode([raw.as_slice(), &[0]].concat()),
        format!("{delegate}="),
        "AA".to_owned(),
    ] {
        test(4, &invalid, 1, 1, "invalid-argument");
    }
    for length in [127, 128, 129] {
        let label = format!(r#"--label:="{}""#, "x".repeat(length));
        let (exit, code) = if length <= 128 {
            // Account creation requires a private terminal.
            (3, "human-action-required")
        } else {
            (1, "invalid-argument")
        };
        expect_error(
            &detached(scratch, &["wallet", "create-account", &label, "--json"]),
            exit,
            code,
        );
    }
    for invalid in [r#"--label:="x" "y""#, "--label:={}", "--label:=null"] {
        expect_error(
            &detached(scratch, &["wallet", "create-account", invalid, "--json"]),
            1,
            "invalid-argument",
        );
    }
    for args in [
        &["wallet", "create", "--label", "x", "--json"][..],
        &["wallet", "create", "--json", "--json"],
        &["wallet", "create", "--data", "x", "--data", "x", "--json"],
        &["wallet", "create", "--human", "true", "--json"],
    ] {
        expect_error(&detached(scratch, args), 1, "invalid-argument");
    }
    for name in ["dashboard", "agent"] {
        for operation in ["create", "training-grant"] {
            expect_error(
                &detached(scratch, &[name, "wallet", operation, "--json"]),
                1,
                "invalid-argument",
            );
        }
    }

    let mut args = command.to_vec();
    for (flag, value) in flags.into_iter().zip(fields) {
        args.extend([flag, value]);
    }
    let protected = TerminalDouble::start(scratch, &args);
    expect_error(&protected.finish(), 3, "missing-data");
    let other = scratch.home();
    args.extend(["--data", other.to_str().unwrap()]);
    expect_root_denied(&TerminalDouble::start(scratch, &args).finish());
}

#[derive(Clone, Copy)]
struct Source;

impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn objects() -> &'static TraceFile {
    static OBJECTS: OnceLock<TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| fixture_genesis_objects(repo()).unwrap())
}

fn repo() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

type Node = Coordinator<Source, Fixture>;

fn fixture_table() -> ParameterTable {
    ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1), (7, "Maturity", 25)])
        .unwrap()
}

fn fixture(scratch: &Scratch) -> Node {
    fixture_with_table(scratch, &fixture_table())
}

fn fixture_with_table(scratch: &Scratch, table: &ParameterTable) -> Node {
    let object = |kind, summary| {
        let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let pool =
        nacre_rules::PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards"))
            .unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(NETWORK).unwrap(),
        TIME,
        Profile::NacreTiny,
        &live_documents(repo()).unwrap(),
        table,
        pool,
    )
    .unwrap();
    prepare_home(scratch, &bundle.genesis);
    install_definition(&scratch.data(), table);
    Coordinator::fixture(
        &scratch.0.join("chain"),
        &bundle.genesis,
        table,
        Source,
        vec![],
    )
    .unwrap()
}

/// The parameter table and catalog objects beside `genesis.nbe`, as
/// provisioning installs them.
fn install_definition(data: &Path, table: &ParameterTable) {
    let objects_dir = data.join("objects");
    if !objects_dir.exists() {
        private_dir(&objects_dir);
    }
    for record in objects().records() {
        fs::write(objects_dir.join(hex(record.id())), record.wire()).unwrap();
    }
    fs::write(data.join("parameters.nbe"), table.encode_to_vec()).unwrap();
}

fn checked_archive(scratch: &Scratch) -> (At, nacre_ledger::TrainingAttempt, TrialHeights) {
    let coordinator = open_checked_archive(scratch, &fixture_table());
    let head = coordinator.read(Select::Head).unwrap();
    let at = head.at();
    let attempt = head.training_wire(at.height + 1).unwrap().attempt;
    let calendar = OrderParameters::from_table(head.parameters()).unwrap();
    let heights = TrialHeights::new(&calendar, 0, attempt.start).unwrap();
    (at, attempt, heights)
}

fn open_checked_archive(scratch: &Scratch, table: &ParameterTable) -> Coordinator<Source> {
    let data = scratch.data();
    let genesis =
        nacre_rules::Genesis::decode_exact(&fs::read(data.join("genesis.nbe")).unwrap()).unwrap();
    install_definition(&data, table);
    let objects_dir = data.join("objects");
    let pool = nacre_rules::PoolCommitments::from_raw(
        &fs::read(objects_dir.join(hex(genesis.pool))).unwrap(),
        &fs::read(objects_dir.join(hex(genesis.guards))).unwrap(),
    )
    .unwrap();
    let tiny = nacre_store::Manifest::genesis(Profile::NacreTiny)
        .unwrap()
        .model_hash();
    let profile = if genesis.zero_model == tiny {
        Profile::NacreTiny
    } else {
        Profile::Nacre
    };
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        profile,
        &nacre_rules::GenesisDocuments::pinned().unwrap(),
        table,
        pool,
    )
    .unwrap();
    assert_eq!(bundle.genesis, genesis);
    let tokenizer_dir = data.join("tokenizer");
    private_dir(&tokenizer_dir);
    let input = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("checked tokenizer bundle is required"),
    );
    for file in [
        "tokenizer.json",
        "tokenizer_config.json",
        "chat_template.jinja",
    ] {
        fs::copy(input.join(file), tokenizer_dir.join(file)).unwrap();
    }
    let tokenizer = nacre_text::Tokenizer::load(&tokenizer_dir).unwrap();
    Coordinator::open(
        &data,
        &bundle,
        table,
        Arc::new(tokenizer),
        Source,
        Vec::new(),
        Check::All,
    )
    .unwrap()
}

fn grant_via_cli(scratch: &Scratch, account: Account, holder: &Key) -> String {
    let (at, attempt, heights) = checked_archive(scratch);
    let data = scratch.data();
    let anchor = hex(attempt.anchor);
    let author = hex(account.id);
    let start = attempt.start.to_string();
    let trial = attempt.trial.to_string();
    let holder = URL_SAFE_NO_PAD.encode(holder.to_nbe(DEFAULT_KEY_BYTES).unwrap());
    let args = [
        "wallet",
        "training-grant",
        "--anchor",
        &anchor,
        "--start",
        &start,
        "--trial",
        &trial,
        "--author",
        &author,
        "--delegate",
        &holder,
        "--data",
        data.to_str().unwrap(),
        "--json",
    ];
    let custody = fs::read(scratch.ciphertext()).unwrap();
    let journal = data.join("chain");
    let records = || {
        fs::read_dir(&journal)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let before = records();
    let writer = File::open(&data).unwrap();
    writer.try_lock().unwrap();
    expect_error(&TerminalDouble::start(scratch, &args).finish(), 3, "busy");
    writer.unlock().unwrap();
    expect_error(&detached(scratch, &args), 3, "human-action-required");
    let review = || {
        let mut terminal = TerminalDouble::start(scratch, &args);
        terminal.expect(b"Keystore password: ");
        terminal.type_line(PASSWORD);
        terminal.expect(b"Type yes to confirm. ");
        terminal.type_line(b"yes");
        terminal.expect(
            format!(
                "Checked network {NETWORK} fork 0 at height {} block {}",
                at.height,
                hex(at.block_id),
            )
            .as_bytes(),
        );
        terminal.expect(format!("Anchor {anchor}  Start a={start}  Trial j={trial}").as_bytes());
        terminal.expect(
            format!(
                "Registration through c={}  Draw input s={}  First use f={}  Sole landing b={}",
                heights.c, heights.s, heights.f, heights.b,
            )
            .as_bytes(),
        );
        terminal.expect(format!("Author and payer {author}  Fee 0  No sponsor").as_bytes());
        terminal.expect(b"Delegate ");
        for byte in holder.bytes() {
            assert_eq!(
                terminal.read_byte(Instant::now() + Duration::from_secs(10)),
                byte
            );
        }
        terminal.expect(b"Type yes to confirm. ");
        assert_eq!(terminal.phrase_displays, 0);
        assert!(matches!(
            writer.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        terminal
    };
    let mut declined = review();
    declined.type_line(b"no");
    expect_error(&declined.finish(), 3, "cancelled");

    let mut moved = review();
    let moved_archive = scratch.0.join("moved-data");
    fs::rename(&data, &moved_archive).unwrap();
    private_dir(&data);
    moved.type_line(b"yes");
    let refused = moved.finish();
    fs::remove_dir(&data).unwrap();
    fs::rename(moved_archive, &data).unwrap();
    expect_error(&refused, 3, "stale-reference");

    let mut accepted = review();
    accepted.type_line(b"yes");
    let result = envelope(&accepted.finish(), 0);
    let wire = result["data"].as_str().unwrap();
    assert_eq!(result, json!({"ok": true, "data": wire}));
    assert_eq!(records(), before);
    assert!(fs::read(scratch.ciphertext()).unwrap() == custody);
    assert!(fs::read_dir(&scratch.0).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("nacre-training-grant-")
    }));
    wire.into()
}

fn wallet_read_bounds() {
    let cap = keystore::MAX_FILE_BYTES as u64;
    for (length, expected) in [(cap - 1, true), (cap, true), (cap + 1, false)] {
        assert_eq!(wallet::checked_file_len(length).is_ok(), expected);
    }
    for cap in [
        wallet::MAX_ACCOUNTS,
        wallet::MAX_ROTATIONS,
        wallet::MAX_COORDINATES,
        wallet::MAX_CREDENTIALS,
    ] {
        for (count, expected) in [(cap - 1, true), (cap, true), (cap + 1, false)] {
            let raw = VarU64(count).encode_to_vec();
            assert_eq!(
                wallet::bounded_count(&mut Reader::new(&raw), cap).is_ok(),
                expected,
                "descriptor count {count} with cap {cap}",
            );
        }
    }
}

fn session_manifest_boundary(scratch: &Scratch, holder: &Key) {
    let account = hex([13; 32]);
    let invoke = |operation, action: Vec<u8>, lane, length_ok| {
        let submit = json!({
            "at": {"network": NETWORK, "fork": 0, "height": "1", "block_id": hex([14; 32])},
            "sender": account, "lane": lane, "nonce": "0", "max_base_fee": "1", "tip": "0",
            "unit_limit": "1", "valid_until": "2", "sponsor": null, "payer_proof": null, "memo": "",
            "budget": {"account": account, "key_id": 0, "fee_cap": "1", "spend_cap": "1", "expiry": "2", "requests": 1}
        })
        .to_string();
        let code = if length_ok && lane < 16 {
            (3, "human-action-required")
        } else {
            (1, "invalid-argument")
        };
        expect_error(
            &detached(
                scratch,
                &[
                    "wallet",
                    operation,
                    "--submit",
                    &submit,
                    "--action",
                    &URL_SAFE_NO_PAD.encode(action),
                    "--json",
                ],
            ),
            code.0,
            code.1,
        );
    };
    let grant = |assets: u8, recipients: u8| {
        let mut action = vec![3];
        action.extend(holder.as_public_key().to_nbe());
        0u8.encode(&mut action); // no co-key
        25u64.encode(&mut action); // expiry
        VarU64(u64::from(assets)).encode(&mut action);
        for id in 0..assets {
            [id; 32].encode(&mut action);
            1u128.encode(&mut action);
        }
        1u8.encode(&mut action); // explicit recipient set
        VarU64(u64::from(recipients)).encode(&mut action);
        for id in 0..recipients {
            [id; 32].encode(&mut action);
        }
        ((1u64 << 48) | (1u64 << 49)).encode(&mut action);
        15u16.encode(&mut action);
        VarU64(0).encode(&mut action); // no contract calls
        action
    };
    for assets in [7, 8, 9] {
        invoke("session-key-add", grant(assets, 1), 0, assets <= 8);
    }
    for recipients in [63, 64, 65] {
        invoke("session-key-add", grant(1, recipients), 0, recipients <= 64);
    }
    let revoke = nacre_ledger::AuthorityAction::RevokeSessionKey {
        account: [13; 32],
        key_id: 0,
    }
    .encode_to_vec();
    for lane in [14, 15, 16, 17] {
        invoke("session-key-revoke", revoke.clone(), lane, true);
    }
}

fn append(node: &mut Node) {
    let parent = node.read(Select::Head).unwrap().at().block_id;
    node.stage_fixture_payment(parent, PRODUCER).unwrap();
    node.follow([]).unwrap();
}

struct UnlockTerminal {
    account: Account,
}

impl PrivateTerminal for UnlockTerminal {
    fn show_recovery_phrase(&mut self, _: &str) -> Result<(), Error> {
        panic!("no phrase display on reopen");
    }

    fn secret(&mut self, prompt: Prompt) -> Result<&str, Error> {
        assert_eq!(prompt, Prompt::KeystorePassword);
        Ok(std::str::from_utf8(PASSWORD).unwrap())
    }

    fn confirm_account(&mut self, account: Account) -> Result<(), Error> {
        if self.account == account {
            Ok(())
        } else {
            Err(Error::WrongAccount)
        }
    }
}

fn delegate_read_bounds(initial: &AuthRule, holder: &Key, policy: nacre_ledger::AuthorityPolicy) {
    use training::ByteLimit;

    let key = holder.to_nbe(policy.caps.key_bytes).unwrap();
    for (field, length) in [
        (ByteLimit::Key, 1_985),
        (ByteLimit::Signature, 3_374),
        (ByteLimit::Authority, 10_728),
        (ByteLimit::Reveal, 10_960),
    ] {
        for max in [length - 1, length, length + 1] {
            let mut limits = policy;
            match field {
                ByteLimit::Key => limits.caps.key_bytes = max,
                ByteLimit::Signature => limits.caps.sig_bytes = max,
                ByteLimit::Authority => limits.caps.authority_bytes = max,
                ByteLimit::Reveal => limits.reveal_bytes = max,
            }
            let result = training::checked_delegate_wire(initial, holder, limits);
            if max < length {
                assert!(matches!(
                    result,
                    Err(training::Error::Bytes { field: actual, length: needed, max: available })
                        if actual == field && needed == length && available == max
                ));
            } else {
                assert_eq!(result.unwrap(), key);
            }
        }
    }
}

fn checked_grant(
    scratch: &Scratch,
    node: &mut Node,
    account: Account,
    holder: &Key,
    cli_wire: String,
) {
    let mut limits = UnlockLimits {
        requested_seconds: 10,
        authorized_seconds: 10,
        available: ROOM,
    };
    let clock = Cell::new(Instant::now());
    let mut terminal = UnlockTerminal { account };
    LockedWallet::open(&scratch.ciphertext(), &mut limits.available)
        .unwrap()
        .with_primary(
            account,
            wallet::InstalledNet::new(account.net.network_id(), false),
            &mut limits,
            &mut terminal,
            || clock.get(),
            |primary| {
                let head = node.read(Select::Head).unwrap().at();
                let wire = node
                    .read(Select::Head)
                    .unwrap()
                    .training_wire(head.height + 1)
                    .unwrap();
                let attempt = wire.attempt;
                let request = |start, trial| training::Request {
                    anchor: attempt.anchor,
                    start,
                    trial,
                    author: account.id,
                    delegate: holder.clone(),
                };
                let make_review = |node: &Node, key| {
                    training::review(
                        node,
                        request(attempt.start, attempt.trial),
                        AuthRule::Single(Box::new(key)),
                        None,
                    )
                    .unwrap()
                };
                let public = primary.public_key()?;
                let initial = AuthRule::Single(Box::new(public.clone()));
                delegate_read_bounds(&initial, holder, wire.authority);
                assert_eq!(attempt.start, 1);
                for (start, trial) in [
                    (0, attempt.trial),
                    (2, attempt.trial),
                    (1, attempt.trial + 1),
                ] {
                    assert!(matches!(
                        training::review(node, request(start, trial), initial.clone(), None),
                        Err(training::Error::Scope)
                    ));
                }
                let stale = make_review(node, public.clone());
                append(node);
                assert!(matches!(
                    training::issue(
                        node,
                        stale,
                        None,
                        |_| panic!("stale pin reaches confirmation"),
                        || false,
                        |_| panic!("stale pin reaches signing"),
                        |_, _| panic!("stale pin reaches delivery")
                    ),
                    Err(training::Error::Changed)
                ));
                let display = |review: &training::Review| {
                    let display = review.to_string();
                    let (checked, heights, author, delegate) = review.details();
                    assert_eq!((checked, author, delegate), (attempt, account.id, holder));
                    assert!(display.contains(&format!(
                        "Checked network {NETWORK} fork 0 at height {}",
                        head.height + 1
                    )));
                    assert!(display.contains(&format!(
                        "Anchor {}  Start a={}  Trial j={}",
                        hex(attempt.anchor),
                        attempt.start,
                        attempt.trial
                    )));
                    assert!(display.contains(&format!(
                        "c={}  Draw input s={}  First use f={}  Sole landing b={}",
                        heights.close, heights.draw_input, heights.first_use, heights.landing
                    )));
                    assert!(display.contains(&format!(
                        "Author and payer {}  Fee 0  No sponsor",
                        hex(account.id)
                    )));
                    assert!(display.contains(
                        &URL_SAFE_NO_PAD.encode(holder.to_nbe(DEFAULT_KEY_BYTES).unwrap())
                    ));
                };
                let declined = make_review(node, public.clone());
                assert!(matches!(
                    training::issue(
                        node,
                        declined,
                        None,
                        |review| {
                            display(review);
                            Err(training::Error::Cancelled)
                        },
                        || false,
                        |_| panic!("decline reaches signing"),
                        |_, _| panic!("decline reaches delivery")
                    ),
                    Err(training::Error::Cancelled)
                ));

                let approved = make_review(node, public.clone());
                let mut approved_holder = None;
                let mut signed_scope = None;
                training::issue(
                    node,
                    approved,
                    None,
                    |review| {
                        display(review);
                        Ok(())
                    },
                    || false,
                    |message| {
                        signed_scope = Some(message.clone());
                        primary
                            .sign_training(message)
                            .map_err(|_| training::Error::Initial)
                    },
                    |holder, wire| {
                        assert!(approved_holder.replace((holder.clone(), wire)).is_none());
                        Ok(())
                    },
                )
                .unwrap();

                let (approved_key, wire) = approved_holder.unwrap();
                assert_eq!(approved_key, *holder);
                let caps = node
                    .read(Select::Head)
                    .unwrap()
                    .training_wire(attempt.start)
                    .unwrap()
                    .authority
                    .caps;
                let raw = URL_SAFE_NO_PAD.decode(&wire).unwrap();
                let signature = Sig::from_nbe(&raw, caps.sig_bytes).unwrap();
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(signature.to_nbe(caps.sig_bytes).unwrap()),
                    wire
                );
                let mut core = 6u16.encode_to_vec();
                NETWORK.encode(&mut core);
                0u32.encode(&mut core);
                attempt.anchor.encode(&mut core);
                attempt.start.encode(&mut core);
                attempt.trial.encode(&mut core);
                account.id.encode(&mut core);
                core.extend(holder.to_nbe(caps.key_bytes).unwrap());
                let message =
                    SigningMessage::from_core(account.net, SigningPurpose::TrainingDelegate, &core)
                        .unwrap();
                assert_eq!(signed_scope.unwrap(), message);
                public.verify(&message, signature.as_witness()).unwrap();
                let cli_signature =
                    Sig::from_nbe(&URL_SAFE_NO_PAD.decode(&cli_wire).unwrap(), caps.sig_bytes)
                        .unwrap();
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(cli_signature.to_nbe(caps.sig_bytes).unwrap()),
                    cli_wire,
                );
                public.verify(&message, cli_signature.as_witness()).unwrap();

                let wrong_net = Net::new(NETWORK, 1).unwrap();
                let wrong = SigningMessage::from_digest(
                    wrong_net,
                    SigningPurpose::TrainingDelegate,
                    &[0; 32],
                );
                assert!(matches!(
                    primary.sign_training(&wrong),
                    Err(Error::WrongNet)
                ));
                let other =
                    SigningMessage::from_digest(account.net, SigningPurpose::CommitSign, &[0; 32]);
                assert!(matches!(
                    primary.sign_training(&other),
                    Err(Error::UnsupportedDescriptor)
                ));
                let started = clock.get();
                clock.set(started + Duration::from_secs(9));
                assert!(primary.public_key().is_ok());
                for second in [10, 11] {
                    clock.set(started + Duration::from_secs(second));
                    assert!(matches!(
                        primary.sign_training(&message),
                        Err(Error::Expired)
                    ));
                }
                Ok(())
            },
        )
        .unwrap();
}

fn manifest_isolation(scratch: &Scratch) {
    let inventory = envelope(&detached(scratch, &["interface", "inventory", "--json"]), 0);
    let registries = &inventory["data"]["registries"];
    let cli = registries["cli"]["local_entries"].as_array().unwrap();
    for spelling in ["wallet create", "wallet training-grant"] {
        let local = cli
            .iter()
            .find(|row| row["spelling"] == format!("nacre {spelling}"))
            .unwrap();
        assert_eq!(local["role"], "H");
        assert!(local["mcp_name"].is_null() && local["mcp_operation"].is_null());
        for name in ["http", "mcp"] {
            let rows = registries[name]["operations"].as_array().unwrap();
            let operation = spelling.replace(' ', "/");
            assert!(rows.iter().all(|row| row["name"] != operation));
            let dispatch = format!("nacre_{}", spelling.replace([' ', '-'], "_"));
            assert!(rows.iter().all(|row| row["spelling"] != dispatch));
        }
    }
    for (name, tag) in [
        ("wallet/session-key-add", 3),
        ("wallet/session-key-revoke", 4),
    ] {
        let row = registries["http"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap();
        assert_eq!(row["action_tag"], tag);
        assert_eq!(row["guard_error"], "human-action-required");
        assert_eq!(row["handler_registered"], false);
    }
    // These operations reach the authorized job owner on Unix.
    for name in ["work/agent-start", "work/agent-status", "work/agent-stop"] {
        let operation = registries["http"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap();
        assert_eq!(operation["handler_registered"], true, "{name}");
    }
    expect_error(
        &detached(scratch, &["chain", "head", "--json"]),
        2,
        "unavailable",
    );
}

fn json_depth_at_cli(scratch: &Scratch) {
    let request = |arrays| {
        let nested = (0..arrays).fold(json!(0), |value, _| Value::Array(vec![value]));
        json!({
            "source": {"stable": true},
            "messages": [],
            "tools": [{
                "type": "function",
                "function": {"name": "fixture", "description": "", "parameters": {"x": nested}}
            }],
            "mode": "AA",
            "max_tokens": 1,
        })
        .to_string()
    };
    // The template limit is 16 plus the operation wrapper. Six levels are
    // occupied by the request objects and tools array before the nested arrays.
    for (arrays, status, code) in [
        (10, 2, "unavailable"),
        (11, 2, "unavailable"),
        (12, 1, "invalid-argument"),
    ] {
        expect_error(
            &detached(
                scratch,
                &["chat", "complete", "--chat", &request(arrays), "--json"],
            ),
            status,
            code,
        );
    }
}

fn mcp_isolation(scratch: &Scratch) {
    let mut child = scratch
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut reply = |id| {
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id);
        reply
    };
    writeln!(
        input,
        "{}",
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "disposable local interface fixture", "version": "1"}
        }})
    )
    .unwrap();
    assert_eq!(reply(0)["result"]["serverInfo"]["name"], "nacre");
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    let mut call = |id, name, args: &str| {
        writeln!(
            input,
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#,
        )
        .unwrap();
        reply(id)["result"]["structuredContent"]["error"]["code"].clone()
    };
    for (id, name) in [
        (1, "nacre_wallet_create"),
        (2, "nacre_wallet_training_grant"),
    ] {
        assert_eq!(call(id, name, "{}"), "not-found");
    }

    // The host's argv quota is tighter than this interface bound. Exercise
    // the same document codec at its real byte boundary over private stdio.
    let tx = json!({"tx": {"id": hex([10; 32]), "bytes": "1", "type": "Tx"}}).to_string();
    let prefix = tx.strip_suffix('}').unwrap();
    for (id, size, code) in [
        (3, 16_777_215, "human-action-required"),
        (4, 16_777_216, "human-action-required"),
        (5, 16_777_217, "too-large"),
    ] {
        let mut args = String::with_capacity(size);
        args.push_str(prefix);
        args.extend(std::iter::repeat_n(' ', size - prefix.len() - 1));
        args.push('}');
        assert_eq!(args.len(), size);
        assert_eq!(call(id, "nacre_wallet_sponsor_sign", &args), code);
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
}

#[test]
fn pilot_authority_human_cli() {
    let scratch = Scratch::new();
    let mut node = fixture(&scratch);
    let holder = Key::new(
        HybridSecretKey::from_seeds(&[33; 32], &[34; 32])
            .unwrap()
            .public_key()
            .unwrap(),
        DEFAULT_KEY_BYTES,
    )
    .unwrap();
    cli_fields(&scratch, &holder);
    manifest_isolation(&scratch);
    session_manifest_boundary(&scratch, &holder);
    json_depth_at_cli(&scratch);
    mcp_isolation(&scratch);
    let account = create_via_cli(&scratch);
    wallet_read_bounds();
    let wire = grant_via_cli(&scratch, account, &holder);
    checked_grant(&scratch, &mut node, account, &holder, wire);
}

/// The public network definition: network 1, fork 0, the production model
/// profile and the default parameter table, installed in `data` as
/// provisioning installs it.
fn public_definition(data: &Path) -> GenesisBundle {
    let object = |kind, summary| {
        let id = parse_hash(objects().summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let pool =
        nacre_rules::PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards"))
            .unwrap();
    let table = ParameterTable::default();
    let bundle = GenesisBundle::build(
        Network::Mainnet,
        TIME,
        Profile::Nacre,
        &nacre_rules::GenesisDocuments::pinned().unwrap(),
        &table,
        pool,
    )
    .unwrap();
    private_dir(data);
    fs::write(data.join("genesis.nbe"), bundle.genesis.encode_to_vec()).unwrap();
    install_definition(data, &table);
    bundle
}

/// Approve `data` and the backup directory for the CLI under test.
fn approve(scratch: &Scratch, data: &Path, backup: &Path) {
    let approvals = scratch.home().join(".nacre/approvals.json");
    fs::write(
        &approvals,
        json!({"version": 1, "data": data, "backup": backup}).to_string(),
    )
    .unwrap();
    fs::set_permissions(&approvals, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The recovery entropy inside a keystore, read with the test password.
fn keystore_entropy(path: &Path) -> [u8; 32] {
    let plaintext = keystore::decrypt(
        std::str::from_utf8(PASSWORD).unwrap(),
        &fs::read(path).unwrap(),
    )
    .unwrap();
    let payload = plaintext.expose();
    // Version, then the entropy flag and the 32 entropy bytes.
    assert_eq!(payload[2], 1, "the new wallet keeps its entropy");
    payload[3..35].try_into().unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|bytes| bytes == needle)
}

/// Neither the entropy nor the phrase, in any spelling a reply could use.
fn assert_secret_free(name: &str, bytes: &[u8], entropy: &[u8; 32], phrase: Option<&str>) {
    assert_file_secret_free(name, bytes, entropy, phrase);
    // No line of a reply or terminal looks like a phrase of lowercase words.
    for line in bytes.split(|&byte| byte == b'\n') {
        let words = line
            .split(|&byte| byte == b' ' || byte == b'\r')
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>();
        assert!(
            words.len() < 12
                || !words
                    .iter()
                    .all(|word| word.iter().all(u8::is_ascii_lowercase)),
            "a phrase-like line in {name}"
        );
    }
}

fn assert_file_secret_free(name: &str, bytes: &[u8], entropy: &[u8; 32], phrase: Option<&str>) {
    let hex_entropy = blake3::Hash::from_bytes(*entropy).to_hex();
    for (label, secret) in [
        ("raw entropy", &entropy[..]),
        ("hex entropy", hex_entropy.as_bytes()),
        ("base64 entropy", URL_SAFE_NO_PAD.encode(entropy).as_bytes()),
    ] {
        assert!(!contains(bytes, secret), "{label} in {name}");
    }
    if let Some(phrase) = phrase {
        assert!(
            !contains(bytes, phrase.as_bytes()),
            "recovery phrase in {name}"
        );
        // A partial phrase is recovery material too.
        let words: Vec<_> = phrase.split(' ').collect();
        for window in words.windows(4) {
            assert!(
                !contains(bytes, window.join(" ").as_bytes()),
                "recovery words in {name}"
            );
        }
    }
}

/// Every file under `root`, except the named ones, is free of the secrets.
/// The public catalog and tokenizer inputs were written before any wallet
/// existed and are not searched.
fn assert_tree_secret_free(
    root: &Path,
    skip: &[PathBuf],
    entropy: &[u8; 32],
    phrase: Option<&str>,
) {
    let mut pending = vec![root.to_path_buf()];
    let mut files = 0;
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).unwrap();
        let input = path
            .file_name()
            .is_some_and(|name| name == "objects" || name == "tokenizer");
        if metadata.is_dir() && !input {
            for entry in fs::read_dir(&path).unwrap() {
                pending.push(entry.unwrap().path());
            }
        } else if metadata.is_file() && !skip.contains(&path) {
            files += 1;
            assert_file_secret_free(
                &path.display().to_string(),
                &fs::read(&path).unwrap(),
                entropy,
                phrase,
            );
        }
    }
    assert!(files > 0);
}

/// On the public network 1: a JSON creation that never shows recovery
/// material, an encrypted backup and its restore to the same account and
/// address, then a creation whose phrase goes only to an owner-only file.
/// No secret reaches a reply, the terminal, standard error or any file the
/// commands leave behind (logs and crash output included).
#[test]
fn public_network_custody_cli() {
    let scratch = Scratch::new();
    private_dir(&scratch.home());
    private_dir(&scratch.home().join(".nacre"));
    let bundle = public_definition(&scratch.data());
    assert_eq!(bundle.genesis.network, Network::Mainnet);
    let backups = scratch.0.join("backups");
    private_dir(&backups);
    approve(&scratch, &scratch.data(), &backups);
    let ack = json!({"ok": true, "data": {"accepted": true}});
    let mut streams = Vec::new();

    let mut created = TerminalDouble::recorded(&scratch, &["wallet", "create", "--json"]);
    created.account_prompt(false);
    created.type_line(b"yes");
    created.expect(b"Keystore password: ");
    created.type_line(PASSWORD);
    let (output, transcript) = created.finish_recorded();
    let result = envelope(&output, 0);
    let id = parse_hash(result["data"]["account"].as_str().unwrap()).unwrap();
    let address = AccountId(id).to_address(Network::Mainnet).unwrap();
    assert!(address.starts_with("nacre1"), "{address}");
    assert_eq!(
        result,
        json!({"ok": true, "data": {
            "account": hex(id), "address": address, "label": "", "watch_only": false
        }})
    );
    assert!(contains(&transcript, b" on network 1 fork 0?"));
    let entropy = keystore_entropy(&scratch.ciphertext());
    streams.push(("create", output, transcript));

    let mut backup = TerminalDouble::recorded(
        &scratch,
        &["wallet", "backup", "--path", "wallet-01.nbe", "--json"],
    );
    backup.expect(b"Keystore password: ");
    backup.type_line(PASSWORD);
    let (output, transcript) = backup.finish_recorded();
    assert_eq!(envelope(&output, 0), ack);
    let copy = backups.join("wallet-01.nbe");
    assert!(keystore::check_framing(&fs::read(&copy).unwrap()).is_ok());
    assert_eq!(
        fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    streams.push(("backup", output, transcript));

    // Restore reads the stopped archive of the same definition.
    drop(open_checked_archive(&scratch, &ParameterTable::default()));
    fs::rename(scratch.ciphertext(), scratch.0.join("original.nbe")).unwrap();
    let mut restore = TerminalDouble::recorded(
        &scratch,
        &["wallet", "restore", "--backup", "wallet-01.nbe", "--json"],
    );
    restore.expect(b"Keystore password: ");
    restore.type_line(PASSWORD);
    restore.expect(b"Type yes to confirm. ");
    restore.type_line(b"yes");
    let (output, transcript) = restore.finish_recorded();
    assert_eq!(envelope(&output, 0), result, "the same account and address");
    assert_eq!(keystore_entropy(&scratch.ciphertext()), entropy);
    streams.push(("restore", output, transcript));
    for (name, output, transcript) in &streams {
        assert_eq!(output.stderr, b"", "{name}");
        assert_secret_free(name, &output.stdout, &entropy, None);
        assert_secret_free(name, transcript, &entropy, None);
    }
    assert_tree_secret_free(&scratch.0, &[], &entropy, None);

    // A second root: the phrase goes only to a new owner-only file.
    let second = scratch.0.join("second");
    public_definition(&second);
    approve(&scratch, &second, &backups);
    let keystore = second.join("keys/wallet.nbe");
    let taken = backups.join("taken.txt");
    fs::write(&taken, b"kept").unwrap();
    let mut refused = TerminalDouble::recorded(
        &scratch,
        &["wallet", "create", "--recovery-file", "taken.txt", "--json"],
    );
    refused.expect(b"Recovery passphrase (empty for none): ");
    refused.type_line(b"");
    let (output, _) = refused.finish_recorded();
    expect_error(&output, 3, "busy");
    assert_eq!(fs::read(&taken).unwrap(), b"kept", "never replaced");
    assert!(!keystore.exists());
    let mut cancelled = TerminalDouble::recorded(
        &scratch,
        &["wallet", "create", "--recovery-file", "cancelled.txt"],
    );
    cancelled.account_prompt(false);
    cancelled.type_line(b"no");
    let (output, _) = cancelled.finish_recorded();
    assert_eq!(output.status.code(), Some(3));
    assert!(
        !backups.join("cancelled.txt").exists(),
        "removed with the attempt"
    );
    assert!(!keystore.exists());

    let mut saved = TerminalDouble::recorded(
        &scratch,
        &[
            "wallet",
            "create",
            "--recovery-file",
            "phrase.txt",
            "--json",
        ],
    );
    saved.account_prompt(false);
    saved.type_line(b"yes");
    saved.expect(b"Keystore password: ");
    saved.type_line(PASSWORD);
    let (output, transcript) = saved.finish_recorded();
    let saved_result = envelope(&output, 0);
    assert_ne!(saved_result["data"]["account"], result["data"]["account"]);
    let file = backups.join("phrase.txt");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let phrase = String::from_utf8(fs::read(&file).unwrap()).unwrap();
    assert_eq!(phrase.split(' ').count(), 24);
    let second_entropy = keystore_entropy(&keystore);
    let decoded = nacre_crypto::RecoverySeed::phrase_entropy_with(
        &phrase,
        nacre_crypto::Error::Crypto,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        *decoded.expose(),
        second_entropy,
        "the file holds this wallet's phrase"
    );
    assert_eq!(output.stderr, b"");
    for (name, bytes) in [
        ("saved reply", &output.stdout),
        ("saved terminal", &transcript),
    ] {
        assert_secret_free(name, bytes, &second_entropy, Some(&phrase));
    }
    for (name, output, transcript) in &streams {
        assert_secret_free(name, &output.stdout, &second_entropy, Some(&phrase));
        assert_secret_free(name, transcript, &second_entropy, Some(&phrase));
    }
    assert_tree_secret_free(
        &scratch.0,
        std::slice::from_ref(&file),
        &entropy,
        Some(&phrase),
    );
    assert_tree_secret_free(&scratch.0, &[file], &second_entropy, Some(&phrase));
}

#[test]
fn custody_roundtrip_cli() {
    let scratch = Scratch::new();
    drop(fixture(&scratch));
    checked_archive(&scratch);
    let backup_dir = scratch.0.join("backups");
    private_dir(&backup_dir);
    let approvals = scratch.home().join(".nacre/approvals.json");
    fs::write(
        approvals,
        json!({"version": 1, "data": scratch.data(), "backup": backup_dir}).to_string(),
    )
    .unwrap();

    let passphrase = b"throwaway terminal recovery passphrase";
    nacre_crypto::RecoverySeed::with_new_phrase(|_, phrase, _| {
        let checked = |operation, terminal: TerminalDouble| {
            assert_eq!(terminal.phrase_displays, 0);
            let output = terminal.finish();
            for private in [phrase.as_bytes(), passphrase, PASSWORD] {
                assert!(
                    !output
                        .stdout
                        .windows(private.len())
                        .any(|bytes| bytes == private)
                );
                assert!(
                    !output
                        .stderr
                        .windows(private.len())
                        .any(|bytes| bytes == private)
                );
            }
            if !output.status.success() {
                let result = serde_json::from_slice::<Value>(&output.stdout).ok();
                let code = result
                    .as_ref()
                    .and_then(|value| value["error"]["code"].as_str());
                let code = [
                    "invalid-argument",
                    "permission-denied",
                    "human-action-required",
                    "limit-exceeded",
                    "wrong-branch",
                    "stale-reference",
                    "missing-data",
                    "unverified",
                    "unsupported",
                    "busy",
                    "expired",
                    "cancelled",
                    "unavailable",
                    "internal",
                ]
                .into_iter()
                .find(|&known| code == Some(known))
                .unwrap_or("unknown");
                panic!("{operation} exited with {} ({code})", output.status);
            }
            envelope(&output, 0)
        };
        let approved = |terminal: &mut TerminalDouble| {
            terminal.expect(b"Type yes to confirm. ");
            terminal.type_line(b"yes");
        };
        let password = |terminal: &mut TerminalDouble| {
            terminal.expect(b"Keystore password: ");
            terminal.type_line(PASSWORD);
        };
        let recovery_passphrase = |terminal: &mut TerminalDouble| {
            terminal.expect(b"Recovery passphrase (empty for none): ");
            terminal.type_line(passphrase);
        };

        let mut restore =
            TerminalDouble::start(&scratch, &["wallet", "restore", "--scan", "24", "--json"]);
        restore.expect(b"Recovery phrase: ");
        restore.type_line(phrase.as_bytes());
        recovery_passphrase(&mut restore);
        approved(&mut restore);
        recovery_passphrase(&mut restore);
        password(&mut restore);
        restore.expect(b"Repeat keystore password: ");
        restore.type_line(PASSWORD);
        let account = checked("restore from phrase", restore);
        let id = account["data"]["account"].as_str().unwrap();

        let mut add = TerminalDouble::start(
            &scratch,
            &[
                "wallet",
                "create-account",
                "--label",
                "contributor",
                "--json",
            ],
        );
        password(&mut add);
        recovery_passphrase(&mut add);
        approved(&mut add);
        let added = checked("create account", add);
        assert!(added["data"]["label"] == "contributor");
        assert!(added["data"]["account"] != id);

        let ack = json!({"ok": true, "data": {"accepted": true}});
        let mut backup = TerminalDouble::start(
            &scratch,
            &["wallet", "backup", "--path", "wallet.backup", "--json"],
        );
        password(&mut backup);
        recovery_passphrase(&mut backup);
        assert!(checked("backup", backup) == ack);

        let mut export = TerminalDouble::start(
            &scratch,
            &[
                "wallet",
                "export-key",
                "--account",
                id,
                "--path",
                "key.backup",
                "--json",
            ],
        );
        password(&mut export);
        recovery_passphrase(&mut export);
        export.expect(b"recovery material for every account derived from this wallet.");
        approved(&mut export);
        password(&mut export);
        export.expect(b"Repeat keystore password: ");
        export.type_line(PASSWORD);
        assert!(checked("export key", export) == ack);

        fs::rename(scratch.ciphertext(), scratch.0.join("original.nbe")).unwrap();
        let mut restore = TerminalDouble::start(
            &scratch,
            &["wallet", "restore", "--backup", "wallet.backup", "--json"],
        );
        password(&mut restore);
        recovery_passphrase(&mut restore);
        approved(&mut restore);
        assert!(checked("restore from backup", restore) == account);

        let mut unlock =
            TerminalDouble::start(&scratch, &["wallet", "unlock", "--seconds", "1", "--json"]);
        password(&mut unlock);
        approved(&mut unlock);
        recovery_passphrase(&mut unlock);
        unlock.expect(b"Press Enter to lock it.");
        assert!(checked("unlock", unlock) == ack);
    })
    .unwrap();
}

#[path = "support/founding_home.rs"]
mod founding_home;

/// The installed catalog of a home, read by lowercase ID.
struct Installed(PathBuf);

impl CatalogSource for Installed {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        match fs::read(self.0.join(hex(key.id))) {
            Ok(raw) if raw.len() <= max => Ok(Some(raw)),
            Ok(_) => Err(nacre_exam::Error::Limit("installed object")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => panic!("installed object: {error}"),
        }
    }
}

/// An approved home whose data root holds a founding definition, as
/// provisioning installs it.
fn founding_root(
    scratch: &Scratch,
    data: &Path,
    backups: &Path,
    network: Network,
    profile: Profile,
) -> nacre_rules::FoundingBundle {
    private_dir(data);
    let bundle = founding_home::write_founding_definition(data, network, profile, private_dir);
    approve(scratch, data, backups);
    bundle
}

/// Initialize and stop the checked archive of a founding home.
fn open_founding_archive(data: &Path, founding: &nacre_rules::FoundingBundle, profile: Profile) {
    let tokenizer_dir = data.join("tokenizer");
    private_dir(&tokenizer_dir);
    let input = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("checked tokenizer bundle is required"),
    );
    for artifact in nacre_text::ARTIFACTS {
        fs::copy(input.join(artifact.name), tokenizer_dir.join(artifact.name)).unwrap();
    }
    let tokenizer = nacre_text::Tokenizer::load(&tokenizer_dir).unwrap();
    let bundle = GenesisBundle {
        genesis: founding.genesis.clone(),
        rules: founding.rules.clone(),
        state: founding.state.clone(),
        upgrade: founding.upgrade.clone(),
        zero_model: founding.zero_model.clone(),
        initial_target: founding.initial_target,
    };
    let node = Coordinator::open(
        data,
        &bundle,
        &founding_home::founding_table(profile),
        Arc::new(tokenizer),
        Installed(data.join("objects")),
        Vec::new(),
        Check::All,
    )
    .unwrap();
    assert!(node.read(Select::Head).unwrap().parameters().is_founding());
}

/// `wallet unlock` for one second, which signs only where the installed
/// definition allows it.
fn unlock_cli(scratch: &Scratch) -> Output {
    let mut unlock =
        TerminalDouble::start(scratch, &["wallet", "unlock", "--seconds", "1", "--json"]);
    unlock.expect(b"Keystore password: ");
    unlock.type_line(PASSWORD);
    unlock.finish()
}

fn create_cli(scratch: &Scratch) -> Value {
    let mut created = TerminalDouble::recorded(scratch, &["wallet", "create", "--json"]);
    created.account_prompt(false);
    created.type_line(b"yes");
    created.expect(b"Keystore password: ");
    created.type_line(PASSWORD);
    envelope(&created.finish_recorded().0, 0)
}

/// A founding home: a wallet created, backed up and restored to the same
/// account from the stopped founding archive, then unlocked for signing.
/// On network 1 signing follows the installed definition: the founding
/// definition signs, the earlier one with the same network ID refuses.
#[test]
fn founding_network_custody_and_signing_cli() {
    let scratch = Scratch::new();
    private_dir(&scratch.home());
    private_dir(&scratch.home().join(".nacre"));
    let backups = scratch.0.join("backups");
    private_dir(&backups);
    let ack = json!({"ok": true, "data": {"accepted": true}});

    // A private test network on the founding definition.
    let data = scratch.data();
    let network = Network::from_id(NETWORK).unwrap();
    let bundle = founding_root(&scratch, &data, &backups, network, Profile::NacreTiny);
    open_founding_archive(&data, &bundle, Profile::NacreTiny);
    let created = create_cli(&scratch);
    let mut backup = TerminalDouble::start(
        &scratch,
        &["wallet", "backup", "--path", "founding.nbe", "--json"],
    );
    backup.expect(b"Keystore password: ");
    backup.type_line(PASSWORD);
    assert_eq!(envelope(&backup.finish(), 0), ack);
    fs::rename(scratch.ciphertext(), scratch.0.join("original.nbe")).unwrap();
    let mut restore = TerminalDouble::start(
        &scratch,
        &["wallet", "restore", "--backup", "founding.nbe", "--json"],
    );
    restore.expect(b"Keystore password: ");
    restore.type_line(PASSWORD);
    restore.expect(b"Type yes to confirm. ");
    restore.type_line(b"yes");
    assert_eq!(envelope(&restore.finish(), 0), created, "the same account");
    let mut unlock =
        TerminalDouble::start(&scratch, &["wallet", "unlock", "--seconds", "1", "--json"]);
    unlock.expect(b"Keystore password: ");
    unlock.type_line(PASSWORD);
    unlock.expect(b"Type yes to confirm. ");
    unlock.type_line(b"yes");
    unlock.expect(b"Press Enter to lock it.");
    assert_eq!(envelope(&unlock.finish(), 0), ack);

    // Network 1 from the authenticated founding definition signs.
    let public = scratch.0.join("public");
    let founding = founding_root(
        &scratch,
        &public,
        &backups,
        Network::Mainnet,
        Profile::Nacre,
    );
    assert_eq!(founding.genesis.network, Network::Mainnet);
    // The test-only production founding on the synthetic policy 3 catalog.
    assert_eq!(
        founding.genesis.pool,
        founding_home::text_catalog::text_catalog().pool
    );
    assert_eq!(
        hex(founding.genesis.hash()),
        "f21bf9334c03743168cab0beb886699de6cfca64e715392104d71f3f4cd794cd"
    );
    let account = create_cli(&scratch);
    let address = account["data"]["address"].as_str().unwrap();
    assert!(address.starts_with("nacre1"), "{address}");
    let mut unlock =
        TerminalDouble::start(&scratch, &["wallet", "unlock", "--seconds", "1", "--json"]);
    unlock.expect(b"Keystore password: ");
    unlock.type_line(PASSWORD);
    unlock.expect(b"Type yes to confirm. ");
    unlock.type_line(b"yes");
    unlock.expect(b"Press Enter to lock it.");
    assert_eq!(envelope(&unlock.finish(), 0), ack);

    // The same network ID under an earlier definition, or a founding
    // network 1 whose documents changed, never signs.
    let earlier = scratch.0.join("earlier");
    public_definition(&earlier);
    approve(&scratch, &earlier, &backups);
    create_cli(&scratch);
    expect_error(&unlock_cli(&scratch), 3, "wrong-branch");
    approve(&scratch, &public, &backups);
    let document = public
        .join(founding_home::DOCUMENTS)
        .join(founding_home::DOCUMENT);
    let raw = fs::read(&document).unwrap();
    fs::write(&document, [raw.as_slice(), b"x\n"].concat()).unwrap();
    let changed =
        TerminalDouble::start(&scratch, &["wallet", "unlock", "--seconds", "1", "--json"]);
    expect_error(&changed.finish(), 3, "wrong-branch");
}
