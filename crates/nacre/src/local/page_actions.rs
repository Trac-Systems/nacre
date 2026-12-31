//! Two things a person starts on the dashboard page itself: a new wallet
//! account, and starting or stopping the host miner.
//!
//! Only the dashboard's own browser session reaches these routes. A bearer
//! caller, MCP and the CLI cannot tell that they exist. Each change takes
//! the page's two-step confirmation, as a payment does: the first request
//! answers human-action-required with a one-use consent, and only the
//! identical request with that consent runs.
//!
//! A new account is made the way `nacre wallet create` and `nacre wallet
//! create-account` make one, in the data root's private `keys` directory.
//! The page sends the keystore password and gets back the account and, for
//! a new wallet, its recovery phrase once. It never receives a key, a file
//! path or the password.
//!
//! Mining is set in the host mining file of the config root, as for `nacre
//! mining run`, and read back with the same parser before it counts.

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::node::{At, Select};

use crate::wallet::{self, Account, PrivateTerminal, Prompt, public};

use super::{
    admit::{Check, Identity},
    branch::read_code,
    cli::{wallet_custody, wallet_failure},
    codec::Value,
    daemon::Node,
    grants::Client,
    head::Intent,
    manifest::schema::Code,
    miner::{self, Order, Setup},
    registry::Start,
    roots::Root,
    wallet_reads::{self, Local},
};

type Result<T> = std::result::Result<T, Code>;

pub(in crate::local) const NEW_ACCOUNT: &str = "wallet/new-account";
pub(in crate::local) const MINING_SETUP: &str = "work/mining-setup";
pub(in crate::local) const MINING_START: &str = "work/mining-start";
pub(in crate::local) const MINING_STOP: &str = "work/mining-stop";

/// The routes only the dashboard's own browser session reaches.
pub(in crate::local) fn is_route(operation: &str) -> bool {
    super::training_keys::is_route(operation)
        || matches!(
            operation,
            NEW_ACCOUNT | MINING_SETUP | MINING_START | MINING_STOP
        )
}

/// The changes that need the page's explicit confirmation.
pub(in crate::local) fn confirms(operation: &str) -> bool {
    super::training_keys::confirms(operation)
        || matches!(operation, NEW_ACCOUNT | MINING_START | MINING_STOP)
}

/// The page's own session only. Stopping the miner removes activity, so it
/// stays available on a read-only node, and it reads no chain state, so it
/// also holds while finality is stopped.
pub(super) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Option<Intent>> {
    if !confirms(check.operation) {
        return Ok(None);
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    if invoking.client != Client::Dashboard {
        return Err(Code::PermissionDenied);
    }
    if check.operation == MINING_STOP {
        return Ok(Some(Intent::Page));
    }
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let local = Local {
        principal: invoking.principal.to_owned(),
        at: pin.at(),
        branch: pin.snapshot(),
    };
    // Refuse before the page asks for a confirmation.
    match check.operation {
        super::training_keys::REQUEST => {
            super::training_keys::validate(node, &pin, &local, check.input)?
        }
        NEW_ACCOUNT => {
            new_wallet_password(&node.2, password(check.input)?)?;
            label(check.input)?;
        }
        MINING_START => {
            start_request(node, &local, check.input)?;
        }
        _ => {}
    }
    Ok(Some(Intent::Wallet(local)))
}

fn label(input: &Value) -> Result<&str> {
    match input.get("label") {
        None => Ok(""),
        Some(label) => label.as_str().ok_or(Code::InvalidArgument),
    }
}

fn password(input: &Value) -> Result<&str> {
    let password = input
        .get("password")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    if password.is_empty() || password.len() > MAX_PASSWORD {
        return Err(Code::InvalidArgument);
    }
    Ok(password)
}

/// Whether the terminal can type this password: it cancels on an ASCII
/// control byte or DEL. Every other byte stays as sent.
fn terminal_typed(password: &str) -> bool {
    !password.bytes().any(|byte| byte.is_ascii_control())
}

/// A new wallet takes only a password the terminal can type later. The
/// next account of a wallet takes the password that wallet already has.
fn new_wallet_password(root: &Root, password: &str) -> Result<()> {
    if terminal_typed(password) || wallet_reads::has_wallet(root)? {
        Ok(())
    } else {
        Err(Code::InvalidArgument)
    }
}

/// The new host mining file of a start, checked: an account this node
/// lists, a thread count within the cores this process may use, and mining
/// without peers only on a private network. The file is bound to the data
/// directory this node serves. A node with a training payout takes the
/// start too: its training producer waits while the page's miner runs.
fn start_request(node: &Node, intent: &Local, input: &Value) -> Result<(Root, Vec<u8>, Setup)> {
    let payout = wallet_reads::hash(input, "payout")?;
    let threads = input
        .get("threads")
        .and_then(Value::as_u32)
        .ok_or(Code::InvalidArgument)?;
    let threads = miner::check_threads(threads.into())?;
    known_payout(node, intent, payout)?;
    let config = node.22.config_root()?;
    let previous = Setup::read(&config).map_err(wallet_code)?;
    let setup = next_setup(previous, payout, threads, node.22.data()?);
    let bytes = checked_file(&setup, intent.at.network)?;
    Ok((config, bytes, setup))
}

/// The file bytes of a start on `network`, with the network check the
/// miner applies when it starts.
fn checked_file(setup: &Setup, network: u32) -> Result<Vec<u8>> {
    miner::check_isolated(setup.isolated, network)?;
    file_bytes(setup)
}

/// The mining choice is read by the page's own session only.
pub(super) fn check_reader(check: &Check<'_, (), Intent>) -> Result<()> {
    match check.identity {
        Identity::Scoped { invoking, .. } if invoking.client == Client::Dashboard => Ok(()),
        _ => Err(Code::PermissionDenied),
    }
}

// ---- a new account

/// The keystore password the page sent, and the recovery phrase the wallet
/// shows once. Both are wiped when this is dropped.
struct PageTerminal {
    password: Vec<u8>,
    phrase: Vec<u8>,
    shown: bool,
}

impl PageTerminal {
    fn new(password: &str) -> Self {
        Self {
            password: password.as_bytes().to_vec(),
            phrase: Vec::new(),
            shown: false,
        }
    }
}

fn wipe(bytes: &mut Vec<u8>) {
    bytes.fill(0);
    std::hint::black_box(&bytes);
    bytes.clear();
}

impl Drop for PageTerminal {
    fn drop(&mut self) {
        wipe(&mut self.password);
        wipe(&mut self.phrase);
    }
}

impl PrivateTerminal for PageTerminal {
    fn show_recovery_phrase(&mut self, phrase: &str) -> std::result::Result<(), wallet::Error> {
        if self.shown {
            return Err(wallet::Error::Io);
        }
        self.phrase
            .try_reserve_exact(phrase.len())
            .map_err(|_| wallet::Error::Memory)?;
        self.phrase.extend_from_slice(phrase.as_bytes());
        self.shown = true;
        Ok(())
    }

    /// The page sets no recovery passphrase. A wallet that has one is
    /// changed in the terminal only.
    fn secret(&mut self, prompt: Prompt) -> std::result::Result<&str, wallet::Error> {
        match prompt {
            Prompt::KeystorePassword => {
                std::str::from_utf8(&self.password).map_err(|_| wallet::Error::Io)
            }
            Prompt::RecoveryPassphrase => Ok(""),
        }
    }

    fn confirm_account(&mut self, _account: Account) -> std::result::Result<(), wallet::Error> {
        Ok(())
    }
}

fn wallet_code(failure: crate::failure::Failure) -> Code {
    failure.details().1
}

fn available() -> Result<wallet::Available> {
    let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
    Ok(wallet::Available {
        memory_bytes: usize::try_from(memory).unwrap_or(usize::MAX),
        disk_bytes: usize::MAX,
        disk_inodes: u64::MAX,
        work: memory,
        #[cfg(windows)]
        recovery: Vec::new(),
    })
}

/// The longest keystore password the page may send.
const MAX_PASSWORD: usize = 1024;

pub(super) fn new_account(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.wallet()?;
    let label = label(&input)?;
    let password = password(&input)?;
    let root = &node.2;
    new_wallet_password(root, password)?;
    let custody = wallet_custody(root, true).map_err(wallet_code)?;
    let mut terminal = PageTerminal::new(password);
    let mut allowance = available()?;
    let (bundle, ..) = crate::status::local_definition(root).map_err(wallet_code)?;
    let first = first_net(bundle.genesis.network.id(), &intent.at)?;
    let created = wallet::create_at(
        &custody,
        std::ffi::OsStr::new(public::WALLET_FILE),
        first,
        label,
        &mut allowance,
        &mut terminal,
    );
    let account = match created {
        Ok(account) => account,
        // A wallet is there already: add its next account, as `wallet
        // create-account` does, checked against the live head.
        Err(wallet::Error::AccountExists) => {
            let pin = node
                .0
                .read_on(intent.branch, Select::At(intent.at))
                .map_err(|error| read_code(&error))?;
            let at = pin.at();
            let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
            let ledger = pin.ledger().ledger();
            let mut used = |id| {
                ledger
                    .account(id)
                    .map(|record| record.is_some())
                    .map_err(|_| wallet::Error::ChainLookup)
            };
            let mut chain = wallet::Chain {
                net,
                used: &mut used,
            };
            let mut allowance = available()?;
            wallet::add_account(
                &custody,
                public::WALLET_FILE,
                label,
                &mut chain,
                &mut allowance,
                &mut terminal,
            )
            .map_err(|error| wallet_code(wallet_failure(error)))?
        }
        Err(error) => return Err(wallet_code(wallet_failure(error))),
    };
    let address = wallet::public_address(account).map_err(|_| Code::Internal)?;
    let phrase = if terminal.shown {
        let text = std::str::from_utf8(&terminal.phrase).map_err(|_| Code::Internal)?;
        Value::String(text.to_owned())
    } else {
        Value::Null
    };
    Ok(Value::Object(
        [
            (
                "account".to_owned(),
                Value::Object(
                    [
                        ("account".to_owned(), hex(&account.id)),
                        ("label".to_owned(), Value::String(label.to_owned())),
                        ("watch_only".to_owned(), Value::Bool(false)),
                        ("address".to_owned(), Value::String(address)),
                    ]
                    .into(),
                ),
            ),
            ("phrase".to_owned(), phrase),
        ]
        .into(),
    ))
}

/// The first account binds to the verified installed network definition
/// and the checked head's fork, as every later account does.
fn first_net(installed: u32, at: &At) -> Result<Net> {
    if at.network != installed {
        return Err(Code::Unverified);
    }
    Net::new(installed, at.fork).map_err(|_| Code::Unverified)
}

fn hex(hash: &Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(*hash).to_hex().to_string())
}

// ---- the host miner

/// The payout must be an account this node lists for the page: one of its
/// own or one it watches.
fn known_payout(node: &Node, intent: &Local, payout: Hash) -> Result<()> {
    let net = Net::new(intent.at.network, intent.at.fork).map_err(|_| Code::Unverified)?;
    let listed = wallet_reads::roster(&node.2, &intent.principal, net)?;
    if listed.iter().any(|entry| entry.id == payout) {
        Ok(())
    } else {
        Err(Code::NotFound)
    }
}

/// The next file of a start on the data directory `data`. A grant stays
/// only with its own payout.
fn next_setup(previous: Option<Setup>, payout: Hash, threads: u32, data: Hash) -> Setup {
    let same = previous.filter(|setup| setup.payout == payout);
    Setup {
        payout,
        grant: same.and_then(|setup| setup.grant),
        isolated: previous.is_some_and(|setup| setup.isolated),
        threads: Some(threads),
        start: true,
        data: Some(data),
    }
}

/// The file bytes, read back with the parser `mining run` uses before
/// they are written.
fn file_bytes(setup: &Setup) -> Result<Vec<u8>> {
    let bytes = setup.encode()?;
    if Setup::parse(&bytes) != Some(*setup) {
        return Err(Code::Internal);
    }
    Ok(bytes)
}

pub(super) fn mining_start(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.wallet()?;
    // Checked again on the file as it is now, just before it is replaced.
    let (config, bytes, setup) = start_request(node, intent, &input)?;
    super::private::replace_durable(&config, miner::CONFIG, &bytes)
        .map_err(|_| Code::Unavailable)?;
    node.22
        .send(Order::Start(setup.config(), setup.workers()))?;
    Ok(accepted(true))
}

pub(super) fn mining_stop(call: Start<'_>) -> Result<Value> {
    let (node, _, _) = call.into_parts::<Node>()?;
    let config = node.22.config_root()?;
    // A restart keeps the stop. The rest of the file stays for `mining run`.
    if let Some(mut setup) = Setup::read(&config).map_err(wallet_code)? {
        setup.start = false;
        let bytes = setup.encode()?;
        super::private::replace_durable(&config, miner::CONFIG, &bytes)
            .map_err(|_| Code::Unavailable)?;
    }
    let (running, _) = node.22.running();
    node.22.send(Order::Stop)?;
    Ok(accepted(running))
}

fn accepted(accepted: bool) -> Value {
    Value::Object([("accepted".to_owned(), Value::Bool(accepted))].into())
}

/// Why the node refuses every start the page could make now: a read-only
/// node, a host mining file that cannot be read as written, or one whose
/// isolation, which every start keeps, is not this network's.
fn start_refusal(node: &Node, read: Result<Option<Setup>>) -> Result<()> {
    node.check_writable()?;
    inherited_isolation(read?, || {
        let pin = node
            .0
            .read(Select::Head)
            .map_err(|error| read_code(&error))?;
        Ok(pin.at().network)
    })
}

/// A start keeps the file's isolation, so the file's choice is checked
/// against the active network as [`checked_file`] checks a start.
fn inherited_isolation(setup: Option<Setup>, network: impl FnOnce() -> Result<u32>) -> Result<()> {
    match setup {
        Some(setup) if setup.isolated => miner::check_isolated(true, network()?),
        _ => Ok(()),
    }
}

/// Where the page's miner stands, as [`mining_setup`] reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MinerState {
    /// The miner the page started runs now.
    Running,
    /// A start for this data directory is saved and its miner has not
    /// begun yet.
    Starting,
    /// The last miner the page started stopped by itself, or did not
    /// start, or no start can succeed now. `problem` says why. Its saved
    /// start stays until a stop.
    Stopped,
    /// Nothing runs. The page can start the miner.
    Startable,
    /// The node runs as one program with a foreground `mining run`. The
    /// page can neither start nor stop that miner: only stopping the node
    /// stops it.
    MiningRun,
}

impl MinerState {
    fn of(control: bool, running: bool, starts: bool, failed: bool) -> Self {
        match (control, running) {
            (false, _) => Self::MiningRun,
            (true, true) => Self::Running,
            (true, false) if failed => Self::Stopped,
            (true, false) if starts => Self::Starting,
            (true, false) => Self::Startable,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Starting => "starting",
            Self::Stopped => "stopped",
            Self::Startable => "startable",
            Self::MiningRun => "mining-run",
        }
    }
}

/// What the page shows before it starts or stops the miner. `start` is a
/// saved start for the data directory this node serves. `available` says
/// whether the page's start and stop reach a miner here, also on a node
/// with a training payout, and `state` where that miner stands, or why the
/// page has none. `blocked` says that no start can succeed now, for the
/// reason in `problem`: the page offers none while the miner is stopped.
/// Setup and stop stay usable meanwhile, also on a read-only node.
pub(super) fn mining_setup(call: Start<'_>) -> Result<Value> {
    let (node, _, _) = call.into_parts::<Node>()?;
    setup_reply(node)
}

/// The [`mining_setup`] reply of `node`.
pub(in crate::local) fn setup_reply(node: &Node) -> Result<Value> {
    let (running, failure) = node.22.running();
    let config = node.22.config_root();
    let available = config.is_ok();
    let read = config.map_or(Ok(None), |config| Setup::read(&config).map_err(wallet_code));
    let setup = read.ok().flatten();
    let starts = setup.is_some_and(|setup| node.22.data().is_ok_and(|data| setup.starts(&data)));
    let mut state = MinerState::of(available, running, starts, failure.is_some());
    let payout = if matches!(state, MinerState::MiningRun) {
        super::mining_reads::live_payout(node)?
    } else {
        setup.map(|setup| setup.payout)
    };
    let mut problem = failure;
    let mut blocked = false;
    // A start the page offers is one the node can make now.
    if matches!(state, MinerState::Startable | MinerState::Stopped)
        && let Err(code) = start_refusal(node, read)
    {
        (state, problem, blocked) = (MinerState::Stopped, Some(code), true);
    }
    let number = |value: usize| Value::Integer(i64::try_from(value).unwrap_or(i64::MAX));
    Ok(Value::Object(
        [
            (
                "payout".to_owned(),
                payout.as_ref().map_or(Value::Null, hex),
            ),
            (
                "threads".to_owned(),
                setup
                    .and_then(|setup| setup.threads)
                    .map_or(Value::Null, |threads| Value::Integer(threads.into())),
            ),
            ("start".to_owned(), Value::Bool(starts)),
            ("running".to_owned(), Value::Bool(running)),
            (
                "problem".to_owned(),
                problem.map_or(Value::Null, |code| Value::String(code.as_str().to_owned())),
            ),
            ("cores".to_owned(), number(miner::workers().get())),
            (
                "default_threads".to_owned(),
                number(miner::default_threads().get()),
            ),
            ("available".to_owned(), Value::Bool(available)),
            ("state".to_owned(), Value::String(state.label().to_owned())),
            ("blocked".to_owned(), Value::Bool(blocked)),
        ]
        .into(),
    ))
}

#[cfg(test)]
mod tests;
