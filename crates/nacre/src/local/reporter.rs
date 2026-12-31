//! `nacre reporter <install-key|check|status|stop|run> --state DIR`: the
//! independent safety reporter as a separate process of the node program
//! (contributor loop, independent reporting).
//!
//! The reporter keeps its own protected state directory, key and account,
//! never the node wallet. `run` opens the reporter's own data root as a
//! checked follower that checks every block itself, over its own
//! transport, and never the operator node's root. After each new checked
//! head it runs one cycle of `nacre_reporter`, which signs only through its
//! own restricted signer. What the cycle publishes is stored once in the
//! reporter's outbox and offered to peers as kind 74 class 0 pending items
//! by the follower's relay, on the same terms as every peer transaction.
//! No command accepts a trigger, proof, transaction or message to sign.

use std::{
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use nacre_codec::Hash;
use nacre_order::node::Select;
use nacre_reporter::{
    Error,
    cycle::Cycle,
    filing::Publish,
    runner::{self, Runner},
    spool::Spool,
};

use crate::failure::Failure;

use super::{admit::Admission, daemon::Node, manifest::schema::Code, relay};

const USAGE: &str = "Usage: nacre reporter (install-key | check | status | stop | run) --state DIR";
/// How often the worker looks for a new checked head.
const TICK: Duration = Duration::from_millis(250);
/// The node wallet file a data root holds once a wallet is created there.
const WALLET_FILE: &str = crate::wallet::public::WALLET_FILE;

/// The entry for `nacre reporter ...`, or `None` for other commands.
pub(crate) fn command(args: &[OsString], json: bool) -> Option<ExitCode> {
    if args.first().is_none_or(|word| word != "reporter") {
        return None;
    }
    let result = match &args[1..] {
        [name, flag, state] if flag == "--state" && is_value(state) => match name.to_str() {
            Some(name) if runner::COMMANDS.contains(&name) => execute(name, Path::new(state), json),
            _ => Err(Failure::Usage(
                "Only the reporter's own commands are accepted.",
            )),
        },
        _ => Err(Failure::Usage(USAGE)),
    };
    Some(result.unwrap_or_else(|failure| failure.report(json)))
}

fn is_value(value: &OsString) -> bool {
    !value.is_empty() && !value.as_encoded_bytes().starts_with(b"-")
}

fn execute(name: &str, state: &Path, json: bool) -> Result<ExitCode, Failure> {
    let text = match name {
        // Only the public account ID is shown, for the operator's grant.
        "install-key" => format!(
            "{}\n",
            nacre_reporter::hex(&runner::install_key(state).map_err(refusal)?)
        ),
        "check" => {
            let runner = Runner::open(state).map_err(refusal)?;
            check_own_root(runner.settings())?;
            "authority, key, journal, usage counters and data root are available\n".to_owned()
        }
        "status" => runner::status(state)
            .map_err(refusal)?
            .into_iter()
            .map(|row| row + "\n")
            .collect(),
        "stop" => {
            runner::stop(state).map_err(refusal)?;
            "stop requested\n".to_owned()
        }
        // The node reports its own startup and stop, as `node start` does.
        "run" => return run(state, json).map(|()| ExitCode::SUCCESS),
        _ => return Err(Failure::Usage(USAGE)),
    };
    Ok(crate::failure::success(&text, json))
}

/// Open the reporter, check that its data root is its own, then serve that
/// root as a checked follower with the reporter's cycle beside it.
fn run(state: &Path, json: bool) -> Result<(), Failure> {
    let runner = Runner::open(state).map_err(refusal)?;
    check_own_root(runner.settings())?;
    let outbox = runner.outbox().map_err(refusal)?;
    let data = runner.settings().data_root.clone();
    super::daemon::run_reporter(&data, Run { runner, outbox }, json)
}

/// The reporter's chain root is neither the operator node's data root nor
/// a root that holds a wallet.
fn check_own_root(settings: &nacre_reporter::settings::Settings) -> Result<(), Failure> {
    runner::check_separate_root(settings).map_err(refusal)?;
    if std::fs::symlink_metadata(settings.data_root.join(WALLET_FILE)).is_ok() {
        return Err(refusal(Error::Unauthorized(
            "the reporter's data root holds a node wallet",
        )));
    }
    Ok(())
}

fn refusal(error: Error) -> Failure {
    let code = match &error {
        Error::Storage(error) if error.kind() == io::ErrorKind::NotFound => Code::MissingData,
        Error::Storage(_) => Code::Unavailable,
        Error::Invalid(_) => Code::InvalidArgument,
        Error::Unauthorized(_) | Error::Refused(_) => Code::PermissionDenied,
        Error::Limit(_) => Code::LimitExceeded,
        Error::Stopped => Code::Busy,
        Error::Uncertain(_) => Code::Unverified,
        Error::Chain(_) => Code::Unavailable,
    };
    // Reporter errors name a reason and never carry key or proof material.
    Failure::StatusRead {
        code,
        message: "The reporter refused the command.",
        hint: error.to_string(),
    }
}

/// The opened reporter that `run` hands to its follower.
pub(super) struct Run {
    runner: Runner,
    outbox: Spool,
}

impl Run {
    #[cfg(all(test, unix))]
    pub(super) fn new(runner: Runner) -> Result<Self, Error> {
        let outbox = runner.outbox()?;
        Ok(Self { runner, outbox })
    }
}

/// Stores each published item once in the outbox and keeps what this
/// cycle published for the relay.
struct Outbox<'a> {
    spool: &'a mut Spool,
    items: Vec<Vec<u8>>,
}

impl Publish for Outbox<'_> {
    fn publish(&mut self, locator: Hash, item: &[u8]) -> nacre_reporter::Result<()> {
        // The spool checks the item against its locator first.
        self.spool.publish(locator, item)?;
        self.items.push(item.to_vec());
        Ok(())
    }
}

/// One pass on the node: a cycle on the checked head when it is new, or
/// when `force` asks for one. Afterwards the relay offers exactly what
/// the cycle published; a failed cycle offers nothing.
pub(super) fn pass(
    node: &Node,
    run: &mut Run,
    last: &mut Option<Hash>,
    force: bool,
) -> Option<Result<Cycle, Error>> {
    let pin = node.0.read(Select::Head).ok()?;
    let head = pin.at().block_id;
    if *last == Some(head) && !force {
        return None;
    }
    *last = Some(head);
    let mut outbox = Outbox {
        spool: &mut run.outbox,
        items: Vec::new(),
    };
    let result = run.runner.cycle(&pin, &mut outbox);
    let items = if result.is_ok() {
        outbox.items
    } else {
        Vec::new()
    };
    if relay::originate(&node.16, items).is_err() {
        return Some(Err(Error::Refused("only class 0 items are relayed")));
    }
    relay::refresh(node, &node.16, true);
    Some(result)
}

/// The reporter's owner beside the follower.
pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(admission: &Arc<Admission<Node>>, run: Run) -> Result<Self, Failure> {
        let stop = Arc::new(AtomicBool::new(false));
        let (admission, flag) = (Arc::clone(admission), Arc::clone(&stop));
        let thread = thread::Builder::new()
            .name("nacre-reporter".into())
            .spawn(move || work(&admission, run, &flag))
            .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub(super) fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.halt();
    }
}

/// One cycle per checked head until the node stops. Once the service stop
/// control is set, one last cycle reconciles every signed ID and refreshes
/// the status rows without any new reservation, signature or send, and
/// then the reporter's node stops. A restart resumes from the journal.
fn work(admission: &Admission<Node>, mut run: Run, stop: &AtomicBool) {
    let mut last = None;
    let mut reported: Option<String> = None;
    while !stop.load(Ordering::Acquire) {
        let stopped = run.runner.stopped();
        let Ok(outcome) = admission.update(|_, node| {
            let outcome = pass(node, &mut run, &mut last, stopped);
            if stopped {
                node.6.accept();
            }
            outcome
        }) else {
            // A closed admission means the node is stopping.
            return;
        };
        if let Some(Err(error)) = outcome {
            // Each new refusal is shown once; reasons carry no key or proof.
            let line = error.to_string();
            if reported.as_ref() != Some(&line) {
                let _ = writeln!(io::stderr().lock(), "reporter: {line}");
                reported = Some(line);
            }
        } else if outcome.is_some() {
            reported = None;
        }
        if stopped {
            return;
        }
        thread::sleep(TICK);
    }
}

#[cfg(all(test, unix))]
mod tests;
