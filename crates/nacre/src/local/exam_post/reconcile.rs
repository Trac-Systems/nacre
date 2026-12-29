use nacre_codec::Hash;
use nacre_ledger::{AuthorityPolicy, ExamSeal, Outcome, PostVerdict, UnsignedTx, WalletKind};
use nacre_order::node::{At, HistoryKind, ReadPin, Select};

use crate::{
    local::{
        branch::{at_value, read_code},
        daemon::Node,
        human_tx::signed_tx,
        obligations::{Assignment, HistoryEntry, Obligations, Progress},
        registry::Start,
    },
    status::Objects,
};

use super::{Code, Coordinator, Value, hash, hex, object};

pub(in crate::local) fn status(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let id = hash(&input, "id")?;
    let (_, history, expires) = node
        .5
        .exam_filings()
        .find(|(principal, row, _)| *principal == intent.principal && row.enrollment.id == id)
        .ok_or(Code::NotFound)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let facts = inspect(&node.0, &pin, history, expires)?;
    Ok(facts.value(pin.at(), id))
}

pub(in crate::local) fn posts(call: Start<'_>) -> Result<Value, Code> {
    use crate::local::codec::OperationCodec;

    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let rows: Vec<_> = node
        .5
        .exam_filings()
        .filter_map(|(principal, row, expires)| {
            (principal == read.principal).then_some((row, expires))
        })
        .collect();
    let mut digest = blake3::Hasher::new();
    for row in &rows {
        serde_json::to_writer(&mut digest, row).map_err(|_| Code::Internal)?;
    }
    let pin = node
        .0
        .read_on(read.branch, Select::At(read.at))
        .map_err(|error| read.execution_error(&error))?;
    node.1
        .page_slice(
            &read.principal,
            &OperationCodec::new("exam/posts")?,
            &input,
            (read.branch, read.at),
            (&rows, digest.finalize()),
            |&(row, expires)| {
                let facts = inspect(&node.0, &pin, row, expires)?;
                Ok(facts.value(pin.at(), row.enrollment.id))
            },
        )
        .map(super::super::page::Page::into_value)
}

pub(in crate::local) fn reconcile(
    node: &Coordinator<Objects>,
    store: &mut Obligations,
) -> Result<(), Code> {
    if node.conflict().is_some()
        || !store
            .exam_filings()
            .any(|(_, row, _)| row.progress != Progress::Settled)
    {
        return Ok(());
    }
    let pin = node.read(Select::Head).map_err(|error| read_code(&error))?;
    let updates: Vec<_> = store
        .exam_filings()
        .filter(|(_, row, _)| row.progress != Progress::Settled)
        .map(|(principal, row, expires)| {
            let facts = inspect(node, &pin, row, expires)?;
            Ok((principal.to_owned(), facts.history))
        })
        .collect::<Result<_, Code>>()?;
    for (principal, history) in updates {
        store.update_exam(&principal, history)?;
    }
    Ok(())
}

struct Facts {
    history: HistoryEntry,
    state: &'static str,
    seal_attempts: Option<u64>,
    opening: Option<At>,
    deadline: Option<u64>,
    unlock: Option<u64>,
    deposit: Option<u128>,
}

impl Facts {
    fn value(self, at: At, id: Hash) -> Value {
        let point = |at: Option<At>| at.map_or(Value::Null, at_value);
        let height = |n: Option<u64>| n.map_or(Value::Null, |n| Value::String(n.to_string()));
        let trial = self.history.assignment.map(|a| a.deadline.heights);
        object([
            ("at", at_value(at)),
            ("id", Value::String(hex(id))),
            ("state", Value::String(self.state.into())),
            ("seal", point(self.history.inclusion)),
            ("seal_attempts", height(self.seal_attempts)),
            ("assigned", height(trial.map(|h| h.a))),
            ("first_open", height(trial.map(|h| h.c + 1))),
            ("last_open", height(trial.map(|h| h.s - 1))),
            ("opening", point(self.opening)),
            ("forfeit", height(self.deadline)),
            ("return", height(self.unlock)),
            (
                "deposit",
                self.deposit
                    .map_or(Value::Null, |n| Value::String(n.to_string())),
            ),
        ])
    }

    fn settle(&mut self, pin: &ReadPin<'_>, height: u64) -> Result<(), Code> {
        let at = pin.ancestor(height).map_err(|error| read_code(&error))?;
        self.history.settlement = Some(at);
        if height <= pin.finalized().map_err(|error| read_code(&error))?.height {
            self.history.progress = Progress::Settled;
        }
        Ok(())
    }
}

fn inspect(
    node: &Coordinator<Objects>,
    pin: &ReadPin<'_>,
    history: &HistoryEntry,
    expires: u64,
) -> Result<Facts, Code> {
    let id = history.enrollment.id;
    let mut facts = Facts {
        history: HistoryEntry {
            assignment: None,
            inclusion: None,
            settlement: None,
            ..history.clone()
        },
        state: "signed",
        seal_attempts: None,
        opening: None,
        deadline: None,
        unlock: None,
        deposit: None,
    };
    let head = pin.at().height;
    let Some(location) = pin
        .history_matches(id)
        .iter()
        .find(|row| row.kind == HistoryKind::Tx)
    else {
        let final_height = pin.finalized().map_err(|error| read_code(&error))?.height;
        let expected = history
            .enrollment
            .at
            .height
            .checked_add(1)
            .ok_or(Code::Expired)?;
        let expiry = if history.progress == Progress::Prepared {
            expires
        } else {
            expires.min(expected)
        };
        if head >= expiry {
            facts.state = "seal-expired";
            if final_height >= expiry {
                facts.settle(pin, expiry)?;
            }
        } else if pin.ancestor(history.enrollment.at.height).ok() != Some(history.enrollment.at) {
            facts.state = "reorganized";
            facts.history.progress = Progress::Reorganized;
        } else if history.progress != Progress::Prepared {
            facts.state = "seal-queued";
        }
        return Ok(facts);
    };

    let origin = at_height(node, pin, location.height)?;
    let policy = AuthorityPolicy::from_table(
        origin
            .transaction_parameters()
            .map_err(|error| read_code(&error))?,
    )
    .map_err(|_| Code::Unverified)?;
    let tx = pin
        .history_transaction(location.height, location.index)
        .map_err(|error| read_code(&error))?;
    let wire = tx.signed().map_err(|error| read_code(&error))?;
    let seal = UnsignedTx::read(signed_tx(&wire, policy)?.core, policy)
        .map_err(|_| Code::Unverified)?
        .exam_seal()
        .ok_or(Code::Unverified)?;
    facts.history.inclusion = Some(tx.at);
    facts.deposit = Some(seal.deposit);
    facts.seal_attempts = Some(attempt_count(&origin, policy, 56)?);
    if tx.receipt.outcome != Outcome::Success {
        facts.state = "seal-reverted";
        facts.settle(pin, tx.at.height)?;
        return Ok(facts);
    }
    require_event(
        pin,
        tx.at.height,
        id,
        tx.sender,
        seal,
        WalletKind::PendingSeal,
        None,
    )?;

    let number = |file, name| {
        origin
            .parameters()
            .value(file, name)
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(Code::Unverified)
    };
    let burn = tx
        .at
        .height
        .checked_add(number(6, "TrialBlocks")?)
        .ok_or(Code::Unverified)?;
    let unlock = burn
        .checked_add(number(7, "Maturity")?)
        .ok_or(Code::Unverified)?;
    let start = tx.at.height.checked_add(1).ok_or(Code::Unverified)?;
    facts.deadline = Some(burn);
    facts.unlock = Some(unlock);
    facts.state = "sealed";
    facts.history.progress = Progress::Included;
    if start <= head {
        match pin.training_trial(start) {
            Ok(trial) => {
                let at = pin.ancestor(start).map_err(|error| read_code(&error))?;
                facts.history.assignment = Some(Assignment {
                    at,
                    deadline: trial,
                });
                facts.state = "assigned";
                for height in trial.heights.c + 1..trial.heights.s.min(head.saturating_add(1)) {
                    let opening = at_height(node, pin, height)?;
                    if let Some((at, outcome)) = opening_at(&opening, id, tx.sender)? {
                        facts.opening = Some(at);
                        match outcome {
                            Outcome::Opened(PostVerdict::Agreement) => {
                                require_event(
                                    pin,
                                    height,
                                    id,
                                    tx.sender,
                                    seal,
                                    WalletKind::ExamReturn,
                                    Some(unlock),
                                )?;
                                if head >= unlock {
                                    facts.state = "returned";
                                    facts.settle(pin, unlock)?;
                                } else {
                                    facts.state = "return-scheduled";
                                }
                                return Ok(facts);
                            }
                            Outcome::Opened(PostVerdict::Mismatch) => {
                                facts.state = "mismatch-burn";
                                facts.unlock = None;
                                facts.settle(pin, height)?;
                                return Ok(facts);
                            }
                            Outcome::Reverted(_) | Outcome::Exhausted(_) => {
                                facts.state = "opening-reverted"
                            }
                            Outcome::Success => return Err(Code::Unverified),
                        }
                    }
                }
            }
            Err(nacre_order::node::Failure::NotFound) => {}
            Err(error) => return Err(read_code(&error)),
        }
    }
    if head >= burn {
        if at_height(node, pin, burn)?
            .ledger()
            .ledger()
            .seal(&id)
            .is_some()
        {
            return Err(Code::Unverified);
        }
        facts.state = "forfeited";
        facts.unlock = None;
        facts.settle(pin, burn)?;
    }
    Ok(facts)
}

fn at_height<'a>(
    node: &'a Coordinator<Objects>,
    pin: &ReadPin<'_>,
    height: u64,
) -> Result<ReadPin<'a>, Code> {
    node.read_on(pin.snapshot(), Select::Height(height))
        .map_err(|error| read_code(&error))
}

fn attempt_count(pin: &ReadPin<'_>, policy: AuthorityPolicy, tag: u8) -> Result<u64, Code> {
    let mut count = 0;
    for index in 0..pin.receipts().len() {
        let tx = pin
            .history_transaction(pin.at().height, index)
            .map_err(|error| read_code(&error))?;
        let wire = tx.signed().map_err(|error| read_code(&error))?;
        count += u64::from(signed_tx(&wire, policy)?.tags() == [tag]);
    }
    Ok(count)
}

fn opening_at(pin: &ReadPin<'_>, seal: Hash, sender: Hash) -> Result<Option<(At, Outcome)>, Code> {
    let policy = AuthorityPolicy::from_table(
        pin.transaction_parameters()
            .map_err(|error| read_code(&error))?,
    )
    .map_err(|_| Code::Unverified)?;
    let mut failed = None;
    for index in 0..pin.receipts().len() {
        let tx = pin
            .history_transaction(pin.at().height, index)
            .map_err(|error| read_code(&error))?;
        if tx.sender != sender {
            continue;
        }
        let wire = tx.signed().map_err(|error| read_code(&error))?;
        let signed = signed_tx(&wire, policy)?;
        if signed.tags() != [57] {
            continue;
        }
        let unsigned = UnsignedTx::read(signed.core, policy).map_err(|_| Code::Unverified)?;
        if unsigned.exam_open().is_some_and(|open| open.seal == seal) {
            let result = Some((tx.at, tx.receipt.outcome));
            if matches!(tx.receipt.outcome, Outcome::Opened(_)) {
                return Ok(result);
            }
            failed = result;
        }
    }
    Ok(failed)
}

fn require_event(
    pin: &ReadPin<'_>,
    height: u64,
    id: Hash,
    account: Hash,
    seal: ExamSeal,
    kind: WalletKind,
    unlock: Option<u64>,
) -> Result<(), Code> {
    let (_, events) = pin
        .wallet_events(height)
        .map_err(|error| read_code(&error))?;
    if events
        .iter()
        .filter(|event| {
            event.kind == kind
                && event.id == Some(id)
                && event.account == account
                && event.amount == seal.deposit
                && event.unlock == unlock
        })
        .count()
        != 1
    {
        return Err(Code::Unverified);
    }
    Ok(())
}
