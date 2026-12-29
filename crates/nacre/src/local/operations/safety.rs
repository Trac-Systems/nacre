use super::{Code, Registration, Start, Value};
use crate::local::{
    branch::{at_value, hash},
    daemon::{Node, object},
    human_tx::safety::{hash_value, number},
    obligations::{Progress, SafetySubmission},
};
use std::collections::BTreeSet;

use nacre_codec::Hash;
use nacre_ledger::{LedgerKey, Obligation, WalletKind};
use nacre_order::node::{ReadPin, Select};

pub(super) const OWNER: Registration = Registration::new("wallet/safety", status);

fn status(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    if node.5.reopen_required() {
        return Err(Code::Unverified);
    }
    let at = pin.at();
    let account = hash(&input, "account")?;
    let settled = pin.ledger();
    let ledger = settled.ledger();
    let body = ledger.account(account).map_err(|_| Code::Unverified)?;
    let immature = ledger
        .immature_credits(account)
        .map_err(|_| Code::Unverified)?
        .values()
        .try_fold(0u128, |sum, &amount| {
            sum.checked_add(amount).ok_or(Code::Unverified)
        })?;
    let mut settled = Vec::new();
    let (checked, history_checked, holdings) = match ledger.safety_terms() {
        Some(terms) => {
            let obligations = ledger
                .safety_obligations(account)
                .map_err(|_| Code::Unverified)?;
            let award = |commit: Hash, landing: u64| -> Result<Option<u128>, Code> {
                let (_, events) = pin.wallet_events(landing).map_err(|_| Code::MissingData)?;
                let funded_here = ledger
                    .clearing(commit)
                    .map_err(|_| Code::Unverified)?
                    .is_some_and(|clearing| clearing.funded == Some(landing));
                let mut lots = events.iter().filter(|event| {
                    event.kind == nacre_ledger::WalletKind::AuthorLot
                        && event.id == Some(commit)
                        && event.account == account
                });
                let first = lots.next();
                // Settlement posts the ordinary award before funding a repair.
                if funded_here && lots.next().is_none() {
                    return Ok(None);
                }
                Ok(first.map(|event| event.amount))
            };
            let mut rows = holdings(&obligations, account, terms, award)?;
            if rows.len() > 4096 {
                return Err(Code::LimitExceeded);
            }
            let history_checked = append_history(&pin, account, &mut rows)?;
            settled = obligations;
            (true, history_checked, rows)
        }
        None => (false, false, Vec::new()),
    };
    let close_blocked = ledger
        .roles(account)
        .map_err(|_| Code::Unverified)?
        .blocks_close()
        || body.as_ref().is_some_and(|body| {
            body.pending_recovery.is_some() || body.locked_deposit != body.auth_deposit
        });
    let mut obligations = Vec::new();
    for (entry, deadline) in node.5.safety_filings(&intent.principal, account) {
        let prepared = entry.enrollment.at;
        if prepared.height > at.height || (prepared.network, prepared.fork) != (at.network, at.fork)
        {
            continue;
        }
        if obligations.len() == 4096 {
            return Err(Code::LimitExceeded);
        }
        let canonical = pin
            .ancestor(prepared.height)
            .map_err(|_| Code::Unverified)?
            == prepared;
        let (commit_branch, commit) = submission(&pin, deadline.commitment)?;
        let scheduled = node
            .5
            .scheduled_opening(entry.enrollment.id)
            .filter(|opening| {
                deadline
                    .commitment
                    .is_some_and(|commit| commit.id == opening.parent)
            });
        let scheduled_attempt = scheduled.and_then(|opening| {
            use nacre_order::node::HistoryKind;
            let location = pin.history_matches(opening.id).iter().find(|row| {
                row.kind == HistoryKind::Tx && (opening.first..=opening.last).contains(&row.height)
            })?;
            let at = pin.ancestor(location.height.checked_sub(1)?).ok()?;
            Some(SafetySubmission { id: opening.id, at })
        });
        let (open_branch, open) = submission(&pin, deadline.opening.or(scheduled_attempt))?;
        let live = settled.iter().find_map(|obligation| match obligation {
            Obligation::Reservation { reservation, .. }
                if reservation.hidden == entry.enrollment.id =>
            {
                Some(reservation.posted)
            }
            _ => None,
        });
        let inclusion = live
            .or(commit.and_then(|(height, success)| success.then_some(height)))
            .or(entry
                .inclusion
                .filter(|point| {
                    point.height <= at.height && pin.ancestor(point.height).ok() == Some(*point)
                })
                .map(|point| point.height));
        let open_until =
            inclusion.and_then(|height| height.checked_add(nacre_ledger::evidence::OPEN_WINDOW));
        let expires =
            inclusion.and_then(|height| height.checked_add(nacre_ledger::evidence::EXPIRY_DELAY));
        let progress = if !canonical || !commit_branch || !open_branch {
            "branch-changed"
        } else if open.is_some_and(|(_, success)| success) {
            "settled"
        } else if open.is_some() || commit.is_some_and(|(_, success)| !success) {
            "reverted"
        } else if expires.is_some_and(|height| height <= at.height) {
            "expired"
        } else if deadline
            .opening
            .is_some_and(|attempt| attempt.at.height < at.height)
        {
            "opening-inclusion-unconfirmed"
        } else if inclusion.is_some() && scheduled.is_some_and(|opening| at.height < opening.last) {
            "opening-scheduled"
        } else if inclusion.is_some() {
            "included"
        } else if deadline
            .commitment
            .is_some_and(|attempt| attempt.at.height < at.height)
        {
            "inclusion-unconfirmed"
        } else {
            match entry.progress {
                Progress::Prepared => "prepared",
                Progress::TransmissionUncertain | Progress::Included => "transmission-uncertain",
                Progress::Cancelled => "cancelled",
                Progress::Reorganized => "reorganized",
                Progress::Settled => "settled",
            }
        };
        obligations.push(object([
            ("id", hash_value(entry.enrollment.id)),
            ("target", hash_value(deadline.target)),
            ("state", Value::String(progress.into())),
            ("review_cutoff", number(deadline.review_cutoff)),
            (
                "valid_until",
                deadline.valid_until.map_or(Value::Null, number),
            ),
            ("open_until", open_until.map_or(Value::Null, number)),
            ("expires", expires.map_or(Value::Null, number)),
        ]));
    }
    Ok(object([
        ("at", at_value(at)),
        ("account", hash_value(account)),
        (
            "spendable",
            number(body.as_ref().map_or(0, |body| body.balance)),
        ),
        (
            "locked_deposit",
            number(body.as_ref().map_or(0, |body| body.locked_deposit)),
        ),
        ("immature", number(immature)),
        ("checked_safety", Value::Bool(checked)),
        ("checked_history", Value::Bool(history_checked)),
        (
            "close_blocked",
            if close_blocked {
                Value::Bool(true)
            } else {
                Value::Null
            },
        ),
        ("obligations", Value::Array(obligations)),
        ("holdings", Value::Array(holdings)),
    ]))
}

/// Recover settled payments whose live leaves have already been removed.
/// The events come from the pinned ancestry and the current facts distinguish
/// pays to the same account from unrelated producer and reporter credits.
fn append_history(pin: &ReadPin<'_>, account: Hash, rows: &mut Vec<Value>) -> Result<bool, Code> {
    let mut ids: BTreeSet<_> = rows
        .iter()
        .filter_map(|row| row.get("id")?.as_str())
        .filter_map(|id| blake3::Hash::from_hex(id).ok().map(|hash| *hash.as_bytes()))
        .collect();
    let head = pin.at().height;
    let ledger = pin.ledger().ledger();
    let terms = ledger.safety_terms().ok_or(Code::Unverified)?;
    let mut checked = true;
    for height in (1..=head).rev() {
        let Ok((at, events)) = pin.wallet_events(height) else {
            checked = false;
            continue;
        };
        for (index, event) in events
            .iter()
            .enumerate()
            .filter(|(_, event)| event.account == account)
        {
            let Some(commit) = event.id else { continue };
            let row = match event.kind {
                WalletKind::AuthorLot => {
                    let accepted = ledger
                        .accepted_commit(commit)
                        .map_err(|_| Code::Unverified)?
                        .ok_or(Code::Unverified)?;
                    let is_repair = ledger
                        .clearing(commit)
                        .map_err(|_| Code::Unverified)?
                        .is_some_and(|clearing| clearing.funded == Some(height))
                        && !events[index + 1..].iter().any(|other| {
                            other.kind == WalletKind::AuthorLot && other.id == Some(commit)
                        });
                    let kind = u8::from(is_repair);
                    let id = LedgerKey::AuthorLot { commit, kind }.state_key();
                    if ids.contains(&id) {
                        continue;
                    }
                    let parts = terms
                        .parts(event.amount, height)
                        .map_err(|_| Code::Unverified)?;
                    let due = parts
                        .iter()
                        .rfind(|part| part.amount > 0)
                        .ok_or(Code::Unverified)?
                        .due;
                    if due > head {
                        checked = false;
                        continue;
                    }
                    Holding {
                        state: "paid",
                        author: Some(account),
                        landing: Some(accepted.height),
                        origin: Some(height),
                        paid: event.amount,
                        ..Holding::held(
                            if is_repair {
                                "repair-award"
                            } else {
                                "author-award"
                            },
                            id,
                            commit,
                            account,
                            event.amount,
                        )
                    }
                }
                WalletKind::PledgeReturn => Holding {
                    state: "returned",
                    author: Some(account),
                    deadline: Some(height),
                    paid: event.amount,
                    landing: ledger
                        .accepted_commit(commit)
                        .map_err(|_| Code::Unverified)?
                        .map(|edit| edit.height),
                    ..Holding::held(
                        "pledge",
                        LedgerKey::Pledge(commit).state_key(),
                        commit,
                        account,
                        event.amount,
                    )
                },
                WalletKind::Reporter => {
                    let Some(fact) = ledger.collection(commit).map_err(|_| Code::Unverified)?
                    else {
                        continue;
                    };
                    let direct = height == fact.filed
                        && fact.direct == event.amount
                        && !events[..index].iter().any(|earlier| {
                            earlier.kind == WalletKind::Reporter
                                && earlier.id == Some(commit)
                                && earlier.account == account
                                && earlier.amount == fact.direct
                        });
                    if fact.reporter != account
                        || (!direct && (fact.topup == 0 || event.amount != fact.topup))
                    {
                        continue;
                    }
                    let (source, id) = if direct {
                        ("finder-award", LedgerKey::Collection(commit).state_key())
                    } else {
                        ("finder-topup", fact.filing)
                    };
                    let due = event.unlock.ok_or(Code::Unverified)?;
                    Holding {
                        state: if due <= head { "paid" } else { "maturing" },
                        origin: Some(height),
                        paid: if due <= head { event.amount } else { 0 },
                        deadline: Some(due),
                        filing: Some(fact.filing),
                        landing: Some(fact.landing),
                        ..Holding::held(source, id, commit, account, event.amount)
                    }
                }
                WalletKind::PrincipalReturn | WalletKind::Forfeit => {
                    let reservation = match original_reservation(pin, commit, account) {
                        Ok(Some(reservation)) => reservation,
                        Ok(None) => continue,
                        Err(Code::MissingData) => {
                            checked = false;
                            continue;
                        }
                        Err(code) => return Err(code),
                    };
                    let returned = event.kind == WalletKind::PrincipalReturn;
                    let expires = reservation
                        .0
                        .checked_add(nacre_ledger::evidence::EXPIRY_DELAY)
                        .ok_or(Code::Unverified)?;
                    let reason = match (returned, height == expires) {
                        (true, true) => "expiry-refund",
                        (true, false) => "proven-finding",
                        (false, true) => "report-expired",
                        (false, false) => "wrong-report",
                    };
                    Holding {
                        state: if returned { "returned" } else { "burned" },
                        origin: Some(reservation.0),
                        paid: if returned { event.amount } else { 0 },
                        deadline: Some(height),
                        reason: Some(reason),
                        ..Holding::held(
                            "report-deposit",
                            commit,
                            reservation.1,
                            account,
                            event.amount,
                        )
                    }
                }
                _ => continue,
            };
            if ids.insert(row.id) {
                if rows.len() == 4096 {
                    return Ok(false);
                }
                rows.push(row.value());
            }
        }
        if at.height != height {
            return Err(Code::Unverified);
        }
    }
    Ok(checked)
}

fn original_reservation(
    pin: &ReadPin<'_>,
    id: Hash,
    account: Hash,
) -> Result<Option<(u64, Hash)>, Code> {
    use nacre_codec::Reader;
    use nacre_ledger::{AuthorityPolicy, Outcome, SignedTx, evidence::SafetyAction};
    use nacre_order::node::HistoryKind;
    for location in pin
        .history_matches(id)
        .iter()
        .filter(|row| row.kind == HistoryKind::Tx)
    {
        let tx = pin
            .history_transaction(location.height, location.index)
            .map_err(|_| Code::MissingData)?;
        if tx.receipt.outcome != Outcome::Success || tx.sender != account {
            continue;
        }
        let raw = tx.signed().map_err(|_| Code::MissingData)?;
        let policy = AuthorityPolicy::from_table(
            pin.transaction_parameters_at(location.height)
                .map_err(|_| Code::MissingData)?,
        )
        .map_err(|_| Code::Unverified)?;
        let mut reader = Reader::new(&raw);
        let signed = SignedTx::read(&mut reader, policy).map_err(|_| Code::Unverified)?;
        if reader.remaining() != 0 || signed.identity() != (id, account) {
            return Err(Code::Unverified);
        }
        if let Some(SafetyAction::Commit(commit)) = signed.safety_action() {
            return Ok(Some((location.height, commit.target.commit)));
        }
    }
    Ok(None)
}

/// A queued filing is bound to the reviewed parent and its immediate child.
fn submission(
    pin: &nacre_order::node::ReadPin<'_>,
    attempt: Option<SafetySubmission>,
) -> Result<(bool, Option<(u64, bool)>), Code> {
    use nacre_order::node::HistoryKind;
    let Some(attempt) = attempt.filter(|attempt| attempt.at.height <= pin.at().height) else {
        return Ok((true, None));
    };
    if pin
        .ancestor(attempt.at.height)
        .map_err(|_| Code::Unverified)?
        != attempt.at
    {
        return Ok((false, None));
    }
    let Some(location) = pin.history_matches(attempt.id).iter().find(|row| {
        row.kind == HistoryKind::Tx && attempt.at.height.checked_add(1) == Some(row.height)
    }) else {
        return Ok((true, None));
    };
    let receipt = pin
        .history_transaction(location.height, location.index)
        .map_err(|_| Code::Unverified)?
        .receipt;
    if receipt.tx_id != attempt.id {
        return Err(Code::Unverified);
    }
    Ok((
        true,
        Some((
            location.height,
            receipt.outcome == nacre_ledger::Outcome::Success,
        )),
    ))
}

struct Holding {
    source: &'static str,
    state: &'static str,
    id: Hash,
    commit: Hash,
    author: Option<Hash>,
    payee: Hash,
    landing: Option<u64>,
    origin: Option<u64>,
    amount: u128,
    paid: u128,
    unpaid: u128,
    canceled: u128,
    next: Option<(u64, u128)>,
    deadline: Option<u64>,
    expiry: Option<(u64, nacre_ledger::Expiry)>,
    reason: Option<&'static str>,
    filing: Option<Hash>,
}

impl Holding {
    fn held(source: &'static str, id: Hash, commit: Hash, payee: Hash, amount: u128) -> Self {
        Self {
            source,
            state: "held",
            id,
            commit,
            author: None,
            payee,
            landing: None,
            origin: None,
            amount,
            paid: 0,
            unpaid: 0,
            canceled: 0,
            next: None,
            deadline: None,
            expiry: None,
            reason: None,
            filing: None,
        }
    }

    fn value(self) -> Value {
        let optional = |value: Option<u64>| value.map_or(Value::Null, number);
        let mut row = object([
            ("source", Value::String(self.source.into())),
            ("state", Value::String(self.state.into())),
            ("id", hash_value(self.id)),
            ("commit", hash_value(self.commit)),
            ("author", self.author.map_or(Value::Null, hash_value)),
            ("payee", hash_value(self.payee)),
            ("landing", optional(self.landing)),
            ("origin", optional(self.origin)),
            ("amount", number(self.amount)),
            ("paid", number(self.paid)),
            ("unpaid", number(self.unpaid)),
            ("canceled", number(self.canceled)),
            ("next_due", optional(self.next.map(|(due, _)| due))),
            (
                "next_amount",
                self.next.map_or(Value::Null, |(_, amount)| number(amount)),
            ),
            ("deadline", optional(self.deadline)),
            (
                "reason",
                self.reason
                    .map_or(Value::Null, |reason| Value::String(reason.into())),
            ),
            ("filing", self.filing.map_or(Value::Null, hash_value)),
        ]);
        if let (Some((expires, disposition)), Value::Object(fields)) = (self.expiry, &mut row) {
            fields.insert("expires".into(), number(expires));
            let disposition = match disposition {
                nacre_ledger::Expiry::Refund => "refund",
                nacre_ledger::Expiry::Burn => "burn",
            };
            fields.insert(
                "expiry_disposition".into(),
                Value::String(disposition.into()),
            );
        }
        row
    }
}

/// The settled holdings of `account` (16 Edit, claim and wallet review):
/// per signed commit and lot kind the award, paid parts, remaining revocable
/// balance and next due date; pledges and their return; reporter principals
/// with their opening deadline; queued fund orders; seizures and direct
/// finder awards. Amounts of a promise are listed, never added to money.
fn holdings(
    obligations: &[Obligation],
    account: Hash,
    terms: &nacre_ledger::SafetyTerms,
    award: impl Fn(Hash, u64) -> Result<Option<u128>, Code>,
) -> Result<Vec<Value>, Code> {
    let key = |key: LedgerKey| key.state_key();
    let mut rows = Vec::new();
    for obligation in obligations {
        let row = match *obligation {
            Obligation::Lot {
                commit,
                lot,
                kind,
                parts,
                paid,
            } => Holding {
                source: if kind == 0 {
                    "author-award"
                } else {
                    "repair-award"
                },
                state: if paid == 0 { "review" } else { "vesting" },
                author: Some(lot.author),
                landing: Some(lot.landing),
                origin: Some(lot.origin),
                paid,
                unpaid: lot.unpaid,
                next: parts
                    .get(usize::from(lot.next))
                    .map(|part| (part.due, part.amount)),
                ..Holding::held(
                    "",
                    key(LedgerKey::AuthorLot { commit, kind }),
                    commit,
                    lot.author,
                    lot.amount,
                )
            },
            Obligation::Pledge {
                commit,
                pledge,
                returns,
            } => Holding {
                author: Some(pledge.author),
                landing: Some(pledge.landing),
                deadline: Some(returns),
                ..Holding::held(
                    "pledge",
                    key(LedgerKey::Pledge(commit)),
                    commit,
                    pledge.author,
                    pledge.principal,
                )
            },
            Obligation::Reservation {
                id,
                reservation,
                open_until,
                expires,
                disposition,
            } => Holding {
                landing: Some(reservation.target.height),
                deadline: Some(open_until),
                expiry: Some((expires, disposition)),
                origin: Some(reservation.posted),
                ..Holding::held(
                    "report-deposit",
                    id,
                    reservation.target.commit,
                    reservation.reporter,
                    reservation.principal,
                )
            },
            Obligation::Order {
                sequence, order, ..
            } => Holding {
                state: if order.canceled { "canceled" } else { "queued" },
                ..Holding::held(
                    if order.kind == 0 {
                        "finder-order"
                    } else {
                        "repair-order"
                    },
                    key(LedgerKey::Order { sequence }),
                    order.commit,
                    order.recipient,
                    order.amount,
                )
            },
            Obligation::Found { .. } => continue,
            Obligation::Seized { commit, fact } => {
                let review_end = terms
                    .review_end(fact.landing)
                    .map_err(|_| Code::Unverified)?;
                let pledge = if fact.filed < review_end {
                    terms.author_pledge
                } else {
                    0
                };
                let canceled = fact.seized.checked_sub(pledge).ok_or(Code::Unverified)?;
                if pledge > 0 {
                    rows.push(
                        Holding {
                            state: "taken",
                            author: Some(account),
                            landing: Some(fact.landing),
                            reason: Some("proven-finding"),
                            filing: Some(fact.filing),
                            ..Holding::held(
                                "pledge",
                                key(LedgerKey::Pledge(commit)),
                                commit,
                                account,
                                pledge,
                            )
                        }
                        .value(),
                    );
                }
                let mut lots = Vec::new();
                let original = match award(commit, fact.landing) {
                    Ok(award) => award,
                    Err(Code::MissingData) => None,
                    Err(code) => return Err(code),
                };
                if let Some(amount) = original {
                    lots.push((0, fact.landing, amount));
                }
                if let Some(origin) = obligations.iter().find_map(|obligation| match obligation {
                    Obligation::Repair {
                        commit: id,
                        clearing,
                    } if *id == commit => clearing.funded,
                    _ => None,
                }) {
                    lots.push((1, origin, terms.repair_payment));
                }
                let mut attributed = 0u128;
                for (kind, origin, amount) in lots {
                    let parts = terms.parts(amount, origin).map_err(|_| Code::Unverified)?;
                    let paid = parts
                        .iter()
                        .filter(|part| part.due <= fact.filed)
                        .map(|part| part.amount)
                        .sum::<u128>();
                    let canceled = amount - paid;
                    attributed = attributed.checked_add(canceled).ok_or(Code::Unverified)?;
                    rows.push(
                        Holding {
                            state: if canceled > 0 { "canceled" } else { "paid" },
                            author: Some(account),
                            landing: Some(fact.landing),
                            origin: Some(origin),
                            paid,
                            canceled,
                            reason: (canceled > 0).then_some("proven-finding"),
                            filing: Some(fact.filing),
                            ..Holding::held(
                                if kind == 0 {
                                    "author-award"
                                } else {
                                    "repair-award"
                                },
                                key(LedgerKey::AuthorLot { commit, kind }),
                                commit,
                                account,
                                amount,
                            )
                        }
                        .value(),
                    );
                }
                let unresolved = canceled.checked_sub(attributed).ok_or(Code::Unverified)?;
                if unresolved == 0 {
                    continue;
                }
                Holding {
                    state: "canceled",
                    author: Some(account),
                    landing: Some(fact.landing),
                    canceled: unresolved,
                    reason: Some("award-history-unavailable"),
                    filing: Some(fact.filing),
                    ..Holding::held(
                        "seizure",
                        key(LedgerKey::Collection(commit)),
                        commit,
                        account,
                        unresolved,
                    )
                }
            }
            Obligation::Repair { commit, clearing } => {
                let canceled = clearing.funded.is_none()
                    && obligations.iter().any(|obligation| matches!(obligation, Obligation::Seized { commit: seized, .. } if *seized == commit));
                let listed = obligations.iter().any(|obligation| matches!(obligation, Obligation::Order { order, .. } if order.kind == 1 && order.commit == commit));
                if !canceled || listed {
                    continue;
                }
                Holding {
                    state: "canceled",
                    author: Some(account),
                    landing: Some(clearing.landing),
                    canceled: terms.repair_payment,
                    reason: Some("proven-finding"),
                    ..Holding::held(
                        "repair-order",
                        key(LedgerKey::Clearing(commit)),
                        commit,
                        account,
                        terms.repair_payment,
                    )
                }
            }
        };
        rows.push(row.value());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use nacre_ledger::{
        AuthorLot, CollectionFact, Expiry, Order, Pledge, Reservation, SafetyTarget, SafetyTerms,
    };

    use super::*;

    const ME: Hash = [0x22; 32];
    const TERMS: SafetyTerms = SafetyTerms::FOUNDING;

    fn text(value: &Value, field: &str) -> String {
        match value {
            Value::Object(fields) => match &fields[field] {
                Value::String(text) => text.clone(),
                Value::Null => "null".into(),
                other => format!("{other:?}"),
            },
            _ => panic!("object"),
        }
    }

    #[test]
    fn live_pledge_blocks_close_without_any_local_filing_or_award() {
        let mut ledger = nacre_ledger::Ledger::new();
        ledger.bind_safety(Some(TERMS)).unwrap();
        let commit = [7; 32];
        ledger
            .insert(
                LedgerKey::Account(ME),
                nacre_ledger::LedgerLeaf::Account(Box::new(nacre_ledger::Account::with_balance(
                    TERMS.author_pledge,
                ))),
            )
            .unwrap();
        ledger
            .enroll_pledge(commit, ME, 200, TERMS.author_pledge)
            .unwrap();
        let roles = ledger.roles(ME).unwrap();
        assert_eq!(
            (
                roles.lots,
                roles.pledges,
                roles.reservations,
                roles.orders,
                roles.credits
            ),
            (0, 1, 0, 0, 0)
        );
        assert!(roles.blocks_close());
        let rows = holdings(
            &ledger.safety_obligations(ME).unwrap(),
            ME,
            &TERMS,
            |_, _| unreachable!(),
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(text(&rows[0], "source"), "pledge");
        assert_eq!(text(&rows[0], "deadline"), "201");
    }

    #[test]
    fn collection_attributes_cancellation_to_each_funded_lot() {
        let commit = [7; 32];
        let landing = 200;
        let funding = 210;
        let fact = CollectionFact {
            landing,
            block: [2; 32],
            filing: [3; 32],
            filed: 2_220,
            reporter: [4; 32],
            seized: 250_290 + TERMS.repair_payment,
            direct: 0,
            burn: 0,
            topup: 0,
        };
        let repair = nacre_ledger::Clearing {
            episode: 0,
            landing,
            before: [0; 32],
            after: [1; 32],
            count: 1,
            quality: 0,
            author: ME,
            funded: Some(funding),
        };
        let rows = holdings(
            &[
                Obligation::Seized { commit, fact },
                Obligation::Repair {
                    commit,
                    clearing: repair,
                },
            ],
            ME,
            &TERMS,
            |_, _| Ok(Some(333_719)),
        )
        .unwrap();
        let ordinary = rows
            .iter()
            .find(|row| text(row, "source") == "author-award")
            .unwrap();
        assert_eq!(text(ordinary, "paid"), "83429");
        assert_eq!(text(ordinary, "canceled"), "250290");
        let repair = rows
            .iter()
            .find(|row| text(row, "source") == "repair-award")
            .unwrap();
        assert_eq!(text(repair, "origin"), funding.to_string());
        assert_eq!(text(repair, "paid"), "0");
        assert_eq!(text(repair, "canceled"), TERMS.repair_payment.to_string());
    }

    /// Each settled holding renders in the closed result shape with its
    /// source, state, amounts and dates; a seizure inside the review also
    /// reports the taken pledge, and the canceled part uses the original award.
    #[test]
    fn settled_holdings_render_per_commit_and_kind() {
        let lot = AuthorLot {
            author: ME,
            landing: 200,
            origin: 200,
            amount: 1_000_000,
            unpaid: 750_000,
            next: 1,
        };
        let parts = TERMS.parts(lot.amount, lot.origin).unwrap();
        let target = SafetyTarget {
            network: 1,
            fork: 0,
            genesis: [0; 32],
            height: 300,
            block: [1; 32],
            position: 0,
            commit: [0x33; 32],
            rules: [0; 32],
            draw: [0; 32],
            before: [0; 32],
            after: [0; 32],
        };
        let fact = CollectionFact {
            landing: 400,
            block: [2; 32],
            filing: [0xf1; 32],
            filed: 410,
            reporter: [0x66; 32],
            seized: 900_000 + TERMS.author_pledge,
            direct: 225_000,
            burn: 675_000 + TERMS.author_pledge,
            topup: 775_000,
        };
        let obligations = [
            Obligation::Lot {
                commit: [0x11; 32],
                lot,
                kind: 0,
                parts,
                paid: 250_000,
            },
            Obligation::Pledge {
                commit: [0x12; 32],
                pledge: Pledge {
                    author: ME,
                    landing: 500,
                    principal: TERMS.author_pledge,
                    landed: true,
                },
                returns: 2_517,
            },
            Obligation::Reservation {
                id: [0xa1; 32],
                reservation: Reservation {
                    reporter: ME,
                    target,
                    hidden: [9; 32],
                    posted: 600,
                    principal: TERMS.reporter_principal,
                },
                open_until: 632,
                expires: 633,
                disposition: Expiry::Burn,
            },
            Obligation::Order {
                sequence: 3,
                order: Order {
                    kind: 0,
                    commit: [0x33; 32],
                    recipient: ME,
                    amount: 775_000,
                    canceled: false,
                },
                ahead: 1,
            },
            Obligation::Seized {
                commit: [0x44; 32],
                fact,
            },
        ];
        let rows = holdings(&obligations, ME, &TERMS, |commit, landing| {
            assert_eq!((commit, landing), ([0x44; 32], 400));
            Ok(Some(900_000))
        })
        .unwrap();
        for row in &rows {
            crate::local::codec::encode_document(row, "SafetyHolding").unwrap();
        }
        let summary: Vec<_> = rows
            .iter()
            .map(|row| {
                [
                    "source", "state", "amount", "paid", "unpaid", "canceled", "next_due",
                    "deadline",
                ]
                .map(|field| text(row, field))
                .join(" ")
            })
            .collect();
        assert_eq!(
            summary,
            [
                format!(
                    "author-award vesting 1000000 250000 750000 0 {} null",
                    parts[1].due
                ),
                "pledge held 4000000 0 0 0 null 2517".into(),
                "report-deposit held 1000000 0 0 0 null 632".into(),
                "finder-order queued 775000 0 0 0 null null".into(),
                "pledge taken 4000000 0 0 0 null null".into(),
                "author-award canceled 900000 0 0 900000 null null".into(),
            ]
        );
    }
}
