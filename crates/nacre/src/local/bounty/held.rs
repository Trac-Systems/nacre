//! Bounty filings the node signs with an approved session key.
//!
//! Open, reveal and settle are S rows (13 §2.1) and session bits 22–24
//! (08 §4). Without a caller's sender proof the node builds the exact Tx in
//! 08 order with `Signer::Session` and signs it with the node-held key of the
//! principal's own approval, as `wallet/actions` does. Every check the
//! installed grant makes at execution runs first, so a key outside its grant
//! never signs. Admission then simulates the filing with the signed bytes.

use nacre_codec::{Hash, HashContext, h};
use nacre_ledger::{AuthorityPolicy, BountyRecord, Ledger, Signer, UnsignedTx};
use nacre_order::node::ReadPin;

use super::{Filing, check_balance, funding, preview, reserve};
use crate::local::{
    admit::{Authorized, Check, SessionMode},
    daemon::Node,
    fees::quote_error,
    head::Intent,
    human_tx::{Submission, check_queue_room, op41, queued_copy, training_policy::TrainingPolicy},
    journal::Debit,
    manifest::schema::Code,
    spend::Session,
    units::{BaseAmount, WorkHeight},
};

const NACRE: Hash = [0; 32];

pub(super) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
    principal: &str,
    pin: &ReadPin<'_>,
    fields: &Submission,
    tag: u8,
    mode: SessionMode,
) -> Result<Authorized<Intent, Session>, Code> {
    node.check_writable()?;
    let budget = check.budget.ok_or(Code::InvalidArgument)?;
    let session = Session {
        account: budget.account,
        key_id: budget.key_id,
    };
    // The sender proof is the sender's own: a principal signs only for the
    // account and key its own approval names. No other principal's approval
    // or key is consulted.
    if fields.account != session.account {
        return Err(Code::PermissionDenied);
    }
    let limits = node.20.limits(principal, check.net, session)?;
    let head = WorkHeight::new(pin.at().height);
    if limits.expiry.is_some_and(|expiry| !expiry.permits(head)) || !budget.expiry.permits(head) {
        return Err(Code::Expired);
    }
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(quote_error)?;
    let core = fields.core(
        check.net,
        Signer::Session {
            key_id: session.key_id,
        },
        None,
        policy,
    )?;
    let tx = UnsignedTx::read(&core, policy).map_err(quote_error)?;
    if tx.tags() != [tag] {
        return Err(Code::InvalidArgument);
    }
    let spend = funding(tag, &fields.action, policy)?;
    let reserve = reserve(pin, &tx, fields)?;
    let gross = spend.checked_add(reserve).ok_or(Code::LimitExceeded)?;
    let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    covered(
        &opening,
        height,
        &tx,
        session.key_id,
        tag,
        &fields.action,
        gross,
    )?;
    check_balance(&opening, session.account, gross)?;
    let id = h(HashContext::Tx, &core);
    let mut debit = Debit::default();
    debit.fees = BaseAmount::new(reserve);
    debit.spend = BaseAmount::new(spend);
    if matches!(mode, SessionMode::Preview) {
        return Ok(Authorized {
            intent: Intent::UnsignedSession(core.into_boxed_slice()),
            authority: session,
            limits,
            debit,
        });
    }
    let saved = match check.pinned {
        Some(Intent::Bounty(saved)) => Some(saved),
        Some(_) => return Err(Code::Internal),
        None => None,
    };
    let signs = |bytes: &[u8]| bytes.get(2..2 + core.len()) == Some(&core[..]);
    let bytes = match saved {
        // A live recheck keeps the admitted signature over the same core.
        Some(saved) if signs(&saved.bytes) => saved.bytes.clone(),
        Some(_) => return Err(Code::StaleReference),
        // One signed form per Tx ID: a repeated request reuses it. A new
        // one needs room in the queue before the node signs.
        None => match queued_copy(&node.2, id)? {
            Some(queued) if signs(&queued) => queued,
            _ => {
                check_queue_room(&node.2, id)?;
                let proof = op41::sign_core(node, pin, check.net, session, &core, policy)?;
                fields.signed(&core, &proof, policy)?
            }
        },
    };
    let plan = Filing {
        at: pin.at(),
        id,
        bytes,
        grant: limits.grant,
        ceiling: None,
        debit: debit.clone(),
    };
    if !saved.is_some_and(|saved| **saved == plan) {
        let payout = TrainingPolicy::payout(&node.13).unwrap_or(session.account);
        preview(node, pin, payout, id, &plan.bytes)?;
    }
    Ok(Authorized {
        intent: Intent::Bounty(Box::new(plan)),
        authority: session,
        limits,
        debit,
    })
}

/// The installed 08 §4 grant at the next height covers this exact filing:
/// a current-epoch entry for the key, unexpired, on its recorded lane at the
/// lane's next nonce, with the action's permission bit and recipient scope,
/// and room in its NACRE ring for the funding and any self-paid fee reserve.
fn covered(
    opening: &Ledger,
    height: u64,
    tx: &UnsignedTx<'_>,
    key_id: u32,
    tag: u8,
    action: &[u8],
    gross: u128,
) -> Result<(), Code> {
    let sender = &tx.sender().participant;
    let body = opening
        .account(sender.account)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    let entry = opening
        .session(sender.account, key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    if body.auth.is_none()
        || key_id >= body.session_key_next_id
        || entry.epoch != body.auth_epoch
        || height >= entry.grant.expiry_height
    {
        return Err(Code::Expired);
    }
    if sender.lane != entry.grant.lane {
        return Err(Code::PermissionDenied);
    }
    if body.lanes.get(usize::from(sender.lane)) != Some(&sender.nonce) {
        return Err(Code::StaleReference);
    }
    if !entry.grant.permits(tag) {
        return Err(Code::PermissionDenied);
    }
    let recipients = match tag {
        23 | 24 => {
            let id = action
                .get(1..33)
                .and_then(|id| Hash::try_from(id).ok())
                .ok_or(Code::InvalidArgument)?;
            let record = opening
                .bounty(id)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::NotFound)?;
            if tag == 24 {
                payees(&record)
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    };
    // Unrestricted recipients for an opening and every potential payee of a
    // settlement.
    entry
        .grant
        .check_recipients(sender.account, tag, &recipients)
        .map_err(|_| Code::PermissionDenied)?;
    if gross
        > entry
            .remaining(height, NACRE)
            .map_err(|_| Code::Unverified)?
    {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

/// Who settling pays under 08 §6.2: after a reveal the authors of tags whose
/// gain reaches min_gain, including zero shares; without one every tagged
/// author; the creator when none qualifies. Bit 24 checks each of them.
fn payees(record: &BountyRecord) -> Vec<Hash> {
    let gains = record.gains.as_slice();
    let authors: Vec<Hash> = record
        .tags
        .as_slice()
        .iter()
        .enumerate()
        .filter(|&(index, _)| {
            !record.revealed
                || u64::try_from(gains.get(index).copied().unwrap_or(0)).unwrap_or(0)
                    >= record.terms.min_gain
        })
        .map(|(_, tag)| tag.author)
        .collect();
    if authors.is_empty() {
        vec![record.creator]
    } else {
        authors
    }
}

#[cfg(test)]
mod tests;
