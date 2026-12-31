//! Build transactions for an approved node-held session key.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Reader, VarU64};
use nacre_crypto::{Net, SigningMessage, SigningPurpose};
use nacre_ledger::{
    AuthorityPolicy, NEW_ACCOUNT_WORK, Proof, SESSION_ACTIONS, Signer, TX_UNITS, UnsignedTx,
};
use nacre_order::node::ReadPin;

use super::{
    Submission,
    op40::{
        authorized, check_session_actions, check_signed, head, principal, session_debit,
        transfer_totals,
    },
    queued_copy,
};
use crate::local::{
    admit::{Authorized, Check, SessionMode},
    codec::Value,
    daemon::Node,
    fees,
    head::Intent,
    journal::Debit,
    manifest::schema::Code,
    spend::Session,
};

pub(in crate::local) const SUBMITS: [&str; 15] = [
    "wallet/actions",
    "wallet/batch-send",
    "wallet/send",
    "wallet/tab-open",
    "wallet/tab-top-up",
    "wallet/tab-close",
    "wallet/stream-open",
    "wallet/stream-withdraw",
    "wallet/schedule-open",
    "wallet/schedule-claim",
    "wallet/time-lock",
    "wallet/hash-lock",
    "wallet/claim",
    "wallet/refund",
    "wallet/escrow-open",
];

/// Construct the Tx in 08 order from Submit and the exact actions, sign it
/// with the approved node-held session key and check it like a relay.
pub(in crate::local) fn authorize_submit(
    node: &Node,
    check: &Check<'_, (), Intent>,
    mode: SessionMode,
) -> Result<Authorized<Intent, Session>, Code> {
    let principal = principal(check)?;
    node.check_writable()?;
    let pin = head(node)?;
    let budget = check.budget.ok_or(Code::InvalidArgument)?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let (submission, actions) = submitted(check)?;
    if submission.at != pin.at() {
        return Err(Code::StaleReference);
    }
    let session = Session {
        account: budget.account,
        key_id: budget.key_id,
    };
    if submission.account != session.account {
        return Err(Code::PermissionDenied);
    }
    let limits = node.20.limits(principal, check.net, session)?;
    let managed = crate::local::training_keys::install::managed(
        node,
        &pin,
        principal,
        session.account,
        session.key_id,
        true,
    )?
    .is_some();
    if managed {
        let dashboard = matches!(check.identity,
            crate::local::admit::Identity::Scoped { invoking, .. }
                if invoking.client == crate::local::grants::Client::Dashboard);
        if !check.browser || check.operation != "wallet/send" || !dashboard {
            return Err(Code::PermissionDenied);
        }
    }
    let core = submission.core_with_actions(
        check.net,
        Signer::Session {
            key_id: session.key_id,
        },
        None,
        policy,
        &actions,
    )?;
    let tx = UnsignedTx::read(&core, policy).map_err(fees::quote_error)?;
    if matches!(check.action_tag, Some(9..=13)) {
        // The wire field must contain only the action. Its bytes cannot consume
        // any part of Submit.memo (or introduce their own memo framing).
        if tx.ordinary().next() != Some(&actions[0][1..]) {
            return Err(Code::InvalidArgument);
        }
    }
    if matches!(mode, SessionMode::Preview) {
        let debit = unsigned_debit(&pin, &tx, session)?;
        return Ok(Authorized {
            intent: Intent::UnsignedSession(core.into_boxed_slice()),
            authority: session,
            limits,
            debit,
        });
    }
    if managed {
        // Recheck the account, ring, amount and recipients at the signing point.
        unsigned_debit(&pin, &tx, session)?;
    }
    let bytes = match check.pinned {
        // A live recheck keeps the admitted signature over the same core.
        Some(Intent::Relay(plan)) => {
            if plan.bytes.get(2..2 + core.len()) != Some(&core[..]) {
                return Err(Code::StaleReference);
            }
            plan.bytes.clone()
        }
        Some(_) => return Err(Code::Internal),
        None => {
            let id = nacre_codec::h(nacre_codec::HashContext::Tx, &core);
            match queued_copy(&node.2, id)? {
                // One signed form per Tx ID: a repeated request reuses it.
                Some(queued) if queued.get(2..2 + core.len()) == Some(&core[..]) => queued,
                _ => {
                    let proof = sign_core(node, &pin, check.net, session, &core, policy)?;
                    submission.signed(&core, &proof, policy)?
                }
            }
        }
    };
    let checked = check_signed(node, &pin, check.net, &bytes)?;
    let at = pin.at();
    authorized(node, principal, check.net, checked, at, bytes)
}

/// Preflight the checked session and the debit known from the unsigned core.
/// Admission runs proof verification and the complete action simulation.
fn unsigned_debit(pin: &ReadPin<'_>, tx: &UnsignedTx<'_>, session: Session) -> Result<Debit, Code> {
    let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let sender = &tx.sender().participant;
    let entry = opening
        .session(session.account, session.key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    let account = opening
        .account(session.account)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    let rate = pin.ledger().state().base_rate;
    if height > tx.valid_until()
        || height >= entry.grant.expiry_height
        || entry.epoch != account.auth_epoch
        || tx.max_base_fee() < rate
        || tx.unit_limit() > nacre_ledger::TX_UNITS
    {
        return Err(Code::Expired);
    }
    if sender.lane != entry.grant.lane || tx.tags().iter().any(|&tag| !entry.grant.permits(tag)) {
        return Err(Code::PermissionDenied);
    }
    if account.lanes.get(usize::from(sender.lane)) != Some(&sender.nonce) {
        return Err(Code::StaleReference);
    }
    check_session_actions(&opening, tx)?;
    let reserve = if tx.sponsor().is_some() {
        0
    } else {
        nacre_ledger::base_fee(rate, tx.unit_limit())
            .ok()
            .and_then(|amount| amount.checked_add(tx.tip()))
            .ok_or(Code::LimitExceeded)?
    };
    let transfers = transfer_totals(tx, &entry)?;
    let debit = session_debit(&entry, height, reserve, &transfers)?;
    let gross = debit
        .spend
        .get()
        .checked_add(reserve)
        .ok_or(Code::LimitExceeded)?;
    if gross
        > opening
            .spendable(session.account)
            .map_err(|_| Code::Unverified)?
    {
        return Err(Code::InsufficientFunds);
    }
    Ok(debit)
}

fn wire(value: Option<&Value>) -> Result<Option<Vec<u8>>, Code> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => URL_SAFE_NO_PAD
            .decode(text)
            .map(Some)
            .map_err(|_| Code::InvalidArgument),
        Some(_) => Err(Code::InvalidArgument),
    }
}

/// Validate action-specific rules before assembling the common submission.
fn submitted(check: &Check<'_, (), Intent>) -> Result<(Submission, Vec<Vec<u8>>), Code> {
    let actions = match check.input.get("actions") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| wire(Some(item))?.ok_or(Code::InvalidArgument))
            .collect::<Result<Vec<_>, Code>>()?,
        Some(_) => return Err(Code::InvalidArgument),
        None => vec![wire(check.input.get("action"))?.ok_or(Code::InvalidArgument)?],
    };
    // The strictest role applies to the whole list: any H action, including
    // an attempted privilege change, needs the human path.
    if actions.iter().any(|action| {
        action
            .first()
            .is_none_or(|&tag| tag >= 64 || SESSION_ACTIONS & (1 << tag) == 0)
    }) {
        return Err(Code::HumanActionRequired);
    }
    // Public disclosure is never implied, even where the role refuses later.
    if actions.iter().any(|action| {
        action
            .first()
            .is_some_and(|tag| crate::local::manifest::DISCLOSURE_TAGS.contains(tag))
    }) && check.input.get("disclose") != Some(&Value::Bool(true))
    {
        return Err(Code::InvalidArgument);
    }
    if let Some(tag) = check.action_tag
        && actions.iter().any(|action| action.first() != Some(&tag))
    {
        return Err(Code::InvalidArgument);
    }
    let default_work = if check
        .input
        .get("submit")
        .and_then(|s| s.get("unit_limit"))
        .is_none()
    {
        // Allow for a new account and transfer work for every output.
        let per_output = NEW_ACCOUNT_WORK + 600_000;
        match check.action_tag {
            Some(0) => Some(per_output),
            Some(1) => {
                let mut reader = Reader::new(&actions[0]);
                reader.take(1 + 32).map_err(fees::quote_error)?; // tag and asset
                let VarU64(outputs) = VarU64::decode(&mut reader).map_err(fees::quote_error)?;
                Some(per_output.saturating_mul(outputs).min(TX_UNITS))
            }
            _ => None,
        }
    } else {
        None
    };
    let submission = Submission::fields(check.input, default_work)?;
    Ok((submission, actions))
}

/// Sign the exact core with the approved key that the checked head shows
/// installed for this account and key ID.
pub(in crate::local) fn sign_core(
    node: &Node,
    pin: &ReadPin<'_>,
    net: Net,
    session: Session,
    core: &[u8],
    policy: AuthorityPolicy,
) -> Result<Vec<u8>, Code> {
    let secret = node.20.signer(session.account, session.key_id)?;
    let (opening, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let entry = opening
        .session(session.account, session.key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    if entry.grant.co_key.is_some() {
        return Err(Code::Unsupported);
    }
    if *entry.grant.key != secret.public_key().map_err(|_| Code::Unverified)? {
        return Err(Code::PermissionDenied);
    }
    let message = SigningMessage::from_core_version(
        net,
        SigningPurpose::Tx,
        policy.transaction_version(),
        core,
    )
    .map_err(|_| Code::InvalidArgument)?;
    let witness = secret.sign(&message).map_err(|_| Code::Unverified)?;
    Ok(Proof::new(vec![witness])
        .map_err(|_| Code::Unverified)?
        .encode_to_vec())
}
