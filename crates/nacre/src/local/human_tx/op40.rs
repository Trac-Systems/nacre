//! Check complete session-signed transactions and relay their exact bytes.

use std::collections::BTreeMap;

use nacre_codec::{Decode, Hash, Reader};
use nacre_crypto::Net;
use nacre_ledger::{
    AssetKind, AuthorityPolicy, ESCROW_REFUND, Ledger, LedgerKey, LedgerLeaf, NAME_RENEW, Outcome,
    Principal, SCORE_CLAIM, SESSION_ACTIONS, STAKE_WITHDRAW, SessionEntry, Signer, TAB_REDEEM,
    UnsignedTx,
};
use nacre_order::node::{At, ReadPin, Select};

use super::{op43, training_policy::TrainingPolicy};
use crate::local::{
    admit::{Authorized, Check, Identity},
    branch::read_code,
    codec::Value,
    daemon::Node,
    fees,
    head::Intent,
    journal::Debit,
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    spend::Session,
    units::{AssetId, BaseAmount},
};

pub(in crate::local) const RELAY: &str = "wallet/relay-signed";
const NACRE: Hash = [0; 32];

pub(super) fn relays(tags: &[u8]) -> bool {
    // Tabs and locks share the action preview; recurring payments use the
    // settlement debit. One session transaction carries only one of them.
    tags.iter()
        .all(|tag| matches!(tag, 0 | 1) || previewed_action(tag) || recurring_action(tag))
        && !(tags.iter().any(previewed_action) && tags.iter().any(recurring_action))
}

/// A sole founding-profile claim a session holding its permission relays
/// (16 Session claim permissions). The rule fixes its payee.
pub(super) fn founding_claim(policy: AuthorityPolicy, tags: &[u8]) -> bool {
    policy.safety
        && matches!(
            tags,
            [ESCROW_REFUND | STAKE_WITHDRAW | NAME_RENEW | TAB_REDEEM | SCORE_CLAIM]
        )
}

/// Tab (36, 37, 39) and lock (9-13) actions priced by the session action preview.
fn previewed_action(tag: &u8) -> bool {
    matches!(tag, 9..=13 | 36 | 37 | 39)
}

fn recurring_action(tag: &u8) -> bool {
    matches!(tag, 16 | 17 | 19 | 20)
}

/// The immutable relay plan: the exact bytes, their ID and checked parent.
#[derive(Eq, PartialEq)]
pub(in crate::local) struct Plan {
    pub(in crate::local) id: Hash,
    pub(in crate::local) at: At,
    pub(in crate::local) bytes: Vec<u8>,
}

/// Checked terms of one session-signed transaction at the next height.
pub(in crate::local) struct Checked {
    pub(in crate::local) id: Hash,
    pub(in crate::local) session: Session,
    pub(in crate::local) debit: Debit,
}

pub(super) fn principal<'a>(check: &Check<'a, (), Intent>) -> Result<&'a str, Code> {
    match check.identity {
        Identity::Scoped { invoking, .. } | Identity::Job { invoking, .. } => {
            Ok(invoking.principal)
        }
        Identity::Human(_) => Err(Code::PermissionDenied),
    }
}

pub(in crate::local) fn head(node: &Node) -> Result<ReadPin<'_>, Code> {
    node.0.read(Select::Head).map_err(|error| read_code(&error))
}

/// `wallet/relay-signed` admission: resolve the scoped SignedTx, check every
/// nested action against the installed grant and the approved local budget.
pub(in crate::local) fn authorize_relay(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Session>, Code> {
    let principal = principal(check)?;
    let pin = head(node)?;
    let reference = Reference::from_value(
        check.input.get("signed").ok_or(Code::InvalidArgument)?,
        "SignedTx",
    )?;
    let bytes = fees::imported(node.7.publisher(), principal, &pin, reference)?;
    let checked = check_signed(node, &pin, check.net, &bytes)?;
    let at = pin.at();
    authorized(node, principal, check.net, checked, at, bytes)
}

pub(in crate::local) fn authorized(
    node: &Node,
    principal: &str,
    net: Net,
    checked: Checked,
    at: At,
    bytes: Vec<u8>,
) -> Result<Authorized<Intent, Session>, Code> {
    let plan = Plan {
        id: checked.id,
        at,
        bytes,
    };
    Ok(Authorized {
        intent: Intent::Relay(Box::new(plan)),
        authority: checked.session,
        limits: node.20.limits(principal, net, checked.session)?,
        debit: checked.debit,
    })
}

/// Check an unchanged complete SignedTx from a Session sender, including any
/// separate Master sponsor, at the next height on the checked head.
pub(in crate::local) fn check_signed(
    node: &Node,
    pin: &ReadPin<'_>,
    net: Net,
    bytes: &[u8],
) -> Result<Checked, Code> {
    node.check_writable()?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    // This local relay cannot acquire the Master authority needed by a
    // safety filing. Until the checked codec is enabled, refuse the entire
    // version before attempting to interpret it as a legacy transaction.
    if policy.transaction_version() != super::super::manifest::SAFETY_TX_VERSION
        && bytes.starts_with(&super::super::manifest::SAFETY_TX_VERSION.to_le_bytes())
    {
        return Err(Code::HumanActionRequired);
    }
    let signed = super::signed_tx(bytes, policy)?;
    if signed.framed_domain().map_err(fees::quote_error)? != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    let tx = UnsignedTx::read(signed.core, policy).map_err(fees::quote_error)?;
    if tx.tags().iter().any(|tag| {
        matches!(
            *tag,
            super::super::manifest::SAFETY_COMMIT | super::super::manifest::SAFETY_OPEN
        )
    }) {
        return Err(Code::HumanActionRequired);
    }
    let key_id = match tx.sender().signer {
        Signer::Session { key_id } => key_id,
        // Master and Recovery authority stay with the human path.
        Signer::Master | Signer::Recovery => return Err(Code::HumanActionRequired),
        Signer::TrainingDelegate { .. } => return Err(Code::PermissionDenied),
    };
    let sender = tx.sender().participant.account;
    let ledger = pin.ledger();
    let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let tags = tx.tags();
    let claim = founding_claim(policy, tags);
    let filing = claim && tags == [SCORE_CLAIM];
    if filing && super::pending_at(&node.2, pin, false)?.claim.is_some() {
        // One first-position filing per replacement height.
        return Err(Code::Busy);
    }
    if !claim {
        check_session_actions(&opening, &tx)?;
    }
    // A founding claim is priced by the same action preview as a tab.
    let previewed = tags.iter().any(previewed_action) || (claim && !filing);
    let recurring = tags.iter().any(recurring_action);
    let at = pin.at();
    let chain = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let base_rate = ledger.state().base_rate;
    let (inclusion, authority) = signed
        .request(chain, base_rate)
        .prepare_inclusion(&opening, height, policy)
        .map_err(relay_error)?;
    let entry = opening
        .session(sender, key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    let reserve = if authority.payer() == sender {
        authority.fee_reserve()
    } else {
        0
    };
    let gross = if filing {
        // The escrowed ScoreDeposit counts on the ring on either verdict.
        let deposit = pin
            .parameters()
            .value(8, "ScoreDeposit")
            .ok_or(Code::Unverified)?;
        BTreeMap::from([(NACRE, deposit)])
    } else if previewed {
        authority
            .preview_session_actions(inclusion, chain)
            .map_err(action_error)?
    } else {
        // Gross outgoing principal per asset, never netted. A missing asset
        // limit allows zero.
        let gross = transfer_totals(&tx, &entry)?;
        for (&tag, fields) in tags.iter().filter(|&&tag| tag > 1).zip(tx.ordinary()) {
            if matches!(tag, 16 | 19) {
                let principal =
                    Principal::decode(&mut Reader::new(fields)).map_err(fees::quote_error)?;
                entry
                    .grant
                    .check_recipients(sender, tag, &[principal.to])
                    .map_err(|_| Code::PermissionDenied)?;
            } else {
                op43::check_claim(&opening, height, sender, tag, fields, tags.len() == 1)?;
            }
        }
        gross
    };
    let mut debit = session_debit(&entry, height, reserve, &gross)?;
    if filing {
        // The filing executes first in the replacement of its own height
        // against a sibling the producer resolves; an ordinary block
        // preview cannot run it. Inclusion and the ring are checked above.
        return Ok(Checked {
            id: authority.id(),
            session: Session {
                account: sender,
                key_id,
            },
            debit,
        });
    }
    // The production preview runs inclusion and every nested action.
    let producer = TrainingPolicy::payout(&node.13).unwrap_or(sender);
    let template = node
        .0
        .prepare_transaction_block(
            pin.snapshot(),
            producer,
            pin.next_training_block_time()
                .map_err(|error| read_code(&error))?,
            [],
            [bytes],
        )
        .map_err(|error| read_code(&error))?;
    let receipt = match template.transactions.receipts.as_slice() {
        [receipt] if receipt.outcome == Outcome::Success => receipt,
        [receipt] if matches!(receipt.outcome, Outcome::Exhausted(_)) => {
            return Err(fees::work_limit_error());
        }
        [_] => return Err(Code::InsufficientFunds),
        _ => return Err(Code::Unverified),
    };
    if recurring {
        let after = template
            .transactions
            .session_after()
            .ok_or(Code::Unverified)?;
        let fee = if authority.payer() == sender {
            receipt
                .fee_burned
                .checked_add(receipt.tip)
                .ok_or(Code::Unverified)?
        } else {
            0
        };
        debit = recurring_debit(&entry, after, height, reserve, fee)?;
    }
    Ok(Checked {
        id: authority.id(),
        session: Session {
            account: sender,
            key_id,
        },
        debit,
    })
}

/// Enforce the session role for every action and asset in the transaction.
pub(super) fn check_session_actions(opening: &Ledger, tx: &UnsignedTx<'_>) -> Result<(), Code> {
    let tags = tx.tags();
    // An H effect, such as a substituted SetAuth, never relays.
    if tags
        .iter()
        .any(|&tag| tag >= 64 || SESSION_ACTIONS & (1 << tag) == 0)
    {
        return Err(Code::HumanActionRequired);
    }
    if !relays(tags) {
        return Err(Code::Unsupported);
    }
    for (asset, _) in tx.transfers() {
        if asset != NACRE
            && let Some(LedgerLeaf::Asset(entry)) = opening
                .get(&LedgerKey::Asset(asset))
                .map_err(|_| Code::Unverified)?
            && matches!(entry.body.kind, AssetKind::Unique { .. })
        {
            return Err(Code::HumanActionRequired);
        }
    }
    Ok(())
}

pub(super) fn transfer_totals(
    tx: &UnsignedTx<'_>,
    entry: &SessionEntry,
) -> Result<BTreeMap<Hash, u128>, Code> {
    let sender = tx.sender().participant.account;
    let mut gross = BTreeMap::<Hash, u128>::new();
    let check_recipients = |tag, recipients: &[Hash]| {
        entry
            .grant
            .check_recipients(sender, tag, recipients)
            .map_err(|_| Code::PermissionDenied)
    };
    for (&tag, (asset, outputs)) in tx
        .tags()
        .iter()
        .filter(|&&tag| tag <= 1)
        .zip(tx.transfers())
    {
        let recipients: Vec<_> = outputs.iter().map(|&(to, _)| to).collect();
        check_recipients(tag, &recipients)?;
        for &(_, amount) in outputs {
            let total = gross.entry(asset).or_default();
            *total = total.checked_add(amount).ok_or(Code::LimitExceeded)?;
        }
    }
    Ok(gross)
}

pub(super) fn session_debit(
    entry: &SessionEntry,
    height: u64,
    reserve: u128,
    gross: &BTreeMap<Hash, u128>,
) -> Result<Debit, Code> {
    let mut debit = Debit::default();
    debit.fees = BaseAmount::new(reserve);
    let nacre = gross.get(&NACRE).copied().unwrap_or_default();
    debit.spend = BaseAmount::new(nacre);
    if nacre.checked_add(reserve).ok_or(Code::LimitExceeded)?
        > entry
            .remaining(height, NACRE)
            .map_err(|_| Code::Unverified)?
    {
        return Err(Code::LimitExceeded);
    }
    for (&asset, &amount) in gross.iter().filter(|(asset, _)| **asset != NACRE) {
        if amount
            > entry
                .remaining(height, asset)
                .map_err(|_| Code::Unverified)?
        {
            return Err(Code::LimitExceeded);
        }
        let id = AssetId::new(asset).ok_or(Code::Internal)?;
        debit.set_asset(id.amount(amount));
    }
    Ok(debit)
}

/// Settlement posts gross action debits and actual fees to the session rings.
fn recurring_debit(
    before: &SessionEntry,
    after: &SessionEntry,
    height: u64,
    reserve: u128,
    fee: u128,
) -> Result<Debit, Code> {
    let mut debit = Debit::default();
    debit.fees = BaseAmount::new(reserve);
    for limit in before.grant.max_per_day.as_slice() {
        let remaining = |entry: &SessionEntry| {
            entry
                .remaining(height, limit.asset)
                .map_err(|_| Code::Unverified)
        };
        let spent = remaining(before)?
            .checked_sub(remaining(after)?)
            .ok_or(Code::Unverified)?;
        if let Some(asset) = AssetId::new(limit.asset) {
            debit.set_asset(asset.amount(spent));
        } else {
            debit.spend = BaseAmount::new(spent.checked_sub(fee).ok_or(Code::Unverified)?);
        }
    }
    Ok(debit)
}

fn relay_error(error: nacre_codec::Error) -> Code {
    match error {
        nacre_codec::Error::InvalidValue(
            "missing session grant" | "session lane or action permission",
        ) => Code::PermissionDenied,
        nacre_codec::Error::InvalidValue("stale session epoch" | "session expired") => {
            Code::Expired
        }
        nacre_codec::Error::InvalidValue("session fee allowance") => Code::LimitExceeded,
        nacre_codec::Error::InvalidValue("insufficient fee reserve") => Code::InsufficientFunds,
        nacre_codec::Error::InvalidValue("transaction nonce") => Code::StaleReference,
        nacre_codec::Error::InvalidValue("transaction work limit too low") => {
            fees::work_limit_error()
        }
        nacre_codec::Error::InvalidValue("transaction fee, work or expiry") => Code::Expired,
        nacre_codec::Error::InvalidValue(
            "transaction sponsor" | "transaction domain" | "transaction recovery role",
        ) => Code::InvalidArgument,
        _ => Code::Unverified,
    }
}

fn action_error(error: nacre_codec::Error) -> Code {
    use nacre_codec::Error::{InvalidValue, LengthOverflow};
    match error {
        InvalidValue("inactive tab provider") => Code::Unavailable,
        InvalidValue("unknown tab" | "unknown lock") => Code::NotFound,
        InvalidValue(
            "tab funding deadline"
            | "time lock deadline"
            | "hash lock deadline"
            | "hash lock claim deadline"
            | "escrow deadline",
        ) => Code::Expired,
        InvalidValue("tab close deadline" | "hash lock refund deadline" | "time lock not due") => {
            Code::Busy
        }
        InvalidValue("tab top-up authority" | "session recipient scope") => Code::PermissionDenied,
        InvalidValue("session allowance exceeded" | "session asset allowance") | LengthOverflow => {
            Code::LimitExceeded
        }
        _ => fees::quote_error(error),
    }
}

/// The checked parent for a branch-bound relay. Submission compares it with
/// the request's `at`, and a live recheck with the admitted plan.
pub(in crate::local) fn anchor(node: &Node) -> Result<Option<At>, Code> {
    Ok(Some(head(node)?.at()))
}

/// Execute an admitted relay: queue the identical bytes for the producer.
pub(in crate::local) fn relay(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Intent::Relay(plan) = intent else {
        return Err(Code::Internal);
    };
    if head(node)?.at() != plan.at {
        return Err(Code::StaleReference);
    }
    let id = super::enqueue(&node.2, plan.id, &plan.bytes, || Ok(()))
        .map_err(|error| error.request_code())?;
    Ok(Value::Object(
        [(
            "id".into(),
            Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
        )]
        .into(),
    ))
}

#[cfg(test)]
pub(in crate::local) mod tests;
