//! Account authority and funded session transitions, on the action copy.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h};

use crate::{Account, Ledger, PendingRecovery};

use super::{AuthRule, AuthorityPolicy, SessionEntry, SessionGrant, Signer, TransactionAuthority};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityAction {
    SetAuth(AuthRule),
    AddSessionKey(Box<SessionGrant>),
    RevokeSessionKey { account: Hash, key_id: u32 },
    StartRecovery(AuthRule),
    CancelRecovery,
    FinishRecovery { account: Hash },
    CloseAccount { to: Hash },
}

impl AuthorityAction {
    pub fn tag(&self) -> u8 {
        match self {
            Self::SetAuth(_) => 2,
            Self::AddSessionKey(_) => 3,
            Self::RevokeSessionKey { .. } => 4,
            Self::StartRecovery(_) => 5,
            Self::CancelRecovery => 6,
            Self::FinishRecovery { .. } => 7,
            Self::CloseAccount { .. } => 8,
        }
    }

    /// The sender role each sole authority action requires: Recovery only for tag 5.
    pub fn role(&self) -> Signer {
        if matches!(self, Self::StartRecovery(_)) {
            Signer::Recovery
        } else {
            Signer::Master
        }
    }
}

impl Encode for AuthorityAction {
    fn encode(&self, out: &mut Vec<u8>) {
        self.tag().encode(out);
        match self {
            Self::SetAuth(rule) | Self::StartRecovery(rule) => rule.encode(out),
            Self::AddSessionKey(grant) => grant.encode(out),
            Self::RevokeSessionKey { account, key_id } => {
                account.encode(out);
                key_id.encode(out);
            }
            Self::CancelRecovery => {}
            Self::FinishRecovery { account } => account.encode(out),
            Self::CloseAccount { to } => to.encode(out),
        }
    }
}

impl Decode for AuthorityAction {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        // Proposed rules are semantically checked at dispatch (08 §5.1).
        fn proposed_rule(reader: &mut Reader<'_>) -> Result<AuthRule, Error> {
            let rule = AuthRule::decode_rule(reader, true)?;
            rule.validate_order()?;
            Ok(rule)
        }
        Ok(match u8::decode(reader)? {
            2 => Self::SetAuth(proposed_rule(reader)?),
            3 => Self::AddSessionKey(Box::new(SessionGrant::decode(reader)?)),
            4 => Self::RevokeSessionKey {
                account: Hash::decode(reader)?,
                key_id: u32::decode(reader)?,
            },
            5 => Self::StartRecovery(proposed_rule(reader)?),
            6 => Self::CancelRecovery,
            7 => Self::FinishRecovery {
                account: Hash::decode(reader)?,
            },
            8 => Self::CloseAccount {
                to: Hash::decode(reader)?,
            },
            tag => return Err(Error::UnknownEnumTag(tag)),
        })
    }
}

const ARITHMETIC: Error = Error::InvalidValue("authority deposit or counter arithmetic");

fn account(ledger: &Ledger, id: Hash) -> Result<Account, Error> {
    ledger
        .account(id)?
        .ok_or(Error::InvalidValue("missing authority account"))
}

fn deposit_for(rule: &AuthRule, rate: u128) -> Result<u128, Error> {
    (rule.encoded_len().saturating_sub(1986) as u128)
        .checked_mul(rate)
        .ok_or(ARITHMETIC)
}

fn pending_deposit_for(
    pending: &PendingRecovery,
    rate: u128,
    auth_deposit: u128,
) -> Result<u128, Error> {
    let bytes = (pending.encoded_len() as u128)
        .checked_mul(rate)
        .ok_or(ARITHMETIC)?;
    let new_auth = deposit_for(&pending.new_auth, rate)?;
    Ok(bytes.max(new_auth.saturating_sub(auth_deposit)))
}

/// Reconcile the two account-funded increments when accepting or closing a
/// settled ledger. The leaf codec itself also serves structural proof queries.
pub(crate) fn validate_account_funding(body: &Account) -> Result<(), Error> {
    let auth = match &body.auth {
        Some(rule) => {
            if rule.encoded_len() > 1986 && body.auth_rate == 0 {
                return Err(Error::InvalidValue("missing authority deposit rate"));
            }
            deposit_for(rule, body.auth_rate)?
        }
        None => 0,
    };
    let pending = match &body.pending_recovery {
        Some(recovery) if body.auth_rate > 0 && body.auth.is_some() => {
            pending_deposit_for(recovery, body.auth_rate, auth)?
        }
        Some(_) => return Err(Error::InvalidValue("missing pending deposit funding")),
        None => 0,
    };
    if body.auth_deposit != auth || body.pending_deposit != pending {
        return Err(Error::InvalidValue("authority deposit amount"));
    }
    Ok(())
}

fn set_deposit(body: &mut Account, old: u128, new: u128) -> Result<(), Error> {
    if new >= old {
        let debit = new - old;
        body.balance = body.balance.checked_sub(debit).ok_or(Error::InvalidValue(
            "insufficient authority deposit funding",
        ))?;
        body.locked_deposit = body.locked_deposit.checked_add(debit).ok_or(ARITHMETIC)?;
    } else {
        let refund = old - new;
        body.balance = body.balance.checked_add(refund).ok_or(ARITHMETIC)?;
        body.locked_deposit = body.locked_deposit.checked_sub(refund).ok_or(ARITHMETIC)?;
    }
    Ok(())
}

fn select_rate(body: &mut Account, policy: AuthorityPolicy) -> Result<(), Error> {
    if body.auth_rate == 0 {
        if policy.deposit_rate == 0 {
            return Err(Error::InvalidValue("authority deposit rate"));
        }
        body.auth_rate = policy.deposit_rate;
    }
    Ok(())
}

fn fund_rule(body: &mut Account, rule: &AuthRule, policy: AuthorityPolicy) -> Result<(), Error> {
    policy.validate_rule(rule)?;
    if rule.encoded_len() > 1986 {
        select_rate(body, policy)?;
    }
    let deposit = deposit_for(rule, body.auth_rate)?;
    set_deposit(body, body.auth_deposit, deposit)?;
    body.auth_deposit = deposit;
    body.auth = Some(rule.clone());
    Ok(())
}

pub(crate) fn install_initial(
    body: &mut Account,
    id: Hash,
    initial: Option<&AuthRule>,
    policy: AuthorityPolicy,
) -> Result<(), Error> {
    match (&body.auth, initial) {
        (None, Some(rule)) if h(HashContext::Account, &rule.encode_to_vec()) == id => {
            fund_rule(body, rule, policy)
        }
        (Some(_), None) => Ok(()),
        _ => Err(Error::InvalidValue("initial authority")),
    }
}

fn cancel(body: &mut Account) -> Result<(), Error> {
    if body.pending_recovery.is_none() {
        return Err(Error::InvalidValue("missing pending recovery"));
    }
    set_deposit(body, body.pending_deposit, 0)?;
    body.pending_deposit = 0;
    body.pending_recovery = None;
    Ok(())
}

fn new_epoch(body: &mut Account) -> Result<(), Error> {
    body.auth_epoch = body.auth_epoch.checked_add(1).ok_or(ARITHMETIC)?;
    body.session_count = 0;
    Ok(())
}

/// Resolve and check the existing grant at the current epoch and exclusive expiry.
pub(super) fn eligible_session(
    ledger: &Ledger,
    owner: Hash,
    key_id: u32,
    height: u64,
) -> Result<SessionEntry, Error> {
    let body = account(ledger, owner)?;
    let entry = ledger
        .session(owner, key_id)?
        .ok_or(Error::InvalidValue("missing session grant"))?;
    if body.auth.is_none() || key_id >= body.session_key_next_id || entry.epoch != body.auth_epoch {
        return Err(Error::InvalidValue("stale session epoch"));
    }
    entry.grant.validate_fields(height)?;
    Ok(entry)
}

/// Execute the sole authority action bound to a verified Tx. The owning Tx
/// executor handles dispatch/write metering, fee reserve return and rollback
/// of the complete action list. Failed effects leave this copy unchanged.
/// Close sweeps the current balance; the executor routes any later reserve
/// refund to the same recipient when the closing account paid the fee.
pub fn apply_authority_action(
    ledger: &mut Ledger,
    tx: &TransactionAuthority,
    policy: AuthorityPolicy,
) -> Result<(), Error> {
    if tx.policy() != policy {
        return Err(Error::InvalidValue("transaction authority policy"));
    }
    let action = tx
        .authority_action()
        .ok_or(Error::InvalidValue("missing sole authority action"))?;
    apply_action(
        ledger,
        action,
        tx.sender(),
        tx.signer(),
        tx.height(),
        policy,
    )
}

/// Apply one sole authority action for `sender` at `height`. Inclusion
/// supplies the verified signer. Quotes use the same transition on a copy.
pub(crate) fn apply_action(
    ledger: &mut Ledger,
    action: &AuthorityAction,
    sender: Hash,
    signer: &Signer,
    height: u64,
    policy: AuthorityPolicy,
) -> Result<(), Error> {
    if signer != &action.role() {
        return Err(Error::InvalidValue("authority action role"));
    }
    let mut scratch = ledger.clone();
    let mut body = account(&scratch, sender)?;
    match action {
        AuthorityAction::SetAuth(rule) => {
            if body.pending_recovery.is_some() {
                cancel(&mut body)?;
            }
            fund_rule(&mut body, rule, policy)?;
            new_epoch(&mut body)?;
        }
        AuthorityAction::AddSessionKey(grant) => {
            grant.validate(height, policy)?;
            if body.session_count >= 16 {
                return Err(Error::InvalidValue("too many current sessions"));
            }
            let key_id = body.session_key_next_id;
            body.session_key_next_id = key_id.checked_add(1).ok_or(ARITHMETIC)?;
            body.session_count += 1;
            let entry = SessionEntry::new(
                sender,
                body.auth_epoch,
                (**grant).clone(),
                policy.deposit_rate,
            )?;
            set_deposit(&mut body, 0, entry.deposit)?;
            scratch.write_session(sender, key_id, entry, false)?;
        }
        AuthorityAction::RevokeSessionKey {
            account: owner,
            key_id,
        } => {
            let mut target = account(&scratch, *owner)?;
            let entry = scratch
                .session(*owner, *key_id)?
                .ok_or(Error::InvalidValue("missing session grant"))?;
            let current = entry.epoch == target.auth_epoch;
            if current && height < entry.grant.expiry_height && *owner != sender {
                return Err(Error::InvalidValue("live session revocation authority"));
            }
            if current {
                target.session_count = target.session_count.checked_sub(1).ok_or(ARITHMETIC)?;
            }
            scratch.update_account(*owner, target)?;
            let mut depositor = account(&scratch, entry.depositor)?;
            set_deposit(&mut depositor, entry.deposit, 0)?;
            scratch.update_account(entry.depositor, depositor)?;
            scratch.delete_session(*owner, *key_id)?;
            body = account(&scratch, sender)?;
        }
        AuthorityAction::StartRecovery(rule) => {
            if body.pending_recovery.is_some() {
                return Err(Error::InvalidValue("already pending recovery"));
            }
            let Some(AuthRule::Recovery { delay, .. }) = &body.auth else {
                return Err(Error::InvalidValue("missing recovery child"));
            };
            let pending = PendingRecovery {
                new_auth: rule.clone(),
                finish: height.checked_add(u64::from(*delay)).ok_or(ARITHMETIC)?,
            };
            policy.validate_rule(rule)?;
            select_rate(&mut body, policy)?;
            let deposit = pending_deposit_for(&pending, body.auth_rate, body.auth_deposit)?;
            set_deposit(&mut body, 0, deposit)?;
            body.pending_deposit = deposit;
            body.pending_recovery = Some(pending);
        }
        AuthorityAction::CancelRecovery => cancel(&mut body)?,
        AuthorityAction::FinishRecovery { account: owner } => {
            let mut target = account(&scratch, *owner)?;
            let pending = target
                .pending_recovery
                .take()
                .ok_or(Error::InvalidValue("missing pending recovery"))?;
            if height < pending.finish {
                return Err(Error::InvalidValue("recovery delay"));
            }
            policy.validate_rule(&pending.new_auth)?;
            let held = target
                .auth_deposit
                .checked_add(target.pending_deposit)
                .ok_or(ARITHMETIC)?;
            let deposit = deposit_for(&pending.new_auth, target.auth_rate)?;
            if held < deposit {
                return Err(Error::InvalidValue("unfunded pending recovery"));
            }
            set_deposit(&mut target, held, deposit)?;
            target.auth = Some(pending.new_auth);
            target.auth_deposit = deposit;
            target.pending_deposit = 0;
            new_epoch(&mut target)?;
            scratch.update_account(*owner, target)?;
            body = account(&scratch, sender)?;
        }
        AuthorityAction::CloseAccount { to } => {
            if *to == sender || scratch.account(*to)?.is_none() {
                return Err(Error::InvalidValue("close recipient"));
            }
            scratch.check_close(sender, height)?;
            scratch.credit(*to, body.balance)?;
            body.balance = 0;
        }
    }
    scratch.update_account(sender, body)?;
    *ledger = scratch;
    Ok(())
}
