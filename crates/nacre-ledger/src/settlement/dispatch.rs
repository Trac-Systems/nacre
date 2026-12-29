//! Action effects, failure index and bill all come from the same signed core.
use super::objects::Step;
use super::*;
use crate::{LedgerKey as Key, auth::NativeAction};
use nacre_codec::List;

/// Continuation for one outstanding action list. It retains the private
/// action ledger and fee units while replay prepares a reached proposal.
#[derive(Clone, Debug)]
pub(super) struct ActionCursor {
    state: Ledger,
    index: usize,
    units: u64,
    burn: u128,
    ordinary: usize,
    transfers: usize,
    proposals: usize,
    bounties: usize,
    wallet_events: Vec<WalletEvent>,
}

pub(super) fn writes(
    before: &Ledger,
    after: &Ledger,
    keys: &[Key],
    force: bool,
) -> Result<u64, Error> {
    let mut keys = keys.to_vec();
    keys.sort_by_key(Key::state_key);
    keys.dedup();
    let mut cost = 0;
    for key in keys {
        let old = before.get(&key)?;
        let new = after.get(&key)?;
        if force || old != new {
            let value = if force { old } else { new.or(old) }
                .ok_or(Error::InvalidValue("missing metered leaf"))?;
            cost += 64 * value.write_len() as u64;
        }
    }
    Ok(cost)
}

pub(super) fn authority_keys(
    ledger: &Ledger,
    sender: Hash,
    action: &AuthorityAction,
) -> Result<Vec<Key>, Error> {
    let mut keys = vec![Key::Account(sender)];
    match action {
        AuthorityAction::CloseAccount { to } => keys.push(Key::Account(*to)),
        AuthorityAction::AddSessionKey(_) => keys.push(Key::Session {
            account: sender,
            key_id: ledger
                .account(sender)?
                .ok_or(Error::InvalidValue("sender"))?
                .session_key_next_id,
        }),
        AuthorityAction::RevokeSessionKey { account, key_id } => {
            keys.push(Key::Session {
                account: *account,
                key_id: *key_id,
            });
            keys.push(Key::Account(*account));
            if let Some(session) = ledger.session(*account, *key_id)? {
                keys.push(Key::Account(session.depositor));
            }
        }
        AuthorityAction::FinishRecovery { account } => keys.push(Key::Account(*account)),
        _ => {}
    }
    Ok(keys)
}

impl HeightJournal<'_> {
    pub fn execute_mining_grant(&mut self) -> Result<(), SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing mining inclusion"))?;
        let sender = r.authority.sender();
        let dispatch = r.authority.intrinsic + 1000;
        if dispatch > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        let mut state = self.ledger.clone();
        let result = match r.authority.native.as_ref() {
            Some(NativeAction::MiningGrant { key, limit }) => {
                state.open_mining_grant(sender, r.transaction, key, *limit, self.terms.deposit_rate)
            }
            Some(NativeAction::MiningClose(id)) => state.close_mining_grant(sender, *id),
            _ => return Err(Error::InvalidValue("expected mining action").into()),
        };
        if result.is_err() {
            return self.reverted(dispatch);
        }
        let work = dispatch
            + writes(
                &self.ledger,
                &state,
                &[Key::Account(sender), Key::MiningGrant(sender)],
                false,
            )?;
        if work > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        r.check_refund(&state, r.payer, self.parent.state.base_rate, work)?;
        let effect = match r.authority.native.as_ref() {
            Some(NativeAction::MiningGrant { limit, .. }) => Some(MiningEffect::Opened {
                payout: sender,
                grant: r.transaction,
                limit: *limit,
                epoch: state
                    .mining_grant(sender)?
                    .ok_or(Error::InvalidValue("mining grant missing after setup"))?
                    .epoch,
            }),
            Some(NativeAction::MiningClose(grant)) if state.mining_grant(sender)?.is_none() => {
                let old = self
                    .ledger
                    .mining_grant(sender)?
                    .expect("checked mining grant close");
                Some(MiningEffect::Closed {
                    payout: sender,
                    grant: *grant,
                    returned: old.free,
                })
            }
            Some(NativeAction::MiningClose(grant)) => Some(MiningEffect::Revoked {
                payout: sender,
                grant: *grant,
            }),
            _ => None,
        };
        let id = r.transaction;
        let mut events = Vec::new();
        wallet::deposits(
            &self.ledger,
            &state,
            &[Key::Account(sender)],
            id,
            &mut events,
        )?;
        if let Some((kind, grant, amount)) = match effect {
            Some(MiningEffect::Opened { grant, limit, .. }) => {
                Some((WalletKind::GrantFund, grant, limit))
            }
            Some(MiningEffect::Closed {
                grant, returned, ..
            }) => Some((WalletKind::GrantReturn, grant, returned)),
            _ => None,
        } && amount > 0
        {
            events.push(WalletEvent::native(kind, Some(grant), sender, amount, None));
        }
        self.complete(work, Outcome::Success, state, 0)?;
        self.wallet_events.extend(events);
        self.mining_effects.extend(effect);
        Ok(())
    }

    /// Dispatch regular actions from the outstanding verified reservation. There is
    /// no public operation accepting arbitrary changes, gas or outcomes.
    pub fn execute_actions(&mut self) -> Result<(), SettlementError> {
        self.execute_actions_with_proposals(|_, _| {
            Err(Error::InvalidValue("proposal staging required"))
        })
    }

    /// The caller checks predecessor staging and branch history from the same
    /// action copy. A false result reverts the entire transaction.
    pub fn execute_actions_with_proposals(
        &mut self,
        check: impl FnMut(&nacre_rules::Proposal, &Ledger) -> Result<bool, Error>,
    ) -> Result<(), SettlementError> {
        self.execute_actions_with_context(
            check,
            |bounty, _| {
                if bounty.tags.as_slice().is_empty() {
                    Ok(Some(Vec::new()))
                } else {
                    Err(Error::InvalidValue("bounty scoring required"))
                }
            },
            self.terms.score_budget,
        )
    }

    pub fn execute_actions_with_context(
        &mut self,
        mut check: impl FnMut(&nacre_rules::Proposal, &Ledger) -> Result<bool, Error>,
        mut evaluate: impl FnMut(
            &crate::BountyRecord,
            &crate::BountyTest,
        ) -> Result<Option<Vec<i64>>, Error>,
        score_budget: u128,
    ) -> Result<(), SettlementError> {
        let pending = self.resume_actions_with_context(
            |proposal, ledger| check(proposal, ledger).map(Some),
            &mut evaluate,
            score_budget,
        )?;
        debug_assert!(pending.is_none());
        Ok(())
    }

    /// Return the reached proposal when the callback requests preparation.
    /// Calling again continues with the same fee reservation and action ledger.
    pub fn resume_actions_with_context(
        &mut self,
        mut check: impl FnMut(&nacre_rules::Proposal, &Ledger) -> Result<Option<bool>, Error>,
        mut evaluate: impl FnMut(
            &crate::BountyRecord,
            &crate::BountyTest,
        ) -> Result<Option<Vec<i64>>, Error>,
        score_budget: u128,
    ) -> Result<Option<nacre_rules::Proposal>, SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        let tx = &r.authority;
        if let Some(&tag) = tx
            .action_tags()
            .iter()
            .find(|&&tag| !matches!(tag, 0..=39 | 50..=52))
        {
            return Err(if tag == 53 {
                Error::InvalidValue("provider dispute needs service history").into()
            } else {
                SettlementError::UnsupportedValidSemantics { tag }
            });
        }
        let limit = r.unit_limit;
        let mut cursor = self.action_cursor.take().unwrap_or_else(|| ActionCursor {
            state: self.ledger.clone(),
            index: 0,
            units: tx.intrinsic,
            burn: 0,
            ordinary: 0,
            transfers: 0,
            proposals: 0,
            bounties: 0,
            wallet_events: Vec::new(),
        });
        let (mut units, mut state) = (cursor.units, cursor.state);
        let policy = self.terms.authority_policy();
        let sender = tx.sender();
        let mut recipient = r.payer;
        if let Some(action) = tx.authority_action() {
            units += 1000;
            if units > limit {
                return self.exhausted(limit).map(|()| None);
            }
            let keys = authority_keys(&state, sender, action)?;
            if apply_authority_action(&mut state, tx, policy).is_err() {
                return self.reverted(units).map(|()| None);
            }
            let close = matches!(action, AuthorityAction::CloseAccount { .. });
            units += writes(&self.ledger, &state, &keys, close)?;
            if units > limit {
                return self.exhausted(limit).map(|()| None);
            }
            wallet::deposits(
                &self.ledger,
                &state,
                &keys,
                tx.id(),
                &mut cursor.wallet_events,
            )?;
            if let AuthorityAction::CloseAccount { to } = action {
                if sender == r.payer {
                    recipient = *to;
                }
                let fee =
                    self.terms
                        .fees
                        .transaction_fee(self.parent.state.base_rate, units, r.tip)?;
                let balance = self.ledger.spendable(sender)?;
                let transferred = if sender == r.payer {
                    balance
                        .checked_add(
                            r.amount
                                .checked_sub(fee.total)
                                .ok_or(rewards::Error::Arithmetic)?,
                        )
                        .ok_or(rewards::Error::Arithmetic)?
                } else {
                    balance
                };
                transfer_events(
                    &mut cursor.wallet_events,
                    tx.id(),
                    sender,
                    *to,
                    [0; 32],
                    transferred,
                );
            }
        } else {
            for (i, &tag) in tx.action_tags().iter().enumerate().skip(cursor.index) {
                let failed = Outcome::Reverted(i as u16);
                let exhausted = Outcome::Exhausted(i as u16);
                units += 1000;
                if units > limit {
                    return self
                        .complete(limit, exhausted, self.ledger.clone(), 0)
                        .map(|()| None);
                }
                if tag == 50 {
                    let proposal = &tx.proposals[cursor.proposals];
                    let entry = crate::ProposalEntry::new(
                        sender,
                        self.terms.deposit_rate,
                        proposal.clone(),
                    )?;
                    let key = Key::Proposal(proposal.hash());
                    let mut next = state.clone();
                    let amount = entry
                        .deposit
                        .checked_add(entry.principal)
                        .ok_or(rewards::Error::Arithmetic)?;
                    if state.get(&key)?.is_some() || next.debit(sender, amount).is_err() {
                        return self
                            .complete(units, failed, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    let mut account = next.account(sender)?.expect("funded sender");
                    account.locked_deposit = account
                        .locked_deposit
                        .checked_add(entry.deposit)
                        .ok_or(rewards::Error::Arithmetic)?;
                    next.update_account(sender, account)?;
                    next.write_proposal(entry, false)?;
                    let Some(accepted) = check(proposal, &next)? else {
                        cursor.state = state;
                        cursor.index = i;
                        cursor.units = units - 1000;
                        self.action_cursor = Some(cursor);
                        return Ok(Some(proposal.clone()));
                    };
                    if !accepted {
                        return self
                            .complete(units, failed, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    units += writes(&state, &next, &[Key::Account(sender), key], false)?;
                    if units > limit {
                        return self
                            .complete(limit, exhausted, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    wallet::deposits(
                        &state,
                        &next,
                        &[Key::Account(sender)],
                        tx.id(),
                        &mut cursor.wallet_events,
                    )?;
                    state = next;
                    cursor.proposals += 1;
                    continue;
                }
                if matches!(tag, 22..=24) {
                    let mut next = state.clone();
                    let action = &tx.bounties[cursor.bounties];
                    cursor.bounties += 1;
                    let Ok(step) = self.prepare_bounty_step(&mut next, tx, i, action, score_budget)
                    else {
                        return self
                            .complete(units, failed, self.ledger.clone(), 0)
                            .map(|()| None);
                    };
                    if let Some((id, mut record, test)) = step.reveal {
                        let Some(gains) = evaluate(&record, test)? else {
                            return self
                                .complete(units, failed, self.ledger.clone(), 0)
                                .map(|()| None);
                        };
                        record.revealed = true;
                        record.gains = List::new(gains)?;
                        next.set_bounty(id, record, true)?;
                    }
                    units += writes(&state, &next, &step.keys, false)?;
                    if units > limit {
                        return self
                            .complete(limit, exhausted, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    wallet::deposits(
                        &state,
                        &next,
                        &step.keys,
                        tx.id(),
                        &mut cursor.wallet_events,
                    )?;
                    state = next;
                    continue;
                }
                if tag > 1 {
                    let fields = &tx.ordinary[cursor.ordinary];
                    cursor.ordinary += 1;
                    let mut next = state.clone();
                    let mut step =
                        Step::new(&mut next, sender, self.block.net, self.terms.deposit_rate)?;
                    step.session = tx.session_id().is_some();
                    let applied = step
                        .apply(tag, fields, self.height, tx.id(), i as u16)
                        .and_then(|burn| {
                            step.check(tx, tag)?;
                            Ok(burn)
                        });
                    let Ok(burn) = applied else {
                        return self
                            .complete(units, failed, self.ledger.clone(), 0)
                            .map(|()| None);
                    };
                    // Each absent native recipient created by this step,
                    // after its funding and recipient checks, before writes.
                    units = units.saturating_add(step.creation_work());
                    units += writes(&state, step.ledger, &step.keys, false)?;
                    if units > limit {
                        return self
                            .complete(limit, exhausted, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    wallet::deposits(
                        &state,
                        step.ledger,
                        &step.keys,
                        tx.id(),
                        &mut cursor.wallet_events,
                    )?;
                    if let Some((kind, asset, amount)) = step.payment_funding {
                        cursor.wallet_events.push(WalletEvent {
                            kind,
                            id: Some(tx.id()),
                            account: sender,
                            asset,
                            amount,
                            unlock: None,
                        });
                    }
                    cursor.burn = cursor
                        .burn
                        .checked_add(burn)
                        .ok_or(rewards::Error::Arithmetic)?;
                    state = next;
                    continue;
                }
                let transfer = &tx.transfers[cursor.transfers];
                cursor.transfers += 1;
                if tag == 1
                    && (transfer.outputs.is_empty()
                        || !Step::new(&mut state, sender, self.block.net, self.terms.deposit_rate)?
                            .fungible(transfer.asset)
                            .unwrap_or(false))
                {
                    return self
                        .complete(units, failed, self.ledger.clone(), 0)
                        .map(|()| None);
                }
                for &(to, amount) in &transfer.outputs {
                    if tag == 1 {
                        units += 1000;
                    }
                    if units > limit {
                        return self
                            .complete(limit, exhausted, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    let mut next = state.clone();
                    let mut step =
                        Step::new(&mut next, sender, self.block.net, self.terms.deposit_rate)?;
                    let transferred = step
                        .transfer(transfer.asset, to, amount, tx.session_id().is_some())
                        .and_then(|fungible| {
                            step.check(tx, tag)?;
                            Ok(fungible)
                        });
                    let Ok(fungible) = transferred else {
                        return self
                            .complete(units, failed, self.ledger.clone(), 0)
                            .map(|()| None);
                    };
                    // Each absent native recipient created by this step,
                    // after its funding and recipient checks, before writes.
                    units = units.saturating_add(step.creation_work());
                    units += writes(&state, step.ledger, &step.keys, false)?;
                    if units > limit {
                        return self
                            .complete(limit, exhausted, self.ledger.clone(), 0)
                            .map(|()| None);
                    }
                    wallet::deposits(
                        &state,
                        step.ledger,
                        &step.keys,
                        tx.id(),
                        &mut cursor.wallet_events,
                    )?;
                    if fungible {
                        transfer_events(
                            &mut cursor.wallet_events,
                            tx.id(),
                            sender,
                            to,
                            transfer.asset,
                            amount,
                        );
                    }
                    state = next;
                }
            }
        }
        r.check_refund(&state, recipient, self.parent.state.base_rate, units)?;
        if recipient != r.payer {
            self.reservation
                .as_mut()
                .expect("verified reservation")
                .close_recipient = Some(recipient);
        }
        self.complete(units, Outcome::Success, state, cursor.burn)?;
        self.wallet_events.extend(cursor.wallet_events);
        Ok(None)
    }
    pub fn included_proposals(&self) -> &[nacre_rules::Proposal] {
        self.reservation
            .as_ref()
            .map_or(&[], |r| &r.authority.proposals)
    }

    pub fn defer_proposal_closing(
        &mut self,
        effects: impl IntoIterator<Item = super::ProposalClose>,
    ) {
        self.proposal_closing.extend(effects);
    }

    /// Release paid terminal proposals after the score bond and awards.
    pub fn defer_proposal_release(&mut self, id: Hash) {
        self.defer_proposal_closing([super::ProposalClose::Release(id)]);
    }
}

fn transfer_events(
    events: &mut Vec<WalletEvent>,
    id: Hash,
    from: Hash,
    to: Hash,
    asset: Hash,
    amount: u128,
) {
    if amount == 0 || from == to {
        return;
    }
    for (account, kind) in [
        (from, WalletKind::TransferOut),
        (to, WalletKind::TransferIn),
    ] {
        events.push(WalletEvent {
            id: Some(id),
            kind,
            account,
            asset,
            amount,
            unlock: None,
        });
    }
}
