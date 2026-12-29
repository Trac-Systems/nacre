use super::*;
use crate::{BountyRecord, BountyTag, BountyTest, LedgerKey as Key, auth::BountyAction};

pub(super) struct BountyStep<'a> {
    pub keys: Vec<Key>,
    pub reveal: Option<(Hash, BountyRecord, &'a BountyTest)>,
}

impl HeightJournal<'_> {
    pub(super) fn prepare_bounty_step<'a>(
        &self,
        state: &mut Ledger,
        tx: &TransactionAuthority,
        index: usize,
        action: &'a BountyAction,
        score_budget: u128,
    ) -> Result<BountyStep<'a>, Error> {
        let terms = self.terms;
        let policy = terms.authority_policy();
        let sender = tx.sender();
        match action {
            BountyAction::Open(open) => {
                let earliest = self
                    .height
                    .checked_add(terms.trial_blocks)
                    .ok_or(Error::InvalidValue("bounty deadlines"))?;
                let latest = earliest
                    .checked_add(terms.bounty_window)
                    .ok_or(Error::InvalidValue("bounty deadlines"))?;
                if !(earliest <= open.open_until
                    && open.open_until < open.reveal_by
                    && open.reveal_by <= latest
                    && open.min_gain > 0
                    && open.amount > 0
                    && open.test_cost_units > 0
                    && open.test_cost_units <= score_budget / terms.bounty_divisor)
                {
                    return Err(Error::InvalidValue("bounty terms"));
                }
                let debit = BountyRecord::deposit(terms.deposit_rate)
                    .and_then(|deposit| deposit.checked_add(open.amount))
                    .ok_or(Error::InvalidValue("bounty funding"))?;
                tx.charge_action(state, policy, 22, &[], &[([0; 32], debit)])?;
                let id = nacre_state::object_id(&tx.id(), index as u16, 0, 7);
                state.open_bounty(id, sender, *open, terms.deposit_rate)?;
                Ok(BountyStep {
                    keys: vec![Key::Account(sender), Key::Bounty(id)],
                    reveal: None,
                })
            }
            BountyAction::Reveal(id, test) => {
                let current = state
                    .bounty(*id)?
                    .ok_or(Error::InvalidValue("unknown bounty"))?;
                if current.revealed
                    || self.height <= current.terms.open_until
                    || self.height > current.terms.reveal_by
                    || current.terms.test_commitment != test.hash()
                    || !test.valid_lengths()
                {
                    return Err(Error::InvalidValue("bounty reveal"));
                }
                tx.charge_action(state, policy, 23, &[], &[])?;
                Ok(BountyStep {
                    keys: vec![Key::Bounty(*id)],
                    reveal: Some((*id, current, test)),
                })
            }
            BountyAction::Settle(id) => {
                let current = state
                    .bounty(*id)?
                    .ok_or(Error::InvalidValue("unknown bounty"))?;
                if !current.revealed && self.height <= current.terms.reveal_by {
                    return Err(Error::InvalidValue("unsettleable bounty"));
                }
                let keys = state.settle_bounty(*id, &current, self.height)?;
                let Some(LedgerLeaf::BountyFact(fact)) = state.get(&Key::BountyFact(*id))? else {
                    return Err(Error::InvalidValue("missing bounty settlement fact"));
                };
                let recipients = if fact.refund != 0 {
                    vec![current.creator]
                } else {
                    fact.payees
                        .as_slice()
                        .iter()
                        .map(|payee| payee.account)
                        .collect()
                };
                tx.charge_action(state, policy, 24, &recipients, &[])?;
                Ok(BountyStep { keys, reveal: None })
            }
        }
    }

    /// The order layer verifies the quote on the actual prefix before asking
    /// the private journal to append the signed tag.
    pub fn post_bounty_tag(
        &mut self,
        bounty: Hash,
        tag: BountyTag,
        reserved_work: u128,
    ) -> Result<(), SettlementError> {
        if tag.height != self.height
            || self.reservation.is_some()
            || !self
                .opened
                .get(usize::try_from(tag.position).unwrap_or(usize::MAX))
                .is_some_and(|opening| *opening == (tag.commit, tag.author, Some(bounty)))
        {
            return Err(Error::InvalidValue("bounty tag context").into());
        }
        let record = self
            .ledger
            .bounty(bounty)?
            .ok_or(Error::InvalidValue("unknown bounty"))?;
        if reserved_work > record.terms.test_cost_units {
            return Err(Error::InvalidValue("bounty work ceiling").into());
        }
        Ok(self.ledger.append_bounty_tag(bounty, tag)?)
    }
}
