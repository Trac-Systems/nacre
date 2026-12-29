//! `wallet.safety` (16 Local boundaries): the settled safety exposures and
//! payments of one account, read from the checked holdings. Each entry
//! names its source, state and deadline. A promise (a queued order or a
//! future installment) is reported but never counted as money.

use nacre_codec::{Error, Hash};

use crate::{
    AuthorLot, Clearing, CollectionFact, Ledger, LedgerKey, LedgerLeaf, Order, Pledge,
    RESERVATION_EXPIRY, Reservation, SafetyTerms, VEST_PARTS, VestingPart,
};

/// The disposition of a reservation that is never opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expiry {
    /// A finding for the target exists: the principal returns at expiry.
    Refund,
    /// No finding exists yet: the principal burns at expiry.
    Burn,
}

/// One settled exposure or payment of an account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Obligation {
    /// An author lot (kind 0 award, kind 1 funded repair) with its seven
    /// parts from the original obligation. Paid parts precede `next`.
    Lot {
        commit: Hash,
        lot: AuthorLot,
        kind: u8,
        parts: [VestingPart; VEST_PARTS],
        paid: u128,
    },
    /// An author pledge with its single return height.
    Pledge {
        commit: Hash,
        pledge: Pledge,
        returns: u64,
    },
    /// An open reporter reservation: the last opening height and expiry.
    Reservation {
        id: Hash,
        reservation: Reservation,
        open_until: u64,
        expires: u64,
        disposition: Expiry,
    },
    /// A fund order for this recipient with its place in line.
    Order {
        sequence: u128,
        order: Order,
        ahead: u128,
    },
    /// A collection on a finding this account filed.
    Found { commit: Hash, fact: CollectionFact },
    /// A collection on this author's edit.
    Seized { commit: Hash, fact: CollectionFact },
    /// A clearing edit of this author and its repair funding.
    Repair { commit: Hash, clearing: Clearing },
}

impl Ledger {
    /// The checked safety holdings of `account`: live holdings in
    /// state-key order, then collection and clearing facts.
    pub fn safety_obligations(&self, account: Hash) -> Result<Vec<Obligation>, Error> {
        let terms: SafetyTerms = *self
            .safety_terms()
            .ok_or(Error::InvalidValue("founding money terms required"))?;
        let head = self.order_queue()?.map_or(0, |queue| queue.head);
        // Live holdings, then the permanent collection and clearing facts.
        let mut keys: Vec<_> = self.keys().collect();
        keys.extend(self.fact_keys(31)?);
        keys.extend(self.fact_keys(37)?);
        let mut obligations = Vec::new();
        for key in keys {
            let Some(leaf) = self.get(&key)? else {
                continue;
            };
            let obligation = match (key, leaf) {
                (LedgerKey::AuthorLot { commit, kind }, LedgerLeaf::AuthorLot(lot))
                    if lot.author == account =>
                {
                    let parts = lot.parts(&terms)?;
                    let paid = parts[..usize::from(lot.next)]
                        .iter()
                        .try_fold(0u128, |sum, part| sum.checked_add(part.amount))
                        .ok_or(Error::InvalidValue("lot amount"))?;
                    Obligation::Lot {
                        commit,
                        lot,
                        kind,
                        parts,
                        paid,
                    }
                }
                (LedgerKey::Pledge(commit), LedgerLeaf::Pledge(pledge))
                    if pledge.author == account =>
                {
                    let returns = if pledge.landed {
                        terms.review_end(pledge.landing)
                    } else {
                        pledge
                            .landing
                            .checked_add(1)
                            .ok_or(nacre_rewards::Error::Arithmetic)
                    }
                    .map_err(|_| Error::InvalidValue("pledge return height"))?;
                    Obligation::Pledge {
                        commit,
                        pledge,
                        returns,
                    }
                }
                (LedgerKey::Reservation(id), LedgerLeaf::Reservation(reservation))
                    if reservation.reporter == account =>
                {
                    let expires = reservation
                        .posted
                        .checked_add(RESERVATION_EXPIRY)
                        .ok_or(Error::InvalidValue("reservation expiry"))?;
                    let disposition = if self.collection(reservation.target.commit)?.is_some() {
                        Expiry::Refund
                    } else {
                        Expiry::Burn
                    };
                    Obligation::Reservation {
                        id,
                        reservation: *reservation,
                        open_until: expires - 1,
                        expires,
                        disposition,
                    }
                }
                (LedgerKey::Order { sequence }, LedgerLeaf::Order(order))
                    if order.recipient == account =>
                {
                    Obligation::Order {
                        sequence,
                        order,
                        ahead: sequence.saturating_sub(head),
                    }
                }
                (LedgerKey::Collection(commit), LedgerLeaf::Collection(fact)) => {
                    if fact.reporter == account {
                        obligations.push(Obligation::Found { commit, fact });
                    }
                    let author = self
                        .accepted_commit(commit)?
                        .map(|accepted| accepted.author);
                    if author != Some(account) {
                        continue;
                    }
                    Obligation::Seized { commit, fact }
                }
                (LedgerKey::Clearing(commit), LedgerLeaf::Clearing(clearing))
                    if clearing.author == account =>
                {
                    Obligation::Repair { commit, clearing }
                }
                _ => continue,
            };
            obligations.push(obligation);
        }
        Ok(obligations)
    }
}
