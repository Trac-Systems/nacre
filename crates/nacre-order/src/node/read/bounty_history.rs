//! Bounty projection from the selected branch's immutable settlement snapshots.

use nacre_codec::List;
use nacre_ledger::{
    AuthorityPolicy, BountyFact, BountyRecord, BountyTag, LedgerKey, LedgerLeaf, Outcome, SignedTx,
    UnsignedTx,
};

use super::*;
use crate::node::BountyTagCheck;

pub struct BountyHistory {
    pub at: At,
    pub opened: At,
    pub trial_blocks: u64,
    pub window: u64,
    pub revealed_at: Option<At>,
    pub settled: Option<At>,
    pub terms: nacre_ledger::BountyTerms,
    pub tags: Vec<BountyTagHistory>,
    pub refund: Option<u128>,
}

pub struct BountyTagHistory {
    pub tag: BountyTag,
    pub gain: Option<i64>,
    pub paid: Option<u128>,
}

impl<D> ReadPin<'_, D> {
    /// Price the existing tags and the proposed pair with the same worst
    /// test as landing. The child remains private to the local check.
    pub fn bounty_tag_check(
        &self,
        id: Hash,
        parent: &Manifest,
        child: &Manifest,
        workspace: u128,
    ) -> Result<BountyTagCheck> {
        require(
            parent.model_hash() == self.release().point.model,
            "bounty tag parent",
        )?;
        self.bounty_tag_plan(id)?
            .price(self.env, parent, child, workspace)
    }

    /// The branch reads of [`Self::bounty_tag_check`]. The endpoints are
    /// priced later, with the caller's lock released.
    pub fn bounty_tag_plan(&self, id: Hash) -> Result<BountyTagPlan> {
        let leaf = self
            .ledger()
            .ledger()
            .get(&nacre_ledger::LedgerKey::Bounty(id))?
            .ok_or(Failure::NotFound)?;
        let digest = h(HashContext::StateValue, &leaf.encode_to_vec());
        let nacre_ledger::LedgerLeaf::Bounty(record) = leaf else {
            return Err(Failure::Unverified);
        };
        // This escrow still exists, so checking its dates needs no reveal body.
        let history = self.bounty_history(id, &mut 0)?;
        let landing = self.next_registration()?.trial.heights.b;
        let earliest = history
            .opened
            .height
            .checked_add(history.trial_blocks)
            .ok_or(crate::ARITHMETIC)?;
        let compatible =
            bounty::check_schedule(&self.entry.state.upgrades, &record.terms, self.order).is_ok();
        Ok(BountyTagPlan {
            id,
            digest,
            record,
            landing,
            earliest,
            compatible,
        })
    }
}

/// One live escrow's tag terms on a pinned head.
pub struct BountyTagPlan {
    id: Hash,
    digest: Hash,
    record: Box<BountyRecord>,
    landing: u64,
    earliest: u64,
    compatible: bool,
}

impl BountyTagPlan {
    /// Price the existing tags and the proposed pair with the same worst
    /// test as landing.
    pub(in crate::node) fn price(
        &self,
        env: &Environment,
        parent: &Manifest,
        child: &Manifest,
        workspace: u128,
    ) -> Result<BountyTagCheck> {
        let Self {
            id,
            digest,
            ref record,
            landing,
            earliest,
            compatible,
        } = *self;
        let memory = capacity::MemoryAllowance::new(Some(workspace));
        let mut work = bounty::price(parent, &bounty::WORST_TEST)?
            .checked_add(bounty::price(child, &bounty::WORST_TEST)?)
            .ok_or(crate::ARITHMETIC)?;
        for tag in record.tags.as_slice() {
            for endpoint in [tag.before, tag.after] {
                let manifest = bounty::load_live(env, endpoint, &mut Some(memory))?;
                work = work
                    .checked_add(bounty::price(&manifest, &bounty::WORST_TEST)?)
                    .ok_or(crate::ARITHMETIC)?;
            }
        }
        Ok(BountyTagCheck {
            id,
            record: digest,
            landing,
            work,
            compatible,
            eligible: compatible
                && landing >= earliest
                && record.accepts_tag(landing)
                && work <= record.terms.test_cost_units,
        })
    }
}

impl<D> ReadPin<'_, D> {
    /// Bounty state and checked history, even after the escrow is removed.
    /// The byte budget applies to same-block reveal and settlement recovery.
    pub fn bounty_history(&self, id: Hash, remaining: &mut u64) -> Result<BountyHistory> {
        let current = self.ledger().ledger();
        let fact = match current.get(&LedgerKey::BountyFact(id))? {
            Some(LedgerLeaf::BountyFact(fact)) => Some(fact),
            None => None,
            Some(_) => return Err(Failure::Unverified),
        };
        let (last_live, mut record) = match &fact {
            Some(fact) => {
                let prior = fact.settled.checked_sub(1).ok_or(Failure::Unverified)?;
                require(
                    current.bounty(id)?.is_none(),
                    "settled bounty has live escrow",
                )?;
                (
                    prior,
                    self.bounty_at(id, prior)?.ok_or(Failure::MissingData)?,
                )
            }
            None => (
                self.at().height,
                current.bounty(id)?.ok_or(Failure::NotFound)?,
            ),
        };
        let opened = self.bounty_boundary(0, last_live, |height| {
            Ok(self.bounty_at(id, height)?.is_some())
        })?;
        let original = self.bounty_at(id, opened)?.ok_or(Failure::MissingData)?;
        require(
            original.terms == record.terms
                && original.creator == record.creator
                && original.tags.as_slice().is_empty()
                && !original.revealed,
            "original bounty terms",
        )?;
        let parameters = self.transaction_parameters_at(opened)?;
        let term = |file, name| {
            let value = parameters.value(file, name).ok_or(Failure::Unverified)?;
            u64::try_from(value).map_err(|_| Failure::Unverified)
        };
        let trial_blocks = term(6, "TrialBlocks")?;
        let window = term(8, "BountyWindow")?;
        let earliest = opened
            .checked_add(trial_blocks)
            .ok_or(Failure::Unverified)?;
        let last = earliest.checked_add(window).ok_or(Failure::Unverified)?;
        require(
            earliest <= original.terms.open_until && original.terms.reveal_by <= last,
            "frozen bounty deadlines",
        )?;

        let revealed_at = if record.revealed {
            Some(self.bounty_boundary(opened, last_live, |height| {
                Ok(self
                    .bounty_at(id, height)?
                    .ok_or(Failure::MissingData)?
                    .revealed)
            })?)
        } else if let Some(fact) = &fact
            && fact.revealed
        {
            self.recover_bounty_reveal(id, fact, &mut record, remaining)?;
            Some(fact.settled)
        } else {
            None
        };

        if let Some(height) = revealed_at {
            require(
                record.terms.open_until < height && height <= record.terms.reveal_by,
                "bounty reveal height",
            )?;
        }
        for tag in record.tags.as_slice() {
            self.check_historical_tag(id, tag, earliest)?;
        }
        if let Some(fact) = &fact {
            require(
                if fact.revealed {
                    revealed_at.is_some_and(|height| height <= fact.settled)
                } else {
                    fact.settled > record.terms.reveal_by
                },
                "bounty settlement height",
            )?;
        }
        let credits = fact
            .as_ref()
            .map(|fact| fact.tag_credits(&record))
            .transpose()?;
        let tags = record
            .tags
            .as_slice()
            .iter()
            .enumerate()
            .map(|(index, &tag)| BountyTagHistory {
                tag,
                gain: record.gains.as_slice().get(index).copied(),
                paid: credits.as_ref().map(|amounts| amounts[index]),
            })
            .collect();

        Ok(BountyHistory {
            at: self.at(),
            opened: self.ancestor(opened)?,
            trial_blocks,
            window,
            terms: original.terms,
            revealed_at: revealed_at
                .map(|height| self.ancestor(height))
                .transpose()?,
            settled: fact
                .as_ref()
                .map(|fact| self.ancestor(fact.settled))
                .transpose()?,
            tags,
            refund: fact.map(|fact| fact.refund),
        })
    }

    fn bounty_at(&self, id: Hash, height: u64) -> Result<Option<BountyRecord>> {
        Ok(self.entry_at(height)?.state.ledger.ledger().bounty(id)?)
    }

    // The open interval has no deletion before last_live. Within that
    // interval the first reveal also remains visible through last_live.
    fn bounty_boundary(
        &self,
        mut lo: u64,
        mut hi: u64,
        mut present: impl FnMut(u64) -> Result<bool>,
    ) -> Result<u64> {
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if present(mid)? {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Ok(lo)
    }

    fn check_historical_tag(&self, id: Hash, tag: &BountyTag, earliest: u64) -> Result<()> {
        let block = self.activity_block(tag.height, &mut 16_384)?;
        let target = block
            .targets
            .get(usize::try_from(tag.position).map_err(|_| Failure::Unverified)?)
            .ok_or(Failure::Unverified)?;
        let fact = self
            .ledger()
            .ledger()
            .accepted_commit(tag.commit)?
            .ok_or(Failure::Unverified)?;
        require(
            tag.height >= earliest
                && target.commit == tag.commit
                && target.before == tag.before
                && target.after == tag.after
                && target.rules == tag.rules
                && fact.author == tag.author
                && fact.bounty == Some(id),
            "historical bounty tag",
        )
    }

    fn recover_bounty_reveal(
        &self,
        id: Hash,
        fact: &BountyFact,
        record: &mut BountyRecord,
        remaining: &mut u64,
    ) -> Result<()> {
        let height = fact.settled;
        let entry = self.entry_at(height)?;
        let policy = AuthorityPolicy::from_table(self.transaction_parameters_at(height)?)?;
        let mut gains = None;
        for index in 0..entry.state.receipts.len() {
            let row = self.history_transaction(height, index)?;
            if row.receipt.outcome != Outcome::Success {
                continue;
            }
            *remaining = remaining
                .checked_sub(row.signed_len() as u64)
                .ok_or(Failure::RateLimited)?;
            let raw = row.signed()?;
            let mut reader = Reader::new(&raw);
            let signed = SignedTx::read(&mut reader, policy)?;
            require(
                reader.remaining() == 0 && signed.identity() == (row.receipt.tx_id, row.sender),
                "historical bounty transaction",
            )?;
            if !signed.tags().iter().any(|tag| matches!(tag, 23 | 24)) {
                continue;
            }
            let tx = UnsignedTx::read(signed.core, policy)?;
            if let Some(test) = tx.bounty_reveal(id) {
                require(gains.is_none(), "repeated bounty reveal")?;
                gains = Some(super::super::bounty::historical_gains(
                    self.env, self.order, record, test,
                )?);
            }
            if tx.settles_bounty(id) {
                record.gains = List::new(gains.ok_or(Failure::Unverified)?)?;
                record.revealed = true;
                return Ok(());
            }
        }
        Err(Failure::MissingData)
    }
}
