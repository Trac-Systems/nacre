use nacre_codec::{Decode, List};

use super::*;
use crate::{BountyFact, BountyPayee, BountyRecord, BountyTag, BountyTerms};

/// The ordered suffix supplies the ceiling without decoding bounty leaves.
/// A sparse Fenwick tree gives its size without visiting the suffix. Keys
/// in `counts` are the inclusive ends of the Fenwick ranges, zero-based
/// so the index can also represent a reveal height of u64::MAX.
#[derive(Clone, Debug, Default)]
pub(super) struct WorkIndex {
    pub(super) ids: BTreeSet<Hash>,
    entries: BTreeMap<(u64, Hash), u128>,
    counts: BTreeMap<u64, u64>,
}

impl WorkIndex {
    pub(super) fn insert(&mut self, terms: BountyTerms, id: Hash) {
        if self
            .entries
            .insert((terms.reveal_by, id), terms.test_cost_units)
            .is_none()
        {
            for end in Self::covering_ranges(terms.reveal_by) {
                *self.counts.entry(end).or_default() += 1;
            }
        }
    }

    pub(super) fn remove(&mut self, reveal_by: u64, id: Hash) {
        assert!(self.entries.remove(&(reveal_by, id)).is_some());
        for end in Self::covering_ranges(reveal_by) {
            let count = self.counts.get_mut(&end).expect("bounty count");
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&end);
            }
        }
    }

    fn covering_ranges(height: u64) -> impl Iterator<Item = u64> {
        std::iter::successors(Some(height), |&end| {
            end.checked_add(1).map(|next| end | next)
        })
    }

    fn count_from(&self, mut height: u64) -> u64 {
        let mut count = self.entries.len() as u64;
        while height != 0 {
            count -= self.counts.get(&(height - 1)).copied().unwrap_or_default();
            height &= height - 1;
        }
        count
    }
}

impl Ledger {
    /// Number of live bounty records, including revealed and overdue records.
    pub fn outstanding_bounty_settlements(&self) -> usize {
        self.bounties.ids.len()
    }

    /// Maximum total metered write footprint of a standalone settlement.
    pub const MAX_BOUNTY_SETTLEMENT_WRITE_BYTES: usize = {
        // A maximum account has a Recovery rule wrapping two three-key
        // thresholds of hybrid keys. Pending recovery can carry another such
        // rule and a finish height.
        let threshold_bytes = 1 + 2 + 1 + 3 * (1985 + 2);
        let recovery_rule_bytes = 1 + 2 * threshold_bytes + 4;
        let account_value_bytes = 2 + Account::MIN_ENCODED_LEN + 2 * recovery_rule_bytes + 8;
        let fact_value_bytes = 2 + BountyFact::MIN_ENCODED_LEN + 2 * BountyPayee::MIN_ENCODED_LEN;
        // Deletion bills the old bounty. The fact, depositor and up to two
        // distinct payees bill their new values. The refund pays the depositor.
        (32 + BountyRecord::DECLARED_LEN) + (32 + fact_value_bytes) + 3 * (32 + account_value_bytes)
    };

    pub fn bounty_ids(&self) -> impl Iterator<Item = Hash> + '_ {
        self.bounties.ids.iter().copied()
    }

    pub fn bounty(&self, id: Hash) -> Result<Option<BountyRecord>, Error> {
        match self.get(&LedgerKey::Bounty(id))? {
            Some(LedgerLeaf::Bounty(entry)) => Ok(Some(*entry)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("bounty leaf")),
        }
    }

    /// The greatest frozen work ceiling still reserved for the child.
    pub fn promised_bounty_work(&self, child_height: u64) -> Result<u128, Error> {
        Ok(self
            .bounties
            .entries
            .range((child_height, [0; 32])..)
            .map(|(_, work)| *work)
            .max()
            .unwrap_or_default())
    }

    /// The number of indexed bounty entries the ceiling read will visit.
    pub fn promised_bounty_visits(&self, child_height: u64) -> u64 {
        self.bounties.count_from(child_height)
    }

    #[cfg(test)]
    fn promised_bounty_work_reference(&self, child_height: u64) -> Result<u128, Error> {
        let mut maximum = 0;
        // Settled bounties no longer have live bounty leaves. The child
        // is the next height after the parent whose leaves we read here.
        for key in self.keys.values() {
            if let LedgerKey::Bounty(id) = key {
                let bounty = self
                    .bounty(*id)?
                    .ok_or(Error::InvalidValue("missing bounty"))?;
                if !bounty.revealed && child_height <= bounty.terms.reveal_by {
                    maximum = maximum.max(bounty.terms.test_cost_units);
                }
            }
        }
        Ok(maximum)
    }

    pub(crate) fn open_bounty(
        &mut self,
        id: Hash,
        creator: Hash,
        terms: BountyTerms,
        rate: u128,
    ) -> Result<(), Error> {
        let deposit = BountyRecord::deposit(rate).ok_or(Error::InvalidValue("bounty deposit"))?;
        let mut account = self
            .account(creator)?
            .ok_or(Error::InvalidValue("bounty creator"))?;
        account.balance = terms
            .amount
            .checked_add(deposit)
            .and_then(|debit| account.balance.checked_sub(debit))
            .ok_or(Error::InvalidValue("bounty funding"))?;
        account.locked_deposit = account
            .locked_deposit
            .checked_add(deposit)
            .ok_or(Error::InvalidValue("bounty deposit sum"))?;
        if self.get(&LedgerKey::BountyFact(id))?.is_some() {
            return Err(Error::InvalidValue("reused bounty ID"));
        }
        let record = BountyRecord {
            depositor: creator,
            rate,
            deposit,
            creator,
            terms,
            tags: List::new(Vec::new())?,
            revealed: false,
            gains: List::new(Vec::new())?,
        };
        self.set_bounty(id, record, false)?;
        self.update_account(creator, account)
    }

    pub(crate) fn set_bounty(
        &mut self,
        id: Hash,
        entry: BountyRecord,
        replace: bool,
    ) -> Result<(), Error> {
        let key = LedgerKey::Bounty(id);
        self.write_object(key, LedgerLeaf::Bounty(Box::new(entry)), replace)
    }

    pub(crate) fn append_bounty_tag(&mut self, id: Hash, tag: BountyTag) -> Result<(), Error> {
        let mut entry = self
            .bounty(id)?
            .ok_or(Error::InvalidValue("missing bounty"))?;
        if !entry.accepts_tag(tag.height) {
            return Err(Error::InvalidValue("bounty closed to tags"));
        }
        let mut tags = entry.tags.into_inner();
        tags.push(tag);
        entry.tags = List::new(tags)?;
        self.set_bounty(id, entry, true)
    }

    pub(crate) fn settle_bounty(
        &mut self,
        id: Hash,
        entry: &BountyRecord,
        height: u64,
    ) -> Result<Vec<LedgerKey>, Error> {
        let mut recipients = Vec::new();
        let mut weights = Vec::new();
        for (index, tag) in entry.tags.as_slice().iter().enumerate() {
            let weight = if entry.revealed {
                u64::try_from(entry.gains.as_slice()[index]).unwrap_or(0)
            } else {
                1
            };
            if !entry.revealed || weight >= entry.terms.min_gain {
                recipients.push(tag.author);
                weights.push(weight);
            }
        }
        let refund = if recipients.is_empty() {
            entry.terms.amount
        } else {
            0
        };
        let payees = if recipients.is_empty() {
            Vec::new()
        } else {
            // At most two positive i64 differences fit in a u64 sum.
            let amounts = nacre_rewards::split_reward_with_limit(
                entry.terms.amount,
                &weights,
                weights.iter().sum(),
                2,
            )
            .map_err(|_| Error::InvalidValue("bounty split"))?;
            recipients
                .into_iter()
                .zip(amounts)
                .map(|(account, amount)| BountyPayee { account, amount })
                .collect()
        };
        let mut keys = vec![
            LedgerKey::Bounty(id),
            LedgerKey::BountyFact(id),
            LedgerKey::Account(entry.depositor),
        ];
        for payee in &payees {
            self.credit(payee.account, payee.amount)?;
            keys.push(LedgerKey::Account(payee.account));
        }
        self.credit(entry.creator, refund)?;
        let mut depositor = self
            .account(entry.depositor)?
            .ok_or(Error::InvalidValue("bounty depositor"))?;
        depositor.balance = depositor
            .balance
            .checked_add(entry.deposit)
            .ok_or(Error::InvalidValue("bounty deposit refund"))?;
        depositor.locked_deposit = depositor
            .locked_deposit
            .checked_sub(entry.deposit)
            .ok_or(Error::InvalidValue("bounty deposit balance"))?;
        self.update_account(entry.depositor, depositor)?;
        let fact = BountyFact {
            settled: height,
            revealed: entry.revealed,
            payees: List::new(payees)?,
            refund,
        };
        self.insert(LedgerKey::BountyFact(id), LedgerLeaf::BountyFact(fact))?;
        self.remove_object(LedgerKey::Bounty(id))?;
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms(reveal_by: u64, test_cost_units: u128) -> BountyTerms {
        BountyTerms {
            amount: 1,
            test_commitment: [0; 32],
            test_cost_units,
            min_gain: 1,
            open_until: reveal_by - 1,
            reveal_by,
        }
    }

    fn id(number: u64) -> Hash {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&number.to_le_bytes());
        id
    }

    fn rebuild(ledger: &Ledger, height: u64) -> Ledger {
        let mut loaded = Ledger::new();
        let facts = (1..=height).map(|height| LedgerKey::BountyFact(id(height)));
        for key in ledger.keys.values().copied().chain(facts) {
            if let Some(leaf) = ledger.get(&key).unwrap() {
                let (digest, bytes) = loaded.prepare(&key, &leaf, false).unwrap();
                loaded.put_leaf(key, &leaf, digest, bytes, false).unwrap();
            }
        }
        loaded
    }

    #[test]
    fn maximum_bounty_settlement_writes_include_two_payees() {
        use crate::{AuthRule, PendingRecovery, PublicKey, WeightedKey};

        let threshold = AuthRule::Threshold {
            threshold: 1,
            keys: List::new(
                [1, 2, 3]
                    .map(|byte| WeightedKey {
                        key: Box::new(PublicKey::Hybrid {
                            ml_dsa_65: [byte; 1952],
                            ed25519: [byte; 32],
                        }),
                        weight: 1,
                    })
                    .to_vec(),
            )
            .unwrap(),
        };
        let auth = AuthRule::Recovery {
            primary: Box::new(threshold.clone()),
            recovery: Box::new(threshold),
            delay: 1,
        };
        let pending = PendingRecovery {
            new_auth: auth.clone(),
            finish: 50,
        };
        let account = Account {
            auth_deposit: (auth.encoded_len() - 1986) as u128,
            pending_deposit: pending.encoded_len() as u128,
            auth: Some(auth),
            pending_recovery: Some(pending),
            auth_rate: 1,
            ..Account::with_balance(10_000_000)
        };
        let mut ledger = Ledger::new();
        let [creator, first, second, bounty] = [0, 1, 2, 3].map(id);
        for id in [creator, first, second] {
            ledger
                .insert(
                    LedgerKey::Account(id),
                    LedgerLeaf::Account(Box::new(account.clone())),
                )
                .unwrap();
        }
        let mut terms = terms(23, 7);
        terms.amount = 10;
        ledger.open_bounty(bounty, creator, terms, 1).unwrap();
        let mut record = ledger.bounty(bounty).unwrap().unwrap();
        record.tags = List::new(
            [(1, first), (2, second)]
                .map(|(position, author)| BountyTag {
                    height: 20,
                    position,
                    commit: id(position),
                    author,
                    before: id(10),
                    after: id(11),
                    rules: id(12),
                })
                .to_vec(),
        )
        .unwrap();
        record.revealed = true;
        record.gains = List::new(vec![1, 1]).unwrap();
        ledger.set_bounty(bounty, record.clone(), true).unwrap();
        let before = ledger.clone();
        let keys = ledger.settle_bounty(bounty, &record, 24).unwrap();
        assert_eq!(keys.len(), 5);
        let bytes = keys
            .iter()
            .map(|key| {
                let old = before.get(key).unwrap();
                let new = ledger.get(key).unwrap();
                assert_ne!(old, new);
                new.or(old).unwrap().write_len()
            })
            .sum::<usize>();
        assert_eq!(bytes, 73_150);
        assert_eq!(bytes, Ledger::MAX_BOUNTY_SETTLEMENT_WRITE_BYTES);
    }

    #[test]
    fn bounty_ceiling_matches_spec_across_histories() {
        let creator = id(0);
        let mut ledger = Ledger::new();
        ledger
            .insert(
                LedgerKey::Account(creator),
                LedgerLeaf::Account(Box::new(Account::with_balance(10_000_000))),
            )
            .unwrap();
        let mut seed = 0x879a_f332_cd59_1abe;
        let mut random = || {
            seed = u64::wrapping_add(u64::wrapping_mul(seed, 6364136223846793005), 1);
            seed >> 32
        };
        let mut records = Vec::new();
        let mut saved = None;
        let mut cases = [0; 6];
        let mut settled = [0; 2];
        for height in 1..=240 {
            let n = random();
            let choice = n as usize % 6;
            match choice {
                0 | 1 => {
                    let bounty = id(height);
                    let reveal = height + 1 + random() % 9;
                    ledger
                        .open_bounty(bounty, creator, terms(reveal, n.into()), 1)
                        .unwrap();
                    records.push(bounty);
                }
                2 if !records.is_empty() => {
                    let pos = random() as usize % records.len();
                    let bounty = records[pos];
                    let mut record = ledger.bounty(bounty).unwrap().unwrap();
                    if !record.revealed && height <= record.terms.reveal_by {
                        record.revealed = true;
                        ledger.set_bounty(bounty, record, true).unwrap();
                    } else {
                        settled[usize::from(record.revealed)] += 1;
                        ledger.settle_bounty(bounty, &record, height).unwrap();
                        records.swap_remove(pos);
                    }
                }
                3 => saved = Some((ledger.clone(), records.clone())),
                4 if saved.is_some() => {
                    (ledger, records) = saved.take().unwrap();
                }
                5 => {
                    let loaded = rebuild(&ledger, height);
                    assert_eq!(loaded.root(), ledger.root());
                    assert_eq!(loaded.outstanding_bounty_settlements(), records.len());
                    ledger = loaded;
                }
                _ => continue,
            }
            cases[choice] += 1;
            assert_eq!(ledger.outstanding_bounty_settlements(), records.len());
            for child in [0, height - 1, height, height + 1, u64::MAX] {
                assert_eq!(
                    ledger.promised_bounty_work(child).unwrap(),
                    ledger.promised_bounty_work_reference(child).unwrap(),
                    "height {height}, child {child}",
                );
                let count = records
                    .iter()
                    .filter(|&&id| {
                        let record = ledger.bounty(id).unwrap().unwrap();
                        !record.revealed && child <= record.terms.reveal_by
                    })
                    .count();
                assert_eq!(ledger.promised_bounty_visits(child), count as u64);
            }
        }
        assert!(cases.iter().all(|&count| count > 0), "{cases:?}");
        assert!(settled.iter().all(|&count| count > 0), "{settled:?}");
    }

    #[test]
    fn bounty_ceiling_restores_the_reservation_on_reveal_rollback() {
        let creator = id(0);
        let bounty = id(2);
        let mut ledger = Ledger::new();
        ledger
            .insert(
                LedgerKey::Account(creator),
                LedgerLeaf::Account(Box::new(Account::with_balance(10_000_000))),
            )
            .unwrap();
        let mut terms = terms(23, 7);
        terms.open_until = 20;
        ledger.open_bounty(bounty, creator, terms, 1).unwrap();
        let at_20 = ledger.clone();
        let mut record = ledger.bounty(bounty).unwrap().unwrap();
        record.revealed = true;
        ledger.set_bounty(bounty, record.clone(), true).unwrap();
        let at_21 = rebuild(&ledger, 21);
        assert_eq!(at_21.root(), ledger.root());
        assert_eq!(at_21.bounty(bounty).unwrap(), Some(record.clone()));
        for book in [&ledger, &at_21] {
            assert_eq!(book.outstanding_bounty_settlements(), 1);
            assert_eq!(book.promised_bounty_work(22).unwrap(), 0);
            assert_eq!(book.promised_bounty_visits(22), 0);
        }

        ledger = at_21;
        ledger.settle_bounty(bounty, &record, 22).unwrap();
        assert_eq!(ledger.bounty(bounty).unwrap(), None);
        assert_eq!(ledger.outstanding_bounty_settlements(), 0);
        assert_eq!(ledger.promised_bounty_work(23).unwrap(), 0);
        assert_eq!(ledger.promised_bounty_visits(23), 0);

        ledger = at_20;
        let record = ledger.bounty(bounty).unwrap().unwrap();
        assert_eq!(ledger.outstanding_bounty_settlements(), 1);
        assert!(!record.revealed);
        assert_eq!(record.terms, terms);
        assert_eq!(ledger.promised_bounty_work(21).unwrap(), 7);
        assert_eq!(ledger.promised_bounty_visits(21), 1);
    }

    #[test]
    fn bounty_ceiling_visit_count_is_independent_of_accounts() {
        let mut ledger = Ledger::new();
        for n in 0..10_000 {
            ledger
                .insert(
                    LedgerKey::Account(id(n)),
                    LedgerLeaf::Account(Box::new(Account::with_balance(10_000))),
                )
                .unwrap();
            if n == 9 {
                for (number, reveal, work) in
                    [(1, 19, 99), (2, 20, 72), (3, 21, 33), (4, u64::MAX, 1)]
                {
                    ledger
                        .open_bounty(id(number), id(0), terms(reveal, work), 1)
                        .unwrap();
                }
            }
            if [9, 9999].contains(&n) {
                assert_eq!(ledger.outstanding_bounty_settlements(), 4);
                for (height, count, work) in
                    [(19, 4, 99), (20, 3, 72), (21, 2, 33), (u64::MAX, 1, 1)]
                {
                    assert_eq!(ledger.promised_bounty_visits(height), count);
                    assert_eq!(ledger.promised_bounty_work(height).unwrap(), work);
                    assert_eq!(ledger.promised_bounty_work_reference(height).unwrap(), work);
                }
            }
        }
    }
}
