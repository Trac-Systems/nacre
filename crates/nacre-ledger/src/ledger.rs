use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use nacre_codec::{Encode, Error, Hash, VarU64};
use nacre_rewards::{SafetyTerms, VestingPart, next_positive_part};
use nacre_state::{Key, LedgerProof, StateTree};

use crate::objects::*;
use crate::{
    AcceptedCommit, Account, AuthorLot, BountyRecord, Clearing, CollectionFact, DueEvent,
    DueSubject, ImmatureCredit, LedgerKey, LedgerLeaf, Order, Pledge, ProposalEntry, Queue,
    Reservation, SessionEntry,
};

mod bounty;
mod coverage;
mod mining;
pub use coverage::SAFETY_GENERATOR;
pub use mining::MiningGrantEntry;

/// A reservation expires at the start of posted + 33.
pub const RESERVATION_EXPIRY: u64 = 33;

/// Live account roles that block CloseAccount, derived from the holdings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoleCounts {
    /// Positive author lots (space 27).
    pub lots: u64,
    /// Held author pledges (space 29).
    pub pledges: u64,
    /// Open reporter reservations (space 30).
    pub reservations: u64,
    /// Live fund orders by recipient (space 39).
    pub orders: u64,
    /// Original immature credits by payee (space 17).
    pub credits: u64,
}

impl RoleCounts {
    pub fn blocks_close(&self) -> bool {
        self.lots + self.pledges + self.reservations + self.orders + self.credits > 0
    }
}

type IndexChange<K, V> = (K, Option<V>, Option<V>);

/// Derived entries changed by one money operation, in key order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SafetyIndices {
    pub roles: Vec<IndexChange<Hash, RoleCounts>>,
    pub open_reservations: Vec<IndexChange<(Hash, Hash), Hash>>,
    pub live_orders: Vec<IndexChange<(u8, Hash), u128>>,
    pub due: Vec<IndexChange<(u64, u8, Key), LedgerKey>>,
    pub credit_unlocks: Vec<IndexChange<(Hash, u64), ()>>,
}

fn index_changes<K: Ord + Copy, V: Eq + Copy>(
    keys: BTreeSet<K>,
    before: impl Fn(&K) -> Option<V>,
    after: impl Fn(&K) -> Option<V>,
) -> Vec<IndexChange<K, V>> {
    keys.into_iter()
        .filter_map(|key| {
            let (before, after) = (before(&key), after(&key));
            (before != after).then_some((key, before, after))
        })
        .collect()
}

pub type ActiveProvider = (Stored<Provider>, Stored<Stake>);

/// The checked layer over the sparse state tree. The typed preimage index is
/// derived from ledger entries and detects distinct IDs at one state-key
/// digest. Only the sparse root is committed.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    tree: StateTree,
    // Only live financial keys. Permanent facts keep their preimages
    // directly in shared sparse leaves, outside all balance/due scans.
    keys: BTreeMap<Key, LedgerKey>,
    due: BTreeMap<(u64, u8, Key), LedgerKey>,
    credit_unlocks: BTreeSet<(Hash, u64)>,
    bounties: Arc<bounty::WorkIndex>,
    // Derived from successful provider rotations on this branch.
    pub(crate) provider_retired: Arc<BTreeMap<Hash, Arc<BTreeSet<Vec<u8>>>>>,
    pub(crate) seals: crate::exam::SealIndex,
    // Derived from live space 30 and uncanceled space 39 leaves.
    open_reservations: BTreeMap<(Hash, Hash), Hash>,
    live_orders: BTreeMap<(u8, Hash), u128>,
    role_counts: BTreeMap<Hash, RoleCounts>,
    // The founding money terms of this branch, bound by the first journal.
    safety: Option<SafetyTerms>,
    // Keys written or deleted while recording one operation's delta.
    touched: Option<Vec<LedgerKey>>,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A replayed height retains the producer payment, its maturity indexes,
    /// and a permanent block fact even when its transaction list is empty.
    pub fn replay_capacity_bytes(
        blocks: u128,
        transactions: u128,
        maturity: u128,
        producers: u128,
    ) -> u128 {
        let entries = producers
            .saturating_add(blocks.min(maturity))
            .saturating_add(transactions);
        Self::replay_tree_growth_bytes(blocks, transactions).saturating_add(
            Self::replay_index_growth_bytes(blocks.saturating_mul(entries)),
        )
    }

    /// Retained copy-on-write paths for producer settlement and actions.
    pub fn replay_tree_growth_bytes(blocks: u128, actions: u128) -> u128 {
        blocks
            .saturating_mul(4)
            .saturating_add(actions.saturating_mul(4))
            .saturating_mul(StateTree::path_capacity_bytes() + 256)
    }

    /// New ledger indexes across the retained branch snapshots.
    pub fn replay_index_growth_bytes(entries: u128) -> u128 {
        let index = 2 * (size_of::<(Key, LedgerKey)>() + size_of::<((u64, u8, Key), LedgerKey)>());
        entries.saturating_mul(index as u128 + Self::role_index_entry_bytes())
    }

    pub fn snapshot_capacity_bytes(
        leaves: u128,
        branches: u128,
        keys: u128,
        due: u128,
        role_holdings: u128,
        tree_bytes: u128,
        largest_leaf: u128,
    ) -> u128 {
        let key_entry = 2 * (size_of::<(Key, LedgerKey)>() + 16) as u128;
        let due_entry = 2 * (size_of::<((u64, u8, Key), LedgerKey)>() + 16) as u128;
        // Due validation can group mining events by owner while the new
        // sparse tree and its indexes remain live.
        let events = due * (2 * size_of::<nacre_rules::grants::GrantEvent>() + 128) as u128;
        (leaves + branches) * StateTree::node_capacity_bytes()
            + keys * key_entry
            + due * due_entry
            + role_holdings * Self::role_index_entry_bytes()
            + events
            + tree_bytes
            + 4 * largest_leaf
            + StateTree::path_capacity_bytes()
    }

    pub fn clone_index_bytes(&self) -> u128 {
        2 * (self.keys.len() * size_of::<(Key, LedgerKey)>()
            + self.due.len() * size_of::<((u64, u8, Key), LedgerKey)>()) as u128
            + self.role_counts.len() as u128 * Self::role_index_entry_bytes()
    }

    fn role_index_entry_bytes() -> u128 {
        2 * (size_of::<(Hash, RoleCounts)>() + 16) as u128
    }

    /// Estimated resident bytes for the ledger, facts, seals and novelty.
    pub fn capacity_bytes(&self, seen: &mut impl nacre_codec::SeenAddresses) -> [u128; 4] {
        let (tree, facts) = self.tree.capacity_bytes(seen);
        let keys = self.keys.len() * (size_of::<(Key, LedgerKey)>() + 24);
        let due = self.due.len() * (size_of::<((u64, u8, Key), LedgerKey)>() + 24);
        let mut retired = 0;
        if seen.insert(Arc::as_ptr(&self.provider_retired) as usize) {
            retired += self.provider_retired.len() * 64;
            for keys in self.provider_retired.values() {
                if seen.insert(Arc::as_ptr(keys) as usize) {
                    retired += keys.iter().map(|key| key.capacity() + 48).sum::<usize>();
                }
            }
        }
        let (seals, novelty) = self.seals.capacity_bytes(seen);
        [
            tree + keys as u128
                + due as u128
                + retired as u128
                + self.role_counts.len() as u128 * Self::role_index_entry_bytes(),
            facts,
            seals,
            novelty,
        ]
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    /// Write the canonical ledger stream from 12 §4.2, including permanent facts.
    pub fn write_snapshot(&self, mut out: impl std::io::Write) -> std::io::Result<()> {
        let mut count = 0u64;
        self.tree.visit_leaves(|_, _, _| {
            count = count
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("snapshot leaf count"))?;
            Ok::<_, std::io::Error>(())
        })?;
        out.write_all(&[1, 0])?;
        out.write_all(&count.to_le_bytes())?;
        let mut prefix = Vec::new();
        let mut key = Vec::new();
        self.tree.visit_leaves(|digest, preimage, value| {
            let raw = match preimage {
                Some(raw) => raw,
                None => {
                    key.clear();
                    self.keys
                        .get(digest)
                        .ok_or_else(|| std::io::Error::other("missing ledger key"))?
                        .encode(&mut key);
                    &key
                }
            };
            let (&space, id) = raw
                .split_first()
                .ok_or_else(|| std::io::Error::other("missing ledger space"))?;
            if id.len() > LedgerKey::snapshot_id_limit(space) || value.len() > 1 << 20 {
                return Err(std::io::Error::other("snapshot leaf length"));
            }
            prefix.clear();
            space.encode(&mut prefix);
            VarU64(id.len() as u64).encode(&mut prefix);
            prefix.extend_from_slice(id);
            VarU64(value.len() as u64).encode(&mut prefix);
            out.write_all(&prefix)?;
            out.write_all(value)
        })
    }

    fn checked_key(&self, key: &LedgerKey) -> Result<Key, Error> {
        let digest = key.state_key();
        if self
            .keys
            .get(&digest)
            .is_some_and(|existing| existing != key)
            || self
                .tree
                .key_preimage(&digest)
                .is_some_and(|bytes| bytes != key.encode_to_vec())
        {
            return Err(Error::InvalidValue("ledger state-key collision"));
        }
        Ok(digest)
    }

    pub fn get(&self, key: &LedgerKey) -> Result<Option<LedgerLeaf>, Error> {
        let digest = self.checked_key(key)?;
        self.tree
            .get(&digest)
            .map(|bytes| LedgerLeaf::decode_exact_for(key, bytes))
            .transpose()
    }

    /// Typed keys of the checked state, in state-key order.
    pub fn keys(&self) -> impl Iterator<Item = LedgerKey> + '_ {
        self.keys.values().copied()
    }

    /// Typed keys of the permanent facts in `space`, in state-key order.
    pub fn fact_keys(&self, space: u8) -> Result<Vec<LedgerKey>, Error> {
        let mut keys = Vec::new();
        self.tree.visit_leaves(|_, preimage, _| {
            if let Some(raw) = preimage.filter(|raw| raw.first() == Some(&space)) {
                keys.push(nacre_codec::Decode::decode_exact(raw)?);
            }
            Ok::<_, Error>(())
        })?;
        Ok(keys)
    }

    pub fn prove(&self, key: &LedgerKey) -> Result<LedgerProof, Error> {
        self.tree.prove_ledger(&self.checked_key(key)?)
    }

    pub fn account(&self, account: Hash) -> Result<Option<Account>, Error> {
        match self.get(&LedgerKey::Account(account))? {
            Some(LedgerLeaf::Account(body)) => Ok(Some(*body)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("account leaf")),
        }
    }

    pub fn spendable(&self, account: Hash) -> Result<u128, Error> {
        Ok(self.account(account)?.map_or(0, |body| body.balance))
    }

    /// Original provider stakes backing a funded, unexpired tab at this
    /// settled service anchor.
    pub fn eligible_service_stakes(&self, height: u64) -> Result<BTreeMap<Hash, Stake>, Error> {
        let mut providers = BTreeSet::new();
        let mut stakes = BTreeMap::new();
        for key in self
            .keys
            .values()
            .filter(|key| matches!(key, LedgerKey::Tab(_)))
        {
            if let Some(LedgerLeaf::Tab(tab)) = self.get(key)?
                && tab.body.deposit != 0
                && height < tab.body.expiry
                && providers.insert(tab.body.provider)
                && let Some((provider, stake)) = self.active_provider(tab.body.provider, height)?
            {
                stakes.insert(provider.body.stake, stake.body);
            }
        }
        Ok(stakes)
    }

    pub fn session(&self, account: Hash, key_id: u32) -> Result<Option<SessionEntry>, Error> {
        match self.get(&LedgerKey::Session { account, key_id })? {
            Some(LedgerLeaf::Session(entry)) => Ok(Some(*entry)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("session leaf")),
        }
    }

    pub fn proposal(&self, id: Hash) -> Result<Option<ProposalEntry>, Error> {
        match self.get(&LedgerKey::Proposal(id))? {
            Some(LedgerLeaf::Proposal(entry)) => Ok(Some(*entry)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("proposal leaf")),
        }
    }

    pub(crate) fn write_proposal(
        &mut self,
        entry: ProposalEntry,
        replace: bool,
    ) -> Result<(), Error> {
        let key = LedgerKey::Proposal(entry.proposal.hash());
        let (digest, bytes) =
            self.prepare(&key, &LedgerLeaf::Proposal(Box::new(entry)), replace)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    pub(crate) fn schedule_proposal(
        &mut self,
        id: Hash,
        when: u64,
        refund: bool,
    ) -> Result<(), Error> {
        let entry = self
            .proposal(id)?
            .ok_or(Error::InvalidValue("missing proposal"))?;
        if entry.principal == 0 {
            return Err(Error::InvalidValue("paid proposal"));
        }
        let event = if refund {
            DueEvent::RefundProposal {
                amount: entry.principal,
                recipient: entry.proposer,
            }
        } else {
            DueEvent::BurnProposal {
                amount: entry.principal,
                recipient: [0; 32],
            }
        };
        let key = LedgerKey::Proposal(id).due_key(when)?;
        let (digest, bytes) = self.prepare(&key, &LedgerLeaf::Due(event), false)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    /// Queue the refund when a private fixture advances its governance clock.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_schedule_proposal_refund(&mut self, id: Hash, when: u64) -> Result<(), Error> {
        self.schedule_proposal(id, when, true)
    }

    pub(crate) fn release_proposal(
        &mut self,
        id: Hash,
    ) -> Result<crate::settlement::WalletEvent, Error> {
        use crate::settlement::{WalletEvent, WalletKind};
        let entry = self
            .proposal(id)?
            .ok_or(Error::InvalidValue("missing proposal"))?;
        if entry.principal != 0 {
            return Err(Error::InvalidValue("unpaid proposal principal"));
        }
        let mut account = self
            .account(entry.depositor)?
            .ok_or(Error::InvalidValue("proposal depositor"))?;
        account.locked_deposit = account
            .locked_deposit
            .checked_sub(entry.deposit)
            .ok_or(Error::InvalidValue("proposal storage lock"))?;
        account.balance = account
            .balance
            .checked_add(entry.deposit)
            .ok_or(Error::InvalidValue("proposal storage refund"))?;
        self.update_account(entry.depositor, account)?;
        let key = LedgerKey::Proposal(id).state_key();
        self.tree.delete(&key);
        self.keys.remove(&key);
        Ok(WalletEvent::native(
            WalletKind::DepositReturn,
            Some(id),
            entry.depositor,
            entry.deposit,
            None,
        ))
    }

    pub(crate) fn write_session(
        &mut self,
        account: Hash,
        key_id: u32,
        entry: SessionEntry,
        replace: bool,
    ) -> Result<(), Error> {
        let key = LedgerKey::Session { account, key_id };
        let (digest, bytes) = self.prepare(&key, &LedgerLeaf::Session(Box::new(entry)), replace)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    /// Install a checked session entry directly. Fixtures use this without
    /// the granting transaction and its deposit posting.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_write_session(
        &mut self,
        account: Hash,
        key_id: u32,
        entry: SessionEntry,
    ) -> Result<(), Error> {
        entry.validate()?;
        self.write_session(account, key_id, entry, false)
    }

    pub(crate) fn delete_session(&mut self, account: Hash, key_id: u32) -> Result<(), Error> {
        let key = LedgerKey::Session { account, key_id };
        let digest = self.checked_key(&key)?;
        if self.keys.remove(&digest).is_none() {
            return Err(Error::InvalidValue("missing session"));
        }
        self.tree.delete(&digest);
        Ok(())
    }

    pub fn provider(&self, owner: Hash) -> Result<Option<Stored<Provider>>, Error> {
        match self.get(&LedgerKey::Provider(owner))? {
            Some(LedgerLeaf::Provider(entry)) => Ok(Some(*entry)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("provider leaf")),
        }
    }

    pub fn stake(&self, id: Hash) -> Result<Option<Stored<Stake>>, Error> {
        match self.get(&LedgerKey::Stake(id))? {
            Some(LedgerLeaf::Stake(stake)) => Ok(Some(*stake)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("stake leaf")),
        }
    }

    /// The live record and its qualifying exclusive stake at a service height.
    pub fn active_provider(
        &self,
        owner: Hash,
        height: u64,
    ) -> Result<Option<ActiveProvider>, Error> {
        let Some(record) = self.provider(owner)? else {
            return Ok(None);
        };
        if record.body.status != 0 || height >= STAKE_EXIT {
            return Ok(None);
        }
        Ok(self
            .provider_stake(owner, record.body.stake)?
            .map(|stake| (record, stake)))
    }

    pub fn provider_stake(&self, owner: Hash, id: Hash) -> Result<Option<Stored<Stake>>, Error> {
        Ok(self.stake(id)?.filter(|stake| {
            stake.body.owner == owner
                && stake.depositor == owner
                && stake.body.provider
                && stake.body.amount >= PROVIDER_BOND
                && stake.body.release.is_none()
        }))
    }

    /// Every live space 12 tab, in state-key order.
    pub fn tabs(&self) -> impl Iterator<Item = Result<(Hash, Stored<Tab>), Error>> + '_ {
        self.keys.values().filter_map(move |key| match key {
            LedgerKey::Tab(id) => Some(match self.get(key) {
                Ok(Some(LedgerLeaf::Tab(tab))) => Ok((*id, *tab)),
                Ok(_) => Err(Error::InvalidValue("tab leaf")),
                Err(error) => Err(error),
            }),
            _ => None,
        })
    }

    /// Apply only the record effect of a violation verdict: status 1 and
    /// frozen_until at least `frozen`. Fixtures use this without evidence.
    #[cfg(feature = "fixture-replay")]
    pub fn freeze_provider_fixture(&mut self, owner: Hash, frozen: u64) -> Result<(), Error> {
        let mut entry = self
            .provider(owner)?
            .ok_or(Error::InvalidValue("missing current provider"))?;
        entry.body.status = 1;
        entry.body.frozen = entry.body.frozen.max(frozen);
        self.write_object(
            LedgerKey::Provider(owner),
            LedgerLeaf::Provider(Box::new(entry)),
            true,
        )
    }

    /// Write a coverage prefix directly. Fixtures use this without running
    /// the passing tests; zero removes the record.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_set_coverage(&mut self, key: LedgerKey, covered: u64) -> Result<(), Error> {
        if !matches!(key, LedgerKey::Coverage { .. }) {
            return Err(Error::InvalidValue("coverage key"));
        }
        let present = self.get(&key)?.is_some();
        match (covered, present) {
            (0, false) => Ok(()),
            (0, true) => self.remove_object(key),
            (_, replace) => self.write_object(key, LedgerLeaf::Coverage(covered), replace),
        }
    }

    pub(crate) fn has_stakes(&self) -> bool {
        self.keys
            .values()
            .any(|key| matches!(key, LedgerKey::Stake(_)))
    }

    pub(crate) fn write_provider_verdict(
        &mut self,
        key: LedgerKey,
        verdict: ProviderVerdict,
    ) -> Result<LedgerKey, Error> {
        let due = key.due_key(
            verdict
                .expiry()
                .ok_or(Error::InvalidValue("verdict expiry"))?,
        )?;
        self.put_pair(
            (key, LedgerLeaf::ProviderVerdict(verdict)),
            (
                due,
                LedgerLeaf::Due(DueEvent::ExpireVerdict {
                    amount: 0,
                    recipient: [0; 32],
                }),
            ),
            false,
        )?;
        Ok(due)
    }

    pub(crate) fn provider_sessions(
        &self,
        owner: Hash,
        epoch: u64,
        height: u64,
    ) -> impl Iterator<Item = Result<SessionEntry, Error>> + '_ {
        self.keys.values().filter_map(move |key| match key {
            LedgerKey::Session { account, key_id } if *account == owner => {
                match self.session(owner, *key_id) {
                    Ok(Some(entry))
                        if entry.epoch == epoch && height < entry.grant.expiry_height =>
                    {
                        Some(Ok(entry))
                    }
                    Err(error) => Some(Err(error)),
                    _ => None,
                }
            }
            _ => None,
        })
    }

    pub(crate) fn write_object(
        &mut self,
        key: LedgerKey,
        leaf: LedgerLeaf,
        replace: bool,
    ) -> Result<(), Error> {
        let (digest, bytes) = self.prepare(&key, &leaf, replace)?;
        self.put_leaf(key, &leaf, digest, bytes, replace)?;
        Ok(())
    }

    pub(crate) fn remove_object(&mut self, key: LedgerKey) -> Result<(), Error> {
        let digest = self.checked_key(&key)?;
        if !self.keys.contains_key(&digest) {
            return Err(Error::InvalidValue("missing transaction object"));
        }
        if let LedgerKey::Bounty(id) = key {
            let entry = self
                .bounty(id)?
                .ok_or(Error::InvalidValue("missing bounty"))?;
            let index = Arc::make_mut(&mut self.bounties);
            if !index.ids.remove(&id) {
                return Err(Error::InvalidValue("missing bounty index"));
            }
            if !entry.revealed {
                index.remove(entry.terms.reveal_by, id);
            }
        }
        self.keys.remove(&digest);
        self.tree.delete(&digest);
        Ok(())
    }

    pub(crate) fn change_storage_deposit(
        &mut self,
        depositor: Hash,
        prior: u128,
        next: u128,
    ) -> Result<(), Error> {
        let mut account = self
            .account(depositor)?
            .ok_or(Error::InvalidValue("missing storage depositor"))?;
        if next >= prior {
            let increase = next - prior;
            account.balance = account
                .balance
                .checked_sub(increase)
                .ok_or(Error::InvalidValue("insufficient storage funds"))?;
            account.locked_deposit = account
                .locked_deposit
                .checked_add(increase)
                .ok_or(Error::InvalidValue("storage deposit overflow"))?;
        } else {
            let returned = prior - next;
            account.balance = account
                .balance
                .checked_add(returned)
                .ok_or(Error::InvalidValue("deposit return overflow"))?;
            account.locked_deposit = account
                .locked_deposit
                .checked_sub(returned)
                .ok_or(Error::InvalidValue("missing locked deposit"))?;
        }
        self.update_account(depositor, account)
    }

    /// Check the derived deposit and current-epoch grant counts and count
    /// each spendable, locked and immature amount exactly once.
    pub fn holdings(&self) -> Result<u128, Error> {
        let overflow = Error::InvalidValue("ledger holdings overflow");
        let mut total = 0u128;
        let mut accounts = BTreeMap::new();
        let mut grants = Vec::new();
        let mut deposits = Vec::new();
        let mut mining = Vec::new();
        for key in self.keys.values() {
            let leaf = self
                .get(key)?
                .ok_or(Error::InvalidValue("missing indexed leaf"))?;
            let amount = match (key, leaf) {
                (LedgerKey::Account(id), LedgerLeaf::Account(account)) => {
                    crate::auth::validate_account_funding(&account)?;
                    let amount = account
                        .balance
                        .checked_add(account.auth_deposit)
                        .and_then(|n| n.checked_add(account.pending_deposit))
                        .ok_or(overflow.clone())?;
                    accounts.insert(*id, (account, 0u128, 0u8));
                    amount
                }
                (LedgerKey::Session { account, key_id }, LedgerLeaf::Session(entry)) => {
                    grants.push((
                        *account,
                        *key_id,
                        entry.depositor,
                        entry.epoch,
                        entry.deposit,
                    ));
                    entry.deposit
                }
                (LedgerKey::Proposal(_), LedgerLeaf::Proposal(entry)) => {
                    deposits.push((entry.depositor, entry.deposit));
                    entry
                        .principal
                        .checked_add(entry.deposit)
                        .ok_or(overflow.clone())?
                }
                (_, LedgerLeaf::ImmatureCredit(credit)) => credit.amount,
                (LedgerKey::MiningGrant(owner), LedgerLeaf::MiningGrant(grant)) => {
                    mining.push((*owner, grant.epoch, grant.deposit));
                    grant
                        .view(*owner)
                        .remaining_loss()
                        .map_err(mining::invalid_grant)?
                        .checked_add(grant.deposit)
                        .ok_or(overflow.clone())?
                }
                (_, leaf) if leaf.storage().is_some() => {
                    let (owner, deposit) = leaf.storage().expect("Class D object");
                    deposits.push((owner, deposit));
                    deposit
                        .checked_add(leaf.native_principal()?)
                        .ok_or(overflow.clone())?
                }
                (_, LedgerLeaf::AuthorLot(lot)) => lot.unpaid,
                (_, LedgerLeaf::SafetyFund(balance)) => balance,
                (_, LedgerLeaf::Pledge(pledge)) => pledge.principal,
                (_, LedgerLeaf::Reservation(reservation)) => reservation.principal,
                (
                    _,
                    LedgerLeaf::Due(_)
                    | LedgerLeaf::ProviderVerdict(_)
                    | LedgerLeaf::AcceptedCommit(_)
                    | LedgerLeaf::BlockFact(_)
                    | LedgerLeaf::BountyFact(_)
                    | LedgerLeaf::Collection(_)
                    | LedgerLeaf::CoverageTest(_)
                    | LedgerLeaf::TestOrdinal(_)
                    | LedgerLeaf::Coverage(_)
                    | LedgerLeaf::Behavior(_)
                    | LedgerLeaf::History(_)
                    | LedgerLeaf::Clearing(_)
                    | LedgerLeaf::Queue(_)
                    | LedgerLeaf::Order(_),
                ) => 0,
                _ => return Err(Error::InvalidValue("ledger leaf space")),
            };
            total = total.checked_add(amount).ok_or(overflow.clone())?;
        }
        for (account, key_id, depositor, epoch, deposit) in grants {
            let (owner, _, count) = accounts
                .get_mut(&account)
                .ok_or(Error::InvalidValue("missing session account"))?;
            if key_id >= owner.session_key_next_id
                || epoch > owner.auth_epoch
                || owner.auth.is_none()
            {
                return Err(Error::InvalidValue("session account counters"));
            }
            if epoch == owner.auth_epoch {
                *count = count.checked_add(1).ok_or(overflow.clone())?;
            }
            let (_, locked, _) = accounts
                .get_mut(&depositor)
                .ok_or(Error::InvalidValue("missing session depositor"))?;
            *locked = locked.checked_add(deposit).ok_or(overflow.clone())?;
        }
        for (owner, epoch, deposit) in mining {
            let (body, locked, _) = accounts
                .get_mut(&owner)
                .ok_or(Error::InvalidValue("missing mining grant owner"))?;
            if body.auth.is_none() || epoch > body.auth_epoch {
                return Err(Error::InvalidValue("mining grant epoch"));
            }
            *locked = locked.checked_add(deposit).ok_or(overflow.clone())?;
        }
        for (depositor, deposit) in deposits {
            let (_, locked, _) = accounts
                .get_mut(&depositor)
                .ok_or(Error::InvalidValue("missing storage depositor"))?;
            *locked = locked.checked_add(deposit).ok_or(overflow.clone())?;
        }
        for (account, locked, count) in accounts.into_values() {
            if account
                .auth_deposit
                .checked_add(account.pending_deposit)
                .and_then(|n| n.checked_add(locked))
                != Some(account.locked_deposit)
                || count != account.session_count
            {
                return Err(Error::InvalidValue(
                    "derived account deposits or session count",
                ));
            }
        }
        Ok(total)
    }

    /// Unresolved exam deposits are separate from typed leaf holdings.
    pub fn seal_principal(&self) -> Result<u128, Error> {
        self.seals.principal()
    }

    pub fn seal(&self, id: &Hash) -> Option<&crate::SealEscrow> {
        self.seals.escrow(id)
    }

    pub fn active_exam_seal(&self, id: &Hash) -> Option<&crate::SealEscrow> {
        self.seals.active_escrow(id)
    }

    pub fn next_trial_seals(&self) -> usize {
        self.seals.next_count()
    }

    pub fn exam_openings(&self) -> &[Hash] {
        self.seals.view()
    }

    pub fn exam_openings_at(&self, start: u64) -> &[Hash] {
        self.seals.view_at(start)
    }

    pub fn outstanding(&self) -> Result<u128, Error> {
        self.holdings()?
            .checked_add(self.seal_principal()?)
            .ok_or(Error::InvalidValue("outstanding supply overflow"))
    }

    /// Current implemented close blockers, including all recorded deposits.
    pub(crate) fn check_close(&self, account: Hash, height: u64) -> Result<(), Error> {
        let body = self
            .account(account)?
            .ok_or(Error::InvalidValue("missing closing account"))?;
        if self.seals.blocks_close(account) {
            return Err(Error::InvalidValue("account close seal escrow"));
        }
        if body.pending_recovery.is_some() || body.locked_deposit != body.auth_deposit {
            return Err(Error::InvalidValue(
                "account close deposit or recovery blocker",
            ));
        }
        if self.roles(account)?.blocks_close() {
            return Err(Error::InvalidValue("account close role blocker"));
        }
        for key in self.keys.values() {
            let blocked = match key {
                LedgerKey::Session { account: owner, .. } => {
                    matches!(self.get(key)?, Some(LedgerLeaf::Session(entry)) if entry.depositor == account || (*owner == account && entry.epoch == body.auth_epoch && height < entry.grant.expiry_height))
                }
                LedgerKey::MiningGrant(owner) => *owner == account,
                LedgerKey::ImmatureCredit { .. }
                | LedgerKey::AuthorLot { .. }
                | LedgerKey::Pledge(_)
                | LedgerKey::Reservation(_)
                | LedgerKey::Order { .. } => false,
                _ => self
                    .get(key)?
                    .is_some_and(|leaf| leaf.blocks_close(key, account, height)),
            };
            if blocked {
                return Err(Error::InvalidValue("account close role blocker"));
            }
        }
        Ok(())
    }

    pub(crate) fn debit(&mut self, account: Hash, amount: u128) -> Result<(), Error> {
        if amount == 0 {
            return Ok(());
        }
        let mut body = self
            .account(account)?
            .ok_or(Error::InvalidValue("missing payer account"))?;
        body.balance = body
            .balance
            .checked_sub(amount)
            .ok_or(Error::InvalidValue("insufficient spendable balance"))?;
        self.update_account(account, body)
    }

    pub(crate) fn credit(&mut self, account: Hash, amount: u128) -> Result<(), Error> {
        if amount == 0 {
            return Ok(());
        }
        match self.account(account)? {
            Some(mut body) => {
                body.balance = body
                    .balance
                    .checked_add(amount)
                    .ok_or(Error::InvalidValue("spendable credit overflow"))?;
                self.update_account(account, body)
            }
            None => self.insert(
                LedgerKey::Account(account),
                LedgerLeaf::Account(Box::new(Account::with_balance(amount))),
            ),
        }
    }

    /// Execute supported due postings atomically at height start.
    #[cfg(test)]
    pub(crate) fn process_due(&mut self, height: u64) -> Result<u128, Error> {
        self.process_due_with_proposals(height, &[], |_| {})
    }

    /// Execute the due events of `height`, recording wallet effects.
    pub fn process_due_events(
        &mut self,
        height: u64,
        record: impl FnMut(crate::settlement::WalletEvent),
    ) -> Result<u128, Error> {
        self.process_due_with_proposals(height, &[], record)
    }

    pub(crate) fn process_due_with_proposals(
        &mut self,
        height: u64,
        retiring: &[Hash],
        mut record: impl FnMut(crate::settlement::WalletEvent),
    ) -> Result<u128, Error> {
        let due_events: Vec<_> = self
            .due
            .range(..=(height, u8::MAX, [255; 32]))
            .map(|(index, event)| (*index, *event))
            .collect();
        if due_events
            .first()
            .is_some_and(|((h, _, _), _)| *h != height)
        {
            return Err(Error::InvalidValue("overdue ledger event"));
        }
        if due_events.is_empty() && retiring.is_empty() {
            return Ok(0);
        }
        let mut scratch = self.clone();
        let mut burned = 0u128;
        let mut retired = 0;
        for (index, due) in due_events {
            scratch.due.remove(&index);
            if index.1 == 26 {
                if let Some(closed) = scratch.return_mining_lock(due)? {
                    use crate::settlement::{WalletEvent, WalletKind};
                    for (kind, amount) in [
                        (WalletKind::GrantReturn, closed.returned),
                        (WalletKind::DepositReturn, closed.deposit),
                    ] {
                        if amount > 0 {
                            let grant = Some(closed.grant);
                            record(WalletEvent::native(kind, grant, closed.owner, amount, None));
                        }
                    }
                }
                continue;
            }
            if matches!(index.1, 27 | 29 | 30) {
                let burn = scratch.safety_due(due, &mut record)?;
                burned = burned
                    .checked_add(burn)
                    .ok_or(Error::InvalidValue("safety burn overflow"))?;
                continue;
            }
            let (subject, event) = scratch.due_payment(due)?;
            match event {
                DueEvent::Mature { amount, recipient } => {
                    scratch.credit(recipient, amount)?;
                    scratch.remove_pair(subject, due);
                }
                DueEvent::RefundProposal { amount, recipient }
                | DueEvent::BurnProposal { amount, recipient } => {
                    let LedgerKey::Proposal(id) = subject else {
                        unreachable!("checked subject")
                    };
                    let mut entry = scratch.proposal(id)?.expect("checked subject");
                    entry.principal = 0;
                    if matches!(event, DueEvent::RefundProposal { .. }) {
                        scratch.credit(recipient, amount)?;
                    } else {
                        burned = burned
                            .checked_add(amount)
                            .ok_or(Error::InvalidValue("proposal burn overflow"))?;
                    }
                    scratch.write_proposal(entry, true)?;
                    let key = due.state_key();
                    scratch.tree.delete(&key);
                    scratch.keys.remove(&key);
                    if retiring.contains(&id) {
                        record(scratch.release_proposal(id)?);
                        retired += 1;
                    }
                }
                DueEvent::ExpireVerdict { .. } => scratch.remove_pair(subject, due),
                DueEvent::ReturnMiningLock { .. }
                | DueEvent::Installment { .. }
                | DueEvent::ReturnPledge { .. }
                | DueEvent::ExpireReservation { .. } => unreachable!("checked subject"),
            }
        }
        if retired != retiring.len() {
            return Err(Error::InvalidValue("missing terminal proposal payment"));
        }
        *self = scratch;
        Ok(burned)
    }

    /// The founding closes that the due returns of `height` finished on
    /// `after`, the state produced from this parent by height start. Each
    /// returns the grant's whole remaining principal to its owner.
    pub(crate) fn due_grant_closes(
        &self,
        after: &Ledger,
        height: u64,
    ) -> Result<Vec<crate::settlement::MiningEffect>, Error> {
        let mut closes = Vec::new();
        for key in self
            .due
            .range((height, 26, [0; 32])..=(height, 26, [255; 32]))
            .map(|(_, key)| *key)
        {
            let event = self.mining_event(key)?;
            if after.mining_grant(event.owner)?.is_some() {
                continue;
            }
            let grant = self
                .mining_grant(event.owner)?
                .ok_or(Error::InvalidValue("missing mining return grant"))?;
            closes.push(crate::settlement::MiningEffect::Closed {
                payout: event.owner,
                grant: grant.id,
                returned: grant
                    .view(event.owner)
                    .remaining_loss()
                    .map_err(mining::invalid_grant)?,
            });
        }
        Ok(closes)
    }

    pub(crate) fn wallet_grant_returns(
        &self,
        height: u64,
    ) -> Result<Vec<crate::settlement::WalletEvent>, Error> {
        use crate::settlement::{WalletEvent, WalletKind};

        self.due
            .range((height, 26, [0; 32])..=(height, 26, [255; 32]))
            .map(|(_, key)| {
                let event = self.mining_event(*key)?;
                Ok(WalletEvent::native(
                    WalletKind::GrantRelease,
                    Some(event.grant_id),
                    event.owner,
                    event.amount,
                    Some(event.due),
                ))
            })
            .collect()
    }

    pub fn immature_credits(&self, account: Hash) -> Result<BTreeMap<u64, u128>, Error> {
        self.credit_unlocks
            .range((account, 0)..=(account, u64::MAX))
            .map(|&(_, unlock)| {
                let key = LedgerKey::ImmatureCredit { account, unlock };
                let Some(LedgerLeaf::ImmatureCredit(credit)) = self.get(&key)? else {
                    return Err(Error::InvalidValue("missing immature credit"));
                };
                Ok((unlock, credit.amount))
            })
            .collect()
    }

    /// Check both directions of the derived due index at the settled height.
    /// A holding must have its exact event, and every event must have its
    /// source. An already-due holding cannot survive the height close.
    pub(crate) fn validate_due_index(&self, height: u64) -> Result<(), Error> {
        let mut mining_events = BTreeMap::<Hash, Vec<_>>::new();
        // Each lot, pledge and reservation has exactly one checked event.
        let mut safety_subjects = BTreeSet::new();
        let mut safety_holdings = BTreeSet::new();
        for key in self.keys.values() {
            if let LedgerKey::Due {
                due: scheduled,
                subject_space: DueSubject::AuthorLot | DueSubject::Pledge | DueSubject::Reservation,
                subject_key,
            } = *key
            {
                if scheduled <= height {
                    return Err(Error::InvalidValue("unconsumed due event"));
                }
                self.safety_event(*key)?;
                if !safety_subjects.insert(subject_key) {
                    return Err(Error::InvalidValue("duplicate safety event"));
                }
                continue;
            }
            if matches!(
                key,
                LedgerKey::AuthorLot { .. } | LedgerKey::Pledge(_) | LedgerKey::Reservation(_)
            ) {
                safety_holdings.insert(key.state_key());
                continue;
            }
            let Some(due) = self.associated_due(key)? else {
                continue;
            };
            let LedgerKey::Due { due: scheduled, .. } = due else {
                return Err(Error::InvalidValue("invalid due key"));
            };
            if scheduled <= height {
                return Err(Error::InvalidValue("unconsumed due event"));
            }
            if matches!(
                due,
                LedgerKey::Due {
                    subject_space: DueSubject::MiningGrant,
                    ..
                }
            ) {
                let event = self.mining_event(due)?;
                mining_events.entry(event.owner).or_default().push(event);
            } else {
                self.due_payment(due)?;
            }
        }
        for key in self.keys.values() {
            if let LedgerKey::MiningGrant(owner) = *key {
                let grant = self
                    .mining_grant(owner)?
                    .ok_or(Error::InvalidValue("missing mining grant"))?;
                grant
                    .view(owner)
                    .reconcile_events(mining_events.remove(&owner).into_iter().flatten())
                    .map_err(mining::invalid_grant)?;
            }
        }
        if safety_holdings != safety_subjects {
            return Err(Error::InvalidValue("safety holding without its event"));
        }
        Ok(())
    }

    fn associated_due(&self, key: &LedgerKey) -> Result<Option<LedgerKey>, Error> {
        let due = match *key {
            LedgerKey::ImmatureCredit { unlock, .. } => key.due_key(unlock)?,
            LedgerKey::ProviderVerdict(_) => {
                let Some(LedgerLeaf::ProviderVerdict(verdict)) = self.get(key)? else {
                    return Err(Error::InvalidValue("missing provider verdict"));
                };
                key.due_key(
                    verdict
                        .expiry()
                        .ok_or(Error::InvalidValue("verdict expiry"))?,
                )?
            }
            LedgerKey::Due { .. } => *key,
            _ => return Ok(None),
        };
        Ok(Some(due))
    }

    fn due_payment(&self, due: LedgerKey) -> Result<(LedgerKey, DueEvent), Error> {
        let LedgerKey::Due {
            due: height,
            subject_key,
            ..
        } = due
        else {
            return Err(Error::InvalidValue("invalid due key"));
        };
        let subject = *self
            .keys
            .get(&subject_key)
            .ok_or(Error::InvalidValue("missing due subject"))?;
        if subject.due_key(height)? != due {
            return Err(Error::InvalidValue("due subject key mismatch"));
        }
        let event = match self.get(&due)? {
            Some(LedgerLeaf::Due(event)) => event,
            _ => return Err(Error::InvalidValue("missing due event")),
        };
        let matches = match (subject, self.get(&subject)?, event) {
            (
                LedgerKey::ImmatureCredit { account, .. },
                Some(LedgerLeaf::ImmatureCredit(credit)),
                DueEvent::Mature { amount, recipient },
            ) => amount == credit.amount && recipient == account,
            (
                LedgerKey::Proposal(_),
                Some(LedgerLeaf::Proposal(entry)),
                DueEvent::RefundProposal { amount, recipient },
            ) => amount == entry.principal && recipient == entry.proposer,
            (
                LedgerKey::Proposal(_),
                Some(LedgerLeaf::Proposal(entry)),
                DueEvent::BurnProposal { amount, .. },
            ) => amount == entry.principal,
            (
                LedgerKey::ProviderVerdict(_),
                Some(LedgerLeaf::ProviderVerdict(verdict)),
                DueEvent::ExpireVerdict { .. },
            ) => verdict.expiry() == Some(height),
            _ => false,
        };
        if !matches {
            return Err(Error::InvalidValue("due holding/index mismatch"));
        }
        Ok((subject, event))
    }

    fn remove_pair(&mut self, subject: LedgerKey, due: LedgerKey) {
        self.unindex_credit(subject);
        for key in [subject, due] {
            let digest = key.state_key();
            self.tree.delete(&digest);
            self.keys.remove(&digest);
        }
    }

    fn unindex_credit(&mut self, key: LedgerKey) {
        if let LedgerKey::ImmatureCredit { account, unlock } = key
            && self.credit_unlocks.remove(&(account, unlock))
        {
            self.change_role(account, &key, false);
        }
    }

    fn prepare(
        &self,
        key: &LedgerKey,
        leaf: &LedgerLeaf,
        replace: bool,
    ) -> Result<(Key, Vec<u8>), Error> {
        let digest = self.checked_key(key)?;
        match (self.tree.get(&digest).is_some(), replace) {
            (true, false) => return Err(Error::InvalidValue("duplicate live ledger key")),
            (false, true) => return Err(Error::InvalidValue("missing ledger key")),
            _ => {}
        }
        Ok((digest, leaf.encode_for(key)?))
    }

    fn put_leaf(
        &mut self,
        key: LedgerKey,
        leaf: &LedgerLeaf,
        digest: Key,
        bytes: Vec<u8>,
        replace: bool,
    ) -> Result<(), Error> {
        if let (LedgerKey::Bounty(id), LedgerLeaf::Bounty(entry)) = (&key, leaf) {
            let indexed_terms = |record: &BountyRecord| {
                (!record.revealed).then_some((record.terms.reveal_by, record.terms.test_cost_units))
            };
            let previous = if replace {
                indexed_terms(
                    &self
                        .bounty(*id)?
                        .ok_or(Error::InvalidValue("missing bounty"))?,
                )
            } else {
                Arc::make_mut(&mut self.bounties).ids.insert(*id);
                None
            };
            let current = indexed_terms(entry);
            if previous != current {
                let index = Arc::make_mut(&mut self.bounties);
                if let Some((height, _)) = previous {
                    index.remove(height, *id);
                }
                if current.is_some() {
                    index.insert(entry.terms, *id);
                }
            }
        }
        self.put(key, digest, bytes);
        Ok(())
    }

    fn put(&mut self, key: LedgerKey, digest: Key, bytes: Vec<u8>) {
        if let Some(touched) = &mut self.touched {
            touched.push(key);
        }
        if matches!(
            key,
            LedgerKey::BlockFact { .. }
                | LedgerKey::AcceptedCommit(_)
                | LedgerKey::BountyFact(_)
                | LedgerKey::Collection(_)
                | LedgerKey::CoverageTest { .. }
                | LedgerKey::TestOrdinal(_)
                | LedgerKey::History { .. }
                | LedgerKey::Clearing(_)
        ) {
            self.tree.insert_indexed(digest, bytes, key.encode_to_vec());
            return;
        }
        if let LedgerKey::Due {
            due,
            subject_key,
            subject_space,
        } = key
        {
            self.due
                .insert((due, subject_space.space(), subject_key), key);
        }
        if matches!(
            key,
            LedgerKey::AuthorLot { .. }
                | LedgerKey::Pledge(_)
                | LedgerKey::Reservation(_)
                | LedgerKey::Order { .. }
        ) {
            // Validated by the caller's prepare or snapshot decode.
            if let Ok(leaf) = LedgerLeaf::decode_exact_for(&key, &bytes) {
                self.index_safety(&key, &leaf);
            }
        }
        if let LedgerKey::ImmatureCredit { account, unlock } = key
            && self.credit_unlocks.insert((account, unlock))
        {
            self.change_role(account, &key, true);
        }
        self.tree.insert(digest, bytes);
        self.keys.insert(digest, key);
    }

    fn put_pair(
        &mut self,
        first: (LedgerKey, LedgerLeaf),
        second: (LedgerKey, LedgerLeaf),
        replace: bool,
    ) -> Result<(), Error> {
        // Preflight both edits, including the collision check, before either
        // write. No fallible state transition remains after preflight.
        let (first_digest, first_bytes) = self.prepare(&first.0, &first.1, replace)?;
        let (second_digest, second_bytes) = self.prepare(&second.0, &second.1, replace)?;
        if first_digest == second_digest {
            return Err(Error::InvalidValue("ledger state-key collision"));
        }
        self.put(first.0, first_digest, first_bytes);
        self.put(second.0, second_digest, second_bytes);
        Ok(())
    }

    /// Insert a new account or permanent fact. The paired holding/index
    /// spaces are written through `schedule_credit`.
    pub fn insert(&mut self, key: LedgerKey, leaf: LedgerLeaf) -> Result<(), Error> {
        if !matches!(
            key,
            LedgerKey::Account(_)
                | LedgerKey::AcceptedCommit(_)
                | LedgerKey::BlockFact { .. }
                | LedgerKey::BountyFact(_)
        ) {
            return Err(Error::InvalidValue("paired ledger posting"));
        }
        if matches!(&leaf, LedgerLeaf::AcceptedCommit(fact) if fact.gain == 0) {
            return Err(Error::InvalidValue("zero gain without repair settlement"));
        }
        let (digest, bytes) = self.prepare(&key, &leaf, false)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    pub(crate) fn insert_repair_acceptance(
        &mut self,
        clearing: crate::ClearingInput,
        fact: crate::AcceptedCommit,
    ) -> Result<(), Error> {
        if self.safety_terms().is_none() || fact.gain != 0 {
            return Err(Error::InvalidValue("repair settlement fact"));
        }
        self.write(
            LedgerKey::AcceptedCommit(clearing.commit),
            LedgerLeaf::AcceptedCommit(fact),
            false,
        )
    }

    /// Update an existing account. Permanent facts cannot be overwritten.
    pub fn update_account(&mut self, account: Hash, body: Account) -> Result<(), Error> {
        let key = LedgerKey::Account(account);
        let (digest, bytes) = self.prepare(&key, &LedgerLeaf::Account(Box::new(body)), true)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    /// Write one protocol credit and its maturity event atomically, coalescing
    /// an existing credit only when its index matches the live holding.
    pub fn schedule_credit(
        &mut self,
        unlock: u64,
        account: Hash,
        amount: u128,
    ) -> Result<(), Error> {
        if amount == 0 {
            return Err(Error::InvalidValue("zero immature credit"));
        }
        let subject = LedgerKey::ImmatureCredit { unlock, account };
        let due = subject.due_key(unlock)?;
        let (total, replace) = match (self.get(&subject)?, self.get(&due)?) {
            (None, None) => (amount, false),
            (
                Some(LedgerLeaf::ImmatureCredit(credit)),
                Some(LedgerLeaf::Due(DueEvent::Mature {
                    amount: previous,
                    recipient,
                })),
            ) if previous == credit.amount && recipient == account => (
                previous
                    .checked_add(amount)
                    .ok_or(Error::InvalidValue("immature credit overflow"))?,
                true,
            ),
            _ => return Err(Error::InvalidValue("maturity holding/index mismatch")),
        };
        self.put_pair(
            (
                subject,
                LedgerLeaf::ImmatureCredit(ImmatureCredit { amount: total }),
            ),
            (
                due,
                LedgerLeaf::Due(DueEvent::Mature {
                    amount: total,
                    recipient: account,
                }),
            ),
            replace,
        )
    }
}

/// Founding safety holdings (16 Money): author lots, the fund, pledges,
/// reservations, collection facts, clearing records and the order queue.
impl Ledger {
    /// The founding money terms bound to this branch, if any.
    pub fn safety_terms(&self) -> Option<&SafetyTerms> {
        self.safety.as_ref()
    }

    /// Bind the branch's founding money terms; they never change on a
    /// branch. Each journal binds them; a loader that rebuilds a ledger from
    /// checked leaves binds them before reconciling lots and pledges.
    pub fn bind_safety(&mut self, terms: Option<SafetyTerms>) -> Result<(), Error> {
        match (self.safety, terms) {
            (None, terms) => {
                self.safety = terms;
                Ok(())
            }
            (Some(bound), Some(terms)) if bound == terms => Ok(()),
            _ => Err(Error::InvalidValue("founding money terms changed")),
        }
    }

    fn safety_required(&self) -> Result<SafetyTerms, Error> {
        self.safety
            .ok_or(Error::InvalidValue("founding money terms required"))
    }

    fn read<T>(
        &self,
        key: &LedgerKey,
        pick: impl FnOnce(LedgerLeaf) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        self.get(key)?
            .map(|leaf| pick(leaf).ok_or(Error::InvalidValue("ledger leaf space")))
            .transpose()
    }

    pub fn author_lot(&self, commit: Hash, kind: u8) -> Result<Option<AuthorLot>, Error> {
        self.read(&LedgerKey::AuthorLot { commit, kind }, |leaf| match leaf {
            LedgerLeaf::AuthorLot(lot) => Some(lot),
            _ => None,
        })
    }

    pub fn pledge(&self, commit: Hash) -> Result<Option<Pledge>, Error> {
        self.read(&LedgerKey::Pledge(commit), |leaf| match leaf {
            LedgerLeaf::Pledge(pledge) => Some(pledge),
            _ => None,
        })
    }

    pub fn reservation(&self, id: Hash) -> Result<Option<Reservation>, Error> {
        self.read(&LedgerKey::Reservation(id), |leaf| match leaf {
            LedgerLeaf::Reservation(reservation) => Some(*reservation),
            _ => None,
        })
    }

    /// The unique open reservation of `reporter` against `commit`.
    pub fn open_reservation(&self, reporter: Hash, commit: Hash) -> Option<Hash> {
        self.open_reservations.get(&(reporter, commit)).copied()
    }

    /// The safety fund balance; an absent leaf is zero.
    pub fn safety_fund(&self) -> Result<u128, Error> {
        Ok(self
            .read(&LedgerKey::SafetyFund([0; 32]), |leaf| match leaf {
                LedgerLeaf::SafetyFund(balance) => Some(balance),
                _ => None,
            })?
            .unwrap_or(0))
    }

    pub fn order_queue(&self) -> Result<Option<Queue>, Error> {
        self.read(&LedgerKey::Queue([0; 32]), |leaf| match leaf {
            LedgerLeaf::Queue(queue) => Some(queue),
            _ => None,
        })
    }

    pub fn order(&self, sequence: u128) -> Result<Option<Order>, Error> {
        self.read(&LedgerKey::Order { sequence }, |leaf| match leaf {
            LedgerLeaf::Order(order) => Some(order),
            _ => None,
        })
    }

    /// The live (uncanceled) order of `kind` for `commit`.
    pub fn live_order(&self, kind: u8, commit: Hash) -> Option<u128> {
        self.live_orders.get(&(kind, commit)).copied()
    }

    pub fn collection(&self, commit: Hash) -> Result<Option<CollectionFact>, Error> {
        self.read(&LedgerKey::Collection(commit), |leaf| match leaf {
            LedgerLeaf::Collection(fact) => Some(fact),
            _ => None,
        })
    }

    pub fn clearing(&self, commit: Hash) -> Result<Option<Clearing>, Error> {
        self.read(&LedgerKey::Clearing(commit), |leaf| match leaf {
            LedgerLeaf::Clearing(clearing) => Some(clearing),
            _ => None,
        })
    }

    /// The outstanding-behavior counters (35); absent means zero.
    pub fn behavior(&self) -> Result<crate::Behavior, Error> {
        Ok(self
            .read(&LedgerKey::Behavior([0; 32]), |leaf| match leaf {
                LedgerLeaf::Behavior(behavior) => Some(behavior),
                _ => None,
            })?
            .unwrap_or(crate::Behavior {
                count: 0,
                cleared_through: 0,
                open_since: None,
            }))
    }

    /// Write 35 once initialized; it is retained even when cleared.
    pub(crate) fn set_behavior(&mut self, behavior: crate::Behavior) -> Result<(), Error> {
        let key = LedgerKey::Behavior([0; 32]);
        let present = self.get(&key)?.is_some();
        self.write(key, LedgerLeaf::Behavior(behavior), present)
    }

    /// The roster ordinal of a permanent test (33).
    pub fn test_ordinal(&self, test: Hash) -> Result<Option<u64>, Error> {
        self.read(&LedgerKey::TestOrdinal(test), |leaf| match leaf {
            LedgerLeaf::TestOrdinal(ordinal) => Some(ordinal),
            _ => None,
        })
    }

    /// The permanent test at `ordinal` with its canonical Proof (32).
    pub fn roster_test(&self, ordinal: u64) -> Result<Option<crate::CoverageTest>, Error> {
        self.read(&LedgerKey::CoverageTest { ordinal }, |leaf| match leaf {
            LedgerLeaf::CoverageTest(test) => Some(*test),
            _ => None,
        })
    }

    /// The successful histories of one (commit, test) association (36).
    pub fn association(&self, commit: Hash, test: Hash) -> Result<Option<crate::History>, Error> {
        self.read(&LedgerKey::History { commit, test }, |leaf| match leaf {
            LedgerLeaf::History(history) => Some(*history),
            _ => None,
        })
    }

    pub fn accepted_commit(&self, commit: Hash) -> Result<Option<AcceptedCommit>, Error> {
        self.read(&LedgerKey::AcceptedCommit(commit), |leaf| match leaf {
            LedgerLeaf::AcceptedCommit(fact) => Some(fact),
            _ => None,
        })
    }

    /// The account holding a live safety role at this leaf, if any.
    fn role_account(key: &LedgerKey, leaf: &LedgerLeaf) -> Option<Hash> {
        match (key, leaf) {
            (LedgerKey::ImmatureCredit { account, .. }, _) => Some(*account),
            (_, LedgerLeaf::AuthorLot(lot)) => Some(lot.author),
            (_, LedgerLeaf::Pledge(pledge)) => Some(pledge.author),
            (_, LedgerLeaf::Reservation(reservation)) => Some(reservation.reporter),
            (_, LedgerLeaf::Order(order)) => (!order.canceled).then_some(order.recipient),
            _ => None,
        }
    }

    /// The live roles of `account` that block CloseAccount.
    pub fn roles(&self, account: Hash) -> Result<RoleCounts, Error> {
        Ok(self.role_counts.get(&account).copied().unwrap_or_default())
    }

    fn change_role(&mut self, account: Hash, key: &LedgerKey, add: bool) {
        let roles = self.role_counts.entry(account).or_default();
        let count = match key {
            LedgerKey::ImmatureCredit { .. } => &mut roles.credits,
            LedgerKey::AuthorLot { .. } => &mut roles.lots,
            LedgerKey::Pledge(_) => &mut roles.pledges,
            LedgerKey::Reservation(_) => &mut roles.reservations,
            LedgerKey::Order { .. } => &mut roles.orders,
            _ => unreachable!("holding role"),
        };
        if add {
            *count += 1;
        } else {
            *count -= 1;
            if !roles.blocks_close() {
                self.role_counts.remove(&account);
            }
        }
    }

    fn index_safety(&mut self, key: &LedgerKey, leaf: &LedgerLeaf) {
        if let Some(account) = Self::role_account(key, leaf) {
            self.change_role(account, key, true);
        }
        match (key, leaf) {
            (LedgerKey::Reservation(id), LedgerLeaf::Reservation(reservation)) => {
                self.open_reservations
                    .insert((reservation.reporter, reservation.target.commit), *id);
            }
            (LedgerKey::Order { sequence }, LedgerLeaf::Order(order)) if !order.canceled => {
                self.live_orders
                    .insert((order.kind, order.commit), *sequence);
            }
            _ => {}
        }
    }

    fn unindex_safety(&mut self, key: &LedgerKey, leaf: &LedgerLeaf) {
        if let Some(account) = Self::role_account(key, leaf) {
            self.change_role(account, key, false);
        }
        match (key, leaf) {
            (LedgerKey::Reservation(id), LedgerLeaf::Reservation(reservation)) => {
                let index = (reservation.reporter, reservation.target.commit);
                if self.open_reservations.get(&index) == Some(id) {
                    self.open_reservations.remove(&index);
                }
            }
            (LedgerKey::Order { sequence }, LedgerLeaf::Order(order)) => {
                let index = (order.kind, order.commit);
                if self.live_orders.get(&index) == Some(sequence) {
                    self.live_orders.remove(&index);
                }
            }
            _ => {}
        }
    }

    fn write(&mut self, key: LedgerKey, leaf: LedgerLeaf, replace: bool) -> Result<(), Error> {
        let (digest, bytes) = self.prepare(&key, &leaf, replace)?;
        if replace
            && !matches!(key, LedgerKey::ImmatureCredit { .. })
            && let Some(previous) = self.get(&key)?
        {
            self.unindex_safety(&key, &previous);
        }
        self.put(key, digest, bytes);
        Ok(())
    }

    /// Delete one live safety leaf or event, returning its prior value.
    fn delete_key(&mut self, key: LedgerKey) -> Result<LedgerLeaf, Error> {
        let leaf = self
            .get(&key)?
            .ok_or(Error::InvalidValue("missing safety holding"))?;
        if matches!(key, LedgerKey::ImmatureCredit { .. }) {
            self.unindex_credit(key);
        } else {
            self.unindex_safety(&key, &leaf);
        }
        if let Some(touched) = &mut self.touched {
            touched.push(key);
        }
        let digest = key.state_key();
        self.tree.delete(&digest);
        self.keys.remove(&digest);
        if let LedgerKey::Due {
            due,
            subject_space,
            subject_key,
        } = key
        {
            self.due.remove(&(due, subject_space.space(), subject_key));
        }
        Ok(leaf)
    }

    fn schedule_event(
        &mut self,
        subject: LedgerKey,
        due: u64,
        event: DueEvent,
    ) -> Result<(), Error> {
        self.write(subject.due_key(due)?, LedgerLeaf::Due(event), false)
    }

    /// Delete one exact event; a missing or different event is inconsistent.
    fn take_event(
        &mut self,
        subject: LedgerKey,
        due: u64,
        expected: DueEvent,
    ) -> Result<(), Error> {
        let key = subject.due_key(due)?;
        match self.get(&key)? {
            Some(LedgerLeaf::Due(event))
                if event == expected
                    && self.due.get(&(due, subject.space(), subject.state_key())) == Some(&key) =>
            {
                self.delete_key(key)?;
                Ok(())
            }
            _ => Err(Error::InvalidValue("missing or stale safety event")),
        }
    }

    /// The exact due height and event of a safety subject.
    fn expected_safety_event(&self, subject: &LedgerKey) -> Result<(u64, DueEvent), Error> {
        let missing = Error::InvalidValue("missing safety event subject");
        match *subject {
            LedgerKey::AuthorLot { commit, kind } => {
                let lot = self.author_lot(commit, kind)?.ok_or(missing)?;
                let part = lot.parts(&self.safety_required()?)?[usize::from(lot.next)];
                Ok((
                    part.due,
                    DueEvent::Installment {
                        amount: part.amount,
                        recipient: lot.author,
                    },
                ))
            }
            LedgerKey::Pledge(commit) => {
                let pledge = self.pledge(commit)?.ok_or(missing)?;
                let due = if pledge.landed {
                    self.safety_required()?
                        .review_end(pledge.landing)
                        .map_err(|_| Error::InvalidValue("pledge return height"))?
                } else {
                    pledge
                        .landing
                        .checked_add(1)
                        .ok_or(Error::InvalidValue("pledge return height"))?
                };
                Ok((
                    due,
                    DueEvent::ReturnPledge {
                        amount: pledge.principal,
                        recipient: pledge.author,
                    },
                ))
            }
            LedgerKey::Reservation(id) => {
                let reservation = self.reservation(id)?.ok_or(missing)?;
                Ok((
                    reservation
                        .posted
                        .checked_add(RESERVATION_EXPIRY)
                        .ok_or(Error::InvalidValue("reservation expiry height"))?,
                    DueEvent::ExpireReservation {
                        amount: reservation.principal,
                        recipient: reservation.reporter,
                    },
                ))
            }
            _ => Err(Error::InvalidValue("safety event subject")),
        }
    }

    /// Check one safety event against its exact source, date, payee and
    /// amount. Return the subject key.
    fn safety_event(&self, due: LedgerKey) -> Result<LedgerKey, Error> {
        let LedgerKey::Due {
            due: height,
            subject_key,
            ..
        } = due
        else {
            return Err(Error::InvalidValue("invalid due key"));
        };
        let subject = *self
            .keys
            .get(&subject_key)
            .ok_or(Error::InvalidValue("missing due subject"))?;
        if subject.due_key(height)? != due {
            return Err(Error::InvalidValue("due subject key mismatch"));
        }
        let Some(LedgerLeaf::Due(event)) = self.get(&due)? else {
            return Err(Error::InvalidValue("missing due event"));
        };
        if self.expected_safety_event(&subject)? != (height, event) {
            return Err(Error::InvalidValue("stale safety event"));
        }
        Ok(subject)
    }

    /// Execute one safety event at the start of `height`; return any burn.
    fn safety_due(
        &mut self,
        due: LedgerKey,
        record: &mut impl FnMut(crate::settlement::WalletEvent),
    ) -> Result<u128, Error> {
        use crate::settlement::{WalletEvent, WalletKind};

        let subject = self.safety_event(due)?;
        let (height, event) = self.expected_safety_event(&subject)?;
        self.delete_key(due)?;
        match (subject, event) {
            (
                LedgerKey::AuthorLot { commit, kind },
                DueEvent::Installment { amount, recipient },
            ) => {
                let lot = self.author_lot(commit, kind)?.expect("checked lot");
                let parts = lot.parts(&self.safety_required()?)?;
                let unpaid = lot
                    .unpaid
                    .checked_sub(amount)
                    .ok_or(Error::InvalidValue("author lot remainder"))?;
                self.credit(recipient, amount)?;
                match next_positive_part(&parts, usize::from(lot.next) + 1) {
                    None if unpaid == 0 => {
                        self.delete_key(subject)?;
                    }
                    Some(next) if next > usize::from(lot.next) => {
                        self.write(
                            subject,
                            LedgerLeaf::AuthorLot(AuthorLot {
                                unpaid,
                                next: next as u8,
                                ..lot
                            }),
                            true,
                        )?;
                        self.schedule_event(
                            subject,
                            parts[next].due,
                            DueEvent::Installment {
                                amount: parts[next].amount,
                                recipient,
                            },
                        )?;
                    }
                    _ => return Err(Error::InvalidValue("author lot remainder")),
                }
                record(WalletEvent::native(
                    if kind == 1 {
                        WalletKind::RepairInstallment
                    } else {
                        WalletKind::Installment
                    },
                    Some(commit),
                    recipient,
                    amount,
                    Some(height),
                ));
                Ok(0)
            }
            (LedgerKey::Pledge(commit), DueEvent::ReturnPledge { amount, recipient }) => {
                self.delete_key(subject)?;
                self.credit(recipient, amount)?;
                record(WalletEvent::native(
                    WalletKind::PledgeReturn,
                    Some(commit),
                    recipient,
                    amount,
                    None,
                ));
                Ok(0)
            }
            (LedgerKey::Reservation(id), DueEvent::ExpireReservation { amount, recipient }) => {
                let LedgerLeaf::Reservation(reservation) = self.delete_key(subject)? else {
                    unreachable!("checked reservation")
                };
                if self.collection(reservation.target.commit)?.is_some() {
                    self.credit(recipient, amount)?;
                    record(WalletEvent::native(
                        WalletKind::PrincipalReturn,
                        Some(id),
                        recipient,
                        amount,
                        None,
                    ));
                    Ok(0)
                } else {
                    record(WalletEvent::native(
                        WalletKind::Forfeit,
                        Some(id),
                        recipient,
                        amount,
                        None,
                    ));
                    Ok(amount)
                }
            }
            _ => Err(Error::InvalidValue("safety event subject")),
        }
    }

    /// Create one lot with its first positive part's event. A zero amount
    /// creates nothing and returns None.
    pub(crate) fn open_lot(
        &mut self,
        commit: Hash,
        kind: u8,
        author: Hash,
        landing: u64,
        origin: u64,
        amount: u128,
    ) -> Result<Option<VestingPart>, Error> {
        if amount == 0 {
            return Ok(None);
        }
        let terms = self.safety_required()?;
        let parts = terms
            .parts(amount, origin)
            .map_err(|_| Error::InvalidValue("lot due height"))?;
        let next = next_positive_part(&parts, 0).expect("positive lot");
        let key = LedgerKey::AuthorLot { commit, kind };
        self.write(
            key,
            LedgerLeaf::AuthorLot(AuthorLot {
                author,
                landing,
                origin,
                amount,
                unpaid: amount,
                next: next as u8,
            }),
            false,
        )?;
        self.schedule_event(
            key,
            parts[next].due,
            DueEvent::Installment {
                amount: parts[next].amount,
                recipient: author,
            },
        )?;
        Ok(Some(parts[next]))
    }

    /// Remove one lot and its exact event, returning it.
    pub(crate) fn take_lot(&mut self, commit: Hash, kind: u8) -> Result<Option<AuthorLot>, Error> {
        let key = LedgerKey::AuthorLot { commit, kind };
        let Some(lot) = self.author_lot(commit, kind)? else {
            return Ok(None);
        };
        let (due, event) = self.expected_safety_event(&key)?;
        self.take_event(key, due, event)?;
        self.delete_key(key)?;
        Ok(Some(lot))
    }

    /// Debit the author's spendable principal into a pledge returned at b+1.
    pub(crate) fn open_pledge(
        &mut self,
        commit: Hash,
        author: Hash,
        landing: u64,
        principal: u128,
    ) -> Result<(), Error> {
        let due = landing
            .checked_add(1)
            .ok_or(Error::InvalidValue("pledge return height"))?;
        self.safety_required()?
            .check_trial_headroom(landing, 0)
            .map_err(|_| Error::InvalidValue("pledge headroom"))?;
        self.debit(author, principal)?;
        let key = LedgerKey::Pledge(commit);
        self.write(
            key,
            LedgerLeaf::Pledge(Pledge {
                author,
                landing,
                principal,
                landed: false,
            }),
            false,
        )?;
        self.schedule_event(
            key,
            due,
            DueEvent::ReturnPledge {
                amount: principal,
                recipient: author,
            },
        )
    }

    /// An accepted edit at H: set landed and move the return to H+W+1.
    pub(crate) fn land_pledge(
        &mut self,
        commit: Hash,
        author: Hash,
        landing: u64,
    ) -> Result<(), Error> {
        let key = LedgerKey::Pledge(commit);
        let pledge = self
            .pledge(commit)?
            .ok_or(Error::InvalidValue("missing landing pledge"))?;
        if pledge.landed || pledge.landing != landing || pledge.author != author {
            return Err(Error::InvalidValue("landing pledge"));
        }
        let (due, event) = self.expected_safety_event(&key)?;
        self.take_event(key, due, event)?;
        let landed = Pledge {
            landed: true,
            ..pledge
        };
        self.write(key, LedgerLeaf::Pledge(landed), true)?;
        let (due, event) = self.expected_safety_event(&key)?;
        self.schedule_event(key, due, event)
    }

    /// Take a landed pledge and its return event, returning the principal.
    pub(crate) fn take_landed_pledge(&mut self, commit: Hash, landing: u64) -> Result<u128, Error> {
        let key = LedgerKey::Pledge(commit);
        let pledge = self
            .pledge(commit)?
            .ok_or(Error::InvalidValue("missing landed pledge"))?;
        if !pledge.landed || pledge.landing != landing {
            return Err(Error::InvalidValue("landed pledge"));
        }
        let (due, event) = self.expected_safety_event(&key)?;
        self.take_event(key, due, event)?;
        self.delete_key(key)?;
        Ok(pledge.principal)
    }

    /// Debit the reporter's principal into a reservation expiring at c+33.
    pub(crate) fn hold_reservation(
        &mut self,
        id: Hash,
        reservation: Reservation,
    ) -> Result<(), Error> {
        let index = (reservation.reporter, reservation.target.commit);
        if self.open_reservations.contains_key(&index) {
            return Err(Error::InvalidValue("outstanding reservation"));
        }
        let due = reservation
            .posted
            .checked_add(RESERVATION_EXPIRY)
            .ok_or(Error::InvalidValue("reservation expiry height"))?;
        self.debit(reservation.reporter, reservation.principal)?;
        let key = LedgerKey::Reservation(id);
        self.write(key, LedgerLeaf::Reservation(Box::new(reservation)), false)?;
        self.schedule_event(
            key,
            due,
            DueEvent::ExpireReservation {
                amount: reservation.principal,
                recipient: reservation.reporter,
            },
        )
    }

    pub(crate) fn checked_reservation(&self, id: Hash) -> Result<Option<Reservation>, Error> {
        let Some(reservation) = self.reservation(id)? else {
            return Ok(None);
        };
        let subject = LedgerKey::Reservation(id);
        let (due, event) = self.expected_safety_event(&subject)?;
        let key = subject.due_key(due)?;
        if self.open_reservation(reservation.reporter, reservation.target.commit) != Some(id)
            || self.due.get(&(due, subject.space(), subject.state_key())) != Some(&key)
            || self.get(&key)? != Some(LedgerLeaf::Due(event))
        {
            return Err(Error::InvalidValue("reservation indices"));
        }
        Ok(Some(reservation))
    }

    /// Delete a reservation, its event and its open index, returning it.
    pub(crate) fn release_reservation(&mut self, id: Hash) -> Result<Reservation, Error> {
        let key = LedgerKey::Reservation(id);
        let reservation = self
            .checked_reservation(id)?
            .ok_or(Error::InvalidValue("missing reservation"))?;
        let (due, _) = self.expected_safety_event(&key)?;
        self.delete_key(key.due_key(due)?)?;
        self.delete_key(key)?;
        Ok(reservation)
    }

    /// Append one positive order at the queue tail.
    pub(crate) fn append_order(&mut self, order: Order) -> Result<u128, Error> {
        if order.amount == 0 || order.canceled {
            return Err(Error::InvalidValue("fund order"));
        }
        if self.live_orders.contains_key(&(order.kind, order.commit)) {
            return Err(Error::InvalidValue("duplicate live order"));
        }
        let previous = self.order_queue()?;
        let mut queue = previous.unwrap_or_default();
        let sequence = queue.tail;
        queue.tail = sequence
            .checked_add(1)
            .ok_or(Error::InvalidValue("order queue tail"))?;
        self.write(
            LedgerKey::Queue([0; 32]),
            LedgerLeaf::Queue(queue),
            previous.is_some(),
        )?;
        self.write(
            LedgerKey::Order { sequence },
            LedgerLeaf::Order(order),
            false,
        )?;
        Ok(sequence)
    }

    /// Mark the live order of `kind` for `commit` canceled.
    pub(crate) fn cancel_order(&mut self, kind: u8, commit: Hash) -> Result<bool, Error> {
        let Some(sequence) = self.live_order(kind, commit) else {
            return Ok(false);
        };
        let order = self
            .order(sequence)?
            .ok_or(Error::InvalidValue("missing live order"))?;
        if order.kind != kind || order.commit != commit || order.canceled {
            return Err(Error::InvalidValue("stale live order"));
        }
        self.write(
            LedgerKey::Order { sequence },
            LedgerLeaf::Order(Order {
                canceled: true,
                ..order
            }),
            true,
        )?;
        Ok(true)
    }

    /// Remove the head order and advance the head exactly once.
    pub(crate) fn pop_order(&mut self) -> Result<Option<Order>, Error> {
        let Some(mut queue) = self.order_queue()? else {
            return Ok(None);
        };
        if queue.head == queue.tail {
            return Ok(None);
        }
        let LedgerLeaf::Order(order) = self.delete_key(LedgerKey::Order {
            sequence: queue.head,
        })?
        else {
            unreachable!("typed order")
        };
        queue.head += 1;
        self.write(LedgerKey::Queue([0; 32]), LedgerLeaf::Queue(queue), true)?;
        Ok(Some(order))
    }

    /// The order at the queue head, if any.
    pub(crate) fn head_order(&self) -> Result<Option<Order>, Error> {
        match self.order_queue()? {
            Some(queue) if queue.head < queue.tail => Ok(Some(
                self.order(queue.head)?
                    .ok_or(Error::InvalidValue("missing head order"))?,
            )),
            _ => Ok(None),
        }
    }

    /// Set the fund balance, omitting a zero leaf.
    pub(crate) fn set_safety_fund(&mut self, balance: u128) -> Result<(), Error> {
        let key = LedgerKey::SafetyFund([0; 32]);
        let present = self.get(&key)?.is_some();
        match (balance, present) {
            (0, false) => Ok(()),
            (0, true) => self.delete_key(key).map(|_| ()),
            (balance, present) => self.write(key, LedgerLeaf::SafetyFund(balance), present),
        }
    }

    /// Execute the due events of `height` and return their final keyed
    /// delta, burns and wallet effects. Height start runs this before
    /// registrations and transactions.
    pub fn due(&mut self, height: u64) -> Result<crate::SafetyDelta, Error> {
        let mut candidates = Vec::new();
        for key in self
            .due
            .range((height, 0, [0; 32])..=(height, u8::MAX, [255; 32]))
            .map(|(_, key)| *key)
        {
            candidates.push(key);
            if let LedgerKey::Due { subject_key, .. } = key
                && let Some(subject) = self.keys.get(&subject_key)
            {
                candidates.push(*subject);
            }
            if let Some(LedgerLeaf::Due(event)) = self.get(&key)? {
                candidates.push(LedgerKey::Account(event.recipient()));
            }
        }
        let mut wallet_events = Vec::new();
        let (burned, mut delta) = self.record_changes_with(candidates, |ledger| {
            ledger.process_due_events(height, |event| wallet_events.push(event))
        })?;
        delta.burned = burned;
        delta.wallet_events = wallet_events;
        Ok(delta)
    }

    /// Remove one leaf directly, to construct inconsistent test states.
    #[cfg(test)]
    pub(crate) fn delete_for_test(&mut self, key: LedgerKey) {
        self.delete_key(key).unwrap();
    }

    /// Run `op` on a private copy and install it only on success. Return the
    /// final keyed writes and deletions in state-key order with prior values.
    pub(crate) fn record_changes<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<(T, crate::SafetyDelta), Error> {
        self.record_changes_with(Vec::new(), op)
    }

    /// As [`Self::record_changes`], also comparing the `candidates` that
    /// `op` may delete outside the recorded write paths.
    fn record_changes_with<T>(
        &mut self,
        candidates: Vec<LedgerKey>,
        op: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<(T, crate::SafetyDelta), Error> {
        let mut scratch = self.clone();
        scratch.touched = Some(Vec::new());
        let value = op(&mut scratch)?;
        let mut touched = scratch.touched.take().unwrap_or_default();
        touched.extend(candidates);
        touched.sort_by_key(LedgerKey::state_key);
        touched.dedup();
        let mut changes = Vec::with_capacity(touched.len());
        for key in touched {
            let (before, after) = (self.get(&key)?, scratch.get(&key)?);
            if before != after {
                changes.push(crate::settlement::LedgerChange { key, before, after });
            }
        }
        let indices = self.safety_index_changes(&scratch, &changes);
        *self = scratch;
        Ok((
            value,
            crate::SafetyDelta {
                changes,
                indices,
                ..crate::SafetyDelta::default()
            },
        ))
    }

    fn safety_index_changes(&self, after: &Self, changes: &[crate::LedgerChange]) -> SafetyIndices {
        let mut roles = BTreeSet::new();
        let mut open = BTreeSet::new();
        let mut orders = BTreeSet::new();
        let mut due = BTreeSet::new();
        let mut credits = BTreeSet::new();
        for change in changes {
            match change.key {
                LedgerKey::Due {
                    due: height,
                    subject_space,
                    subject_key,
                } => {
                    due.insert((height, subject_space.space(), subject_key));
                }
                LedgerKey::ImmatureCredit { unlock, account } => {
                    credits.insert((account, unlock));
                }
                _ => {}
            }
            for leaf in [&change.before, &change.after].into_iter().flatten() {
                roles.extend(Self::role_account(&change.key, leaf));
                match leaf {
                    LedgerLeaf::Reservation(reservation) => {
                        open.insert((reservation.reporter, reservation.target.commit));
                    }
                    LedgerLeaf::Order(order) => {
                        orders.insert((order.kind, order.commit));
                    }
                    _ => {}
                }
            }
        }
        SafetyIndices {
            roles: index_changes(
                roles,
                |k| self.role_counts.get(k).copied(),
                |k| after.role_counts.get(k).copied(),
            ),
            open_reservations: index_changes(
                open,
                |k| self.open_reservations.get(k).copied(),
                |k| after.open_reservations.get(k).copied(),
            ),
            live_orders: index_changes(
                orders,
                |k| self.live_orders.get(k).copied(),
                |k| after.live_orders.get(k).copied(),
            ),
            due: index_changes(
                due,
                |k| self.due.get(k).copied(),
                |k| after.due.get(k).copied(),
            ),
            credit_unlocks: index_changes(
                credits,
                |k| self.credit_unlocks.contains(k).then_some(()),
                |k| after.credit_unlocks.contains(k).then_some(()),
            ),
        }
    }

    /// Reverse one operation on the journal that applied it.
    pub fn undo_safety(&mut self, delta: &crate::SafetyDelta) -> Result<(), Error> {
        let mut restored = self.clone();
        for change in &delta.changes {
            if restored.get(&change.key)? != change.after {
                return Err(Error::InvalidValue("safety undo leaf"));
            }
            if change.after.is_some() {
                restored.delete_key(change.key)?;
            }
        }
        for change in &delta.changes {
            if let Some(leaf) = &change.before {
                restored.write(change.key, leaf.clone(), false)?;
            }
        }
        if restored.safety_index_changes(self, &delta.changes) != delta.indices {
            return Err(Error::InvalidValue("safety undo indices"));
        }
        *self = restored;
        Ok(())
    }

    /// Write a permanent fact once. Only space 37 is updated, exactly once.
    pub(crate) fn write_fact(&mut self, key: LedgerKey, leaf: LedgerLeaf) -> Result<(), Error> {
        let replace = match (&key, &leaf) {
            (LedgerKey::Collection(_), LedgerLeaf::Collection(_))
            | (LedgerKey::CoverageTest { .. }, LedgerLeaf::CoverageTest(_))
            | (LedgerKey::TestOrdinal(_), LedgerLeaf::TestOrdinal(_))
            | (LedgerKey::History { .. }, LedgerLeaf::History(_)) => false,
            (LedgerKey::Clearing(commit), LedgerLeaf::Clearing(clearing)) => {
                match self.clearing(*commit)? {
                    None if clearing.funded.is_none() => false,
                    Some(previous)
                        if previous.funded.is_none()
                            && clearing.funded.is_some()
                            && Clearing {
                                funded: None,
                                ..*clearing
                            } == previous =>
                    {
                        true
                    }
                    _ => return Err(Error::InvalidValue("clearing record")),
                }
            }
            _ => return Err(Error::InvalidValue("safety fact")),
        };
        self.write(key, leaf, replace)
    }
}

impl crate::SettledLedger {
    /// Rebuild the typed 12 stream independently of the authenticated
    /// lookback. Only that lookback supplies the auxiliary seal index.
    /// No snapshot-supplied amount enters the branch before reconciliation.
    pub fn check_snapshot_leaves(
        &self,
        leaves: impl IntoIterator<Item = Result<(LedgerKey, LedgerLeaf), Error>>,
    ) -> Result<(), crate::SettlementError> {
        let mut previous = None;
        let mut ledger = Ledger::new();
        for row in leaves {
            let (key, leaf) = row?;
            if let (LedgerKey::AcceptedCommit(commit), LedgerLeaf::AcceptedCommit(fact)) =
                (&key, &leaf)
                && fact.gain == 0
                && !(self.ledger().safety_terms().is_some()
                    && self.ledger().clearing(*commit)?.is_some_and(|clearing| {
                        clearing.landing == fact.height && clearing.author == fact.author
                    }))
            {
                return Err(Error::InvalidValue("zero gain without repair clearing").into());
            }
            let (digest, bytes) = ledger.prepare(&key, &leaf, false)?;
            if previous.is_some_and(|p| p >= digest) {
                return Err(Error::InvalidValue("snapshot key order").into());
            }
            ledger.put_leaf(key, &leaf, digest, bytes, false)?;
            previous = Some(digest);
        }
        ledger.seals = self.ledger().seals.clone();
        ledger.provider_retired = self.ledger().provider_retired.clone();
        ledger.safety = self.ledger().safety;
        Self::from_state(
            self.height(),
            self.improvements(),
            self.state().clone(),
            ledger,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::{Decode, Encode, Reader, VarU64};

    /// Decode the canonical ledger stream with the per-space ID bound.
    fn snapshot_leaves(stream: &[u8]) -> Vec<Result<(LedgerKey, LedgerLeaf), Error>> {
        let mut reader = Reader::new(stream);
        assert_eq!(reader.take(2).unwrap(), [1, 0]);
        let count = u64::from_le_bytes(reader.take(8).unwrap().try_into().unwrap());
        let leaves = (0..count)
            .map(|_| {
                let space = u8::decode(&mut reader)?;
                let length = VarU64::decode(&mut reader)?.0 as usize;
                if length > LedgerKey::snapshot_id_limit(space) {
                    return Err(Error::InvalidValue("snapshot ID length"));
                }
                let key = LedgerKey::from_parts(space, reader.take(length)?)?;
                let length = VarU64::decode(&mut reader)?.0 as usize;
                let leaf = LedgerLeaf::decode_exact_for(&key, reader.take(length)?)?;
                Ok((key, leaf))
            })
            .collect();
        assert_eq!(reader.remaining(), 0);
        leaves
    }

    #[test]
    fn coverage_record_survives_snapshot_export_and_rollback() {
        // After one passing test the coverage record has a 98-byte ID.
        let coverage = LedgerKey::Coverage {
            model: [1; 32],
            tokenizer: [2; 32],
            scorer: [3; 32],
            generator: 1,
        };
        assert_eq!(
            coverage.encode_to_vec().len(),
            1 + LedgerKey::snapshot_id_limit(34)
        );
        let mut parent = Ledger::new();
        parent
            .insert(
                LedgerKey::Account([4; 32]),
                LedgerLeaf::Account(Box::new(crate::Account::with_balance(1))),
            )
            .unwrap();
        let mut child = parent.clone();
        let (digest, bytes) = child
            .prepare(&coverage, &LedgerLeaf::Coverage(1), false)
            .unwrap();
        child
            .put_leaf(coverage, &LedgerLeaf::Coverage(1), digest, bytes, false)
            .unwrap();
        let settled = |ledger: &Ledger, height| {
            let state = crate::SettlementState {
                ledger: ledger.root(),
                minimum: 1,
                supply: 1,
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: [0; 32],
            };
            crate::SettledLedger::from_state(height, 0, state, ledger.clone()).unwrap()
        };
        let mut stream = Vec::new();
        child.write_snapshot(&mut stream).unwrap();
        let leaves = snapshot_leaves(&stream);
        assert!(leaves.iter().any(|leaf| matches!(
            leaf,
            Ok((key, LedgerLeaf::Coverage(1))) if *key == coverage
        )));
        settled(&child, 2)
            .check_snapshot_leaves(snapshot_leaves(&stream))
            .unwrap();
        // The restored child is not its parent, and rolling back removes the
        // record to restore the parent root and stream.
        assert!(
            settled(&parent, 1)
                .check_snapshot_leaves(snapshot_leaves(&stream))
                .is_err()
        );
        let mut rolled = child.clone();
        rolled.delete_for_test(coverage);
        assert_eq!(rolled.root(), parent.root());
        let mut parent_stream = Vec::new();
        parent.write_snapshot(&mut parent_stream).unwrap();
        let mut rolled_stream = Vec::new();
        rolled.write_snapshot(&mut rolled_stream).unwrap();
        assert_eq!(rolled_stream, parent_stream);
        settled(&parent, 1)
            .check_snapshot_leaves(snapshot_leaves(&parent_stream))
            .unwrap();
        // A longer ID is no ledger key.
        assert!(LedgerKey::from_parts(34, &[0; 99]).is_err());
    }

    #[test]
    fn python_service_anchor_resolves_the_historical_provider_stake() {
        let fixture = include_bytes!("../../nacre-order/tests/fixtures/read-write-parity.nbe");
        let mut reader = Reader::new(fixture);
        assert_eq!(VarU64::decode(&mut reader).unwrap().0, 6);
        for _ in 0..5 {
            let len = VarU64::decode(&mut reader).unwrap().0;
            reader.take(len as usize).unwrap();
        }
        let len = VarU64::decode(&mut reader).unwrap().0;
        let mut reader = Reader::new(reader.take(len as usize).unwrap());
        let count = VarU64::decode(&mut reader).unwrap().0;
        for _ in 0..count {
            let height = u64::decode(&mut reader).unwrap();
            let entries = VarU64::decode(&mut reader).unwrap().0;
            let mut ledger = Ledger::new();
            for _ in 0..entries {
                let space = u8::decode(&mut reader).unwrap();
                let key = LedgerKey::from_parts(space, reader.take(32).unwrap()).unwrap();
                let len = VarU64::decode(&mut reader).unwrap().0;
                let raw = reader.take(len as usize).unwrap();
                let leaf = LedgerLeaf::decode_exact_for(&key, raw).unwrap();
                let (digest, bytes) = ledger.prepare(&key, &leaf, false).unwrap();
                ledger.put_leaf(key, &leaf, digest, bytes, false).unwrap();
            }
            let expected = VarU64::decode(&mut reader).unwrap().0;
            let stakes = ledger.eligible_service_stakes(height).unwrap();
            assert_eq!(stakes.len() as u64, expected);
            for id in stakes.keys() {
                assert_eq!(id, &Hash::decode(&mut reader).unwrap());
            }
        }
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn immature_credits_are_ranged_by_account_after_rebuild_and_maturity() {
        let account = [0; 32];
        let other = [255; 32];
        let mut ledger = Ledger::new();
        ledger.schedule_credit(1, account, 2).unwrap();
        ledger.schedule_credit(1, account, 3).unwrap();
        ledger.schedule_credit(u64::MAX, account, 7).unwrap();
        ledger.schedule_credit(1, other, 11).unwrap();
        ledger.schedule_credit(2, other, 13).unwrap();

        let mut rebuilt = Ledger::new();
        for (&digest, &key) in &ledger.keys {
            let leaf = ledger.get(&key).unwrap().unwrap();
            let bytes = leaf.encode_for(&key).unwrap();
            rebuilt.put_leaf(key, &leaf, digest, bytes, false).unwrap();
        }
        assert_eq!(rebuilt.root(), ledger.root());
        assert_eq!(
            rebuilt.immature_credits(account).unwrap(),
            BTreeMap::from([(1, 5), (u64::MAX, 7)])
        );
        assert_eq!(
            rebuilt.immature_credits(other).unwrap(),
            BTreeMap::from([(1, 11), (2, 13)])
        );
        assert!(rebuilt.immature_credits([1; 32]).unwrap().is_empty());

        rebuilt.process_due(1).unwrap();
        assert_eq!(
            rebuilt.immature_credits(account).unwrap(),
            BTreeMap::from([(u64::MAX, 7)])
        );
        assert_eq!(
            rebuilt.immature_credits(other).unwrap(),
            BTreeMap::from([(2, 13)])
        );
        assert_eq!(rebuilt.spendable(account).unwrap(), 5);
        assert_eq!(rebuilt.spendable(other).unwrap(), 11);
    }

    #[test]
    fn damaged_later_event_preserves_all_earlier_due_posts() {
        let height = 55;
        let mut ledger = Ledger::new();
        let mut recipients = [[3; 32], [4; 32]];
        let subject = |account| LedgerKey::ImmatureCredit {
            unlock: height,
            account,
        };
        recipients.sort_by_key(|&account| subject(account).state_key());
        for account in recipients {
            ledger.schedule_credit(height, account, 11).unwrap();
            ledger.schedule_credit(height, account, 42).unwrap();
        }
        let last = subject(recipients[1]);
        let due = last.due_key(height).unwrap();
        for missing in [None, Some(due), Some(last)] {
            let mut damaged = ledger.clone();
            if let Some(key) = missing {
                damaged.keys.remove(&key.state_key());
                damaged.tree.delete(&key.state_key());
            } else {
                damaged.tree.insert(
                    due.state_key(),
                    LedgerLeaf::Due(DueEvent::Mature {
                        amount: 52,
                        recipient: recipients[1],
                    })
                    .encode_to_vec(),
                );
            }
            let root = damaged.root();
            assert!(damaged.validate_due_index(height - 1).is_err());
            assert!(damaged.process_due(height).is_err());
            assert!(damaged.schedule_credit(height, recipients[1], 1).is_err());
            assert_eq!(damaged.root(), root);
            assert_eq!(damaged.spendable(recipients[0]).unwrap(), 0);
        }
        let mut replay = ledger.clone();
        ledger.process_due(height).unwrap();
        ledger.process_due(height).unwrap();
        replay.process_due(height).unwrap();
        assert_eq!(ledger.root(), replay.root());
        for account in recipients {
            assert_eq!(ledger.spendable(account).unwrap(), 53);
            assert_eq!(ledger.get(&subject(account)).unwrap(), None);
            assert_eq!(
                ledger
                    .get(&subject(account).due_key(height).unwrap())
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn original_python_maturity_fixture_and_index_rejection() {
        use crate::{AcceptedCommit, BlockFact};
        let author = std::array::from_fn(|i| i as u8);
        let mut ledger = Ledger::new();
        for (height, amount) in [(1, 385802), (2, 771604)] {
            ledger
                .schedule_credit(height + 100, author, amount)
                .unwrap();
            ledger
                .insert(
                    LedgerKey::AcceptedCommit([height as u8; 32]),
                    LedgerLeaf::AcceptedCommit(AcceptedCommit {
                        height,
                        accepted_position: 0,
                        author,
                        gain: 4295,
                        bounty: None,
                    }),
                )
                .unwrap();
            ledger
                .insert(
                    LedgerKey::BlockFact { height },
                    LedgerLeaf::BlockFact(BlockFact {
                        gain: 4295,
                        model: [0; 32],
                    }),
                )
                .unwrap();
        }
        let root = ledger.root();
        ledger.process_due(100).unwrap();
        assert_eq!(ledger.root(), root);
        ledger.validate_due_index(100).unwrap();
        assert!(ledger.validate_due_index(101).is_err());
        let due = LedgerKey::ImmatureCredit {
            unlock: 101,
            account: author,
        }
        .due_key(101)
        .unwrap();
        let mut corrupt = ledger.clone();
        corrupt.tree.insert(
            due.state_key(),
            LedgerLeaf::Due(DueEvent::Mature {
                amount: 1,
                recipient: author,
            })
            .encode_to_vec(),
        );
        let corrupted_root = corrupt.root();
        assert!(corrupt.validate_due_index(100).is_err());
        assert!(corrupt.process_due(101).is_err());
        assert_eq!(corrupt.root(), corrupted_root);
        corrupt.tree.delete(&due.state_key());
        corrupt.keys.remove(&due.state_key());
        assert!(corrupt.validate_due_index(100).is_err());
        let hash = |hex: &str| nacre_replay::parse_hash(hex).unwrap();
        ledger.process_due(101).unwrap();
        assert_eq!(
            ledger.root(),
            hash("c5a40ad7ef2895d8517e13c0eedfe264ef9226ac0b4202e6fdedee541c44be05")
        );
        assert_eq!(ledger.spendable(author).unwrap(), 385802);
        ledger.process_due(101).unwrap();
        assert_eq!(ledger.spendable(author).unwrap(), 385802);
        ledger.process_due(102).unwrap();
        assert_eq!(
            ledger.root(),
            hash("57cbe5cc721107324a8fcb30661d42c19b20bafe31a4ebf994344e5d69835cb1")
        );
        assert_eq!(ledger.spendable(author).unwrap(), 1157406);
        assert_eq!(ledger.keys.len(), 1); // only the live account in the mutable-key index
    }
}
