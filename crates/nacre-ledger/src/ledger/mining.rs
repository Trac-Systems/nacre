use nacre_codec::{Decode, Error, Hash, impl_nbe_struct};
use nacre_crypto::PublicKey;
use nacre_rules::grants::{GrantClose, GrantError, GrantEvent, MiningGrant, grant_setup_quote};

use super::{DueEvent, DueSubject, Ledger, LedgerKey, LedgerLeaf};
use crate::AuthRule;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MiningGrantEntry {
    pub depositor: Hash,
    pub rate: u128,
    pub deposit: u128,
    pub id: Hash,
    pub epoch: u64,
    pub key: [u8; 1985],
    pub limit: u128,
    pub free: u128,
    pub locked: u128,
    pub revoked: bool,
}

impl_nbe_struct!(MiningGrantEntry {
    depositor: Hash,
    rate: u128,
    deposit: u128,
    id: Hash,
    epoch: u64,
    key: [u8; 1985],
    limit: u128,
    free: u128,
    locked: u128,
    revoked: bool,
});

/// A founding close finished by the last lock return of a revoked grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AutomaticClose {
    pub owner: Hash,
    pub grant: Hash,
    pub returned: u128,
    pub deposit: u128,
}

pub(super) fn invalid_grant(_: GrantError) -> Error {
    Error::InvalidValue("mining grant")
}

impl MiningGrantEntry {
    pub fn view(&self, owner: Hash) -> MiningGrant<'_> {
        MiningGrant {
            owner,
            id: self.id,
            epoch: self.epoch,
            key: &self.key,
            limit: self.limit,
            free: self.free,
            locked: self.locked,
            revoked: self.revoked,
        }
    }

    pub(crate) fn validate(&self, owner: Hash) -> Result<bool, Error> {
        self.view(owner).remaining_loss().map_err(invalid_grant)?;
        let key =
            PublicKey::from_nbe(&self.key).map_err(|_| Error::InvalidValue("mining grant key"))?;
        key.validate()
            .map_err(|_| Error::InvalidValue("mining grant key"))?;
        Ok(matches!(key, PublicKey::Hybrid { .. })
            && self.depositor == owner
            && self
                .rate
                .checked_mul((32 + 2 + Self::MIN_ENCODED_LEN) as u128)
                == Some(self.deposit)
            && self.deposit > 0)
    }
}

fn contains_key(rule: &AuthRule, key: &PublicKey) -> bool {
    match rule {
        AuthRule::Single(current) => current.as_ref() == key,
        AuthRule::Threshold { keys, .. } => {
            keys.as_slice().iter().any(|slot| slot.key.as_ref() == key)
        }
        AuthRule::Recovery {
            primary, recovery, ..
        } => contains_key(primary, key) || contains_key(recovery, key),
    }
}

impl Ledger {
    pub fn mining_grant(&self, owner: Hash) -> Result<Option<MiningGrantEntry>, Error> {
        match self.get(&LedgerKey::MiningGrant(owner))? {
            Some(LedgerLeaf::MiningGrant(entry)) => Ok(Some(*entry)),
            None => Ok(None),
            _ => Err(Error::InvalidValue("mining grant leaf")),
        }
    }

    pub(crate) fn open_mining_grant(
        &mut self,
        owner: Hash,
        id: Hash,
        key: &PublicKey,
        limit: u128,
        rate: u128,
    ) -> Result<(), Error> {
        let mut account = self
            .account(owner)?
            .ok_or(Error::InvalidValue("mining grant owner"))?;
        let auth = account
            .auth
            .as_ref()
            .ok_or(Error::InvalidValue("mining grant owner auth"))?;
        if self.mining_grant(owner)?.is_some()
            || !matches!(key, PublicKey::Hybrid { .. })
            || contains_key(auth, key)
        {
            return Err(Error::InvalidValue("mining grant setup"));
        }
        let key: [u8; 1985] = key
            .to_nbe()
            .try_into()
            .map_err(|_| Error::InvalidValue("mining key length"))?;
        let deposit = grant_setup_quote(true, rate)
            .map_err(invalid_grant)?
            .deposit;
        let (grant, debit) = MiningGrant::open(
            owner,
            id,
            account.auth_epoch,
            &key,
            limit,
            deposit,
            account.balance,
        )
        .map_err(invalid_grant)?;
        let entry = MiningGrantEntry {
            depositor: owner,
            rate,
            deposit,
            id,
            epoch: grant.epoch,
            key,
            limit: grant.limit,
            free: grant.free,
            locked: grant.locked,
            revoked: grant.revoked,
        };
        account.balance -= debit;
        account.locked_deposit = account
            .locked_deposit
            .checked_add(deposit)
            .ok_or(Error::InvalidValue("mining grant deposit overflow"))?;
        let leaf = LedgerKey::MiningGrant(owner);
        let (digest, bytes) =
            self.prepare(&leaf, &LedgerLeaf::MiningGrant(Box::new(entry)), false)?;
        self.update_account(owner, account)?;
        self.put(leaf, digest, bytes);
        Ok(())
    }

    pub(crate) fn close_mining_grant(&mut self, owner: Hash, id: Hash) -> Result<(), Error> {
        let mut entry = self
            .mining_grant(owner)?
            .filter(|g| g.id == id)
            .ok_or(Error::InvalidValue("mining grant close"))?;
        match entry.view(owner).revoke_or_close().map_err(invalid_grant)? {
            GrantClose::Revoked(_) => {
                entry.revoked = true;
                self.write_mining_grant(owner, entry)
            }
            GrantClose::Closed { principal } => {
                let mut account = self
                    .account(owner)?
                    .ok_or(Error::InvalidValue("mining grant owner"))?;
                account.balance = account
                    .balance
                    .checked_add(principal)
                    .and_then(|balance| balance.checked_add(entry.deposit))
                    .ok_or(Error::InvalidValue("mining grant return overflow"))?;
                account.locked_deposit = account
                    .locked_deposit
                    .checked_sub(entry.deposit)
                    .ok_or(Error::InvalidValue("mining grant storage deposit"))?;
                self.update_account(owner, account)?;
                self.remove_mining_key(LedgerKey::MiningGrant(owner));
                Ok(())
            }
        }
    }

    pub(crate) fn write_mining_grant(
        &mut self,
        owner: Hash,
        entry: MiningGrantEntry,
    ) -> Result<(), Error> {
        let key = LedgerKey::MiningGrant(owner);
        let (digest, bytes) =
            self.prepare(&key, &LedgerLeaf::MiningGrant(Box::new(entry)), true)?;
        self.put(key, digest, bytes);
        Ok(())
    }

    pub(crate) fn lock_mining_grant(
        &mut self,
        entry: MiningGrantEntry,
        event: GrantEvent,
    ) -> Result<(), Error> {
        let key = LedgerKey::MiningGrant(event.owner);
        let due = key.due_key(event.due)?;
        let payment = LedgerLeaf::Due(DueEvent::ReturnMiningLock {
            amount: event.amount,
            recipient: event.owner,
        });
        let (digest, wire) = self.prepare(&due, &payment, false)?;
        self.write_mining_grant(event.owner, entry)?;
        self.put(due, digest, wire);
        Ok(())
    }

    pub(super) fn mining_event(&self, due: LedgerKey) -> Result<GrantEvent, Error> {
        let LedgerKey::Due {
            due: height,
            subject_space: DueSubject::MiningGrant,
            subject_key,
        } = due
        else {
            return Err(Error::InvalidValue("mining return key"));
        };
        let Some(LedgerLeaf::Due(DueEvent::ReturnMiningLock { amount, recipient })) =
            self.get(&due)?
        else {
            return Err(Error::InvalidValue("mining return event"));
        };
        let grant = self
            .mining_grant(recipient)?
            .ok_or(Error::InvalidValue("missing mining return grant"))?;
        if LedgerKey::MiningGrant(recipient).state_key() != subject_key {
            return Err(Error::InvalidValue("mining return subject"));
        }
        Ok(GrantEvent {
            due: height,
            owner: recipient,
            grant_id: grant.id,
            amount,
        })
    }

    /// Return one matured lock. Under the founding money terms (16 Money)
    /// the return that clears the last lock of a revoked grant also closes
    /// it: the leaf is deleted and free plus the storage deposit go to the
    /// recorded owner, exactly as a 43 close with no lock would.
    pub(super) fn return_mining_lock(
        &mut self,
        due: LedgerKey,
    ) -> Result<Option<AutomaticClose>, Error> {
        let event = self.mining_event(due)?;
        let mut grant = self
            .mining_grant(event.owner)?
            .ok_or(Error::InvalidValue("missing mining grant"))?;
        let returned = grant
            .view(event.owner)
            .return_lock(event.due, event)
            .map_err(invalid_grant)?;
        (grant.free, grant.locked) = (returned.free, returned.locked);
        let close = (self.safety.is_some() && grant.revoked && grant.locked == 0).then_some(
            AutomaticClose {
                owner: event.owner,
                grant: grant.id,
                returned: grant.free,
                deposit: grant.deposit,
            },
        );
        self.write_mining_grant(event.owner, grant)?;
        self.remove_mining_key(due);
        if let Some(close) = close {
            self.close_mining_grant(close.owner, close.grant)?;
        }
        Ok(close)
    }

    fn remove_mining_key(&mut self, key: LedgerKey) {
        let digest = key.state_key();
        self.keys.remove(&digest);
        self.tree.delete(&digest);
    }
}
