use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, Hash, HashContext, Reader, h,
};
use std::collections::BTreeMap;

use super::WalletKind;
use crate::objects::*;
use crate::{Ledger, LedgerKey as Key, LedgerLeaf as Leaf, TransactionAuthority};
use nacre_crypto::Net;

const NACRE: Hash = [0; 32];

pub(super) fn require(condition: bool, why: &'static str) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::InvalidValue(why))
    }
}

impl TransactionAuthority {
    /// Preview scoped deferred payments, tabs and accompanying transfers on the
    /// inclusion copy. Report gross session debits, including storage, with
    /// the fee still reserved. The caller must also run the metered preview.
    pub fn preview_session_actions(
        &self,
        mut inclusion: Ledger,
        net: Net,
    ) -> Result<BTreeMap<Hash, u128>, Error> {
        require(self.session_id().is_some(), "session signer")?;
        inclusion.debit(self.payer(), self.fee_reserve())?;
        let sender = self.sender();
        let height = self.height();
        let policy = self.policy();
        let mut transfers = self.transfers.iter();
        let mut ordinary = self.ordinary.iter();
        let mut gross = BTreeMap::<Hash, u128>::new();
        let mut check = |mut step: Step<'_>, tag| {
            step.check(self, tag)?;
            for (asset, amount) in step.debits {
                let total = gross.entry(asset).or_default();
                *total = total.checked_add(amount).ok_or(Error::LengthOverflow)?;
            }
            Ok::<_, Error>(())
        };
        for (index, &tag) in self.action_tags().iter().enumerate() {
            match tag {
                0 | 1 => {
                    let transfer = transfers.next().expect("framed transfer");
                    for &(to, amount) in &transfer.outputs {
                        let mut step = Step::new(&mut inclusion, sender, net, policy.deposit_rate)?;
                        step.transfer(transfer.asset, to, amount, true)?;
                        check(step, tag)?;
                    }
                }
                9..=13 | 15 | 27 | 29 | 36..=39 => {
                    let fields = ordinary.next().expect("framed action");
                    let mut step = Step::new(&mut inclusion, sender, net, policy.deposit_rate)?;
                    step.session = true;
                    step.apply(tag, fields, height, self.id(), index as u16)?;
                    check(step, tag)?;
                }
                _ => return Err(Error::InvalidValue("unsupported session preview action")),
            }
        }
        Ok(gross)
    }
}

/// One private payment step. Deposit returns and same-step credits cannot
/// finance its outgoing native debits or new storage.
pub(super) struct Step<'a> {
    pub ledger: &'a mut Ledger,
    pub keys: Vec<Key>,
    sender: Hash,
    opening: u128,
    pub(super) deposits: u128,
    pub(super) payment_funding: Option<(WalletKind, Hash, u128)>,
    debits: Vec<(Hash, u128)>,
    recipients: Vec<Hash>,
    created: Vec<Hash>,
    net: Net,
    deposit_rate: u128,
    /// A session signs this step: the founding claim permissions keep
    /// only their session-scoped effects (16 Session claim permissions).
    pub(super) session: bool,
}

impl<'a> Step<'a> {
    pub fn new(
        ledger: &'a mut Ledger,
        sender: Hash,
        net: Net,
        deposit_rate: u128,
    ) -> Result<Self, Error> {
        let opening = ledger.spendable(sender)?;
        Ok(Self {
            ledger,
            keys: Vec::new(),
            sender,
            opening,
            deposits: 0,
            payment_funding: None,
            debits: Vec::new(),
            recipients: Vec::new(),
            created: Vec::new(),
            net,
            deposit_rate,
            session: false,
        })
    }

    pub fn check(&mut self, tx: &TransactionAuthority, tag: u8) -> Result<(), Error> {
        self.check_gross()?;
        tx.charge_action(
            self.ledger,
            tx.policy(),
            tag,
            &self.recipients,
            &self.debits,
        )
    }

    pub(super) fn check_gross(&self) -> Result<(), Error> {
        let gross = self
            .debits
            .iter()
            .filter(|(asset, _)| *asset == NACRE)
            .try_fold(0u128, |sum, (_, amount)| sum.checked_add(*amount));
        require(
            gross.is_some_and(|gross| gross <= self.opening),
            "gross funding",
        )
    }

    fn debit(&mut self, amount: u128) -> Result<(), Error> {
        require(amount > 0, "positive debit")?;
        self.debits.push((NACRE, amount));
        self.keys.push(Key::Account(self.sender));
        self.ledger.debit(self.sender, amount)
    }

    fn credit(&mut self, account: Hash, amount: u128) -> Result<(), Error> {
        self.keys.push(Key::Account(account));
        self.ledger.credit(account, amount)
    }

    fn recipient(&mut self, account: Hash, can_create: bool) -> Result<(), Error> {
        let absent = self.ledger.account(account)?.is_none();
        require(can_create || !absent, "missing recipient")?;
        if absent && !self.created.contains(&account) {
            self.created.push(account);
        }
        self.recipients.push(account);
        Ok(())
    }

    /// Work for the absent native recipients this step creates by a first
    /// voluntary credit: NEW_ACCOUNT_WORK once per identity.
    pub(super) fn creation_work(&self) -> u64 {
        nacre_rewards::NEW_ACCOUNT_WORK.saturating_mul(self.created.len() as u64)
    }

    fn deposit(&mut self, owner: Hash, prior: u128, next: u128) -> Result<(), Error> {
        if next > prior {
            let increase = next - prior;
            self.deposits = self
                .deposits
                .checked_add(increase)
                .ok_or(Error::LengthOverflow)?;
            self.debits.push((NACRE, increase));
        }
        self.keys.push(Key::Account(owner));
        self.ledger.change_storage_deposit(owner, prior, next)
    }

    fn write(&mut self, key: Key, leaf: Leaf, replace: bool) -> Result<(), Error> {
        self.ledger.write_object(key, leaf, replace)?;
        self.keys.push(key);
        Ok(())
    }

    fn create(&mut self, key: Key, leaf: Leaf) -> Result<(), Error> {
        let (owner, amount) = leaf.storage().expect("Class D object");
        self.deposit(owner, 0, amount)?;
        self.write(key, leaf, false)
    }

    fn remove(&mut self, key: Key, owner: Hash, deposit: u128) -> Result<(), Error> {
        self.ledger.remove_object(key)?;
        self.keys.push(key);
        self.deposit(owner, deposit, 0)
    }

    fn remove_stored<T>(&mut self, key: Key, value: &Stored<T>) -> Result<(), Error> {
        self.remove(key, value.depositor, value.deposit)
    }

    fn asset(&self, id: Hash) -> Result<Stored<AssetEntry>, Error> {
        match self.ledger.get(&Key::Asset(id))? {
            Some(Leaf::Asset(value)) => Ok(*value),
            _ => Err(Error::InvalidValue("unknown asset")),
        }
    }

    pub fn fungible(&self, id: Hash) -> Result<bool, Error> {
        Ok(id == NACRE || matches!(self.asset(id)?.body.kind, AssetKind::Fungible { .. }))
    }

    fn pay(
        &mut self,
        asset: Hash,
        amount: u128,
        to: Option<Hash>,
        source: bool,
        voluntary: bool,
    ) -> Result<(), Error> {
        require(amount > 0, "positive payment")?;
        if let Some(to) = to {
            self.recipient(
                to,
                voluntary && asset == NACRE && amount >= nacre_rewards::MIN_ACCOUNT_BALANCE,
            )?;
        }
        if asset == NACRE {
            if source {
                self.debit(amount)?;
            }
            if let Some(to) = to {
                self.credit(to, amount)?;
            }
            return Ok(());
        }
        require(self.fungible(asset)?, "fungible payment asset")?;
        let source_key = Key::AssetBalance {
            account: self.sender,
            asset,
        };
        let source_balance = if source {
            let Some(Leaf::AssetBalance(balance)) = self.ledger.get(&source_key)? else {
                return Err(Error::InvalidValue("missing source asset balance"));
            };
            require(balance.body >= amount, "insufficient asset balance")?;
            self.debits.push((asset, amount));
            if to == Some(self.sender) {
                return Ok(());
            }
            Some(balance)
        } else {
            None
        };
        if let Some(account) = to {
            let key = Key::AssetBalance { account, asset };
            if let Some(Leaf::AssetBalance(mut balance)) = self.ledger.get(&key)? {
                balance.body = balance
                    .body
                    .checked_add(amount)
                    .ok_or(Error::InvalidValue("asset balance overflow"))?;
                self.write(key, Leaf::AssetBalance(balance), true)?;
            } else {
                let balance = Stored::new(self.sender, amount, 0, self.deposit_rate)?;
                self.create(key, Leaf::AssetBalance(Box::new(balance)))?;
            }
        }
        if let Some(mut balance) = source_balance {
            if balance.body == amount {
                self.remove_stored(source_key, &balance)?;
            } else {
                balance.body -= amount;
                self.write(source_key, Leaf::AssetBalance(balance), true)?;
            }
        }
        Ok(())
    }

    pub fn transfer(
        &mut self,
        asset: Hash,
        to: Hash,
        amount: u128,
        session: bool,
    ) -> Result<bool, Error> {
        if self.fungible(asset)? {
            self.pay(asset, amount, Some(to), true, true)?;
            return Ok(true);
        }
        require(!session, "unique item requires Master")?;
        self.recipient(to, false)?;
        let item = u64::try_from(amount).map_err(|_| Error::InvalidValue("unique item number"))?;
        let key = Key::UniqueItem { asset, item };
        let Some(Leaf::UniqueItem(mut value)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown unique item"));
        };
        require(value.body.owner == self.sender, "unique item owner")?;
        value.body.owner = to;
        self.write(key, Leaf::UniqueItem(value), true)?;
        Ok(false)
    }

    pub fn apply(
        &mut self,
        tag: u8,
        fields: &[u8],
        height: u64,
        tx: Hash,
        index: u16,
    ) -> Result<u128, Error> {
        let mut r = Reader::new(fields);
        let id = |space| nacre_state::object_id(&tx, index, 0, space);
        let burn = match tag {
            9..=21 => {
                self.deferred(tag, &mut r, height, id)?;
                0
            }
            25..=27 => {
                self.stake(tag, &mut r, height, id)?;
                0
            }
            28..=31 => self.name(tag, &mut r, height)?,
            32..=35 => {
                self.issue(tag, &mut r, id)?;
                0
            }
            36..=39 => {
                self.tab(tag, &mut r, height, id)?;
                0
            }
            51 | 52 => {
                self.enroll_provider(tag, &mut r, height)?;
                0
            }
            _ => unreachable!("checked dispatch tag"),
        };
        require(r.remaining() == 0, "trailing action fields")?;
        Ok(burn)
    }

    fn name(&mut self, tag: u8, r: &mut Reader<'_>, height: u64) -> Result<u128, Error> {
        let name = BoundedString::<63>::decode(r)?;
        require(NameEntry::valid(&name), "name syntax")?;
        let key = NameEntry::key(&name);
        let old = match self.ledger.get(&key)? {
            Some(Leaf::Name(entry)) => {
                require(entry.body.name == name, "name collision")?;
                Some(entry)
            }
            _ => None,
        };
        let mut body = if tag == 28 {
            require(
                old.as_ref()
                    .is_none_or(|old| height >= old.body.expiry + NAME_GRACE),
                "name reserved",
            )?;
            NameEntry {
                name,
                owner: self.sender,
                target: self.sender,
                expiry: height,
            }
        } else {
            let old = old.as_ref().ok_or(Error::InvalidValue("unknown name"))?;
            let grace = if tag == 29 { NAME_GRACE } else { 0 };
            require(
                old.body.owner == self.sender && height < old.body.expiry + grace,
                "name ownership or expiry",
            )?;
            old.body.clone()
        };
        let mut burn = 0;
        if tag <= 29 {
            let years = u64::from(u8::decode(r)?);
            require((1..=10).contains(&years), "name rent years")?;
            body.expiry = body
                .expiry
                .max(height)
                .checked_add(years * NAME_YEAR)
                .ok_or(Error::InvalidValue("name expiry overflow"))?;
            require(
                body.expiry - height <= 10 * NAME_YEAR
                    && body.expiry.checked_add(NAME_GRACE).is_some(),
                "name expiry cap",
            )?;
            burn = u128::from(years) * 10u128.pow(12 - body.name.as_str().len().min(6) as u32);
            self.debit(burn)?;
        } else {
            let to = Hash::decode(r)?;
            self.recipient(to, false)?;
            if tag == 30 {
                body.owner = to;
            } else {
                body.target = to;
            }
        }
        if tag == 28 {
            let entry = Stored::new(self.sender, body, 0, self.deposit_rate)?;
            if let Some(old) = old {
                require(
                    self.ledger.spendable(self.sender)? >= entry.deposit,
                    "name replacement funding",
                )?;
                self.remove_stored(key, &old)?;
            }
            self.create(key, Leaf::Name(Box::new(entry)))?;
        } else {
            let mut entry = old.expect("existing name");
            entry.body = body;
            self.write(key, Leaf::Name(entry), true)?;
        }
        Ok(burn)
    }

    fn issue(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        id: impl FnOnce(u8) -> Hash,
    ) -> Result<(), Error> {
        if tag == 32 {
            let kind = AssetKind::decode(r)?;
            let authority = Option::<Hash>::decode(r)?;
            if let Some(owner) = authority {
                self.recipient(owner, false)?;
            }
            let body = AssetEntry {
                kind,
                authority,
                metadata: Hash::decode(r)?,
                outstanding: 0,
                issued: 0,
            };
            return self.create(
                Key::Asset(id(10)),
                Leaf::Asset(Box::new(Stored::new(
                    self.sender,
                    body,
                    0,
                    self.deposit_rate,
                )?)),
            );
        }
        let asset = Hash::decode(r)?;
        let key = Key::Asset(asset);
        let mut entry = self.asset(asset)?;
        if tag != 34 {
            require(
                entry.body.authority == Some(self.sender),
                "asset mint authority",
            )?;
        }
        if tag == 35 {
            let authority = Option::<Hash>::decode(r)?;
            if let Some(owner) = authority {
                self.recipient(owner, false)?;
            }
            entry.body.authority = authority;
        } else {
            let to = if tag == 33 {
                Some(Hash::decode(r)?)
            } else {
                None
            };
            let mut amount = u128::decode(r)?;
            require(amount > 0, "positive asset amount")?;
            let metadata = if tag == 33 {
                Option::<Hash>::decode(r)?
            } else {
                None
            };
            if matches!(entry.body.kind, AssetKind::Unique { .. }) {
                let item =
                    u64::try_from(amount).map_err(|_| Error::InvalidValue("unique item number"))?;
                let item_key = Key::UniqueItem { asset, item };
                if let Some(owner) = to {
                    self.recipient(owner, false)?;
                    require(
                        entry.body.issued.checked_add(1) == Some(item),
                        "unique item sequence",
                    )?;
                    let metadata = metadata.ok_or(Error::InvalidValue("unique item metadata"))?;
                    let value = Stored::new(
                        self.sender,
                        UniqueItem { owner, metadata },
                        0,
                        self.deposit_rate,
                    )?;
                    self.create(item_key, Leaf::UniqueItem(Box::new(value)))?;
                    entry.body.issued = item;
                } else {
                    let Some(Leaf::UniqueItem(value)) = self.ledger.get(&item_key)? else {
                        return Err(Error::InvalidValue("unknown unique item"));
                    };
                    require(value.body.owner == self.sender, "unique item owner")?;
                    self.remove_stored(item_key, &value)?;
                }
                amount = 1;
            } else {
                require(metadata.is_none(), "fungible asset metadata")?;
                self.pay(asset, amount, to, tag == 34, false)?;
            }
            entry.body.outstanding = if tag == 33 {
                entry.body.outstanding.checked_add(amount)
            } else {
                entry.body.outstanding.checked_sub(amount)
            }
            .ok_or(Error::InvalidValue("asset outstanding amount"))?;
        }
        let next = entry
            .rate
            .checked_mul((98 + entry.body.encode_to_vec().len()) as u128)
            .ok_or(Error::InvalidValue("asset deposit overflow"))?;
        require(next <= entry.deposit, "asset cannot grow its deposit")?;
        if next != entry.deposit {
            self.deposit(entry.depositor, entry.deposit, next)?;
            entry.deposit = next;
        }
        self.write(key, Leaf::Asset(Box::new(entry)), true)
    }

    fn stake(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        height: u64,
        id: impl FnOnce(u8) -> Hash,
    ) -> Result<(), Error> {
        if tag == 25 {
            let body = Stake {
                owner: self.sender,
                provider: bool::decode(r)?,
                amount: u128::decode(r)?,
                delay: u64::decode(r)?,
                release: None,
            };
            require(
                height < STAKE_EXIT && (1..=STAKE_DELAY).contains(&body.delay),
                "stake exit or delay",
            )?;
            self.debit(body.amount)?;
            let entry = Stored::new(self.sender, body, 8, self.deposit_rate)?;
            return self.create(Key::Stake(id(8)), Leaf::Stake(Box::new(entry)));
        }
        let key = Key::Stake(Hash::decode(r)?);
        let Some(Leaf::Stake(mut entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown stake"));
        };
        require(entry.body.owner == self.sender, "stake owner")?;
        if tag == 26 {
            require(
                entry.body.release.is_none() && height < STAKE_EXIT,
                "stake already exiting",
            )?;
            self.disable_provider(self.sender, key, height)?;
            entry.body.release = Some(height + entry.body.exit_delay());
            self.write(key, Leaf::Stake(entry), true)
        } else {
            require(height >= entry.body.withdrawal_height(), "stake not due")?;
            self.credit(self.sender, entry.body.amount)?;
            self.remove_stored(key, &entry)
        }
    }
}

mod deferred;

mod market;
