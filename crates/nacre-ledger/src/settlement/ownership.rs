//! Read-only review of one signed ownership action on a private journal.

use nacre_codec::{BoundedString, Decode, Error, Hash, Reader};

use crate::{
    AssetKind, HeightJournal, Ledger, LedgerKey as Key, LedgerLeaf as Leaf, NameEntry, Receipt,
    SettlementError, SignedTx, Signer, TransactionAuthority,
};

pub struct OwnershipReview {
    pub receipt: Receipt,
    pub tag: u8,
    pub sender: Hash,
    pub payer: Hash,
    pub unit_limit: u64,
    pub max_base_fee: u128,
    pub base_rate: u128,
    pub reserve: u128,
    pub burn: u128,
    pub changes: Vec<OwnershipChange>,
}

pub struct OwnershipChange {
    pub key: Key,
    pub before: Option<Leaf>,
    pub after: Option<Leaf>,
}

impl HeightJournal<'_> {
    /// Simulate one Master transaction as the first transaction of this
    /// height. Consume the journal so its nonce, fees and effects cannot be
    /// reused for settlement.
    pub fn review_ownership(
        mut self,
        signed: &SignedTx<'_>,
    ) -> Result<OwnershipReview, SettlementError> {
        let &[tag @ 25..=35] = signed.tags() else {
            return Err(Error::InvalidValue("expected one ownership action").into());
        };
        if !self.receipts.is_empty() || self.ledger.root() != self.effective_parent.root() {
            return Err(Error::InvalidValue("ownership review requires a fresh journal").into());
        }
        let base_rate = self.parent.state.base_rate;
        let authority = self.include_transaction(&signed.request(self.block.net, base_rate))?;
        if authority.signer() != &Signer::Master {
            return Err(Error::InvalidValue("ownership review requires Master").into());
        }
        let keys = ownership_keys(&self.ledger, &authority, tag)?;
        let prior_burn = self.burned;
        self.execute_actions()?;
        let receipt = self
            .receipts
            .pop()
            .ok_or(Error::InvalidValue("ownership receipt"))?;
        let burn = self
            .burned
            .checked_sub(prior_burn)
            .and_then(|burn| burn.checked_sub(receipt.fee_burned))
            .ok_or(Error::InvalidValue("ownership burn"))?;
        let changes = keys
            .into_iter()
            .map(|key| {
                Ok(OwnershipChange {
                    key,
                    before: self.effective_parent.get(&key)?,
                    after: self.ledger.get(&key)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(OwnershipReview {
            receipt,
            tag,
            sender: authority.sender(),
            payer: authority.payer(),
            unit_limit: authority.unit_limit(),
            max_base_fee: authority.max_base_fee(),
            base_rate,
            reserve: authority.fee_reserve(),
            burn,
            changes,
        })
    }
}

fn ownership_keys(ledger: &Ledger, tx: &TransactionAuthority, tag: u8) -> Result<Vec<Key>, Error> {
    let fields = &mut Reader::new(&tx.ordinary[0]);
    let id = |space| nacre_state::object_id(&tx.id(), 0, 0, space);
    let primary = match tag {
        25 => Key::Stake(id(8)),
        26 | 27 => Key::Stake(Hash::decode(fields)?),
        28..=31 => NameEntry::key(&BoundedString::decode(fields)?),
        32 => Key::Asset(id(10)),
        33..=35 => Key::Asset(Hash::decode(fields)?),
        _ => unreachable!("checked ownership action"),
    };
    let mut keys = vec![primary];
    if tag == 26
        && ledger
            .provider(tx.sender())?
            .is_some_and(|entry| primary == Key::Stake(entry.body.stake))
    {
        keys.push(Key::Provider(tx.sender()));
    }
    if matches!(tag, 33 | 34)
        && let Key::Asset(asset) = primary
        && let Some(Leaf::Asset(entry)) = ledger.get(&primary)?
    {
        let account = if tag == 33 {
            Hash::decode(fields)?
        } else {
            tx.sender()
        };
        match entry.body.kind {
            AssetKind::Fungible { .. } => keys.push(Key::AssetBalance { account, asset }),
            AssetKind::Unique { .. } => {
                if let Ok(item) = u64::try_from(u128::decode(fields)?) {
                    keys.push(Key::UniqueItem { asset, item });
                }
            }
        }
    }
    Ok(keys)
}
