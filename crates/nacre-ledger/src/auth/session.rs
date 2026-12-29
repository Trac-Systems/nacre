//! Session grant fields, the space-3 deposit and rolling allowance rings (08 §4).

use nacre_codec::{
    BoundedString, Decode, Encode, Error, Hash, List, Reader, SortedSet, impl_nbe_struct,
};
use nacre_crypto::PublicKey;

use super::{AuthorityPolicy, SessionKeys, decode_public_key, maximum_witness_len};

pub const SESSION_ACTIONS: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 9)
    | (1 << 10)
    | (1 << 11)
    | (1 << 12)
    | (1 << 13)
    | (1 << 16)
    | (1 << 17)
    | (1 << 19)
    | (1 << 20)
    | (1 << 22)
    | (1 << 23)
    | (1 << 24)
    | (1 << 36)
    | (1 << 37)
    | (1 << 39)
    | (1 << 48)
    | (1 << 49);

/// The training pledge permission of the founding profile. A session
/// holding it may sign the author's safety-pledge authority. Like 48 and
/// 49 it is never a Tx action (16 Pledge and authorization).
pub const TRAINING_PLEDGE: u8 = 47;

/// Founding-profile claim permissions. Each authorizes the Tx action of the
/// same tag, or for [`ANNOUNCE_RENEWAL`] a renewal outside Tx, and pays only
/// the payee the rule fixes (16 Session claim permissions).
///
/// Expired escrow refund to the recorded creator, at or after the deadline.
pub const ESCROW_REFUND: u8 = 15;
/// Withdrawal of the sender's own due, unslashed stake to the owner.
pub const STAKE_WITHDRAW: u8 = 27;
/// Renewal of the sender's own name. No register, transfer or retarget.
pub const NAME_RENEW: u8 = 29;
/// Redemption of a tab whose provider is the sender. Only the provider is paid.
pub const TAB_REDEEM: u8 = 38;
/// Same-epoch renewal of the account's verified KEM announcement. Like 47 to
/// 49 it is never a Tx action.
pub const ANNOUNCE_RENEWAL: u8 = 45;
/// Sole first-position score filing. The filing sender always collects.
pub const SCORE_CLAIM: u8 = 55;

/// The bits only a founding-profile session grant may hold.
pub const FOUNDING_SESSION_ACTIONS: u64 = (1 << ESCROW_REFUND)
    | (1 << STAKE_WITHDRAW)
    | (1 << NAME_RENEW)
    | (1 << TAB_REDEEM)
    | (1 << ANNOUNCE_RENEWAL)
    | (1 << TRAINING_PLEDGE)
    | (1 << SCORE_CLAIM);

/// Every bit a session grant may hold under the founding profile. Other
/// profiles grant only [`SESSION_ACTIONS`].
pub const SAFETY_SESSION_ACTIONS: u64 = SESSION_ACTIONS | FOUNDING_SESSION_ACTIONS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssetLimit {
    pub asset: Hash,
    pub limit: u128,
}
impl_nbe_struct!(AssetLimit {
    asset: Hash,
    limit: u128
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallRule {
    pub contract: Hash,
    pub method: BoundedString<64>,
    pub asset: Hash,
    pub cap: u128,
}
impl_nbe_struct!(CallRule { contract: Hash, method: BoundedString<64>, asset: Hash, cap: u128 });

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionGrant {
    pub key: Box<PublicKey>,
    pub co_key: Option<Box<PublicKey>>,
    pub expiry_height: u64,
    pub max_per_day: List<AssetLimit, 8>,
    pub recipients: Option<SortedSet<Hash, 64>>,
    pub actions: u64,
    pub lane: u16,
    pub calls: SortedSet<CallRule, 8>,
}

impl Encode for SessionGrant {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key.to_nbe());
        match &self.co_key {
            None => 0u8.encode(out),
            Some(key) => {
                1u8.encode(out);
                out.extend_from_slice(&key.to_nbe());
            }
        }
        self.expiry_height.encode(out);
        self.max_per_day.encode(out);
        self.recipients.encode(out);
        self.actions.encode(out);
        self.lane.encode(out);
        self.calls.encode(out);
    }
}

impl Decode for SessionGrant {
    const MIN_ENCODED_LEN: usize = 34 + 1 + 8 + 1 + 1 + 8 + 2 + 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let key = Box::new(decode_public_key(reader)?);
        let co_key = match u8::decode(reader)? {
            0 => None,
            1 => Some(Box::new(decode_public_key(reader)?)),
            tag => return Err(Error::UnknownEnumTag(tag)),
        };
        let grant = Self {
            key,
            co_key,
            expiry_height: u64::decode(reader)?,
            max_per_day: List::decode(reader)?,
            recipients: Option::decode(reader)?,
            actions: u64::decode(reader)?,
            lane: u16::decode(reader)?,
            calls: SortedSet::decode(reader)?,
        };
        grant.validate_order()?;
        Ok(grant)
    }
}

impl SessionGrant {
    pub fn validate_order(&self) -> Result<(), Error> {
        if self
            .max_per_day
            .as_slice()
            .windows(2)
            .any(|p| p[0].asset >= p[1].asset)
        {
            return Err(Error::NonIncreasingSet);
        }
        let mut selectors = std::collections::BTreeSet::new();
        for call in self.calls.as_slice() {
            if !selectors.insert((call.contract, call.method.as_str(), call.asset)) {
                return Err(Error::InvalidValue("duplicate session call selector"));
            }
        }
        Ok(())
    }

    fn validate_constraints(&self) -> Result<(), Error> {
        self.validate_order()?;
        if self.expiry_height == 0
            || self.lane >= 16
            || self.actions & !SAFETY_SESSION_ACTIONS != 0
            || !self.calls.as_slice().is_empty()
            || self
                .max_per_day
                .as_slice()
                .iter()
                .any(|entry| entry.limit == 0)
        {
            return Err(Error::InvalidValue("session grant constraints"));
        }
        Ok(())
    }

    pub(super) fn validate_fields(&self, height: u64) -> Result<(), Error> {
        self.validate_constraints()?;
        if height >= self.expiry_height {
            return Err(Error::InvalidValue("session expired"));
        }
        self.keys([0; 32], 0).validate()
    }

    pub fn validate(&self, height: u64, policy: AuthorityPolicy) -> Result<(), Error> {
        self.validate_fields(height)?;
        if !policy.safety && self.actions & FOUNDING_SESSION_ACTIONS != 0 {
            return Err(Error::InvalidValue("session grant constraints"));
        }
        let proof = 1
            + maximum_witness_len(&self.key)
            + self.co_key.as_deref().map_or(0, maximum_witness_len);
        // v, Session selector (including ID), None initial, Proof.
        if self.actions & ((1 << TRAINING_PLEDGE) | (1 << 48) | (1 << 49)) != 0 {
            let content = 8 + proof;
            let counted = super::proof::counted_len(content);
            if content > policy.caps.authority_bytes {
                return Err(Error::InvalidValue("session authority capacity"));
            }
            if (self.permits(48) || self.permits(TRAINING_PLEDGE))
                && 244 + 40 + 1 + counted > policy.commit_bytes
            {
                return Err(Error::InvalidValue("session commitment capacity"));
            }
            if self.permits(49)
                && nacre_rules::trials::RevealCore::BYTES + counted > policy.reveal_bytes
            {
                return Err(Error::InvalidValue("session reveal capacity"));
            }
        }
        // Minimum unsponsored transfer Tx with the four-byte session ID.
        if 186 + 4 + 3 + proof > policy.signed_tx_bytes {
            return Err(Error::InvalidValue("session transaction capacity"));
        }
        Ok(())
    }

    pub fn keys(&self, account: Hash, key_id: u32) -> SessionKeys<'_> {
        SessionKeys {
            account,
            key_id,
            key: &self.key,
            co_key: self.co_key.as_deref(),
        }
    }

    pub fn permits(&self, permission: u8) -> bool {
        1u64.checked_shl(u32::from(permission))
            .is_some_and(|bit| self.actions & SAFETY_SESSION_ACTIONS & bit != 0)
    }

    pub fn permits_recipient(&self, account: Hash, recipient: Hash) -> bool {
        recipient == account
            || self
                .recipients
                .as_ref()
                .is_none_or(|list| list.as_slice().binary_search(&recipient).is_ok())
    }

    /// Check the recipients resolved by the owning action, including potential
    /// beneficiaries and discretionary refunds. Automatic deposit returns are
    /// excluded by the caller. Funding a bounty requires unrestricted recipients.
    pub fn check_recipients(
        &self,
        account: Hash,
        permission: u8,
        recipients: &[Hash],
    ) -> Result<(), Error> {
        if !self.permits(permission)
            || (permission == 22 && self.recipients.is_some())
            || recipients
                .iter()
                .any(|&to| !self.permits_recipient(account, to))
        {
            return Err(Error::InvalidValue("session recipient scope"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RingSlot {
    pub height: u64,
    pub amount: u128,
}
impl_nbe_struct!(RingSlot {
    height: u64,
    amount: u128
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ring([RingSlot; 144]);

impl Default for Ring {
    fn default() -> Self {
        Self([RingSlot::default(); 144])
    }
}

impl Encode for Ring {
    fn encode(&self, out: &mut Vec<u8>) {
        for slot in &self.0 {
            slot.encode(out);
        }
    }
}

impl Decode for Ring {
    const MIN_ENCODED_LEN: usize = 144 * 24;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut ring = Self::default();
        for slot in &mut ring.0 {
            *slot = RingSlot::decode(reader)?;
        }
        ring.validate()?;
        Ok(ring)
    }
}

impl Ring {
    pub fn slots(&self) -> &[RingSlot; 144] {
        &self.0
    }

    fn validate(&self) -> Result<(), Error> {
        for (index, slot) in self.0.iter().enumerate() {
            if (slot.amount == 0 && slot.height != 0)
                || (slot.amount != 0 && slot.height % 144 != index as u64)
            {
                return Err(Error::InvalidValue("session ring slot"));
            }
        }
        Ok(())
    }

    pub fn used(&self, height: u64) -> Result<u128, Error> {
        self.0
            .iter()
            .filter(|slot| slot.height <= height && height - slot.height < 144)
            .try_fold(0u128, |sum, slot| {
                sum.checked_add(slot.amount)
                    .ok_or(Error::InvalidValue("session allowance overflow"))
            })
    }

    pub fn debit(&mut self, height: u64, amount: u128, limit: u128) -> Result<(), Error> {
        if amount == 0 {
            return Ok(());
        }
        if self
            .used(height)?
            .checked_add(amount)
            .is_none_or(|total| total > limit)
        {
            return Err(Error::InvalidValue("session allowance exceeded"));
        }
        let slot = &mut self.0[(height % 144) as usize];
        let prior = if slot.height == height {
            slot.amount
        } else {
            0
        };
        *slot = RingSlot {
            height,
            amount: prior
                .checked_add(amount)
                .ok_or(Error::InvalidValue("session allowance overflow"))?,
        };
        Ok(())
    }
}

/// Space 3, class D. The 32-byte depositor, rate and funded deposit
/// immediately precede the epoch and grant fields, after the leaf version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionEntry {
    pub depositor: Hash,
    pub rate: u128,
    pub deposit: u128,
    pub epoch: u64,
    pub grant: SessionGrant,
    pub spent: List<Ring, 8>,
}
impl_nbe_struct!(SessionEntry { depositor: Hash, rate: u128, deposit: u128, epoch: u64, grant: SessionGrant, spent: List<Ring, 8> });

impl SessionEntry {
    pub(crate) fn new(
        account: Hash,
        epoch: u64,
        grant: SessionGrant,
        rate: u128,
    ) -> Result<Self, Error> {
        let spent = List::new(vec![Ring::default(); grant.max_per_day.as_slice().len()])?;
        let mut entry = Self {
            depositor: account,
            rate,
            deposit: 0,
            epoch,
            grant,
            spent,
        };
        entry.deposit = entry.required_deposit()?;
        Ok(entry)
    }

    /// Class D body, including its envelope fields and ring-list count.
    pub fn encoded_len(&self) -> usize {
        72 + self.grant.encode_to_vec().len()
            + 1
            + self.spent.as_slice().len() * Ring::MIN_ENCODED_LEN
    }

    pub fn required_deposit(&self) -> Result<u128, Error> {
        self.rate
            .checked_mul((32 + 2 + self.encoded_len()) as u128)
            .ok_or(Error::InvalidValue("session deposit overflow"))
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        self.grant.validate_constraints()?;
        if self.rate == 0
            || self.deposit != self.required_deposit()?
            || self.spent.as_slice().len() != self.grant.max_per_day.as_slice().len()
        {
            return Err(Error::InvalidValue("session entry fields"));
        }
        for (ring, limit) in self
            .spent
            .as_slice()
            .iter()
            .zip(self.grant.max_per_day.as_slice())
        {
            ring.validate()?;
            if ring.slots().iter().any(|slot| slot.amount > limit.limit) {
                return Err(Error::InvalidValue("session ring amount"));
            }
        }
        Ok(())
    }

    pub fn remaining(&self, height: u64, asset: Hash) -> Result<u128, Error> {
        let Ok(index) = self
            .grant
            .max_per_day
            .as_slice()
            .binary_search_by_key(&asset, |entry| entry.asset)
        else {
            return Ok(0);
        };
        let limit = self.grant.max_per_day.as_slice()[index].limit;
        let ring = self
            .spent
            .as_slice()
            .get(index)
            .ok_or(Error::InvalidValue("session ring count"))?;
        limit
            .checked_sub(ring.used(height)?)
            .ok_or(Error::InvalidValue("session allowance exceeded"))
    }

    /// Post a positive gross debit. A reserved fee stays encumbered in NACRE
    /// until actual fees are posted, and is excluded from other assets.
    pub fn debit(
        &mut self,
        height: u64,
        asset: Hash,
        amount: u128,
        reserved_fee: u128,
    ) -> Result<(), Error> {
        if amount == 0 {
            return Ok(());
        }
        let index = self
            .grant
            .max_per_day
            .as_slice()
            .binary_search_by_key(&asset, |entry| entry.asset)
            .map_err(|_| Error::InvalidValue("session asset allowance"))?;
        let limit = self.grant.max_per_day.as_slice()[index]
            .limit
            .checked_sub(if asset == [0; 32] { reserved_fee } else { 0 })
            .ok_or(Error::InvalidValue("reserved session fee"))?;
        let mut rings = self.spent.clone().into_inner();
        rings
            .get_mut(index)
            .ok_or(Error::InvalidValue("session ring count"))?
            .debit(height, amount, limit)?;
        self.spent = List::new(rings)?;
        Ok(())
    }
}
