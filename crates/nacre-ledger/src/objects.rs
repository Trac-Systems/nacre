//! Transaction-owned ledger bodies and Class D storage envelopes.
use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, Hash, HashContext, h, impl_nbe_enum,
    impl_nbe_struct,
};

use crate::LedgerKey;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stored<T> {
    pub depositor: Hash,
    pub rate: u128,
    pub deposit: u128,
    pub body: T,
}

impl<T: Encode> Encode for Stored<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.depositor.encode(out);
        self.rate.encode(out);
        self.deposit.encode(out);
        self.body.encode(out);
    }
}

impl<T: Decode> Decode for Stored<T> {
    const MIN_ENCODED_LEN: usize = 64 + T::MIN_ENCODED_LEN;
    fn decode(r: &mut nacre_codec::Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            depositor: Hash::decode(r)?,
            rate: u128::decode(r)?,
            deposit: u128::decode(r)?,
            body: T::decode(r)?,
        })
    }
}

impl<T: Encode> Stored<T> {
    pub(crate) fn new(
        depositor: Hash,
        body: T,
        reserved: usize,
        rate: u128,
    ) -> Result<Self, Error> {
        let bytes = (98 + body.encode_to_vec().len()) as u128 + reserved as u128;
        let deposit = bytes
            .checked_mul(rate)
            .ok_or(Error::InvalidValue("storage deposit overflow"))?;
        Ok(Self {
            depositor,
            rate,
            deposit,
            body,
        })
    }

    pub(crate) fn paid_for(&self, write_len: usize) -> bool {
        self.rate > 0
            && self
                .rate
                .checked_mul(write_len as u128)
                .is_some_and(|cost| cost <= self.deposit)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameEntry {
    pub name: BoundedString<63>,
    pub owner: Hash,
    pub target: Hash,
    pub expiry: u64,
}
impl_nbe_struct!(NameEntry { name: BoundedString<63>, owner: Hash, target: Hash, expiry: u64 });

impl NameEntry {
    pub fn key(name: &BoundedString<63>) -> LedgerKey {
        LedgerKey::Name(h(HashContext::Name, &name.encode_to_vec()))
    }

    pub fn valid(name: &BoundedString<63>) -> bool {
        let bytes = name.as_str().as_bytes();
        bytes.len() >= 3
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }
}

pub const STAKE_DELAY: u64 = 52_560;
/// Greatest distance from a filed service proof to its released model.
pub const DISPUTE_WINDOW: u64 = 16;
pub const STAKE_EXIT: u64 = u64::MAX - 2 * STAKE_DELAY;
pub const PROVIDER_BOND: u128 = 100_000_000_000;
pub const NAME_YEAR: u64 = 52_560;
pub const NAME_GRACE: u64 = 4_320;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetKind {
    Fungible { decimals: u8, cap: Option<u128> },
    Unique { cap: Option<u64> },
}
impl_nbe_enum!(AssetKind {
    0 => Fungible { decimals: u8, cap: Option<u128> },
    1 => Unique { cap: Option<u64> },
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetEntry {
    pub kind: AssetKind,
    pub authority: Option<Hash>,
    pub metadata: Hash,
    pub outstanding: u128,
    pub issued: u64,
}
impl_nbe_struct!(AssetEntry {
    kind: AssetKind, authority: Option<Hash>, metadata: Hash, outstanding: u128, issued: u64
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UniqueItem {
    pub owner: Hash,
    pub metadata: Hash,
}
impl_nbe_struct!(UniqueItem {
    owner: Hash,
    metadata: Hash
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Principal {
    pub asset: Hash,
    pub amount: u128,
    pub to: Hash,
}
impl_nbe_struct!(Principal {
    asset: Hash,
    amount: u128,
    to: Hash
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockKind {
    Time {
        principal: Principal,
        height: u64,
    },
    Hash {
        principal: Principal,
        domain_hash: bool,
        digest: Hash,
        height: u64,
    },
}
impl_nbe_enum!(LockKind {
    9 => Time { principal: Principal, height: u64 },
    10 => Hash { principal: Principal, domain_hash: bool, digest: Hash, height: u64 },
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lock {
    pub creator: Hash,
    pub kind: LockKind,
}
impl_nbe_struct!(Lock {
    creator: Hash,
    kind: LockKind
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub creator: Hash,
    pub principal: Principal,
    pub arbiter: Hash,
    pub deadline: u64,
}
impl_nbe_struct!(Escrow {
    creator: Hash,
    principal: Principal,
    arbiter: Hash,
    deadline: u64
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stream {
    pub creator: Hash,
    pub principal: Principal,
    pub start: u64,
    pub end: u64,
    pub cliff: u64,
    pub paid: u128,
}
impl_nbe_struct!(Stream {
    creator: Hash,
    principal: Principal,
    start: u64,
    end: u64,
    cliff: u64,
    paid: u128
});

impl Stream {
    /// Total vested by height on a valid stream, including earlier withdrawals.
    pub fn accrued(&self, height: u64) -> u128 {
        if height < self.cliff {
            return 0;
        }
        let duration = u128::from(self.end - self.start);
        let elapsed = u128::from(height.min(self.end) - self.start);
        let total = self.principal.amount;
        // The residual product is at most (2^64 - 1)^2.
        (total / duration) * elapsed + (total % duration) * elapsed / duration
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule {
    pub creator: Hash,
    pub principal: Principal,
    pub first: u64,
    pub every: u64,
    pub count: u64,
    pub paid: u128,
}
impl_nbe_struct!(Schedule {
    creator: Hash,
    principal: Principal,
    first: u64,
    every: u64,
    count: u64,
    paid: u128
});

impl Schedule {
    /// Total accrued by height on a valid schedule, including earlier claims.
    pub fn accrued(&self, height: u64) -> u128 {
        let due = height.checked_sub(self.first).map_or(0, |offset| {
            (offset / self.every).saturating_add(1).min(self.count)
        });
        self.principal.amount * u128::from(due)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stake {
    pub owner: Hash,
    pub provider: bool,
    pub amount: u128,
    pub delay: u64,
    pub release: Option<u64>,
}
impl_nbe_struct!(Stake { owner: Hash, provider: bool, amount: u128, delay: u64, release: Option<u64> });

impl Stake {
    pub fn withdrawal_height(&self) -> u64 {
        self.release
            .unwrap_or_else(|| STAKE_EXIT + self.exit_delay())
    }

    pub(crate) fn exit_delay(&self) -> u64 {
        self.delay
            .max(if self.provider { DISPUTE_WINDOW } else { 0 })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tab {
    pub client: Hash,
    pub provider: Hash,
    pub deposit: u128,
    pub expiry: u64,
    pub total_key: BoundedBytes<4096>,
}
impl_nbe_struct!(Tab {
    client: Hash, provider: Hash, deposit: u128, expiry: u64, total_key: BoundedBytes<4096>
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Provider {
    pub owner: Hash,
    pub peer: Hash,
    pub kem: [u8; 1216],
    pub signing: BoundedBytes<4096>,
    pub epoch: u64,
    pub stake: Hash,
    pub status: u8,
    pub frozen: u64,
}
impl_nbe_struct!(Provider {
    owner: Hash, peer: Hash, kem: [u8; 1216], signing: BoundedBytes<4096>, epoch: u64,
    stake: Hash, status: u8, frozen: u64
});

pub const TAB_GRACE: u64 = 144;

pub(crate) fn hybrid_shape(bytes: &[u8]) -> bool {
    matches!(
        (bytes.first(), bytes.len()),
        (Some(0), 1985) | (Some(1), 65)
    )
}

/// Space 20. Both provider dispute verdicts expire through the space 21 index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderVerdict {
    pub filing: u64,
    pub stake: Hash,
    pub reporter: Hash,
    pub violation: bool,
    pub reward: u128,
    pub burned: u128,
}
impl_nbe_struct!(ProviderVerdict {
    filing: u64,
    stake: Hash,
    reporter: Hash,
    violation: bool,
    reward: u128,
    burned: u128,
});

impl ProviderVerdict {
    pub(crate) fn expiry(&self) -> Option<u64> {
        self.filing.checked_add(DISPUTE_WINDOW + 1)
    }
}
