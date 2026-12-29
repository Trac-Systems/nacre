//! The 131-byte v2 State. The improvement count belongs to BlockHeader.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, hash_object};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementState {
    pub ledger: Hash,
    pub minimum: u128,
    pub supply: u128,
    pub epoch_supply: u128,
    pub tail: bool,
    pub base_rate: u128,
    pub upgrade: Hash,
}

impl SettlementState {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::State, self)
    }
}

impl Encode for SettlementState {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.ledger.encode(out);
        self.minimum.encode(out);
        self.supply.encode(out);
        self.epoch_supply.encode(out);
        self.tail.encode(out);
        self.base_rate.encode(out);
        self.upgrade.encode(out);
    }
}

impl Decode for SettlementState {
    const MIN_ENCODED_LEN: usize = 131;
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let actual = u16::decode(r)?;
        if actual != 2 {
            return Err(Error::UnsupportedVersion {
                expected: 2,
                actual,
            });
        }
        Ok(Self {
            ledger: Hash::decode(r)?,
            minimum: u128::decode(r)?,
            supply: u128::decode(r)?,
            epoch_supply: u128::decode(r)?,
            tail: bool::decode(r)?,
            base_rate: u128::decode(r)?,
            upgrade: Hash::decode(r)?,
        })
    }
}
