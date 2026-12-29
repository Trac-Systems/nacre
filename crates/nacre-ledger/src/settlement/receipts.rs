//! Direct transaction, witness and receipt lists, in execution order.
use nacre_codec::{Decode, Encode, Error, Hash, Reader, VarU64, merkle_root};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostVerdict {
    Agreement,
    Mismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    Opened(PostVerdict),
    Reverted(u16),
    Exhausted(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub tx_id: Hash,
    pub outcome: Outcome,
    pub units: u64,
    pub fee_burned: u128,
    pub tip: u128,
}

impl Encode for Receipt {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.tx_id.encode(out);
        let (status, index) = match self.outcome {
            Outcome::Success | Outcome::Opened(_) => (0u8, None),
            Outcome::Reverted(index) => (1, Some(index)),
            Outcome::Exhausted(index) => (2, Some(index)),
        };
        status.encode(out);
        index.encode(out);
        self.units.encode(out);
        self.fee_burned.encode(out);
        self.tip.encode(out);
        if let Outcome::Opened(verdict) = self.outcome {
            1u8.encode(out); // one event
            self.tx_id.encode(out);
            3u8.encode(out); // counted NBE PostVerdict
            1u16.encode(out);
            u8::from(verdict == PostVerdict::Mismatch).encode(out);
        } else {
            0u8.encode(out);
        }
    }
}

/// The VM profile is disabled. A completed opening is the only event
/// producer, and its sole event repeats the transaction ID as the topic.
impl Decode for Receipt {
    const MIN_ENCODED_LEN: usize = 77;

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let version = u16::decode(r)?;
        if version != 1 {
            return Err(Error::UnsupportedVersion {
                expected: 1,
                actual: version,
            });
        }
        let tx_id = Hash::decode(r)?;
        let status = u8::decode(r)?;
        let failed = Option::<u16>::decode(r)?;
        let units = u64::decode(r)?;
        let fee_burned = u128::decode(r)?;
        let tip = u128::decode(r)?;
        let outcome = match (status, failed, VarU64::decode(r)?.0) {
            (0, None, 0) => Outcome::Success,
            (1, Some(i), 0) if i < 64 => Outcome::Reverted(i),
            (2, Some(i), 0) if i < 64 => Outcome::Exhausted(i),
            (0, None, 1) if Hash::decode(r)? == tx_id && VarU64::decode(r)?.0 == 3 => {
                Outcome::Opened(match r.take(3)? {
                    [1, 0, 0] => PostVerdict::Agreement,
                    [1, 0, 1] => PostVerdict::Mismatch,
                    _ => return Err(Error::InvalidValue("opening verdict")),
                })
            }
            _ => return Err(Error::InvalidValue("receipt status, index or events")),
        };
        Ok(Self {
            tx_id,
            outcome,
            units,
            fee_burned,
            tip,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionRoots {
    pub count: u32,
    pub transactions: Hash,
    pub witnesses: Hash,
    pub receipts: Hash,
}

impl TransactionRoots {
    /// The three direct roots over raw Tx IDs, raw witness IDs and the
    /// full receipt bytes the settling profile commits.
    pub(crate) fn derive(ids: &[Hash], leaves: &[Vec<u8>], witnesses: &[Hash]) -> Self {
        Self {
            count: u32::try_from(ids.len()).expect("bounded by BlockTx"),
            transactions: merkle_root(ids),
            witnesses: merkle_root(witnesses),
            receipts: merkle_root(leaves),
        }
    }
}
