//! Typed 08 records for protected bounty work and settlement.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, List, Reader, h, impl_nbe_struct};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BountyTerms {
    pub amount: u128,
    pub test_commitment: Hash,
    pub test_cost_units: u128,
    pub min_gain: u64,
    pub open_until: u64,
    pub reveal_by: u64,
}

impl_nbe_struct!(BountyTerms {
    amount: u128,
    test_commitment: Hash,
    test_cost_units: u128,
    min_gain: u64,
    open_until: u64,
    reveal_by: u64,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BountyTag {
    pub height: u64,
    pub position: u64,
    pub commit: Hash,
    pub author: Hash,
    pub before: Hash,
    pub after: Hash,
    pub rules: Hash,
}

impl_nbe_struct!(BountyTag {
    height: u64,
    position: u64,
    commit: Hash,
    author: Hash,
    before: Hash,
    after: Hash,
    rules: Hash,
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BountyRecord {
    pub depositor: Hash,
    pub rate: u128,
    pub deposit: u128,
    pub creator: Hash,
    pub terms: BountyTerms,
    pub tags: List<BountyTag, 2>,
    pub revealed: bool,
    pub gains: List<i64, 2>,
}

impl_nbe_struct!(BountyRecord {
    depositor: Hash,
    rate: u128,
    deposit: u128,
    creator: Hash,
    terms: BountyTerms,
    tags: List<BountyTag, 2>,
    revealed: bool,
    gains: List<i64, 2>,
});

impl BountyRecord {
    pub(crate) const DECLARED_LEN: usize =
        2 + Self::MIN_ENCODED_LEN + 2 * BountyTag::MIN_ENCODED_LEN + 2 * i64::MIN_ENCODED_LEN;

    pub fn encoded_len(&self) -> usize {
        2 + Self::MIN_ENCODED_LEN
            + self.tags.as_slice().len() * BountyTag::MIN_ENCODED_LEN
            + self.gains.as_slice().len() * i64::MIN_ENCODED_LEN
    }

    pub fn deposit(rate: u128) -> Option<u128> {
        rate.checked_mul((32 + Self::DECLARED_LEN) as u128)
            .filter(|&amount| amount > 0)
    }

    pub(crate) fn validate(&self) -> bool {
        self.depositor == self.creator
            && Self::deposit(self.rate) == Some(self.deposit)
            && self.terms.amount > 0
            && self.terms.test_cost_units > 0
            && self.terms.min_gain > 0
            && self.terms.open_until < self.terms.reveal_by
            && self
                .tags
                .as_slice()
                .iter()
                .all(|tag| tag.height > 0 && tag.height <= self.terms.open_until)
            && self
                .tags
                .as_slice()
                .windows(2)
                .all(|tags| (tags[0].height, tags[0].position) < (tags[1].height, tags[1].position))
            && self.gains.as_slice().len()
                == if self.revealed {
                    self.tags.as_slice().len()
                } else {
                    0
                }
    }

    pub fn accepts_tag(&self, height: u64) -> bool {
        !self.revealed && height <= self.terms.open_until && self.tags.as_slice().len() < 2
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BountyPayee {
    pub account: Hash,
    pub amount: u128,
}

impl_nbe_struct!(BountyPayee {
    account: Hash,
    amount: u128
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BountyFact {
    pub settled: u64,
    pub revealed: bool,
    pub payees: List<BountyPayee, 2>,
    pub refund: u128,
}

impl_nbe_struct!(BountyFact {
    settled: u64,
    revealed: bool,
    payees: List<BountyPayee, 2>,
    refund: u128,
});

#[derive(Clone, Debug)]
pub struct BountySequence {
    pub ids: List<u32, 4096>,
    pub first: u32,
}

impl_nbe_struct!(BountySequence { ids: List<u32, 4096>, first: u32 });

#[derive(Clone, Debug)]
pub struct BountyTest(pub List<BountySequence, 16>);

impl Encode for BountyTest {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.0.encode(out);
    }
}

impl Decode for BountyTest {
    const MIN_ENCODED_LEN: usize = 3;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let version = u16::decode(reader)?;
        if version != 1 {
            return Err(Error::UnsupportedVersion {
                expected: 1,
                actual: version,
            });
        }
        Ok(Self(List::decode(reader)?))
    }
}

impl BountyTest {
    pub fn hash(&self) -> Hash {
        h(HashContext::BountyTest, &self.encode_to_vec())
    }

    pub fn valid_lengths(&self) -> bool {
        let jobs = self.0.as_slice();
        !jobs.is_empty()
            && jobs.iter().all(|job| {
                let count = job.ids.as_slice().len();
                count > 128
                    && job.first as usize == count - 128
                    && job.ids.as_slice().iter().all(|&id| id < 154_880)
            })
            && jobs
                .iter()
                .map(|job| job.ids.as_slice().len())
                .sum::<usize>()
                <= 4096
    }
}
