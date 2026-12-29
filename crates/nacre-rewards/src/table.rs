use crate::{
    BLOCK_PAY, CHECK_COUNT, COIN, EPOCH, Error, FORMULA, HALF_LIFE, MonetaryState, PEAK,
    PRODUCER_DIVISOR, RAMP, RATE_COUNT, TABLE_BYTES, TAIL_DENOMINATOR, TAIL_NUMERATOR, VERSION,
    YEAR, closing_supply, reward_with_rate, wide::generate_rates,
};
use nacre_codec::{Decode, Hash, HashContext, List, hash_object, impl_nbe_struct};
use std::sync::OnceLock;

pub const REWARD_TABLE_HASH: Hash = [
    0x69, 0x93, 0x2c, 0xb0, 0x70, 0xcb, 0x8d, 0xdf, 0x4b, 0x01, 0x38, 0xe7, 0xd8, 0x31, 0xb7, 0xdc,
    0xb4, 0x93, 0x1f, 0x97, 0xe6, 0x45, 0x1e, 0xff, 0x76, 0x91, 0xda, 0x60, 0xec, 0x65, 0x87, 0x3a,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Check {
    /// Improvement ordinal in the RewardTable wire.
    pub height: u64,
    pub reward: u128,
    pub closing_supply: u128,
}

impl_nbe_struct!(Check {
    height: u64,
    reward: u128,
    closing_supply: u128,
});

const EXPECTED_CHECKS: [Check; CHECK_COUNT] = [
    Check {
        height: 1,
        reward: 385_802,
        closing_supply: 300_385_802,
    },
    Check {
        height: 12_960,
        reward: 5_000_000_000,
        closing_supply: 36_290_499_993_600,
    },
    Check {
        height: 14_977,
        reward: 4_966_839_386,
        closing_supply: 46_980_566_832_986,
    },
    Check {
        height: 52_560,
        reward: 4_406_178_967,
        closing_supply: 234_387_701_559_024,
    },
    Check {
        height: 841_537,
        reward: 324_599_784,
        closing_supply: 1_706_096_815_870_632,
    },
    Check {
        height: 1_051_200,
        reward: 349_764_749,
        closing_supply: 1_839_673_175_939_808,
    },
    Check {
        height: 5_256_000,
        reward: 1_146_014_682,
        closing_supply: 6_025_535_155_148_928,
    },
];

/// The complete canonical 07 NBE object, including its version prefix.
///
/// The codec's `Decode` implementation checks the wire structure and bounds.
/// Use [`Self::decode_verified`] when accepting a genesis reward table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewardTable {
    pub version: u16,
    pub formula: u8,
    pub coin: u128,
    pub peak: u128,
    pub ramp: u64,
    pub half_life: u64,
    pub epoch: u64,
    pub year: u64,
    pub tail_numerator: u64,
    pub tail_denominator: u64,
    pub block_pay: u128,
    pub producer_divisor: u64,
    pub rates: List<u128, RATE_COUNT>,
    pub checks: List<Check, CHECK_COUNT>,
}

impl_nbe_struct!(RewardTable {
    version: u16,
    formula: u8,
    coin: u128,
    peak: u128,
    ramp: u64,
    half_life: u64,
    epoch: u64,
    year: u64,
    tail_numerator: u64,
    tail_denominator: u64,
    block_pay: u128,
    producer_divisor: u64,
    rates: List<u128, RATE_COUNT>,
    checks: List<Check, CHECK_COUNT>,
});

impl RewardTable {
    /// Independently generate the rates with exact scratch arithmetic, then
    /// derive the check rows by advancing a branch without burns.
    pub fn generate() -> Result<Self, Error> {
        let rates = generate_rates()?;
        let checks = generate_checks(&rates)?;
        Ok(Self {
            version: VERSION,
            formula: FORMULA,
            coin: COIN,
            peak: PEAK,
            ramp: RAMP,
            half_life: HALF_LIFE,
            epoch: EPOCH,
            year: YEAR,
            tail_numerator: TAIL_NUMERATOR,
            tail_denominator: TAIL_DENOMINATOR,
            block_pay: BLOCK_PAY,
            producer_divisor: PRODUCER_DIVISOR,
            rates: List::new(rates)?,
            checks: List::new(checks)?,
        })
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::RewardTable, self)
    }

    /// Reject any alternative parameters, rates, checks or commitment.
    pub fn verify(&self) -> Result<(), Error> {
        if self != canonical_reward_table()? {
            return Err(Error::InvalidRewardTable);
        }
        Ok(())
    }

    /// Read one complete NBE object and verify its genesis commitment.
    pub fn decode_verified(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > TABLE_BYTES {
            return Err(Error::InvalidRewardTable);
        }
        let table = Self::decode_exact(bytes)?;
        table.verify()?;
        Ok(table)
    }
}

/// Generate and verify the immutable reward table once per process.
pub fn canonical_reward_table() -> Result<&'static RewardTable, Error> {
    static TABLE: OnceLock<Result<RewardTable, Error>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let table = RewardTable::generate()?;
            let rates = table.rates.as_slice();
            if rates.len() != RATE_COUNT
                || rates[RATE_COUNT - 1] != 0
                || rates[RATE_COUNT - 2] == 0
                || table.checks.as_slice() != EXPECTED_CHECKS
                || table.hash() != REWARD_TABLE_HASH
            {
                return Err(Error::InvalidRewardTable);
            }
            Ok(table)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Exact integer decay `A[e]`. Epochs after the zero sentinel have rate zero.
pub fn decay_rate(epoch: u128) -> Result<u128, Error> {
    if epoch >= RATE_COUNT as u128 {
        return Ok(0);
    }
    let index = usize::try_from(epoch).map_err(|_| Error::Arithmetic)?;
    Ok(canonical_reward_table()?.rates.as_slice()[index])
}

fn generate_checks(rates: &[u128]) -> Result<Vec<Check>, Error> {
    let mut state = MonetaryState::default();
    let mut rows = Vec::with_capacity(CHECK_COUNT);
    let mut checks = EXPECTED_CHECKS.iter().peekable();
    for ordinal in 1..=EXPECTED_CHECKS[CHECK_COUNT - 1].height {
        // Eleven ordinary blocks close before the carrying block opens.
        let parent = MonetaryState {
            supply: closing_supply(state.supply, 0, 11 * BLOCK_PAY)?,
            ..state
        };
        let (reward, epoch_supply, tail) = reward_with_rate(ordinal, parent, |epoch| {
            if epoch >= RATE_COUNT as u128 {
                return Ok(0);
            }
            let index = usize::try_from(epoch).map_err(|_| Error::Arithmetic)?;
            rates.get(index).copied().ok_or(Error::InvalidRewardTable)
        })?;
        state = MonetaryState {
            supply: closing_supply(parent.supply, 0, crate::block_awards(reward, 0)?.mint)?,
            epoch_supply,
            tail,
        };
        if checks.peek().is_some_and(|check| check.height == ordinal) {
            rows.push(Check {
                height: ordinal,
                reward,
                closing_supply: state.supply,
            });
            checks.next();
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::Encode;
    use num_bigint::BigUint;

    #[test]
    fn exact_genesis_commitment_and_checks() {
        let table = canonical_reward_table().unwrap();
        let bytes = table.encode_to_vec();
        assert_eq!(bytes.len(), 54_118);
        assert_eq!(&bytes[107..109], &[0x9e, 0x1a]);
        assert_eq!(bytes[109 + RATE_COUNT * 16], 7);
        assert_eq!(table.hash(), REWARD_TABLE_HASH);
        assert_eq!(table.checks.as_slice(), EXPECTED_CHECKS);
        assert_eq!(RewardTable::decode_verified(&bytes).unwrap(), *table);
    }

    #[test]
    fn every_rate_matches_independent_biguint_bounds() {
        let table = canonical_reward_table().unwrap();
        let peak = BigUint::from(PEAK).pow(625);
        for (epoch, &rate) in table.rates.as_slice().iter().enumerate() {
            let limit = &peak >> (6 * epoch);
            assert!(BigUint::from(rate).pow(625) <= limit, "epoch {epoch}");
            assert!(BigUint::from(rate + 1).pow(625) > limit, "epoch {epoch}");
        }
        assert_eq!(decay_rate(3357).unwrap(), 0);
        assert_eq!(decay_rate(u128::MAX).unwrap(), 0);
    }

    #[test]
    fn rejects_noncanonical_or_alternative_tables() {
        let table = canonical_reward_table().unwrap();
        let mut alternative = table.clone();
        alternative.formula = 1;
        assert!(alternative.verify().is_err());
        alternative = table.clone();
        alternative.peak += 1;
        assert!(alternative.verify().is_err());
        alternative = table.clone();
        let mut rates = alternative.rates.into_inner();
        rates[433] += 1;
        alternative.rates = List::new(rates).unwrap();
        assert!(RewardTable::decode_verified(&alternative.encode_to_vec()).is_err());
        alternative = table.clone();
        let mut checks = alternative.checks.into_inner();
        checks[0].closing_supply += 1;
        alternative.checks = List::new(checks).unwrap();
        assert!(alternative.verify().is_err());
        alternative = table.clone();
        alternative.rates = List::new(vec![]).unwrap();
        assert!(alternative.verify().is_err());
        let mut bytes = table.encode_to_vec();
        bytes.push(0);
        assert!(RewardTable::decode_verified(&bytes).is_err());
        assert!(RewardTable::decode_verified(&bytes[..100]).is_err());
        assert!(RewardTable::decode_verified(&vec![0; TABLE_BYTES + 1]).is_err());
    }
}
