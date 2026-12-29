//! Consensus reward schedule and checked monetary arithmetic (spec 07).
//!
//! The schedule reads the selected branch's monetary state through the parent.
//! Ledger operations and authorization are performed by the caller.

#![forbid(unsafe_code)]

mod fees;
mod safety;
mod table;
mod vesting;
mod wide;

pub use fees::*;
pub use safety::{
    AUTHOR_PLEDGE, Collection, FINDER_MINIMUM, MONEY_BOUNDS, MoneyBound, REPAIR_PAYMENT,
    REPORTER_PRINCIPAL, REVIEW_BLOCKS, SAFETY_FINDER_BPS, SAFETY_FUND_BPS, SafetySplit,
    SafetyTerms, VEST_STEP, VEST_STEP_COUNT, bp, check_money, check_self_report_bound,
};
pub use table::{Check, REWARD_TABLE_HASH, RewardTable, canonical_reward_table, decay_rate};
pub use vesting::{
    VEST_PARTS, VEST_STEPS, VestingPart, next_positive_part, vesting_amounts, vesting_parts,
};

use nacre_codec::impl_nbe_struct;
use std::fmt;

pub const VERSION: u16 = 2;
pub const FORMULA: u8 = 2;
pub const COIN: u128 = 100_000_000;
pub const PEAK: u128 = 5_000_000_000;
pub const RAMP: u64 = 12_960;
pub const HALF_LIFE: u64 = 210_000;
pub const EPOCH: u64 = 2_016;
pub const YEAR: u64 = 52_560;
pub const TAIL_NUMERATOR: u64 = 1;
pub const TAIL_DENOMINATOR: u64 = 100;
pub const BLOCK_PAY: u128 = 25_000_000;
pub const PRODUCER_DIVISOR: u64 = 8;
pub const RATE_COUNT: usize = 3_358;
pub const CHECK_COUNT: usize = 7;
pub const TABLE_BYTES: usize = 65_536;
pub const MATURITY: u64 = 100;
pub const SCORE_BOND: u128 = 1_000_000;
pub const BOND_FACTOR: u128 = 2;
pub const EDITS: u64 = 4;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Arithmetic,
    InvalidMonetaryState,
    InvalidRewardTable,
    InvalidParameters,
    InvalidGain,
    InvalidBaseRate,
    InvalidBilledWork,
    InvalidBond,
    InvalidCommitmentFee,
    Codec(nacre_codec::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Arithmetic => "monetary arithmetic overflow or underflow",
            Self::InvalidMonetaryState => "invalid parent monetary state",
            Self::InvalidRewardTable => "invalid genesis reward table",
            Self::InvalidParameters => "invalid monetary parameters",
            Self::InvalidGain => "invalid accepted gains or header gain",
            Self::InvalidBaseRate => "base rate outside the effective range",
            Self::InvalidBilledWork => "invalid billed work",
            Self::InvalidBond => "incorrect signed score bond",
            Self::InvalidCommitmentFee => "incorrect signed commitment fee",
            Self::Codec(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for Error {}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Codec(error)
    }
}

/// The monetary fields of 06 State through the parent. Outstanding supply
/// includes all immature awards, collateral and exam escrow, with burns excluded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MonetaryState {
    pub supply: u128,
    pub epoch_supply: u128,
    pub tail: u8,
}

impl_nbe_struct!(MonetaryState {
    supply: u128,
    epoch_supply: u128,
    tail: u8,
});

/// Return `(gross subsidy, new epoch opening supply, new tail flag)`.
/// Read the state before any burns in the carrying block. At genesis, no fields change.
/// Use [`closing_supply`] after computing the checked settlement burns.
pub fn reward(ordinal: u64, parent: MonetaryState) -> Result<(u128, u128, u8), Error> {
    reward_with_rate(ordinal, parent, decay_rate)
}

pub(crate) fn reward_with_rate(
    ordinal: u64,
    parent: MonetaryState,
    rate: impl FnOnce(u128) -> Result<u128, Error>,
) -> Result<(u128, u128, u8), Error> {
    if parent.tail > 1 {
        return Err(Error::InvalidMonetaryState);
    }
    let ordinal = u128::from(ordinal);
    if ordinal == 0 {
        return Ok((0, parent.epoch_supply, parent.tail));
    }
    if ordinal <= u128::from(RAMP) {
        let subsidy = PEAK.checked_mul(ordinal).ok_or(Error::Arithmetic)? / u128::from(RAMP);
        return Ok((subsidy, 0, 0));
    }

    let index = ordinal
        .checked_sub(u128::from(RAMP))
        .and_then(|index| index.checked_sub(1))
        .ok_or(Error::Arithmetic)?;
    let epoch = index / u128::from(EPOCH);
    let offset = index % u128::from(EPOCH);
    let opening = if offset == 0 {
        parent.supply
    } else {
        parent.epoch_supply
    };
    let decay = rate(epoch)?;
    // The immutable parameters reduce the tail formula to this division.
    let tail_rate = opening / (u128::from(TAIL_DENOMINATOR) * u128::from(YEAR));
    let tail = parent.tail == 1 || (offset == 0 && decay < tail_rate);
    let subsidy = if tail { tail_rate } else { decay };
    Ok((subsidy, opening, u8::from(tail)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockAwards {
    pub producer: u128,
    pub authors: u128,
    pub mint: u128,
}

/// Split one non-genesis block's gross improvement reward and add its payment.
/// Tips are a transfer funded by transactions.
pub fn block_awards(gross: u128, tips: u128) -> Result<BlockAwards, Error> {
    let cut = gross / u128::from(PRODUCER_DIVISOR);
    let producer = BLOCK_PAY
        .checked_add(cut)
        .and_then(|amount| amount.checked_add(tips))
        .ok_or(Error::Arithmetic)?;
    let mint = BLOCK_PAY.checked_add(gross).ok_or(Error::Arithmetic)?;
    Ok(BlockAwards {
        producer,
        authors: gross - cut,
        mint,
    })
}

/// Apply authorized burns and newly minted units to this branch's parent supply.
pub fn closing_supply(parent_supply: u128, burns: u128, mint: u128) -> Result<u128, Error> {
    parent_supply
        .checked_sub(burns)
        .and_then(|supply| supply.checked_add(mint))
        .ok_or(Error::Arithmetic)
}

/// Apportion the pool to the verified positive gains in admitted commit order,
/// with the genesis 06.Edits limit. Each output belongs to the corresponding
/// committed author. Combine matching accounts only after apportioning.
pub fn split_reward(pool: u128, gains: &[u64], header_gain: u64) -> Result<Vec<u128>, Error> {
    split_reward_with_limit(pool, gains, header_gain, EDITS)
}

/// As [`split_reward`], with the checked landing's effective slot limit.
pub fn split_reward_with_limit(
    pool: u128,
    gains: &[u64],
    header_gain: u64,
    edits: u64,
) -> Result<Vec<u128>, Error> {
    if edits == 0 {
        return Err(Error::InvalidParameters);
    }
    let count = u128::try_from(gains.len()).map_err(|_| Error::Arithmetic)?;
    if count == 0 || count > u128::from(edits) || gains.contains(&0) {
        return Err(Error::InvalidGain);
    }
    let total_gain = gains.iter().try_fold(0u128, |sum, &gain| {
        sum.checked_add(u128::from(gain)).ok_or(Error::Arithmetic)
    })?;
    if total_gain != u128::from(header_gain) || total_gain == 0 {
        return Err(Error::InvalidGain);
    }

    let quotient = pool / total_gain;
    let remainder = pool % total_gain;
    let mut payouts = Vec::with_capacity(gains.len());
    let mut remainders = Vec::with_capacity(gains.len());
    let mut sum = 0u128;
    for (index, &gain) in gains.iter().enumerate() {
        let gain = u128::from(gain);
        let part = remainder.checked_mul(gain).ok_or(Error::Arithmetic)?;
        let pay = quotient
            .checked_mul(gain)
            .and_then(|pay| pay.checked_add(part / total_gain))
            .ok_or(Error::Arithmetic)?;
        payouts.push(pay);
        remainders.push((index, part % total_gain));
        sum = sum.checked_add(pay).ok_or(Error::Arithmetic)?;
    }
    let extra = pool.checked_sub(sum).ok_or(Error::Arithmetic)?;
    if extra >= count {
        return Err(Error::Arithmetic);
    }
    remainders.sort_unstable_by(|(i, a), (j, b)| b.cmp(a).then_with(|| i.cmp(j)));
    for (index, _) in remainders
        .into_iter()
        .take(usize::try_from(extra).map_err(|_| Error::Arithmetic)?)
    {
        payouts[index] = payouts[index].checked_add(1).ok_or(Error::Arithmetic)?;
    }
    let distributed = payouts.iter().try_fold(0u128, |sum, &pay| {
        sum.checked_add(pay).ok_or(Error::Arithmetic)
    })?;
    if distributed != pool {
        return Err(Error::Arithmetic);
    }
    Ok(payouts)
}

/// Origin-height bond parameters from the validated rules inventory.
/// The inventory also checks the joint reporter-share coverage constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BondParameters {
    pub score_bond: u128,
    pub bond_factor: u128,
}

impl Default for BondParameters {
    fn default() -> Self {
        Self {
            score_bond: SCORE_BOND,
            bond_factor: BOND_FACTOR,
        }
    }
}

/// Required liability for a block with regular or migration rows.
/// The caller checks score mode and backing in both grant snapshots.
pub fn required_score_bond(
    parameters: BondParameters,
    gross: u128,
    total_tips: u128,
) -> Result<u128, Error> {
    if !(1..=100_000_000_000).contains(&parameters.score_bond)
        || !(2..=16).contains(&parameters.bond_factor)
    {
        return Err(Error::InvalidParameters);
    }
    let exposure = BLOCK_PAY
        .checked_add(gross)
        .and_then(|mint| mint.checked_add(total_tips))
        .ok_or(Error::Arithmetic)?;
    Ok(parameters.score_bond.max(
        exposure
            .checked_mul(parameters.bond_factor)
            .ok_or(Error::Arithmetic)?,
    ))
}

/// First height at which an assigned subsidy or tip becomes spendable.
/// Store the computed height with the credit even across later rule changes.
pub fn credit_unlock_height(height: u64, maturity: u64) -> Result<u64, Error> {
    if !(6..=4096).contains(&maturity) {
        return Err(Error::InvalidParameters);
    }
    u64::try_from(u128::from(height) + u128::from(maturity)).map_err(|_| Error::Arithmetic)
}

/// Return score collateral one height after finality, under origin terms.
pub fn score_unlock_height(height: u64, finality: u64) -> Result<u64, Error> {
    if !(2..=32).contains(&finality) {
        return Err(Error::InvalidParameters);
    }
    u64::try_from(u128::from(height) + u128::from(finality) + 1).map_err(|_| Error::Arithmetic)
}
