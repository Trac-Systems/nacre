//! Fees for every work block and reservations for an improvement trial.

use crate::{Error, MATURITY};

pub const BASE_INITIAL: u128 = 1;
pub const BASE_MIN: u128 = 1;
pub const BASE_MAX: u128 = 1_000_000_000_000;
pub const FEE_TARGET: u64 = 8_388_608;
pub const FEE_LIMIT: u64 = 16_777_216;
pub const ADJUSTMENT: u64 = 8;
pub const COMMIT_BASE: u128 = 1_000;
pub const COMMIT_USE: u128 = 100;
pub const COMMIT_STRUCTURE: u128 = 100_000;
pub const FREE_TRIAL: u64 = 3;
/// The base rate is quoted in units per this much billed work.
pub const WORK_DIVISOR: u128 = 1_000_000;
/// Work per stored byte that prices a first-use deposit.
pub const DEPOSIT_WORK: u128 = 64;
/// Work billed for the first voluntary creation of an absent native account.
pub const NEW_ACCOUNT_WORK: u64 = 1_000_000;
/// The smallest first voluntary native credit, credited in full.
pub const MIN_ACCOUNT_BALANCE: u128 = 2;

/// ceil(x / d) for positive d, from the quotient and remainder.
pub const fn ceil_div(x: u128, d: u128) -> u128 {
    x / d + if x.is_multiple_of(d) { 0 } else { 1 }
}

/// The base charge ceil(B x work / 1000000) for rate `base` per million
/// work. One rounding per bill: callers never round actions separately.
pub fn base_fee(base: u128, work: u64) -> Result<u128, Error> {
    let product = base
        .checked_mul(u128::from(work))
        .ok_or(Error::Arithmetic)?;
    Ok(ceil_div(product, WORK_DIVISOR))
}

/// The smallest rate B >= 1 whose base charge for `work` is exactly `fee`,
/// if one exists. A receipt is consistent with a signed rate cap when this
/// rate is at most the cap.
pub fn fee_rate(fee: u128, work: u64) -> Option<u128> {
    if fee == 0 || work == 0 {
        return None;
    }
    // ceil(B x work / 1000000) >= fee exactly when B x work > (fee - 1) x 1000000.
    let below = (fee - 1).checked_mul(WORK_DIVISOR)?;
    let rate = below / u128::from(work) + 1;
    (base_fee(rate, work).ok()? == fee).then_some(rate)
}

/// The first-use deposit per byte, max(1, ceil(64 x B / 1000000)).
pub fn deposit_rate(base: u128) -> Result<u128, Error> {
    let product = base.checked_mul(DEPOSIT_WORK).ok_or(Error::Arithmetic)?;
    Ok(ceil_div(product, WORK_DIVISOR).max(1))
}

/// The effective 07 base-rate parameters at the settling height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeParameters {
    pub base_initial: u128,
    pub base_min: u128,
    pub base_max: u128,
    pub target: u64,
    pub limit: u64,
    pub adjustment: u64,
}

impl Default for FeeParameters {
    fn default() -> Self {
        Self {
            base_initial: BASE_INITIAL,
            base_min: BASE_MIN,
            base_max: BASE_MAX,
            target: FEE_TARGET,
            limit: FEE_LIMIT,
            adjustment: ADJUSTMENT,
        }
    }
}

impl FeeParameters {
    /// Reserve for a signed limit and total tip: base(unit_limit) + tip.
    pub fn reserve(self, base: u128, unit_limit: u64, tip: u128) -> Result<u128, Error> {
        base_fee(base, unit_limit)?
            .checked_add(tip)
            .ok_or(Error::Arithmetic)
    }

    pub fn validate(self) -> Result<(), Error> {
        if !(1..=self.base_initial).contains(&self.base_min)
            || !(self.base_initial..=1_000_000_000_000).contains(&self.base_max)
            || !(1024..=1_073_741_824).contains(&self.target)
            || !(2048..=2_147_483_648).contains(&self.limit)
            || u128::from(self.limit) != 2 * u128::from(self.target)
            || !(2..=64).contains(&self.adjustment)
        {
            return Err(Error::InvalidParameters);
        }
        Ok(())
    }

    /// Check the incoming rate against the effective (including successor) settings.
    pub fn validate_rate(self, base: u128) -> Result<(), Error> {
        self.validate()?;
        if !(self.base_min..=self.base_max).contains(&base) {
            return Err(Error::InvalidBaseRate);
        }
        Ok(())
    }

    /// Compute the child's rate once from the entire block.
    /// A rule transition requires the incoming rate to be valid under the
    /// successor settings. Activation applies no separate adjustment.
    pub fn next_base_rate(self, base: u128, work: u64) -> Result<u128, Error> {
        self.validate_rate(base)?;
        if work > self.limit {
            return Err(Error::InvalidBilledWork);
        }
        let work = u128::from(work);
        let target = u128::from(self.target);
        if work == target {
            return Ok(base);
        }
        let diff = work.abs_diff(target);
        let denominator = target
            .checked_mul(u128::from(self.adjustment))
            .ok_or(Error::Arithmetic)?;
        let step = (base.checked_mul(diff).ok_or(Error::Arithmetic)? / denominator).max(1);
        if work > target {
            Ok(base
                .checked_add(step)
                .ok_or(Error::Arithmetic)?
                .min(self.base_max))
        } else {
            let distance = base.checked_sub(self.base_min).ok_or(Error::Arithmetic)?;
            base.checked_sub(distance.min(step))
                .ok_or(Error::Arithmetic)
        }
    }

    /// Fee for an included transaction, using its final charged work and
    /// authorized total tip: burn ceil(B x work / 1000000), then the tip.
    /// The caller checks payer authorization and funds.
    pub fn transaction_fee(
        self,
        base: u128,
        work: u64,
        tip: u128,
    ) -> Result<TransactionFee, Error> {
        self.validate_rate(base)?;
        if work == 0 || work > self.limit {
            return Err(Error::InvalidBilledWork);
        }
        let burned = base_fee(base, work)?;
        let total = burned.checked_add(tip).ok_or(Error::Arithmetic)?;
        Ok(TransactionFee { burned, tip, total })
    }
}

pub fn next_base_rate(base: u128, work: u64) -> Result<u128, Error> {
    FeeParameters::default().next_base_rate(base, work)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionFee {
    pub burned: u128,
    pub tip: u128,
    pub total: u128,
}

pub fn transaction_fee(base: u128, work: u64, tip: u128) -> Result<TransactionFee, Error> {
    FeeParameters::default().transaction_fee(base, work, tip)
}

/// The effective 07 commitment prices and retry parameters. The consensus
/// caller also checks Finality < Maturity <= Retain as required by 06.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitmentParameters {
    pub maturity: u64,
    pub free_trial: u64,
    pub base: u128,
    pub per_use: u128,
    pub structure: u128,
}

impl Default for CommitmentParameters {
    fn default() -> Self {
        Self {
            maturity: MATURITY,
            free_trial: FREE_TRIAL,
            base: COMMIT_BASE,
            per_use: COMMIT_USE,
            structure: COMMIT_STRUCTURE,
        }
    }
}

impl CommitmentParameters {
    pub fn validate(self) -> Result<(), Error> {
        if !(6..=4096).contains(&self.maturity)
            || !(1..=16).contains(&self.free_trial)
            || !(1..=100_000_000).contains(&self.base)
            || !(1..=1_000_000).contains(&self.per_use)
            || !(1..=100_000_000).contains(&self.structure)
        {
            return Err(Error::InvalidParameters);
        }
        Ok(())
    }

    /// Work-only commitments require the extra 06 stamp work. The trial
    /// start a fixes the price even when settlement lands after Maturity.
    pub fn work_only(self, start: u64, trial: u64) -> Result<bool, Error> {
        self.validate()?;
        Ok(start <= self.maturity || trial >= self.free_trial)
    }

    /// Signed fee fixed at the trial start and burned on registration.
    /// `uses` is the count of explicit 04 uses in the validated declaration.
    pub fn fee(self, start: u64, trial: u64, uses: u64, structural: bool) -> Result<u128, Error> {
        if self.work_only(start, trial)? {
            return Ok(0);
        }
        let uses_fee = self
            .per_use
            .checked_mul(u128::from(uses))
            .ok_or(Error::Arithmetic)?;
        let structural_fee = if structural { self.structure } else { 0 };
        self.base
            .checked_add(uses_fee)
            .and_then(|fee| fee.checked_add(structural_fee))
            .ok_or(Error::Arithmetic)
    }

    pub fn validate_fee(
        self,
        start: u64,
        trial: u64,
        uses: u64,
        structural: bool,
        signed_fee: u128,
    ) -> Result<(), Error> {
        if self.fee(start, trial, uses, structural)? != signed_fee {
            return Err(Error::InvalidCommitmentFee);
        }
        Ok(())
    }
}

pub fn work_only(start: u64, trial: u64) -> bool {
    start <= MATURITY || trial >= FREE_TRIAL
}

pub fn commitment_fee(start: u64, trial: u64, uses: u64, structural: bool) -> Result<u128, Error> {
    CommitmentParameters::default().fee(start, trial, uses, structural)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_ceiling_per_bill_from_limit_actual_and_tip() {
        let fees = FeeParameters::default();
        let reserve = fees.reserve(1, 400_000, 11).unwrap();
        let fee = fees.transaction_fee(1, 346_128, 11).unwrap();
        assert_eq!((reserve, fee.total, reserve - fee.total), (12, 12, 0));
        assert_eq!(fee.burned, 1);
        let reserve = fees.reserve(3, 400_000, 11).unwrap();
        let fee = fees.transaction_fee(3, 346_128, 11).unwrap();
        assert_eq!((reserve, fee.total), (13, 13));
    }

    #[test]
    fn ceiling_edges_round_only_a_remainder() {
        assert_eq!(base_fee(1, 1).unwrap(), 1);
        assert_eq!(base_fee(1, 1_000_000).unwrap(), 1);
        assert_eq!(base_fee(1, 1_000_001).unwrap(), 2);
        assert_eq!(base_fee(2, 500_000).unwrap(), 1);
        assert_eq!(base_fee(2, 500_001).unwrap(), 2);
        assert_eq!(base_fee(0, 5).unwrap(), 0);
        assert_eq!(base_fee(1_000_000, 7).unwrap(), 7);
        assert_eq!(ceil_div(u128::MAX, 1), u128::MAX);
        assert_eq!(ceil_div(u128::MAX, 2), u128::MAX / 2 + 1);
        // The largest signed limit at the maximum rate stays representable.
        assert_eq!(base_fee(BASE_MAX, FEE_LIMIT).unwrap(), 16_777_216_000_000);
        assert_eq!(
            base_fee(BASE_MAX, u64::MAX).unwrap(),
            ceil_div(BASE_MAX * u128::from(u64::MAX), WORK_DIVISOR)
        );
        assert_eq!(base_fee(u128::MAX, 2), Err(Error::Arithmetic));
    }

    #[test]
    fn receipt_fee_maps_back_to_its_smallest_rate() {
        assert_eq!(fee_rate(1, 346_128), Some(1));
        assert_eq!(fee_rate(2, 346_128), Some(3));
        assert_eq!(fee_rate(2, 1_000_000), Some(2));
        // At more than a million work a single rate step skips a unit.
        assert_eq!(fee_rate(2, 2_000_000), Some(1));
        assert_eq!(fee_rate(3, 2_000_000), None);
        assert_eq!(fee_rate(4, 2_000_000), Some(2));
        assert_eq!(fee_rate(0, 5), None);
        assert_eq!(fee_rate(1, 0), None);
        for work in [1, 7, 999_999, 1_000_000, 1_000_001, 8_000_000] {
            for rate in [1, 2, 3, 15_625, 1_000_003] {
                let fee = base_fee(rate, work).unwrap();
                let low = fee_rate(fee, work).unwrap();
                assert!(low <= rate && base_fee(low, work).unwrap() == fee);
                assert!(low == 1 || base_fee(low - 1, work).unwrap() < fee);
            }
        }
    }

    #[test]
    fn deposit_rate_is_one_write_per_byte_with_a_one_unit_minimum() {
        assert_eq!(deposit_rate(1).unwrap(), 1);
        assert_eq!(deposit_rate(15_625).unwrap(), 1);
        assert_eq!(deposit_rate(15_626).unwrap(), 2);
        assert_eq!(deposit_rate(31_250).unwrap(), 2);
        assert_eq!(deposit_rate(BASE_MAX).unwrap(), 64_000_000);
        assert_eq!(deposit_rate(u128::MAX), Err(Error::Arithmetic));
    }

    #[test]
    fn adjustment_moves_the_million_work_rate_as_before() {
        let fees = FeeParameters::default();
        assert_eq!(fees.next_base_rate(1, FEE_TARGET).unwrap(), 1);
        assert_eq!(fees.next_base_rate(1, FEE_LIMIT).unwrap(), 2);
        assert_eq!(fees.next_base_rate(1, 0).unwrap(), 1);
        assert_eq!(fees.next_base_rate(800, FEE_LIMIT).unwrap(), 900);
        assert_eq!(fees.next_base_rate(800, 0).unwrap(), 700);
        assert_eq!(fees.next_base_rate(BASE_MAX, FEE_LIMIT).unwrap(), BASE_MAX);
        let mut rate = 1;
        for _ in 0..32 {
            rate = fees.next_base_rate(rate, FEE_LIMIT).unwrap();
        }
        assert_eq!(rate, 102);
    }
}
