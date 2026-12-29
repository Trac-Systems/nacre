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
    /// authorized total tip. The caller checks payer authorization and funds.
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
        let burned = base
            .checked_mul(u128::from(work))
            .ok_or(Error::Arithmetic)?;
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
