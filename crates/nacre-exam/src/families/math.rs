#![allow(dead_code)] // Only the installed families call these builders.

use super::{Error, JobContext, JobSource, Result, StageUsage, WorkLimits};

const MAX_GCD_REMAINDERS: u32 = 256;

/// Live cells during a nonzero reduction for the two operands, two running
/// GCD values and one temporary remainder.
pub const REDUCTION_SCRATCH_CELLS: usize = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signed {
    negative: bool,
    magnitude: u128,
}

impl Signed {
    pub const fn new(negative: bool, magnitude: u128) -> Self {
        Self {
            negative: negative && magnitude != 0,
            magnitude,
        }
    }

    pub const fn is_negative(self) -> bool {
        self.negative
    }

    pub const fn magnitude(self) -> u128 {
        self.magnitude
    }
}

/// Convert an intermediate to a signed answer field after any reduction.
impl TryFrom<Signed> for i64 {
    type Error = std::num::TryFromIntError;

    fn try_from(value: Signed) -> std::result::Result<Self, Self::Error> {
        let magnitude = i128::try_from(value.magnitude)?;
        Self::try_from(if value.negative {
            -magnitude
        } else {
            magnitude
        })
    }
}

pub(super) fn add<R: JobSource>(
    _job: &JobContext<'_, R>,
    a: Signed,
    b: Signed,
) -> Result<Signed, R> {
    if a.negative == b.negative {
        let magnitude = a
            .magnitude
            .checked_add(b.magnitude)
            .ok_or(Error::InvalidRules("signed addition overflow"))?;
        Ok(Signed::new(a.negative, magnitude))
    } else if a.magnitude >= b.magnitude {
        Ok(Signed::new(a.negative, a.magnitude - b.magnitude))
    } else {
        Ok(Signed::new(b.negative, b.magnitude - a.magnitude))
    }
}

pub(super) fn multiply<R: JobSource>(
    _job: &JobContext<'_, R>,
    a: Signed,
    b: Signed,
) -> Result<Signed, R> {
    let magnitude = a
        .magnitude
        .checked_mul(b.magnitude)
        .ok_or(Error::InvalidRules("signed multiplication overflow"))?;
    Ok(Signed::new(a.negative != b.negative, magnitude))
}

/// Reduce wide intermediates. Pass the caller's other currently live cells
/// so the simultaneous total is reserved before the GCD starts.
pub(super) fn reduce<R: JobSource>(
    job: &JobContext<'_, R>,
    numerator: Signed,
    denominator: u128,
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<(Signed, u128), R> {
    if denominator == 0 {
        return Err(Error::InvalidRules("zero rational denominator"));
    }
    if numerator.magnitude == 0 {
        record_work(job, usage, live_cells, 0)?;
        return Ok((Signed::new(false, 0), 1));
    }

    let cells = live_cells
        .checked_add(REDUCTION_SCRATCH_CELLS)
        .ok_or(Error::InvalidRules("arithmetic scratch limit"))?;
    record_work(job, usage, cells, 0)?;
    let divisor = gcd(job, numerator.magnitude, denominator, usage, 0)?;
    Ok((
        Signed::new(numerator.negative, numerator.magnitude / divisor),
        denominator / divisor,
    ))
}

fn gcd<R: JobSource>(
    job: &JobContext<'_, R>,
    mut a: u128,
    mut b: u128,
    usage: &mut StageUsage,
    mut remainders: u32,
) -> Result<u128, R> {
    while b != 0 {
        if remainders >= MAX_GCD_REMAINDERS {
            return Err(Error::InvalidRules("gcd remainder limit"));
        }
        record_work(job, usage, 0, 1)?;
        (a, b) = (b, a % b);
        remainders += 1;
    }
    Ok(a)
}

pub(super) fn nearest_even<R: JobSource>(
    _job: &JobContext<'_, R>,
    numerator: Signed,
    denominator: u128,
) -> Result<Signed, R> {
    let quotient = numerator
        .magnitude
        .checked_div(denominator)
        .ok_or(Error::InvalidRules("zero rounding denominator"))?;
    let remainder = numerator.magnitude % denominator;
    let complement = denominator - remainder;
    let increment = remainder > complement || (remainder == complement && quotient & 1 != 0);
    let magnitude = quotient
        .checked_add(u128::from(increment))
        .ok_or(Error::InvalidRules("rounded quotient overflow"))?;
    Ok(Signed::new(numerator.negative, magnitude))
}

/// Record the caller's total live scratch and additional visits for one phase.
/// Check both limits before recording either value. Reserve scratch before use.
pub(super) fn record_work<R: JobSource>(
    job: &JobContext<'_, R>,
    usage: &mut StageUsage,
    arithmetic_cells: usize,
    scalar_visits: u32,
) -> Result<(), R> {
    let limits = WorkLimits::for_family(job.family());
    let cells = usage.arithmetic_cells.max(arithmetic_cells);
    if limits.arithmetic_cells.is_some_and(|limit| cells > limit) {
        return Err(Error::InvalidRules("arithmetic scratch limit"));
    }
    let visits = usage
        .scalar_visits
        .checked_add(scalar_visits)
        .filter(|&visits| limits.scalar_visits.is_none_or(|limit| visits <= limit))
        .ok_or(Error::InvalidRules("scalar visit limit"))?;

    usage.arithmetic_cells = cells;
    usage.scalar_visits = visits;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::families::{
        GENERATED_KIND, Job,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry, with_job},
    };

    fn with_exact_field_job(test: impl FnOnce(&JobContext<'_, RuleJobs>)) {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == 4)
            .unwrap();
        let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
        test(&job.context());
    }

    const ZERO: Signed = Signed {
        negative: false,
        magnitude: 0,
    };
    const NEGATIVE_ZERO: Signed = Signed {
        negative: true,
        magnitude: 0,
    };

    #[test]
    fn addition_checks_both_signs_at_the_magnitude_limit() {
        with_exact_field_job(|job| {
            for negative in [false, true] {
                let one = Signed::new(negative, 1);
                let almost_max = Signed::new(negative, u128::MAX - 1);
                let max = Signed::new(negative, u128::MAX);
                assert_eq!(add(job, almost_max, ZERO), Ok(almost_max));
                assert_eq!(add(job, almost_max, one), Ok(max));
                assert_eq!(
                    add(job, max, one),
                    Err(Error::InvalidRules("signed addition overflow"))
                );

                let opposite = Signed::new(!negative, 1);
                assert_eq!(add(job, max, opposite), Ok(almost_max));
                assert_eq!(add(job, opposite, max), Ok(almost_max));
                assert_eq!(add(job, one, opposite), Ok(ZERO));
            }
            assert_eq!(add(job, NEGATIVE_ZERO, NEGATIVE_ZERO), Ok(ZERO));
        });
    }

    #[test]
    fn multiplication_checks_the_magnitude_and_canonicalizes_zero() {
        with_exact_field_job(|job| {
            for a_negative in [false, true] {
                for b_negative in [false, true] {
                    let a = Signed::new(a_negative, u128::MAX / 3);
                    let b = Signed::new(b_negative, 3);
                    assert_eq!(
                        multiply(job, a, b),
                        Ok(Signed::new(a_negative != b_negative, u128::MAX))
                    );
                    assert_eq!(multiply(job, a, NEGATIVE_ZERO), Ok(ZERO));
                    let too_large = Signed::new(a_negative, a.magnitude + 1);
                    assert_eq!(
                        multiply(job, too_large, b),
                        Err(Error::InvalidRules("signed multiplication overflow"))
                    );
                }
            }
            let below_max = Signed::new(false, u128::MAX - 1);
            assert_eq!(
                multiply(job, below_max, Signed::new(false, 1)),
                Ok(below_max)
            );
        });
    }

    #[test]
    fn reduction_keeps_sign_and_returns_canonical_fields() {
        with_exact_field_job(|job| {
            let mut usage = StageUsage::default();
            assert_eq!(
                reduce(job, NEGATIVE_ZERO, 0, 0, &mut usage),
                Err(Error::InvalidRules("zero rational denominator"))
            );
            assert_eq!(reduce(job, NEGATIVE_ZERO, 2, 0, &mut usage), Ok((ZERO, 1)));
            assert_eq!(usage, StageUsage::default());

            let value = Signed::new(true, 6);
            assert_eq!(reduce(job, value, 1, 0, &mut usage), Ok((value, 1)));
            assert_eq!(
                reduce(job, value, 2, 0, &mut usage),
                Ok((Signed::new(true, 3), 1))
            );
            assert_eq!(
                reduce(job, value, 8, 0, &mut usage),
                Ok((Signed::new(true, 3), 4))
            );
            assert_eq!(usage.scalar_visits, 5);

            let max = Signed::new(false, u128::MAX);
            assert_eq!(
                reduce(job, max, u128::MAX, 0, &mut usage),
                Ok((Signed::new(false, 1), 1))
            );
            assert_eq!(reduce(job, max, 2, 0, &mut usage), Ok((max, 2)));
        });
    }

    #[test]
    fn rounding_handles_both_tie_parities_and_odd_denominators() {
        with_exact_field_job(|job| {
            for negative in [false, true] {
                for (n, d, expected) in [
                    (1, 2, 0),
                    (3, 2, 2),
                    (5, 2, 2),
                    (7, 2, 4),
                    (4, 3, 1),
                    (5, 3, 2),
                    (5_000, 10_000, 0),
                    (15_000, 10_000, 2),
                    (u128::MAX, 1, u128::MAX),
                    (u128::MAX - 1, u128::MAX, 1),
                ] {
                    assert_eq!(
                        nearest_even(job, Signed::new(negative, n), d),
                        Ok(Signed::new(negative, expected))
                    );
                }
            }
            assert_eq!(nearest_even(job, NEGATIVE_ZERO, 1), Ok(ZERO));
            assert_eq!(
                nearest_even(job, ZERO, 0),
                Err(Error::InvalidRules("zero rounding denominator"))
            );
        });
    }

    #[test]
    fn gcd_counts_remainders_for_the_largest_fibonacci_pair() {
        with_exact_field_job(|job| {
            let (mut a, mut b) = (0u128, 1u128);
            while let Some(next) = a.checked_add(b) {
                (a, b) = (b, next);
            }
            for (numerator, denominator, visits) in [(a, b, 185), (b, a, 184)] {
                let mut usage = StageUsage::default();
                let value = Signed::new(false, numerator);
                assert_eq!(
                    reduce(job, value, denominator, 0, &mut usage),
                    Ok((value, denominator))
                );
                assert_eq!(usage.scalar_visits, visits);
            }
        });
    }

    #[test]
    fn gcd_rejects_the_first_remainder_over_its_limit() {
        with_exact_field_job(|job| {
            // u128 operands cannot reach the cap. Seed the count one step before
            // the desired boundary and let a real remainder finish the gcd.
            for total in [255, 256, 257] {
                let mut usage = StageUsage::default();
                let result = gcd(job, 4, 2, &mut usage, total - 1);
                if total <= 256 {
                    assert_eq!(result, Ok(2));
                    assert_eq!(usage.scalar_visits, 1);
                } else {
                    assert_eq!(result, Err(Error::InvalidRules("gcd remainder limit")));
                    assert_eq!(usage.scalar_visits, 0);
                }
            }
        });
    }

    #[test]
    fn scratch_cells_are_a_peak_with_an_inclusive_limit() {
        with_exact_field_job(|job| {
            let mut usage = StageUsage::default();
            assert_eq!(record_work(job, &mut usage, 65_535, 1), Ok(()));
            assert_eq!(usage.arithmetic_cells, 65_535);
            assert_eq!(record_work(job, &mut usage, 65_536, 1), Ok(()));
            assert_eq!(record_work(job, &mut usage, 1, 1), Ok(()));
            assert_eq!(usage.arithmetic_cells, 65_536);
            assert_eq!(usage.scalar_visits, 3);

            let before = usage;
            assert_eq!(
                record_work(job, &mut usage, 65_537, 1),
                Err(Error::InvalidRules("arithmetic scratch limit"))
            );
            assert_eq!(usage, before);
        });
    }

    #[test]
    fn scalar_visits_accumulate_independently_per_phase() {
        with_exact_field_job(|job| {
            let mut counters = crate::families::Counters::default();
            let build = &mut counters.build.stage;
            assert_eq!(record_work(job, build, 1, 1_048_575), Ok(()));
            assert_eq!(build.scalar_visits, 1_048_575);
            assert_eq!(record_work(job, build, 2, 1), Ok(()));
            assert_eq!(build.scalar_visits, 1_048_576);

            let before = *build;
            assert_eq!(
                record_work(job, build, 3, 1),
                Err(Error::InvalidRules("scalar visit limit"))
            );
            assert_eq!(*build, before);
            assert_eq!(counters.check, StageUsage::default());
            assert_eq!(record_work(job, &mut counters.check, 3, 1), Ok(()));
        });
    }

    #[test]
    fn reduction_charges_each_remainder_before_running_it() {
        with_exact_field_job(|job| {
            let mut usage = StageUsage::default();
            record_work(job, &mut usage, 12, 1_048_575).unwrap();
            assert_eq!(
                reduce(job, Signed::new(false, 3), 2, 0, &mut usage),
                Err(Error::InvalidRules("scalar visit limit"))
            );
            assert_eq!(usage.arithmetic_cells, 12);
            assert_eq!(usage.scalar_visits, 1_048_576);
        });
    }

    #[test]
    fn signed_answer_fields_are_checked_after_wide_reduction() {
        with_exact_field_job(|job| {
            let mut usage = StageUsage::default();
            let edge = 1u128 << 63;
            let one = Signed::new(false, 1);
            let minimum = Signed::new(true, edge);
            assert_eq!(i64::try_from(minimum), Ok(i64::MIN));
            assert_eq!(i64::try_from(Signed::new(false, edge - 1)), Ok(i64::MAX));
            assert!(i64::try_from(Signed::new(false, edge)).is_err());
            assert!(i64::try_from(Signed::new(true, edge + 1)).is_err());
            assert!(i64::try_from(Signed::new(true, u128::MAX)).is_err());
            let zero = Signed::new(true, 0);
            assert!(!zero.is_negative());
            assert_eq!(i64::try_from(zero), Ok(0));

            let (_, denominator) = reduce(job, one, edge, 0, &mut usage).unwrap();
            assert_eq!(denominator, edge);
            assert!(i64::try_from(Signed::new(false, denominator)).is_err());
            let (numerator, denominator) =
                reduce(job, Signed::new(true, edge * 2), 2, 0, &mut usage).unwrap();
            assert_eq!(i64::try_from(numerator), Ok(i64::MIN));
            assert_eq!(i64::try_from(Signed::new(false, denominator)), Ok(1));
        });
    }

    #[test]
    fn reduction_reserves_simultaneously_live_scratch() {
        with_exact_field_job(|job| {
            let mut usage = StageUsage::default();
            let numerator = Signed::new(true, 6);
            let reduced = (Signed::new(true, 3), 4);
            assert_eq!(reduce(job, numerator, 8, 0, &mut usage), Ok(reduced));
            assert_eq!(usage.arithmetic_cells, REDUCTION_SCRATCH_CELLS);
            assert_eq!(usage.scalar_visits, 3);

            let at_limit = 65_536 - REDUCTION_SCRATCH_CELLS;
            for live in [at_limit - 1, at_limit] {
                assert_eq!(reduce(job, numerator, 8, live, &mut usage), Ok(reduced));
                assert_eq!(usage.arithmetic_cells, live + REDUCTION_SCRATCH_CELLS);
            }
            let before = usage;
            for live in [at_limit + 1, 65_536, usize::MAX] {
                assert_eq!(
                    reduce(job, numerator, 8, live, &mut usage),
                    Err(Error::InvalidRules("arithmetic scratch limit"))
                );
                assert_eq!(usage, before);
            }
            assert_eq!(reduce(job, numerator, 8, 0, &mut usage), Ok(reduced));
            assert_eq!(usage.arithmetic_cells, 65_536);
        });
    }

    #[test]
    fn zero_reduction_records_only_the_callers_live_cells() {
        with_exact_field_job(|job| {
            for live in [65_535, 65_536, 65_537] {
                let mut usage = StageUsage::default();
                let result = reduce(job, ZERO, 7, live, &mut usage);
                if live <= 65_536 {
                    assert_eq!(result, Ok((ZERO, 1)));
                    assert_eq!(usage.arithmetic_cells, live);
                } else {
                    assert_eq!(result, Err(Error::InvalidRules("arithmetic scratch limit")));
                    assert_eq!(usage.arithmetic_cells, 0);
                }
                assert_eq!(usage.scalar_visits, 0);
            }
        });
    }

    #[test]
    fn reduction_uses_its_job_limits_with_counters_from_another_family() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let job = |family| {
            let band = source
                .schedule()
                .bands()
                .iter()
                .find(|band| band.family().id == family)
                .unwrap();
            Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap()
        };
        let retrieval = job(3);
        let arithmetic = job(5);
        let mut usage = StageUsage::default();
        let numerator = Signed::new(true, 6);
        let live = 65_532;
        assert_eq!(
            reduce(&retrieval.context(), numerator, 8, live, &mut usage),
            Ok((Signed::new(true, 3), 4))
        );
        assert_eq!(usage.arithmetic_cells, 65_537);
        let before = usage;
        assert_eq!(
            reduce(&arithmetic.context(), numerator, 8, live, &mut usage),
            Err(Error::InvalidRules("arithmetic scratch limit"))
        );
        assert_eq!(usage, before);
    }

    #[test]
    fn smaller_family_counters_still_reject_integer_overflow() {
        with_job(|job| {
            let job = &job.context();
            let mut usage = StageUsage::default();
            assert_eq!(
                record_work(job, &mut usage, usize::MAX, u32::MAX - 1),
                Ok(())
            );
            assert_eq!(usage.scalar_visits, u32::MAX - 1);
            assert_eq!(record_work(job, &mut usage, 0, 1), Ok(()));
            assert_eq!(usage.scalar_visits, u32::MAX);

            let before = usage;
            assert_eq!(
                record_work(job, &mut usage, 0, 1),
                Err(Error::InvalidRules("scalar visit limit"))
            );
            assert_eq!(usage, before);
        });
    }
}
