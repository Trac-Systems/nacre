//! The founding safety money terms (16 Money): the fund share of each
//! improvement, the finder share and minimum, the repair payment, the
//! author pledge and the reporter principal, plus the review window and the
//! vesting step of author lots. All arithmetic is checked and floors.

use crate::{BLOCK_PAY, Error, PRODUCER_DIVISOR, VEST_PARTS, VestingPart, split_reward_with_limit};

/// One named money parameter: its value and inclusive range. Each founding
/// amount is bound to one value with low = high = value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoneyBound {
    pub name: &'static str,
    pub default: u128,
    pub low: u128,
    pub high: u128,
    pub unit: &'static str,
}

impl MoneyBound {
    pub fn contains(&self, value: u128) -> bool {
        (self.low..=self.high).contains(&value)
    }
}

const fn bound(
    name: &'static str,
    default: u128,
    low: u128,
    high: u128,
    unit: &'static str,
) -> MoneyBound {
    MoneyBound {
        name,
        default,
        low,
        high,
        unit,
    }
}

/// One money row bound to `value`: low = high = value.
const fn bound_once(name: &'static str, value: u128, unit: &'static str) -> MoneyBound {
    bound(name, value, value, value, unit)
}

/// Basis points of gross improvement R accrued to the safety fund.
pub const SAFETY_FUND_BPS: MoneyBound = bound_once("SafetyFundBps", 100, "basis-points");
/// Finder share of the forfeited unpaid total and of the pledge, separately.
pub const SAFETY_FINDER_BPS: MoneyBound = bound_once("SafetyFinderBps", 2_500, "basis-points");
/// Total finder minimum per first proven edit.
pub const FINDER_MINIMUM: MoneyBound = bound_once("FinderMinimum", 1_000_000, "units");
/// Repair payment per clearing edit.
pub const REPAIR_PAYMENT: MoneyBound = bound_once("RepairPayment", 2_000_000, "units");
/// Author pledge per registration.
pub const AUTHOR_PLEDGE: MoneyBound = bound_once("AuthorPledge", 4_000_000, "units");
/// Reporter principal per reservation.
pub const REPORTER_PRINCIPAL: MoneyBound = bound_once("ReporterPrincipal", 1_000_000, "units");
/// The review window W in work blocks after the landing.
pub const REVIEW_BLOCKS: MoneyBound = bound("ReviewBlocks", 2_016, 2_016, 2_016, "blocks");
/// Work blocks between the equal vesting steps.
pub const VEST_STEP: MoneyBound = bound("VestStep", 4_383, 4_383, 4_383, "blocks");
/// Number of equal steps after the first quarter.
pub const VEST_STEP_COUNT: MoneyBound =
    bound("VestSteps", crate::VEST_STEPS as u128, 6, 6, "entries");

/// The six bound money values in their table order.
pub const MONEY_BOUNDS: [MoneyBound; 6] = [
    SAFETY_FUND_BPS,
    SAFETY_FINDER_BPS,
    FINDER_MINIMUM,
    REPAIR_PAYMENT,
    AUTHOR_PLEDGE,
    REPORTER_PRINCIPAL,
];

/// bp(x,b) = (x div 10000)×b + ((x mod 10000)×b div 10000), never forming x×b.
pub fn bp(amount: u128, basis_points: u128) -> Result<u128, Error> {
    (amount / 10_000)
        .checked_mul(basis_points)
        .and_then(|whole| {
            (amount % 10_000)
                .checked_mul(basis_points)
                .and_then(|part| whole.checked_add(part / 10_000))
        })
        .ok_or(Error::Arithmetic)
}

/// Check the six money values, in [`MONEY_BOUNDS`] order: each must equal
/// its bound value, and together they must satisfy
/// [`check_self_report_bound`].
pub fn check_money(money: [u128; 6]) -> Result<(), Error> {
    if MONEY_BOUNDS
        .iter()
        .zip(money)
        .any(|(bound, value)| !bound.contains(value))
    {
        return Err(Error::InvalidParameters);
    }
    check_self_report_bound(money)
}

/// The joint constraint alone, on six values in [`MONEY_BOUNDS`] order:
/// max(FinderMinimum, bp(AuthorPledge, SafetyFinderBps)) + RepairPayment
/// < AuthorPledge. Only [`check_money`] decides whether money is valid.
pub fn check_self_report_bound(money: [u128; 6]) -> Result<(), Error> {
    let [
        _,
        finder_bps,
        finder_minimum,
        repair_payment,
        author_pledge,
        _,
    ] = money;
    let finder = finder_minimum.max(bp(author_pledge, finder_bps)?);
    if finder
        .checked_add(repair_payment)
        .is_none_or(|total| total >= author_pledge)
    {
        return Err(Error::InvalidParameters);
    }
    Ok(())
}

/// The selected founding money terms, read from the genesis table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyTerms {
    pub review: u64,
    pub step: u64,
    pub fund_bps: u128,
    pub finder_bps: u128,
    pub finder_minimum: u128,
    pub repair_payment: u128,
    pub author_pledge: u128,
    pub reporter_principal: u128,
}

/// One height's split of gross improvement R.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetySplit {
    /// BlockPay + cut + tips, credited to the producer at h + Maturity.
    pub producer: u128,
    /// R div 8.
    pub cut: u128,
    /// The fund share d = bp(R, SafetyFundBps).
    pub fund: u128,
    /// R − cut − d, apportioned to the verified gains.
    pub authors: u128,
    pub shares: Vec<u128>,
    /// BlockPay + R.
    pub mint: u128,
}

/// The exact amounts of one collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Collection {
    pub seized: u128,
    pub direct: u128,
    pub burn: u128,
    pub topup: u128,
}

impl SafetyTerms {
    /// The bound founding terms.
    pub const FOUNDING: Self = Self {
        review: REVIEW_BLOCKS.default as u64,
        step: VEST_STEP.default as u64,
        fund_bps: SAFETY_FUND_BPS.default,
        finder_bps: SAFETY_FINDER_BPS.default,
        finder_minimum: FINDER_MINIMUM.default,
        repair_payment: REPAIR_PAYMENT.default,
        author_pledge: AUTHOR_PLEDGE.default,
        reporter_principal: REPORTER_PRINCIPAL.default,
    };

    /// The six money values in table order.
    pub fn money(&self) -> [u128; 6] {
        [
            self.fund_bps,
            self.finder_bps,
            self.finder_minimum,
            self.repair_payment,
            self.author_pledge,
            self.reporter_principal,
        ]
    }

    /// Check the bound values, W > Finality and the joint constraint of
    /// [`check_money`].
    pub fn validate(&self, finality: u64) -> Result<(), Error> {
        if !REVIEW_BLOCKS.contains(u128::from(self.review))
            || !VEST_STEP.contains(u128::from(self.step))
            || self.review <= finality
        {
            return Err(Error::InvalidParameters);
        }
        check_money(self.money())?;
        self.horizon()?;
        Ok(())
    }

    /// Blocks from a lot's origin to its last due height:
    /// W + 1 + 6 × step (28315 for the founding values).
    pub fn horizon(&self) -> Result<u64, Error> {
        (crate::VEST_STEPS as u64)
            .checked_mul(self.step)
            .and_then(|steps| steps.checked_add(self.review))
            .and_then(|span| span.checked_add(1))
            .ok_or(Error::Arithmetic)
    }

    /// The seven installments of a lot of `amount` with origin `origin`.
    pub fn parts(&self, amount: u128, origin: u64) -> Result<[VestingPart; VEST_PARTS], Error> {
        crate::vesting_parts(origin, amount, self.review, self.step)
    }

    /// The pledge return height of an accepted edit landed at H: H + W + 1.
    pub fn review_end(&self, landing: u64) -> Result<u64, Error> {
        self.review
            .checked_add(1)
            .and_then(|offset| landing.checked_add(offset))
            .ok_or(Error::Arithmetic)
    }

    /// Before opening a trial with landing b require b + horizon and
    /// b + Maturity to be representable heights.
    pub fn check_trial_headroom(&self, landing: u64, maturity: u64) -> Result<(), Error> {
        landing
            .checked_add(self.horizon()?)
            .and(landing.checked_add(maturity))
            .map(|_| ())
            .ok_or(Error::Arithmetic)
    }

    /// Split gross improvement R once per ordinary improvement. With no
    /// gains R must be zero and the authors receive nothing.
    pub fn split(
        &self,
        gross: u128,
        tips: u128,
        gains: &[u64],
        header_gain: u64,
        edits: u64,
    ) -> Result<SafetySplit, Error> {
        let cut = gross / u128::from(PRODUCER_DIVISOR);
        let fund = bp(gross, self.fund_bps)?;
        let producer = BLOCK_PAY
            .checked_add(cut)
            .and_then(|amount| amount.checked_add(tips))
            .ok_or(Error::Arithmetic)?;
        let authors = gross
            .checked_sub(cut)
            .and_then(|rest| rest.checked_sub(fund))
            .ok_or(Error::Arithmetic)?;
        let mint = BLOCK_PAY.checked_add(gross).ok_or(Error::Arithmetic)?;
        let shares = if gains.is_empty() {
            if gross != 0 || header_gain != 0 {
                return Err(Error::InvalidGain);
            }
            Vec::new()
        } else {
            split_reward_with_limit(authors, gains, header_gain, edits)?
        };
        Ok(SafetySplit {
            producer,
            cut,
            fund,
            authors,
            shares,
            mint,
        })
    }

    /// seized = U + D, direct = bp(U) + bp(D) floored separately,
    /// burn = seized − direct and topup = max(0, FinderMinimum − direct).
    pub fn collection(&self, unpaid: u128, pledge: u128) -> Result<Collection, Error> {
        let seized = unpaid.checked_add(pledge).ok_or(Error::Arithmetic)?;
        let direct = bp(unpaid, self.finder_bps)?
            .checked_add(bp(pledge, self.finder_bps)?)
            .ok_or(Error::Arithmetic)?;
        let burn = seized.checked_sub(direct).ok_or(Error::Arithmetic)?;
        // max(0, FinderMinimum − direct), compared before subtracting.
        let topup = self.finder_minimum.saturating_sub(direct);
        Ok(Collection {
            seized,
            direct,
            burn,
            topup,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TERMS: SafetyTerms = SafetyTerms::FOUNDING;

    #[test]
    fn basis_points_floor_without_forming_the_product() {
        assert_eq!(bp(333_719, 2_500), Ok(83_429));
        assert_eq!(bp(4_000_000, 2_500), Ok(1_000_000));
        assert_eq!(bp(3, 2_500), Ok(0));
        assert_eq!(bp(4_000_001, 2_500), Ok(1_000_000));
        assert_eq!(bp(385_802, 100), Ok(3_858));
        assert_eq!(bp(u128::MAX, 10_000), Ok(u128::MAX));
        assert_eq!(bp(u128::MAX, 10_001), Err(Error::Arithmetic));
    }

    #[test]
    fn founding_split_vectors() {
        let split = TERMS.split(385_802, 0, &[9_600], 9_600, 4).unwrap();
        assert_eq!(
            (split.cut, split.fund, split.producer, split.shares.clone()),
            (48_225, 3_858, 25_048_225, vec![333_719])
        );
        assert_eq!(split.mint, 25_385_802);
        let split = TERMS
            .split(385_802, 11, &[9_600, 8_000], 17_600, 4)
            .unwrap();
        assert_eq!(split.shares, [182_029, 151_690]);
        assert_eq!((split.producer, split.fund), (25_048_236, 3_858));
        let split = TERMS.split(5_000_000_000, 0, &[1], 1, 4).unwrap();
        assert_eq!(
            (split.cut, split.fund, split.shares[0]),
            (625_000_000, 50_000_000, 4_325_000_000)
        );
        let idle = TERMS.split(0, 11, &[], 0, 4).unwrap();
        assert_eq!((idle.producer, idle.fund, idle.authors), (25_000_011, 0, 0));
        assert!(idle.shares.is_empty());
        assert_eq!(TERMS.split(1, 0, &[], 0, 4), Err(Error::InvalidGain));
        // An author pool of 5 over three equal gains at the division boundary.
        assert_eq!(
            split_reward_with_limit(5, &[1, 1, 1], 3, 4),
            Ok(vec![2, 2, 1])
        );
    }

    #[test]
    fn collection_vectors() {
        let at = |unpaid, pledge| TERMS.collection(unpaid, pledge).unwrap();
        assert_eq!(
            at(333_719, 4_000_000),
            Collection {
                seized: 4_333_719,
                direct: 1_083_429,
                burn: 3_250_290,
                topup: 0
            }
        );
        assert_eq!(
            at(250_290, 0),
            Collection {
                seized: 250_290,
                direct: 62_572,
                burn: 187_718,
                topup: 937_428
            }
        );
        assert_eq!(
            at(0, 0),
            Collection {
                seized: 0,
                direct: 0,
                burn: 0,
                topup: 1_000_000
            }
        );
        assert_eq!(at(3, 4_000_001).direct, 1_000_000);
        let both = at(2_333_719, 4_000_000);
        assert_eq!((both.direct, both.burn), (1_583_429, 4_750_290));
    }

    #[test]
    fn bounds_and_joint_constraint() {
        assert_eq!(TERMS.validate(24), Ok(()));
        assert_eq!(TERMS.horizon(), Ok(28_315));
        assert_eq!(
            TERMS.validate(2_016),
            Err(Error::InvalidParameters),
            "W > Finality"
        );
        // Each bound value is accepted and one unit on either side refused,
        // with the other five rows at their bound values.
        for (index, bound) in MONEY_BOUNDS.iter().enumerate() {
            assert_eq!((bound.low, bound.high), (bound.default, bound.default));
            for (value, valid) in [
                (bound.default, true),
                (bound.default - 1, false),
                (bound.default + 1, false),
            ] {
                let mut values = TERMS.money();
                values[index] = value;
                assert_eq!(
                    with_money(values).validate(24).is_ok(),
                    valid,
                    "{} = {value}",
                    bound.name
                );
                assert_eq!(check_money(values).is_ok(), valid, "{}", bound.name);
            }
        }
        // The joint constraint alone at FinderMinimum = 2000000 with the
        // bound values otherwise: equality fails, one less holds. Both
        // amounts are unbound, so the money check refuses them anyway.
        let mut values = TERMS.money();
        assert_eq!(check_self_report_bound(values), Ok(()));
        values[2] = 2_000_000;
        assert_eq!(
            check_self_report_bound(values),
            Err(Error::InvalidParameters)
        );
        values[2] = 1_999_999;
        assert_eq!(check_self_report_bound(values), Ok(()));
        assert_eq!(
            with_money(values).validate(24),
            Err(Error::InvalidParameters)
        );
        for (finder_bps, finder_minimum, repair_payment, holds) in [
            (5_000, 100_000, 1_999_999, true),
            (5_000, 100_000, 2_000_000, false),
            (2_500, 1_000_000, 2_999_999, true),
            (2_500, 1_000_000, 3_000_000, false),
        ] {
            let mut values = TERMS.money();
            values[1] = finder_bps;
            values[2] = finder_minimum;
            values[3] = repair_payment;
            assert_eq!(check_self_report_bound(values).is_ok(), holds);
            assert_eq!(check_money(values), Err(Error::InvalidParameters));
        }
        for (review, step) in [(2_015, 4_383), (2_017, 4_383), (2_016, 4_382)] {
            let terms = SafetyTerms {
                review,
                step,
                ..TERMS
            };
            assert_eq!(terms.validate(24), Err(Error::InvalidParameters));
        }
    }

    fn with_money(values: [u128; 6]) -> SafetyTerms {
        SafetyTerms {
            fund_bps: values[0],
            finder_bps: values[1],
            finder_minimum: values[2],
            repair_payment: values[3],
            author_pledge: values[4],
            reporter_principal: values[5],
            ..TERMS
        }
    }

    #[test]
    fn final_money_constants_match_bound_values() {
        let expected = [
            ("SafetyFundBps", 100, "basis-points"),
            ("SafetyFinderBps", 2_500, "basis-points"),
            ("FinderMinimum", 1_000_000, "units"),
            ("RepairPayment", 2_000_000, "units"),
            ("AuthorPledge", 4_000_000, "units"),
            ("ReporterPrincipal", 1_000_000, "units"),
        ];
        assert_eq!(
            MONEY_BOUNDS.map(|bound| (
                bound.name,
                bound.default,
                bound.low,
                bound.high,
                bound.unit
            )),
            expected.map(|(name, value, unit)| (name, value, value, value, unit))
        );
        assert_eq!(TERMS.money(), expected.map(|(_, value, _)| value));
        assert_eq!(check_money(TERMS.money()), Ok(()));
    }

    #[test]
    fn trial_headroom() {
        let b = u64::MAX - 28_315;
        assert_eq!(TERMS.check_trial_headroom(b, 100), Ok(()));
        assert_eq!(
            TERMS.check_trial_headroom(b + 1, 100),
            Err(Error::Arithmetic)
        );
        assert_eq!(TERMS.review_end(200), Ok(2_217));
        assert_eq!(TERMS.review_end(u64::MAX - 2_016), Err(Error::Arithmetic));
    }
}
