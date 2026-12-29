//! Installments of one edit-author lot (16 Money, Vesting and due events).
//! Only the author share of an accepted improvement and a funded repair
//! payment follow this schedule. Producer pay, tips and every other credit
//! keep their single unlock height.

use crate::Error;

/// Equal steps that carry the remaining three quarters.
pub const VEST_STEPS: usize = 6;
/// The first quarter plus the equal steps.
pub const VEST_PARTS: usize = VEST_STEPS + 1;

/// One installment of a lot: its due height and base units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VestingPart {
    pub due: u64,
    pub amount: u128,
}

/// The seven part amounts of a lot of `amount`, independent of its dates.
pub fn vesting_amounts(amount: u128) -> [u128; VEST_PARTS] {
    let first = amount / 4;
    let rest = amount - first;
    let each = rest / VEST_STEPS as u128;
    let mut parts = [each; VEST_PARTS];
    parts[0] = first;
    parts[VEST_STEPS] = rest - each * (VEST_STEPS as u128 - 1);
    parts
}

/// Split one lot of `amount` with origin `origin` into its seven parts.
///
/// With q = p div 4, z = p − q and a = z div 6 the parts are
/// [q, a, a, a, a, a, z − 5a], so the last part carries all division dust
/// and the parts sum exactly to p. Part i is due at the start of
/// origin + review + 1 + i × step, with no extra Maturity. A part can be zero
/// for a tiny lot; it creates no event.
pub fn vesting_parts(
    origin: u64,
    amount: u128,
    review: u64,
    step: u64,
) -> Result<[VestingPart; VEST_PARTS], Error> {
    let amounts = vesting_amounts(amount);
    let start = review
        .checked_add(1)
        .and_then(|offset| origin.checked_add(offset))
        .ok_or(Error::Arithmetic)?;
    let mut parts = [VestingPart {
        due: start,
        amount: amounts[0],
    }; VEST_PARTS];
    for (index, part) in parts.iter_mut().enumerate().skip(1) {
        part.due = (index as u64)
            .checked_mul(step)
            .and_then(|offset| start.checked_add(offset))
            .ok_or(Error::Arithmetic)?;
        part.amount = amounts[index];
    }
    Ok(parts)
}

/// The zero-based index of the least positive part from `from` on, if any.
pub fn next_positive_part(parts: &[VestingPart; VEST_PARTS], from: usize) -> Option<usize> {
    (from..VEST_PARTS).find(|&index| parts[index].amount > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVIEW: u64 = 2_016;
    const STEP: u64 = 4_383;

    fn amounts(amount: u128) -> Vec<u128> {
        vesting_parts(200, amount, REVIEW, STEP)
            .unwrap()
            .iter()
            .map(|part| part.amount)
            .collect()
    }

    #[test]
    fn seven_parts_sum_exactly_and_the_last_step_takes_the_remainder() {
        let parts = vesting_parts(200, 333_719, REVIEW, STEP).unwrap();
        let heights: Vec<_> = parts.iter().map(|part| part.due).collect();
        assert_eq!(
            heights,
            [2217, 6600, 10983, 15366, 19749, 24132, 28515],
            "first quarter at origin + review + 1, then every step"
        );
        assert_eq!(
            amounts(333_719),
            [83_429, 41_715, 41_715, 41_715, 41_715, 41_715, 41_715]
        );
        for amount in [0, 1, 3, 4, 7, 9, 11, 23, 24, 25, 1_000_003, u128::MAX] {
            let parts = amounts(amount);
            assert_eq!(parts.iter().sum::<u128>(), amount, "{amount}");
            assert_eq!(parts[0], amount / 4);
            assert!(parts[1..6].iter().all(|step| *step == parts[1]));
            assert!(parts[6] >= parts[1] && parts[6] - parts[1] < 6);
        }
    }

    #[test]
    fn one_unit_and_u128_max() {
        assert_eq!(amounts(0), [0; 7]);
        assert_eq!(amounts(1), [0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(amounts(4), [1, 0, 0, 0, 0, 0, 3]);
        assert_eq!(amounts(11), [2, 1, 1, 1, 1, 1, 4]);
        let zero = vesting_parts(200, 0, REVIEW, STEP).unwrap();
        assert_eq!(next_positive_part(&zero, 0), None);
        let one = vesting_parts(200, 1, REVIEW, STEP).unwrap();
        assert_eq!(next_positive_part(&one, 0), Some(6));
        let four = vesting_parts(200, 4, REVIEW, STEP).unwrap();
        assert_eq!(next_positive_part(&four, 1), Some(6));
        // No direct multiplication of the amount: six parts of 2^125 and a
        // first quarter of 2^126 − 1 sum to 2^128 − 1 exactly.
        let max = amounts(u128::MAX);
        assert_eq!(max[0], (1 << 126) - 1);
        assert!(max[1..].iter().all(|part| *part == 1 << 125));
        assert_eq!(
            max.iter()
                .try_fold(0u128, |sum, part| sum.checked_add(*part)),
            Some(u128::MAX)
        );
    }

    #[test]
    fn due_heights_refuse_overflow() {
        let last = u64::MAX - 28_315;
        assert_eq!(
            vesting_parts(last, 8, REVIEW, STEP).unwrap()[6].due,
            u64::MAX
        );
        assert_eq!(
            vesting_parts(last + 1, 8, REVIEW, STEP),
            Err(Error::Arithmetic)
        );
        assert_eq!(vesting_parts(0, 8, u64::MAX, STEP), Err(Error::Arithmetic));
    }
}
