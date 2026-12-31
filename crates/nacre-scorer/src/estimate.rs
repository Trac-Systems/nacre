//! Exact comparisons for a local held-out estimate (contributor loop §Evaluation).
//! These estimates have no role in block validation or draw scoring.

use num_bigint::{BigInt, BigUint, Sign};

/// Margins from the operator's measured-gain gate.
pub struct Margin {
    pub factor: f64,
    pub extra_ticks: u64,
    pub absolute_nats: f64,
    pub relative: f64,
}

/// The live required gain and exact price of applying the checked edit.
pub struct Price {
    pub floor: u128,
    pub z_score: u128,
    pub credit: u64,
    pub charge: u64,
    pub shrinks: bool,
}

/// Check per-window paired loss sums in 2^-32 nat ticks. The caller has
/// already matched these windows to a disjoint held-out generation.
pub fn passes(pairs: &[[u64; 2]], targets: u64, margin: &Margin, price: &Price) -> bool {
    if pairs.is_empty() || targets == 0 || margin.factor < 1.0 {
        return false;
    }
    let Some((factor_num, factor_den)) = positive_binary64(margin.factor) else {
        return false;
    };
    let Some((abs_num, abs_den)) = positive_binary64(margin.absolute_nats) else {
        return false;
    };
    let Some((rel_num, rel_den)) = positive_binary64(margin.relative) else {
        return false;
    };
    let mut before = BigUint::ZERO;
    let mut total = BigInt::ZERO;
    let mut squares = BigUint::ZERO;
    for &[parent, child] in pairs {
        before += parent;
        let change = i128::from(parent) - i128::from(child);
        total += change;
        squares += BigUint::from(change.unsigned_abs()).pow(2);
    }
    if total.sign() == Sign::Minus
        || total.sign() == Sign::NoSign && !(price.shrinks && price.credit > 0)
    {
        return false;
    }
    let drop = total.magnitude();
    if drop == &BigUint::ZERO
        || before == BigUint::ZERO
        || drop * abs_den < (BigUint::from(targets) << 32usize) * abs_num
        || drop * rel_den < before * rel_num
    {
        return false;
    }

    let n = BigUint::from(pairs.len());
    let mean_den = &n * 128u32;
    let (variance_num, variance_den) = if pairs.len() == 1 {
        (BigUint::ZERO, BigUint::from(1u8))
    } else {
        (
            &n * squares - drop.pow(2),
            &n * (pairs.len() - 1) * (128u32 * 128 * 1000),
        )
    };
    // d >= Floor + z sqrt(variance). Compare both nonnegative sides
    // after subtracting Floor, with their denominators squared.
    let sufficient = |num: &BigUint, den: &BigUint| {
        let floor = den * price.floor;
        num >= &floor
            && (num - floor).pow(2) * &variance_den >= (den * price.z_score).pow(2) * &variance_num
    };
    if !sufficient(drop, &mean_den) {
        return false;
    }
    let gross = drop + &mean_den * price.credit;
    let paid = &mean_den * price.charge;
    if gross <= paid {
        return false;
    }
    let net = (gross - paid) / mean_den;
    let extra = BigUint::from(margin.extra_ticks);
    if net < extra {
        return false;
    }
    // floor(G) - extra >= factor*required is equivalent to G meeting
    // ceil(factor*required) + extra, while retaining the exact estimate.
    sufficient(&((net - extra) * factor_den), &factor_num)
}

fn positive_binary64(value: f64) -> Option<(BigUint, BigUint)> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let bits = value.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let significand = if exponent == 0 {
        fraction
    } else {
        fraction | (1 << 52)
    };
    let power = exponent.max(1) - 1075;
    let n = BigUint::from(significand);
    let one = BigUint::from(1u8);
    Some(if power < 0 {
        (n, one << (-power) as usize)
    } else {
        (n << power as usize, one)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_estimate_requires_positive_unrounded_quality_and_paid_growth() {
        let margin = Margin {
            factor: 1.0,
            extra_ticks: 0,
            relative: 0.0,
            absolute_nats: 0.0,
        };
        let mut price = Price {
            floor: 100,
            z_score: 8,
            credit: 0,
            charge: 0,
            shrinks: false,
        };
        assert!(passes(&[[12800, 0]], 1, &margin, &price));
        assert!(!passes(&[[12799, 0]], 1, &margin, &price));
        assert!(!passes(&[[0, 0], [25600, 0]], 2, &margin, &price));
        price.charge = 1;
        assert!(!passes(&[[12800, 0]], 1, &margin, &price));
        assert!(passes(&[[12928, 0]], 1, &margin, &price));
    }

    #[test]
    fn exact_estimate_uses_distinct_target_count_and_both_loss_margins() {
        let mut margin = Margin {
            factor: 1.25,
            extra_ticks: 0,
            absolute_nats: 0.0005,
            relative: 0.0002,
        };
        let price = Price {
            floor: 4295,
            z_score: 8,
            credit: 0,
            charge: 0,
            shrinks: false,
        };
        let pairs = [[1_000_000_000_000, 999_000_000_000]; 512];
        assert!(passes(&pairs, 512 * 256, &margin, &price));
        assert!(!passes(&pairs, 512 * 2048, &margin, &price));
        margin.relative = 0.002;
        assert!(!passes(&pairs, 512 * 256, &margin, &price));
        margin.factor = f64::NAN;
        assert!(!passes(&pairs, 1, &margin, &price));
    }
}
