//! Correct rounding of exp and sigmoid to binary32.
//!
//! The fast interval uses only IEEE binary64 operations with outward-rounded
//! endpoints. At an unresolved midpoint we bound the real exponential with
//! dyadic fixed-point Taylor sums, increasing precision until comparison with
//! the exact binary32 midpoint succeeds. No platform libm result determines
//! the rounding decision.

use std::cmp::Ordering;

#[derive(Clone, Copy)]
pub(super) enum Function {
    Exp,
    Sigmoid,
}

/// exp(x) for 0 <= x < 128. Reduce the argument by a power of two,
/// evaluate a positive Taylor series, then square eight times. The terms
/// after term 16 sum to less than term 16 for 0 <= x/256 <= 1/2.
fn exp_interval(x: f64) -> (f64, f64) {
    let x = x / 256.0;
    let (mut lower, mut upper) = (1.0f64, 1.0f64);
    let (mut term_lower, mut term_upper) = (1.0f64, 1.0f64);
    for n in 1..=16 {
        term_lower = ((term_lower * x).next_down() / f64::from(n))
            .next_down()
            .max(0.0);
        term_upper = ((term_upper * x).next_up() / f64::from(n)).next_up();
        lower = (lower + term_lower).next_down();
        upper = (upper + term_upper).next_up();
    }
    upper = (upper + term_upper).next_up();
    for _ in 0..8 {
        lower = (lower * lower).next_down();
        upper = (upper * upper).next_up();
    }
    (lower, upper)
}

fn reciprocal((lower, upper): (f64, f64)) -> (f64, f64) {
    ((1.0 / upper).next_down(), (1.0 / lower).next_up())
}

fn plus_one((lower, upper): (f64, f64)) -> (f64, f64) {
    ((1.0 + lower).next_down(), (1.0 + upper).next_up())
}

pub(super) fn round(x: f32, function: Function) -> f32 {
    debug_assert!(x.is_finite());
    if x == 0.0 {
        return match function {
            Function::Exp => 1.0,
            Function::Sigmoid => 0.5,
        };
    }
    // e^128 > 2^150, so both negative tails round to +0, exp on the
    // positive side overflows, and positive sigmoid rounds to 1.
    if x.abs() >= 128.0 {
        return if x.is_sign_negative() {
            0.0
        } else {
            match function {
                Function::Exp => f32::INFINITY,
                Function::Sigmoid => 1.0,
            }
        };
    }
    let negative = x.is_sign_negative();
    let exponential = exp_interval(f64::from(x.abs()));
    let (lower, upper) = match (function, negative) {
        (Function::Exp, false) => exponential,
        (Function::Exp, true) => reciprocal(exponential),
        (Function::Sigmoid, true) => reciprocal(plus_one(exponential)),
        (Function::Sigmoid, false) => reciprocal(plus_one(reciprocal(exponential))),
    };
    let lower = (lower as f32).to_bits();
    let upper = (upper as f32).to_bits();
    if lower == upper {
        return f32::from_bits(lower);
    }
    resolve(x, function, lower, upper)
}

/// Unsigned integers for the rare ambiguous interval. Little-endian base
/// 2^32 limbs suffice: the Taylor recurrence multiplies by the (at most
/// 24-bit) input mantissa, shifts by its exponent and divides by a small
/// positive integer. No general big-integer multiplication is needed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Natural(Vec<u32>);

impl Natural {
    fn one() -> Self {
        Self(vec![1])
    }

    fn normalize(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    fn add(&mut self, other: &Self) {
        self.0.resize(self.0.len().max(other.0.len()), 0);
        let mut carry = 0u64;
        for (i, limb) in self.0.iter_mut().enumerate() {
            let sum = u64::from(*limb) + u64::from(other.0.get(i).copied().unwrap_or(0)) + carry;
            *limb = sum as u32;
            carry = sum >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
    }

    fn mul_small(&mut self, multiplier: u32) {
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let product = u64::from(*limb) * u64::from(multiplier) + carry;
            *limb = product as u32;
            carry = product >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
        self.normalize();
    }

    fn shl(&mut self, bits: usize) {
        if self.0.is_empty() {
            return;
        }
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let shifted = (u64::from(*limb) << (bits % 32)) | carry;
            *limb = shifted as u32;
            carry = shifted >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
        self.0.splice(..0, std::iter::repeat_n(0, bits / 32));
    }

    /// Shift down and report whether any nonzero bits were discarded.
    fn shr(&mut self, bits: usize) -> bool {
        let words = (bits / 32).min(self.0.len());
        let mut discarded = self.0[..words].iter().any(|&limb| limb != 0);
        self.0.drain(..words);
        let bits = bits % 32;
        if bits != 0 {
            let mut carry = 0;
            for limb in self.0.iter_mut().rev() {
                let next = *limb << (32 - bits);
                *limb = (*limb >> bits) | carry;
                carry = next;
            }
            discarded |= carry != 0;
        }
        self.normalize();
        discarded
    }

    /// Divide by a positive small integer, returning whether remainder != 0.
    fn div_small(&mut self, divisor: u32) -> bool {
        let mut remainder = 0u64;
        for limb in self.0.iter_mut().rev() {
            let value = (remainder << 32) | u64::from(*limb);
            *limb = (value / u64::from(divisor)) as u32;
            remainder = value % u64::from(divisor);
        }
        self.normalize();
        remainder != 0
    }

    /// Enclose one Taylor recurrence step term * x / n at the fixed scale.
    fn next_term(&mut self, mantissa: u32, exponent: i32, n: u32, upper: bool) {
        self.mul_small(mantissa);
        let discarded = if exponent < 0 {
            self.shr((-exponent) as usize)
        } else {
            self.shl(exponent as usize);
            false
        };
        let remainder = self.div_small(n);
        if upper && (discarded || remainder) {
            self.add(&Self::one());
        }
    }
}

fn dyadic(bits: u32) -> (u32, i32) {
    let exponent = ((bits >> 23) & 255) as i32;
    let fraction = bits & 0x7f_ffff;
    match exponent {
        0 => (fraction, -149),
        // Treat infinity as the first value of the next binade when
        // computing the overflow rounding boundary adjacent to max finite.
        255 => (1 << 23, 105),
        _ => (fraction | (1 << 23), exponent - 150),
    }
}

/// Fixed-point lower/upper endpoints for exp(x), scaled by 2^precision.
fn precise_exp(x: f32, precision: usize) -> (Natural, Natural, Natural) {
    let mut one = Natural::one();
    one.shl(precision);
    let (mantissa, exponent) = dyadic(x.to_bits());
    let (mut lower, mut upper) = (one.clone(), one.clone());
    let (mut term_lower, mut term_upper) = (one.clone(), one.clone());
    for n in 1.. {
        term_lower.next_term(mantissa, exponent, n, false);
        term_upper.next_term(mantissa, exponent, n, true);
        lower.add(&term_lower);
        upper.add(&term_upper);
        // Once n >= 2*x each subsequent term ratio x/(n+1) is < 1/2.
        // The entire omitted positive tail is then bounded by this term.
        if f64::from(n) >= 2.0 * f64::from(x)
            && term_upper.cmp(&Natural::one()) != Ordering::Greater
        {
            upper.add(&term_upper);
            return (one, lower, upper);
        }
    }
    unreachable!()
}

/// Compare a function value using an exponential endpoint to an exact
/// midpoint m * 2^e. Cross-multiplication avoids any division or rounded
/// subtraction. For decreasing functions the exponential endpoints reverse.
fn compare_value(
    function: Function,
    negative: bool,
    one: &Natural,
    exp: &Natural,
    m: u32,
    e: i32,
) -> Ordering {
    let (mut lhs, mut rhs) = match (function, negative) {
        (Function::Exp, false) => (exp.clone(), one.clone()),
        (Function::Exp, true) => (one.clone(), exp.clone()),
        (Function::Sigmoid, _) => {
            let mut denominator = exp.clone();
            denominator.add(one);
            (
                if negative { one.clone() } else { exp.clone() },
                denominator,
            )
        }
    };
    rhs.mul_small(m);
    if e < 0 {
        lhs.shl((-e) as usize);
    } else {
        rhs.shl(e as usize);
    }
    lhs.cmp(&rhs)
}

pub(super) fn resolve(x: f32, function: Function, mut lower: u32, mut upper: u32) -> f32 {
    let negative = x.is_sign_negative();
    let mut precision = 64;
    // For nonzero dyadic x, exp(x) is transcendental, so none of these
    // values can equal a rational midpoint. Arbitrarily tight intervals
    // therefore eventually resolve the correct rounding direction.
    while lower < upper {
        let (one, lo_exp, hi_exp) = precise_exp(x.abs(), precision);
        let (lo_exp, hi_exp) = if negative {
            (&hi_exp, &lo_exp)
        } else {
            (&lo_exp, &hi_exp)
        };
        while lower < upper {
            let middle = lower + (upper - lower) / 2;
            let (a, ea) = dyadic(middle);
            let (b, eb) = dyadic(middle + 1);
            let e = ea.min(eb);
            let m = (a << (ea - e)) + (b << (eb - e));
            let lo = compare_value(function, negative, &one, lo_exp, m, e - 1);
            let hi = compare_value(function, negative, &one, hi_exp, m, e - 1);
            if lo != Ordering::Less {
                lower = middle + 1;
            } else if hi != Ordering::Greater {
                upper = middle;
            } else {
                break;
            }
        }
        precision *= 2;
    }
    f32::from_bits(lower)
}
