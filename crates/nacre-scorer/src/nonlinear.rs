//! Integer nonlinearities, exact softmax masses and normalization.
use std::{
    cell::Cell,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::allowance::{collect_buffer, persistent_buffer, try_collect_buffer};
use nacre_codec::{Encode, Hash, HashContext, hash_object};

use crate::arithmetic::{activation, activations, i64_checked, round_unsigned};
use crate::{A, Error, L, P, Result, SaturationCounter, V, buffer, ceilroot, rn, tz};

pub const LN2: u64 = 762123384786;
pub const EXP_C: [u64; 13] = [
    1099511627776,
    1099511627776,
    549755813888,
    183251937963,
    45812984491,
    9162596898,
    1527099483,
    218157069,
    27269634,
    3029959,
    302996,
    27545,
    2295,
];
pub const LOG_C: [u64; 13] = [
    2199023255552,
    733007751851,
    439804651110,
    314146179365,
    244335917284,
    199911205050,
    169155635042,
    146601550370,
    129354309150,
    115738066082,
    104715393122,
    95609706763,
    87960930222,
];
pub const INVERSE_ROOTS: [(usize, u32); 6] = [
    (2, 759250125),
    (8, 379625062),
    (16, 268435456),
    (32, 189812531),
    (128, 94906266),
    (256, 67108864),
];

pub const PRODUCTION_INVERSE_ROOTS: [(usize, u32); 8] = [
    (2, 759250125),
    (4, 536870912),
    (8, 379625062),
    (16, 268435456),
    (32, 189812531),
    (64, 134217728),
    (128, 94906266),
    (256, 67108864),
];

pub struct Coefficients;
impl Encode for Coefficients {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        LN2.encode(out);
        for c in EXP_C.into_iter().chain(LOG_C) {
            c.encode(out);
        }
    }
}

pub struct InverseRoot;
impl Encode for InverseRoot {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        for (_, value) in INVERSE_ROOTS {
            value.encode(out);
        }
    }
}

pub struct ProductionInverseRoot;
impl Encode for ProductionInverseRoot {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        for (_, value) in PRODUCTION_INVERSE_ROOTS {
            value.encode(out);
        }
    }
}

pub fn production_inverse_root_hash() -> Hash {
    hash_object(HashContext::InverseRoot, &ProductionInverseRoot)
}

pub fn coefficients_hash() -> Hash {
    hash_object(HashContext::Coefficients, &Coefficients)
}
pub fn inverse_root_hash() -> Hash {
    hash_object(HashContext::InverseRoot, &InverseRoot)
}

pub fn inverse_root(n: usize) -> Result<i64> {
    PRODUCTION_INVERSE_ROOTS
        .iter()
        .find(|&&(width, _)| width == n)
        .map(|&(_, value)| i64::from(value))
        .ok_or(Error::Domain("inverse-root dimension"))
}

fn poly(c: &[u64; 13], t: i64) -> Result<i64> {
    let mut y = i128::from(c[12]);
    for &coefficient in c[..12].iter().rev() {
        y = i128::from(coefficient) + rn(y * i128::from(t), L as u128)?;
        i64_checked(y)?;
    }
    i64_checked(y)
}

/// E(x), with both input and output in units P.
pub fn exp(x: i64) -> Result<i64> {
    if x > 16 * P {
        return Err(Error::Domain("exp upper bound"));
    }
    if x < -32 * P {
        return Ok(0);
    }
    let scaled = 1024 * x;
    let b = scaled.div_euclid(LN2 as i64);
    let t = scaled.rem_euclid(LN2 as i64);
    let y = i128::from(poly(&EXP_C, t)?);
    // The checked domain ensures -47 <= b <= 23.
    let value = if b <= 10 {
        rn(y, 1u128 << (10 - b))?
    } else {
        y * (1i128 << (b - 10))
    };
    let value = if x <= 0 {
        value.clamp(0, i128::from(P))
    } else {
        value
    };
    i64_checked(value)
}

pub fn sig(x: i64) -> Result<u32> {
    // This also handles i64::MIN without negation overflow. Below -32P E is zero.
    let e = if x.unsigned_abs() > (32 * P) as u64 {
        0
    } else {
        exp(-(x.unsigned_abs() as i64))?
    };
    Ok(signed_sigmoid(positive_sigmoid(e as u32), x < 0))
}

pub fn sig_a(x: i32) -> Result<u32> {
    activation(x)?;
    let delta = x.unsigned_abs();
    let positive = match activation_sigmoids().get(delta as usize) {
        Some(&positive) => positive,
        None => positive_sigmoid(negative_activation_exp(activation_exps(), delta)?),
    };
    Ok(signed_sigmoid(positive, x < 0))
}

fn positive_sigmoid(e: u32) -> u32 {
    // P² = 2⁶⁰ and P + e <= 2³¹, so this is the same exact quotient in u64.
    round_unsigned((P as u64).pow(2), P as u64 + u64::from(e)) as u32
}

fn signed_sigmoid(z: u32, negative: bool) -> u32 {
    if negative { P as u32 - z } else { z }
}

pub fn silu(x: i32, saturation: &mut SaturationCounter) -> Result<i32> {
    saturation.gate(x, i64::from(sig_a(x)?))
}

/// Authoritative unrounded softmax masses and their denominator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Softmax {
    max: i32,
    masses: Vec<u32>,
    sum: u64,
}

impl Softmax {
    pub const fn max(&self) -> i32 {
        self.max
    }
    pub fn masses(&self) -> &[u32] {
        &self.masses
    }
    pub const fn sum(&self) -> u64 {
        self.sum
    }

    pub(crate) fn into_masses(self) -> Vec<u32> {
        self.masses
    }

    pub fn rounded(&self) -> Result<Vec<u32>> {
        try_collect_buffer(
            self.masses
                .iter()
                .map(|&e| Ok(rn(i128::from(P) * i128::from(e), u128::from(self.sum))? as u32)),
        )
    }

    /// Compute one weighted activation mean, with a single rounding by sum.
    pub fn weighted_mean(&self, values: &[i32], saturation: &mut SaturationCounter) -> Result<i32> {
        if values.len() != self.masses.len() {
            return Err(Error::Shape("weighted mean"));
        }
        activations(values, V)?;
        let numerator: i128 = self
            .masses
            .iter()
            .zip(values)
            .map(|(&mass, &value)| i128::from(mass) * i128::from(value))
            .sum();
        saturation.sat(rn(numerator, u128::from(self.sum))?)
    }
}

pub fn softmax(x: &[i32]) -> Result<Softmax> {
    let mut masses = Vec::new();
    let (max, sum) = softmax_into(x, &mut masses)?;
    Ok(Softmax { max, masses, sum })
}

pub(crate) fn softmax_into(x: &[i32], masses: &mut Vec<u32>) -> Result<(i32, u64)> {
    activations(x, V)?;
    let max = x
        .iter()
        .copied()
        .max()
        .ok_or(Error::Shape("softmax length"))?;
    let cache = activation_exps();
    if masses.capacity() < x.len() {
        *masses = buffer(x.len())?;
    }
    masses.clear();
    let mut sum = 0u64;
    for &value in x {
        let e = negative_activation_exp(cache, (max - value) as u32)?;
        sum += u64::from(e);
        masses.push(e);
    }
    Ok((max, sum))
}

const EXP_INPUT_PER_ACTIVATION: i64 = P / A as i64;
const MAX_CACHED_DELTA: u32 = 4 * A as u32;
const ZERO_MASS_DELTA: u32 = 23 * A as u32;

/// Initialize the shared exact activation-grid table and return its entry count.
/// A failed allocation leaves the polynomial path available. While another
/// caller builds the table this returns 0 and allocates nothing.
#[doc(hidden)]
pub fn prepare_activation_exp_cache() -> usize {
    activation_exps().len()
}

/// Initialize the sigmoid quotient cache built from the same exact masses.
/// Returns 0 under the same conditions as the activation-grid table.
#[doc(hidden)]
pub fn prepare_activation_sigmoid_cache() -> usize {
    activation_sigmoids().len()
}

thread_local! {
    static INITIALIZE_ACTIVATION_CACHES: Cell<bool> = const { Cell::new(true) };
}

/// Use existing exact tables when present. A cold table uses the same
/// polynomial arithmetic without allocating process-wide storage.
#[doc(hidden)]
pub fn with_existing_activation_caches<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            INITIALIZE_ACTIVATION_CACHES.set(self.0);
        }
    }

    let _restore = Restore(INITIALIZE_ACTIVATION_CACHES.replace(false));
    run()
}

/// One table build at a time. A concurrent first caller uses the exact
/// polynomial path instead of holding a provisional copy. A build that fails
/// to allocate releases the claim for a later caller.
struct TableBuild(&'static AtomicBool);

impl TableBuild {
    fn claim(flag: &'static AtomicBool) -> Option<Self> {
        // Construct the guard only for the winner. Its drop releases the claim.
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then(|| Self(flag))
    }
}

impl Drop for TableBuild {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn activation_sigmoids() -> &'static [u32] {
    static SIGMOIDS: OnceLock<Vec<u32>> = OnceLock::new();
    static BUILDING: AtomicBool = AtomicBool::new(false);
    if let Some(table) = SIGMOIDS.get() {
        return table;
    }
    if !INITIALIZE_ACTIVATION_CACHES.get() {
        return &[];
    }
    let masses = activation_exps();
    if masses.is_empty() {
        return &[];
    }
    let Some(_build) = TableBuild::claim(&BUILDING) else {
        return &[];
    };
    if let Some(table) = SIGMOIDS.get() {
        return table;
    }
    let Ok(mut table) = persistent_buffer(masses.len()) else {
        return &[];
    };
    table.extend(masses.iter().copied().map(positive_sigmoid));
    SIGMOIDS.get_or_init(|| table)
}

// Keep the common range in a small shared table and evaluate the live tail.
// The process admission holds the table, not the first worker's operation.
fn activation_exps() -> &'static [u32] {
    static MASSES: OnceLock<Vec<u32>> = OnceLock::new();
    static BUILDING: AtomicBool = AtomicBool::new(false);
    if let Some(table) = MASSES.get() {
        return table;
    }
    if !INITIALIZE_ACTIVATION_CACHES.get() {
        return &[];
    }
    let Some(_build) = TableBuild::claim(&BUILDING) else {
        return &[];
    };
    if let Some(table) = MASSES.get() {
        return table;
    }
    // Without headroom in the calling operation the polynomial path remains
    // available, and a later caller may retry the allocation.
    let Ok(mut table) = persistent_buffer(MAX_CACHED_DELTA as usize + 1) else {
        return &[];
    };
    for delta in 0..=MAX_CACHED_DELTA {
        match exp(-i64::from(delta) * EXP_INPUT_PER_ACTIVATION) {
            Ok(mass) => table.push(mass as u32),
            // A domain failure is permanent. Keep the polynomial path.
            Err(_) => return MASSES.get_or_init(Vec::new),
        }
    }
    MASSES.get_or_init(|| table)
}

#[inline]
fn negative_activation_exp(cache: &[u32], delta: u32) -> Result<u32> {
    match cache.get(delta as usize) {
        Some(&mass) => Ok(mass),
        // For x <= -23P, b <= -33 and the final divisor is at least 2^43.
        // Each Horner step with 0 <= t < L adds at most its coefficient
        // to the previous value. The coefficient sum is < 3L < 2^42.
        None if delta >= ZERO_MASS_DELTA => Ok(0),
        None => Ok(exp(-i64::from(delta) * EXP_INPUT_PER_ACTIVATION)? as u32),
    }
}

pub(crate) fn softmax_sum(x: &[i32], max: i32) -> Result<u64> {
    let cache = activation_exps();
    let mut sum = 0u64;
    for &value in x {
        // The caller has validated the activation range and found the
        // maximum over the entire vocabulary, so delta is in 0..=2²⁵.
        sum += u64::from(negative_activation_exp(cache, (max - value) as u32)?);
    }
    Ok(sum)
}

/// Log(s/P), returning units L, for a softmax denominator.
pub fn log(s: u64) -> Result<i64> {
    if !((P as u64)..=(V as u64 * P as u64)).contains(&s) {
        return Err(Error::Domain("log denominator"));
    }
    let b = s.ilog2() - 30;
    let u = (P as u64) << b;
    let z = rn(i128::from(s - u) * i128::from(L), u128::from(s + u))?;
    let t = i64_checked(rn(z * z, L as u128)?)?;
    i64_checked(i128::from(b) * i128::from(LN2) + rn(z * i128::from(poly(&LOG_C, t)?), L as u128)?)
}

// A runtime residual may contain four streams even when each stored axis
// fits u32. The looser component bound still gives squares below 2^86.
pub(crate) const MAX_NORM: usize = if usize::BITS < 64 {
    usize::MAX
} else {
    ((u32::MAX as u64) * 4) as usize
};

pub fn rms_divisor(x: &[i32]) -> Result<u128> {
    rms_divisor_fixed(x, x.len())
}

fn rms_divisor_fixed(x: &[i32], divisor: usize) -> Result<u128> {
    activations(x, MAX_NORM)?;
    let squares: i128 = x.iter().map(|&v| i128::from(v) * i128::from(v)).sum();
    Ok(ceilroot(rn(squares, divisor as u128)? as u128 + 42950))
}

pub fn rms(
    x: &[i32],
    gain: Option<&[i32]>,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    if gain.is_some_and(|gain| gain.len() != x.len()) {
        return Err(Error::Shape("RMS gain"));
    }
    rms_fixed(x, gain, x.len(), saturation)
}

/// Include all input components in the denominator and return the prefix
/// with stored gains. Missing gains behave as positive zero.
pub fn rms_fixed(
    x: &[i32],
    gain: Option<&[i32]>,
    divisor: usize,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let d = rms_divisor_fixed(x, divisor)?;
    let length = if let Some(gain) = gain {
        if gain.len() > x.len() {
            return Err(Error::Shape("RMS gain"));
        }
        activations(gain, MAX_NORM)?;
        gain.len()
    } else {
        x.len()
    };
    try_collect_buffer(x[..length].iter().enumerate().map(|(i, &v)| {
        let w = gain.map_or(A, |gain| gain[i]);
        saturation.sat(rn(i128::from(v) * i128::from(w), d)?)
    }))
}

pub fn layer_norm(
    x: &[i32],
    gain: &[i32],
    bias: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    activations(x, MAX_NORM)?;
    if gain.len() != x.len() || bias.len() != x.len() {
        return Err(Error::Shape("LayerNorm gain or bias"));
    }
    activations(gain, MAX_NORM)?;
    activations(bias, MAX_NORM)?;
    let mean = rn(x.iter().map(|&v| i128::from(v)).sum(), x.len() as u128)?;
    let centered = collect_buffer(x.iter().map(|&v| i128::from(v) - mean))?;
    let squares: i128 = centered.iter().map(|&v| v * v).sum();
    let d = ceilroot(rn(squares, x.len() as u128)? as u128 + 4295);
    try_collect_buffer(
        centered
            .into_iter()
            .zip(gain)
            .zip(bias)
            .map(|((v, &w), &b)| saturation.sat(rn(v * i128::from(w), d)? + i128::from(b))),
    )
}

/// L2 unit vector, in units P, truncated per component.
pub fn unit(x: &[i32]) -> Result<Vec<i64>> {
    activations(x, MAX_NORM)?;
    let squares: u128 = x.iter().map(|&v| u128::from(v.unsigned_abs()).pow(2)).sum();
    let d = ceilroot(squares + 4295);
    try_collect_buffer(
        x.iter()
            .map(|&v| i64_checked(tz(i128::from(v) * i128::from(P), d)?)),
    )
}

/// Runtime attention dot with the specified inverse-root scaling.
pub fn dot_n(x: &[i32], y: &[i32], saturation: &mut SaturationCounter) -> Result<i32> {
    dot_scaled(x, y, x.len(), saturation)
}

pub fn dot_scaled(
    x: &[i32],
    y: &[i32],
    scale_index: usize,
    saturation: &mut SaturationCounter,
) -> Result<i32> {
    if x.len() != y.len() {
        return Err(Error::Shape("scaled dot"));
    }
    let inv = inverse_root(scale_index)?;
    activations(x, crate::MAX_AXIS)?;
    activations(y, crate::MAX_AXIS)?;
    let sum: i128 = x
        .iter()
        .zip(y)
        .map(|(&x, &y)| i128::from(x) * i128::from(y))
        .sum();
    saturation.sat(rn(sum * i128::from(inv), A as u128 * P as u128)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_zero_vector() {
        assert_eq!(exp(0).unwrap(), P);
    }

    #[test]
    fn exp_negative_one_vector() {
        assert_eq!(exp(-P).unwrap(), 395007542);
    }

    #[test]
    fn exp_negative_five_halves_vector() {
        assert_eq!(exp(-5 * P / 2).unwrap(), 88138096);
    }

    #[test]
    fn exp_and_sigmoid_domains() {
        assert_eq!(exp(16 * P).unwrap(), 9541388518514688);
        assert_eq!(exp(-32 * P - 1).unwrap(), 0);
        assert!(exp(16 * P + 1).is_err());
        assert_eq!(sig(i64::MIN).unwrap(), 0);
        assert_eq!(sig(i64::MAX).unwrap(), P as u32);
    }

    #[test]
    fn exp_grid_matches_direct_exp_and_both_sigmoid_signs() {
        let cache = activation_exps();
        assert_eq!(cache.len(), MAX_CACHED_DELTA as usize + 1);
        for delta in 0..=MAX_CACHED_DELTA + 1 {
            let x = i64::from(delta) * EXP_INPUT_PER_ACTIVATION;
            let e = exp(-x).unwrap();
            assert_eq!(negative_activation_exp(cache, delta).unwrap(), e as u32);
            let positive = rn(i128::from(P).pow(2), (P + e) as u128).unwrap() as u32;
            assert_eq!(sig_a(delta as i32).unwrap(), positive);
            assert_eq!(sig_a(-(delta as i32)).unwrap(), P as u32 - positive);
        }
    }

    #[test]
    fn activation_exp_tail_and_underflow() {
        assert!(EXP_C.iter().sum::<u64>() < 3 * L as u64);
        assert_eq!((-23 * L).div_euclid(LN2 as i64), -34);
        let points = [
            0,
            4 * A + 1,
            23 * A - 1,
            23 * A,
            23 * A + 1,
            32 * A,
            32 * A + 1,
            256 * A,
        ];
        for x in points.into_iter().flat_map(|x| [x, -x]) {
            let p = i64::from(x) * EXP_INPUT_PER_ACTIVATION;
            let e = exp(-p.abs()).unwrap();
            let positive = rn(i128::from(P).pow(2), (P + e) as u128).unwrap() as u32;
            let expected = if x < 0 { P as u32 - positive } else { positive };
            assert_eq!(sig_a(x).unwrap(), expected);
        }
        let logits = points.map(|x| -x);
        let expected = logits.map(|x| exp(i64::from(x) * EXP_INPUT_PER_ACTIVATION).unwrap() as u32);
        let sum = expected.iter().map(|&x| u64::from(x)).sum::<u64>();
        assert_eq!(softmax_sum(&logits, 0).unwrap(), sum);
        assert_eq!(softmax(&logits).unwrap().masses(), expected);
    }

    #[test]
    fn coefficient_hash() {
        assert_eq!(Coefficients.encode_to_vec().len(), 218);
        assert_eq!(
            format!("{:02x?}", coefficients_hash()).replace(['[', ']', ',', ' '], ""),
            "c881be4b3fab29112e955f54fc5e7a69c9974445a7414898a928371e04a47342"
        );
    }

    #[test]
    fn inverse_root_table() {
        assert_eq!(InverseRoot.encode_to_vec().len(), 26);
        assert_eq!(
            format!("{:02x?}", inverse_root_hash()).replace(['[', ']', ',', ' '], ""),
            "12f0d71a0b30d22dd65fd17b8300d0a9d13300c7b957883f8ba9aeb0d2da1e61"
        );
        let target = 4 * (P as u128).pow(2);
        for (n, v) in INVERSE_ROOTS {
            let twice = 2 * u128::from(v);
            let low = n as u128 * (twice - 1).pow(2);
            let high = n as u128 * (twice + 1).pow(2);
            assert!(
                low < target && target < high || v % 2 == 0 && (low == target || high == target)
            );
        }
    }

    #[test]
    fn weighted_mean_does_not_round_probabilities_first() {
        // Independent integer calculation: using rounded component
        // probabilities for this reduction would return 1463746.
        let mass = softmax(&[0, -51673, -55644, -23231]).unwrap();
        assert_eq!(mass.masses(), [1073741824, 488059562, 459364862, 753273164]);
        assert_eq!(mass.sum(), 2774439412);
        let values = [3477448, 12907760, 8348857, -13020154];
        assert_eq!(
            mass.weighted_mean(&values, &mut SaturationCounter::default())
                .unwrap(),
            1463747
        );
    }

    #[test]
    fn layer_norm_bias_precedes_final_saturation() {
        let mut x = [0; 289];
        x[0] = A;
        let gain = [16 * A; 289];
        let bias = [-16 * A; 289];
        let mut saturation = SaturationCounter::default();
        assert_eq!(
            layer_norm(&x, &gain, &bias, &mut saturation).unwrap()[0],
            16743435
        );
        assert_eq!(saturation.count(), 0);
    }

    #[test]
    fn norms_and_exact_masses() {
        let mut saturation = SaturationCounter::default();
        let mut witness = [0; 16];
        witness[0] = A;
        assert_eq!(rms_divisor(&witness).unwrap(), 16386);
        assert_eq!(rms(&witness, None, &mut saturation).unwrap()[0], 262112);
        assert_eq!(
            layer_norm(&[A, A], &[A, A], &[1, -2], &mut saturation).unwrap(),
            [1, -2]
        );
        let uniform = softmax(&[0; 3]).unwrap();
        assert_eq!(uniform.masses(), &[P as u32; 3]);
        assert_eq!(uniform.sum(), 3 * P as u64);
        assert_eq!(uniform.rounded().unwrap(), [357913941; 3]);
        assert_eq!(
            uniform.weighted_mean(&[0, 0, 2], &mut saturation).unwrap(),
            1
        );
        assert!(softmax(&[]).is_err());
        assert!(log(P as u64 - 1).is_err());
    }
}
