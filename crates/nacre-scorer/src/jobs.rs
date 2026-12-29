//! Loss, closed-choice probabilities and deterministic generation.
use nacre_codec::{Hash, HashContext, h, impl_nbe_enum};

use crate::allowance::collect_buffer;
use crate::arithmetic::{activation, activations};
use crate::nonlinear::{Softmax, log, softmax, softmax_into};
use crate::{Error, MAX_INPUT_IDS, MAX_JOBS, Projector, Result, Session, T, V, buffer, rn};

pub const STOPS: [u32; 3] = [154820, 154827, 154829];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sequence {
    pub ids: Vec<u32>,
    pub first: u32,
}

/// Fixed input for comparing a prepared scorer with the CPU reference.
#[doc(hidden)]
pub fn parity_sample() -> [Sequence; 1] {
    [Sequence {
        ids: vec![0, 1],
        first: 1,
    }]
}

impl Sequence {
    pub fn validate(&self) -> Result<()> {
        validate_ids(&self.ids, 2, T)?;
        if self.first == 0 || self.first as usize >= self.ids.len() {
            return Err(Error::InvalidInput(
                "empty scored suffix or missing context",
            ));
        }
        Ok(())
    }
}

pub(crate) fn validate_ids(ids: &[u32], min: usize, max: usize) -> Result<()> {
    if !(min..=max).contains(&ids.len()) || ids.iter().any(|&id| id as usize >= V) {
        return Err(Error::InvalidInput("token IDs or sequence length"));
    }
    Ok(())
}

pub fn validate_sequences(items: &[Sequence]) -> Result<()> {
    if !(1..=MAX_JOBS).contains(&items.len()) {
        return Err(Error::InvalidInput("number of score jobs"));
    }
    let mut total = 0usize;
    for item in items {
        item.validate()?;
        total = total
            .checked_add(item.ids.len())
            .ok_or(Error::Overflow("aggregate input IDs"))?;
        if total > MAX_INPUT_IDS {
            return Err(Error::InvalidInput("aggregate input IDs"));
        }
    }
    Ok(())
}

fn full_logits(logits: &[i32]) -> Result<()> {
    if logits.len() != V {
        return Err(Error::Shape("vocabulary logits"));
    }
    activations(logits, V)
}

pub fn token_loss(logits: &[i32], target: u32) -> Result<u64> {
    if logits.len() != V {
        return Err(Error::Shape("vocabulary logits"));
    }
    // Both extrema suffice to validate the row. The same maximum is used
    // for the full-vocabulary denominator and the unrounded target term.
    let (min, max) = logits.iter().fold((i32::MAX, i32::MIN), |(min, max), &x| {
        (min.min(x), max.max(x))
    });
    activation(min)?;
    activation(max)?;
    let target = *logits
        .get(target as usize)
        .ok_or(Error::InvalidInput("target ID"))?;
    let sum = crate::nonlinear::softmax_sum(logits, max)?;
    loss_from_denominator(max, target, sum)
}

pub(crate) fn token_loss_with_distribution(logits: &[i32], target: u32) -> Result<(u64, Softmax)> {
    full_logits(logits)?;
    let target = *logits
        .get(target as usize)
        .ok_or(Error::InvalidInput("target ID"))?;
    let mass = softmax(logits)?;
    Ok((loss_from_denominator(mass.max(), target, mass.sum())?, mass))
}

fn loss_from_denominator(max: i32, target: i32, sum: u64) -> Result<u64> {
    let loss = (i128::from(max) - i128::from(target)) * 65536 + rn(i128::from(log(sum)?), 256)?;
    u64::try_from(loss).map_err(|_| Error::Overflow("token loss"))
}

/// Finish a vocabulary loss from a checked full-vocabulary softmax reduction.
/// The maximum and target are raw logits and the sum uses that same maximum.
pub fn token_loss_from_denominator(max: i32, target: i32, sum: u64) -> Result<u64> {
    activation(max)?;
    activation(target)?;
    if target > max {
        return Err(Error::Domain("target exceeds maximum logit"));
    }
    loss_from_denominator(max, target, sum)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choices {
    pub masses: Vec<u32>,
    pub sum: u64,
    /// Original raw logits for the alternatives, in problem order.
    pub logits: Vec<i32>,
}

/// A choice job borrows its complete prefix and ordered alternative IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChoiceJob<'a> {
    pub prefix: &'a [u32],
    pub alternatives: &'a [u32],
}

impl ChoiceJob<'_> {
    pub fn validate(&self) -> Result<()> {
        validate_ids(self.prefix, 1, T - 1)?;
        validate_alternatives(self.alternatives)
    }
}

/// Preflight an entire choice batch, charging only prefix IDs to the
/// aggregate input bound. Alternatives have their own per-job bound.
pub fn validate_choice_batch(items: &[ChoiceJob<'_>]) -> Result<()> {
    if !(1..=MAX_JOBS).contains(&items.len()) {
        return Err(Error::InvalidInput("number of choice jobs"));
    }
    let mut total = 0usize;
    for item in items {
        item.validate()?;
        total = total
            .checked_add(item.prefix.len())
            .ok_or(Error::Overflow("aggregate input IDs"))?;
        if total > MAX_INPUT_IDS {
            return Err(Error::InvalidInput("aggregate input IDs"));
        }
    }
    Ok(())
}

pub(crate) fn validate_alternatives(alternatives: &[u32]) -> Result<()> {
    validate_ids(alternatives, 2, 32)?;
    for (i, id) in alternatives.iter().enumerate() {
        if alternatives[..i].contains(id) {
            return Err(Error::InvalidInput("duplicate alternative"));
        }
    }
    Ok(())
}

pub fn choices(logits: &[i32], alternatives: &[u32]) -> Result<Choices> {
    full_logits(logits)?;
    validate_alternatives(alternatives)?;
    let restricted = collect_buffer(alternatives.iter().map(|&id| logits[id as usize]))?;
    let mass = softmax(&restricted)?;
    Ok(Choices {
        sum: mass.sum(),
        masses: mass.into_masses(),
        logits: restricted,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Greedy,
    Seeded([u8; 32]),
}
impl_nbe_enum!(Mode { 0 => Greedy, 1 => Seeded(seed: [u8; 32]) });

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Stop,
    Length,
}
impl_nbe_enum!(Reason { 0 => Stop, 1 => Length });

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Generation {
    pub ids: Vec<u32>,
    pub reason: Reason,
}

pub fn sample_digest(seed: &[u8; 32], position: u32) -> Hash {
    let mut bytes = [0; 36];
    bytes[..32].copy_from_slice(seed);
    bytes[32..].copy_from_slice(&position.to_le_bytes());
    h(HashContext::Sample, &bytes)
}

pub fn sample(logits: &[i32], mode: Mode, position: u32) -> Result<u32> {
    sample_with_mass(logits, mode, position, &mut Vec::new())
}

/// Predict the next Greedy ID from an append-only prefix. The caller owns the
/// earlier IDs and supplies one fresh session per job. A new invocation
/// appends its inputs to the same context. Greedy does not use the turn index.
pub fn greedy_prefix<P: Projector>(session: &mut Session<'_, P>, prefix: &[u32]) -> Result<u32> {
    let suffix = prefix
        .get(session.position()..)
        .filter(|suffix| !suffix.is_empty() && prefix.len() < T)
        .ok_or(Error::InvalidInput("generation prefix"))?;
    let hidden = session.prefill_hidden(suffix)?;
    sample(&session.logits_for(&hidden)?, Mode::Greedy, 0)
}

fn sample_with_mass(
    logits: &[i32],
    mode: Mode,
    position: u32,
    masses: &mut Vec<u32>,
) -> Result<u32> {
    full_logits(logits)?;
    if position as usize >= T - 1 {
        return Err(Error::InvalidInput("generated position"));
    }
    match mode {
        Mode::Greedy => {
            let mut best = 0;
            for i in 1..logits.len() {
                if logits[i] > logits[best] {
                    best = i;
                }
            }
            Ok(best as u32)
        }
        Mode::Seeded(seed) => {
            let (_, sum) = softmax_into(logits, masses)?;
            let digest = sample_digest(&seed, position);
            let mut first = [0; 8];
            first.copy_from_slice(&digest[..8]);
            let r = u64::from_le_bytes(first);
            let grid = ((u128::from(r) * u128::from(sum)) >> 64) as u64;
            let mut cumulative = 0u64;
            for (id, &e) in masses.iter().enumerate() {
                cumulative += u64::from(e);
                if cumulative > grid {
                    return Ok(id as u32);
                }
            }
            Err(Error::Domain("sampling grid"))
        }
    }
}

pub(crate) fn validate_generation(prompt: &[u32], limit: u32) -> Result<()> {
    validate_ids(prompt, 1, T - 1)?;
    if limit == 0 || limit as usize > T - prompt.len() {
        return Err(Error::InvalidInput("generation limit"));
    }
    Ok(())
}

/// Generate using a fresh growing forward cache. `forward` consumes each
/// token once and returns the raw vocabulary logits predicting the next ID.
/// No forward call is made for a final generated token.
pub fn generate(
    prompt: &[u32],
    limit: u32,
    mode: Mode,
    forward: impl FnMut(u32) -> Result<Vec<i32>>,
) -> Result<Generation> {
    validate_generation(prompt, limit)?;
    GenerationBuffers::new(limit, mode)?.run(prompt, forward)
}

pub(crate) struct GenerationBuffers {
    ids: Vec<u32>,
    masses: Vec<u32>,
    limit: u32,
    mode: Mode,
}

impl GenerationBuffers {
    pub(crate) fn new(limit: u32, mode: Mode) -> Result<Self> {
        let ids = buffer(limit as usize)?;
        let masses = match mode {
            Mode::Greedy => Vec::new(),
            Mode::Seeded(_) => buffer(V)?,
        };
        Ok(Self {
            ids,
            masses,
            limit,
            mode,
        })
    }

    pub(crate) fn run(
        mut self,
        prompt: &[u32],
        mut forward: impl FnMut(u32) -> Result<Vec<i32>>,
    ) -> Result<Generation> {
        let mut logits = Vec::new();
        for &id in prompt {
            logits = forward(id)?;
        }
        for position in 0..self.limit {
            let id = sample_with_mass(&logits, self.mode, position, &mut self.masses)?;
            self.ids.push(id);
            if STOPS.contains(&id) {
                return Ok(Generation {
                    ids: self.ids,
                    reason: Reason::Stop,
                });
            }
            if position + 1 < self.limit {
                logits = forward(id)?;
            }
        }
        Ok(Generation {
            ids: self.ids,
            reason: Reason::Length,
        })
    }
}

/// Check the exact claimed causal history and its terminal reason.
pub fn verify_generation(
    prompt: &[u32],
    limit: u32,
    mode: Mode,
    claimed: &Generation,
    mut forward: impl FnMut(u32) -> Result<Vec<i32>>,
) -> Result<()> {
    validate_generation(prompt, limit)?;
    if claimed.ids.is_empty() || claimed.ids.len() > limit as usize {
        return Err(Error::InvalidInput("generation history length"));
    }
    let mut logits = Vec::new();
    for &id in prompt {
        logits = forward(id)?;
    }
    for (position, &id) in claimed.ids.iter().enumerate() {
        if id != sample(&logits, mode, position as u32)? {
            return Err(Error::InvalidInput("generation history token mismatch"));
        }
        let terminal = if STOPS.contains(&id) {
            Some(Reason::Stop)
        } else if position + 1 == limit as usize {
            Some(Reason::Length)
        } else {
            None
        };
        let last = position + 1 == claimed.ids.len();
        if terminal.is_some() || last {
            return if last && terminal == Some(claimed.reason) {
                Ok(())
            } else {
                Err(Error::InvalidInput("generation history terminal mismatch"))
            };
        }
        logits = forward(id)?;
    }
    Err(Error::InvalidInput("unterminated generation history"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{A, P};

    #[test]
    fn uniform_loss() {
        let logits = vec![0; V];
        assert_eq!(softmax(&logits).unwrap().sum(), 166301133701120);
        assert_eq!(token_loss(&logits, 0).unwrap(), 51326602525);
    }

    #[test]
    fn witness_loss_and_underflow() {
        let mut logits = vec![0; V];
        logits[0] = 262112;
        assert_eq!(softmax(&logits).unwrap().sum(), 3048453276191);
        assert_eq!(token_loss(&logits, 0).unwrap(), 34150315928);
        assert_eq!(token_loss(&logits, 1).unwrap(), 51328087960);
        logits[0] = 256 * A;
        logits[1] = -256 * A;
        assert_eq!(token_loss(&logits, 1).unwrap(), 512 * crate::F);
    }

    #[test]
    fn loss_matches_uncached_denominator_with_ties_and_vanished_target() {
        let mut logits = vec![-256 * A; V];
        logits[..5].copy_from_slice(&[0, 0, -4 * A, -4 * A - 1, -22 * A]);
        let sum = logits
            .iter()
            .map(|&x| crate::nonlinear::exp(i64::from(x) * (P / i64::from(A))).unwrap() as u64)
            .sum();
        for target in [0, 1, 2, 3, 4, V - 1] {
            let expected = loss_from_denominator(0, logits[target], sum).unwrap();
            assert_eq!(token_loss(&logits, target as u32).unwrap(), expected);
            assert_eq!(
                token_loss_with_distribution(&logits, target as u32)
                    .unwrap()
                    .0,
                expected
            );
        }
        assert_eq!(sample(&logits, Mode::Greedy, 0).unwrap(), 0);
        for invalid in [i32::MIN, i32::MAX] {
            logits[0] = invalid;
            assert!(matches!(
                token_loss(&logits, V as u32),
                Err(Error::Domain(_))
            ));
        }
    }

    #[test]
    fn restricted_masses_and_ties() {
        let mut logits = vec![A; V];
        logits[1] = -256 * A;
        logits[2] = -256 * A;
        let alt = choices(&logits, &[2, 1]).unwrap();
        assert_eq!(alt.logits, [-256 * A; 2]);
        assert_eq!(alt.masses, [P as u32; 2]);
        assert_eq!(alt.sum, 2 * P as u64);
        assert!(choices(&logits, &[1, 1]).is_err());
        assert!(choices(&logits, &[V as u32, 1]).is_err());
    }

    #[test]
    fn sampler_digest_and_uniform_picks() {
        let seed = [0; 32];
        let digest = sample_digest(&seed, 0);
        assert_eq!(
            format!("{:02x?}", digest).replace(['[', ']', ',', ' '], ""),
            "80648afb9a12ccb9d0b40215b2110add7e48abec79d84b6a8abec985b537e6a8"
        );
        let logits = vec![0; V];
        assert_eq!(sample(&logits, Mode::Seeded(seed), 0).unwrap(), 112407);
        assert_eq!(sample(&logits, Mode::Seeded(seed), 1).unwrap(), 119568);
        assert_eq!(sample(&logits, Mode::Greedy, 0).unwrap(), 0);
        let generated =
            generate(&[STOPS[0]], 2, Mode::Seeded(seed), |_| Ok(logits.clone())).unwrap();
        assert_eq!(
            generated,
            Generation {
                ids: vec![112407, 119568],
                reason: Reason::Length
            }
        );
    }

    #[test]
    fn stop_wins_limit_and_prompt_stop_does_not_end_request() {
        let mut logits = vec![0; V];
        logits[STOPS[1] as usize] = A;
        let mut calls = Vec::new();
        let result = generate(&[STOPS[0], 5], 1, Mode::Greedy, |id| {
            calls.push(id);
            Ok(logits.clone())
        })
        .unwrap();
        assert_eq!(calls, [STOPS[0], 5]);
        assert_eq!(
            result,
            Generation {
                ids: vec![STOPS[1]],
                reason: Reason::Stop
            }
        );
        assert!(generate(&[], 1, Mode::Greedy, |_| unreachable!()).is_err());
        assert!(generate(&[0], 0, Mode::Greedy, |_| unreachable!()).is_err());
    }
}
