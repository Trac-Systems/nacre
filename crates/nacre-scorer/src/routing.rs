//! SwiGLU, router ranking and the exact weighted expert reduction.
use nacre_model::ExpertSlot;

use crate::arithmetic::activations;
use crate::nonlinear::{sig_a, silu};
use crate::{A, Error, P, Result, SaturationCounter, buffer, rn};

pub const WINNERS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterChoice {
    pub slot: u32,
    pub row: usize,
    pub score: u32,
    pub weight: i64,
}

/// Use bias solely for selecting enabled slots. Return winners by corrected
/// score, descending, with ascending numeric slot ID as the secondary key.
pub fn route(
    logits: &[i32],
    correction_bias: &[i32],
    slots: &[ExpertSlot],
) -> Result<Vec<RouterChoice>> {
    if !(WINNERS..=crate::MAX_AXIS).contains(&slots.len())
        || logits.len() != slots.len()
        || correction_bias.len() != slots.len()
        || slots.windows(2).any(|pair| pair[0].id >= pair[1].id)
    {
        return Err(Error::Shape("router rows"));
    }
    activations(logits, crate::MAX_AXIS)?;
    activations(correction_bias, crate::MAX_AXIS)?;
    let mut candidates = buffer(slots.len())?;
    for (row, slot) in slots.iter().enumerate() {
        if slot.enabled {
            let score = sig_a(logits[row])?;
            let corrected = i64::from(score) + 16384 * i64::from(correction_bias[row]);
            candidates.push((
                corrected,
                RouterChoice {
                    slot: slot.id,
                    row,
                    score,
                    weight: 0,
                },
            ));
        }
    }
    if candidates.len() < WINNERS {
        return Err(Error::Shape("enabled router slots"));
    }
    candidates.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.slot.cmp(&y.slot)));
    let sum: u64 = candidates[..WINNERS]
        .iter()
        .map(|(_, choice)| u64::from(choice.score))
        .sum();
    candidates
        .into_iter()
        .take(WINNERS)
        .map(|(_, mut choice)| {
            choice.weight = router_weight(choice.score, sum)?;
            Ok(choice)
        })
        .collect()
}

fn router_weight(score: u32, sum: u64) -> Result<i64> {
    if sum == 0 {
        return Ok(0);
    }
    Ok(rn(5 * i128::from(P) * i128::from(score), 2 * u128::from(sum))? as i64)
}

pub fn swiglu(gate: &[i32], up: &[i32], saturation: &mut SaturationCounter) -> Result<Vec<i32>> {
    if gate.len() != up.len() {
        return Err(Error::Shape("FF intermediate"));
    }
    activations(gate, crate::MAX_AXIS)?;
    activations(up, crate::MAX_AXIS)?;
    gate.iter()
        .zip(up)
        .map(|(&g, &u)| {
            let activated = silu(g.min(10 * A), saturation)?;
            saturation.mul(activated, u.clamp(-10 * A, 10 * A))
        })
        .collect()
}

pub fn combine(
    choices: &[RouterChoice],
    routed: &[Vec<i32>],
    shared: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    if choices.len() != WINNERS
        || routed.len() != WINNERS
        || routed.iter().any(|row| row.len() != shared.len())
    {
        return Err(Error::Shape("routed FF outputs"));
    }
    if choices.iter().enumerate().any(|(i, choice)| {
        choices[..i]
            .iter()
            .any(|other| other.slot == choice.slot || other.row == choice.row)
    }) {
        return Err(Error::Shape("duplicate routed choice"));
    }
    if choices.iter().any(|choice| choice.score > P as u32) {
        return Err(Error::Domain("router scores"));
    }
    let sum: u64 = choices.iter().map(|choice| u64::from(choice.score)).sum();
    for choice in choices {
        if choice.weight != router_weight(choice.score, sum)? {
            return Err(Error::Domain("router weights"));
        }
    }
    activations(shared, crate::MAX_AXIS)?;
    for row in routed {
        activations(row, crate::MAX_AXIS)?;
    }
    shared
        .iter()
        .enumerate()
        .map(|(j, &shared)| {
            let sum: i128 = choices
                .iter()
                .zip(routed)
                .map(|(choice, row)| i128::from(choice.weight) * i128::from(row[j]))
                .sum();
            saturation.sat(rn(sum, P as u128)? + i128::from(shared))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slots() -> Vec<ExpertSlot> {
        (0..12).map(|id| ExpertSlot { id, enabled: true }).collect()
    }

    #[test]
    fn zero_router() {
        let choices = route(&[0; 12], &[0; 12], &slots()).unwrap();
        assert_eq!(
            choices.iter().map(|choice| choice.slot).collect::<Vec<_>>(),
            (0..8).collect::<Vec<_>>()
        );
        assert!(choices.iter().all(|choice| choice.weight == 335544320));
    }

    #[test]
    fn swiglu_above_token_limit() {
        let zeros = vec![0; 1_048_592];
        let mut saturation = SaturationCounter::default();
        assert_eq!(swiglu(&zeros, &zeros, &mut saturation).unwrap(), zeros);
        assert_eq!(saturation.count(), 0);
    }

    #[test]
    fn shared_expert_added_before_saturation() {
        let choices = route(&[0; 12], &[0; 12], &slots()).unwrap();
        let mut saturation = SaturationCounter::default();
        let routed = vec![vec![120 * A]; 8];
        assert_eq!(
            combine(&choices, &routed, &[-64 * A], &mut saturation).unwrap(),
            [236 * A]
        );
        assert_eq!(saturation.count(), 0);
    }

    #[test]
    fn masks_bias_and_zero_mass() {
        let mut slots = slots();
        slots[10].enabled = false;
        slots[11].id = 288;
        let mut bias = [0; 12];
        bias[10] = 16 * A;
        bias[11] = A;
        let choices = route(&[0; 12], &bias, &slots).unwrap();
        assert_eq!(choices[0].slot, 288);
        assert_eq!(choices[0].row, 11);
        assert!(!choices.iter().any(|choice| choice.slot == 10));
        assert!(choices.iter().all(|choice| choice.weight == 335544320));
        let choices = route(&[-256 * A; 12], &bias, &slots).unwrap();
        assert!(choices.iter().all(|choice| choice.weight == 0));
        let mut saturation = SaturationCounter::default();
        assert_eq!(
            combine(&choices, &vec![vec![A]; 8], &[1], &mut saturation).unwrap(),
            [1]
        );
    }
}
