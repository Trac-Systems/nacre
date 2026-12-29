use crate::config::SELECTED_EXPERTS;
use crate::{FeedForward, Result};

use super::Scope;
use super::math::{ROUTER_EPS, checked, select, sigmoid, silu, sum};

fn network(weights: &Scope<'_>, t: usize, x: &[f32]) -> Result<Vec<f32>> {
    weights.floats(t, "input", x)?;
    let mut gate = weights.linear(t, "gate_proj.weight", x)?;
    let up = weights.linear(t, "up_proj.weight", x)?;
    for (gate, up) in gate.iter_mut().zip(up) {
        *gate = checked(silu(gate.min(10.0))? * up.clamp(-10.0, 10.0), "SwiGLU")?;
    }
    weights.floats(t, "swiglu", &gate)?;
    weights.linear(t, "down_proj.weight", &gate)
}

pub(super) fn feed_forward(
    weights: &Scope<'_>,
    t: usize,
    ff: &FeedForward,
    x: &[f32],
) -> Result<Vec<f32>> {
    let weights = weights.sub("mlp");
    match ff {
        FeedForward::Dense { .. } => network(&weights, t, x),
        FeedForward::Moe { slots, .. } => {
            let scores = weights
                .linear(t, "gate.weight", x)?
                .into_iter()
                .map(sigmoid)
                .collect::<Result<Vec<_>>>()?;
            weights.floats(t, "router_scores", &scores)?;
            let bias = weights.get("gate.e_score_correction_bias");
            // Row indices are in numeric slot order, even when there are holes.
            let mut candidates = Vec::new();
            for (row, slot) in slots.iter().enumerate() {
                if slot.enabled {
                    candidates.push((
                        row,
                        checked(scores[row] + bias[row], "router ranking score")?,
                    ));
                }
            }
            if weights.observer.is_some() {
                let slot_ids: Vec<_> = slots.iter().map(|slot| slot.id as usize).collect();
                weights.indices(t, "router_slot_ids", &slot_ids)?;
                let ids: Vec<_> = candidates
                    .iter()
                    .map(|&(row, _)| slots[row].id as usize)
                    .collect();
                let ranking: Vec<_> = candidates.iter().map(|&(_, score)| score).collect();
                weights.indices(t, "router_enabled_ids", &ids)?;
                weights.floats(t, "router_ranking_scores", &ranking)?;
            }
            let selected = select(&mut candidates, SELECTED_EXPERTS);
            if weights.observer.is_some() {
                let ids: Vec<_> = selected.iter().map(|&row| slots[row].id as usize).collect();
                weights.indices(t, "router_selected_ids", &ids)?;
            }
            let denominator = checked(
                sum(selected.iter().map(|&row| scores[row])) + ROUTER_EPS,
                "router denominator",
            )?;
            let mut output = vec![0.0; x.len()];
            for row in selected {
                let coefficient = checked((scores[row] / denominator) * 2.5, "router coefficient")?;
                let expert = weights.sub(&format!("experts.{}", slots[row].id));
                expert.floats(t, "router_coefficient", &[coefficient])?;
                for (acc, value) in output.iter_mut().zip(network(&expert, t, x)?) {
                    *acc = checked(*acc + coefficient * value, "routed expert sum")?;
                }
            }
            for (acc, value) in
                output
                    .iter_mut()
                    .zip(network(&weights.sub("shared_experts"), t, x)?)
            {
                *acc = checked(*acc + value, "shared expert sum")?;
            }
            Ok(output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Weights};

    #[test]
    fn router_ties_disabled_rows_and_uncorrected_weights() {
        let mut config = Config::nacre_tiny();
        let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
            unreachable!()
        };
        slots[10].enabled = false;
        let mut weights = Weights::zero(config).unwrap();
        for id in 0..12 {
            let prefix = format!("layers.1.mlp.experts.{id}");
            weights
                .tensor_mut(&format!("{prefix}.gate_proj.weight"))
                .unwrap()[0] = 1.0;
            weights
                .tensor_mut(&format!("{prefix}.up_proj.weight"))
                .unwrap()[0] = 1.0;
            weights
                .tensor_mut(&format!("{prefix}.down_proj.weight"))
                .unwrap()[0] = (id + 1) as f32;
        }
        weights
            .tensor_mut("layers.1.mlp.gate.e_score_correction_bias")
            .unwrap()[10] = 10.0;
        let mut x = [0.0; 16];
        x[0] = 1.0;
        let expected = |ids: &[usize]| {
            sum(ids
                .iter()
                .map(|&id| 0.3125 * (silu(1.0).unwrap() * (id + 1) as f32)))
        };
        let evaluate = |weights: &Weights| {
            feed_forward(
                &Scope::new(weights, "layers.1".into()),
                0,
                &weights.config().layers[1].feed_forward,
                &x,
            )
            .unwrap()
        };
        let output = evaluate(&weights);
        assert_eq!(output[0], expected(&[0, 1, 2, 3, 4, 5, 6, 7]));
        assert!(output[1..].iter().all(|&x| x == 0.0));
        weights
            .tensor_mut("layers.1.mlp.gate.e_score_correction_bias")
            .unwrap()[11] = 1.0;
        assert_eq!(evaluate(&weights)[0], expected(&[0, 1, 2, 3, 4, 5, 6, 11]));
        assert_eq!(
            weights
                .tensor("layers.1.mlp.gate.e_score_correction_bias")
                .unwrap()[11],
            1.0
        );
    }
}
