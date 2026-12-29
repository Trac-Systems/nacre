use crate::config::{CONV_KERNEL, allocation_bytes, shape_count};
use crate::{AttentionShape, Config, Error, LayerConfig, Result};

use super::Scope;
use super::math::{checked, exp, rms, rsqrt, sigmoid, silu, sum, unit};

fn convolution(
    weights: &Scope<'_>,
    projection: &str,
    kernel: &str,
    name: &str,
    inputs: &[Vec<f32>],
) -> Result<Vec<Vec<f32>>> {
    let projected = inputs
        .iter()
        .enumerate()
        .map(|(t, x)| weights.linear(t, projection, x))
        .collect::<Result<Vec<_>>>()?;
    let kernel = weights.get(kernel);
    let mut output = Vec::with_capacity(inputs.len());
    for t in 0..inputs.len() {
        let mut row = Vec::with_capacity(projected[t].len());
        let mut pre_activation = if weights.observer.is_some() {
            Vec::with_capacity(projected[t].len())
        } else {
            Vec::new()
        };
        for (i, filter) in kernel.as_chunks::<CONV_KERNEL>().0.iter().enumerate() {
            let z = sum(filter.iter().enumerate().map(|(a, &coefficient)| {
                let position = (t + a).checked_sub(CONV_KERNEL - 1);
                let value = position.map_or(0.0, |position| projected[position][i]);
                coefficient * value
            }));
            if weights.observer.is_some() {
                pre_activation.push(z);
            }
            row.push(silu(z)?);
        }
        if weights.observer.is_some() {
            weights.floats(t, &format!("{name}_conv_pre_silu"), &pre_activation)?;
            weights.floats(t, &format!("{name}_conv"), &row)?;
        }
        output.push(row);
    }
    Ok(output)
}

pub(super) fn attention(
    config: &Config,
    layer: &LayerConfig,
    weights: &Scope<'_>,
    inputs: &[Vec<f32>],
) -> Result<Vec<Vec<f32>>> {
    let AttentionShape::Linear { b: heads_count, c } = layer.shape else {
        unreachable!("linear layer");
    };
    let q_scale = rsqrt(config.c as f32)?;
    let query = convolution(weights, "q_proj.weight", "q_conv1d.weight", "q", inputs)?;
    let key = convolution(weights, "k_proj.weight", "k_conv1d.weight", "k", inputs)?;
    let value = convolution(weights, "v_proj.weight", "v_conv1d.weight", "v", inputs)?;
    let bias = weights.get("dt_bias");
    let rate = weights
        .get("A_log")
        .iter()
        .copied()
        .map(exp)
        .collect::<Result<Vec<_>>>()?;
    let gain = weights.get("o_norm.weight");
    // Each head has its own row-major key-by-value state.
    let state_cells = shape_count(&[heads_count, c, c])?;
    allocation_bytes(state_cells)?;
    let mut state = Vec::new();
    state
        .try_reserve_exact(state_cells as usize)
        .map_err(|_| Error::Allocation("KDA state"))?;
    state.resize(state_cells as usize, 0.0f32);
    let mut output = Vec::with_capacity(inputs.len());
    for (t, x) in inputs.iter().enumerate() {
        let f = weights.linear(
            t,
            "f_b_proj.weight",
            &weights.linear(t, "f_a_proj.weight", x)?,
        )?;
        let beta = weights
            .linear(t, "b_proj.weight", x)?
            .into_iter()
            .map(sigmoid)
            .collect::<Result<Vec<_>>>()?;
        let gate = weights.linear(
            t,
            "g_b_proj.weight",
            &weights.linear(t, "g_a_proj.weight", x)?,
        )?;
        weights.floats(t, "beta", &beta)?;
        let mut heads = Vec::with_capacity(heads_count * c);
        for b in 0..heads_count {
            let range = b * c..(b + 1) * c;
            let mut q = query[t][range.clone()].to_vec();
            let mut k = key[t][range.clone()].to_vec();
            let v = &value[t][range.clone()];
            unit(&mut q)?;
            for q in &mut q {
                *q = checked(*q * q_scale, "KDA query scale")?;
            }
            unit(&mut k)?;
            weights.head(t, b, "query", &q)?;
            weights.head(t, b, "key", &k)?;
            weights.head(t, b, "value", v)?;
            let state = &mut state[b * c * c..(b + 1) * c * c];
            weights.head(t, b, "previous_state", state)?;
            let mut forget = Vec::new();
            let mut decays = Vec::new();
            // Compute all of D0 before reading memory for the old-state read.
            for i in 0..c {
                let f = checked(f[b * c + i] + bias[b * c + i], "forget gate bias")?;
                let g = -5.0 * sigmoid(rate[b] * f)?;
                let decay = exp(g)?;
                if weights.observer.is_some() {
                    forget.push(g);
                    decays.push(decay);
                }
                for cell in &mut state[i * c..(i + 1) * c] {
                    *cell = checked(decay * *cell, "KDA decay")?;
                }
            }
            weights.head(t, b, "forget_gate", &forget)?;
            weights.head(t, b, "decays", &decays)?;
            weights.head(t, b, "decayed_state", state)?;
            let mut memory_values = Vec::new();
            let mut delta = Vec::with_capacity(c);
            for j in 0..c {
                let memory = checked(sum((0..c).map(|i| k[i] * state[i * c + j])), "KDA memory")?;
                if weights.observer.is_some() {
                    memory_values.push(memory);
                }
                delta.push(checked((v[j] - memory) * beta[b], "KDA delta")?);
            }
            weights.head(t, b, "memory", &memory_values)?;
            weights.head(t, b, "delta", &delta)?;
            for i in 0..c {
                for j in 0..c {
                    let cell = &mut state[i * c + j];
                    *cell = checked(*cell + k[i] * delta[j], "KDA update")?;
                }
            }
            weights.head(t, b, "state", state)?;
            let read = (0..c)
                .map(|j| checked(sum((0..c).map(|i| q[i] * state[i * c + j])), "KDA read"))
                .collect::<Result<Vec<_>>>()?;
            weights.head(t, b, "read", &read)?;
            let normalized = rms(&read, gain, config.c)?;
            weights.head(t, b, "normalized_read", &normalized)?;
            let mut output_gates = Vec::new();
            for (read, &gate) in normalized.iter().zip(&gate[range.clone()]) {
                let gate = sigmoid(gate)?;
                if weights.observer.is_some() {
                    output_gates.push(gate);
                }
                heads.push(checked(read * gate, "KDA output gate")?);
            }
            weights.head(t, b, "output_gate", &output_gates)?;
            weights.head(t, b, "head_output", &heads[range])?;
        }
        weights.floats(t, "heads", &heads)?;
        output.push(weights.linear(t, "o_proj.weight", &heads)?);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Weights;

    #[test]
    fn causal_convolution_and_recurrent_new_state_read() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        for name in ["q", "k", "v"] {
            weights
                .tensor_mut(&format!("layers.0.self_attn.{name}_proj.weight"))
                .unwrap()[0] = 1.0;
            let conv = weights
                .tensor_mut(&format!("layers.0.self_attn.{name}_conv1d.weight"))
                .unwrap();
            conv[2] = 0.5;
            conv[3] = 1.0;
        }
        weights
            .tensor_mut("layers.0.self_attn.o_norm.weight")
            .unwrap()
            .fill(1.0);
        weights
            .tensor_mut("layers.0.self_attn.o_proj.weight")
            .unwrap()[0] = 1.0;
        let mut inputs = vec![vec![0.0; 16]; 2];
        inputs[0][0] = 1.0;
        inputs[1][0] = 2.0;
        let output = attention(
            weights.config(),
            &weights.config().layers[0],
            &Scope::new(&weights, "layers.0.self_attn".into()),
            &inputs,
        )
        .unwrap();
        let mut state = 0.0;
        // Independently rounded Decimal sigmoid(1), sigmoid(2.5) and
        // exp(-2.5), from reference/rounding_oracle.py.
        for (t, (z, sigmoid_bits)) in [(1.0f32, 0x3f3b_26a8), (2.5, 0x3f6c_948f)]
            .into_iter()
            .enumerate()
        {
            let v = z * f32::from_bits(sigmoid_bits);
            let k = v / (v * v + 1e-6).sqrt();
            let q = k * (1.0 / 8.0f64.sqrt()) as f32;
            let decayed = f32::from_bits(0x3da8_1c2e) * state;
            let delta = (v - k * decayed) * 0.5;
            state = decayed + k * delta;
            let read = q * state;
            let norm = (1.0 / f64::from(read * read / 8.0 + 1e-5).sqrt()) as f32;
            assert_eq!(output[t][0], (read * norm) * 0.5);
            assert!(output[t][1..].iter().all(|&x| x == 0.0));
        }
    }
}
