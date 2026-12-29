use crate::config::{POOL_SIZE, SELECTED_POOLS};
use crate::{AttentionShape, Config, LayerConfig, Result};

use super::Scope;
use super::math::{checked, dot, layer_norm, rms, rsqrt, select, softmax, sum};

fn pool(
    keys: &[Vec<f32>],
    gates: &[Vec<f32>],
    ape: &[f32],
    channels: usize,
    t: usize,
    index: &Scope<'_>,
) -> Result<Vec<f32>> {
    let mut pooled = Vec::with_capacity(channels);
    let mut logits = Vec::new();
    let mut probabilities = Vec::new();
    for i in 0..channels {
        let mut probability = [0.0; POOL_SIZE];
        for b in 0..POOL_SIZE {
            probability[b] = checked(gates[b][i] + ape[b * channels + i], "pool logits")?;
        }
        if index.observer.is_some() {
            logits.extend(probability);
        }
        softmax(&mut probability)?;
        if index.observer.is_some() {
            probabilities.extend(probability);
        }
        pooled.push(checked(
            sum((0..POOL_SIZE).map(|b| probability[b] * keys[b][i])),
            "pooled key",
        )?);
    }
    index.floats(t, "pool_logits", &logits)?;
    index.floats(t, "pool_probabilities", &probabilities)?;
    index.floats(t, "pooled_key", &pooled)?;
    Ok(pooled)
}

fn positions(
    i0: usize,
    pools: &[Vec<f32>],
    t: usize,
    q: &[f32],
    weights: &[f32],
    index: Option<&Scope<'_>>,
) -> Result<Vec<usize>> {
    let scale = rsqrt(i0 as f32)?;
    let mut scores = Vec::with_capacity(pools.len());
    let mut similarities = Vec::new();
    for (p, key) in pools.iter().enumerate() {
        let mut score = 0.0f32;
        for (query, &weight) in q.chunks_exact(key.len()).zip(weights) {
            let similarity = checked(dot(query, key) * scale, "indexer similarity")?;
            if index.is_some() {
                similarities.push(similarity);
            }
            score = checked(score + weight * similarity.max(0.0), "indexer score")?;
        }
        scores.push((p, score));
    }
    if let Some(index) = index {
        index.floats(t, "pool_similarities", &similarities)?;
        let ranking: Vec<_> = scores.iter().map(|&(_, score)| score).collect();
        index.floats(t, "pool_scores", &ranking)?;
    }
    let selected = if scores.len() > SELECTED_POOLS {
        select(&mut scores, SELECTED_POOLS)
    } else {
        (0..pools.len()).collect()
    };
    if let Some(index) = index {
        index.indices(t, "selected_pools", &selected)?;
    }
    let mut positions = Vec::with_capacity(selected.len() * POOL_SIZE + POOL_SIZE - 1);
    for p in selected {
        positions.extend(p * POOL_SIZE..(p + 1) * POOL_SIZE);
    }
    positions.extend(pools.len() * POOL_SIZE..=t);
    if let Some(index) = index {
        index.indices(t, "selected_positions", &positions)?;
    }
    Ok(positions)
}

fn attend(
    dimensions: (usize, usize, usize, usize),
    weights: &Scope<'_>,
    t: usize,
    q: &[f32],
    cache: &[Vec<f32>],
    positions: &[usize],
) -> Result<Vec<f32>> {
    let (a, u, w, u0) = dimensions;
    let scale = rsqrt(u0 as f32)?;
    let stride = u + w;
    let mut output = Vec::with_capacity(a * w);
    for a in 0..a {
        let query = &q[a * u..(a + 1) * u];
        let offset = a * stride;
        let mut scores = positions
            .iter()
            .map(|&s| {
                let key = &cache[s][offset..offset + u];
                checked(dot(query, key) * scale, "attention score")
            })
            .collect::<Result<Vec<_>>>()?;
        weights.head(t, a, "attention_scores", &scores)?;
        softmax(&mut scores)?;
        weights.head(t, a, "attention_probabilities", &scores)?;
        for j in 0..w {
            let channel = offset + u + j;
            let value = sum(positions
                .iter()
                .zip(&scores)
                .map(|(&s, &alpha)| alpha * cache[s][channel]));
            output.push(checked(value, "attention value sum")?);
        }
        weights.head(t, a, "head_output", &output[a * w..(a + 1) * w])?;
    }
    Ok(output)
}

pub(super) fn attention(
    config: &Config,
    layer: &LayerConfig,
    weights: &Scope<'_>,
    inputs: &[Vec<f32>],
) -> Result<Vec<Vec<f32>>> {
    let AttentionShape::Sparse {
        a: heads, u, w, i, ..
    } = layer.shape
    else {
        unreachable!("sparse layer");
    };
    let group = if config.manifest_format() == 2 {
        64
    } else {
        config.i
    };
    let index = weights.sub("indexer");
    let rank_gain = weights.get("q_a_layernorm.weight");
    let latent_gain = weights.get("kv_a_layernorm.weight");
    let index_gain = index.get("k_norm.weight");
    let index_bias = index.get("k_norm.bias");
    let ape = index.get("index_kpool_compress_ape");
    let index_weight_scale = rsqrt(config.j as f32)?;
    let mut cache = Vec::with_capacity(inputs.len());
    let mut pools = Vec::with_capacity(inputs.len() / POOL_SIZE);
    let mut pending_keys = Vec::with_capacity(POOL_SIZE);
    let mut pending_gates = Vec::with_capacity(POOL_SIZE);
    let mut output = Vec::with_capacity(inputs.len());
    for (t, x) in inputs.iter().enumerate() {
        let a = rms(
            &weights.linear(t, "q_a_proj.weight", x)?,
            rank_gain,
            config.q,
        )?;
        let z = rms(
            &weights.linear(t, "kv_a_proj_with_mqa.weight", x)?,
            latent_gain,
            config.k,
        )?;
        weights.floats(t, "query_latent", &a)?;
        weights.floats(t, "kv_latent", &z)?;
        let q = weights.linear(t, "q_b_proj.weight", &a)?;
        cache.push(weights.linear(t, "kv_b_proj.weight", &z)?);
        let index_q = index.linear(t, "wq_b.weight", &a)?;
        let projected = index.linear(t, "wk.weight", x)?;
        let mut key = Vec::with_capacity(i);
        for ((x, gain), bias) in projected
            .chunks_exact(group)
            .zip(index_gain.chunks_exact(group))
            .zip(index_bias.chunks_exact(group))
        {
            key.extend(layer_norm(x, gain, bias)?);
        }
        index.floats(t, "key", &key)?;
        let gate = index.linear(t, "index_kpool_compress_gate", x)?;
        pending_keys.push(key);
        pending_gates.push(gate);
        if pending_keys.len() == POOL_SIZE {
            pools.push(pool(&pending_keys, &pending_gates, ape, i, t, &index)?);
            pending_keys.clear();
            pending_gates.clear();
        }
        let mut index_weights = index.linear(t, "weights_proj.weight", x)?;
        for weight in &mut index_weights {
            *weight = checked(*weight * index_weight_scale, "indexer head weight")?;
        }
        index.floats(t, "head_weights", &index_weights)?;
        let selected = positions(
            config.i,
            &pools,
            t,
            &index_q,
            &index_weights,
            index.observer.map(|_| &index),
        )?;
        let heads = attend((heads, u, w, config.u), weights, t, &q, &cache, &selected)?;
        weights.floats(t, "heads", &heads)?;
        output.push(weights.linear(t, "o_proj.weight", &heads)?);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_pool_ties_and_tail() {
        let config = Config::nacre_tiny();
        let pools = vec![vec![0.0; config.i]; 530];
        let q = vec![0.0; config.j * config.i];
        let weights = vec![0.0; config.j];
        let t = 530 * POOL_SIZE + 2;
        let selected = positions(config.i, &pools, t, &q, &weights, None).unwrap();
        assert_eq!(selected, (0..2048).chain(2120..=2122).collect::<Vec<_>>());
        assert_eq!(
            positions(config.i, &[], 2, &q, &weights, None).unwrap(),
            [0, 1, 2]
        );
        assert_eq!(
            positions(config.i, &pools[..1], 3, &q, &weights, None).unwrap(),
            [0, 1, 2, 3]
        );
    }
}
