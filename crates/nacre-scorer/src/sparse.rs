//! Indexer pool compression, stable selection and attention reductions.
use crate::arithmetic::activations;
use crate::nonlinear::{dot_scaled, inverse_root, softmax};
use crate::{A, Error, Result, SaturationCounter, T, buffer, rn};

pub const POOL_SIZE: usize = 4;
pub const MAX_POOLS: usize = T / POOL_SIZE;
pub const SELECTED_POOLS: usize = 512;
pub const MAX_ATTENDED: usize = POOL_SIZE * SELECTED_POOLS + POOL_SIZE - 1;

fn valid_channels(channels: usize) -> bool {
    channels == 8 || ((64..=crate::MAX_AXIS).contains(&channels) && channels.is_multiple_of(64))
}

/// Inputs are four rows in offset order. APE is a flattened [4,I] tensor.
pub fn compress_pool(
    keys: &[Vec<i32>],
    gates: &[Vec<i32>],
    ape: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    if keys.len() != POOL_SIZE || gates.len() != POOL_SIZE {
        return Err(Error::Shape("pool rows"));
    }
    let i = keys[0].len();
    if !valid_channels(i)
        || ape.len() as u128 != POOL_SIZE as u128 * i as u128
        || keys.iter().chain(gates).any(|row| row.len() != i)
    {
        return Err(Error::Shape("pool channels"));
    }
    activations(ape, crate::nonlinear::MAX_NORM)?;
    for row in keys.iter().chain(gates) {
        activations(row, crate::MAX_AXIS)?;
    }
    let mut pooled = buffer(i)?;
    for channel in 0..i {
        let mut logits = [0; POOL_SIZE];
        let mut values = [0; POOL_SIZE];
        for b in 0..POOL_SIZE {
            logits[b] =
                saturation.sat(i128::from(gates[b][channel]) + i128::from(ape[b * i + channel]))?;
            values[b] = keys[b][channel];
        }
        pooled.push(softmax(&logits)?.weighted_mean(&values, saturation)?);
    }
    Ok(pooled)
}

/// Decode the two index-head weights of the fixed-width tiny profile.
pub fn index_weights(projected: &[i32], saturation: &mut SaturationCounter) -> Result<Vec<i32>> {
    if projected.len() != 2 {
        return Err(Error::Shape("initial index head count required"));
    }
    index_weights_scaled(projected, 2, saturation)
}

pub fn index_weights_scaled(
    projected: &[i32],
    scale_index: usize,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    activations(projected, crate::MAX_AXIS)?;
    let inv = inverse_root(scale_index)?;
    projected.iter().map(|&w| saturation.gate(w, inv)).collect()
}

/// A single pool score for fixed-width tiny, given already scaled index-head weights.
pub fn pool_score(
    query: &[i32],
    pooled: &[i32],
    weights: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<i32> {
    if pooled.len() != 8 || weights.len() != 2 {
        return Err(Error::Shape("initial index channels required"));
    }
    pool_score_scaled(query, pooled, weights, 8, saturation)
}

pub fn pool_score_scaled(
    query: &[i32],
    pooled: &[i32],
    weights: &[i32],
    scale_index: usize,
    saturation: &mut SaturationCounter,
) -> Result<i32> {
    let i = pooled.len();
    if !valid_channels(i)
        || !(2..=crate::MAX_AXIS).contains(&weights.len())
        || query.len() as u128 != i as u128 * weights.len() as u128
    {
        return Err(Error::Shape("pool score dimensions"));
    }
    activations(weights, crate::MAX_AXIS)?;
    let mut sum = 0i128;
    for (q, &w) in query.chunks_exact(i).zip(weights) {
        let similarity = dot_scaled(q, pooled, scale_index, saturation)?.max(0);
        sum += i128::from(w) * i128::from(similarity);
    }
    saturation.sat(rn(sum, A as u128)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Best-first rank, with ascending pool ID on ties.
    pub pools: Vec<usize>,
    /// Original positions, in ascending order, including every tail position.
    pub positions: Vec<usize>,
}

/// `visible` is the prefix length, scores cover exactly its complete pools.
pub fn select_pools(scores: &[i32], visible: usize) -> Result<Selection> {
    if !(1..=T).contains(&visible) || scores.len() != visible / POOL_SIZE {
        return Err(Error::Shape("visible pools"));
    }
    if !scores.is_empty() {
        activations(scores, MAX_POOLS)?;
    }
    let mut pools = buffer(scores.len())?;
    pools.extend(0..scores.len());
    pools.sort_unstable_by(|&a, &b| scores[b].cmp(&scores[a]).then_with(|| a.cmp(&b)));
    pools.truncate(SELECTED_POOLS);
    let mut ordered = pools.clone();
    ordered.sort_unstable();
    let mut positions = buffer(ordered.len() * POOL_SIZE + visible % POOL_SIZE)?;
    for pool in ordered {
        positions.extend(pool * POOL_SIZE..(pool + 1) * POOL_SIZE);
    }
    positions.extend(scores.len() * POOL_SIZE..visible);
    Ok(Selection { pools, positions })
}

/// Attend a fixed-width tiny head over original keys and values in the selected rows.
/// `kv` stores all heads interleaved as [head, key then value] within each row.
pub fn attend_head(
    query: &[i32],
    kv: &[Vec<i32>],
    positions: &[usize],
    head: usize,
    value_width: usize,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    if query.len() != 8 || value_width != 8 {
        return Err(Error::Shape("initial attention key channels required"));
    }
    attend_head_scaled(query, kv, positions, head, value_width, 8, saturation)
}

pub fn attend_head_scaled(
    query: &[i32],
    kv: &[Vec<i32>],
    positions: &[usize],
    head: usize,
    value_width: usize,
    scale_index: usize,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let u = query.len();
    if !valid_channels(u)
        || !valid_channels(value_width)
        || positions.is_empty()
        || positions.len() > MAX_ATTENDED
        || kv.len() > T
        || positions.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(Error::Shape("attention head dimensions or selection"));
    }
    let stride = u
        .checked_add(value_width)
        .ok_or(Error::Overflow("attention stride"))?;
    let offset = head
        .checked_mul(stride)
        .ok_or(Error::Overflow("attention offset"))?;
    let end = offset
        .checked_add(stride)
        .ok_or(Error::Overflow("attention row end"))?;
    let row_width = kv
        .get(positions[0])
        .ok_or(Error::Shape("attention position"))?
        .len();
    if row_width < end
        || row_width > crate::MAX_AXIS
        || !row_width.is_multiple_of(stride)
        || positions
            .iter()
            .any(|&pos| kv.get(pos).is_none_or(|row| row.len() != row_width))
    {
        return Err(Error::Shape("attention cache rows"));
    }
    let mut logits = buffer(positions.len())?;
    for &pos in positions {
        let row = kv.get(pos).ok_or(Error::Shape("attention position"))?;
        let key = row
            .get(offset..offset + u)
            .ok_or(Error::Shape("attention key"))?;
        let value = row
            .get(offset + u..end)
            .ok_or(Error::Shape("attention value"))?;
        activations(value, crate::MAX_AXIS)?;
        logits.push(dot_scaled(query, key, scale_index, saturation)?);
    }
    let mass = softmax(&logits)?;
    let mut output = buffer(value_width)?;
    let mut values = buffer(positions.len())?;
    for (j, _) in kv[positions[0]][offset + u..end].iter().enumerate() {
        values.clear();
        values.extend(positions.iter().map(|&pos| kv[pos][offset + u + j]));
        output.push(mass.weighted_mean(&values, saturation)?);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grown_sparse_dimensions_require_initial_scales() {
        let mut saturation = SaturationCounter::default();
        let projected = [A; 8];
        assert!(index_weights(&projected, &mut saturation).is_err());
        assert_eq!(
            index_weights_scaled(&projected, 4, &mut saturation).unwrap(),
            vec![32_768; 8]
        );
        let pooled = vec![A; 128];
        let query = vec![A; 128 * 8];
        assert!(pool_score(&query, &pooled, &projected, &mut saturation).is_err());
        assert!(pool_score_scaled(&query, &pooled, &projected, 64, &mut saturation).is_ok());
        let kv = vec![vec![A; 256]];
        assert!(attend_head(&pooled, &kv, &[0], 0, 128, &mut saturation).is_err());
        assert_eq!(
            attend_head_scaled(&pooled, &kv, &[0], 0, 128, 128, &mut saturation).unwrap(),
            pooled
        );
    }

    #[test]
    fn complete_pool_ties_and_tail() {
        assert_eq!(
            select_pools(&[0; 512], 2051).unwrap().positions,
            (0..2051).collect::<Vec<_>>()
        );
        assert_eq!(
            select_pools(&[0; 513], 2052).unwrap().positions,
            (0..2048).collect::<Vec<_>>()
        );
        assert_eq!(
            select_pools(&[0; 530], 2123).unwrap().positions,
            (0..2048).chain(2120..2123).collect::<Vec<_>>()
        );
        assert_eq!(select_pools(&[], 3).unwrap().positions, [0, 1, 2]);
        let selection = select_pools(&[0, 2, 1], 13).unwrap();
        assert_eq!(selection.pools, [1, 2, 0]);
        assert_eq!(selection.positions, (0..13).collect::<Vec<_>>());
    }

    #[test]
    fn compression_and_attention_use_exact_masses() {
        let mut saturation = SaturationCounter::default();
        let keys = vec![vec![0; 8], vec![1; 8], vec![2; 8], vec![7; 8]];
        let gates = vec![vec![0; 8]; 4];
        assert_eq!(
            compress_pool(&keys, &gates, &[0; 32], &mut saturation).unwrap(),
            [2; 8]
        );
        let cache: Vec<_> = keys
            .iter()
            .map(|row| [vec![0; 8], row.clone()].concat())
            .collect();
        assert_eq!(
            attend_head(&[0; 8], &cache, &[0, 1, 2, 3], 0, 8, &mut saturation).unwrap(),
            [2; 8]
        );
        let weights = index_weights(&[A, -A], &mut saturation).unwrap();
        let mut query = vec![0; 16];
        query[0] = A;
        let mut key = [0; 8];
        key[0] = A;
        assert_eq!(
            pool_score(&query, &key, &weights, &mut saturation).unwrap(),
            A / 4
        );
        assert!(attend_head(&[0; 8], &cache, &[4], 0, 8, &mut saturation).is_err());
    }
}
