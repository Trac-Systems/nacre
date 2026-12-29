use super::*;
use nacre_rules::capacity::{
    DeliveryEdit, DeliveryFootprint, DeliveryMask, DeliveryValues, effective_coefficient,
    useful_delivery_footprints,
};
use nacre_rules::outcome::Schedule;
use nacre_scorer::rn;
use nacre_scorer::weights::{GroupBlock, QuantizedWeights, decode_weight};
use nacre_store::{CHUNK_ELEMENTS, Geometry, Region, TILE_SIDE};

/// Byte operands for D before the per-operation minimum. Ordinals are
/// one-based in comparison order and in ordinary destination order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationDelivery {
    pub comparison: u64,
    pub operation: usize,
    pub effective_bytes: u128,
    pub encoded_bytes: u128,
}

#[cfg(test)]
type TestObservation = fn(u64) -> Delivery;

#[cfg(test)]
thread_local! {
    static OBSERVATIONS: std::cell::Cell<Option<TestObservation>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn test_observations(observe: TestObservation) -> impl Drop {
    struct Restore(Option<TestObservation>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVATIONS.set(self.0);
        }
    }
    Restore(OBSERVATIONS.replace(Some(observe)))
}

#[cfg(test)]
pub(super) fn test_observation(height: u64, actual: Delivery) -> Delivery {
    OBSERVATIONS.get().map_or(actual, |observe| observe(height))
}

pub(super) fn observe(
    env: &Environment,
    applied: &regular::Applied,
    qualities: impl ExactSizeIterator<Item = i64>,
    stored_positions: u128,
    schedule: Option<&Schedule>,
    parent_count: u128,
) -> Result<(Delivery, u128, Vec<OperationDelivery>)> {
    require(
        qualities.len() == applied.operations.len()
            && applied.models.len().checked_sub(1) == Some(qualities.len()),
        "delivery comparisons",
    )?;
    let positions = regular_positions(stored_positions, schedule)?;
    let inputs = applied
        .prefix
        .delivery_inputs()
        .map_err(|error| env.edit_error(error))?;
    let mut coefficients = vec![parent_count];
    let mut final_weights = None;
    for model in applied.models.iter().skip(1) {
        let weights = replay_descriptors!(
            "delivery field read",
            scoring::load_weights(&env.store, model, env.recovering)
        )?;
        coefficients.push(coefficient_count(model, &weights)?);
        if model.model_hash() == inputs.manifest().model_hash() {
            final_weights = Some(weights);
        }
    }
    let final_weights = final_weights.ok_or(Failure::Invalid("delivery endpoint"))?;
    let mask = DeliveryMask::for_weights(&final_weights)?;
    let mut destinations = inputs.destinations().iter();
    let mut edits = Vec::with_capacity(applied.operations.len());
    let mut operations = Vec::new();
    for (j, (ops, quality)) in applied.operations.iter().zip(qualities).enumerate() {
        let comparison = j as u64 + 1;
        let mut measured = Vec::new();
        if quality > 0 && !ops.is_empty() {
            let regions = destinations
                .next()
                .ok_or(Failure::Invalid("delivery destinations"))?;
            require(regions.len() == ops.len(), "delivery operation count")?;
            for (&values, region) in ops.iter().zip(regions) {
                measured.push(
                    measure(&inputs, &final_weights, &mask, region, values)
                        .map_err(|error| env.input_error(error))?,
                );
            }
        }
        for (i, &values) in ops.iter().enumerate() {
            let effective_bytes = measured
                .get(i)
                .map_or(Ok(0), DeliveryFootprint::effective_bytes)?;
            operations.push(OperationDelivery {
                comparison,
                operation: i + 1,
                effective_bytes,
                encoded_bytes: values.encoded_bytes()?,
            });
        }
        edits.push(DeliveryEdit {
            quality: i128::from(quality),
            destinations: measured.into_iter().map(Ok),
        });
    }
    require(
        destinations.next().is_none(),
        "unused delivery destinations",
    )?;
    let observation = useful_delivery_footprints(true, positions, &coefficients, edits)?;
    Ok((
        observation,
        *coefficients.last().expect("baseline coefficient count"),
        operations,
    ))
}

pub(in crate::node) fn regular_positions(
    stored_positions: u128,
    schedule: Option<&Schedule>,
) -> Result<u128> {
    stored_positions
        .checked_add(schedule.map_or(0, Schedule::retrieval_positions))
        .ok_or(Failure::Invalid("delivery positions"))
}

pub(super) fn coefficient_count(model: &Manifest, weights: &QuantizedWeights) -> Result<u128> {
    let mask = DeliveryMask::for_weights(weights)?;
    mask.scoring_coefficients_from(|record| {
        for tensor in model.tensors() {
            let name = tensor.name();
            if name == "embed_tokens.weight" {
                continue;
            }
            let geometry = tensor.geometry();
            let stride: usize = geometry.shape()[1..].iter().product();
            for block in weights.blocks(name)? {
                let key = block.key();
                let mut offset = 0;
                while offset < key.elements {
                    let logical = geometry.logical(key.chunk, offset)?;
                    let row = (logical / stride as u128) as usize;
                    let remaining =
                        (stride - (logical % stride as u128) as usize).min(key.elements - offset);
                    let length = if geometry.is_tiled() {
                        remaining.min(TILE_SIDE - offset % TILE_SIDE)
                    } else {
                        remaining
                    };
                    if mask.includes(name, row) {
                        let mut nonzero = 0;
                        for i in offset..offset + length {
                            if coefficient(block, i)? != 0 {
                                nonzero += 1;
                            }
                        }
                        record(name, row, nonzero)?;
                    }
                    offset += length;
                }
            }
        }
        Ok(())
    })
}

fn coefficient(block: &GroupBlock, offset: usize) -> Result<i128> {
    let key = block.key();
    Ok(effective_coefficient(
        &key.tensor,
        &key.shape,
        block.codes()[offset],
        block.scales()[offset / key.group_width],
    )?)
}

fn measure<'a>(
    inputs: &'a nacre_edit::DeliveryInputs<'_>,
    weights: &QuantizedWeights,
    mask: &DeliveryMask<'_>,
    region: &Region,
    values: DeliveryValues,
) -> Result<DeliveryFootprint<'a>> {
    let ordinal =
        usize::try_from(region.tensor_id).map_err(|_| Failure::Invalid("delivery tensor"))?;
    let tensor = inputs
        .manifest()
        .tensors()
        .get(ordinal)
        .ok_or(Failure::Invalid("delivery tensor"))?;
    let name = tensor.name();
    let geometry = tensor.geometry();
    let mut footprint = DeliveryFootprint {
        values,
        productive_words: 0,
        positions: Vec::new(),
    };
    let mut chunks = Vec::new();
    region.visit_chunks(geometry, |chunk| {
        chunks.push(chunk);
        Ok(())
    })?;
    let blocks = weights.blocks(name)?;
    let mut first = None;
    for chunk in chunks {
        let Some(pair) = inputs.changed_field(ordinal, chunk)? else {
            continue;
        };
        let block = blocks
            .get(chunk)
            .filter(|b| b.key().chunk == chunk)
            .ok_or(Failure::Invalid("delivery quantized chunk"))?;
        let mut selected = Vec::new();
        region.visit_chunk_words(geometry, chunk, |range| selected.push(range))?;
        let mut walker = Field {
            geometry,
            block,
            before: &pair.before,
            after: &pair.after,
            group: usize::MAX,
            scale: 0,
        };
        let mut first_in_chunk = None;
        for offset in selected.into_iter().flatten() {
            if walker.productive(mask, offset)? {
                footprint.productive_words += 1;
                first_in_chunk.get_or_insert(offset);
            }
        }
        if let Some(offset) = first_in_chunk {
            // Offsets within each field are visited in logical order.
            let logical = geometry.logical(chunk, offset)?;
            if first.is_none_or(|(index, _)| logical < index) {
                first = Some((logical, footprint.positions.len()));
            }
            footprint.positions.push((name, chunk as u64));
        }
    }
    if let Some((_, position)) = first {
        footprint.positions.swap(0, position);
    }
    Ok(footprint)
}

struct Field<'a> {
    geometry: &'a Geometry,
    block: &'a GroupBlock,
    before: &'a [u8],
    after: &'a [u8],
    group: usize,
    scale: u32,
}

impl Field<'_> {
    fn productive(&mut self, mask: &DeliveryMask<'_>, offset: usize) -> Result<bool> {
        let key = self.block.key();
        let stride: usize = self.geometry.shape()[1..].iter().product();
        let logical = if self.geometry.is_tiled() {
            self.geometry.logical(key.chunk, offset)?
        } else {
            key.chunk as u128 * CHUNK_ELEMENTS as u128 + offset as u128
        };
        let row = (logical / stride as u128) as usize;
        if !mask.includes(&key.tensor, row) {
            return Ok(false);
        }
        let word = |bytes: &[u8], i: usize| {
            decode_weight(u32::from_le_bytes(
                bytes[4 * i..4 * i + 4]
                    .try_into()
                    .expect("checked field word"),
            ))
        };
        let before = word(self.before, offset)?;
        if before == word(self.after, offset)? {
            return Ok(false);
        }
        let width = key.group_width;
        let group = offset / width;
        if group != self.group {
            // Quantize the mapped parent's complete weight group on the
            // final layout, including words outside the write destination.
            let mut scale = 0;
            for i in group * width..(group + 1) * width {
                scale = scale.max(word(self.before, i)?.unsigned_abs());
            }
            self.scale = scale;
            self.group = group;
        }
        let code = if self.scale == 0 {
            0
        } else {
            // The group maximum bounds the rounded code to [-127, 127].
            rn(127 * i128::from(before), u128::from(self.scale))? as i8
        };
        let old = effective_coefficient(&key.tensor, &key.shape, code, self.scale)?;
        Ok(old != coefficient(self.block, offset)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_edit::{
        AdmissionLocks, EditPayload, Kind, Limits, Op, Origin, Prefix, Recipe, TrialContext,
    };
    use nacre_model::{Config, Weights};

    #[test]
    fn multirow_delivery_uses_first_productive_logical_word() {
        let path = std::env::temp_dir().join(format!(
            "nacre-multirow-delivery-{}",
            nacre_crypto::private_sample_word().unwrap(),
        ));
        let store = Store::open(&path).unwrap();
        let config = Config::nacre();
        let one = 1.0f32.to_bits();
        let manifest = Manifest::build(config, |spec, geometry, chunk| {
            let elements = geometry.chunk_elements(chunk)?;
            if chunk == 0
                && matches!(
                    spec.name.as_str(),
                    "embed_tokens.weight" | "lm_head.weight" | "norm.weight"
                )
            {
                let mut field = vec![0; elements * 4];
                field[..4].copy_from_slice(&one.to_le_bytes());
                store.put_field(&field)
            } else {
                nacre_store::zero_hash(elements)
            }
        })
        .unwrap();
        let release = Release {
            network: nacre_codec::Network::from_id(42).unwrap(),
            fork: 1,
            block_id: [3; 32],
            point: Point {
                height: 100,
                model: manifest.model_hash(),
            },
        };
        store.publish(&release, &manifest, |_| Ok(())).unwrap();
        let anchor = store.pin(&release, |_| Ok(())).unwrap();
        let context = TrialContext {
            anchor: release,
            rules: [4; 32],
            start: 101,
            trial: 0,
            first_inclusion: 118,
            last_inclusion: 118,
        };
        let tensor_id = manifest
            .tensors()
            .iter()
            .position(|t| t.name() == "lm_head.weight")
            .unwrap() as u64;
        let region = |ranges: [(u32, u32); 2]| Region {
            tensor_id,
            slot: None,
            axes: ranges.map(|(lo, hi)| nacre_store::Span { lo, hi }).to_vec(),
        };
        let edit = EditPayload {
            kind: Kind::Replace,
            rebase: false,
            operations: vec![
                Op::Replace {
                    dst: region([(2, 4), (255, 257)]),
                    values: vec![0, one, one, 0],
                },
                Op::Replace {
                    dst: region([(4, 5), (0, 1)]),
                    values: vec![one],
                },
            ],
            recipe: Recipe {
                method: "unit-diagonal".into(),
                optimizer: "none".into(),
                probes: vec![],
                data: vec![],
                settings: vec![0; 4],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "t1-test-only".into(),
                },
            },
        };
        let limits = Limits::production();
        let checked = edit
            .declaration(100, &limits)
            .unwrap()
            .check(&anchor, context, &limits)
            .unwrap();
        let winner = AdmissionLocks::new(context, limits)
            .unwrap()
            .admit(checked)
            .unwrap()
            .unwrap();
        let mut prefix =
            Prefix::new(&anchor, context, 118, limits, manifest.stats().parameters).unwrap();
        let payload = edit.encode(&limits).unwrap();
        let decoded = prefix.decode_payload(&payload).unwrap();
        // The payload ID and length come from the Python test_edit_conformance case.
        let payload_id = [
            0x46, 0xd3, 0x47, 0xfb, 0xe4, 0x18, 0x98, 0x36, 0x34, 0x6a, 0xa5, 0x9d, 0x60, 0x15,
            0x80, 0xd8, 0x2c, 0x53, 0x74, 0xe3, 0x81, 0x97, 0x59, 0x46, 0xec, 0x12, 0x04, 0x50,
            0xbe, 0x16, 0x0c, 0x58,
        ];
        let candidate = prefix
            .apply_revealed(&winner, &decoded, payload_id, 155)
            .unwrap();
        for field in candidate.fields().values() {
            store.put_field(field).unwrap();
        }
        prefix.accept(candidate, 1).unwrap();
        let inputs = prefix.delivery_inputs().unwrap();
        let weights = QuantizedWeights::from_store(&store, inputs.manifest()).unwrap();
        let mask = DeliveryMask::for_weights(&weights).unwrap();
        let destinations = inputs.destinations()[0]
            .iter()
            .zip([4, 1])
            .map(|(region, values)| {
                Ok(measure(
                    &inputs,
                    &weights,
                    &mask,
                    region,
                    DeliveryValues::Replace { values },
                )
                .unwrap())
            });
        let observed = useful_delivery_footprints(
            true,
            1,
            &[3, 6],
            [DeliveryEdit {
                quality: 1,
                destinations,
            }],
        )
        .unwrap();
        drop(prefix);
        drop(anchor);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
        // Same coordinates and result as the Python test_edit_conformance oracle.
        assert_eq!(
            (
                observed.bytes,
                observed.positions,
                observed.registrations,
                observed.productive_destinations
            ),
            (12, 2, 1, 2)
        );
    }

    #[test]
    fn weight_snapshot_delivery_for_head_embedding_and_expert() {
        // The same model pair is checked by the Python capacity regression.
        let config = Config::nacre_tiny();
        let mut model = Weights::zero(config.clone()).unwrap();
        for name in [
            "norm.weight",
            "layers.1.post_attention_layernorm.weight",
            "layers.1.mlp.experts.0.gate_proj.weight",
            "layers.1.mlp.experts.0.up_proj.weight",
        ] {
            model.tensor_mut(name).unwrap()[0] = 1.0;
        }
        let cases: [(_, [f32; 4], [f32; 4], &[_]); 3] = [
            (
                "lm_head.weight",
                [2.0, 1.0, 0.0, 1.5],
                [4.0, 1.0 + 1.0 / 256.0, 1.0 / 256.0, 1.5],
                &[0], // Column 1 keeps q × s, and column 3 keeps its decoded value.
            ),
            (
                "embed_tokens.weight",
                [16.0, 0.0, 0.0, 0.0],
                [16.0, 1.0 / 32.0, 1.0, -0.0],
                &[2], // Column 1 quantizes to zero, and signed zero decodes to zero.
            ),
            (
                "layers.1.mlp.experts.0.down_proj.weight",
                [-2.0, 1.0, 0.0, 0.0],
                [-2.0, 0.0, -1.0, 0.0],
                &[1, 2],
            ),
        ];
        for (name, before, _, _) in cases {
            model.tensor_mut(name).unwrap()[..before.len()].copy_from_slice(&before);
        }
        let before = QuantizedWeights::new(&model).unwrap();
        for (name, _, after, _) in cases {
            model.tensor_mut(name).unwrap()[..after.len()].copy_from_slice(&after);
        }
        let after = QuantizedWeights::new(&model).unwrap();
        for weights in [&before, &after] {
            let manifest = Manifest::build(config.clone(), |spec, _, chunk| {
                Ok(weights.blocks(&spec.name).unwrap()[chunk].key().digest)
            })
            .unwrap();
            assert_eq!(coefficient_count(&manifest, weights).unwrap(), 5);
        }

        let mask = DeliveryMask::for_weights(&after).unwrap();
        for (name, before, after_words, expected) in cases {
            let block = &after.blocks(name).unwrap()[0];
            let key = block.key();
            let geometry =
                Geometry::for_manifest(key.format, key.profile, name, &key.shape).unwrap();
            let field = |words: [f32; 4]| {
                let mut bytes = vec![0; key.elements * 4];
                for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                    *dst = word.to_le_bytes();
                }
                bytes
            };
            let mut field = Field {
                geometry: &geometry,
                block,
                before: &field(before),
                after: &field(after_words),
                group: usize::MAX,
                scale: 0,
            };
            let productive: Vec<_> = (0..before.len())
                .filter(|&offset| field.productive(&mask, offset).unwrap())
                .collect();
            assert_eq!(productive, expected, "{name}");
        }
    }
}
