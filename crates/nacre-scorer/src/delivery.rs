//! Model-side numerators for 06 useful delivery.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use nacre_model::{Config, ExpertSlot, FeedForward};
use nacre_store::{FieldPair, Manifest, Region};

use crate::weights::{
    decode_weight, direct_read, group_code, group_max, group_width, store_error, tensor_rows,
};
use crate::{Error, Result, buffer};

pub(crate) enum Activity<'a> {
    Inactive,
    All,
    Expert(usize, u32),
    Router(&'a [ExpertSlot]),
}

pub(crate) fn activity<'a>(config: &'a Config, name: &str) -> Activity<'a> {
    let Some((index, role)) = name
        .strip_prefix("layers.")
        .and_then(|name| name.split_once('.'))
    else {
        return if matches!(
            name,
            "embed_tokens.weight" | "norm.weight" | "lm_head.weight"
        ) {
            Activity::All
        } else {
            Activity::Inactive
        };
    };
    let Some(index) = index.parse::<usize>().ok() else {
        return Activity::Inactive;
    };
    let Some(layer) = config.layers.get(index).filter(|layer| !layer.bypass) else {
        return Activity::Inactive;
    };
    if let FeedForward::Moe { slots, .. } = &layer.feed_forward {
        if matches!(role, "mlp.gate.weight" | "mlp.gate.e_score_correction_bias") {
            return Activity::Router(slots);
        }
        if let Some((id, _)) = role
            .strip_prefix("mlp.experts.")
            .and_then(|name| name.split_once('.'))
        {
            if let Some(id) = id.parse().ok().filter(|id| slot_enabled(slots, *id)) {
                return Activity::Expert(index, id);
            }
            return Activity::Inactive;
        }
    }
    Activity::All
}

fn slot_enabled(slots: &[ExpertSlot], id: u32) -> bool {
    slots
        .binary_search_by_key(&id, |slot| slot.id)
        .is_ok_and(|row| slots[row].enabled)
}

/// Count each used baseline or intermediate prefix once. The caller supplies
/// loss and graded forward lengths for the common draw and the quality sign
/// of each successive comparison. Collect the nonzero counts while streaming
/// scoring snapshots, without retaining them all for this observation.
pub fn score_numerator(
    forward_positions: u128,
    endpoint_counts: &[u128],
    positive_quality: &[bool],
) -> Result<u128> {
    if endpoint_counts.len().saturating_sub(1) != positive_quality.len() {
        return Err(Error::Shape("delivery endpoints"));
    }
    endpoint_counts
        .iter()
        .enumerate()
        .try_fold(0u128, |sum, (i, &coefficients)| {
            if (i > 0 && positive_quality[i - 1]) || positive_quality.get(i) == Some(&true) {
                let work = coefficients
                    .checked_mul(forward_positions)
                    .ok_or(Error::Overflow("delivery scoring numerator"))?;
                sum.checked_add(work)
                    .ok_or(Error::Overflow("delivery scoring numerator"))
            } else {
                Ok(sum)
            }
        })
}

/// Final logical tensor and 02 local field index, independent of ordinals.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChunkAddress {
    pub tensor: String,
    pub chunk: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DataDelivery {
    pub changed_words: u128,
    pub positions: BTreeSet<ChunkAddress>,
    pub contributing_registrations: usize,
    /// Distinct field addresses of the first effective word in each
    /// productive destination's logical traversal.
    pub productive_destinations: usize,
}

impl DataDelivery {
    pub fn changed_bytes(&self) -> u128 {
        // Bounded by total represented cells in a checked manifest.
        self.changed_words * 4
    }
}

/// Local diagnostics. Byte peaks are scoped to this observation and exclude
/// the supplied snapshots and allocator overhead.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeliveryMeasurement {
    pub indexing: Duration,
    pub field_input: Duration,
    pub effective_coefficients: Duration,
    pub position_accounting: Duration,
    pub field_bytes_compared: u128,
    pub peak_field_pair_bytes: usize,
    pub peak_word_index_bytes: usize,
    pub indexed_fields: usize,
    pub indexed_destinations: usize,
}

struct Destination<'a> {
    registration: usize,
    ordinal: usize,
    region: &'a Region,
    first: Option<(u128, usize)>,
}

/// Compare selected ordinary destinations against the parent embedded on the
/// final layout. Entries must be checked positive-quality registrations in
/// accepted order, with their disjoint destinations in 04 operation order.
/// The provider returns a complete old/new field pair, or None for equal
/// digests. Both quantizers see the entire group, including unwritten words.
pub fn observe_data(
    manifest: &Manifest,
    entries: &[Vec<Region>],
    mut changed_field: impl FnMut(usize, usize) -> nacre_store::Result<Option<FieldPair>>,
) -> Result<(DataDelivery, DeliveryMeasurement)> {
    let invalid = |e| store_error(e, Error::Shape("delivery field or region"));
    let started = Instant::now();
    let mut fields = BTreeMap::<(usize, usize), Vec<usize>>::new();
    let mut destinations = Vec::new();
    for (registration, regions) in entries.iter().enumerate() {
        for region in regions {
            let ordinal =
                usize::try_from(region.tensor_id).map_err(|_| Error::Shape("delivery tensor"))?;
            let tensor = manifest
                .tensors()
                .get(ordinal)
                .ok_or(Error::Shape("delivery tensor"))?;
            region.resolve(manifest).map_err(invalid)?;
            let enabled = match activity(manifest.config(), tensor.name()) {
                Activity::Inactive => false,
                Activity::Router(slots) => region.slot.is_some_and(|id| slot_enabled(slots, id)),
                Activity::Expert(..) | Activity::All => true,
            };
            if enabled {
                let index = destinations.len();
                region
                    .visit_chunks(tensor.geometry(), |chunk| {
                        fields.entry((ordinal, chunk)).or_default().push(index);
                        Ok(())
                    })
                    .map_err(invalid)?;
                destinations.push(Destination {
                    registration,
                    ordinal,
                    region,
                    first: None,
                });
            }
        }
    }
    let mut measurements = DeliveryMeasurement {
        indexing: started.elapsed(),
        indexed_fields: fields.len(),
        indexed_destinations: destinations.len(),
        ..Default::default()
    };
    let mut data = DataDelivery::default();
    let mut word_owners = buffer::<usize>(if fields.is_empty() {
        0
    } else {
        nacre_store::CHUNK_ELEMENTS
    })?;
    measurements.peak_word_index_bytes = word_owners.capacity() * size_of::<usize>();
    for ((ordinal, chunk), selected) in fields {
        let started = Instant::now();
        let pair = changed_field(ordinal, chunk).map_err(invalid)?;
        measurements.field_input += started.elapsed();
        let Some(pair) = pair else { continue };
        let started = Instant::now();
        let tensor = &manifest.tensors()[ordinal];
        let geometry = tensor.geometry();
        let length = geometry.chunk_elements(chunk).map_err(invalid)?;
        if pair.before.len() != 4 * length || pair.after.len() != 4 * length {
            return Err(Error::Shape("delivery field length"));
        }
        let pair_bytes = pair.before.len() + pair.after.len();
        measurements.field_bytes_compared += pair_bytes as u128;
        measurements.peak_field_pair_bytes = measurements.peak_field_pair_bytes.max(pair_bytes);
        let (_, columns, scalar) = tensor_rows(tensor.name(), tensor.shape())?;
        let width = group_width(tensor.name(), columns, scalar);
        let direct = scalar || tensor.name() == "embed_tokens.weight";
        if !length.is_multiple_of(width) {
            return Err(Error::Shape("delivery group alignment"));
        }
        word_owners.clear();
        word_owners.resize(length, usize::MAX);
        for index in selected {
            let mut overlapping = false;
            destinations[index]
                .region
                .visit_chunk_words(geometry, chunk, |range| {
                    let owners = &mut word_owners[range];
                    overlapping |= owners.iter().any(|&owner| owner != usize::MAX);
                    owners.fill(index);
                })
                .map_err(invalid)?;
            if overlapping {
                return Err(Error::InvalidInput("overlapping delivery destinations"));
            }
        }
        let before = pair.before.as_chunks::<4>().0;
        let after = pair.after.as_chunks::<4>().0;
        let mut changed = 0u128;
        let mut old = [0; 64];
        let mut new = [0; 64];
        for start in (0..length).step_by(width) {
            let range = start..start + width;
            if !range
                .clone()
                .any(|i| word_owners[i] != usize::MAX && before[i] != after[i])
            {
                continue;
            }
            for i in 0..width {
                old[i] = decode_weight(u32::from_le_bytes(before[start + i]))?;
                new[i] = decode_weight(u32::from_le_bytes(after[start + i]))?;
            }
            let old_scale = group_max(&old[..width]);
            let new_scale = group_max(&new[..width]);
            for i in 0..width {
                let index = word_owners[start + i];
                if index == usize::MAX || old[i] == new[i] {
                    continue;
                }
                if effective(old[i], old_scale, direct)? != effective(new[i], new_scale, direct)? {
                    changed += 1;
                    let logical = geometry.logical(chunk, start + i).map_err(invalid)?;
                    let first = &mut destinations[index].first;
                    if first.is_none_or(|(current, _)| logical < current) {
                        *first = Some((logical, chunk));
                    }
                }
            }
        }
        measurements.effective_coefficients += started.elapsed();
        let started = Instant::now();
        if changed != 0 {
            data.changed_words += changed;
            data.positions.insert(ChunkAddress {
                tensor: tensor.name().to_owned(),
                chunk,
            });
        }
        measurements.position_accounting += started.elapsed();
    }
    let started = Instant::now();
    let mut registrations = BTreeSet::new();
    let mut first_positions = BTreeSet::new();
    for destination in destinations {
        if let Some((_, chunk)) = destination.first {
            registrations.insert(destination.registration);
            first_positions.insert((destination.ordinal, chunk));
        }
    }
    data.contributing_registrations = registrations.len();
    data.productive_destinations = first_positions.len();
    measurements.position_accounting += started.elapsed();
    Ok((data, measurements))
}

fn effective(value: i32, scale: u32, direct: bool) -> Result<i64> {
    let code = group_code(value, scale);
    if direct {
        Ok(i64::from(direct_read(code, scale)?))
    } else {
        Ok(i64::from(code) * i64::from(scale))
    }
}
