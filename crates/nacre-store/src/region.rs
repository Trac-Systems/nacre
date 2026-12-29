use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::ops::Range;

use nacre_model::{Config, FeedForward, LayerConfig, Weights};

use crate::wire::{Input, count};
use crate::{Error, Geometry, Layout, Manifest, Result, StructuralChange, Tensor, add, host, mul};

pub const CHANGED_CHUNKS: u128 = 32_768;
pub const BYTES_PER_CHANGED_POSITION: u128 = 2 * 4 * crate::CHUNK_ELEMENTS as u128;
pub const CHARGED_CHUNK_BYTES: u128 = CHANGED_CHUNKS * BYTES_PER_CHANGED_POSITION;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    pub lo: u32,
    pub hi: u32,
}

/// Embedded manifest-relative declaration. Resolve after the structural step.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Region {
    pub tensor_id: u64,
    pub slot: Option<u32>,
    pub axes: Vec<Span>,
}

/// Logical binding, including the actual allocated row for routed owners.
/// Compare bindings after replaying the structural step on the accepted prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub name: String,
    pub shape: Vec<usize>,
    pub slot: Option<u32>,
    pub slot_row: Option<usize>,
    pub axes: Vec<Span>,
}

impl Binding {
    /// Re-resolve by logical owner in the actual prefix layout. A shifted
    /// ordinal alone is harmless; a changed shape, slot association or row
    /// changes the binding and invalidates the reservation.
    pub fn rebind(&self, layout: &impl Layout) -> Result<Region> {
        let ordinal = layout
            .geometries()
            .position(|(name, _)| name == self.name)
            .ok_or(Error::Invalid("removed region owner"))?;
        self.rebind_at(layout, ordinal)
    }

    pub fn rebind_at(&self, layout: &impl Layout, ordinal: usize) -> Result<Region> {
        let region = Region {
            tensor_id: u64::try_from(ordinal).map_err(|_| Error::Limit("tensor ordinal"))?,
            slot: self.slot,
            axes: self.axes.clone(),
        };
        if region.resolve(layout)? != *self {
            return Err(Error::Invalid("changed region binding"));
        }
        Ok(region)
    }

    pub fn conflicts(&self, other: &Self) -> bool {
        self.name == other.name
            && self.slot == other.slot
            && self.axes.len() == other.axes.len()
            && self
                .axes
                .iter()
                .zip(&other.axes)
                .all(|(a, b)| a.lo < b.hi && b.lo < a.hi)
    }

    /// Intersect this old write, embedded by 01, with an explicit destination
    /// in a neutral successor. Router rows follow slots and packed segments
    /// preserve their own coordinates, including the key/value boundary.
    pub fn mapped_conflicts(&self, dest: &Self, before: &Config, after: &Config) -> bool {
        if self.name != dest.name || self.slot != dest.slot || self.axes.len() != dest.axes.len() {
            return false;
        }
        let packed = before
            .packed_axis(&self.name)
            .zip(after.packed_axis(&self.name));
        self.axes
            .iter()
            .zip(&dest.axes)
            .enumerate()
            .all(|(axis, (&old, &new))| {
                if axis == 0 && router_prefix(&self.name).is_some() {
                    return true; // One complete stable slot row was resolved on each side.
                }
                if let Some((a, b)) = packed.filter(|(a, _)| usize::from(a.dimension) == axis) {
                    let old_stride = a.first_width + a.second_width;
                    let new_stride = b.first_width + b.second_width;
                    let start = (old.lo as usize / old_stride).max(new.lo as usize / new_stride);
                    let end = ((old.hi as usize - 1) / old_stride)
                        .min((new.hi as usize - 1) / new_stride);
                    return (start..=end).any(|segment| {
                        let old_start = segment * old_stride;
                        let new_start = segment * new_stride;
                        [
                            (0, 0, a.first_width),
                            (a.first_width, b.first_width, a.second_width),
                        ]
                        .into_iter()
                        .any(|(old_part, new_part, width)| {
                            let lo = (old.lo as usize).max(old_start + old_part);
                            let hi = (old.hi as usize).min(old_start + old_part + width);
                            lo < hi
                                && lo - old_start - old_part + new_start + new_part
                                    < new.hi as usize
                                && hi - old_start - old_part + new_start + new_part
                                    > new.lo as usize
                        })
                    });
                }
                old.lo < new.hi && new.lo < old.hi
            })
    }
}

/// Coalesced byte intervals within each distinct local chunk.
pub type Footprint = BTreeMap<usize, Vec<Range<usize>>>;

fn owner_layer<'a>(config: &'a Config, prefix: &str) -> Result<&'a LayerConfig> {
    if prefix == "mtp" {
        return Ok(&config.mtp);
    }
    let index = prefix
        .strip_prefix("layers.")
        .and_then(|i| i.parse::<usize>().ok())
        .ok_or(Error::Invalid("layer owner"))?;
    config
        .layers
        .get(index)
        .ok_or(Error::Invalid("layer owner"))
}
pub(crate) fn slots<'a>(config: &'a Config, prefix: &str) -> Result<&'a [nacre_model::ExpertSlot]> {
    match &owner_layer(config, prefix)?.feed_forward {
        FeedForward::Moe { slots, .. } => Ok(slots),
        _ => Err(Error::Invalid("routed owner")),
    }
}
pub(crate) fn router_prefix(name: &str) -> Option<&str> {
    name.strip_suffix(".mlp.gate.weight")
        .or_else(|| name.strip_suffix(".mlp.gate.e_score_correction_bias"))
}

/// Implicit full-tensor dependencies of a structural step on one side of
/// the transition. A packed router tensor is represented by its allocated
/// rows so an explicit Region can intersect it by stable slot.
pub fn structural_bindings(layout: &impl Layout, change: StructuralChange) -> Result<Vec<Binding>> {
    structural_bindings_batch(layout, &[change])
}

pub fn structural_bindings_batch(
    layout: &impl Layout,
    changes: &[StructuralChange],
) -> Result<Vec<Binding>> {
    let global = changes.iter().any(|change| change.owner().is_none());
    let prefixes = changes
        .iter()
        .filter_map(|change| change.owner())
        .map(|block| match block {
            nacre_model::Block::Main(index) => format!("layers.{index}."),
            nacre_model::Block::Mtp => "mtp.".into(),
        })
        .collect::<BTreeSet<_>>();
    let mut bindings = Vec::new();
    for (ordinal, (name, geometry)) in layout.geometries().enumerate() {
        if !global {
            let prefix = if let Some(rest) = name.strip_prefix("layers.") {
                rest.find('.').map(|end| &name[..end + "layers.".len() + 1])
            } else {
                name.starts_with("mtp.").then_some("mtp.")
            };
            if prefix.is_none_or(|prefix| !prefixes.contains(prefix)) {
                continue;
            }
        }
        let axes = geometry
            .shape()
            .iter()
            .map(|&dim| {
                Ok(Span {
                    lo: 0,
                    hi: u32::try_from(dim).map_err(|_| Error::Limit("tensor dimension"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let tensor_id = u64::try_from(ordinal).map_err(|_| Error::Limit("tensor ordinal"))?;
        if let Some(prefix) = router_prefix(name) {
            for (row, slot) in slots(layout.config(), prefix)?.iter().enumerate() {
                let mut axes = axes.clone();
                let lo = u32::try_from(row).map_err(|_| Error::Limit("router row"))?;
                axes[0] = Span {
                    lo,
                    hi: u32::try_from(add(row as u128, 1)?)
                        .map_err(|_| Error::Limit("router row"))?,
                };
                let region = Region {
                    tensor_id,
                    slot: Some(slot.id),
                    axes,
                };
                bindings.push(region.resolve(layout)?);
            }
        } else {
            let slot = name
                .split_once(".mlp.experts.")
                .map(|(_, suffix)| {
                    suffix
                        .split('.')
                        .next()
                        .and_then(|id| id.parse::<u32>().ok())
                        .ok_or(Error::Invalid("expert owner"))
                })
                .transpose()?;
            bindings.push(
                Region {
                    tensor_id,
                    slot,
                    axes,
                }
                .resolve(layout)?,
            );
        }
    }
    // Each side has exactly one full binding per logical tensor/slot pair.
    // Sort for binary-search intersection checks during sealed admission.
    bindings.sort_unstable_by(|a, b| (&a.name, a.slot).cmp(&(&b.name, b.slot)));
    Ok(bindings)
}

impl Region {
    pub const MAX_ENCODED_LEN: usize = 38;

    fn validate_syntax(&self) -> Result<()> {
        if !(1..=3).contains(&self.axes.len()) || self.axes.iter().any(|s| s.lo >= s.hi) {
            return Err(Error::Invalid("region axes"));
        }
        Ok(())
    }
    pub fn write(&self, mut out: impl Write) -> Result<()> {
        self.validate_syntax()?;
        out.write_all(&self.tensor_id.to_le_bytes())?;
        match self.slot {
            None => out.write_all(&[0])?,
            Some(id) => {
                out.write_all(&[1])?;
                out.write_all(&id.to_le_bytes())?;
            }
        }
        count(&mut out, self.axes.len())?;
        for span in &self.axes {
            out.write_all(&span.lo.to_le_bytes())?;
            out.write_all(&span.hi.to_le_bytes())?;
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }
    pub fn read(input: impl Read) -> Result<Self> {
        let mut input = Input::new(input, Self::MAX_ENCODED_LEN as u128);
        let region = Self::read_from(&mut input)?;
        input.finish()?;
        Ok(region)
    }
    /// Decode the embedded Region in a larger NBE object, consuming only its fields.
    pub fn decode_from(reader: &mut nacre_codec::Reader<'_>) -> Result<Self> {
        let mut input = Input::new(
            reader.remaining_bytes(),
            reader.remaining().min(Self::MAX_ENCODED_LEN) as u128,
        );
        let region = Self::read_from(&mut input)?;
        reader.take(host(input.used())?)?;
        Ok(region)
    }
    /// Decode the four-byte tensor ordinal used by the earliest archived records.
    pub fn decode_legacy_from(reader: &mut nacre_codec::Reader<'_>) -> Result<Self> {
        let length = reader.remaining().min(34);
        let mut input = Input::new(reader.remaining_bytes(), length as u128);
        let tensor_id = u64::from(input.u32()?);
        let region = Self::read_coordinates(tensor_id, &mut input)?;
        reader.take(host(input.used())?)?;
        Ok(region)
    }

    pub fn read_from(input: &mut Input<impl Read>) -> Result<Self> {
        let tensor_id = input.u64()?;
        Self::read_coordinates(tensor_id, input)
    }

    fn read_coordinates(tensor_id: u64, input: &mut Input<impl Read>) -> Result<Self> {
        let slot = match input.u8()? {
            0 => None,
            1 => Some(input.u32()?),
            tag => return Err(nacre_codec::Error::InvalidOptionTag(tag).into()),
        };
        let n = input.count(3)?;
        let mut axes = Vec::new();
        for _ in 0..n {
            axes.push(Span {
                lo: input.u32()?,
                hi: input.u32()?,
            });
        }
        let region = Self {
            tensor_id,
            slot,
            axes,
        };
        region.validate_syntax()?;
        Ok(region)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes)
    }
    pub fn cells(&self) -> Result<u128> {
        self.validate_syntax()?;
        self.axes
            .iter()
            .try_fold(1, |n, s| mul(n, u128::from(s.hi - s.lo)))
    }
    pub fn resolve(&self, layout: &impl Layout) -> Result<Binding> {
        self.validate_syntax()?;
        let (name, geometry) = layout
            .tensor_geometry(host(u128::from(self.tensor_id))?)
            .ok_or(Error::Invalid("tensor ordinal"))?;
        self.resolve_owner(layout.config(), name, geometry.shape())
    }

    /// Resolve the same canonical ordinal and stable slot against an in-memory
    /// fp32 model without materializing a manifest or hashing its weights.
    pub fn resolve_weights(&self, weights: &Weights) -> Result<Binding> {
        self.validate_syntax()?;
        let tensor = weights
            .table()
            .get(host(u128::from(self.tensor_id))?)
            .ok_or(Error::Invalid("tensor ordinal"))?;
        self.resolve_owner(weights.config(), &tensor.name, &tensor.shape)
    }

    fn resolve_owner(&self, config: &Config, name: &str, shape: &[usize]) -> Result<Binding> {
        self.check_shape(shape)?;
        let mut slot_row = None;
        if let Some((prefix, suffix)) = name.split_once(".mlp.experts.") {
            let id = suffix
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(Error::Invalid("expert owner"))?;
            if self.slot != Some(id) {
                return Err(Error::Invalid("expert slot"));
            }
            slot_row = Some(
                slots(config, prefix)?
                    .binary_search_by_key(&id, |s| s.id)
                    .map_err(|_| Error::Invalid("unallocated expert slot"))?,
            );
        } else if let Some(prefix) = router_prefix(name) {
            let id = self.slot.ok_or(Error::Invalid("router slot"))?;
            let row = slots(config, prefix)?
                .binary_search_by_key(&id, |s| s.id)
                .map_err(|_| Error::Invalid("unallocated router slot"))?;
            if self.axes[0].lo as u128 != row as u128
                || self.axes[0].hi as u128 != add(row as u128, 1)?
            {
                return Err(Error::Invalid("router row"));
            }
            slot_row = Some(row);
        } else if self.slot.is_some() {
            return Err(Error::Invalid("unexpected region slot"));
        }
        Ok(Binding {
            name: name.into(),
            shape: shape.to_vec(),
            slot: self.slot,
            slot_row,
            axes: self.axes.clone(),
        })
    }

    fn check_shape(&self, shape: &[usize]) -> Result<()> {
        if self.axes.len() != shape.len()
            || self
                .axes
                .iter()
                .zip(shape)
                .any(|(s, &dim)| s.lo >= s.hi || s.hi as u128 > dim as u128)
        {
            return Err(Error::Invalid("region shape"));
        }
        Ok(())
    }

    /// Logical-order runs, suitable for Copy and replacement arrays. Visits
    /// each rectangle row and splits only at a physical chunk or tile row.
    pub fn visit_runs(
        &self,
        layout: &impl Layout,
        mut visit: impl FnMut(usize, Range<usize>) -> Result<()>,
    ) -> Result<()> {
        self.resolve(layout)?;
        let (_, geometry) = layout
            .tensor_geometry(host(u128::from(self.tensor_id))?)
            .ok_or(Error::Invalid("tensor ordinal"))?;
        let rank = self.axes.len();
        let last = self.axes[rank - 1];
        let mut coordinate = self
            .axes
            .iter()
            .map(|s| host(u128::from(s.lo)))
            .collect::<Result<Vec<_>>>()?;
        loop {
            let mut index = geometry.logical_index(&coordinate)?;
            let mut remaining = host(u128::from(last.hi - last.lo))?;
            while remaining != 0 {
                let (chunk, offset, length) = geometry.logical_run(index, remaining)?;
                visit(
                    chunk,
                    host(mul(offset as u128, 4)?)?
                        ..host(mul(add(offset as u128, length as u128)?, 4)?)?,
                )?;
                index = add(index, length as u128)?;
                remaining -= length;
            }
            // Increment the prefix in row-major order. Rank one has one prefix.
            let mut axis = rank - 1;
            loop {
                if axis == 0 {
                    return Ok(());
                }
                axis -= 1;
                if add(coordinate[axis] as u128, 1)? < u128::from(self.axes[axis].hi) {
                    coordinate[axis] = host(add(coordinate[axis] as u128, 1)?)?;
                    break;
                }
                coordinate[axis] = host(u128::from(self.axes[axis].lo))?;
            }
        }
    }

    /// Visit each physical chunk once for a region already resolved against
    /// this geometry. Writes still use logical-order runs.
    pub fn visit_chunks(
        &self,
        geometry: &Geometry,
        mut visit: impl FnMut(usize) -> Result<()>,
    ) -> Result<()> {
        self.check_shape(geometry.shape())?;
        if geometry.is_tiled() {
            let tiles = |span: Span| {
                let first = span.lo as usize / crate::TILE_SIDE;
                let last = (span.hi as usize - 1) / crate::TILE_SIDE;
                first..=last
            };
            for row in tiles(self.axes[0]) {
                for column in tiles(self.axes[1]) {
                    let index = geometry
                        .logical_index(&[row * crate::TILE_SIDE, column * crate::TILE_SIDE])?;
                    visit(geometry.locate(index)?.0)?;
                }
            }
            return Ok(());
        }

        let shape = geometry.shape();
        let mut axis = shape.len() - 1;
        let mut stride = 1u128;
        while axis != 0 && self.axes[axis].lo == 0 && self.axes[axis].hi as usize == shape[axis] {
            stride = mul(stride, shape[axis] as u128)?;
            axis -= 1;
        }
        let span = self.axes[axis];
        let count = mul(stride, u128::from(span.hi - span.lo))?;
        let mut coordinates = self
            .axes
            .iter()
            .map(|span| span.lo as usize)
            .collect::<Vec<_>>();
        let mut next_chunk = 0u128;
        loop {
            let start = geometry.logical_index(&coordinates)?;
            let chunk_size = crate::CHUNK_ELEMENTS as u128;
            let first = (start / chunk_size).max(next_chunk);
            next_chunk = add((add(start, count)? - 1) / chunk_size, 1)?;
            for chunk in first..next_chunk {
                visit(host(chunk)?)?;
            }

            let Some(prefix) = (0..axis)
                .rev()
                .find(|&i| coordinates[i] + 1 < self.axes[i].hi as usize)
            else {
                return Ok(());
            };
            coordinates[prefix] += 1;
            for (position, span) in coordinates[prefix + 1..axis]
                .iter_mut()
                .zip(&self.axes[prefix + 1..axis])
            {
                *position = span.lo as usize;
            }
        }
    }

    /// Physical element ranges of a resolved region inside one of its
    /// chunks. A tile is walked by row, and a linear field by logical row.
    pub fn visit_chunk_words(
        &self,
        geometry: &Geometry,
        chunk: usize,
        mut visit: impl FnMut(Range<usize>),
    ) -> Result<()> {
        let length = geometry.chunk_elements(chunk)?;
        let shape = geometry.shape();
        self.check_shape(shape)?;
        let last = shape.len() - 1;
        if self
            .axes
            .iter()
            .zip(shape)
            .all(|(span, &n)| span.lo == 0 && span.hi as usize == n)
        {
            visit(0..length);
            return Ok(());
        }
        let columns = shape[last] as u128;
        let span = self.axes[last];
        let step = if geometry.is_tiled() {
            crate::TILE_SIDE
        } else {
            length
        };
        for offset in (0..length).step_by(step) {
            let start = geometry.logical(chunk, offset)?;
            let mut logical = start;
            let end = start + step as u128;
            while logical < end {
                let column = logical % columns;
                let count = (columns - column).min(end - logical);
                let lo = column.max(u128::from(span.lo));
                let hi = (column + count).min(u128::from(span.hi));
                let mut row = logical / columns;
                let in_prefix = (0..last).rev().all(|axis| {
                    let dim = shape[axis] as u128;
                    let coordinate = row % dim;
                    row /= dim;
                    let span = self.axes[axis];
                    (u128::from(span.lo)..u128::from(span.hi)).contains(&coordinate)
                });
                if lo < hi && in_prefix {
                    let physical = offset as u128 + (logical - start) + (lo - column);
                    visit(host(physical)?..host(physical + hi - lo)?);
                }
                logical += count;
            }
        }
        Ok(())
    }

    pub fn footprint(&self, manifest: &Manifest, limit: u128) -> Result<Footprint> {
        let mut out: Footprint = BTreeMap::new();
        self.visit_runs(manifest, |j, range| {
            if !out.contains_key(&j) && out.len() as u128 >= limit {
                return Err(Error::Limit("region chunk positions"));
            }
            let ranges = out.entry(j).or_default();
            if let Some(last) = ranges.last_mut()
                && last.end >= range.start
            {
                last.end = last.end.max(range.end);
            } else {
                ranges.push(range);
            }
            Ok(())
        })?;
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetLimits {
    pub positions: u128,
    pub bytes: u128,
}
impl Default for BudgetLimits {
    fn default() -> Self {
        Self::from_positions(CHANGED_CHUNKS)
    }
}
impl BudgetLimits {
    pub const fn from_positions(positions: u128) -> Self {
        Self {
            positions,
            bytes: positions.saturating_mul(BYTES_PER_CHANGED_POSITION),
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charge {
    pub destinations: u128,
    pub sources: u128,
    pub config: u128,
    pub bytes: u128,
}
impl Charge {
    pub fn positions(&self) -> Result<u128> {
        add(add(self.destinations, self.sources)?, self.config)
    }
    pub fn check(&self, limits: BudgetLimits) -> Result<()> {
        if self.positions()? > limits.positions || self.bytes > limits.bytes {
            return Err(Error::Limit("changed chunk budget"));
        }
        Ok(())
    }
    /// Sum selected transitions with no cancellation. Leaves the previous
    /// block total intact on failure.
    pub fn accumulate(&mut self, next: Self, limits: BudgetLimits) -> Result<()> {
        let sum = Self {
            destinations: add(self.destinations, next.destinations)?,
            sources: add(self.sources, next.sources)?,
            config: add(self.config, next.config)?,
            bytes: add(self.bytes, next.bytes)?,
        };
        sum.check(limits)?;
        *self = sum;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Destination {
    old: usize,
    new: usize,
    positions: u128,
    explicit: bool,
}

/// Declared footprint, including all structural mapping changes. The
/// realized manifest must have identical bindings and no ordinary changes
/// outside this plan. No digest equality can waive a declared charge.
pub struct ChargePlan {
    destinations: BTreeMap<String, BTreeMap<usize, Destination>>,
    sources: BTreeMap<String, BTreeSet<usize>>,
    charge: Charge,
    old_model: crate::Hash,
    post_config: Config,
}

fn remapped(old: &Config, new: &Config, name: &str, a: &Geometry, b: &Geometry) -> Result<bool> {
    if a != b || old.packed_axis(name) != new.packed_axis(name) {
        return Ok(true);
    }
    if let Some(prefix) = router_prefix(name) {
        return Ok(!slots(old, prefix)?
            .iter()
            .map(|s| s.id)
            .eq(slots(new, prefix)?.iter().map(|s| s.id)));
    }
    Ok(false)
}
fn config_changes(a: &Config, b: &Config) -> Result<u128> {
    let mut n = add(u128::from(a.h != b.h), u128::from(a.mtp != b.mtp))?;
    for i in 0..a.n.max(b.n) {
        n = add(n, u128::from(a.layers.get(i) != b.layers.get(i)))?;
    }
    Ok(n)
}
fn index(manifest: &Manifest) -> BTreeMap<&str, &Tensor> {
    manifest.tensors().iter().map(|t| (t.name(), t)).collect()
}
fn length(tensor: Option<&Geometry>, j: usize) -> Result<usize> {
    match tensor {
        Some(geometry) if j < geometry.chunk_count() => {
            host(mul(geometry.chunk_elements(j)? as u128, 4)?)
        }
        _ => Ok(0),
    }
}

impl ChargePlan {
    /// Preflight a direct 04 edit after checking its declared structural step.
    pub fn preflight_edit(
        old: &Manifest,
        post_structure: &impl Layout,
        change: Option<crate::StructuralChange>,
        destinations: &[Region],
        sources: &[Region],
        limits: BudgetLimits,
    ) -> Result<Self> {
        Self::preflight_edit_batch(
            old,
            post_structure,
            change.as_slice(),
            destinations,
            sources,
            limits,
        )
    }

    pub fn preflight_edit_batch(
        old: &Manifest,
        post_structure: &impl Layout,
        changes: &[StructuralChange],
        destinations: &[Region],
        sources: &[Region],
        limits: BudgetLimits,
    ) -> Result<Self> {
        crate::verify_transition_batch(old.config(), post_structure.config(), changes)?;
        Self::preflight_layout(
            old,
            post_structure,
            destinations,
            sources,
            limits,
            changes.iter().any(|change| {
                matches!(
                    change,
                    crate::StructuralChange::Grow(crate::GrowthAxis::Residual, None, _)
                )
            }),
        )
    }

    /// Preflight a migration with authenticated destination metadata under 10.
    /// Its implicit changes include digest differences even when they leave the
    /// tensor mapping intact. The caller must establish the migration's authority.
    pub fn preflight_migration(
        old: &Manifest,
        target: &Manifest,
        limits: BudgetLimits,
    ) -> Result<Self> {
        let mut plan = Self::preflight(old, target, &[], &[], limits)?;
        let a = index(old);
        for t in target.tensors() {
            let before = a.get(t.name());
            for (j, digest) in t.chunks().iter().enumerate() {
                if before.and_then(|t| t.chunks().get(j)) != Some(digest) {
                    plan.destination(
                        t.name(),
                        j,
                        Destination {
                            old: length(before.map(|t| t.geometry()), j)?,
                            new: length(Some(t.geometry()), j)?,
                            positions: 1,
                            explicit: false,
                        },
                        limits,
                    )?;
                }
            }
        }
        Ok(plan)
    }

    pub fn preflight(
        old: &Manifest,
        post_structure: &impl Layout,
        destinations: &[Region],
        sources: &[Region],
        limits: BudgetLimits,
    ) -> Result<Self> {
        Self::preflight_layout(old, post_structure, destinations, sources, limits, false)
    }

    pub(crate) fn preflight_layout(
        old: &Manifest,
        post_structure: &impl Layout,
        destinations: &[Region],
        sources: &[Region],
        limits: BudgetLimits,
        global_growth: bool,
    ) -> Result<Self> {
        let mut plan = Self {
            destinations: BTreeMap::new(),
            sources: BTreeMap::new(),
            charge: Charge {
                config: config_changes(old.config(), post_structure.config())?,
                ..Charge::default()
            },
            old_model: old.model_hash(),
            post_config: post_structure.config().clone(),
        };
        plan.charge.check(limits)?;
        let a = old.geometries().collect::<BTreeMap<_, _>>();
        let b = post_structure.geometries().collect::<BTreeMap<_, _>>();
        let names = a.keys().chain(b.keys()).copied().collect::<BTreeSet<_>>();
        for name in names {
            let (before, after) = (a.get(name), b.get(name));
            let changed = match (before, after) {
                (Some(a), Some(b)) => remapped(old.config(), post_structure.config(), name, a, b)?,
                _ => true,
            };
            if changed {
                let n = before
                    .map_or(0, |t| t.chunk_count())
                    .max(after.map_or(0, |t| t.chunk_count()));
                let start = match (before, after) {
                    (Some(a), Some(b)) if global_growth && b.appends_column_band_to(a) => {
                        a.chunk_count()
                    }
                    _ => 0,
                };
                // Reject oversized structural growth before walking the full tensor.
                if add(plan.charge.positions()?, (n - start) as u128)? > limits.positions {
                    return Err(Error::Limit("structural chunk positions"));
                }
                for j in start..n {
                    let old_len = length(before.copied(), j)?;
                    let new_len = length(after.copied(), j)?;
                    let positions = if old.config().profile != post_structure.config().profile
                        && old_len != 0
                        && new_len != 0
                    {
                        2
                    } else {
                        1
                    };
                    plan.destination(
                        name,
                        j,
                        Destination {
                            old: old_len,
                            new: new_len,
                            positions,
                            explicit: false,
                        },
                        limits,
                    )?;
                }
            }
        }
        for region in destinations {
            let binding = region.resolve(post_structure)?;
            let after = b[binding.name.as_str()];
            let before = a.get(binding.name.as_str()).copied();
            region.visit_chunks(after, |j| {
                let old_len = length(before, j)?;
                let new_len = length(Some(after), j)?;
                plan.destination(
                    &binding.name,
                    j,
                    Destination {
                        old: old_len,
                        new: new_len,
                        positions: 1,
                        explicit: true,
                    },
                    limits,
                )
            })?;
        }
        for region in sources {
            let binding = region.resolve(post_structure)?;
            let after = b[binding.name.as_str()];
            let chunks = plan.sources.entry(binding.name).or_default();
            region.visit_chunks(after, |j| {
                if chunks.insert(j) {
                    plan.charge.sources = add(plan.charge.sources, 1)?;
                    plan.charge.bytes = add(plan.charge.bytes, length(Some(after), j)? as u128)?;
                    plan.charge.check(limits)?;
                }
                Ok(())
            })?;
        }
        Ok(plan)
    }
    fn destination(
        &mut self,
        name: &str,
        j: usize,
        d: Destination,
        limits: BudgetLimits,
    ) -> Result<()> {
        let chunks = if let Some(chunks) = self.destinations.get_mut(name) {
            chunks
        } else {
            self.destinations.entry(name.to_owned()).or_default()
        };
        match chunks.entry(j) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                self.charge.destinations = add(self.charge.destinations, d.positions)?;
                self.charge.bytes = add(self.charge.bytes, add(d.old as u128, d.new as u128)?)?;
                self.charge.check(limits)?;
                entry.insert(d);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                entry.get_mut().explicit |= d.explicit;
            }
        }
        Ok(())
    }
    pub fn charge(&self) -> Charge {
        self.charge
    }
    pub fn destination_addresses(&self) -> impl Iterator<Item = (&str, usize)> {
        self.destinations
            .iter()
            .flat_map(|(name, chunks)| chunks.keys().map(|&j| (name.as_str(), j)))
    }
    pub fn source_addresses(&self) -> impl Iterator<Item = (&str, usize)> {
        self.sources
            .iter()
            .flat_map(|(name, chunks)| chunks.iter().map(|&j| (name.as_str(), j)))
    }
    /// Verify realized ordinary changes against the preflight. Pass the same
    /// old/post-structure layouts used for preflight.
    pub fn verify(
        &self,
        old: &Manifest,
        post_structure: &Manifest,
        realized: &Manifest,
    ) -> Result<Charge> {
        if old.model_hash() != self.old_model
            || post_structure.config() != &self.post_config
            || post_structure.config() != realized.config()
        {
            return Err(Error::Invalid("realized config differs from preflight"));
        }
        let a = index(old);
        for (t, post) in realized.tensors().iter().zip(post_structure.tensors()) {
            let before = a.get(t.name());
            for (j, (digest, post_digest)) in t.chunks().iter().zip(post.chunks()).enumerate() {
                let changed_by_structure =
                    before.and_then(|t| t.chunks().get(j)) != Some(post_digest);
                let changed_by_write = digest != post_digest;
                if changed_by_structure || changed_by_write {
                    let destination = self
                        .destinations
                        .get(t.name())
                        .and_then(|chunks| chunks.get(&j));
                    if destination.is_none()
                        || (changed_by_write && !destination.is_some_and(|d| d.explicit))
                    {
                        return Err(Error::Invalid("undeclared changed chunk"));
                    }
                }
            }
        }
        Ok(self.charge)
    }
}
