//! Shape preflight and preserving coordinate maps for an ordered 04 structural prefix.
use std::collections::BTreeMap;
use std::sync::Arc;

pub use nacre_model::{Block, Config, GrowthAxis};
use nacre_model::{ExpertSlot, FeedForward, GrowMap, LayerConfig};

use crate::{
    Error, Geometry, Hash, Layout, Manifest, Result, ShapeMap, Tensor, add, host, mul, reserve,
    zero_hash,
};

pub const SLOT_PAGE_SIZE: u32 = 288;
pub fn slot_address(id: u32) -> (u32, u32) {
    (id / SLOT_PAGE_SIZE, id % SLOT_PAGE_SIZE)
}
pub fn slot_id(page: u32, offset: u32) -> Result<u32> {
    if offset >= SLOT_PAGE_SIZE {
        return Err(Error::Invalid("slot page offset"));
    }
    let id = crate::add(
        crate::mul(page as u128, SLOT_PAGE_SIZE as u128)?,
        offset as u128,
    )?;
    u32::try_from(id).map_err(|_| Error::Invalid("slot page outside u32"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuralChange {
    Allocate(Block, u32),
    Release(Block, u32),
    Widen(Block, usize),
    AddLayer,
    Enable(Block, u32),
    ClearBypass(usize),
    Grow(GrowthAxis, Option<Block>, usize),
}

fn layer(config: &mut Config, block: Block) -> Result<&mut LayerConfig> {
    match block {
        Block::Main(i) => config.layers.get_mut(i).ok_or(Error::Invalid("main layer")),
        Block::Mtp => Ok(&mut config.mtp),
    }
}

/// Produce the exact destination Config of one permitted 04 step. Validation
/// of values, declarations, preserving initializers, historical minimum and
/// scoring belongs to the edit/replay layer.
pub fn transition(config: &Config, change: StructuralChange) -> Result<Config> {
    config.validate()?;
    let mut next = config.clone();
    apply_step(&mut next, change)?;
    Ok(next)
}

fn apply_step(next: &mut Config, change: StructuralChange) -> Result<()> {
    let slot_limit = next.slot_limit();
    match change {
        StructuralChange::Allocate(block, id)
        | StructuralChange::Release(block, id)
        | StructuralChange::Enable(block, id) => {
            let FeedForward::Moe { slots, .. } = &mut layer(next, block)?.feed_forward else {
                return Err(Error::Invalid("dense layer slot"));
            };
            let row = slots.binary_search_by_key(&id, |s| s.id);
            match change {
                StructuralChange::Allocate(..) => {
                    let row = row.err().ok_or(Error::Invalid("slot already allocated"))?;
                    if slots.len() >= slot_limit {
                        return Err(Error::Limit("slots per block"));
                    }
                    reserve(slots, 1)?;
                    slots.insert(row, ExpertSlot { id, enabled: false });
                }
                StructuralChange::Release(..) => {
                    slots.remove(row.map_err(|_| Error::Invalid("unallocated slot"))?);
                }
                StructuralChange::Enable(..) => {
                    let slot = &mut slots[row.map_err(|_| Error::Invalid("unallocated slot"))?];
                    if slot.enabled {
                        return Err(Error::Invalid("slot already enabled"));
                    }
                    slot.enabled = true;
                }
                _ => unreachable!(),
            }
        }
        StructuralChange::Widen(block, width) => {
            let existing = match &mut layer(next, block)?.feed_forward {
                FeedForward::Dense { width } | FeedForward::Moe { width, .. } => width,
            };
            let growth = (width as u128)
                .checked_sub(*existing as u128)
                .filter(|&n| n != 0 && n.is_multiple_of(16));
            if growth.is_none() {
                return Err(Error::Invalid("intermediate growth"));
            }
            *existing = width;
        }
        StructuralChange::AddLayer => {
            if next.n == next.layer_limit() {
                return Err(Error::Limit("layers"));
            }
            let mut appended = next.initial_layer(next.n);
            appended.bypass = true;
            reserve(&mut next.layers, 1)?;
            next.layers.push(appended);
            next.n = host(add(next.n as u128, 1)?)?;
        }
        StructuralChange::Grow(axis, block, size) => {
            return Ok(next.grow_in_place(block, axis, size)?);
        }
        StructuralChange::ClearBypass(index) => {
            let layer = layer(next, Block::Main(index))?;
            if !layer.bypass {
                return Err(Error::Invalid("layer already active"));
            }
            layer.bypass = false;
        }
    }
    Manifest::layout_stats(next)?;
    Ok(())
}

impl StructuralChange {
    pub fn requires_write(self) -> bool {
        matches!(
            self,
            Self::Allocate(..) | Self::Widen(..) | Self::AddLayer | Self::Grow(..)
        )
    }

    pub fn owner(self) -> Option<Block> {
        match self {
            Self::Allocate(block, _)
            | Self::Release(block, _)
            | Self::Widen(block, _)
            | Self::Enable(block, _)
            | Self::Grow(_, Some(block), _) => Some(block),
            Self::ClearBypass(index) => Some(Block::Main(index)),
            Self::AddLayer | Self::Grow(_, None, _) => None,
        }
    }
}

/// Check the sequence and each intermediate config without reading weights.
pub fn transition_batch(config: &Config, changes: &[StructuralChange]) -> Result<Config> {
    transition_batch_checked(config, changes, |_, _| Ok(()))
}

fn transition_batch_checked<E: From<Error>>(
    config: &Config,
    changes: &[StructuralChange],
    mut check: impl FnMut(&Config, StructuralChange) -> std::result::Result<(), E>,
) -> std::result::Result<Config, E> {
    config.validate().map_err(Error::from)?;
    let releases = matches!(changes.first(), Some(StructuralChange::Release(..)));
    let mut activating = false;
    let mut next = config.clone();
    for &change in changes {
        if releases != matches!(change, StructuralChange::Release(..))
            || (activating && change.requires_write())
        {
            return Err(Error::Invalid("structural operation order").into());
        }
        activating |= matches!(
            change,
            StructuralChange::Enable(..) | StructuralChange::ClearBypass(..)
        );
        apply_step(&mut next, change)?;
        check(&next, change)?;
    }
    Ok(next)
}

/// Squashed patches authenticate each endpoint through history instead.
pub fn verify_transition(
    old: &Config,
    new: &Config,
    change: Option<StructuralChange>,
) -> Result<()> {
    verify_transition_batch(old, new, change.as_slice())
}

pub fn verify_transition_batch(
    old: &Config,
    new: &Config,
    changes: &[StructuralChange],
) -> Result<()> {
    if (changes.is_empty() && old != new)
        || (!changes.is_empty() && transition_batch(old, changes)? != *new)
    {
        return Err(Error::Invalid("configuration transition"));
    }
    Ok(())
}

enum CellMap {
    Grow(GrowMap),
    AppendTileBand {
        old_count: u128,
    },
    Router {
        rows: Vec<Option<usize>>,
        old_width: u128,
        new_width: u128,
    },
}

impl CellMap {
    fn identity_cells(&self) -> u128 {
        match self {
            Self::Grow(map) => map.identity_cells(),
            Self::AppendTileBand { old_count } => *old_count,
            Self::Router {
                rows,
                old_width,
                new_width,
            } => {
                let prefix = rows
                    .iter()
                    .enumerate()
                    .take_while(|(row, source)| **source == Some(*row))
                    .count();
                if old_width == new_width {
                    prefix as u128 * old_width
                } else {
                    u128::from(prefix != 0) * old_width
                }
            }
        }
    }

    fn source_run(&self, index: u128, end: u128) -> Result<(Option<u128>, u128)> {
        let remaining = end - index;
        Ok(match self {
            Self::Grow(map) => map.source_run(index, end),
            Self::AppendTileBand { .. } => return Err(Error::Invalid("linear run for tiled Grow")),
            Self::Router {
                rows,
                old_width,
                new_width,
            } => {
                let row = index / new_width;
                let column = index % new_width;
                match rows[host(row)?] {
                    Some(source) if column < *old_width => (
                        Some(add(mul(source as u128, *old_width)?, column)?),
                        remaining.min(old_width - column),
                    ),
                    _ => (None, remaining.min(new_width - column)),
                }
            }
        })
    }
}

fn cell_map(old: &Tensor, new: &Geometry, before: &Config, after: &Config) -> Result<CellMap> {
    if new.appends_column_band_to(old.geometry()) {
        return Ok(CellMap::AppendTileBand {
            old_count: old.geometry().elements(),
        });
    }
    if old.geometry().is_tiled() || new.is_tiled() {
        return Err(Error::Invalid("structural vocabulary reshape"));
    }
    if let Some((old_slots, new_slots)) = crate::region::router_prefix(old.name())
        .map(|owner| {
            Ok::<_, Error>((
                crate::region::slots(before, owner)?,
                crate::region::slots(after, owner)?,
            ))
        })
        .transpose()?
        && old_slots.len() != new_slots.len()
    {
        let mut rows = Vec::new();
        reserve(&mut rows, new_slots.len())?;
        let mut source_rows = old_slots.iter().enumerate().peekable();
        for slot in new_slots {
            while source_rows
                .peek()
                .is_some_and(|(_, source)| source.id < slot.id)
            {
                source_rows.next();
            }
            rows.push(
                source_rows
                    .peek()
                    .filter(|(_, source)| source.id == slot.id)
                    .map(|(row, _)| *row),
            );
        }
        return Ok(CellMap::Router {
            rows,
            old_width: old.shape().get(1).copied().unwrap_or(1) as u128,
            new_width: new.shape().get(1).copied().unwrap_or(1) as u128,
        });
    }
    Ok(CellMap::Grow(GrowMap::between(
        before,
        after,
        old.name(),
        old.shape(),
        new.shape(),
    )?))
}

/// Read the block parent embedded on the final checked layout. Endpoints
/// must come from a sequence of applied 04 changes and their same-trial
/// conflict checks. Those checks prevent an owner from being removed and
/// reintroduced by separate edits. No ordinary writes enter this embedding.
pub struct ParentEmbedding<'a> {
    final_model: &'a Manifest,
    tensors: Vec<Option<(&'a Tensor, Option<CellMap>)>>,
}

/// Complete raw fields on the same layout for group-aware comparison.
pub struct FieldPair {
    pub before: Arc<[u8]>,
    pub after: Arc<[u8]>,
}

impl<'a> ParentEmbedding<'a> {
    pub fn new(parent: &'a Manifest, final_model: &'a Manifest) -> Result<Self> {
        let before = parent
            .tensors()
            .iter()
            .map(|t| (t.name(), t))
            .collect::<BTreeMap<_, _>>();
        let mut tensors = Vec::new();
        reserve(&mut tensors, final_model.tensors().len())?;
        for tensor in final_model.tensors() {
            let Some(&old) = before.get(tensor.name()) else {
                tensors.push(None);
                continue;
            };
            let map = if old.geometry() == tensor.geometry() {
                None
            } else {
                Some(cell_map(
                    old,
                    tensor.geometry(),
                    parent.config(),
                    final_model.config(),
                )?)
            };
            tensors.push(Some((old, map)));
        }
        Ok(Self {
            final_model,
            tensors,
        })
    }

    /// Return the embedded parent field only if its digest differs from
    /// the final field. Read and reshape at most one requested field at a time.
    pub fn changed_field(
        &self,
        ordinal: usize,
        chunk: usize,
        mut read: impl FnMut(Hash, usize) -> Result<Arc<[u8]>>,
    ) -> Result<Option<Arc<[u8]>>> {
        let tensor = self
            .final_model
            .tensors()
            .get(ordinal)
            .ok_or(Error::Invalid("tensor ordinal"))?;
        let length = tensor.geometry().chunk_elements(chunk)?;
        let final_digest = tensor.chunks()[chunk];
        let mut mapped = None;
        let digest = match &self.tensors[ordinal] {
            None => zero_hash(length)?,
            Some((old, None)) => old.chunks()[chunk],
            Some((old, Some(map))) => reshape_chunk(
                old,
                tensor.geometry(),
                chunk,
                map,
                |source| read(old.chunks()[source], old.geometry().chunk_elements(source)?),
                |bytes| {
                    let digest = crate::chunk_hash(&bytes)?;
                    mapped = Some(Arc::from(bytes));
                    Ok(digest)
                },
            )?,
        };
        if digest == final_digest {
            return Ok(None);
        }
        Ok(Some(match mapped {
            Some(bytes) => bytes,
            None => read(digest, length)?,
        }))
    }
}

/// A checked 04 structural prefix and its nonidentity cell charge. No
/// digests for the resulting layout or weight buffers are created here.
pub struct StructuralPlan {
    old_model: Hash,
    global_growth: bool,
    layout: ShapeMap,
    maps: BTreeMap<String, CellMap>,
    cells: u128,
}

impl StructuralPlan {
    pub fn preflight(old: &Manifest, change: StructuralChange, max_cells: u128) -> Result<Self> {
        Self::preflight_batch(old, &[change], max_cells)
    }

    pub fn preflight_batch(
        old: &Manifest,
        changes: &[StructuralChange],
        max_cells: u128,
    ) -> Result<Self> {
        Self::preflight_checked(old, changes, max_cells, |_, _| Ok(()))
    }

    pub fn preflight_checked<E: From<Error>>(
        old: &Manifest,
        changes: &[StructuralChange],
        max_cells: u128,
        check: impl FnMut(&Config, StructuralChange) -> std::result::Result<(), E>,
    ) -> std::result::Result<Self, E> {
        let layout = ShapeMap::new(transition_batch_checked(old.config(), changes, check)?)?;
        let before = old
            .tensors()
            .iter()
            .map(|t| (t.name(), t))
            .collect::<BTreeMap<_, _>>();
        let mut maps = BTreeMap::new();
        let mut identity = 0;
        for (name, geometry) in layout.geometries() {
            if let Some(tensor) = before.get(name) {
                let surviving = if tensor.geometry() == geometry {
                    geometry.elements()
                } else {
                    let map = cell_map(tensor, geometry, old.config(), layout.config())?;
                    let surviving = map.identity_cells();
                    maps.insert(name.to_owned(), map);
                    surviving
                };
                identity = add(identity, surviving)?;
            }
        }
        // Every input and every output is charged once unless the same
        // logical parameter survives at exactly the same physical address.
        let cells = add(old.stats().parameters, layout.stats().parameters)?
            .checked_sub(mul(2, identity)?)
            .ok_or(Error::Invalid("structural identity count"))?;
        if cells > max_cells {
            return Err(Error::Limit("structural cells").into());
        }
        Ok(Self {
            old_model: old.model_hash(),
            global_growth: changes.iter().any(|change| {
                matches!(
                    change,
                    StructuralChange::Grow(GrowthAxis::Residual, None, _)
                )
            }),
            layout,
            maps,
            cells,
        })
    }

    pub fn layout(&self) -> &ShapeMap {
        &self.layout
    }

    pub fn cells(&self) -> u128 {
        self.cells
    }

    /// Compute the independent 02 footprint from the already checked plan.
    pub fn charge(
        &self,
        old: &Manifest,
        destinations: &[crate::Region],
        sources: &[crate::Region],
        limits: crate::BudgetLimits,
    ) -> Result<crate::ChargePlan> {
        if old.model_hash() != self.old_model {
            return Err(Error::Invalid("structural plan base"));
        }
        crate::ChargePlan::preflight_layout(
            old,
            self.layout(),
            destinations,
            sources,
            limits,
            self.global_growth,
        )
    }

    /// Materialize a previously preflighted step by reusing full unchanged
    /// fields and copying surviving runs into positive-zero new fields.
    /// The caller owns the private overlay, validates/stages generated bytes,
    /// and supplies reads from the old frozen snapshot.
    pub fn materialize(
        &self,
        old: &Manifest,
        mut read: impl FnMut(usize, usize) -> Result<Arc<[u8]>>,
        mut stage: impl FnMut(Vec<u8>) -> Result<Hash>,
    ) -> Result<Manifest> {
        if old.model_hash() != self.old_model {
            return Err(Error::Invalid("structural plan base"));
        }
        let before = old
            .tensors()
            .iter()
            .enumerate()
            .map(|(i, t)| (t.name(), (i, t)))
            .collect::<BTreeMap<_, _>>();
        let zero_owners = self
            .maps
            .iter()
            .filter_map(|(name, map)| {
                if matches!(map, CellMap::AppendTileBand { .. }) {
                    return None;
                }
                let (_, tensor) = before[name.as_str()];
                tensor
                    .chunks()
                    .iter()
                    .enumerate()
                    .all(|(j, &digest)| {
                        tensor
                            .geometry()
                            .chunk_elements(j)
                            .and_then(zero_hash)
                            .is_ok_and(|zero| zero == digest)
                    })
                    .then_some(name.as_str())
            })
            .collect::<std::collections::BTreeSet<_>>();
        Manifest::build(self.layout.config().clone(), |spec, geometry, j| {
            if zero_owners.contains(spec.name.as_str()) {
                return zero_hash(geometry.chunk_elements(j)?);
            }
            let Some(&(ordinal, tensor)) = before.get(spec.name.as_str()) else {
                return zero_hash(geometry.chunk_elements(j)?);
            };
            if let Some(map) = self.maps.get(spec.name.as_str()) {
                reshape_chunk(
                    tensor,
                    geometry,
                    j,
                    map,
                    |chunk| read(ordinal, chunk),
                    &mut stage,
                )
            } else {
                Ok(tensor.chunks()[j])
            }
        })
    }
}

fn reshape_chunk(
    old: &Tensor,
    new: &Geometry,
    chunk: usize,
    map: &CellMap,
    mut read: impl FnMut(usize) -> Result<Arc<[u8]>>,
    mut stage: impl FnMut(Vec<u8>) -> Result<Hash>,
) -> Result<Hash> {
    let length = new.chunk_elements(chunk)?;
    if matches!(map, CellMap::AppendTileBand { .. }) {
        return old
            .chunks()
            .get(chunk)
            .copied()
            .map_or_else(|| zero_hash(length), Ok);
    }
    let start = new.logical(chunk, 0)?;
    let end = add(start, length as u128)?;
    let mut index = start;
    let mut bytes = Vec::new();
    let mut cached = None;
    while index < end {
        let (source, run) = map.source_run(index, end)?;
        let mut run = host(run)?;
        if let Some(source) = source {
            let (j, offset, n) = old.geometry().logical_run(source, run)?;
            run = n;
            let old_length = old.geometry().chunk_elements(j)?;
            let digest = old.chunks()[j];
            if index == start && run == length && offset == 0 && run == old_length {
                return Ok(digest);
            }
            // Implicit and existing +0 fields need no weight read or buffer.
            if digest != zero_hash(old_length)? {
                if cached.as_ref().is_none_or(|(previous, _)| *previous != j) {
                    cached = Some((j, read(j)?));
                }
                let field = &cached.as_ref().expect("loaded structural field").1;
                if field.len() != host(mul(old_length as u128, 4)?)? {
                    return Err(Error::Invalid("structural source field length"));
                }
                if bytes.is_empty() {
                    let raw = host(mul(length as u128, 4)?)?;
                    reserve(&mut bytes, raw)?;
                    bytes.resize(raw, 0);
                }
                let lo = host(mul(index - start, 4)?)?;
                let hi = host(add(lo as u128, mul(run as u128, 4)?)?)?;
                let src = host(mul(offset as u128, 4)?)?;
                let src_end = host(add(src as u128, mul(run as u128, 4)?)?)?;
                bytes[lo..hi].copy_from_slice(&field[src..src_end]);
            }
        }
        index = add(index, run as u128)?;
    }
    if bytes.is_empty() {
        zero_hash(length)
    } else {
        stage(bytes)
    }
}
