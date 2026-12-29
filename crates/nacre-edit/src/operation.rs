//! EditPayload and operation grammar. F values retain their binary32 words.
use nacre_codec::{HashContext, Hasher, Reader};
pub use nacre_store::GrowthAxis;
use std::io::Read;

use crate::wire::{self, WireReader, Writer};
use crate::{
    Error, Hash, Limits, Recipe, Region, Result, Span, VERSION, add, bound, finite, host, mul,
    weight,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Add,
    Refine,
    Replace,
    Merge,
    Prune,
}

impl Kind {
    fn tag(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Refine => 1,
            Self::Replace => 2,
            Self::Merge => 3,
            Self::Prune => 4,
        }
    }
    fn read(reader: &mut WireReader<impl Read>) -> Result<Self> {
        Ok(match reader.u8()? {
            0 => Self::Add,
            1 => Self::Refine,
            2 => Self::Replace,
            3 => Self::Merge,
            4 => Self::Prune,
            tag => return Err(wire::unknown(tag)),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerRef {
    Main(u32),
    Mtp,
}
impl LayerRef {
    fn block(self) -> Result<nacre_store::Block> {
        Ok(match self {
            Self::Main(index) => nacre_store::Block::Main(host(u128::from(index))?),
            Self::Mtp => nacre_store::Block::Mtp,
        })
    }

    fn write(self, out: &mut Writer) -> Result<()> {
        match self {
            Self::Main(index) => {
                out.u8(0)?;
                out.u32(index)
            }
            Self::Mtp => out.u8(1),
        }
    }
    fn read(reader: &mut WireReader<impl Read>) -> Result<Self> {
        Ok(match reader.u8()? {
            0 => Self::Main(reader.u32()?),
            1 => Self::Mtp,
            tag => return Err(wire::unknown(tag)),
        })
    }
}

/// The declared structural step uses its own tags, distinct from Op tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Release {
        layer: LayerRef,
        slot: u32,
    },
    Allocate {
        layer: LayerRef,
        slot: u32,
    },
    Widen {
        layer: LayerRef,
        new_intermediate: u32,
    },
    AddLayer,
    Enable {
        layer: LayerRef,
        slot: u32,
    },
    ClearBypass {
        index: u32,
    },
    Grow {
        axis: GrowthAxis,
        layer: Option<LayerRef>,
        to: u32,
    },
}
impl Change {
    pub fn store_change(self) -> Result<nacre_store::StructuralChange> {
        use nacre_store::StructuralChange as S;

        Ok(match self {
            Self::Release { layer, slot } => S::Release(layer.block()?, slot),
            Self::Allocate { layer, slot } => S::Allocate(layer.block()?, slot),
            Self::Widen {
                layer,
                new_intermediate,
            } => S::Widen(layer.block()?, host(u128::from(new_intermediate))?),
            Self::AddLayer => S::AddLayer,
            Self::Enable { layer, slot } => S::Enable(layer.block()?, slot),
            Self::ClearBypass { index } => S::ClearBypass(host(u128::from(index))?),
            Self::Grow { axis, layer, to } => S::Grow(
                axis,
                layer.map(LayerRef::block).transpose()?,
                host(u128::from(to))?,
            ),
        })
    }

    pub(crate) fn write(self, out: &mut Writer) -> Result<()> {
        match self {
            Self::Release { layer, slot } => write_layer_arg(out, 0, layer, slot),
            Self::Allocate { layer, slot } => write_layer_arg(out, 1, layer, slot),
            Self::Widen {
                layer,
                new_intermediate,
            } => write_layer_arg(out, 2, layer, new_intermediate),
            Self::AddLayer => out.u8(3),
            Self::Enable { layer, slot } => write_layer_arg(out, 4, layer, slot),
            Self::ClearBypass { index } => {
                out.u8(5)?;
                out.u32(index)
            }
            Self::Grow { axis, layer, to } => write_growth(out, 6, axis, layer, to),
        }
    }
    pub(crate) fn read(reader: &mut WireReader<impl Read>) -> Result<Self> {
        let tag = reader.u8()?;
        Self::read_with_tag(reader, tag)
    }

    pub(crate) fn read_framing(reader: &mut WireReader<impl Read>) -> Result<()> {
        let tag = reader.u8()?;
        if tag == 6 {
            read_growth_fields(reader)?;
        } else {
            Self::read_with_tag(reader, tag)?;
        }
        Ok(())
    }

    fn read_with_tag(reader: &mut WireReader<impl Read>, tag: u8) -> Result<Self> {
        Ok(match tag {
            0 => Self::Release {
                layer: LayerRef::read(reader)?,
                slot: reader.u32()?,
            },
            1 => Self::Allocate {
                layer: LayerRef::read(reader)?,
                slot: reader.u32()?,
            },
            2 => Self::Widen {
                layer: LayerRef::read(reader)?,
                new_intermediate: reader.u32()?,
            },
            3 => Self::AddLayer,
            4 => Self::Enable {
                layer: LayerRef::read(reader)?,
                slot: reader.u32()?,
            },
            5 => Self::ClearBypass {
                index: reader.u32()?,
            },
            6 => {
                let (axis, layer, to) = read_growth(reader)?;
                Self::Grow { axis, layer, to }
            }
            tag => return Err(wire::unknown(tag)),
        })
    }
    pub(crate) fn requires_write(self) -> bool {
        matches!(
            self,
            Self::Allocate { .. } | Self::Widen { .. } | Self::AddLayer | Self::Grow { .. }
        )
    }
}

/// Validate the structural grammar before resolving shapes.
pub(crate) fn check_changes(changes: impl IntoIterator<Item = Change>) -> Result<()> {
    let mut changes = changes.into_iter().peekable();
    let release = matches!(changes.peek(), Some(Change::Release { .. }));
    let mut activating = false;
    for change in changes {
        if release != matches!(change, Change::Release { .. })
            || (activating && change.requires_write())
        {
            return Err(Error::Invalid("structural operation order"));
        }
        activating |= matches!(change, Change::Enable { .. } | Change::ClearBypass { .. });
    }
    Ok(())
}

fn write_layer_arg(out: &mut Writer, tag: u8, layer: LayerRef, arg: u32) -> Result<()> {
    out.u8(tag)?;
    layer.write(out)?;
    out.u32(arg)
}

fn check_growth_scope(axis: GrowthAxis, layer: Option<LayerRef>) -> Result<()> {
    use GrowthAxis::*;
    let valid = match (axis, layer) {
        (Residual, None) | (BlockWidth, Some(_)) => true,
        (KdaHeads | KdaChannels, Some(LayerRef::Main(index))) => index % 4 != 3,
        (
            MlaHeads | KeyChannels | ValueChannels | QueryRank | KvRank | IndexHeads
            | IndexChannels,
            Some(LayerRef::Main(index)),
        ) => index % 4 == 3,
        (
            MlaHeads | KeyChannels | ValueChannels | QueryRank | KvRank | IndexHeads
            | IndexChannels,
            Some(LayerRef::Mtp),
        ) => true,
        _ => false,
    };
    if !valid {
        return Err(Error::Invalid("Grow axis and layer scope"));
    }
    Ok(())
}

fn write_growth(
    out: &mut Writer,
    tag: u8,
    axis: GrowthAxis,
    layer: Option<LayerRef>,
    to: u32,
) -> Result<()> {
    check_growth_scope(axis, layer)?;
    out.u8(tag)?;
    out.u8(axis as u8)?;
    out.u8(u8::from(layer.is_some()))?;
    if let Some(layer) = layer {
        layer.write(out)?;
    }
    out.u32(to)
}

fn read_growth(reader: &mut WireReader<impl Read>) -> Result<(GrowthAxis, Option<LayerRef>, u32)> {
    let (code, layer, to) = read_growth_fields(reader)?;
    let axis = GrowthAxis::from_code(code).ok_or_else(|| wire::unknown(code))?;
    check_growth_scope(axis, layer)?;
    Ok((axis, layer, to))
}

fn read_growth_fields(reader: &mut WireReader<impl Read>) -> Result<(u8, Option<LayerRef>, u32)> {
    let code = reader.u8()?;
    let layer = reader.bool()?.then(|| LayerRef::read(reader)).transpose()?;
    Ok((code, layer, reader.u32()?))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZeroTarget {
    Cells { dst: Region },
    Release { layer: LayerRef, slot: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Replace {
        dst: Region,
        values: Vec<u32>,
    },
    LowRankAdd {
        dst: Region,
        rank: u32,
        left: Vec<u32>,
        right: Vec<u32>,
        scale: u32,
    },
    Copy {
        src: Region,
        dst: Region,
    },
    Zero {
        target: ZeroTarget,
    },
    Allocate {
        layer: LayerRef,
        slot: u32,
    },
    Widen {
        layer: LayerRef,
        new_intermediate: u32,
    },
    AddLayer,
    Enable {
        layer: LayerRef,
        slot: u32,
    },
    ClearBypass {
        index: u32,
    },
    Grow {
        axis: GrowthAxis,
        layer: Option<LayerRef>,
        to: u32,
    },
}

impl Op {
    pub fn destination(&self) -> Option<&Region> {
        match self {
            Self::Replace { dst, .. }
            | Self::LowRankAdd { dst, .. }
            | Self::Copy { dst, .. }
            | Self::Zero {
                target: ZeroTarget::Cells { dst },
            } => Some(dst),
            _ => None,
        }
    }
    pub fn source(&self) -> Option<&Region> {
        match self {
            Self::Copy { src, .. } => Some(src),
            _ => None,
        }
    }
    pub fn change(&self) -> Option<Change> {
        Some(match *self {
            Self::Zero {
                target: ZeroTarget::Release { layer, slot },
            } => Change::Release { layer, slot },
            Self::Allocate { layer, slot } => Change::Allocate { layer, slot },
            Self::Widen {
                layer,
                new_intermediate,
            } => Change::Widen {
                layer,
                new_intermediate,
            },
            Self::AddLayer => Change::AddLayer,
            Self::Enable { layer, slot } => Change::Enable { layer, slot },
            Self::ClearBypass { index } => Change::ClearBypass { index },
            Self::Grow { axis, layer, to } => Change::Grow { axis, layer, to },
            _ => return None,
        })
    }

    fn write(&self, out: &mut Writer, limits: &Limits, usage: &mut PayloadUsage) -> Result<()> {
        match self {
            Self::Replace { dst, values } => {
                let cells = usage.destination(dst, limits)?;
                usage.add_values(cells, limits)?;
                out.u8(0)?;
                out.raw(&dst.encode()?)?;
                write_words(out, values, cells, limits, weight)
            }
            Self::LowRankAdd {
                dst,
                rank,
                left,
                right,
                scale,
            } => {
                let shape = usage.low_rank(dst, *rank, limits)?;
                finite(*scale)?;
                out.u8(1)?;
                out.raw(&dst.encode()?)?;
                out.u32(*rank)?;
                write_words(out, left, shape.left, limits, finite)?;
                write_words(out, right, shape.right, limits, finite)?;
                out.u32(*scale)
            }
            Self::Copy { src, dst } => {
                usage.copy(src, dst, limits)?;
                out.u8(2)?;
                out.raw(&src.encode()?)?;
                out.raw(&dst.encode()?)
            }
            Self::Zero {
                target: ZeroTarget::Cells { dst },
            } => {
                usage.destination(dst, limits)?;
                out.u8(3)?;
                out.u8(0)?;
                out.raw(&dst.encode()?)
            }
            Self::Zero {
                target: ZeroTarget::Release { layer, slot },
            } => {
                out.u8(3)?;
                write_layer_arg(out, 1, *layer, *slot)
            }
            Self::Allocate { layer, slot } => write_layer_arg(out, 4, *layer, *slot),
            Self::Widen {
                layer,
                new_intermediate,
            } => write_layer_arg(out, 5, *layer, *new_intermediate),
            Self::AddLayer => out.u8(6),
            Self::Enable { layer, slot } => write_layer_arg(out, 7, *layer, *slot),
            Self::ClearBypass { index } => {
                out.u8(8)?;
                out.u32(*index)
            }
            Self::Grow { axis, layer, to } => write_growth(out, 9, *axis, *layer, *to),
        }
    }

    fn read(
        reader: &mut WireReader<impl Read>,
        limits: &Limits,
        usage: &mut PayloadUsage,
    ) -> Result<Self> {
        Ok(match reader.u8()? {
            0 => {
                let dst = Region::read_from(reader)?;
                let cells = usage.destination(&dst, limits)?;
                usage.add_values(cells, limits)?;
                let values = read_words(reader, cells, limits, weight)?;
                Self::Replace { dst, values }
            }
            1 => {
                let dst = Region::read_from(reader)?;
                let rank = reader.u32()?;
                let shape = usage.low_rank(&dst, rank, limits)?;
                let left = read_words(reader, shape.left, limits, finite)?;
                let right = read_words(reader, shape.right, limits, finite)?;
                let scale = reader.u32()?;
                finite(scale)?;
                Self::LowRankAdd {
                    dst,
                    rank,
                    left,
                    right,
                    scale,
                }
            }
            2 => {
                let src = Region::read_from(reader)?;
                let dst = Region::read_from(reader)?;
                usage.copy(&src, &dst, limits)?;
                Self::Copy { src, dst }
            }
            3 => Self::Zero {
                target: match reader.u8()? {
                    0 => {
                        let dst = Region::read_from(reader)?;
                        usage.destination(&dst, limits)?;
                        ZeroTarget::Cells { dst }
                    }
                    1 => ZeroTarget::Release {
                        layer: LayerRef::read(reader)?,
                        slot: reader.u32()?,
                    },
                    tag => return Err(wire::unknown(tag)),
                },
            },
            4 => Self::Allocate {
                layer: LayerRef::read(reader)?,
                slot: reader.u32()?,
            },
            5 => Self::Widen {
                layer: LayerRef::read(reader)?,
                new_intermediate: reader.u32()?,
            },
            6 => Self::AddLayer,
            7 => Self::Enable {
                layer: LayerRef::read(reader)?,
                slot: reader.u32()?,
            },
            8 => Self::ClearBypass {
                index: reader.u32()?,
            },
            9 => {
                let (axis, layer, to) = read_growth(reader)?;
                Self::Grow { axis, layer, to }
            }
            tag => return Err(wire::unknown(tag)),
        })
    }
}

fn write_words(
    out: &mut Writer,
    words: &[u32],
    expected: u128,
    limits: &Limits,
    check: fn(u32) -> Result<()>,
) -> Result<()> {
    if words.len() as u128 != expected {
        return Err(Error::Invalid("F array length"));
    }
    out.count(words.len(), limits.values)?;
    out.require(mul(expected, 4)?)?;
    let mut buffer = [0; 16 * 1024];
    for batch in words.chunks(buffer.len() / 4) {
        let raw = &mut buffer[..batch.len() * 4];
        for (&word, bytes) in batch.iter().zip(raw.as_chunks_mut::<4>().0) {
            check(word)?;
            *bytes = word.to_le_bytes();
        }
        out.raw(raw)?;
    }
    Ok(())
}
fn read_words(
    reader: &mut WireReader<impl Read>,
    expected: u128,
    limits: &Limits,
    check: fn(u32) -> Result<()>,
) -> Result<Vec<u32>> {
    let n = wire::count(reader, limits.values, 4)?;
    if n as u128 != expected {
        return Err(Error::Invalid("F array length"));
    }
    let mut words = Vec::new();
    words
        .try_reserve_exact(n)
        .map_err(|_| Error::Limit("allocation"))?;
    let mut buffer = [0; 16 * 1024];
    let mut remaining = n;
    while remaining != 0 {
        let count = remaining.min(buffer.len() / 4);
        let raw = &mut buffer[..4 * count];
        reader.exact(raw)?;
        for word in raw.as_chunks::<4>().0 {
            let bits = u32::from_le_bytes(*word);
            check(bits)?;
            words.push(bits);
        }
        remaining -= count;
    }
    Ok(words)
}

pub(crate) fn axis_length(axis: &Span) -> Result<u128> {
    u128::from(axis.hi)
        .checked_sub(u128::from(axis.lo))
        .filter(|&n| n != 0)
        .ok_or(Error::Invalid("region span"))
}

pub(crate) fn same_shape(src: &Region, dst: &Region) -> bool {
    src.axes.len() == dst.axes.len()
        && src
            .axes
            .iter()
            .zip(&dst.axes)
            .all(|(a, b)| axis_length(a).is_ok_and(|n| axis_length(b).is_ok_and(|m| m == n)))
}

/// Aggregate charged cells, F inputs (including scales), products and wire
/// bytes, as checked against the 04 limits for one payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadUsage {
    pub operations: u128,
    pub max_rank: u128,
    pub max_source_cells: u128,
    pub destination_cells: u128,
    pub values: u128,
    pub products: u128,
    pub bytes: u128,
}

struct LowRankShape {
    left: u128,
    right: u128,
}

impl PayloadUsage {
    fn destination(&mut self, dst: &Region, limits: &Limits) -> Result<u128> {
        let cells = dst.cells()?;
        self.destination_cells = add(self.destination_cells, cells)?;
        bound(self.destination_cells, limits.cells, "destination cells")?;
        Ok(cells)
    }
    fn add_values(&mut self, n: u128, limits: &Limits) -> Result<()> {
        self.values = add(self.values, n)?;
        bound(self.values, limits.values, "aggregate F values")
    }
    fn copy(&mut self, src: &Region, dst: &Region, limits: &Limits) -> Result<()> {
        let source_cells = src.cells()?;
        bound(source_cells, limits.cells, "source cells")?;
        self.max_source_cells = self.max_source_cells.max(source_cells);
        self.destination(dst, limits)?;
        if !same_shape(src, dst) {
            return Err(Error::Invalid("Copy shape"));
        }
        Ok(())
    }
    fn low_rank(&mut self, dst: &Region, rank: u32, limits: &Limits) -> Result<LowRankShape> {
        let cells = self.destination(dst, limits)?;
        let [rows, cols] = dst.axes.as_slice() else {
            return Err(Error::Invalid("LowRankAdd destination rank"));
        };
        if rank == 0 {
            return Err(Error::Invalid("zero LowRankAdd rank"));
        }
        let rank = u128::from(rank);
        bound(rank, limits.rank, "LowRankAdd rank")?;
        self.max_rank = self.max_rank.max(rank);
        self.products = add(self.products, mul(cells, rank)?)?;
        bound(self.products, limits.products, "LowRankAdd products")?;
        let left = mul(axis_length(rows)?, rank)?;
        let right = mul(rank, axis_length(cols)?)?;
        self.add_values(add(add(left, right)?, 1)?, limits)?;
        Ok(LowRankShape { left, right })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditPayload {
    pub kind: Kind,
    pub rebase: bool,
    pub operations: Vec<Op>,
    pub recipe: Recipe,
}
impl EditPayload {
    /// Validate the operation order and the kind predicates that depend only
    /// on the operation tags. The remaining predicates use the realized state.
    fn check_operations(&self) -> Result<()> {
        if self.operations.is_empty() {
            return Err(Error::Invalid("empty operations"));
        }
        let count = self
            .operations
            .iter()
            .take_while(|op| op.change().is_some())
            .count();
        let change = self.operations[0].change();
        let ordinary = (self.operations.len() - count) as u128;
        if self.operations[count..]
            .iter()
            .any(|op| op.change().is_some())
        {
            return Err(Error::Invalid(
                "structural operation after ordinary operation",
            ));
        }
        check_changes(self.operations[..count].iter().filter_map(Op::change))?;
        if change.is_some_and(Change::requires_write) && ordinary == 0 {
            return Err(Error::Invalid("growth requires an ordinary write"));
        }
        if self.rebase
            && (ordinary == 0
                || self.operations[..count]
                    .iter()
                    .filter_map(Op::change)
                    .any(|change| !change.requires_write())
                || self.operations[count..]
                    .iter()
                    .any(|op| !matches!(op, Op::Replace { .. } | Op::LowRankAdd { .. })))
        {
            return Err(Error::Invalid(
                "rebase requires neutral structure and Replace or LowRankAdd",
            ));
        }
        let allowed = match self.kind {
            Kind::Add => !matches!(change, Some(Change::Release { .. })),
            Kind::Refine => {
                change.is_none()
                    && self
                        .operations
                        .iter()
                        .any(|op| matches!(op, Op::LowRankAdd { .. } | Op::Replace { .. }))
            }
            Kind::Replace => {
                change.is_none()
                    && self.operations.iter().any(|op| {
                        matches!(
                            op,
                            Op::Replace { .. }
                                | Op::Copy { .. }
                                | Op::Zero {
                                    target: ZeroTarget::Cells { .. }
                                }
                        )
                    })
            }
            Kind::Merge => {
                ordinary >= 2 || (ordinary >= 1 && matches!(change, Some(Change::Release { .. })))
            }
            Kind::Prune => matches!(change, Some(Change::Release { .. })),
        };
        if !allowed {
            return Err(Error::Invalid("kind predicate"));
        }
        Ok(())
    }

    /// Check the predicates that depend on the actual pre/post state. Call
    /// with the bit-change/zero-transition flags from ordinary writes.
    pub fn check_kind(
        &self,
        ordinary_bits_changed: bool,
        zero_to_nonzero: bool,
        old_size: u128,
        new_size: u128,
    ) -> Result<()> {
        self.check_operations()?;
        let change = self.operations[0].change();
        if change.is_some_and(Change::requires_write) && !ordinary_bits_changed {
            return Err(Error::Invalid("growth requires a bit-changing write"));
        }
        if self.kind == Kind::Add && change.is_none() && !zero_to_nonzero {
            return Err(Error::Invalid("Add requires a zero cell becoming nonzero"));
        }
        if self.kind == Kind::Prune && new_size >= old_size {
            return Err(Error::Invalid("Prune requires strict size reduction"));
        }
        Ok(())
    }

    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        Ok(self.encode_with_usage(limits)?.0)
    }
    pub fn encode_with_usage(&self, limits: &Limits) -> Result<(Vec<u8>, PayloadUsage)> {
        let mut out = Writer::new(limits.payload_bytes);
        let usage = self.write_inner(limits, &mut out)?;
        Ok((out.finish(), usage))
    }

    /// Encode exact canonical bytes into a caller-provided stream.
    pub fn write(&self, mut out: impl std::io::Write, limits: &Limits) -> Result<PayloadUsage> {
        self.write_inner(
            limits,
            &mut Writer::streaming(&mut out, limits.payload_bytes),
        )
    }

    pub fn usage(&self, limits: &Limits) -> Result<PayloadUsage> {
        self.write(std::io::sink(), limits)
    }

    fn write_inner(&self, limits: &Limits, out: &mut Writer) -> Result<PayloadUsage> {
        limits.validate()?;
        bound(
            self.operations.len() as u128,
            limits.operations,
            "operations",
        )?;
        self.check_operations()?;
        let recipe = self.recipe.encode_inner(limits)?;
        let mut usage = PayloadUsage {
            operations: self.operations.len() as u128,
            ..PayloadUsage::default()
        };
        out.u16(VERSION)?;
        out.u8(self.kind.tag())?;
        out.u8(u8::from(self.rebase))?;
        out.count(self.operations.len(), limits.operations)?;
        for op in &self.operations {
            op.write(out, limits, &mut usage)?;
        }
        out.raw(&recipe)?;
        usage.bytes = out.len();
        Ok(usage)
    }

    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        Self::read_sized(
            bytes,
            u64::try_from(bytes.len()).map_err(|_| Error::Limit("encoded bytes"))?,
            limits,
        )
    }

    /// Read one standalone object without allocating its complete wire image.
    pub fn read_sized(input: impl Read, length: u64, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::exact(input, length, limits.payload_bytes, |r| {
            Self::read_inner(r, limits)
        })
    }

    /// Decode a versioned payload from an enclosing reader.
    pub fn decode_from(reader: &mut Reader<'_>, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::embedded(reader, limits.payload_bytes, |r| {
            Self::read_inner(r, limits)
        })
    }

    /// Decode with the allowance that is still available in the prefix.
    /// An exhausted additive allowance is legal for an unused resource.
    pub(crate) fn decode_remaining(bytes: &[u8], limits: &Limits) -> Result<Self> {
        let length = u64::try_from(bytes.len()).map_err(|_| Error::Limit("encoded bytes"))?;
        wire::exact(bytes, length, limits.payload_bytes, |r| {
            Self::read_inner(r, limits)
        })
    }

    pub(crate) fn read_inner(reader: &mut WireReader<impl Read>, limits: &Limits) -> Result<Self> {
        wire::version(reader, VERSION)?;
        let kind = Kind::read(reader)?;
        let rebase = reader.bool()?;
        let mut usage = PayloadUsage::default();
        let n = wire::count(reader, limits.operations, 1)?;
        if n == 0 {
            return Err(Error::Invalid("empty operations"));
        }
        let mut operations = Vec::new();
        operations
            .try_reserve_exact(n)
            .map_err(|_| Error::Limit("allocation"))?;
        for _ in 0..n {
            operations.push(Op::read(reader, limits, &mut usage)?);
        }
        let recipe = reader.with_limit(limits.recipe_bytes, |r| Recipe::read_inner(r, limits))?;
        let payload = Self {
            kind,
            rebase,
            operations,
            recipe,
        };
        payload.check_operations()?;
        Ok(payload)
    }

    pub fn id(&self, limits: &Limits) -> Result<Hash> {
        Ok(self.id_and_usage(limits)?.0)
    }

    pub(crate) fn id_and_usage(&self, limits: &Limits) -> Result<(Hash, PayloadUsage)> {
        let mut hasher = Hasher::new(HashContext::EditPayload);
        let usage = self.write(&mut hasher, limits)?;
        Ok((hasher.finalize(), usage))
    }
}
