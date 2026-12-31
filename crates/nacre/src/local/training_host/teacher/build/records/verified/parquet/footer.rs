use crate::local::Verification as Verify;
use std::{collections::BTreeSet, ops::Range};

use super::{
    Code, IdType, Resources,
    compact::{BINARY, Compact, I32, I64, STRUCT, TRUE, Wire, required},
};

pub(super) struct Footer {
    pub(super) groups: Vec<Group>,
    pub(super) id_type: IdType,
    pub(super) rows: u64,
}

pub(super) struct Group {
    pub(super) rows: u64,
    pub(super) text: Chunk,
    pub(super) id: Option<Chunk>,
}

pub(super) struct Chunk {
    pub(super) range: Range<u64>,
    pub(super) data: u64,
    pub(super) dictionary: Option<u64>,
    pub(super) index: Option<u64>,
    pub(super) unpacked: u64,
    pub(super) snappy: bool,
    pub(super) optional: bool,
    pub(super) kind: IdType,
}

struct SchemaNode<'a> {
    name: &'a str,
    parent: Option<usize>,
    physical: Option<i64>,
    repeated: bool,
}

struct Branch<'a> {
    index: usize,
    left: u32,
    names: BTreeSet<&'a str>,
}

struct Projection {
    leaf: usize,
    kind: IdType,
    optional: bool,
}

struct Schema<'a> {
    nodes: Vec<SchemaNode<'a>>,
    leaves: Vec<usize>,
    text: Projection,
    id: Option<Projection>,
}

fn int(wire: Option<Wire<'_>>, kind: u8, resources: &Resources) -> Result<Option<i64>, Code> {
    wire.map(|wire| wire.int(kind, resources)).transpose()
}

fn uint(wire: Option<Wire<'_>>, kind: u8, resources: &Resources) -> Result<u64, Code> {
    nonnegative(required(wire)?.int(kind, resources)?)
}

fn nonnegative(number: i64) -> Result<u64, Code> {
    u64::try_from(number).map_err(|_| Verify::FooterInteger.refuse())
}

fn logical_type(wire: Wire<'_>, resources: &Resources) -> Result<IdType, Code> {
    let mut input = wire.input(STRUCT, resources)?;
    let mut fields = super::compact::Fields::default();
    let (id, kind) = fields
        .next(&mut input)?
        .ok_or_else(|| Verify::LogicalField.refuse())?;
    if kind != STRUCT {
        return Err(Verify::LogicalStruct.refuse());
    }
    let kind = match id {
        1 => {
            if fields_empty(&mut input)? {
                IdType::String
            } else {
                return Err(Verify::LogicalString.refuse());
            }
        }
        10 => {
            let mut fields = super::compact::Fields::default();
            let mut width = None;
            let mut signed = None;
            while let Some((id, kind)) = fields.next(&mut input)? {
                match (id, kind) {
                    (1, 3) => width = Some(input.i8()?),
                    (2, TRUE | super::compact::FALSE) => signed = Some(kind == TRUE),
                    (1 | 2, _) => return Err(Verify::LogicalInteger.refuse()),
                    _ => input.skip(kind)?,
                }
            }
            match (width, signed) {
                (Some(32), Some(true)) => IdType::Int32,
                (Some(64), Some(true)) => IdType::Int64,
                _ => return Err(Verify::LogicalWidth.refuse()),
            }
        }
        _ => return Err(Verify::LogicalType.refuse()),
    };
    if fields.next(&mut input)?.is_some() || input.remaining != 0 {
        return Err(Verify::LogicalEnd.refuse());
    }
    Ok(kind)
}

fn fields_empty(input: &mut Compact<'_, impl std::io::Read>) -> Result<bool, Code> {
    super::compact::Fields::default()
        .next(input)
        .map(|field| field.is_none())
}

fn projection(
    fields: &[Option<Wire<'_>>; 10],
    physical: Option<i64>,
    repetition: Option<i64>,
    leaf: usize,
    allow_int: bool,
    resources: &Resources,
) -> Result<Projection, Code> {
    let (kind, converted_match) = match physical {
        Some(6) => (IdType::String, 0),
        Some(1) if allow_int => (IdType::Int32, 17),
        Some(2) if allow_int => (IdType::Int64, 18),
        _ => return Err(Verify::PhysicalType.refuse()),
    };
    let optional = match repetition {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(Verify::Repetition.refuse()),
    };
    let converted = int(fields[5], I32, resources)?;
    let logical = fields[9]
        .map(|wire| logical_type(wire, resources))
        .transpose()?;
    if converted.is_some_and(|converted| converted != converted_match)
        || logical.is_some_and(|logical| logical != kind)
        || kind == IdType::String && converted.is_none() && logical.is_none()
        || fields[6].is_some()
        || fields[7].is_some()
    {
        return Err(Verify::Annotation.refuse());
    }
    Ok(Projection {
        leaf,
        kind,
        optional,
    })
}

fn schema<'a>(wire: Wire<'a>, text: &str, resources: &'a Resources) -> Result<Schema<'a>, Code> {
    let (count, mut input) = wire.list(STRUCT, resources)?;
    let mut nodes: Vec<SchemaNode<'_>> = Vec::new();
    let mut leaves = Vec::new();
    let mut branches: Vec<Branch<'_>> = Vec::new();
    let mut text_projection = None;
    let mut id = None;
    for index in 0..count as usize {
        let fields = input.fields::<10>()?;
        let physical = int(fields[0], I32, resources)?;
        let repetition = int(fields[2], I32, resources)?;
        let name = required(fields[3])?.text(resources)?;
        let children = u32::try_from(int(fields[4], I32, resources)?.unwrap_or(0))
            .map_err(|_| Verify::SchemaChildren.refuse())?;
        let parent = match branches.last_mut() {
            Some(branch) if branch.left != 0 => {
                resources.check(512)?;
                if !branch.names.insert(name) || !matches!(repetition, Some(0..=2)) {
                    return Err(Verify::SchemaName.refuse());
                }
                branch.left -= 1;
                Some(branch.index)
            }
            None if index == 0 && physical.is_none() && matches!(repetition, None | Some(0)) => {
                None
            }
            _ => return Err(Verify::SchemaRoot.refuse()),
        };
        let repeated = repetition == Some(2) || parent.is_some_and(|parent| nodes[parent].repeated);
        if matches!(physical, Some(7))
            && int(fields[1], I32, resources)?.is_none_or(|size| size <= 0)
        {
            return Err(Verify::FixedWidth.refuse());
        }
        if parent == Some(0) && matches!(name, "id") {
            id = Some(projection(
                &fields,
                physical,
                repetition,
                leaves.len(),
                true,
                resources,
            )?);
        }
        if parent == Some(0) && name == text {
            text_projection = Some(projection(
                &fields,
                physical,
                repetition,
                leaves.len(),
                false,
                resources,
            )?);
        }
        resources.vec_room(&mut nodes, 1)?;
        nodes.push(SchemaNode {
            name,
            parent,
            physical,
            repeated,
        });
        match physical {
            Some(0..=7) if children == 0 => {
                resources.vec_room(&mut leaves, 1)?;
                leaves.push(index);
            }
            None if children != 0 => {
                resources.vec_room(&mut branches, 1)?;
                branches.push(Branch {
                    index,
                    left: children,
                    names: BTreeSet::new(),
                });
            }
            None if index == 0 && count == 1 => {}
            _ => return Err(Verify::SchemaNode.refuse()),
        }
        while branches.last().is_some_and(|branch| branch.left == 0) {
            branches.pop();
        }
    }
    if !branches.is_empty() || input.remaining != 0 {
        return Err(Verify::SchemaEnd.refuse());
    }
    Ok(Schema {
        nodes,
        leaves,
        text: text_projection.ok_or_else(|| Verify::TextProjection.refuse())?,
        id,
    })
}

impl Schema<'_> {
    fn check_path(
        &self,
        mut leaf: usize,
        wire: Wire<'_>,
        resources: &Resources,
    ) -> Result<(), Code> {
        let (size, mut path) = wire.list(BINARY, resources)?;
        let mut reverse = Vec::new();
        while let Some(parent) = self.nodes[leaf].parent {
            resources.vec_room(&mut reverse, 1)?;
            reverse.push(self.nodes[leaf].name);
            leaf = parent;
        }
        if reverse.len() != size as usize {
            return Err(Verify::ColumnDepth.refuse());
        }
        for name in reverse.into_iter().rev() {
            if path.text()? != name {
                return Err(Verify::ColumnName.refuse());
            }
        }
        if path.remaining != 0 {
            return Err(Verify::ColumnPathEnd.refuse());
        }
        Ok(())
    }
}

fn extent(start: u64, length: u64, end: u64) -> Result<Range<u64>, Code> {
    let stop = start.checked_add(length).ok_or(Code::TooLarge)?;
    if start < 4 || stop > end {
        return Err(Verify::ColumnExtent.refuse());
    }
    Ok(start..stop)
}

fn index_extent(
    offset: Option<Wire<'_>>,
    length: Option<Wire<'_>>,
    end: u64,
    resources: &Resources,
) -> Result<(), Code> {
    match (offset, length) {
        (None, None) => {}
        (Some(_), Some(_)) => {
            extent(
                uint(offset, I64, resources)?,
                uint(length, I32, resources)?,
                end,
            )?;
        }
        _ => return Err(Verify::IndexExtent.refuse()),
    }
    Ok(())
}

struct ColumnMeta {
    range: Range<u64>,
    data: u64,
    dictionary: Option<u64>,
    index: Option<u64>,
    unpacked: u64,
    codec: u64,
}

impl ColumnMeta {
    fn project(self, projection: &Projection) -> Result<Chunk, Code> {
        let snappy = match self.codec {
            0 => false,
            1 => true,
            _ => return Err(Code::Unsupported),
        };
        Ok(Chunk {
            range: self.range,
            data: self.data,
            dictionary: self.dictionary,
            index: self.index,
            unpacked: self.unpacked,
            snappy,
            optional: projection.optional,
            kind: projection.kind,
        })
    }
}

fn column(
    fields: [Option<Wire<'_>>; 9],
    schema: &Schema<'_>,
    leaf: usize,
    group_rows: u64,
    end: u64,
    resources: &Resources,
) -> Result<ColumnMeta, Code> {
    if fields[0].is_some() || fields[7].is_some() || fields[8].is_some() {
        return Err(Verify::ColumnFields.refuse());
    }
    let chunk_offset = uint(fields[1], I64, resources)?;
    if chunk_offset != 0 && !(4..end).contains(&chunk_offset) {
        return Err(Verify::ColumnOffset.refuse());
    }
    index_extent(fields[3], fields[4], end, resources)?;
    index_extent(fields[5], fields[6], end, resources)?;
    let mut input = required(fields[2])?.input(STRUCT, resources)?;
    let meta = input.fields::<15>()?;
    let node = &schema.nodes[leaf];
    if Some(required(meta[0])?.int(I32, resources)?) != node.physical {
        return Err(Verify::ColumnType.refuse());
    }
    if let Some(path) = meta[2] {
        schema.check_path(leaf, path, resources)?;
    }
    let (encodings, mut encoding) = required(meta[1])?.list(I32, resources)?;
    for _ in 0..encodings {
        encoding.integer(I32)?;
    }
    let codec = uint(meta[3], I32, resources)?;
    let values = uint(meta[4], I64, resources)?;
    if values < group_rows || !node.repeated && values != group_rows {
        return Err(Verify::ColumnValues.refuse());
    }
    let unpacked = uint(meta[5], I64, resources)?;
    let stored = uint(meta[6], I64, resources)?;
    let data = uint(meta[8], I64, resources)?;
    let index = int(meta[9], I64, resources)?.map(nonnegative).transpose()?;
    let dictionary = int(meta[10], I64, resources)?
        .map(nonnegative)
        .transpose()?;
    if let Some(offset) = meta[13] {
        let start = uint(Some(offset), I64, resources)?;
        if let Some(length) = meta[14] {
            extent(start, uint(Some(length), I32, resources)?, end)?;
        } else if !(4..end).contains(&start) {
            return Err(Verify::BloomOffset.refuse());
        }
    } else if meta[14].is_some() {
        return Err(Verify::BloomLength.refuse());
    }
    let range =
        if stored == 0 && values == 0 && data == 0 && dictionary.is_none() && index.is_none() {
            4..4
        } else {
            let start = dictionary
                .into_iter()
                .chain(index)
                .chain([data])
                .min()
                .ok_or_else(|| Verify::ChunkStart.refuse())?;
            let range = extent(start, stored, end)?;
            if dictionary.is_some_and(|offset| offset >= data || !range.contains(&offset))
                || index.is_some_and(|offset| {
                    offset == data || Some(offset) == dictionary || !range.contains(&offset)
                })
                || !range.contains(&data) && !(stored == 0 && values == 0)
            {
                return Err(Verify::PageRanges.refuse());
            }
            range
        };
    Ok(ColumnMeta {
        range,
        data,
        index,
        dictionary,
        unpacked,
        codec,
    })
}

pub(super) fn read(
    raw: &[u8],
    end: u64,
    text: &str,
    resources: &Resources,
) -> Result<Footer, Code> {
    let mut input = Compact::new(raw, raw.len() as u64, resources);
    let meta = input.fields::<9>()?;
    if input.remaining != 0 || meta[7].is_some() || meta[8].is_some() {
        return Err(Verify::FooterFields.refuse());
    }
    if !matches!(uint(meta[0], I32, resources)?, 1 | 2) {
        return Err(Code::Unsupported);
    }
    let schema = schema(required(meta[1])?, text, resources)?;
    let rows = uint(meta[2], I64, resources)?;
    let (group_count, mut input) = required(meta[3])?.list(STRUCT, resources)?;
    let mut groups = Vec::new();
    let mut ranges = Vec::new();
    let mut total_rows = 0u64;
    for _ in 0..group_count {
        let group = input.fields::<7>()?;
        let size = uint(group[1], I64, resources)?;
        let group_rows = uint(group[2], I64, resources)?;
        total_rows = total_rows.checked_add(group_rows).ok_or(Code::TooLarge)?;
        let (cols, mut columns) = required(group[0])?.list(STRUCT, resources)?;
        if cols as usize != schema.leaves.len() {
            return Err(Verify::ColumnCount.refuse());
        }
        let mut stored = 0u64;
        let mut unpacked = 0u64;
        let mut text = None;
        let mut id = None;
        for (index, &leaf) in schema.leaves.iter().enumerate() {
            let col = column(
                columns.fields::<9>()?,
                &schema,
                leaf,
                group_rows,
                end,
                resources,
            )?;
            let length = col.range.end - col.range.start;
            stored = stored.checked_add(length).ok_or(Code::TooLarge)?;
            unpacked = unpacked.checked_add(col.unpacked).ok_or(Code::TooLarge)?;
            if length != 0 {
                resources.vec_room(&mut ranges, 1)?;
                ranges.push(col.range.clone());
            }
            if index == schema.text.leaf {
                text = Some(col.project(&schema.text)?);
            } else if let Some(projection) = &schema.id
                && index == projection.leaf
            {
                id = Some(col.project(projection)?);
            }
        }
        if size != unpacked
            || int(group[5], I64, resources)?
                .map(nonnegative)
                .transpose()?
                .is_some_and(|size| size != stored)
            || int(group[4], I64, resources)?
                .map(nonnegative)
                .transpose()?
                .is_some_and(|offset| offset != 0 && !(4..end).contains(&offset))
        {
            return Err(Verify::GroupSize.refuse());
        }
        resources.vec_room(&mut groups, 1)?;
        groups.push(Group {
            rows: group_rows,
            text: text.ok_or_else(|| Verify::GroupText.refuse())?,
            id,
        });
    }
    ranges.sort_unstable_by_key(|range| range.start);
    if total_rows != rows || ranges.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return Err(Verify::GroupRanges.refuse());
    }
    Ok(Footer {
        groups,
        id_type: schema.id.map_or(IdType::Absent, |id| id.kind),
        rows,
    })
}
