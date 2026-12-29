//! Deterministic safetensors sharding. Each shard has an ordinary aligned
//! safetensors header and contiguous little-endian payload. The writer seeks
//! to the known offsets so a weight and its scale need only be computed once.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

use nacre_model::{Config, TensorSpec};
use nacre_store::{
    Geometry, Hash, Manifest, PinnedVersion, Store, Tensor, validate_scored_bytes, verify_field,
    zero_hash,
};
use safetensors::{Dtype, tensor::Metadata};
use serde_json::{Value, json};

use crate::{
    Codec, Error, ExportStage, Result, element_count, fp8, index::MAX_FILE_BYTES, projection,
};

const MAX_HEADER_BYTES: usize = 100_000_000;
pub(crate) const MAX_SHARD_PAYLOAD_BYTES: u64 = MAX_FILE_BYTES - MAX_HEADER_BYTES as u64 - 8;
const IO_WORDS: usize = 16384;

#[derive(Debug)]
struct Part {
    name: String,
    shape: Vec<usize>,
    ordinal: Option<usize>,
    rows: Option<std::sync::Arc<[usize]>>,
    fp8: bool,
    bytes: u64,
}

fn scale_name(name: &str) -> String {
    format!(
        "{}.weight_scale_inv",
        name.strip_suffix(".weight").expect("quantized weight")
    )
}

fn byte_count(shape: &[usize], width: usize) -> Result<u64> {
    let bytes = (element_count(shape)? as u128) * (width as u128);
    if !(1..=MAX_FILE_BYTES as u128).contains(&bytes) {
        return Err(Error::Invalid("export tensor byte count"));
    }
    Ok(bytes as u64)
}

impl Part {
    fn new(name: String, shape: Vec<usize>, ordinal: Option<usize>, fp8: bool) -> Result<Self> {
        let mut bytes = byte_count(&shape, if fp8 { 1 } else { 4 })?;
        if fp8 {
            bytes = bytes
                .checked_add(byte_count(&fp8::scale_shape(shape[0], shape[1]), 4)?)
                .ok_or(Error::Invalid("FP8 tensor byte count"))?;
        }
        Ok(Self {
            name,
            shape,
            ordinal,
            rows: None,
            fp8,
            bytes,
        })
    }

    fn header_budget(&self) -> u128 {
        // Names are generated ASCII. 160 bytes per entry cover JSON syntax,
        // dtype, up to three u64 extents and two u64 offsets, and a delimiter.
        let mut bytes = self.name.len() as u128 + 160;
        if self.fp8 {
            bytes += scale_name(&self.name).len() as u128 + 160;
        }
        bytes
    }
}

#[derive(Debug)]
struct Entry {
    name: String,
    shape: Vec<usize>,
    dtype: Dtype,
    bytes: u64,
}

#[derive(Debug)]
pub(crate) struct Shard {
    parts: Vec<Part>,
    offsets: BTreeMap<String, u64>,
    header: Vec<u8>,
    pub length: u64,
    pub payload: u64,
}

impl Shard {
    fn new(parts: Vec<Part>) -> Result<Self> {
        let mut entries = Vec::new();
        for part in &parts {
            entries.push(Entry {
                name: part.name.clone(),
                shape: part.shape.clone(),
                dtype: if part.fp8 { Dtype::F8_E4M3 } else { Dtype::F32 },
                bytes: byte_count(&part.shape, if part.fp8 { 1 } else { 4 })?,
            });
            if part.fp8 {
                let scales = fp8::scale_shape(part.shape[0], part.shape[1]);
                entries.push(Entry {
                    name: scale_name(&part.name),
                    shape: scales.to_vec(),
                    dtype: Dtype::F32,
                    bytes: byte_count(&scales, 4)?,
                });
            }
        }
        // F32 first (including scales), then FP8, with bytewise name order
        // within the dtype. This also guarantees F32 alignment.
        entries.sort_by(|a, b| b.dtype.cmp(&a.dtype).then(a.name.cmp(&b.name)));
        let mut header = BTreeMap::new();
        header.insert("__metadata__".to_owned(), json!({"format": "pt"}));
        let mut offsets = BTreeMap::new();
        let mut offset = 0u128;
        for entry in entries {
            let end = offset
                .checked_add(u128::from(entry.bytes))
                .ok_or(Error::Invalid("shard offset"))?;
            if end > u128::from(MAX_FILE_BYTES) {
                return Err(Error::Invalid("shard payload limit"));
            }
            offsets.insert(entry.name.clone(), offset as u64);
            let mut descriptor = json!({"dtype": entry.dtype, "shape": entry.shape, "data_offsets": [offset as u64, end as u64]});
            descriptor.sort_all_objects();
            if header.insert(entry.name, descriptor).is_some() {
                return Err(Error::Invalid("duplicate physical tensor name"));
            }
            offset = end;
        }
        let mut bytes = serde_json::to_vec(&header)?;
        let aligned = bytes
            .len()
            .checked_next_multiple_of(8)
            .ok_or(Error::Invalid("safetensors header length"))?;
        if aligned > MAX_HEADER_BYTES {
            return Err(Error::Invalid("safetensors header length"));
        }
        bytes.resize(aligned, b' ');
        let length = 8u128 + aligned as u128 + offset;
        if length > u128::from(MAX_FILE_BYTES) {
            return Err(Error::Invalid("shard file size"));
        }
        let mut header = (aligned as u64).to_le_bytes().to_vec();
        header.extend_from_slice(&bytes);
        Ok(Self {
            parts,
            offsets,
            header,
            length: length as u64,
            payload: offset as u64,
        })
    }

    fn location(&self, name: &str) -> u64 {
        // Checked by the constructor as one complete file length.
        self.header.len() as u64 + self.offsets[name]
    }

    pub fn write(&self, file: &mut File, version: &PinnedVersion) -> Result<()> {
        file.set_len(self.length)?;
        let mut writer = BufWriter::with_capacity(IO_WORDS * 4, file);
        writer.write_all(&self.header)?;
        for part in &self.parts {
            let source = part
                .ordinal
                .map(|ordinal| &version.manifest().tensors()[ordinal]);
            if part.fp8 {
                self.write_fp8(&mut writer, part, version.store(), source)?;
            } else if let Some(tensor) = source {
                if let Some(rows) = &part.rows {
                    write_f32_rows(
                        &mut writer,
                        self.location(&part.name),
                        version.store(),
                        tensor,
                        rows,
                    )?;
                    continue;
                }
                write_f32_tensor(
                    &mut writer,
                    self.location(&part.name),
                    &part.shape,
                    version.store(),
                    tensor.geometry(),
                    tensor.chunks(),
                )?;
            }
            // File extension initializes all unassigned padding to +0.
        }
        writer.flush()?;
        Ok(())
    }

    fn write_fp8(
        &self,
        writer: &mut (impl Write + Seek),
        part: &Part,
        store: &Store,
        source: Option<&Tensor>,
    ) -> Result<()> {
        let [rows, cols] = [part.shape[0], part.shape[1]];
        let scale_cols = cols.div_ceil(fp8::BLOCK);
        // Missing padded experts and synthesized positive-zero tensors need
        // only their unit scales; their code payload is already zero-filled.
        let mut all_zero = true;
        if let Some(tensor) = source {
            for (j, &digest) in tensor.chunks().iter().enumerate() {
                if digest != zero_hash(tensor.geometry().chunk_elements(j)?)? {
                    all_zero = false;
                    break;
                }
            }
        }
        if all_zero {
            writer.seek(SeekFrom::Start(self.location(&scale_name(&part.name))))?;
            return write_values(
                writer,
                std::iter::repeat_n(1.0, rows.div_ceil(fp8::BLOCK) * scale_cols),
            );
        }
        // A row band has exactly the same 128x128 block boundaries as a
        // complete matrix, including its partially filled final band.
        for first in (0..rows).step_by(fp8::BLOCK) {
            let height = (rows - first).min(fp8::BLOCK);
            let mut values = Vec::new();
            let count = element_count(&[height, cols])?;
            values
                .try_reserve_exact(count)
                .map_err(|_| Error::Invalid("FP8 band allocation"))?;
            values.resize(count, 0.0);
            if let Some(tensor) = source {
                read_band(
                    store,
                    tensor.geometry(),
                    tensor.chunks(),
                    first,
                    height,
                    cols,
                    &mut values,
                )?;
            }
            let encoded = fp8::quantize_fp8(&values, height, cols)?;
            writer.seek(SeekFrom::Start(
                self.location(&part.name) + (first * cols) as u64,
            ))?;
            writer.write_all(&encoded.codes)?;
            writer.seek(SeekFrom::Start(
                self.location(&scale_name(&part.name))
                    + ((first / fp8::BLOCK) * scale_cols * 4) as u64,
            ))?;
            write_values(writer, encoded.scales.into_iter())?;
        }
        Ok(())
    }

    /// Equality includes the actual header (names, physical shape, dtype,
    /// offsets and scale companions) and every ordered canonical field and
    /// logical geometry. Stable names distinguish relocated expert rows.
    fn same_content(&self, other: &Self, target: &Manifest, source: &Manifest) -> bool {
        if self.header != other.header || self.parts.len() != other.parts.len() {
            return false;
        }
        let old: BTreeMap<_, _> = other
            .parts
            .iter()
            .map(|part| (&part.name, part.ordinal))
            .collect();
        self.parts
            .iter()
            .all(|part| match (part.ordinal, old.get(&part.name)) {
                (Some(a), Some(Some(b))) => target.tensors()[a] == source.tensors()[*b],
                (None, Some(None)) => true,
                _ => false,
            })
    }
}

/// Visit contiguous pieces of a canonical chunk in its on-disk order. The
/// physical safetensors row stride can be larger than the canonical stride.
fn visit_runs(
    geometry: &Geometry,
    chunk: usize,
    physical: &[usize],
    mut visit: impl FnMut(usize, usize, usize) -> Result<()>,
) -> Result<()> {
    let mut offset = 0;
    for range in geometry.chunk_runs(chunk)? {
        if let [_, cols] = geometry.shape()
            && *cols != physical[1]
        {
            let mut logical = range.start;
            while logical < range.end {
                let col = logical % cols;
                let count = (range.end - logical).min(cols - col);
                visit(offset, logical / cols * physical[1] + col, count)?;
                offset += count;
                logical += count;
            }
        } else {
            visit(offset, range.start, range.len())?;
            offset += range.len();
        }
    }
    Ok(())
}

fn write_f32_tensor(
    writer: &mut (impl Write + Seek),
    start: u64,
    physical: &[usize],
    store: &Store,
    geometry: &Geometry,
    chunks: &[Hash],
) -> Result<()> {
    for (j, &digest) in chunks.iter().enumerate() {
        let length = geometry.chunk_elements(j)?;
        if digest == zero_hash(length)? {
            continue;
        }
        let bytes = store.read_field(digest, length)?;
        visit_runs(geometry, j, physical, |offset, position, count| {
            writer.seek(SeekFrom::Start(start + position as u64 * 4))?;
            writer.write_all(&bytes[offset * 4..(offset + count) * 4])?;
            Ok(())
        })?;
    }
    Ok(())
}

/// Copy selected router rows from canonical chunks into compact F32 positions.
fn write_f32_rows(
    writer: &mut (impl Write + Seek),
    start: u64,
    store: &Store,
    tensor: &Tensor,
    rows: &[usize],
) -> Result<()> {
    let shape = tensor.shape();
    let stride = shape.get(1).copied().unwrap_or(1);
    let geometry = tensor.geometry();
    for (j, &digest) in tensor.chunks().iter().enumerate() {
        let size = geometry.chunk_elements(j)?;
        if digest == zero_hash(size)? {
            continue;
        }
        let mut bytes = None;
        let mut offset = 0;
        for range in geometry.chunk_runs(j)? {
            let mut position = range.start;
            while position < range.end {
                let col = position % stride;
                let count = (range.end - position).min(stride - col);
                if let Ok(row) = rows.binary_search(&(position / stride)) {
                    let raw = match &bytes {
                        Some(raw) => raw,
                        None => bytes.insert(store.read_field(digest, size)?),
                    };
                    writer.seek(SeekFrom::Start(start + (row * stride + col) as u64 * 4))?;
                    writer.write_all(&raw[offset * 4..(offset + count) * 4])?;
                }
                position += count;
                offset += count;
            }
        }
    }
    Ok(())
}

fn read_f32_tensor(
    reader: &mut (impl Read + Seek),
    start: u64,
    physical: &[usize],
    store: &Store,
    geometry: &Geometry,
    chunks: &[Hash],
) -> Result<()> {
    for (j, &digest) in chunks.iter().enumerate() {
        let length = geometry.chunk_elements(j)?;
        let mut bytes = vec![0; length * 4];
        visit_runs(geometry, j, physical, |offset, position, count| {
            reader.seek(SeekFrom::Start(start + position as u64 * 4))?;
            reader.read_exact(&mut bytes[offset * 4..(offset + count) * 4])?;
            Ok(())
        })?;
        if digest == zero_hash(length)? {
            if bytes.iter().any(|&byte| byte != 0) {
                return Err(Error::Invalid("export zero field differs from manifest"));
            }
        } else {
            verify_field(digest, length, &bytes)?;
            validate_scored_bytes(&bytes)?;
            store.put_field(&bytes)?;
        }
    }
    Ok(())
}

/// Fill one FP8 row band from canonical fields. For tiled tensors each tile is read
/// once per band, then its row runs are scattered into logical row order.
/// For linear tensors only the chunks intersecting this band are read.
fn read_band(
    store: &Store,
    geometry: &Geometry,
    chunks: &[Hash],
    first: usize,
    height: usize,
    physical_cols: usize,
    values: &mut [f32],
) -> Result<()> {
    let rows = geometry.shape()[0];
    let cols = geometry.shape()[1];
    let end = (first + height).min(rows);
    if first >= end {
        return Ok(());
    }
    let range = first * cols..end * cols;
    let mut visit = |j: usize| -> Result<()> {
        let digest = chunks[j];
        let length = geometry.chunk_elements(j)?;
        if digest == zero_hash(length)? {
            return Ok(());
        }
        let bytes = store.read_field(digest, length)?;
        let words = bytes.as_chunks::<4>().0;
        let mut offset = 0;
        for run in geometry.chunk_runs(j)? {
            let mut logical = range.start.max(run.start);
            let end = range.end.min(run.end);
            while logical < end {
                let col = logical % cols;
                let count = (end - logical).min(cols - col);
                let src = offset + logical - run.start;
                let dst = (logical / cols - first) * physical_cols + col;
                for (value, word) in values[dst..dst + count]
                    .iter_mut()
                    .zip(&words[src..src + count])
                {
                    *value = f32::from_le_bytes(*word);
                }
                logical += count;
            }
            offset += run.len();
        }
        Ok(())
    };
    if geometry.is_tiled() {
        let side = nacre_store::TILE_SIDE;
        for band in first / side..=(end - 1) / side {
            for col in (0..cols).step_by(side) {
                let (chunk, _) = geometry.locate((band * side * cols + col) as u128)?;
                visit(chunk)?;
            }
        }
    } else {
        let (begin_chunk, _) = geometry.locate(range.start as u128)?;
        let (end_chunk, _) = geometry.locate((range.end - 1) as u128)?;
        for chunk in begin_chunk..=end_chunk {
            visit(chunk)?;
        }
    }
    Ok(())
}

fn check_zeros(reader: &mut (impl Read + Seek), start: u64, words: usize) -> Result<()> {
    reader.seek(SeekFrom::Start(start))?;
    let mut buffer = [0; IO_WORDS * 4];
    let mut remaining = words * 4;
    while remaining != 0 {
        let n = remaining.min(buffer.len());
        reader.read_exact(&mut buffer[..n])?;
        if buffer[..n].iter().any(|&byte| byte != 0) {
            return Err(Error::Invalid("nonzero export padding"));
        }
        remaining -= n;
    }
    Ok(())
}

fn check_padding(
    reader: &mut (impl Read + Seek),
    start: u64,
    logical: &[usize],
    physical: &[usize],
) -> Result<()> {
    if logical == physical {
        return Ok(());
    }
    match logical {
        [length] => check_zeros(reader, start + *length as u64 * 4, physical[0] - length),
        [rows, cols] => {
            let stride = physical[1];
            if stride != *cols {
                for row in 0..*rows {
                    check_zeros(
                        reader,
                        start + (row * stride + cols) as u64 * 4,
                        stride - cols,
                    )?;
                }
            }
            check_zeros(
                reader,
                start + (rows * stride) as u64 * 4,
                (physical[0] - rows) * stride,
            )
        }
        _ => Err(Error::Invalid("unsupported padding geometry")),
    }
}

fn write_values(writer: &mut impl Write, values: impl Iterator<Item = f32>) -> Result<()> {
    let mut buffer = Vec::with_capacity(IO_WORDS * 4);
    for value in values {
        buffer.extend_from_slice(&value.to_le_bytes());
        if buffer.len() == IO_WORDS * 4 {
            writer.write_all(&buffer)?;
            buffer.clear();
        }
    }
    writer.write_all(&buffer)?;
    Ok(())
}

#[derive(Debug)]
pub(crate) struct Plan {
    pub shards: Vec<Shard>,
    pub tensor_index: Vec<u8>,
}

pub(crate) fn shard_name(number: usize, total: usize) -> String {
    format!("model-{:05}-of-{:05}.safetensors", number + 1, total)
}

impl Plan {
    pub fn new<'a>(
        config: &Config,
        table: impl IntoIterator<Item = &'a TensorSpec>,
        codec: Codec,
        target: u64,
    ) -> Result<Self> {
        let mapping = projection::tensor_mapping(config, table)?;
        Self::mapped(
            config,
            mapping.into_iter().enumerate(),
            codec,
            target,
            &BTreeMap::new(),
        )
    }

    pub(crate) fn mapped(
        config: &Config,
        mapping: impl IntoIterator<Item = (usize, projection::Mapping)>,
        codec: Codec,
        target: u64,
        rows: &BTreeMap<usize, std::sync::Arc<[usize]>>,
    ) -> Result<Self> {
        if !(1..=MAX_SHARD_PAYLOAD_BYTES).contains(&target) {
            return Err(Error::Invalid("shard payload target"));
        }
        let excluded = if codec == Codec::Fp8 {
            projection::exclusions(config)
        } else {
            Default::default()
        };
        let mut shards = Vec::new();
        let mut pending = Vec::new();
        let mut payload = 0u128;
        let mut header_budget = 64u128;
        let padding = projection::padding_experts(config);
        let items = mapping
            .into_iter()
            .map(|(ordinal, tensor)| (tensor.name, tensor.shape, Some(ordinal)))
            .chain(padding.map(|(name, shape)| (name, shape, None)));
        for (name, shape, ordinal) in items {
            let fp8 = codec == Codec::Fp8 && projection::quantized(&name, &shape, &excluded);
            let mut part = Part::new(name, shape, ordinal, fp8)?;
            part.rows = ordinal.and_then(|ordinal| rows.get(&ordinal).cloned());
            let new_header = part.header_budget();
            if !pending.is_empty()
                && (payload + u128::from(part.bytes) > u128::from(target)
                    || header_budget + new_header > MAX_HEADER_BYTES as u128 - 7)
            {
                shards.push(Shard::new(std::mem::take(&mut pending))?);
                payload = 0;
                header_budget = 64;
            }
            payload += u128::from(part.bytes);
            header_budget += new_header;
            pending.push(part);
        }
        if !pending.is_empty() {
            shards.push(Shard::new(pending)?);
        }
        if shards.is_empty() {
            return Err(Error::Invalid("export shard count"));
        }
        let total_size = shards
            .iter()
            .map(|shard| u128::from(shard.payload))
            .sum::<u128>();
        let mut weight_map = BTreeMap::new();
        for (number, shard) in shards.iter().enumerate() {
            let filename = shard_name(number, shards.len());
            for name in shard.offsets.keys() {
                if weight_map.insert(name.clone(), filename.clone()).is_some() {
                    return Err(Error::Invalid("duplicate tensor across shards"));
                }
            }
        }
        let size = u64::try_from(total_size).map_err(|_| Error::Invalid("total export payload"))?;
        let json = json!({"metadata": {"total_size": size}, "weight_map": weight_map});
        let tensor_index = crate::json_bytes(json)?;
        Ok(Self {
            shards,
            tensor_index,
        })
    }

    pub(crate) fn payload_bytes(&self) -> u128 {
        self.shards
            .iter()
            .map(|shard| u128::from(shard.payload))
            .sum()
    }

    pub fn matching_shards(
        &self,
        target: &Manifest,
        source: &Manifest,
        source_plan: &Self,
    ) -> Vec<(usize, usize)> {
        // The lexically first physical key uniquely names a shard even if
        // table order or the total number of shards changed across versions.
        let previous: BTreeMap<_, _> = source_plan
            .shards
            .iter()
            .enumerate()
            .map(|(i, shard)| {
                (
                    shard.offsets.first_key_value().expect("nonempty shard").0,
                    i,
                )
            })
            .collect();
        self.shards
            .iter()
            .enumerate()
            .filter_map(move |(number, shard)| {
                let old =
                    *previous.get(shard.offsets.first_key_value().expect("nonempty shard").0)?;
                shard
                    .same_content(&source_plan.shards[old], target, source)
                    .then_some((number, old))
            })
            .collect()
    }

    pub fn capacity_memory(&self) -> u128 {
        let band = self
            .shards
            .iter()
            .flat_map(|shard| &shard.parts)
            .filter(|part| part.fp8)
            .map(|part| {
                let height = part.shape[0].min(fp8::BLOCK) as u128;
                let cols = part.shape[1];
                5 * height * cols as u128 + 4 * cols.div_ceil(fp8::BLOCK) as u128
            })
            .max()
            .unwrap_or(0);
        let metadata = self
            .shards
            .iter()
            .map(|shard| shard.header.capacity() as u128 + shard.parts.len() as u128 * 192)
            .sum::<u128>()
            + self.tensor_index.capacity() as u128;
        metadata + band + (IO_WORDS * 4 + 262_144) as u128
    }

    pub fn write(
        &self,
        folder: &Path,
        version: &PinnedVersion,
        reuse: Option<&crate::Reuse<'_>>,
        progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
    ) -> Result<()> {
        for (number, shard) in self.shards.iter().enumerate() {
            let name = shard_name(number, self.shards.len());
            if let Some(reuse) = reuse
                && let Some(record) = reuse.files.get(name.as_str())
            {
                crate::folder::reuse_file(reuse.folder, record, folder, &name, progress)?;
            } else {
                crate::folder::write_file(
                    folder,
                    &name,
                    |file| shard.write(file, version),
                    progress,
                )?;
            }
        }
        Ok(())
    }
}

/// Invert the manifest projection using the source writer's own shard map.
/// Shard names, boundaries, and offsets belong to the derivative.
pub(crate) fn read_f32(
    folder: &Path,
    index: &crate::ExportIndex,
    manifest: &Manifest,
    store: &Store,
) -> Result<()> {
    use crate::folder::{FIXED_FILES, TENSOR_INDEX_FILE, record, verified_file};

    let file = verified_file(folder, record(index, TENSOR_INDEX_FILE)?)?;
    let tensor_index: Value = serde_json::from_reader(BufReader::new(file))?;
    let names = tensor_index["weight_map"]
        .as_object()
        .ok_or(Error::Invalid("missing tensor index weight map"))?;
    let config = manifest.config();
    let mapping = projection::tensor_mapping(config, manifest.tensors().iter().map(Tensor::spec))?;
    let canonical = mapping
        .into_iter()
        .zip(manifest.tensors())
        .map(|(mapping, tensor)| (mapping.name, mapping.shape, Some(tensor)));
    let padding = projection::padding_experts(config).map(|(name, shape)| (name, shape, None));
    let mut shards = BTreeMap::<_, Vec<_>>::new();
    let mut tensors = 0;
    for (name, shape, tensor) in canonical.chain(padding) {
        let path = names
            .get(&name)
            .and_then(Value::as_str)
            .filter(|path| !FIXED_FILES.contains(path))
            .ok_or(Error::Invalid("missing or invalid shard in tensor index"))?;
        shards.entry(path).or_default().push((name, shape, tensor));
        tensors += 1;
    }
    if tensors != names.len() || shards.len() + FIXED_FILES.len() != index.files.as_slice().len() {
        return Err(Error::Invalid("unexpected indexed files or tensors"));
    }
    let mut payload = 0u128;
    for (path, parts) in shards {
        let record = record(index, path)?;
        let mut reader = BufReader::with_capacity(IO_WORDS * 4, verified_file(folder, record)?);
        let mut length = [0; 8];
        reader.read_exact(&mut length)?;
        let length = u64::from_le_bytes(length);
        if length > MAX_HEADER_BYTES as u64 || length + 8 > record.length {
            return Err(Error::Invalid("safetensors header length"));
        }
        let mut bytes = vec![0; length as usize];
        reader.read_exact(&mut bytes)?;
        let metadata: Metadata = serde_json::from_slice(&bytes)?;
        let start = 8 + length;
        if metadata.data_len() as u64 != record.length - start
            || metadata.tensors().len() != parts.len()
        {
            return Err(Error::Invalid("safetensors payload length or tensor count"));
        }
        payload += metadata.data_len() as u128;
        for (name, shape, tensor) in parts {
            let info = metadata
                .info(&name)
                .filter(|info| info.dtype == Dtype::F32 && info.shape == shape)
                .ok_or(Error::Invalid("safetensors tensor name, dtype or shape"))?;
            let offset = start + info.data_offsets.0 as u64;
            if let Some(tensor) = tensor {
                check_padding(&mut reader, offset, tensor.shape(), &shape)?;
                read_f32_tensor(
                    &mut reader,
                    offset,
                    &shape,
                    store,
                    tensor.geometry(),
                    tensor.chunks(),
                )?;
            } else {
                check_zeros(&mut reader, offset, element_count(&shape)?)?;
            }
        }
    }
    if let Some(size) = tensor_index["metadata"].get("total_size")
        && size.as_u64().map(u128::from) != Some(payload)
    {
        return Err(Error::Invalid("tensor index total size"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn tensor_index_map(bytes: &[u8]) -> BTreeMap<String, String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    serde_json::from_value(value["weight_map"].clone()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Scratch;
    use nacre_store::TILE_SIDE;
    use std::io::Cursor;

    #[test]
    fn streams_across_row_and_column_tile_boundaries() {
        let scratch = Scratch::new();
        let source = Store::open(scratch.join("source")).unwrap();
        let dest = Store::open(scratch.join("imported")).unwrap();
        // Two complete bands with the production 2048-column layout; this
        // exercises the identical streaming code used for both vocabulary
        // matrices without allocating the rest of the 40 GB model.
        for geometry in [
            Geometry::tiled_bands(2).unwrap(),
            Geometry::tiled_columns(2, 768).unwrap(),
        ] {
            let columns = geometry.shape()[1];
            let count = geometry.elements() as usize;
            let mut values = (0..count)
                .map(|i| {
                    let row = i / columns;
                    let col = i % columns;
                    ((row * 17 + col * 31) % 2048) as f32 / 256.0 - 4.0
                })
                .collect::<Vec<_>>();
            for (row, col, word) in [
                (255, 255, 0x80000000),
                (255, 256, 1),
                (256, 255, 0x807fffff),
                (256, 256, 0x3f800000),
                (127, 511, 0x40000000),
                (128, 512, 0x40400000),
            ] {
                values[row * columns + col] = f32::from_bits(word);
            }
            let chunks = (0..geometry.chunk_count())
                .map(|j| {
                    source
                        .put_field(&geometry.gather(j, &values).unwrap())
                        .unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(chunks.len(), 2 * columns / TILE_SIDE);
            let physical = geometry.shape();
            let mut file = Cursor::new(vec![0; count * 4]);
            write_f32_tensor(&mut file, 0, physical, &source, &geometry, &chunks).unwrap();
            for (word, value) in file.get_ref().as_chunks::<4>().0.iter().zip(&values) {
                assert_eq!(u32::from_le_bytes(*word), value.to_bits());
            }
            read_f32_tensor(&mut file, 0, physical, &dest, &geometry, &chunks).unwrap();
            for (j, &digest) in chunks.iter().enumerate() {
                assert_eq!(
                    dest.read_field(digest, geometry.chunk_elements(j).unwrap())
                        .unwrap(),
                    geometry.gather(j, &values).unwrap()
                );
            }
            // A derivative using 128-row stripes must see the same logical words
            // on both sides of each 256-row band and every 256-column tile.
            for first in (0..2 * TILE_SIDE).step_by(fp8::BLOCK) {
                let mut band = vec![0.0; fp8::BLOCK * columns];
                read_band(
                    &dest,
                    &geometry,
                    &chunks,
                    first,
                    fp8::BLOCK,
                    columns,
                    &mut band,
                )
                .unwrap();
                assert!(
                    band.iter()
                        .zip(&values[first * columns..])
                        .all(|(a, b)| a.to_bits() == b.to_bits())
                );
            }
        }
    }
}
