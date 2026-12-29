use std::collections::HashMap;
use std::io::{Read, Write};
use std::ops::Range;
use std::sync::{Mutex, OnceLock};

use nacre_codec::{HashContext, h};
pub use nacre_model::{CHUNK_ELEMENTS, MAX_CHUNK_REFS};
use nacre_model::{Profile, tensor_chunk_count};

use crate::wire::{Input, count};
use crate::{Error, FORMAT, Hash, Result, add, host, mul};

pub const CHUNK_BYTES: usize = CHUNK_ELEMENTS * 4;
pub const TILE_SIDE: usize = 256;
pub const TILES_PER_BAND: usize = 8;
pub const VOCAB_ROWS: usize = 154_880;
/// Constants for the historical row-band geometry.
pub const VOCAB_COLUMNS: usize = 2_048;
pub const VOCAB_ROW_BANDS: usize = VOCAB_ROWS / TILE_SIDE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TileOrder {
    RowBand,
    ColumnBand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChunkLayout {
    Linear,
    VocabularyTile { band: usize, column_tile: usize },
}

/// Canonical tensor geometry, independent of weights and of the manifest's ordinal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    shape: [usize; 3],
    rank: usize,
    elements: u128,
    chunks: usize,
    order: Option<TileOrder>,
}

impl Geometry {
    pub fn new(profile: Profile, name: &str, shape: &[usize]) -> Result<Self> {
        let format = if profile == Profile::Nacre { 2 } else { 1 };
        Self::for_manifest(format, profile, name, shape)
    }

    pub fn for_manifest(
        format: u16,
        profile: Profile,
        name: &str,
        shape: &[usize],
    ) -> Result<Self> {
        if !matches!((format, profile), (1, _) | (2, Profile::Nacre)) {
            return Err(Error::Invalid("tensor format and profile"));
        }
        if profile == Profile::Nacre && matches!(name, "embed_tokens.weight" | "lm_head.weight") {
            match (format, shape) {
                (1, [VOCAB_ROWS, VOCAB_COLUMNS]) => Self::tiled_bands(VOCAB_ROW_BANDS),
                (2, [VOCAB_ROWS, width])
                    if (512..=nacre_model::MAX_DIMENSION).contains(width)
                        && width.is_multiple_of(TILE_SIDE) =>
                {
                    Self::tiled_columns(VOCAB_ROW_BANDS, *width)
                }
                _ => Err(Error::Invalid("profile 0 vocabulary shape or format")),
            }
        } else {
            Self::linear(shape)
        }
    }

    pub fn linear(shape: &[usize]) -> Result<Self> {
        let chunks = tensor_chunk_count(shape).map_err(|error| match error {
            nacre_model::Error::InvalidConfig(_) => Error::Invalid("tensor shape"),
            nacre_model::Error::Capacity(_) => Error::Limit("per-tensor chunks"),
            error => error.into(),
        })?;
        let elements = shape.iter().try_fold(1, |n, &d| mul(n, d as u128))?;
        // The manifest shape check above admits ranks one through three.
        let rank = shape.len();
        let mut axes = [0; 3];
        axes[..rank].copy_from_slice(shape);
        Ok(Self {
            shape: axes,
            rank,
            elements,
            chunks: host(chunks)?,
            order: None,
        })
    }

    /// Geometry of a whole-band prefix of a vocabulary matrix, useful for
    /// testing or processing a bounded portion of a full tiled tensor.
    /// This helper uses the historical row-band order.
    pub fn tiled_bands(bands: usize) -> Result<Self> {
        Self::tiled(bands, VOCAB_COLUMNS, TileOrder::RowBand)
    }

    /// Format-2 order for all or a bounded prefix of vocabulary rows.
    pub fn tiled_columns(bands: usize, width: usize) -> Result<Self> {
        Self::tiled(bands, width, TileOrder::ColumnBand)
    }

    fn tiled(bands: usize, width: usize, order: TileOrder) -> Result<Self> {
        if !(1..=VOCAB_ROW_BANDS).contains(&bands)
            || !(512..=nacre_model::MAX_DIMENSION).contains(&width)
            || !width.is_multiple_of(TILE_SIDE)
        {
            return Err(Error::Invalid("vocabulary bands"));
        }
        let mut geometry = Self::linear(&[bands * TILE_SIDE, width])?;
        geometry.order = Some(order);
        Ok(geometry)
    }

    /// The manifest version of a vocabulary tile layout, if tiled.
    pub fn vocabulary_format(&self) -> Option<u16> {
        self.order.map(|order| match order {
            TileOrder::RowBand => 1,
            TileOrder::ColumnBand => 2,
        })
    }

    pub(crate) fn appends_column_band_to(&self, before: &Self) -> bool {
        self.order == Some(TileOrder::ColumnBand)
            && self.order == before.order
            && self.shape[0] == before.shape[0]
            && self.shape[1] > before.shape[1]
    }

    pub fn shape(&self) -> &[usize] {
        &self.shape[..self.rank]
    }
    pub fn elements(&self) -> u128 {
        self.elements
    }
    pub fn chunk_count(&self) -> usize {
        self.chunks
    }
    pub fn is_tiled(&self) -> bool {
        self.order.is_some()
    }

    pub fn chunk_elements(&self, chunk: usize) -> Result<usize> {
        if chunk >= self.chunks {
            return Err(Error::Invalid("chunk index"));
        }
        let start = mul(chunk as u128, CHUNK_ELEMENTS as u128)?;
        host((self.elements - start).min(CHUNK_ELEMENTS as u128))
    }
    pub fn layout(&self, chunk: usize) -> Result<ChunkLayout> {
        self.chunk_elements(chunk)?;
        Ok(match self.order {
            Some(TileOrder::RowBand) => ChunkLayout::VocabularyTile {
                band: chunk / TILES_PER_BAND,
                column_tile: chunk % TILES_PER_BAND,
            },
            Some(TileOrder::ColumnBand) => {
                let bands = self.shape[0] / TILE_SIDE;
                ChunkLayout::VocabularyTile {
                    band: chunk % bands,
                    column_tile: chunk / bands,
                }
            }
            None => ChunkLayout::Linear,
        })
    }

    /// Convert global last-index-fastest coordinates to a logical element index.
    pub fn logical_index(&self, coordinates: &[usize]) -> Result<u128> {
        if coordinates.len() != self.rank {
            return Err(Error::Invalid("coordinate rank"));
        }
        coordinates
            .iter()
            .zip(self.shape())
            .try_fold(0, |index, (&i, &dim)| {
                if i >= dim {
                    return Err(Error::Invalid("coordinate"));
                }
                add(mul(index, dim as u128)?, i as u128)
            })
    }

    pub fn coordinates(&self, mut index: u128) -> Result<Vec<usize>> {
        if index >= self.elements {
            return Err(Error::Invalid("logical index"));
        }
        let mut coordinates = vec![0; self.rank];
        for (coordinate, &dim) in coordinates.iter_mut().zip(self.shape()).rev() {
            *coordinate = host(index % dim as u128)?;
            index /= dim as u128;
        }
        Ok(coordinates)
    }

    /// Map a logical element index to (local chunk, in-chunk element offset).
    pub fn locate(&self, index: u128) -> Result<(usize, usize)> {
        if index >= self.elements {
            return Err(Error::Invalid("logical index"));
        }
        if !self.is_tiled() {
            return Ok((
                host(index / CHUNK_ELEMENTS as u128)?,
                host(index % CHUNK_ELEMENTS as u128)?,
            ));
        }
        let width = self.shape[1] as u128;
        let (row, col) = (index / width, index % width);
        let side = TILE_SIDE as u128;
        let chunk = match self.order {
            Some(TileOrder::RowBand) => add(mul(row / side, TILES_PER_BAND as u128)?, col / side)?,
            Some(TileOrder::ColumnBand) => {
                add(mul(col / side, self.shape[0] as u128 / side)?, row / side)?
            }
            None => unreachable!("linear geometry returned above"),
        };
        let offset = add(mul(row % side, side)?, col % side)?;
        Ok((host(chunk)?, host(offset)?))
    }

    /// Inverse of `locate`.
    pub fn logical(&self, chunk: usize, offset: usize) -> Result<u128> {
        if offset >= self.chunk_elements(chunk)? {
            return Err(Error::Invalid("chunk offset"));
        }
        match self.layout(chunk)? {
            ChunkLayout::Linear => add(mul(chunk as u128, CHUNK_ELEMENTS as u128)?, offset as u128),
            ChunkLayout::VocabularyTile { band, column_tile } => {
                let side = TILE_SIDE as u128;
                let row = add(mul(band as u128, side)?, offset as u128 / side)?;
                let col = add(mul(column_tile as u128, side)?, offset as u128 % side)?;
                add(mul(row, self.shape[1] as u128)?, col)
            }
        }
    }

    /// Length of the next contiguous physical run in logical order, capped by
    /// `remaining` logical elements. Useful for row-wise export and regions.
    pub fn logical_run(&self, index: u128, remaining: usize) -> Result<(usize, usize, usize)> {
        let (chunk, offset) = self.locate(index)?;
        if remaining as u128 > self.elements - index {
            return Err(Error::Invalid("logical run length"));
        }
        let length = if self.is_tiled() {
            TILE_SIDE - offset % TILE_SIDE
        } else {
            self.chunk_elements(chunk)? - offset
        };
        Ok((chunk, offset, remaining.min(length)))
    }

    /// Iterate logical ranges in physical chunk order, with no allocation of
    /// indices. A linear chunk is one range, a tile has 256 row ranges.
    pub fn chunk_runs(&self, chunk: usize) -> Result<impl Iterator<Item = Range<usize>> + '_> {
        let length = self.chunk_elements(chunk)?;
        // Validate the host index range before yielding any values.
        host(add(self.logical(chunk, length - 1)?, 1)?)?;
        let width = if self.is_tiled() { TILE_SIDE } else { length };
        Ok((0..length / width).map(move |row| {
            let offset = host(mul(row as u128, width as u128).expect("bounded chunk offset"))
                .expect("bounded host chunk offset");
            let start = self
                .logical(chunk, offset)
                .expect("validated chunk geometry");
            let end = add(start, width as u128).expect("validated chunk range");
            host(start).expect("validated host index")..host(end).expect("validated host index")
        }))
    }

    pub fn gather(&self, chunk: usize, values: &[f32]) -> Result<Vec<u8>> {
        if values.len() as u128 != self.elements {
            return Err(Error::Invalid("tensor element count"));
        }
        let mut bytes = Vec::new();
        crate::reserve(
            &mut bytes,
            host(mul(self.chunk_elements(chunk)? as u128, 4)?)?,
        )?;
        for range in self.chunk_runs(chunk)? {
            for value in &values[range] {
                if !value.is_finite() {
                    return Err(Error::Invalid("nonfinite chunk word"));
                }
                bytes.extend_from_slice(&value.to_bits().to_le_bytes());
            }
        }
        Ok(bytes)
    }

    pub fn scatter(&self, chunk: usize, bytes: &[u8], values: &mut [f32]) -> Result<()> {
        if values.len() as u128 != self.elements
            || bytes.len() as u128 != mul(self.chunk_elements(chunk)? as u128, 4)?
        {
            return Err(Error::Invalid("tensor or chunk length"));
        }
        validate_bytes(bytes)?;
        let mut words = bytes.as_chunks::<4>().0.iter();
        for range in self.chunk_runs(chunk)? {
            for value in &mut values[range] {
                *value = f32::from_bits(u32::from_le_bytes(*words.next().unwrap()));
            }
        }
        Ok(())
    }
}

pub fn validate_bytes(bytes: &[u8]) -> Result<()> {
    if !(4..=CHUNK_BYTES).contains(&bytes.len()) || !bytes.len().is_multiple_of(4) {
        return Err(Error::Invalid("chunk byte length"));
    }
    if bytes
        .as_chunks::<4>()
        .0
        .iter()
        .any(|word| u32::from_le_bytes(*word) & 0x7fff_ffff >= 0x7f80_0000)
    {
        return Err(Error::Invalid("nonfinite chunk word"));
    }
    Ok(())
}

/// 03's magnitude check, including disabled storage, before scoring.
pub fn validate_scored_bytes(bytes: &[u8]) -> Result<()> {
    validate_bytes(bytes)?;
    if bytes
        .as_chunks::<4>()
        .0
        .iter()
        .any(|word| u32::from_le_bytes(*word) & 0x7fff_ffff > 0x4180_0000)
    {
        return Err(Error::Invalid("weight magnitude above 16"));
    }
    Ok(())
}

pub fn chunk_hash(bytes: &[u8]) -> Result<Hash> {
    validate_bytes(bytes)?;
    Ok(h(HashContext::Chunk, bytes))
}

pub fn zero_hash(elements: usize) -> Result<Hash> {
    if !(1..=CHUNK_ELEMENTS).contains(&elements) {
        return Err(Error::Invalid("zero field length"));
    }
    static CACHE: OnceLock<Mutex<HashMap<usize, Hash>>> = OnceLock::new();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| Error::Invalid("zero hash cache"))?;
    if let Some(&digest) = cache.get(&elements) {
        return Ok(digest);
    }
    let digest = h(
        HashContext::Chunk,
        &vec![0; host(mul(elements as u128, 4)?)?],
    );
    cache.insert(elements, digest);
    Ok(digest)
}

/// Raw field verification, including collision with a synthesizable +0 field.
pub fn verify_field(digest: Hash, elements: usize, bytes: &[u8]) -> Result<()> {
    if !(1..=CHUNK_ELEMENTS).contains(&elements)
        || bytes.len() as u128 != mul(elements as u128, 4)?
        || chunk_hash(bytes)? != digest
    {
        return Err(Error::Invalid("chunk length or digest mismatch"));
    }
    if digest == zero_hash(elements)? && bytes.iter().any(|&b| b != 0) {
        return Err(Error::Invalid("zero field digest collision"));
    }
    Ok(())
}

/// A nonzero transfer object. Raw storage and hashing use only `data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    data: Vec<u8>,
}
impl Chunk {
    pub fn new(data: Vec<u8>) -> Result<Self> {
        validate_bytes(&data)?;
        if data.iter().all(|&b| b == 0) || chunk_hash(&data)? == zero_hash(data.len() / 4)? {
            return Err(Error::Invalid("synthesizable zero transfer"));
        }
        Ok(Self { data })
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn digest(&self) -> Hash {
        h(HashContext::Chunk, &self.data)
    }
    pub fn verify(&self, digest: Hash, elements: usize) -> Result<()> {
        verify_field(digest, elements, &self.data)
    }
    pub fn write(&self, mut out: impl Write) -> Result<()> {
        out.write_all(&FORMAT.to_le_bytes())?;
        count(&mut out, self.data.len())?;
        out.write_all(&self.data)?;
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }
    pub fn read(input: impl Read) -> Result<Self> {
        Self::read_field(input, None)
    }
    /// Decode a transfer for a requested digest and implied length, checking
    /// the tighter length bound before allocating the body.
    pub fn read_requested(input: impl Read, digest: Hash, elements: usize) -> Result<Self> {
        if !(1..=CHUNK_ELEMENTS).contains(&elements) || digest == zero_hash(elements)? {
            return Err(Error::Invalid("requested field"));
        }
        let chunk = Self::read_field(input, Some(mul(elements as u128, 4)?))?;
        chunk.verify(digest, elements)?;
        Ok(chunk)
    }
    fn read_field(input: impl Read, expected_bytes: Option<u128>) -> Result<Self> {
        let mut input = Input::new(input, (CHUNK_BYTES + 5) as u128);
        input.version()?;
        let len = input.count(CHUNK_BYTES as u128)?;
        if len < 4
            || !len.is_multiple_of(4)
            || expected_bytes.is_some_and(|expected| expected != len as u128)
        {
            return Err(Error::Invalid("chunk byte length"));
        }
        input.require(len as u128)?;
        let mut data = vec![0; len];
        input.exact(&mut data)?;
        input.finish()?;
        Self::new(data)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes)
    }
}
