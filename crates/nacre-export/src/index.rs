//! Spec 12 §5 wire records and explicitly local derivative metadata.

use std::{
    borrow::Borrow,
    io::{Read, Write},
};

use nacre_model::FeedForward;
use nacre_store::{Manifest, RELEASE_BYTES, Release, WireReader};

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, Hash, HashContext, Hasher, List, Reader,
    VarU64, h_fixture_unchecked, impl_nbe_enum, impl_nbe_struct,
};

pub const FORMAT: u16 = 1;
pub(crate) const MAX_ROWS: usize = u32::MAX as usize;
pub(crate) const MAX_LAYERS: usize = MAX_ROWS.saturating_add(1);
pub const MAX_FILE_BYTES: u64 = 1 << 44;
/// A caller-supplied byte budget for a standalone 12 export index.
/// The default is its full u64 domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectLimit(u64);
impl ObjectLimit {
    pub const INITIAL: Self = Self(u64::MAX);

    pub fn new(bytes: u64) -> Result<Self, Error> {
        if bytes == 0 {
            return Err(Error::InvalidValue("ObjectLimit range"));
        }
        Ok(Self(bytes))
    }

    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// A standalone index of `length` bytes fits before anything is read.
    pub fn check_len(self, length: u64) -> Result<(), Error> {
        if length > self.0 {
            return Err(Error::InvalidValue("export index ObjectLimit"));
        }
        Ok(())
    }
}
impl Default for ObjectLimit {
    fn default() -> Self {
        Self::INITIAL
    }
}
pub const INDEX_FILE: &str = "export-index.nbe";
pub const LOCAL_INDEX_FILE: &str = "local-export-index.nbe";

fn check_format(format: u16) -> Result<(), Error> {
    if format != FORMAT {
        return Err(Error::UnsupportedVersion {
            expected: FORMAT,
            actual: format,
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    F32,
    Fp8,
    Gguf,
}
impl_nbe_enum!(Codec { 0 => F32, 1 => Fp8, 2 => Gguf });

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slice {
    Full,
    Fit { bytes: u64 },
    Experts { count: u32 },
    Domain { name: BoundedString<128> },
}
impl_nbe_enum!(Slice {
    0 => Full,
    1 => Fit { bytes: u64 },
    2 => Experts { count: u32 },
    3 => Domain { name: BoundedString<128> },
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub slot: u32,
    pub enabled: bool,
}
impl_nbe_struct!(Row {
    slot: u32,
    enabled: bool
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerMap {
    pub layer: u32,
    pub bypass: bool,
    pub rows: List<Row, MAX_ROWS>,
}
impl_nbe_struct!(LayerMap { layer: u32, bypass: bool, rows: List<Row, MAX_ROWS> });

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub path: BoundedString<512>,
    pub length: u64,
    pub digest: Hash,
}
impl_nbe_struct!(File { path: BoundedString<512>, length: u64, digest: Hash });

/// The index excludes its own file. Its ID is the hash of the complete NBE
/// record, including both version prefixes and all file digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportIndex {
    pub format: u16,
    pub release: Release,
    pub codec: Codec,
    pub codec_version: BoundedString<128>,
    pub settings: BoundedBytes<65536>,
    pub slice: Slice,
    pub mapping: List<LayerMap, MAX_LAYERS>,
    pub files: List<File, { usize::MAX }>,
}
impl Encode for ExportIndex {
    fn encode(&self, out: &mut Vec<u8>) {
        self.format.encode(out);
        out.extend_from_slice(&self.release.encode());
        self.codec.encode(out);
        self.codec_version.encode(out);
        self.settings.encode(out);
        self.slice.encode(out);
        self.mapping.encode(out);
        self.files.encode(out);
    }
}
/// The trait decoder checks wire structure only and applies the initial limit.
/// Use `visit_published_files` to check layout and stream a published inventory
/// against an authenticated manifest.
impl Decode for ExportIndex {
    const MIN_ENCODED_LEN: usize = 2 + RELEASE_BYTES + 6;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_embedded(reader, ObjectLimit::INITIAL)
    }
}

impl ExportIndex {
    /// Decode a published index embedded in a larger input. Only the bytes
    /// this record consumes count against the limit; following records do not.
    pub fn decode_embedded(reader: &mut Reader<'_>, limit: ObjectLimit) -> Result<Self, Error> {
        let length = usize::try_from(limit.bytes())
            .unwrap_or(usize::MAX)
            .min(reader.remaining());
        let mut bounded = Reader::new(&reader.remaining_bytes()[..length]);
        let index = Self::decode_record(&mut bounded, true)?;
        index.validate_with(limit)?;
        reader.take(length - bounded.remaining())?;
        Ok(index)
    }

    /// Decode a standalone published index. The length is checked against the
    /// active limit before any field or list is decoded.
    pub fn decode_exact_with(bytes: &[u8], limit: ObjectLimit) -> Result<Self, Error> {
        limit.check_len(bytes.len() as u64)?;
        let mut reader = Reader::new(bytes);
        let index = Self::decode_record(&mut reader, true)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        index.validate_with(limit)?;
        Ok(index)
    }

    fn decode_record(reader: &mut Reader<'_>, published: bool) -> Result<Self, Error> {
        let format = u16::decode(reader)?;
        check_format(format)?;
        let mut index = Self {
            format,
            release: Release::decode_from(reader).map_err(|_| Error::InvalidValue("release"))?,
            codec: Codec::decode(reader)?,
            codec_version: BoundedString::decode(reader)?,
            settings: BoundedBytes::decode(reader)?,
            slice: Slice::decode(reader)?,
            mapping: List::new(Vec::new())?,
            files: List::new(Vec::new())?,
        };
        index.validate_metadata(published)?;
        index.mapping = List::decode(reader)?;
        index.files = List::decode(reader)?;
        Ok(index)
    }

    /// Local metadata has a separate filename and hash domain. Only the
    /// published F32 record is accepted by the wire Decode implementation.
    pub fn is_published(&self) -> bool {
        self.format == FORMAT
            && self.codec == Codec::F32
            && matches!(
                self.codec_version.as_str(),
                crate::CODEC_VERSION | crate::PRODUCTION_CODEC_VERSION
            )
            && self.settings.as_slice().is_empty()
            && self.slice == Slice::Full
    }

    pub(crate) fn manifest_format(&self) -> u16 {
        match self.codec_version.as_str() {
            crate::PRODUCTION_CODEC_VERSION | crate::PRODUCTION_LOCAL_CODEC_VERSION => 2,
            _ => 1,
        }
    }

    pub fn filename(&self) -> &'static str {
        if self.is_published() {
            INDEX_FILE
        } else {
            LOCAL_INDEX_FILE
        }
    }

    pub fn id(&self) -> Hash {
        if self.is_published() {
            let mut hasher = Hasher::new(HashContext::ExportIndex);
            self.write_wire(&mut hasher)
                .expect("hasher accepts all bytes");
            hasher.finalize()
        } else {
            // Local derivatives (FP8, custom sharding) are never protocol
            // objects (spec 12 §5): their index ID uses a separate, unregistered
            // local domain so it can never collide with a published index.
            h_fixture_unchecked("local-export-index", &self.encode_to_vec())
        }
    }

    /// Stream exact index bytes after checking the chosen local budget.
    pub fn write(&self, out: impl Write, limit: ObjectLimit) -> crate::Result<()> {
        self.validate_folder(limit)?;
        Ok(self.write_wire(out)?)
    }

    fn write_wire(&self, mut out: impl Write) -> std::io::Result<()> {
        let mut scratch = Vec::new();
        self.format.encode(&mut scratch);
        scratch.extend_from_slice(&self.release.encode());
        self.codec.encode(&mut scratch);
        self.codec_version.encode(&mut scratch);
        self.settings.encode(&mut scratch);
        self.slice.encode(&mut scratch);
        VarU64(self.mapping.as_slice().len() as u64).encode(&mut scratch);
        out.write_all(&scratch)?;
        for layer in self.mapping.as_slice() {
            scratch.clear();
            layer.layer.encode(&mut scratch);
            layer.bypass.encode(&mut scratch);
            VarU64(layer.rows.as_slice().len() as u64).encode(&mut scratch);
            out.write_all(&scratch)?;
            for row in layer.rows.as_slice() {
                scratch.clear();
                row.encode(&mut scratch);
                out.write_all(&scratch)?;
            }
        }
        scratch.clear();
        VarU64(self.files.as_slice().len() as u64).encode(&mut scratch);
        out.write_all(&scratch)?;
        for file in self.files.as_slice() {
            scratch.clear();
            file.encode(&mut scratch);
            out.write_all(&scratch)?;
        }
        Ok(())
    }

    pub(crate) fn read_sized<M: Borrow<Manifest>>(
        input: impl Read,
        length: u64,
        limit: ObjectLimit,
        published: bool,
        resolve: impl FnOnce(&Self) -> crate::Result<M>,
    ) -> crate::Result<(Self, M)> {
        let mut files = Vec::new();
        let (mut index, manifest) =
            Self::scan_sized(input, length, limit, Some(published), resolve, |file| {
                push(&mut files, file)
            })?;
        index.files = List::new(files)?;
        Ok((index, manifest))
    }

    /// Read a checked F32 index from an already opened file. The caller
    /// authenticates the Release and matches the returned index ID to its reference.
    pub fn read_f32(
        input: impl Read,
        length: u64,
        limit: ObjectLimit,
        expected: &Release,
        manifest: &Manifest,
    ) -> crate::Result<Self> {
        let mut files = Vec::new();
        let (mut index, _) = Self::scan_sized(
            input,
            length,
            limit,
            None,
            |index| {
                if index.release != *expected || index.codec != Codec::F32 {
                    return Err(crate::Error::Invalid(
                        "unexpected F32 export release or codec",
                    ));
                }
                Ok(manifest)
            },
            |file| push(&mut files, file),
        )?;
        index.files = List::new(files)?;
        Ok(index)
    }

    /// Visit the sorted inventory of a published index without retaining it.
    /// Supply the independently authenticated Release and its manifest. The
    /// visitor may receive records before a later record or framing check fails.
    pub fn visit_published_files(
        input: impl Read,
        length: u64,
        limit: ObjectLimit,
        expected: &Release,
        manifest: &Manifest,
        visit: impl FnMut(File) -> crate::Result<()>,
    ) -> crate::Result<()> {
        Self::scan_sized(
            input,
            length,
            limit,
            Some(true),
            |index| {
                if &index.release != expected {
                    return Err(crate::Error::Invalid("unexpected export release"));
                }
                Ok(manifest)
            },
            visit,
        )?;
        Ok(())
    }

    fn scan_sized<M: Borrow<Manifest>>(
        input: impl Read,
        length: u64,
        limit: ObjectLimit,
        published: Option<bool>,
        resolve: impl FnOnce(&Self) -> crate::Result<M>,
        mut visit: impl FnMut(File) -> crate::Result<()>,
    ) -> crate::Result<(Self, M)> {
        limit.check_len(length)?;
        let mut reader = WireReader::new(input, u128::from(length));
        let format = reader.u16()?;
        check_format(format)?;
        let release = Release::decode(&reader.fixed::<RELEASE_BYTES>()?)?;
        let codec = Codec::decode_exact(&[reader.u8()?])?;
        let codec_version = read_text(&mut reader)?;
        let settings = BoundedBytes::new(read_blob(&mut reader, 65536)?)?;
        let slice = match reader.u8()? {
            0 => Slice::Full,
            1 => Slice::Fit {
                bytes: reader.u64()?,
            },
            2 => Slice::Experts {
                count: reader.u32()?,
            },
            3 => Slice::Domain {
                name: read_text(&mut reader)?,
            },
            tag => return Err(Error::UnknownEnumTag(tag).into()),
        };
        let mut index = Self {
            format,
            release,
            codec,
            codec_version,
            settings,
            slice,
            mapping: List::new(Vec::new())?,
            files: List::new(Vec::new())?,
        };
        index.validate_metadata(published.unwrap_or_else(|| index.is_published()))?;
        crate::ExportOptions::from_index(&index, limit)?;
        let manifest = resolve(&index)?;
        let layout = manifest.borrow();
        if layout.format() != index.manifest_format()
            || layout.model_hash() != index.release.point.model
        {
            return Err(crate::Error::Invalid("release manifest hash or format"));
        }
        let config = layout.config();
        let count = reader.count(MAX_LAYERS as u128)?;
        if count != config.layers.len() + 1 {
            return Err(crate::Error::Invalid(
                "export layer count differs from manifest",
            ));
        }
        reader.require(count as u128 * 6)?;
        let mut mapping = Vec::new();
        for expected in config.layers.iter().chain([&config.mtp]) {
            let layer = reader.u32()?;
            let bypass = reader.bool()?;
            let rows = reader.count(MAX_ROWS as u128)?;
            let slots = match &expected.feed_forward {
                FeedForward::Dense { .. } => &[][..],
                FeedForward::Moe { slots, .. } => slots.as_slice(),
            };
            let full = index.slice == Slice::Full;
            let valid_count = match index.slice {
                Slice::Full => rows == slots.len(),
                Slice::Experts { count } if !slots.is_empty() => rows == count as usize,
                _ => slots.is_empty() == (rows == 0),
            };
            if !valid_count || rows > slots.len() {
                return Err(crate::Error::Invalid(
                    "export row count differs from manifest",
                ));
            }
            if bypass != expected.bypass {
                return Err(crate::Error::Invalid("export bypass differs from manifest"));
            }
            reader.require(rows as u128 * 5)?;
            let mut entries = Vec::new();
            for number in 0..rows {
                let row = Row {
                    slot: reader.u32()?,
                    enabled: reader.bool()?,
                };
                let matches = if full {
                    row.slot == slots[number].id && row.enabled == slots[number].enabled
                } else {
                    row.enabled
                        && slots
                            .binary_search_by_key(&row.slot, |slot| slot.id)
                            .is_ok_and(|i| slots[i].enabled)
                };
                if !matches {
                    return Err(crate::Error::Invalid("export row differs from manifest"));
                }
                push(&mut entries, row)?;
            }
            push(
                &mut mapping,
                LayerMap {
                    layer,
                    bypass,
                    rows: List::new(entries)?,
                },
            )?;
        }
        index.mapping = List::new(mapping)?;
        index.validate_mapping()?;
        let count = reader.count(crate::projection::max_export_files(layout))?;
        if count == 0 {
            return Err(Error::InvalidValue("export file order").into());
        }
        reader.require(count as u128 * 42)?;
        let mut previous = None;
        let mut file_bytes = 0u128;
        for _ in 0..count {
            let file = File {
                path: read_text(&mut reader)?,
                length: reader.u64()?,
                digest: reader.fixed()?,
            };
            file.validate_after(previous.as_ref())?;
            previous = Some(file.path.clone());
            file_bytes += u128::from(file.length);
            visit(file)?;
        }
        index.validate_fit(file_bytes)?;
        if reader.used() != u128::from(length) {
            return Err(crate::Error::Invalid("export index length mismatch"));
        }
        reader.finish()?;
        Ok((index, manifest))
    }

    #[cfg(test)]
    pub(crate) fn decode_local(bytes: &[u8], limit: ObjectLimit) -> Result<Self, Error> {
        limit.check_len(bytes.len() as u64)?;
        let mut reader = Reader::new(bytes);
        let index = Self::decode_record(&mut reader, false)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        index.validate_local(limit)?;
        Ok(index)
    }

    pub(crate) fn validate_local(&self, limit: ObjectLimit) -> Result<(), Error> {
        self.validate_metadata(false)?;
        self.validate_record(limit)
    }

    pub(crate) fn validate_folder(&self, limit: ObjectLimit) -> Result<(), Error> {
        if self.is_published() {
            self.validate_with(limit)
        } else {
            self.validate_local(limit)
        }
    }

    /// Structural checks independent of a particular converter or Config.
    /// A lossless import additionally checks the full expected map and file set.
    /// `validate` applies the initial limit; `validate_with` the active one.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_with(ObjectLimit::INITIAL)
    }

    pub fn validate_with(&self, limit: ObjectLimit) -> Result<(), Error> {
        self.validate_metadata(true)?;
        self.validate_record(limit)
    }

    fn validate_metadata(&self, published: bool) -> Result<(), Error> {
        check_format(self.format)?;
        if published {
            if !self.is_published() {
                return Err(Error::InvalidValue(
                    "unsupported published export codec/version/settings",
                ));
            }
        } else if self.slice != Slice::Full {
            let valid = match &self.slice {
                Slice::Fit { bytes } => *bytes > 0,
                Slice::Experts { count } => *count >= 8,
                Slice::Domain { name } => !name.as_str().is_empty(),
                Slice::Full => unreachable!(),
            };
            if !valid
                || self.codec != Codec::F32
                || !self.settings.as_slice().is_empty()
                || !matches!(
                    self.codec_version.as_str(),
                    crate::CODEC_VERSION | crate::PRODUCTION_CODEC_VERSION
                )
            {
                return Err(Error::InvalidValue("F32 slice version/settings"));
            }
        } else if self.codec == Codec::Gguf
            || !matches!(
                self.codec_version.as_str(),
                crate::LOCAL_CODEC_VERSION | crate::PRODUCTION_LOCAL_CODEC_VERSION
            )
            || self.settings.as_slice().is_empty()
            || self.slice != Slice::Full
        {
            return Err(Error::InvalidValue("local derivative version/settings"));
        }
        Ok(())
    }

    fn validate_mapping(&self) -> Result<(), Error> {
        let layers = self.mapping.as_slice();
        if layers.len() < 2
            || layers
                .last()
                .is_some_and(|layer| layer.bypass || layer.rows.as_slice().is_empty())
        {
            return Err(Error::InvalidValue("export layer sequence"));
        }
        for (i, layer) in layers.iter().enumerate() {
            if layer.layer as usize != i {
                return Err(Error::InvalidValue("export layer order"));
            }
            let rows = layer.rows.as_slice();
            if rows.windows(2).any(|p| p[0].slot >= p[1].slot) {
                return Err(Error::InvalidValue("export slot order"));
            }
            if !rows.is_empty() && rows.iter().filter(|row| row.enabled).count() < 8 {
                return Err(Error::InvalidValue("export enabled slots"));
            }
        }
        Ok(())
    }

    fn validate_record(&self, limit: ObjectLimit) -> Result<(), Error> {
        self.validate_mapping()?;
        let files = self.files.as_slice();
        if files.is_empty() {
            return Err(Error::InvalidValue("export file order"));
        }
        let mut previous = None;
        for file in files {
            file.validate_after(previous)?;
            previous = Some(&file.path);
        }
        self.validate_fit(files.iter().map(|file| u128::from(file.length)).sum())?;
        if self.encoded_len() > limit.bytes() as u128 {
            return Err(Error::InvalidValue("export index ObjectLimit"));
        }
        Ok(())
    }

    fn validate_fit(&self, bytes: u128) -> Result<(), Error> {
        if let Slice::Fit { bytes: limit } = self.slice
            && bytes > u128::from(limit)
        {
            return Err(Error::InvalidValue("export exceeds fit budget"));
        }
        Ok(())
    }

    /// Calculate the exact wire length without first allocating the wire
    /// representation. All individual fields have already bounded lengths.
    pub fn encoded_len(&self) -> u128 {
        fn count_prefix(mut length: usize) -> u128 {
            let mut bytes = 1u128;
            while length >= 128 {
                length >>= 7;
                bytes += 1;
            }
            bytes
        }
        fn counted(length: usize) -> u128 {
            count_prefix(length) + length as u128
        }
        let slice = match &self.slice {
            Slice::Full => 1,
            Slice::Fit { .. } => 9,
            Slice::Experts { .. } => 5,
            Slice::Domain { name } => 1 + counted(name.as_str().len()),
        };
        let mapping = self.mapping.as_slice();
        let files = self.files.as_slice();
        // The bounded fields and counts make all of these sums far smaller
        // than u128::MAX, even at their simultaneous format maxima.
        2 + RELEASE_BYTES as u128
            + 1
            + counted(self.codec_version.as_str().len())
            + counted(self.settings.as_slice().len())
            + slice
            + count_prefix(mapping.len())
            + mapping
                .iter()
                .map(|layer| {
                    let rows = layer.rows.as_slice().len();
                    5 + count_prefix(rows) + 5 * rows as u128
                })
                .sum::<u128>()
            + count_prefix(files.len())
            + files
                .iter()
                .map(|file| counted(file.path.as_str().len()) + 8 + 32)
                .sum::<u128>()
    }
}

impl File {
    fn validate_after(&self, previous: Option<&BoundedString<512>>) -> Result<(), Error> {
        let path = self.path.as_str();
        if previous.is_some_and(|p| p.as_str() >= path) {
            return Err(Error::InvalidValue("export file order"));
        }
        if !inventory_file(path, self.length) {
            return Err(Error::InvalidValue("export file path or length"));
        }
        Ok(())
    }
}

fn push<T>(records: &mut Vec<T>, record: T) -> crate::Result<()> {
    records
        .try_reserve(1)
        .map_err(|_| Error::AllocationFailed)?;
    records.push(record);
    Ok(())
}

fn read_blob(input: &mut WireReader<impl Read>, max: usize) -> crate::Result<Vec<u8>> {
    let size = input.count(max as u128)?;
    input.require(size as u128)?;
    let mut bytes = vec![0; size];
    input.exact(&mut bytes)?;
    Ok(bytes)
}

fn read_text<const MAX: usize>(
    input: &mut WireReader<impl Read>,
) -> crate::Result<BoundedString<MAX>> {
    let raw = String::from_utf8(read_blob(input, MAX)?).map_err(|_| Error::InvalidUtf8)?;
    Ok(BoundedString::new(raw)?)
}

pub(crate) fn inventory_file(path: &str, length: u64) -> bool {
    safe_path(path)
        && !matches!(path, INDEX_FILE | LOCAL_INDEX_FILE)
        && (1..=MAX_FILE_BYTES).contains(&length)
}

/// Use a portable relative path composed of nonempty UTF-8 components. The
/// wire separator is '/', with NFC/byte length enforced by BoundedString.
pub(crate) fn safe_path(path: &str) -> bool {
    !path.contains(['\\', ':', '\0']) && path.split('/').all(|c| !matches!(c, "" | "." | ".."))
}
