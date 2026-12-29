use std::collections::BTreeMap;
use std::io::{Read, Write};

use nacre_codec::{HashContext, Hasher};
use nacre_model::{
    AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward, LayerConfig, Profile,
    TensorSpec,
};

use crate::wire::{Input, count};
use crate::{Error, Geometry, Hash, Result, add, host, mul, reserve, zero_hash};

pub use nacre_model::{MAX_MANIFEST_BYTES, MAX_NAME_BYTES, MAX_TENSORS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestStats {
    pub parameters: u128,
    pub tensors: usize,
    pub chunk_references: usize,
    pub encoded_bytes: u128,
}

/// One tensor in canonical table order. Its chunk digests preserve repetitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tensor {
    spec: TensorSpec,
    geometry: Geometry,
    chunks: Vec<Hash>,
}
impl Tensor {
    pub fn spec(&self) -> &TensorSpec {
        &self.spec
    }
    pub fn name(&self) -> &str {
        &self.spec.name
    }
    pub fn shape(&self) -> &[usize] {
        &self.spec.shape
    }
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }
    pub fn chunks(&self) -> &[Hash] {
        &self.chunks
    }
}

/// A canonical, immutable manifest. Construction and decoding enforce the
/// complete expected 01 tensor table and 02 format limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    config: Config,
    tensors: Vec<Tensor>,
    stats: ManifestStats,
    fields: BTreeMap<Hash, usize>,
    model_hash: Hash,
}

/// A canonical tensor layout without chunk digests or weight data.
pub struct ShapeMap {
    config: Config,
    tensors: Vec<(String, Geometry)>,
    stats: ManifestStats,
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Manifest {}
    impl Sealed for super::ShapeMap {}
}

/// Canonical metadata for resolving regions and pricing storage addresses.
pub trait Layout: sealed::Sealed {
    fn config(&self) -> &Config;
    fn tensor_count(&self) -> usize;
    fn tensor_geometry(&self, ordinal: usize) -> Option<(&str, &Geometry)>;

    fn geometries(&self) -> impl Iterator<Item = (&str, &Geometry)> {
        (0..self.tensor_count()).map(|i| self.tensor_geometry(i).expect("canonical ordinal"))
    }
}

impl ShapeMap {
    pub fn new(config: Config) -> Result<Self> {
        let stats = layout_stats(&config)?;
        let table = config.tensor_table()?;
        let mut tensors = Vec::new();
        reserve(&mut tensors, table.len())?;
        for spec in table {
            let geometry = Geometry::for_manifest(
                config.manifest_format(),
                config.profile,
                &spec.name,
                &spec.shape,
            )?;
            tensors.push((spec.name, geometry));
        }
        Ok(Self {
            config,
            tensors,
            stats,
        })
    }

    pub fn stats(&self) -> ManifestStats {
        self.stats
    }
}

impl Layout for ShapeMap {
    fn config(&self) -> &Config {
        &self.config
    }
    fn tensor_count(&self) -> usize {
        self.tensors.len()
    }
    fn tensor_geometry(&self, ordinal: usize) -> Option<(&str, &Geometry)> {
        self.tensors
            .get(ordinal)
            .map(|(name, geometry)| (name.as_str(), geometry))
    }
}

impl Layout for Manifest {
    fn config(&self) -> &Config {
        &self.config
    }
    fn tensor_count(&self) -> usize {
        self.tensors.len()
    }
    fn tensor_geometry(&self, ordinal: usize) -> Option<(&str, &Geometry)> {
        self.tensors
            .get(ordinal)
            .map(|tensor| (tensor.name(), tensor.geometry()))
    }
}

fn initial(profile: Profile) -> Config {
    match profile {
        Profile::Nacre => Config::nacre(),
        Profile::NacreTiny => Config::nacre_tiny(),
    }
}
fn profile_tag(profile: Profile) -> u8 {
    match profile {
        Profile::Nacre => 0,
        Profile::NacreTiny => 1,
    }
}
fn layout_stats(config: &Config) -> Result<ManifestStats> {
    let stats = config.layout_stats().map_err(|error| match error {
        nacre_model::Error::Capacity(limit) => Error::Limit(limit),
        error => error.into(),
    })?;
    Ok(ManifestStats {
        parameters: stats.parameters,
        tensors: host(stats.tensors)?,
        chunk_references: host(stats.chunk_references)?,
        encoded_bytes: stats.encoded_bytes,
    })
}

fn insert_field(fields: &mut BTreeMap<Hash, usize>, digest: Hash, length: usize) -> Result<()> {
    if let Some(&existing) = fields.get(&digest) {
        if existing != length {
            return Err(Error::Invalid("digest with incompatible lengths"));
        }
    } else {
        fields.insert(digest, length);
    }
    Ok(())
}

impl Manifest {
    pub fn layout_stats(config: &Config) -> Result<ManifestStats> {
        layout_stats(config)
    }

    /// Build in canonical order by supplying the digest at each position.
    /// Field content is verified separately by the content store.
    pub fn build(
        config: Config,
        mut digest_at: impl FnMut(&TensorSpec, &Geometry, usize) -> Result<Hash>,
    ) -> Result<Self> {
        let stats = layout_stats(&config)?;
        let table = config.tensor_table()?;
        let mut tensors = Vec::new();
        reserve(&mut tensors, table.len())?;
        let mut fields = BTreeMap::new();
        for spec in table {
            let geometry = Geometry::for_manifest(
                config.manifest_format(),
                config.profile,
                &spec.name,
                &spec.shape,
            )?;
            let mut chunks = Vec::new();
            reserve(&mut chunks, geometry.chunk_count())?;
            for j in 0..geometry.chunk_count() {
                let digest = digest_at(&spec, &geometry, j)?;
                insert_field(&mut fields, digest, geometry.chunk_elements(j)?)?;
                chunks.push(digest);
            }
            tensors.push(Tensor {
                spec,
                geometry,
                chunks,
            });
        }
        Self::from_validated(config, tensors, stats, fields)
    }

    pub fn zero(config: Config) -> Result<Self> {
        Self::build(config, |_, geometry, j| {
            zero_hash(geometry.chunk_elements(j)?)
        })
    }
    /// The zero initial model of a profile. Its manifest identifies weight
    /// content only. Network genesis and its definition catalog are set by 10.
    pub fn genesis(profile: Profile) -> Result<Self> {
        Self::zero(initial(profile))
    }
    pub fn format(&self) -> u16 {
        self.config.manifest_format()
    }
    /// Manifest 2 requires the corresponding block-local layout adapter.
    pub fn adapter_version(&self) -> Option<u16> {
        (self.format() == 2).then_some(2)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn tensors(&self) -> &[Tensor] {
        &self.tensors
    }
    pub fn stats(&self) -> ManifestStats {
        self.stats
    }
    /// Distinct digests with their unique implied element lengths, sorted by digest.
    pub fn fields(&self) -> &BTreeMap<Hash, usize> {
        &self.fields
    }
    pub fn tensor(&self, name: &str) -> Option<&Tensor> {
        self.tensors.iter().find(|t| t.name() == name)
    }

    fn from_validated(
        config: Config,
        tensors: Vec<Tensor>,
        stats: ManifestStats,
        fields: BTreeMap<Hash, usize>,
    ) -> Result<Self> {
        let mut manifest = Self {
            config,
            tensors,
            stats,
            fields,
            model_hash: [0; 32],
        };
        let mut hasher = Hasher::new(HashContext::Manifest);
        manifest.write(&mut hasher)?;
        manifest.model_hash = hasher.finalize();
        Ok(manifest)
    }

    pub fn model_hash(&self) -> Hash {
        self.model_hash
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reserve(&mut bytes, host(self.stats.encoded_bytes)?)?;
        self.write(&mut bytes)?;
        Ok(bytes)
    }
    pub fn write(&self, mut out: impl Write) -> Result<()> {
        out.write_all(&self.format().to_le_bytes())?;
        out.write_all(&[profile_tag(self.config.profile), 0])?;
        let format_two = self.format() == 2;
        if format_two {
            out.write_all(&(self.config.h as u32).to_le_bytes())?;
        }
        count(&mut out, self.config.n)?;
        for layer in self
            .config
            .layers
            .iter()
            .chain(std::iter::once(&self.config.mtp))
        {
            write_block(&mut out, layer, format_two)?;
        }
        count(&mut out, self.tensors.len())?;
        for tensor in &self.tensors {
            count(&mut out, tensor.name().len())?;
            out.write_all(tensor.name().as_bytes())?;
            count(&mut out, tensor.shape().len())?;
            for &dim in tensor.shape() {
                out.write_all(&(dim as u32).to_le_bytes())?;
            }
            count(&mut out, tensor.chunks.len())?;
            for digest in &tensor.chunks {
                out.write_all(digest)?;
            }
        }
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read_sized(bytes, bytes.len() as u128)
    }
    /// Decode format-1 profile 0 under an already selected historical ruleset.
    pub fn read_historical(input: impl Read) -> Result<Self> {
        Self::read_selected(input, Some(true))
    }

    pub fn read(input: impl Read) -> Result<Self> {
        Self::read_selected(input, Some(false))
    }

    /// A content-addressed durable manifest can use either recorded framing.
    pub(crate) fn read_stored(input: impl Read, size: u128) -> Result<Self> {
        Self::read_sized_selected(input, size, None, None)
    }

    fn read_selected(input: impl Read, historical: Option<bool>) -> Result<Self> {
        let mut input = Input::new(input, MAX_MANIFEST_BYTES);
        let manifest = Self::read_from(&mut input, historical)?;
        input.finish()?;
        Ok(manifest)
    }
    /// Read a manifest with a declared total length, for bounded bulk framing.
    pub fn read_sized(input: impl Read, size: u128) -> Result<Self> {
        Self::read_sized_selected(input, size, Some(false), None)
    }

    /// Read a bounded manifest from a version-pinned local derivative.
    /// The caller verifies the resulting hash against its expected release.
    pub fn read_sized_at_format(input: impl Read, size: u128, format: u16) -> Result<Self> {
        Self::read_sized_selected(input, size, None, Some(format))
    }

    fn read_sized_selected(
        input: impl Read,
        size: u128,
        historical: Option<bool>,
        format: Option<u16>,
    ) -> Result<Self> {
        if size > MAX_MANIFEST_BYTES {
            return Err(Error::Limit("manifest bytes"));
        }
        let mut input = Input::new(input, size);
        let manifest = Self::read_from_format(&mut input, historical, format)?;
        if input.used() != size {
            return Err(Error::Invalid("declared manifest size"));
        }
        input.finish()?;
        Ok(manifest)
    }
    pub(crate) fn read_from(
        input: &mut Input<impl Read>,
        historical: Option<bool>,
    ) -> Result<Self> {
        Self::read_from_format(input, historical, None)
    }

    fn read_from_format(
        input: &mut Input<impl Read>,
        historical: Option<bool>,
        expected_format: Option<u16>,
    ) -> Result<Self> {
        let start = input.used();
        let format = input.u16()?;
        if expected_format.is_some_and(|expected| format != expected) {
            return Err(Error::Invalid("manifest format selector"));
        }
        let profile = match input.u8()? {
            0 => Profile::Nacre,
            1 => Profile::NacreTiny,
            _ => return Err(Error::Invalid("profile")),
        };
        if input.u8()? != 0 {
            return Err(Error::Invalid("tokenizer"));
        }
        let is_historical = match (format, profile) {
            (1, Profile::Nacre) => true,
            (1, Profile::NacreTiny) | (2, Profile::Nacre) => false,
            _ => return Err(Error::Invalid("manifest format and profile")),
        };
        if historical.is_some_and(|expected| is_historical != expected) {
            return Err(Error::Invalid("manifest rules selector"));
        }
        let mut config = if is_historical {
            Config::nacre_historical()
        } else {
            initial(profile)
        };
        if format == 2 {
            config.h = host(input.u32()? as u128)?;
            if !(512..=nacre_model::MAX_DIMENSION).contains(&config.h)
                || !config.h.is_multiple_of(256)
            {
                return Err(Error::Invalid("global residual width"));
            }
        }
        let initial_n = config.n;
        let n = input.count(config.layer_limit() as u128)?;
        if n < initial_n {
            return Err(Error::Invalid("main layer count"));
        }
        let blocks = add(n as u128, 1)?;
        let routed = blocks - config.z as u128;
        let block_bytes = if format == 2 {
            add(mul(blocks, 18)?, mul((n / 4 + 1) as u128, 20)?)?
        } else {
            mul(blocks, 6)?
        };
        // Each block has tensors, including three matrices per allocated
        // slot. A tensor entry needs at least one dimension and one digest.
        let entries = add(add(3, blocks)?, mul(routed, 24)?)?;
        let index_bytes = add(1, mul(entries, 40)?)?;
        input.require(add(add(block_bytes, mul(routed, 40)?)?, index_bytes)?)?;
        config.layers.clear();
        let mut slot_total = 0;
        for l in 0..n {
            let attention = if l % 4 == 3 {
                AttentionKind::Sparse
            } else {
                AttentionKind::Linear
            };
            let dense = l < config.z;
            reserve(&mut config.layers, 1)?;
            config.layers.push(read_block(
                input,
                attention,
                dense,
                if dense { config.d } else { config.f },
                l >= initial_n,
                &config,
                &mut slot_total,
            )?);
        }
        config.n = n;
        config.mtp = read_block(
            input,
            AttentionKind::Sparse,
            false,
            config.f,
            false,
            &config,
            &mut slot_total,
        )?;
        let stats = layout_stats(&config)?;
        let used = input.used() - start;
        input.require(
            stats
                .encoded_bytes
                .checked_sub(used)
                .ok_or(Error::Invalid("manifest config size"))?,
        )?;
        if input.count(stats.tensors as u128)? != stats.tensors {
            return Err(Error::Invalid("tensor count"));
        }
        let table = config.tensor_table()?;
        let mut tensors = Vec::new();
        let mut fields = BTreeMap::new();
        for spec in table {
            let b = input.count(MAX_NAME_BYTES as u128)?;
            if b != spec.name.len() {
                return Err(Error::Invalid("tensor name length"));
            }
            let mut name = [0; MAX_NAME_BYTES];
            input.exact(&mut name[..b])?;
            if name[..b] != *spec.name.as_bytes() {
                return Err(Error::Invalid("tensor name or order"));
            }
            if input.count(3)? != spec.shape.len() {
                return Err(Error::Invalid("tensor rank"));
            }
            for &dim in &spec.shape {
                if input.u32()? as u128 != dim as u128 {
                    return Err(Error::Invalid("tensor dimension"));
                }
            }
            let geometry = Geometry::for_manifest(
                config.manifest_format(),
                config.profile,
                &spec.name,
                &spec.shape,
            )?;
            let n = input.count(geometry.chunk_count() as u128)?;
            if n != geometry.chunk_count() {
                return Err(Error::Invalid("chunk reference count"));
            }
            input.require(mul(n as u128, 32)?)?;
            let mut chunks = Vec::new();
            for j in 0..n {
                let digest = input.fixed()?;
                insert_field(&mut fields, digest, geometry.chunk_elements(j)?)?;
                reserve(&mut chunks, 1)?;
                chunks.push(digest);
            }
            reserve(&mut tensors, 1)?;
            tensors.push(Tensor {
                spec,
                geometry,
                chunks,
            });
        }
        if input.used() - start != stats.encoded_bytes {
            return Err(Error::Invalid("manifest encoded size"));
        }
        Self::from_validated(config, tensors, stats, fields)
    }
}

fn write_block(out: &mut impl Write, layer: &LayerConfig, format_two: bool) -> Result<()> {
    let (width, slots) = match &layer.feed_forward {
        FeedForward::Dense { width } => (*width, &[][..]),
        FeedForward::Moe { width, slots } => (*width, slots.as_slice()),
    };
    out.write_all(&[u8::from(layer.bypass)])?;
    out.write_all(&(width as u32).to_le_bytes())?;
    count(out, slots.len())?;
    for slot in slots {
        out.write_all(&slot.id.to_le_bytes())?;
        out.write_all(&[u8::from(slot.enabled)])?;
    }
    if format_two {
        out.write_all(&(layer.h as u32).to_le_bytes())?;
        match layer.shape {
            AttentionShape::Linear { b, c } => {
                for dimension in [b, c] {
                    out.write_all(&(dimension as u32).to_le_bytes())?;
                }
            }
            AttentionShape::Sparse {
                a,
                u,
                w,
                q,
                k,
                j,
                i,
            } => {
                for dimension in [a, u, w, q, k, j, i] {
                    out.write_all(&(dimension as u32).to_le_bytes())?;
                }
            }
        }
    }
    Ok(())
}

fn read_block(
    input: &mut Input<impl Read>,
    attention: AttentionKind,
    dense: bool,
    initial_width: usize,
    bypass_allowed: bool,
    config: &Config,
    slot_total: &mut u128,
) -> Result<LayerConfig> {
    let bypass = input.bool()?;
    if bypass && !bypass_allowed {
        return Err(Error::Invalid("layer bypass"));
    }
    let width = host(input.u32()? as u128)?;
    if !(initial_width..=config.intermediate_limit()).contains(&width)
        || !(width - initial_width).is_multiple_of(16)
    {
        return Err(Error::Invalid("intermediate width"));
    }
    let n = input.count(config.slot_limit() as u128)?;
    let feed_forward = if dense {
        if n != 0 {
            return Err(Error::Invalid("dense slots"));
        }
        FeedForward::Dense { width }
    } else {
        if n < 8 {
            return Err(Error::Invalid("MoE slot count"));
        }
        *slot_total = add(*slot_total, n as u128)?;
        if mul(*slot_total, 3)? > MAX_TENSORS as u128 {
            return Err(Error::Limit("allocated slots"));
        }
        input.require(mul(n as u128, 5)?)?;
        let mut slots: Vec<ExpertSlot> = Vec::new();
        for _ in 0..n {
            let id = input.u32()?;
            if slots.last().is_some_and(|s| s.id >= id) {
                return Err(Error::Invalid("slot ID order"));
            }
            let enabled = input.bool()?;
            reserve(&mut slots, 1)?;
            slots.push(ExpertSlot { id, enabled });
        }
        FeedForward::Moe { width, slots }
    };
    let (h, shape) = if config.manifest_format() == 2 {
        let mut dimension = || host(input.u32()? as u128);
        let h = dimension()?;
        let shape = match attention {
            AttentionKind::Linear => AttentionShape::Linear {
                b: dimension()?,
                c: dimension()?,
            },
            AttentionKind::Sparse => AttentionShape::Sparse {
                a: dimension()?,
                u: dimension()?,
                w: dimension()?,
                q: dimension()?,
                k: dimension()?,
                j: dimension()?,
                i: dimension()?,
            },
        };
        (h, shape)
    } else {
        (config.h, config.initial_attention(attention))
    };
    Ok(LayerConfig {
        attention,
        h,
        shape,
        feed_forward,
        bypass,
    })
}
