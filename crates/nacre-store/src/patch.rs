use std::io::{Read, Write};

use nacre_codec::{HashContext, Hasher, Network, h};

use crate::wire::{Input, count, var_len};
use crate::{Error, FORMAT, Hash, Manifest, Result, add, mul, reserve, zero_hash};

pub const RELEASE_BYTES: usize = 82;
pub const MAX_PATCH_BYTES: u128 = u64::MAX as u128;
const HISTORICAL_PATCH_BYTES: u128 = 8_589_934_592;
const HISTORICAL_PATCH_RAW_BYTES: u128 = 17_592_186_044_416;

fn patch_limit(historical: bool) -> u128 {
    if historical {
        HISTORICAL_PATCH_BYTES
    } else {
        MAX_PATCH_BYTES
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub height: u64,
    pub model: Hash,
}
/// A checked release endpoint. A numeric network must pass through
/// [`Release::new`] or [`Network::from_id`] before it can be stored or hashed.
///
/// ```compile_fail
/// use nacre_store::{Point, Release};
/// let release = Release {
///     network: 0,
///     fork: 0,
///     block_id: [0; 32],
///     point: Point { height: 0, model: [0; 32] },
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    pub network: Network,
    pub fork: u32,
    pub block_id: Hash,
    pub point: Point,
}
impl Release {
    /// Construct a release from a numeric network ID. Fork zero is valid.
    pub fn new(network: u32, fork: u32, block_id: Hash, point: Point) -> Result<Self> {
        Ok(Self {
            network: Network::from_id(network).ok_or(Error::Invalid("release network"))?,
            fork,
            block_id,
            point,
        })
    }

    pub fn encode(&self) -> [u8; RELEASE_BYTES] {
        let mut bytes = [0; RELEASE_BYTES];
        bytes[..2].copy_from_slice(&FORMAT.to_le_bytes());
        bytes[2..6].copy_from_slice(&self.network.id().to_le_bytes());
        bytes[6..10].copy_from_slice(&self.fork.to_le_bytes());
        bytes[10..42].copy_from_slice(&self.block_id);
        bytes[42..50].copy_from_slice(&self.point.height.to_le_bytes());
        bytes[50..].copy_from_slice(&self.point.model);
        bytes
    }
    pub fn id(&self) -> Hash {
        h(HashContext::Release, &self.encode())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes)
    }
    pub fn decode_from(reader: &mut nacre_codec::Reader<'_>) -> Result<Self> {
        reader.require(RELEASE_BYTES)?;
        let release = Self::decode(&reader.remaining_bytes()[..RELEASE_BYTES])?;
        reader.take(RELEASE_BYTES)?;
        Ok(release)
    }
    pub fn read(input: impl Read) -> Result<Self> {
        let mut input = Input::new(input, RELEASE_BYTES as u128);
        let release = Self::read_from(&mut input)?;
        input.finish()?;
        Ok(release)
    }
    fn read_from(input: &mut Input<impl Read>) -> Result<Self> {
        input.version()?;
        Ok(Self {
            network: Network::from_id(input.u32()?).ok_or(Error::Invalid("release network"))?,
            fork: input.u32()?,
            block_id: input.fixed()?,
            point: Point {
                height: input.u64()?,
                model: input.fixed()?,
            },
        })
    }
}

/// Canonical patch index. Chunk transfer objects are carried separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    source: Release,
    target: Release,
    manifest: Manifest,
    missing: Vec<Hash>,
    raw_bytes: u128,
    index_bytes: u128,
}

fn difference(source: &Manifest, target: &Manifest) -> Result<Vec<Hash>> {
    let mut missing = Vec::new();
    for (&digest, &length) in target.fields() {
        if let Some(&old_length) = source.fields().get(&digest) {
            if old_length != length {
                return Err(Error::Invalid("endpoint digest length mismatch"));
            }
        } else if digest != zero_hash(length)? {
            reserve(&mut missing, 1)?;
            missing.push(digest);
        }
    }
    Ok(missing)
}

impl Patch {
    pub fn build(
        source: Release,
        target: Release,
        source_manifest: &Manifest,
        target_manifest: Manifest,
    ) -> Result<Self> {
        if source.network != target.network {
            return Err(Error::Invalid("patch network mismatch"));
        }
        if source.point.model != source_manifest.model_hash()
            || target.point.model != target_manifest.model_hash()
        {
            return Err(Error::Invalid("release model hash"));
        }
        let missing = difference(source_manifest, &target_manifest)?;
        Self::from_parts(source, target, target_manifest, missing)
    }
    fn from_parts(
        source: Release,
        target: Release,
        manifest: Manifest,
        missing: Vec<Hash>,
    ) -> Result<Self> {
        if source.network != target.network {
            return Err(Error::Invalid("patch network mismatch"));
        }
        if target.point.model != manifest.model_hash() {
            return Err(Error::Invalid("target model hash"));
        }
        if missing.len() > manifest.fields().len() {
            return Err(Error::Limit("patch missing fields"));
        }
        if missing.windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Invalid("patch missing order"));
        }
        let index_bytes = add(
            add(
                add(
                    2 + 2 * RELEASE_BYTES as u128,
                    manifest.stats().encoded_bytes,
                )?,
                var_len(missing.len() as u128),
            )?,
            mul(32, missing.len() as u128)?,
        )?;
        if index_bytes > patch_limit(manifest.config().is_historical()) {
            return Err(Error::Limit("patch index bytes"));
        }
        let mut raw_bytes = 0;
        for digest in &missing {
            let length = *manifest
                .fields()
                .get(digest)
                .ok_or(Error::Invalid("missing field absent from target"))?;
            if *digest == zero_hash(length)? {
                return Err(Error::Invalid("missing list contains zero field"));
            }
            raw_bytes = add(raw_bytes, mul(length as u128, 4)?)?;
            if manifest.config().is_historical() && raw_bytes > HISTORICAL_PATCH_RAW_BYTES {
                return Err(Error::Limit("patch raw bytes"));
            }
        }
        Ok(Self {
            source,
            target,
            manifest,
            missing,
            raw_bytes,
            index_bytes,
        })
    }
    pub fn source(&self) -> &Release {
        &self.source
    }
    pub fn target(&self) -> &Release {
        &self.target
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn missing(&self) -> &[Hash] {
        &self.missing
    }
    pub fn raw_bytes(&self) -> u128 {
        self.raw_bytes
    }
    pub fn index_bytes(&self) -> u128 {
        self.index_bytes
    }
    pub fn id(&self) -> Hash {
        let mut hasher = Hasher::new(HashContext::Patch);
        self.write(&mut hasher)
            .expect("validated patch and infallible hash sink");
        hasher.finalize()
    }
    pub fn write(&self, mut out: impl Write) -> Result<()> {
        out.write_all(&self.manifest.format().to_le_bytes())?;
        out.write_all(&self.source.encode())?;
        out.write_all(&self.target.encode())?;
        self.manifest.write(&mut out)?;
        count(&mut out, self.missing.len())?;
        for digest in &self.missing {
            out.write_all(digest)?;
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reserve(&mut bytes, crate::host(self.index_bytes)?)?;
        self.write(&mut bytes)?;
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::read_sized(bytes, bytes.len() as u128)
    }
    pub fn read_historical(input: impl Read) -> Result<Self> {
        Self::read_selected(input, true)
    }

    pub fn read(input: impl Read) -> Result<Self> {
        Self::read_selected(input, false)
    }

    fn read_selected(input: impl Read, historical: bool) -> Result<Self> {
        let mut input = Input::new(input, patch_limit(historical));
        let patch = Self::read_from(&mut input, historical)?;
        input.finish()?;
        Ok(patch)
    }
    /// Read a patch index with a declared total length, for bulk framing.
    pub fn read_sized(input: impl Read, size: u128) -> Result<Self> {
        Self::read_sized_selected(input, size, false)
    }

    /// Bulk framing when the caller has selected historical production rules.
    pub fn read_historical_sized(input: impl Read, size: u128) -> Result<Self> {
        Self::read_sized_selected(input, size, true)
    }

    fn read_sized_selected(input: impl Read, size: u128, historical: bool) -> Result<Self> {
        if size > patch_limit(historical) {
            return Err(Error::Limit("patch index bytes"));
        }
        let mut input = Input::new(input, size);
        let patch = Self::read_from(&mut input, historical)?;
        if input.used() != size {
            return Err(Error::Invalid("declared patch size"));
        }
        input.finish()?;
        Ok(patch)
    }
    fn read_from(input: &mut Input<impl Read>, historical: bool) -> Result<Self> {
        let format = input.u16()?;
        if !matches!(format, 1 | 2) {
            return Err(Error::Invalid("patch format"));
        }
        let source = Release::read_from(input)?;
        let target = Release::read_from(input)?;
        if source.network != target.network {
            return Err(Error::Invalid("patch network mismatch"));
        }
        let manifest = Manifest::read_from(input, Some(historical))?;
        if format != manifest.format() {
            return Err(Error::Invalid("patch and target manifest format"));
        }
        if target.point.model != manifest.model_hash() {
            return Err(Error::Invalid("target model hash"));
        }
        let n = input.count(manifest.fields().len() as u128)?;
        input.require(mul(n as u128, 32)?)?;
        let mut missing = Vec::new();
        for _ in 0..n {
            let digest = input.fixed()?;
            if missing.last().is_some_and(|prev| *prev >= digest) {
                return Err(Error::Invalid("patch missing order"));
            }
            let length = *manifest
                .fields()
                .get(&digest)
                .ok_or(Error::Invalid("missing field absent from target"))?;
            if digest == zero_hash(length)? {
                return Err(Error::Invalid("missing list contains zero field"));
            }
            reserve(&mut missing, 1)?;
            missing.push(digest);
        }
        let patch = Self::from_parts(source, target, manifest, missing)?;
        if input.used() != patch.index_bytes {
            return Err(Error::Invalid("patch index size"));
        }
        Ok(patch)
    }

    /// Authenticate both endpoints with the caller's validated header/branch
    /// context, then verify the exact set difference. The authenticator must
    /// enforce selected network, ancestry or explicit branch switch, and fork
    /// rules. The index alone cannot establish history or measured gain.
    pub fn verify<'a>(
        &'a self,
        source: &'a Manifest,
        authenticate: impl FnOnce(&Release, &Release) -> Result<()>,
    ) -> Result<VerifiedPatch<'a>> {
        authenticate(&self.source, &self.target)?;
        if source.model_hash() != self.source.point.model {
            return Err(Error::Invalid("source model hash"));
        }
        if difference(source, &self.manifest)? != self.missing {
            return Err(Error::Invalid("incorrect missing set"));
        }
        Ok(VerifiedPatch {
            patch: self,
            source,
        })
    }
}

/// Index and authenticated endpoints verified. Every field still needs
/// verification by the store before use or installation.
pub struct VerifiedPatch<'a> {
    patch: &'a Patch,
    source: &'a Manifest,
}
impl<'a> VerifiedPatch<'a> {
    pub fn patch(&self) -> &'a Patch {
        self.patch
    }
    pub fn source_manifest(&self) -> &'a Manifest {
        self.source
    }
    pub fn target_manifest(&self) -> &'a Manifest {
        &self.patch.manifest
    }
}
