//! Full model-folder exports (spec 02 and 12 §5), with a deterministic
//! block-scaled FP8 derivative and a lossless, manifest-checked F32 inverse.
//!
//! Callers authenticate a store Release against their selected chain. Exports
//! consume an immutable, verified version pin. The F32 inverse checks the
//! expected authenticated Release and every chunk before publishing it.

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

mod folder;
mod fp8;
mod index;
mod projection;
mod shard;
mod slices;

pub use folder::{
    read_index, read_index_with, recover_exports, verify_file, verify_files, verify_files_with,
};
pub use fp8::{CONVERSION_RULE as FP8_CONVERSION_RULE, Fp8Matrix, decode_e4m3, quantize_fp8};
pub use index::{
    Codec, ExportIndex, File, INDEX_FILE, LOCAL_INDEX_FILE, LayerMap, MAX_FILE_BYTES, ObjectLimit,
    Row, Slice,
};
use nacre_order::node::capacity::{self as node_capacity, ExportNode};
pub use nacre_store::{PinnedVersion, Point, Release};
pub use projection::{REFERENCE_CONFIG_SHA256, project_config};
pub use slices::{Preview, RoutingCounts, preview};

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
};

use nacre_codec::{BoundedBytes, BoundedString, List};
use nacre_store::{Manifest, Store, StoreCapacity, VerifiedPatch, distinct_chunk_bytes};
use serde_json::{Value, json};

use crate::{
    folder::{CONFIG_FILE, FIXED_FILES, MANIFEST_FILE, TENSOR_INDEX_FILE},
    index::FORMAT,
    shard::Plan,
};

pub const CODEC_VERSION: &str = "1";
pub const PRODUCTION_CODEC_VERSION: &str = "2";
pub const LOCAL_CODEC_VERSION: &str = "nacre-safetensors-local/1";
pub const PRODUCTION_LOCAL_CODEC_VERSION: &str = "nacre-safetensors-local/2";
pub const DEFAULT_SHARD_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Io(std::io::Error),
    Nbe(nacre_codec::Error),
    Model(nacre_model::Error),
    Store(nacre_store::Error),
    Json(serde_json::Error),
    Node(nacre_order::node::Failure),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "invalid export: {message}"),
            Self::Io(error) => error.fmt(f),
            Self::Nbe(error) => error.fmt(f),
            Self::Model(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
            Self::Json(error) => error.fmt(f),
            Self::Node(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<nacre_host::publish::PublishError> for Error {
    fn from(error: nacre_host::publish::PublishError) -> Self {
        use nacre_host::publish::PublishError;

        match error {
            PublishError::AlreadyExists => {
                std::io::Error::from(std::io::ErrorKind::AlreadyExists).into()
            }
            PublishError::Io(error) => Self::Io(error),
            error @ PublishError::Unsupported { .. } => {
                Self::Io(std::io::Error::new(std::io::ErrorKind::Unsupported, error))
            }
        }
    }
}
impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Nbe(error)
    }
}
impl From<nacre_model::Error> for Error {
    fn from(error: nacre_model::Error) -> Self {
        Self::Model(error)
    }
}
impl From<nacre_store::Error> for Error {
    fn from(error: nacre_store::Error) -> Self {
        Self::Store(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<nacre_order::node::Failure> for Error {
    fn from(error: nacre_order::node::Failure) -> Self {
        Self::Node(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportOptions {
    pub codec: Codec,
    /// Target sum of tensor payload bytes per shard. A single tensor and its
    /// scale companion may exceed the target and are kept in one shard.
    pub shard_payload_bytes: u64,
    /// Active 06.ObjectLimit; it bounds the written index, not the format.
    pub object_limit: ObjectLimit,
}
impl ExportOptions {
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
            shard_payload_bytes: DEFAULT_SHARD_PAYLOAD_BYTES,
            object_limit: ObjectLimit::INITIAL,
        }
    }

    fn published(self) -> bool {
        self.codec == Codec::F32 && self.shard_payload_bytes == DEFAULT_SHARD_PAYLOAD_BYTES
    }

    fn version(self, manifest_format: u16) -> &'static str {
        match (self.published(), manifest_format) {
            (true, 2) => PRODUCTION_CODEC_VERSION,
            (true, _) => CODEC_VERSION,
            (false, 2) => PRODUCTION_LOCAL_CODEC_VERSION,
            (false, _) => LOCAL_CODEC_VERSION,
        }
    }

    fn settings(self, manifest_format: u16) -> Result<Vec<u8>> {
        if !(1..=shard::MAX_SHARD_PAYLOAD_BYTES).contains(&self.shard_payload_bytes) {
            return Err(Error::Invalid("shard payload target"));
        }
        if self.published() {
            return Ok(Vec::new());
        }
        if self.codec == Codec::Gguf {
            return Err(Error::Invalid("unsupported export codec"));
        }
        let mut settings = json!({
            "format": 1,
            "reference_config_sha256": REFERENCE_CONFIG_SHA256,
            "shard_payload_bytes": self.shard_payload_bytes,
            "shard_order": "canonical tensor ordinal then trailing expert padding by UTF-8 name; greedily pack whole weight and scale within payload target and conservative header budget (64+sum(160+entry name bytes)<=99999993); oversized part singleton; payload offsets F32 then FP8 and UTF-8 name within dtype; compact JSON header keys in UTF-8 order, __metadata__.format=pt, padded with ASCII spaces to multiple of 8 bytes",
            "tensor_layout": "contiguous logical last index fastest; allocated expert rows; right-pad intermediate axes and trailing expert rows/biases with positive zero",
            "loader_adapter": "glm5_next_text v5.17.0; strip model.language_model prefix for Transformers (replace with model for vLLM, including exclusion prefixes); concatenate q,k,v conv1d axis 0; forget_gate before f_a_proj,f_b_proj,dt_bias,A_log; hc_attn/ffn to attn_hc/ffn_hc; stack experts by row and gate then up; separate root lm_head and layer N MTP; apply manifest true widths, enabled masks and bypass, exclude padding before routing; reject unsupported geometry or flags",
            "unquantized_dtype": "F32",
            "runtime_dtype": if self.codec == Codec::F32 { "float32" } else { "bfloat16" },
        });
        if manifest_format == 2 {
            settings["format"] = json!(2);
            settings["shard_order"] = json!(
                "canonical tensor ordinal; greedily pack whole weight and scale within the payload and header bounds; oversized part singleton; F32 then FP8 and UTF-8 name within dtype"
            );
            settings["tensor_layout"] = json!(
                "contiguous logical last index fastest; exact local extents; allocated expert rows"
            );
            settings["loader_adapter"] = json!(
                "Nacre Manifest 2; block-local dimensions, fixed normalization, masks, bypass, global residuals and shifted MTP"
            );
        }
        if self.codec == Codec::Fp8 {
            settings["fp8"] = json!({
                "fmt": "e4m3", "dtype": "F8_E4M3", "weight_block_size": [128, 128], "activation_scheme": "dynamic",
                "exclusions": "46a050b text modules_to_not_convert by attention/block kind, remap layer numbers and model.language_model prefix; remove vision; quantize only nonexcluded rank-two .weight tensors",
                "conversion": FP8_CONVERSION_RULE,
            });
        }
        settings.sort_all_objects();
        Ok(serde_json::to_vec(&settings)?)
    }

    fn from_index(index: &ExportIndex, object_limit: ObjectLimit) -> Result<Self> {
        if index.is_published() || index.slice != Slice::Full {
            return Ok(Self {
                object_limit,
                ..Self::new(Codec::F32)
            });
        }
        let settings: Value = serde_json::from_slice(index.settings.as_slice())?;
        let target = settings["shard_payload_bytes"]
            .as_u64()
            .ok_or(Error::Invalid("shard payload target"))?;
        let options = Self {
            codec: index.codec,
            shard_payload_bytes: target,
            object_limit,
        };
        if options.version(index.manifest_format()) != index.codec_version.as_str()
            || options.settings(index.manifest_format())? != index.settings.as_slice()
        {
            return Err(Error::Invalid("unsupported converter settings"));
        }
        Ok(options)
    }
}

fn element_count(shape: &[usize]) -> Result<usize> {
    if shape.is_empty() || shape.len() > 3 || shape.contains(&0) {
        return Err(Error::Invalid("tensor shape"));
    }
    let count = shape
        .iter()
        .try_fold(1u128, |count, &dim| count.checked_mul(dim as u128))
        .ok_or(Error::Invalid("tensor shape product"))?;
    if count > isize::MAX as u128 {
        return Err(Error::Invalid("tensor element count"));
    }
    Ok(count as usize)
}

fn json_bytes(mut value: Value) -> Result<Vec<u8>> {
    value.sort_all_objects();
    let mut bytes = serde_json::to_vec_pretty(&value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Export staging/commit boundaries. Observers may return an error to
/// interrupt the operation. After Renamed the destination contains a complete
/// model folder; before it the destination is absent. Any abandoned stage is
/// reclaimed when the parent is reopened or a new export starts. Observers
/// run under the export-parent write lock and must not start another export
/// to that same parent from within the callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportStage<'a> {
    Preflight(ExportCapacity),
    Staged,
    File(&'a str, FileStage),
    /// The staged directory passed the host namespace barrier.
    DirectorySynced,
    Renamed,
    /// Both parents passed the host namespace barriers after promotion.
    Durable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileStage {
    Created,
    Written,
    Synced,
    Linked,
}

/// Model-specific capacity figures for a complete staged export. The logical
/// payload bound includes the exact new index length and enough space to
/// copy every reused file if hard links are unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportCapacity {
    pub canonical_bytes: u128,
    pub distinct_chunk_bytes: u128,
    pub export_bytes: u128,
    pub reusable_file_bytes: u128,
    pub peak_extra_bytes: u128,
}

impl ExportCapacity {
    pub fn check_free_bytes(self, available: u128) -> Result<()> {
        nacre_store::check_free_bytes(self.peak_extra_bytes, available)?;
        Ok(())
    }
}

#[cfg(any(windows, test))]
fn check_physical_space(
    file_lengths: impl IntoIterator<Item = u64>,
    index_len: u128,
    unit: std::num::NonZeroU128,
    available: u128,
) -> Result<()> {
    let unit = unit.get();
    let required = file_lengths
        .into_iter()
        .map(u128::from)
        .chain([index_len])
        .try_fold(0_u128, |total, length| {
            let rounded = length.div_ceil(unit).checked_mul(unit)?;
            total.checked_add(rounded)
        })
        .ok_or(nacre_store::Error::Limit("export allocation size"))?;
    Ok(nacre_store::check_free_bytes(required, available)?)
}

#[cfg(windows)]
fn reserve_export_disk(
    folder: &Path,
    capacity: ExportCapacity,
    index: &ExportIndex,
    index_len: u128,
) -> Result<nacre_host::windows::capacity::DiskReservation> {
    use std::io::{Error, ErrorKind};

    let disk = folder::disk_budget(folder)?;
    let measured = disk.measure()?;
    let records = index.files.as_slice();
    check_physical_space(
        records.iter().map(|record| record.length),
        index_len,
        measured.allocation_unit.into(),
        u128::from(measured.volume_free_bytes),
    )?;
    capacity.check_free_bytes(u128::from(measured.available_bytes))?;

    // Keep an admission across the writes so exports under different parents
    // and other users of the volume budget share the pending balance.
    let mut lengths = Vec::new();
    lengths
        .try_reserve_exact(records.len() + 1)
        .map_err(|_| Error::from(ErrorKind::OutOfMemory))?;
    lengths.extend(records.iter().map(|record| record.length));
    lengths.push(u64::try_from(index_len).map_err(|_| Error::from(ErrorKind::StorageFull))?);
    Ok(disk
        .try_reserve(&lengths)?
        .ok_or(ErrorKind::StorageFull)
        .map_err(Error::from)?)
}

struct Reuse<'a> {
    folder: &'a Path,
    // New file path to the independently trusted old file record. After
    // linking or copying, the staged bytes must match its expected digest.
    files: BTreeMap<String, &'a File>,
}

fn plan(manifest: &Manifest, options: ExportOptions) -> Result<Plan> {
    Plan::new(
        manifest.config(),
        manifest.tensors().iter().map(nacre_store::Tensor::spec),
        options.codec,
        options.shard_payload_bytes,
    )
}

/// Write a complete immutable version folder. The three pinned tokenizer files
/// must be supplied unchanged. Published F32 uses the fixed v1 conversion and
/// sharding settings; FP8 and custom sharding produce explicitly local metadata.
/// The final folder is atomically renamed into place only after all files and
/// the index have been synced. Existing destinations are rejected.
pub fn export(
    folder: impl AsRef<Path>,
    version: &PinnedVersion,
    tokenizer_dir: impl AsRef<Path>,
    options: ExportOptions,
) -> Result<ExportIndex> {
    export_with(folder, version, tokenizer_dir, options, |_| Ok(()))
}

pub fn export_with(
    folder: impl AsRef<Path>,
    version: &PinnedVersion,
    tokenizer_dir: impl AsRef<Path>,
    options: ExportOptions,
    mut progress: impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    export_admitted(
        folder.as_ref(),
        version,
        tokenizer_dir.as_ref(),
        options,
        &node_capacity::Host,
        &mut progress,
    )
}

/// Export a local F32 derivative while retaining the authenticated source manifest.
pub fn export_slice_with(
    folder: impl AsRef<Path>,
    version: &PinnedVersion,
    tokenizer_dir: impl AsRef<Path>,
    slice: Slice,
    routes: &RoutingCounts,
    limit: ObjectLimit,
    mut progress: impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    let layout = slices::select(version.manifest(), &slice, routes)?;
    let options = ExportOptions {
        object_limit: limit,
        ..ExportOptions::new(Codec::F32)
    };
    let prepared = prepare_layout(
        *version.release(),
        version.manifest(),
        options,
        slice,
        layout,
    )?;
    export_prepared(
        folder.as_ref(),
        version,
        tokenizer_dir.as_ref(),
        prepared,
        &node_capacity::Host,
        &mut progress,
    )
}

/// Export the node's selected model with its full node-wide capacity
/// report. The same writer and validation are used for independent pins.
pub fn export_node(
    folder: impl AsRef<Path>,
    node: &dyn ExportNode,
    tokenizer_dir: impl AsRef<Path>,
    options: ExportOptions,
) -> Result<ExportIndex> {
    let destination = folder.as_ref();
    let source = node.export_capacity_source();
    let parent = folder::export_parent(destination);
    node_capacity::check_export_volume_using(
        parent,
        &parent.join(".nacre-export-staging/folders"),
        source,
    )?;
    let (release, manifest) = node.export_manifest()?;
    let prepared = prepare_export(release, &manifest, options)?;
    let report = node.export_report(&manifest, destination, None, prepared.demand())?;
    report.check()?;
    let version = node.pin_export_model()?;
    if version.release() != &release || version.manifest() != &manifest {
        return Err(Error::Invalid("export model changed after preflight"));
    }
    write_export(
        destination,
        &version,
        tokenizer_dir.as_ref(),
        prepared,
        None,
        source,
        &mut |_| Ok(()),
    )
}

fn export_admitted(
    destination: &Path,
    version: &PinnedVersion,
    tokenizer_dir: &Path,
    options: ExportOptions,
    source: &dyn node_capacity::Source,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    let prepared = prepare_export(*version.release(), version.manifest(), options)?;
    export_prepared(
        destination,
        version,
        tokenizer_dir,
        prepared,
        source,
        progress,
    )
}

fn export_prepared(
    destination: &Path,
    version: &PinnedVersion,
    tokenizer_dir: &Path,
    prepared: PreparedExport,
    source: &dyn node_capacity::Source,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    let report = node_capacity::preflight_export(
        version.store(),
        version.manifest(),
        destination,
        None,
        prepared.demand(),
        source,
    )?;
    report.check()?;
    write_export(
        destination,
        version,
        tokenizer_dir,
        prepared,
        None,
        source,
        progress,
    )
}

/// Update an immutable local export after an authenticated patch. `previous`
/// is the independently trusted index for an export created by this converter
/// (for example saved from a completed export call). Its inventory and all
/// raw digests are rechecked. The target must be pinned in the store, and the
/// source and target Releases must equal the verified patch endpoints.
/// Shards with identical physical headers and canonical input identities are
/// reused by hard link on the same filesystem. The old folder remains readable.
/// Completed folders are immutable for as long as any reader or link uses them.
pub fn reexport(
    folder: impl AsRef<Path>,
    source_folder: impl AsRef<Path>,
    previous: &ExportIndex,
    target: &PinnedVersion,
    patch: &VerifiedPatch<'_>,
    limit: ObjectLimit,
) -> Result<ExportIndex> {
    reexport_with(
        folder,
        source_folder,
        previous,
        target,
        patch,
        limit,
        |_| Ok(()),
    )
}

pub fn reexport_with(
    folder: impl AsRef<Path>,
    source_folder: impl AsRef<Path>,
    previous: &ExportIndex,
    target: &PinnedVersion,
    patch: &VerifiedPatch<'_>,
    limit: ObjectLimit,
    mut progress: impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    if &previous.release != patch.patch().source()
        || target.release() != patch.patch().target()
        || target.manifest() != patch.target_manifest()
    {
        return Err(Error::Invalid("export patch endpoints"));
    }
    if previous.slice != Slice::Full {
        return Err(Error::Invalid("patch reuse requires a full export"));
    }
    let source_folder = source_folder.as_ref();
    let options = ExportOptions::from_index(previous, limit)?;
    let prepared = prepare_export(*target.release(), target.manifest(), options)?;
    let report = node_capacity::preflight_export(
        target.store(),
        target.manifest(),
        folder.as_ref(),
        Some(source_folder),
        prepared.demand(),
        &node_capacity::Host,
    )?;
    report.check()?;
    verify_files_with(source_folder, previous, limit)?;
    let source = read_manifest(source_folder, previous)?;
    if &source != patch.source_manifest() {
        return Err(Error::Invalid("source export manifest differs from patch"));
    }
    let source_plan = plan(&source, options)?;
    check_layout(source_folder, previous, &source, &source_plan)?;
    let mut files = BTreeMap::new();
    for name in folder::TOKENIZER_FILES {
        files.insert(name.to_owned(), folder::record(previous, name)?);
    }
    for (number, old_number) in
        prepared
            .plan
            .matching_shards(target.manifest(), &source, &source_plan)
    {
        let name = shard::shard_name(number, prepared.plan.shards.len());
        let old = shard::shard_name(old_number, source_plan.shards.len());
        files.insert(name, folder::record(previous, &old)?);
    }
    let reuse = Reuse {
        folder: source_folder,
        files,
    };
    write_export(
        folder.as_ref(),
        target,
        source_folder,
        prepared,
        Some(&reuse),
        &node_capacity::Host,
        &mut progress,
    )
}

struct PreparedExport {
    options: ExportOptions,
    plan: Plan,
    index: ExportIndex,
    config: Vec<u8>,
    capacity: ExportCapacity,
    memory: u128,
}

impl PreparedExport {
    fn demand(&self) -> node_capacity::ExportDemand {
        node_capacity::ExportDemand {
            bytes: self.capacity.peak_extra_bytes,
            files: self.index.files.as_slice().len() as u128 + 1,
            memory: self.memory,
        }
    }
}

fn prepare_export(
    release: Release,
    manifest: &Manifest,
    options: ExportOptions,
) -> Result<PreparedExport> {
    let layout = slices::Layout::new(manifest, manifest.config().clone(), options, false)?;
    prepare_layout(release, manifest, options, Slice::Full, layout)
}

fn prepare_layout(
    release: Release,
    manifest: &Manifest,
    options: ExportOptions,
    slice: Slice,
    layout: slices::Layout,
) -> Result<PreparedExport> {
    let settings = if slice == Slice::Full {
        options.settings(manifest.format())?
    } else {
        Vec::new()
    };
    let mapping = projection::layer_map(&layout.config)?;
    let slices::Layout {
        plan,
        config_bytes,
        lengths,
        ..
    } = layout;
    let files = lengths
        .iter()
        .map(|(path, length)| {
            Ok(File {
                path: BoundedString::new(path.clone())?,
                length: *length,
                digest: [0; 32],
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let index = ExportIndex {
        format: FORMAT,
        release,
        codec: options.codec,
        codec_version: BoundedString::new(options.version(manifest.format()).to_owned())?,
        settings: BoundedBytes::new(settings)?,
        slice,
        mapping,
        files: List::new(files)?,
    };
    // Check bounds and exact encoded length before writing any payloads.
    index.validate_folder(options.object_limit)?;
    let export_bytes = index
        .files
        .as_slice()
        .iter()
        .map(|file| u128::from(file.length))
        .sum::<u128>()
        + index.encoded_len();
    let capacity = ExportCapacity {
        canonical_bytes: manifest.stats().parameters * 4,
        distinct_chunk_bytes: distinct_chunk_bytes(manifest)?,
        export_bytes,
        reusable_file_bytes: 0,
        peak_extra_bytes: export_bytes,
    };
    let largest_tokenizer = folder::tokenizer_lengths()
        .map(|(_, length)| length)
        .max()
        .unwrap_or(0);
    let memory = u128::from(largest_tokenizer).max(plan.capacity_memory())
        + config_bytes.capacity() as u128
        + 2 * index.encoded_len();
    Ok(PreparedExport {
        options,
        plan,
        index,
        config: config_bytes,
        capacity,
        memory,
    })
}

fn write_export(
    destination: &Path,
    version: &PinnedVersion,
    tokenizer_dir: &Path,
    prepared: PreparedExport,
    reuse: Option<&Reuse<'_>>,
    source: &dyn node_capacity::Source,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<ExportIndex> {
    let PreparedExport {
        options,
        plan,
        index,
        config,
        mut capacity,
        memory,
    } = prepared;
    let manifest = version.manifest();
    if let Some(reuse) = reuse {
        for file in index.files.as_slice() {
            if let Some(old) = reuse.files.get(file.path.as_str())
                && old.length != file.length
            {
                return Err(Error::Invalid("reused file length differs from plan"));
            }
        }
    }
    let reusable_file_bytes = reuse
        .map(|reuse| {
            reuse
                .files
                .values()
                .map(|record| u128::from(record.length))
                .sum::<u128>()
        })
        .unwrap_or_default();
    capacity.reusable_file_bytes = reusable_file_bytes;
    // Windows: common's volume reservation is taken with the admission and
    // held through the rename and sync of the staged directory.
    #[cfg(windows)]
    let mut reservation = None;
    folder::transaction(
        destination,
        source,
        progress,
        |staging| {
            let sizes = index
                .files
                .as_slice()
                .iter()
                .map(|file| u128::from(file.length))
                .chain([index.encoded_len()]);
            #[cfg(all(test, unix))]
            let source = &tests::StagingProbe(source);
            node_capacity::admit_export_payload(staging, sizes, memory, source)?;
            #[cfg(windows)]
            {
                reservation = Some(reserve_export_disk(
                    staging,
                    capacity,
                    &index,
                    index.encoded_len(),
                )?);
            }
            Ok(index)
        },
        |mut index, folder, progress| {
            progress(ExportStage::Preflight(capacity))?;
            if let Some(reuse) = reuse {
                for name in folder::TOKENIZER_FILES {
                    folder::reuse_file(reuse.folder, reuse.files[name], folder, name, progress)?;
                }
            } else {
                folder::copy_tokenizers(tokenizer_dir, folder, progress)?;
            }
            folder::write_new(folder, CONFIG_FILE, &config, progress)?;
            folder::write_file(
                folder,
                MANIFEST_FILE,
                |file| {
                    manifest.write(file)?;
                    Ok(())
                },
                progress,
            )?;
            folder::write_new(folder, TENSOR_INDEX_FILE, &plan.tensor_index, progress)?;
            plan.write(folder, version, reuse, progress)?;
            let actual = folder::collect_files(folder)?;
            if actual.len() != index.files.as_slice().len() {
                return Err(Error::Invalid("unexpected staged inventory"));
            }
            for (file, planned) in actual.iter().zip(index.files.as_slice()) {
                if file.path != planned.path || file.length != planned.length {
                    return Err(Error::Invalid("staged file differs from plan"));
                }
                if let Some(reuse) = reuse
                    && let Some(old) = reuse.files.get(file.path.as_str())
                    && (old.length != file.length || old.digest != file.digest)
                {
                    return Err(Error::Invalid("reused file differs from trusted source"));
                }
            }
            index.files = List::new(actual)?;
            folder::write_file(
                folder,
                index.filename(),
                |file| {
                    use std::io::Write;
                    let mut out = std::io::BufWriter::new(file);
                    index.write(&mut out, options.object_limit)?;
                    Ok(out.flush()?)
                },
                progress,
            )?;
            Ok(index)
        },
    )
}

fn read_manifest(folder: &Path, index: &ExportIndex) -> Result<Manifest> {
    let record = folder::record(index, MANIFEST_FILE)?;
    if u128::from(record.length) > nacre_store::MAX_MANIFEST_BYTES {
        return Err(Error::Invalid("manifest size"));
    }
    let file = folder::verified_file(folder, record)?;
    let manifest = Manifest::read_sized_at_format(
        std::io::BufReader::new(file),
        record.length.into(),
        index.manifest_format(),
    )?;
    if manifest.model_hash() != index.release.point.model {
        return Err(Error::Invalid("release manifest hash"));
    }
    Ok(manifest)
}

fn check_layout(
    folder: &Path,
    index: &ExportIndex,
    manifest: &Manifest,
    plan: &Plan,
) -> Result<()> {
    if index.mapping != projection::layer_map(manifest.config())? {
        return Err(Error::Invalid("layer map differs from manifest"));
    }
    let expected_files = FIXED_FILES
        .into_iter()
        .map(str::to_owned)
        .chain((0..plan.shards.len()).map(|i| shard::shard_name(i, plan.shards.len())))
        .collect::<BTreeSet<_>>();
    if !expected_files.iter().map(String::as_str).eq(index
        .files
        .as_slice()
        .iter()
        .map(|record| record.path.as_str()))
    {
        return Err(Error::Invalid("unexpected indexed files"));
    }
    for (number, shard) in plan.shards.iter().enumerate() {
        let name = shard::shard_name(number, plan.shards.len());
        if folder::record(index, &name)?.length != shard.length {
            return Err(Error::Invalid("incorrect shard length"));
        }
    }
    let config_bytes = json_bytes(project_config(manifest.config(), index.codec)?)?;
    for (name, expected) in [
        (CONFIG_FILE, &config_bytes),
        (TENSOR_INDEX_FILE, &plan.tensor_index),
    ] {
        let bytes =
            folder::verified_bytes(folder, folder::record(index, name)?, expected.len() as u64)?;
        if &bytes != expected {
            return Err(Error::Invalid(
                "configuration or tensor index differs from manifest mapping",
            ));
        }
    }
    folder::verify_tokenizers(folder, index)
}

/// Verify and install a full F32 inverse directly into the canonical store.
/// `expected` identifies the independently selected chain endpoint and the
/// authenticator checks that endpoint before any store mutation. All shard
/// hashes, physical mapping, padding and every canonical chunk are checked.
/// Previously pinned readers remain valid, and a failed import leaves the
/// current pointer intact (verified immutable fields may remain for retry).
pub fn import_f32(
    folder: impl AsRef<Path>,
    store: &Store,
    expected: &Release,
    limit: ObjectLimit,
    authenticate: impl FnOnce(&Release) -> nacre_store::Result<()>,
) -> Result<ExportIndex> {
    import_f32_with(folder, store, expected, limit, authenticate, |_| Ok(()))
}

/// The capacity observer runs before any canonical fields are written. It
/// may combine the model budget with other node storage requirements.
pub fn import_f32_with(
    folder: impl AsRef<Path>,
    store: &Store,
    expected: &Release,
    limit: ObjectLimit,
    authenticate: impl FnOnce(&Release) -> nacre_store::Result<()>,
    progress: impl FnOnce(StoreCapacity) -> Result<()>,
) -> Result<ExportIndex> {
    let (index, manifest) = restore_f32(
        folder.as_ref(),
        store,
        expected,
        limit,
        authenticate,
        progress,
    )?;
    store.publish(expected, &manifest, |_| Ok(()))?;
    Ok(index)
}

/// Load the format-selected F32 workbench adapter from an authenticated
/// export. The exact manifest determines packed axes, masks, bypass, fixed
/// normalization and MTP semantics. The cache store retains verified chunks
/// for reuse by future loads.
pub fn load_f32_workbench(
    folder: impl AsRef<Path>,
    store: &Store,
    expected: &Release,
    limit: ObjectLimit,
    authenticate: impl FnOnce(&Release) -> nacre_store::Result<()>,
) -> Result<nacre_model::Weights> {
    let (_, manifest) = restore_f32(
        folder.as_ref(),
        store,
        expected,
        limit,
        authenticate,
        |_| Ok(()),
    )?;
    Ok(store.materialize(&manifest)?)
}

fn restore_f32(
    folder: &Path,
    store: &Store,
    expected: &Release,
    limit: ObjectLimit,
    authenticate: impl FnOnce(&Release) -> nacre_store::Result<()>,
    progress: impl FnOnce(StoreCapacity) -> Result<()>,
) -> Result<(ExportIndex, Manifest)> {
    let (index, manifest) = folder::read_index_resolving(folder, limit, |header| {
        if header.codec != Codec::F32 {
            return Err(Error::Invalid("lossless import requires F32"));
        }
        if &header.release != expected {
            return Err(Error::Invalid("unexpected import release"));
        }
        authenticate(expected)?;
        folder::read_layout_manifest(folder, header)
    })?;
    folder::check_inventory(folder, &index)?;
    // Layout was authenticated before reading any list. Also verify the
    // exact raw manifest against this writer's file inventory.
    folder::verified_file(folder, folder::record(&index, MANIFEST_FILE)?)?;
    let config_file = folder::verified_file(folder, folder::record(&index, CONFIG_FILE)?)?;
    let config: Value = serde_json::from_reader(std::io::BufReader::new(config_file))?;
    if config != project_config(manifest.config(), Codec::F32)? {
        return Err(Error::Invalid(
            "configuration differs from manifest projection",
        ));
    }
    folder::verify_tokenizers(folder, &index)?;
    progress(store.preflight_install(&manifest)?)?;
    shard::read_f32(folder, &index, &manifest, store)?;
    Ok((index, manifest))
}

#[cfg(test)]
mod tests;
