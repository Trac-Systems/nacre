//! File inventory, raw digest verification and pinned tokenizer artifacts.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use nacre_codec::{BoundedString, HashContext, h_reader};
use nacre_host::publish::{
    Directory, Entry, EntryIdentity, publish_directory, remove_entry, sync_directory,
};
use nacre_order::node::capacity as node_capacity;
use sha2::{Digest, Sha256};

use crate::{
    Error, ExportIndex, ExportStage, FileStage, Result,
    index::{self, INDEX_FILE, LOCAL_INDEX_FILE, MAX_FILE_BYTES, ObjectLimit},
};

pub(crate) const CONFIG_FILE: &str = "config.json";
pub(crate) const TENSOR_INDEX_FILE: &str = "model.safetensors.index.json";
pub(crate) const MANIFEST_FILE: &str = "manifest.nbe";
const STAGING: &str = ".nacre-export-staging";
const TOKENIZER_LICENSE_FILE: &str = "TOKENIZER-LICENSE";
pub(crate) const TOKENIZER_FILES: [&str; 4] = [
    "tokenizer.json",
    "tokenizer_config.json",
    "chat_template.jinja",
    TOKENIZER_LICENSE_FILE,
];
pub(crate) const FIXED_FILES: [&str; 7] = [
    CONFIG_FILE,
    TENSOR_INDEX_FILE,
    MANIFEST_FILE,
    "tokenizer.json",
    "tokenizer_config.json",
    "chat_template.jinja",
    TOKENIZER_LICENSE_FILE,
];

const PINS: [(&str, u64, &str); 3] = [
    (
        "tokenizer.json",
        20217442,
        "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d",
    ),
    (
        "tokenizer_config.json",
        761,
        "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc",
    ),
    (
        "chat_template.jinja",
        10950,
        "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5",
    ),
];

// Spec 01 identifies the upstream repository's MIT grant and copyright.
const TOKENIZER_LICENSE: &[u8] = include_bytes!("../TOKENIZER-LICENSE");

pub(crate) fn tokenizer_lengths() -> impl Iterator<Item = (&'static str, u64)> {
    PINS.into_iter()
        .map(|(name, length, _)| (name, length))
        .chain([(TOKENIZER_LICENSE_FILE, TOKENIZER_LICENSE.len() as u64)])
}

#[cfg(not(windows))]
fn check_directory(folder: &Path) -> Result<()> {
    if !fs::symlink_metadata(folder)?.file_type().is_dir() {
        return Err(Error::Invalid("export folder is not a real directory"));
    }
    Ok(())
}

pub(crate) fn safe_file(folder: &Path, path: &str) -> Result<File> {
    if path.len() > 512 || !index::safe_path(path) {
        return Err(Error::Invalid("unsafe export path"));
    }
    open_file(folder, path)
}

#[cfg(not(windows))]
fn open_file(folder: &Path, path: &str) -> Result<File> {
    check_directory(folder)?;
    let mut full = folder.to_path_buf();
    let mut components = path.split('/').peekable();
    while let Some(component) = components.next() {
        full.push(component);
        let kind = fs::symlink_metadata(&full)?.file_type();
        if components.peek().is_some() {
            if !kind.is_dir() {
                return Err(Error::Invalid("unsafe export path component"));
            }
        } else if !kind.is_file() {
            return Err(Error::Invalid("export path is not a regular file"));
        }
    }
    let file = File::open(full)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Invalid("export path is not a regular file"));
    }
    Ok(file)
}

#[cfg(windows)]
use windows::{check_directory, open_file, visit_files};

#[cfg(not(windows))]
fn visit_files(
    directory: &Path,
    prefix: &str,
    visit: &mut impl FnMut(String) -> Result<()>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid("non-UTF8 export path"))?;
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        BoundedString::<512>::new(path.clone())?;
        if !index::safe_path(&path) {
            return Err(Error::Invalid("unsafe export path"));
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            visit_files(&entry.path(), &path, visit)?;
        } else if kind.is_file() {
            visit(path)?;
        } else {
            return Err(Error::Invalid("non-regular export file"));
        }
    }
    Ok(())
}

pub(crate) fn write_file(
    folder: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> Result<()>,
    progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
) -> Result<()> {
    write_file_with_sync(folder, name, write, progress, File::sync_all)
}

pub(crate) fn write_file_with_sync(
    folder: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> Result<()>,
    progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
    sync: impl FnOnce(&File) -> std::io::Result<()>,
) -> Result<()> {
    #[cfg(windows)]
    let mut file = windows::create_file(folder, name)?;
    #[cfg(not(windows))]
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(folder.join(name))?;
    progress(ExportStage::File(name, FileStage::Created))?;
    write(&mut file)?;
    file.flush()?;
    progress(ExportStage::File(name, FileStage::Written))?;
    sync(&file)?;
    progress(ExportStage::File(name, FileStage::Synced))
}

pub(crate) fn write_new(
    folder: &Path,
    name: &str,
    bytes: &[u8],
    progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
) -> Result<()> {
    write_file(
        folder,
        name,
        |file| {
            file.write_all(bytes)?;
            Ok(())
        },
        progress,
    )
}

/// Reuse immutable local files by linking them into a new folder. On a
/// filesystem without hard links, copy the verified bytes without converting.
pub(crate) fn reuse_file(
    source: &Path,
    record: &index::File,
    dest: &Path,
    new_name: &str,
    progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
) -> Result<()> {
    let mut source_file = verified_file(source, record).map_err(|error| match error {
        Error::Invalid("export file digest/length mismatch" | "export file length mismatch") => {
            Error::Invalid("reused file differs from trusted source")
        }
        error => error,
    })?;
    #[cfg(windows)]
    let linked = windows::link(source, record.path.as_str(), &source_file, dest, new_name)?;
    #[cfg(not(windows))]
    let linked = match fs::hard_link(source.join(record.path.as_str()), dest.join(new_name)) {
        Ok(()) => {
            let linked = File::open(dest.join(new_name))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let (before, after) = (source_file.metadata()?, linked.metadata()?);
                if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
                    return Err(Error::Invalid("reused file identity changed"));
                }
            }
            linked.sync_all()?;
            true
        }
        Err(_) => false,
    };
    if linked {
        return progress(ExportStage::File(new_name, FileStage::Linked));
    }

    // Export preflight covers copying all reused files. Verify the bytes
    // written to the new inode before its writable handle is flushed.
    write_file(
        dest,
        new_name,
        |file| {
            let length = std::io::copy(&mut (&mut source_file).take(record.length + 1), file)?;
            if length != record.length {
                return Err(Error::Invalid("reused file differs from trusted source"));
            }
            file.rewind()?;
            let (digest, length) =
                h_reader(HashContext::ExportFile, (&mut *file).take(length + 1))?;
            if digest != record.digest || length != record.length {
                return Err(Error::Invalid("reused file differs from trusted source"));
            }
            Ok(())
        },
        progress,
    )
}

#[cfg(not(windows))]
fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(not(windows))]
fn open_stage_dir(path: &Path, identity: EntryIdentity) -> Result<File> {
    let dir = File::open(path)?;
    let metadata = dir.metadata()?;
    if !metadata.is_dir() || EntryIdentity::from_metadata(&metadata) != identity {
        return Err(Error::Invalid("export directory identity changed"));
    }
    Ok(dir)
}

#[cfg(not(windows))]
fn remove_staged_children(parent: &Directory, path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let identity = EntryIdentity::from_metadata(&metadata);
        if metadata.is_dir() {
            let child = open_stage_dir(&entry.path(), identity)?;
            remove_staged_children(&child, &entry.path())?;
        }
        remove_entry(Entry::open(parent, &entry.file_name(), identity)?)?;
    }
    Ok(())
}

// The lock covers all transactions under one parent. This limits staging to
// one live or abandoned export there, even when jobs use different names.
#[cfg(not(windows))]
fn lock_staging(
    parent: &Path,
    source: &dyn node_capacity::Source,
) -> Result<(File, Directory, Directory, PathBuf)> {
    // A caller may choose a new destination, but never inside an already
    // published immutable version folder (which would alter its inventory).
    for directory in fs::canonicalize(parent)?.ancestors() {
        for marker in [INDEX_FILE, LOCAL_INDEX_FILE] {
            match fs::symlink_metadata(directory.join(marker)) {
                Ok(_) => {
                    return Err(Error::Invalid(
                        "export parent is inside an existing derivative",
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    let output = File::open(parent)?;
    let staging = parent.join(STAGING);
    match private_dir(&staging) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => check_directory(&staging)?,
        Err(err) => return Err(err.into()),
    }
    let staging_dir = open_stage_dir(
        &staging,
        EntryIdentity::from_metadata(&fs::symlink_metadata(&staging)?),
    )?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(staging.join("lock"))?;
    lock.lock()?;
    let folders = staging.join("folders");
    match private_dir(&folders) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => check_directory(&folders)?,
        Err(err) => return Err(err.into()),
    }
    let folders_dir = open_stage_dir(
        &folders,
        EntryIdentity::from_metadata(&fs::symlink_metadata(&folders)?),
    )?;
    // Recheck the staging volume under the lock, before any export write.
    node_capacity::check_export_volume_using(parent, &folders, source)?;
    for entry in fs::read_dir(&folders)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_dir() {
            return Err(Error::Invalid("invalid export stage"));
        }
        let identity = EntryIdentity::from_metadata(&metadata);
        let stage = open_stage_dir(&entry.path(), identity)?;
        remove_staged_children(&stage, &entry.path())?;
        remove_entry(Entry::open(&folders_dir, &entry.file_name(), identity)?)?;
    }
    sync_directory(&folders_dir)?;
    sync_directory(&staging_dir)?;
    // Finish syncing the parent if the preceding process stopped after rename.
    sync_directory(&output)?;
    Ok((lock, output, folders_dir, folders))
}

/// Reopen an export parent after interruption, reclaiming only abandoned
/// private staging directories. Completed version folders remain intact.
pub fn recover_exports(parent: impl AsRef<Path>) -> Result<()> {
    #[cfg(windows)]
    let _locked = windows::lock_staging(parent.as_ref())?;
    #[cfg(not(windows))]
    let _locked = lock_staging(parent.as_ref(), &node_capacity::Host)?;
    Ok(())
}

pub(crate) fn export_parent(destination: &Path) -> &Path {
    destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Stage a new immutable export beside its destination on the same
/// filesystem. The private parent staging directory serializes recovery and
/// publication; no partially written directory occupies the destination.
#[cfg(not(windows))]
pub(crate) fn transaction<T, P>(
    destination: &Path,
    source: &dyn node_capacity::Source,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
    admit: impl FnOnce(&Path) -> Result<P>,
    write: impl FnOnce(P, &Path, &mut dyn FnMut(ExportStage<'_>) -> Result<()>) -> Result<T>,
) -> Result<T> {
    let name = destination
        .file_name()
        .ok_or(Error::Invalid("export destination"))?;
    if name.eq_ignore_ascii_case(STAGING) {
        return Err(Error::Invalid("reserved export staging name"));
    }
    let parent = export_parent(destination);
    let (_lock, output, staging_dir, staging) = lock_staging(parent, source)?;
    let stage = staging.join(name);
    match fs::symlink_metadata(destination) {
        Ok(_) => return Err(Error::Invalid("export destination exists")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let prepared = admit(&staging)?;
    private_dir(&stage)?;
    let identity = EntryIdentity::from_metadata(&fs::symlink_metadata(&stage)?);
    let stage_dir = open_stage_dir(&stage, identity)?;
    progress(ExportStage::Staged)?;
    let result = write(prepared, &stage, progress)?;
    finish_transaction(
        stage_dir,
        &staging_dir,
        name,
        identity,
        &output,
        name,
        progress,
    )?;
    Ok(result)
}

#[cfg(windows)]
pub(crate) use windows::{disk_budget, transaction};

fn finish_transaction(
    stage: Directory,
    staging: &Directory,
    staged_name: &std::ffi::OsStr,
    identity: EntryIdentity,
    output: &Directory,
    name: &std::ffi::OsStr,
    progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
) -> Result<()> {
    sync_directory(&stage)?;
    progress(ExportStage::DirectorySynced)?;
    // The Windows stage capability denies DELETE sharing.
    drop(stage);
    let staged = Entry::open(staging, staged_name, identity)?;
    publish_directory(&staged, output, name)?;
    drop(staged);
    progress(ExportStage::Renamed)?;
    sync_directory(output)?;
    sync_directory(staging)?;
    progress(ExportStage::Durable)
}

fn read_exact_file(
    mut file: File,
    length: u64,
    max: u64,
    #[cfg(test)] before_eof_check: impl FnOnce() -> std::io::Result<()>,
) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if length == 0
        || length > max
        || !metadata.is_file()
        || metadata.len() != length
        || length as u128 > isize::MAX as u128
    {
        return Err(Error::Invalid("export file length"));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length as usize)
        .map_err(|_| Error::Invalid("export file allocation"))?;
    bytes.resize(length as usize, 0);
    file.read_exact(&mut bytes)?;
    #[cfg(test)]
    before_eof_check()?;
    if file.read(&mut [0])? != 0 {
        return Err(Error::Invalid("export file length changed"));
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) fn read_exact_file_before_eof_check(
    file: File,
    length: u64,
    before_eof_check: impl FnOnce() -> std::io::Result<()>,
) -> Result<Vec<u8>> {
    read_exact_file(file, length, length, before_eof_check)
}

fn check_pin(bytes: &[u8], length: u64, sha: &str) -> Result<()> {
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if bytes.len() as u64 != length || digest != sha {
        return Err(Error::Invalid("pinned file SHA-256 or length"));
    }
    Ok(())
}

/// Read a standalone artifact whose length and digest are known before opening
/// it. Its parent need not be trusted because only the verified buffer is used.
pub(crate) fn read_pinned_file(path: &Path, length: u64, sha: &str) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(path).map_err(pinned_path)?.is_file() {
        return Err(Error::Invalid("pinned input is not a regular file"));
    }
    let bytes = read_exact_file(
        File::open(path).map_err(pinned_path)?,
        length,
        length,
        #[cfg(test)]
        || Ok(()),
    )?;
    check_pin(&bytes, length, sha)?;
    Ok(bytes)
}

/// A Windows session with Redirection Guard refuses a source path through a
/// junction a non-administrator made. Say so instead of the bare OS text.
fn pinned_path(error: std::io::Error) -> Error {
    #[cfg(windows)]
    let error = nacre_host::windows::files::untrusted_mount_point_as_denied(error);
    Error::Io(error)
}

/// Check the exact pinned bytes before writing them unchanged. Caller supplies
/// the unmodified three artifacts at spec 01's pinned revision.
pub(crate) fn copy_tokenizers(
    source: &Path,
    dest: &Path,
    progress: &mut (impl FnMut(ExportStage<'_>) -> Result<()> + ?Sized),
) -> Result<()> {
    for (name, length, sha) in PINS {
        let bytes = read_pinned_file(&source.join(name), length, sha)?;
        write_new(dest, name, &bytes, progress)?;
    }
    write_new(dest, TOKENIZER_LICENSE_FILE, TOKENIZER_LICENSE, progress)
}

pub(crate) fn collect_files(folder: &Path) -> Result<Vec<index::File>> {
    check_directory(folder)?;
    let mut files = Vec::new();
    visit_files(folder, "", &mut |name| {
        let file = safe_file(folder, &name)?;
        let length = file.metadata()?.len();
        if !index::inventory_file(&name, length) {
            return Err(Error::Invalid("export file length or inventory"));
        }
        let (digest, actual) = h_reader(HashContext::ExportFile, file.take(length + 1))?;
        if actual != length {
            return Err(Error::Invalid("export file length changed"));
        }
        files.push(index::File {
            path: BoundedString::new(name)?,
            length,
            digest,
        });
        Ok(())
    })?;
    files.sort_unstable_by(|a, b| a.path.as_str().cmp(b.path.as_str()));
    Ok(files)
}

pub(crate) fn record<'a>(index: &'a ExportIndex, path: &str) -> Result<&'a index::File> {
    let files = index.files.as_slice();
    let number = files
        .binary_search_by(|record| record.path.as_str().cmp(path))
        .map_err(|_| Error::Invalid("missing indexed file"))?;
    Ok(&files[number])
}

/// Verify one selected record from an already opened regular file.
pub fn verify_file(mut file: &File, record: &index::File) -> Result<()> {
    if !(1..=MAX_FILE_BYTES).contains(&record.length) {
        return Err(Error::Invalid("export file length"));
    }
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != record.length {
        return Err(Error::Invalid("export file length mismatch"));
    }
    let (digest, length) = h_reader(HashContext::ExportFile, (&mut file).take(record.length + 1))?;
    if digest != record.digest || length != record.length {
        return Err(Error::Invalid("export file digest/length mismatch"));
    }
    Ok(())
}

pub(crate) fn verified_file(folder: &Path, record: &index::File) -> Result<File> {
    let mut file = safe_file(folder, record.path.as_str())?;
    verify_file(&file, record)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

pub(crate) fn verified_bytes(folder: &Path, record: &index::File, max: u64) -> Result<Vec<u8>> {
    // Bound the file before allocating or reading. Hash the bytes actually
    // consumed by the configuration/manifest parser, not a separate read.
    let bytes = read_exact_file(
        safe_file(folder, record.path.as_str())?,
        record.length,
        max,
        #[cfg(test)]
        || Ok(()),
    )?;
    if nacre_codec::h(HashContext::ExportFile, &bytes) != record.digest {
        return Err(Error::Invalid("export file digest mismatch"));
    }
    Ok(bytes)
}

pub(crate) fn verify_tokenizers(folder: &Path, index: &ExportIndex) -> Result<()> {
    for (name, length, sha) in PINS {
        let bytes = verified_bytes(folder, record(index, name)?, length)?;
        check_pin(&bytes, length, sha)?;
    }
    let license = verified_bytes(
        folder,
        record(index, TOKENIZER_LICENSE_FILE)?,
        TOKENIZER_LICENSE.len() as u64,
    )?;
    if license != TOKENIZER_LICENSE {
        return Err(Error::Invalid("tokenizer license notice"));
    }
    Ok(())
}

pub(crate) fn check_inventory(folder: &Path, index: &ExportIndex) -> Result<()> {
    check_directory(folder)?;
    let mut count = 0u128;
    visit_files(folder, "", &mut |path| {
        if path != index.filename() && record(index, &path).is_err() {
            return Err(Error::Invalid("export file inventory mismatch"));
        }
        count += 1;
        Ok(())
    })?;
    if count != index.files.as_slice().len() as u128 + 1 {
        return Err(Error::Invalid("export file inventory mismatch"));
    }
    Ok(())
}

pub(crate) fn read_layout_manifest(
    folder: &Path,
    header: &ExportIndex,
) -> Result<nacre_store::Manifest> {
    let file = safe_file(folder, MANIFEST_FILE)?;
    let length = file.metadata()?.len();
    if !(1..=MAX_FILE_BYTES).contains(&length) {
        return Err(Error::Invalid("export manifest size"));
    }
    Ok(nacre_store::Manifest::read_sized_at_format(
        BufReader::new(file),
        length.into(),
        header.manifest_format(),
    )?)
}

/// Read the index file in a private, complete export directory under the
/// initial ObjectLimit. Nodes with an active ruleset use `read_index_with`.
pub fn read_index(folder: impl AsRef<Path>) -> Result<ExportIndex> {
    read_index_with(folder, ObjectLimit::INITIAL)
}

/// Read the index under the active ObjectLimit. The file length and the
/// manifest bound by the declared Release are checked before reading lists.
/// The caller can compare `id()` with an independently obtained index ID.
pub fn read_index_with(folder: impl AsRef<Path>, limit: ObjectLimit) -> Result<ExportIndex> {
    let folder = folder.as_ref();
    Ok(read_index_resolving(folder, limit, |header| read_layout_manifest(folder, header))?.0)
}

fn index_present(folder: &Path, name: &str) -> Result<bool> {
    #[cfg(windows)]
    return windows::index_present(folder, name);
    #[cfg(not(windows))]
    match fs::symlink_metadata(folder.join(name)) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn read_index_resolving<M: std::borrow::Borrow<nacre_store::Manifest>>(
    folder: &Path,
    limit: ObjectLimit,
    resolve: impl FnOnce(&ExportIndex) -> Result<M>,
) -> Result<(ExportIndex, M)> {
    // Published wire indexes and local derivative metadata are distinct.
    let published = index_present(folder, INDEX_FILE)?;
    if published && index_present(folder, LOCAL_INDEX_FILE)? {
        return Err(Error::Invalid("conflicting local and published indexes"));
    }
    let name = if published {
        INDEX_FILE
    } else {
        LOCAL_INDEX_FILE
    };
    let file = safe_file(folder, name)?;
    let length = file.metadata()?.len();
    ExportIndex::read_sized(BufReader::new(file), length, limit, published, resolve)
}

/// Check the complete file set and each raw digest (for either codec) under
/// the initial ObjectLimit. Nodes with an active ruleset use `verify_files_with`.
pub fn verify_files(folder: impl AsRef<Path>, index: &ExportIndex) -> Result<()> {
    verify_files_with(folder, index, ObjectLimit::INITIAL)
}

pub fn verify_files_with(
    folder: impl AsRef<Path>,
    index: &ExportIndex,
    limit: ObjectLimit,
) -> Result<()> {
    let folder = folder.as_ref();
    index.validate_folder(limit)?;
    if read_index_with(folder, limit)? != *index {
        return Err(Error::Invalid("export index mismatch"));
    }
    check_inventory(folder, index)?;
    for record in index.files.as_slice() {
        verified_file(folder, record)?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::OsString,
        io,
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::OpenOptionsExt,
            io::AsHandle,
        },
        path::Component,
    };

    use nacre_host::windows::{
        files::{Name, relative_names, stamp},
        lease::{Lease, Mode},
    };

    use super::*;

    const SHARE_READ: u32 = 1;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    fn absolute(path: &Path) -> io::Result<PathBuf> {
        let path = if path == Path::new(".") {
            std::env::current_dir()?
        } else if path.is_absolute() {
            path.to_owned()
        } else {
            if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            std::env::current_dir()?.join(path)
        };
        let units: Vec<_> = path
            .as_os_str()
            .encode_wide()
            .map(|unit| {
                if unit == u16::from(b'/') {
                    u16::from(b'\\')
                } else {
                    unit
                }
            })
            .collect();
        Ok(PathBuf::from(OsString::from_wide(&units)))
    }

    pub(crate) fn disk_budget(
        path: &Path,
    ) -> io::Result<nacre_host::windows::capacity::DiskBudget> {
        let directory = Directory::open_private(&absolute(path)?)?;
        nacre_host::windows::capacity::DiskBudget::new(directory.handle().try_clone_to_owned()?)
    }

    pub(super) fn check_directory(folder: &Path) -> Result<()> {
        Directory::open(&absolute(folder)?)?;
        Ok(())
    }

    fn file_parent(folder: &Path, path: &str) -> io::Result<(Directory, Name)> {
        let mut names = relative_names(path)?;
        let name = names.pop().ok_or(io::ErrorKind::InvalidInput)?;
        let mut dir = Directory::open(&absolute(folder)?)?;
        for component in names {
            dir = dir.open_child(&component)?;
        }
        Ok((dir, name))
    }

    pub(super) fn open_file(folder: &Path, path: &str) -> Result<File> {
        let (dir, name) = file_parent(folder, path)?;
        let expected = dir
            .probe(&name)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let file = dir.with_native_path(|parent| {
            OpenOptions::new()
                .read(true)
                .share_mode(SHARE_READ)
                .custom_flags(OPEN_REPARSE_POINT)
                .open(parent.join(name.to_os_string()))
        })?;
        let actual = stamp(file.as_handle())?;
        if actual.directory || actual.delete_pending || actual.identity != expected.identity {
            return Err(Error::Invalid("export file identity changed"));
        }
        dir.verify_name(&name, actual.identity)?;
        Ok(file)
    }

    pub(super) fn create_file(folder: &Path, path: &str) -> Result<File> {
        let name = Name::text(path)?;
        let dir = Directory::open_private(&absolute(folder)?)?;
        let file = dir.with_native_path(|parent| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(SHARE_READ)
                .custom_flags(OPEN_REPARSE_POINT)
                .open(parent.join(name.to_os_string()))
        })?;
        let actual = stamp(file.as_handle())?.require_single_link()?;
        dir.verify_name(&name, actual.identity)?;
        Ok(file)
    }

    pub(super) fn index_present(folder: &Path, name: &str) -> Result<bool> {
        let dir = Directory::open(&absolute(folder)?)?;
        Ok(dir.probe(&Name::text(name)?)?.is_some())
    }

    pub(super) fn visit_files(
        folder: &Path,
        prefix: &str,
        visit: &mut impl FnMut(String) -> Result<()>,
    ) -> Result<()> {
        visit_pinned(&Directory::open(&absolute(folder)?)?, prefix, visit)
    }

    fn visit_pinned(
        dir: &Directory,
        prefix: &str,
        visit: &mut impl FnMut(String) -> Result<()>,
    ) -> Result<()> {
        let mut result = Ok(());
        let enumerated = dir.entries(|entry| {
            result = (|| {
                if entry.reparse {
                    return Err(Error::Invalid("non-regular export file"));
                }
                let name = entry
                    .name
                    .to_str()
                    .ok_or(Error::Invalid("non-UTF8 export path"))?;
                let path = format!("{prefix}{name}");
                BoundedString::<512>::new(path.clone())?;
                if !index::safe_path(&path) {
                    return Err(Error::Invalid("unsafe export path"));
                }
                let component = Name::text(name)?;
                if dir.verify_name(&component, entry.identity)?.directory {
                    let child = dir.open_child(&component)?;
                    if child.identity() != entry.identity {
                        return Err(Error::Invalid("export directory identity changed"));
                    }
                    visit_pinned(&child, &format!("{path}/"), visit)
                } else {
                    visit(path)
                }
            })();
            if result.is_err() {
                return Err(io::Error::other("export inventory traversal failed"));
            }
            Ok(())
        });
        result?;
        enumerated?;
        Ok(())
    }

    pub(super) fn link(
        source: &Path,
        old_name: &str,
        file: &File,
        dest: &Path,
        new_name: &str,
    ) -> Result<bool> {
        let (source, old_name) = file_parent(source, old_name)?;
        let target = Directory::open_private(&absolute(dest)?)?;
        if !source.same_volume(&target) {
            return Ok(false);
        }
        let new_name = Name::text(new_name)?;
        let identity = stamp(file.as_handle())?.identity;
        source.verify_name(&old_name, identity)?;
        if target.probe(&new_name)?.is_some() {
            return Err(Error::Invalid("reused file destination exists"));
        }
        let mut linked = false;
        source.with_native_path(|from| {
            target.with_native_path(|to| {
                linked = fs::hard_link(
                    from.join(old_name.to_os_string()),
                    to.join(new_name.to_os_string()),
                )
                .is_ok();
                Ok(())
            })
        })?;
        if linked {
            target.verify_name(&new_name, identity)?;
            source.verify_name(&old_name, identity)?;
        }
        Ok(linked)
    }

    fn private_child(parent: &Directory, name: &Name) -> io::Result<Directory> {
        match parent.create_private_child(name) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                parent.open_private_child(name)
            }
            result => result,
        }
    }

    pub(super) fn lock_staging(path: &Path) -> Result<(Lease, Directory, Directory)> {
        let path = absolute(path)?;
        let parent = Directory::open(&path)?;
        for path in path.ancestors().filter(|path| path.has_root()) {
            let dir = Directory::open(path)?;
            for marker in [INDEX_FILE, LOCAL_INDEX_FILE] {
                if dir.probe(&Name::text(marker)?)?.is_some() {
                    return Err(Error::Invalid(
                        "export parent is inside an existing derivative",
                    ));
                }
            }
        }
        let staging = private_child(&parent, &Name::text(STAGING)?)?;
        let lock = Lease::acquire(&staging, &Name::text("lock")?, Mode::Exclusive)?;
        let folders = private_child(&staging, &Name::text("folders")?)?;
        let pending = Name::text("pending")?;
        let pending_name = pending.to_os_string();
        let mut abandoned = None;
        folders.entries(|entry| {
            if entry.reparse || entry.name != pending_name {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid export stage",
                ));
            }
            abandoned = Some(entry.identity);
            Ok(())
        })?;
        if let Some(identity) = abandoned {
            remove_staged_dir(&folders, &pending, identity)?;
        }
        sync_directory(&folders)?;
        sync_directory(&staging)?;
        sync_directory(&parent)?;
        Ok((lock, parent, folders))
    }

    fn remove_staged_dir(
        parent: &Directory,
        name: &Name,
        identity: EntryIdentity,
    ) -> io::Result<()> {
        let child = parent.open_private_child(name)?;
        if child.identity() != identity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "export stage identity changed",
            ));
        }
        child.entries(|entry| {
            let name = Name::native(&entry.name)?;
            let stamp = child.verify_name(&name, entry.identity)?;
            if stamp.directory {
                return remove_staged_dir(&child, &name, entry.identity);
            }
            remove_entry(Entry::open(&child, &entry.name, entry.identity)?)
        })?;
        drop(child);
        remove_entry(Entry::open(parent, &name.to_os_string(), identity)?)
    }

    /// As on Unix (spec 12 §5): the staged volume is admitted under the staging
    /// lease, after an abandoned stage is reclaimed and before the stage
    /// directory or any progress event exists. The pinned staging and
    /// parent directories also verify rename compatibility at publication.
    pub(crate) fn transaction<T, P>(
        destination: &Path,
        source: &dyn node_capacity::Source,
        progress: &mut impl FnMut(ExportStage<'_>) -> Result<()>,
        admit: impl FnOnce(&Path) -> Result<P>,
        write: impl FnOnce(P, &Path, &mut dyn FnMut(ExportStage<'_>) -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        let name = destination
            .file_name()
            .ok_or(Error::Invalid("export destination"))?;
        if name.eq_ignore_ascii_case(STAGING) {
            return Err(Error::Invalid("reserved export staging name"));
        }
        let target = Name::native(name)?;
        let parent_path = absolute(export_parent(destination))?;
        let (_lease, parent, folders) = lock_staging(&parent_path)?;
        if parent.probe(&target)?.is_some() {
            return Err(Error::Invalid("export destination exists"));
        }
        let staging = parent_path.join(STAGING).join("folders");
        node_capacity::check_export_volume_using(&parent_path, &staging, source)?;
        let prepared = admit(&staging)?;
        let pending = Name::text("pending")?;
        let stage = folders.create_private_child(&pending)?;
        let stage_path = staging.join("pending");
        progress(ExportStage::Staged)?;
        let result = write(prepared, &stage_path, progress)?;
        stage.revalidate()?;
        let identity = stage.identity();
        finish_transaction(
            stage,
            &folders,
            &pending.to_os_string(),
            identity,
            &parent,
            name,
            progress,
        )?;
        Ok(result)
    }
}
