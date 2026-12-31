//! Host-side installation of a checked genesis package.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use nacre_codec::{Encode, Hash};
use nacre_exam::{Catalog, CatalogPins, CatalogSource, ObjectKey, StagedObject};
use nacre_host::publish::{self, Entry, EntryIdentity, PublishError};

use crate::{
    failure::{self, Failure},
    status::{
        FOUNDING_DEFINITION, INITIAL_INPUTS, Objects, catalog_io, founding_sources, read_installed,
    },
};

use super::{
    auth::Auth,
    codec::Value,
    launcher::{Launcher, RootKind, approved},
    manifest::schema::Code,
    private,
    roots::Root,
};

use native::{create_private_dir, host_dir, names, remove, sync_dir};

const MAX_CATALOG_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_CATALOG_OBJECTS: u32 = 262_144;

pub(super) fn run(data: Option<&Path>, fields: &Value, json: bool) -> Result<ExitCode, Failure> {
    let bundle = fields
        .get("bundle")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let genesis = fields
        .get("genesis")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let expected = *blake3::Hash::from_hex(genesis)
        .map_err(|_| Code::InvalidArgument)?
        .as_bytes();
    install(&approved(data)?, bundle, expected)?;
    Ok(if json {
        failure::success_json(format_args!(r#"{{"genesis":"{genesis}"}}"#))
    } else {
        failure::success("Initial node inputs installed.\n", false)
    })
}

fn install(launcher: &Launcher, member: &str, expected: Hash) -> Result<(), Failure> {
    launcher.check_install()?;
    let data = launcher.root(RootKind::Data)?;
    let import = launcher.root(RootKind::Import)?;
    let _writer = Auth::lock_data_for_start(data, launcher.config())?;
    check_empty(data, None)?;

    let bundle_root = import.open_dir(member).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidInput {
            Code::InvalidArgument.into()
        } else {
            Failure::input_io(error)
        }
    })?;
    let stage = build_stage(data, &bundle_root, expected)?;

    launcher.check_install()?;
    let current = import
        .open_dir(member)
        .map_err(|_| Failure::DataRootDenied)?;
    if current.identity().map_err(Failure::input_io)?
        != bundle_root.identity().map_err(Failure::input_io)?
    {
        return Err(Failure::DataRootDenied);
    }
    check_empty(data, Some(&stage.name))?;
    let mut stage = stage;
    stage.publish()?;
    let network = crate::status::local_genesis(data)?.0.network.id();
    super::grants::access::fresh(
        launcher.config(),
        nacre_crypto::Net::new(network, 0).map_err(|_| Code::WrongBranch)?,
    )
}

/// Stage the checked inputs of an import bundle in a private stage under
/// `parent`, and re-read the copy as a start does. The stage is removed
/// when dropped unless it was published or disowned.
pub(super) fn build_stage<'a>(
    parent: &'a Root,
    bundle_root: &Root,
    expected: Hash,
) -> Result<Stage<'a>, Failure> {
    let installed = read_installed(bundle_root)?;
    let founding = installed.founding();
    let (genesis, table, source) = (installed.bundle.genesis, installed.table, installed.objects);
    if genesis.hash() != expected {
        return Err(Code::WrongBranch.into());
    }

    let stage = Stage::new(parent)?;
    {
        let root = stage.root();
        write(root, "genesis.nbe", &genesis.encode_to_vec()).map_err(output_error)?;
        write(root, "parameters.nbe", &table.encode_to_vec()).map_err(output_error)?;
        let tokenizer = copy_tokenizer(bundle_root, root)?;
        {
            let objects = create_private_dir(root, "objects").map_err(output_error)?;
            let mut catalog = InstallCatalog {
                source,
                output: &objects,
                bytes: MAX_CATALOG_BYTES,
                entries: MAX_CATALOG_OBJECTS,
            };
            let pins = CatalogPins {
                pool: genesis.pool,
                suites: genesis.guards,
                tokenizer: genesis.tokenizer,
            };
            Catalog::stage(pins, &tokenizer, &mut catalog).map_err(catalog_error)?;
            sync_dir(&objects).map_err(output_error)?;
        }
        if founding {
            copy_documents(bundle_root, root)?;
        }
        sync_dir(root).map_err(output_error)?;
        // The node reads exactly this copy at every start. It must rebuild
        // the authenticated genesis on the same definition kind.
        let staged = read_installed(root)?;
        if staged.bundle.genesis.hash() != expected || staged.founding() != founding {
            return Err(Code::WrongBranch.into());
        }
        drop(staged);
        // Every handle below the stage closes here. Windows moves a
        // directory only when none is open.
    }

    Ok(stage)
}

/// Copy the founding document and definitions 00..15 of a founding
/// bundle under their names. The reserved typed inputs beside them are for
/// independent verifiers; the node derives those itself and does not
/// install them.
fn copy_documents(source: &Root, dest: &Root) -> Result<(), Failure> {
    let source = source
        .open_dir(FOUNDING_DEFINITION)
        .map_err(Failure::input_io)?;
    let sources = founding_sources(&source)?;
    let dest = create_private_dir(dest, FOUNDING_DEFINITION).map_err(output_error)?;
    write(&dest, &sources.name, &sources.document).map_err(output_error)?;
    for (file, raw) in nacre_rules::DEFINITION_FILES
        .into_iter()
        .zip(&sources.definitions)
    {
        write(&dest, file, raw).map_err(output_error)?;
    }
    sync_dir(&dest).map_err(output_error)
}

fn copy_tokenizer(source: &Root, dest: &Root) -> Result<nacre_text::Tokenizer, Failure> {
    let source = source.open_dir("tokenizer").map_err(Failure::input_io)?;
    let dest = create_private_dir(dest, "tokenizer").map_err(output_error)?;
    for pin in nacre_text::ARTIFACTS {
        let file = source.open_read(pin.name).map_err(Failure::input_io)?;
        let mut bytes = Vec::new();
        file.take(pin.length + 1)
            .read_to_end(&mut bytes)
            .map_err(Failure::input_io)?;
        if bytes.len() as u64 != pin.length {
            return Err(Code::Unverified.into());
        }
        write(&dest, pin.name, &bytes).map_err(output_error)?;
    }
    let tokenizer = nacre_text::Tokenizer::load_files(|name| dest.open_read(name)).map_err(
        |error| match error {
            nacre_text::Error::Io(error) => Failure::input_io(error),
            _ => Code::Unverified.into(),
        },
    )?;
    write(&dest, "TOKENIZER-LICENSE", nacre_text::TOKENIZER_LICENSE).map_err(output_error)?;
    sync_dir(&dest).map_err(output_error)?;
    Ok(tokenizer)
}

struct InstallCatalog<'a> {
    source: Objects,
    output: &'a Root,
    bytes: u64,
    entries: u32,
}

impl CatalogSource for InstallCatalog<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.source.fetch(key, max_bytes)
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        let limit = || nacre_exam::Error::Limit("initial catalog installation");
        self.entries = self.entries.checked_sub(1).ok_or_else(limit)?;
        self.bytes = self.bytes.checked_sub(object.bytes).ok_or_else(limit)?;
        let file = blake3::Hash::from_bytes(object.key.id).to_hex();
        write(self.output, file.as_str(), raw).map_err(catalog_io)
    }
}

fn write(root: &Root, name: &str, raw: &[u8]) -> io::Result<()> {
    let mut file = root.create_private(name)?;
    file.write_all(raw)?;
    file.sync_all()
}

/// Only the writer's own lock entry and the current stage may be present.
fn check_empty(data: &Root, stage: Option<&str>) -> Result<(), Failure> {
    let mut occupied = false;
    names(data, |name| {
        if !occupied
            && stage.is_none_or(|stage| name != OsStr::new(stage))
            && !native::writer_lease(data, name)?
        {
            occupied = true;
        }
        Ok(())
    })
    .map_err(output_error)?;
    if occupied {
        return Err(Code::Busy.into());
    }
    Ok(())
}

pub(super) struct Stage<'a> {
    parent: &'a Root,
    /// Closed before publication and cleanup, which Windows needs.
    root: Option<Root>,
    identity: EntryIdentity,
    name: String,
    published: bool,
}

impl<'a> Stage<'a> {
    fn new(parent: &'a Root) -> Result<Self, Failure> {
        let nonce = getrandom::u64()
            .map_err(private::random_io)
            .map_err(output_error)?;
        let name = format!(".nacre-provision-{nonce:016x}");
        let root = native::create_stage(parent, &name).map_err(output_error)?;
        Ok(Self {
            parent,
            identity: root.identity().map_err(output_error)?,
            root: Some(root),
            name,
            published: false,
        })
    }

    fn root(&self) -> &Root {
        self.root.as_ref().expect("open provisioning stage")
    }

    /// The stage's name in its parent.
    #[cfg(unix)]
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Close the stage's handles and hand its cleanup to the caller, which
    /// has durably recorded it for publication.
    #[cfg(unix)]
    pub(super) fn disown(mut self) -> EntryIdentity {
        drop(self.root.take());
        self.published = true;
        self.identity
    }

    fn entry(&self) -> io::Result<Entry<'_>> {
        Entry::open(host_dir(self.parent), OsStr::new(&self.name), self.identity)
    }

    fn publish(&mut self) -> Result<(), Failure> {
        drop(self.root.take());
        publish::publish_directory(
            &self.entry().map_err(output_error)?,
            host_dir(self.parent),
            OsStr::new(INITIAL_INPUTS),
        )
        .map_err(|error| match error {
            PublishError::AlreadyExists => Code::Busy.into(),
            PublishError::Unsupported { .. } => Code::Unsupported.into(),
            PublishError::Io(error) => output_error(error),
        })?;
        self.published = true;
        publish::sync_directory(host_dir(self.parent)).map_err(output_error)?;
        Ok(())
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.published || native::verify_stage(self).is_err() {
            return;
        }
        let root = match self.root.take() {
            Some(root) => root,
            None => match native::open_stage(self.parent, &self.name) {
                Ok(root) => root,
                Err(_) => return,
            },
        };
        if root.identity().ok() != Some(self.identity) {
            return;
        }
        for name in ["objects", "tokenizer", FOUNDING_DEFINITION] {
            if let Ok(child) = root.open_dir(name) {
                let mut files: Vec<OsString> = Vec::new();
                let _ = names(&child, |name| {
                    files.push(name.to_owned());
                    Ok(())
                });
                for file in &files {
                    let _ = remove(&child, file, false);
                }
                drop(child);
                let _ = remove(&root, OsStr::new(name), true);
            }
        }
        for name in ["genesis.nbe", "parameters.nbe"] {
            let _ = remove(&root, OsStr::new(name), false);
        }
        drop(root);
        if let Ok(entry) = self.entry() {
            let _ = publish::remove_entry(entry);
        }
    }
}

fn catalog_error(error: nacre_exam::Error) -> Failure {
    match error {
        nacre_exam::Error::Text(nacre_text::Error::Io(error)) => Failure::input_io(error),
        nacre_exam::Error::Missing(_) => Code::MissingData.into(),
        nacre_exam::Error::Limit(_) => Code::LimitExceeded.into(),
        _ => Code::Unverified.into(),
    }
}

fn output_error(error: io::Error) -> Failure {
    Failure::required_io(error, Code::Unavailable)
}

/// Directory operations on the approved descriptor or pinned handle chain.
#[cfg(unix)]
mod native {
    use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt};

    use nacre_host::publish;
    use rustix::fs::{self, AtFlags, Dir, Mode};

    use super::{Root, Stage};

    pub(super) fn host_dir(root: &Root) -> &publish::Directory {
        root.launcher_dir()
    }

    pub(super) fn names(
        root: &Root,
        mut visit: impl FnMut(&OsStr) -> io::Result<()>,
    ) -> io::Result<()> {
        for entry in Dir::read_from(root.launcher_dir())? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !matches!(name, b"." | b"..") {
                visit(OsStr::from_bytes(name))?;
            }
        }
        Ok(())
    }

    /// The Unix writer locks the data directory itself.
    pub(super) fn writer_lease(_: &Root, _: &OsStr) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) fn sync_dir(root: &Root) -> io::Result<()> {
        root.launcher_dir().sync_all()
    }

    pub(super) fn create_stage(parent: &Root, name: &str) -> io::Result<Root> {
        fs::mkdirat(parent.launcher_dir(), name, Mode::RWXU)?;
        parent.open_dir(name)
    }

    pub(super) fn open_stage(parent: &Root, name: &str) -> io::Result<Root> {
        parent.open_dir(name)
    }

    pub(super) fn verify_stage(stage: &Stage<'_>) -> io::Result<()> {
        stage.entry().map(drop)
    }

    pub(super) fn create_private_dir(root: &Root, name: &str) -> io::Result<Root> {
        root.create_dir(name)
    }

    pub(super) fn remove(root: &Root, name: &OsStr, directory: bool) -> io::Result<()> {
        let flags = if directory {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        Ok(fs::unlinkat(root.launcher_dir(), name, flags)?)
    }
}

/// Directory operations on the pinned, owner-private Windows handle chain.
/// No opened stage handle allows deletion, so cleanup and publication close
/// them first.
#[cfg(windows)]
mod native {
    use std::{ffi::OsStr, io};

    use nacre_host::{publish, windows::files::Name};

    use super::{Root, Stage};
    use crate::local::auth::DATA_LEASE;

    pub(super) fn host_dir(root: &Root) -> &publish::Directory {
        root.directory()
    }

    pub(super) fn names(
        root: &Root,
        mut visit: impl FnMut(&OsStr) -> io::Result<()>,
    ) -> io::Result<()> {
        root.directory().entries(|entry| visit(&entry.name))
    }

    /// A Windows writer holds the `grants` lease file in the data root, as a
    /// started node does. A `grants` directory with only that file is part
    /// of an empty root.
    pub(super) fn writer_lease(data: &Root, name: &OsStr) -> io::Result<bool> {
        if name != OsStr::new("grants") {
            return Ok(false);
        }
        let grants = data.storage_root("grants", false)?;
        let mut lease_only = true;
        grants.directory().entries(|entry| {
            lease_only &= entry.name == OsStr::new(DATA_LEASE);
            Ok(())
        })?;
        Ok(lease_only)
    }

    pub(super) fn sync_dir(root: &Root) -> io::Result<()> {
        publish::sync_directory(root.directory()).map(drop)
    }

    /// Create the stage exclusively, with its protected owner-only DACL.
    pub(super) fn create_stage(parent: &Root, name: &str) -> io::Result<Root> {
        drop(
            parent
                .directory()
                .create_private_child(&Name::text(name)?)?,
        );
        open_stage(parent, name)
    }

    pub(super) fn open_stage(parent: &Root, name: &str) -> io::Result<Root> {
        parent.private_child(name, false)
    }

    /// Check the name without the delete access that the open stage denies.
    pub(super) fn verify_stage(stage: &Stage<'_>) -> io::Result<()> {
        stage
            .parent
            .directory()
            .verify_name(&Name::text(&stage.name)?, stage.identity)
            .map(drop)
    }

    pub(super) fn create_private_dir(root: &Root, name: &str) -> io::Result<Root> {
        root.private_child(name, true)
    }

    pub(super) fn remove(root: &Root, name: &OsStr, directory: bool) -> io::Result<()> {
        let parent = root.directory();
        let name = Name::native(name)?;
        let evidence = parent.probe(&name)?.ok_or(io::ErrorKind::NotFound)?;
        if evidence.directory != directory {
            return Err(io::ErrorKind::InvalidData.into());
        }
        parent.remove_matching_entry(&name, evidence)
    }
}

#[cfg(test)]
pub(super) mod tests;
