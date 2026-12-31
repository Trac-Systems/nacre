//! An import is published by a job record only after both objects are durable.

#[cfg(unix)]
use std::io::Write;
use std::{fs::File, io::Seek};

#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};

use crate::agent::build::VerifiedPayload;
use crate::{
    failure::with_request_refusal,
    local::{
        manifest::schema::{LABEL_BYTES, TEXT_BYTES},
        objects::ITEM_DISPUTE,
        owners::{self, Context},
    },
};

use super::*;
#[cfg(windows)]
use crate::local::journal::storage::file_len;
use crate::local::journal::storage::open_dir;
#[cfg(unix)]
use crate::local::roots::{FILE_FLAGS, FILE_MODE};
#[cfg(windows)]
use nacre_host::windows::files::{Name, ReaderShare};

pub(super) const OPERATION: &str = "jobs/import";
const PART_BYTES: u64 = 1 << 20;

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Request {
    pub(super) path: String,
    kind: &'static str,
    bytes: u64,
    digest: Hash,
}

impl Request {
    pub(super) fn parse(input: &Value, digest: Hash) -> Result<Self> {
        let path = input
            .get("path")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let kind = input
            .get("type")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let bytes = input
            .get("bytes")
            .and_then(Value::as_str)
            .and_then(|bytes| bytes.parse().ok())
            .ok_or(Code::InvalidArgument)?;
        if path.is_empty() || path.len() > TEXT_BYTES || kind.len() > LABEL_BYTES {
            return Err(Code::InvalidArgument);
        }
        let kind = import_kind(kind)?.name;
        Ok(Self {
            path: path.into(),
            kind,
            bytes,
            digest,
        })
    }

    pub(super) fn check<D>(&self, pin: &ReadPin<'_, D>) -> Result<()> {
        Imported(import_kind(self.kind)?).check_bytes(pin, self.bytes)
    }
}

fn import_kind(name: &str) -> Result<&'static owners::Codec> {
    if name == ARTIFACT {
        return Err(Code::InvalidArgument);
    }
    owners::codec(name)
}

#[derive(Clone, Copy)]
pub(super) struct Imported(&'static owners::Codec);

impl Serialize for Imported {
    fn serialize<S: serde::Serializer>(&self, output: S) -> std::result::Result<S::Ok, S::Error> {
        output.serialize_str(self.kind())
    }
}

impl<'de> Deserialize<'de> for Imported {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(input)?;
        import_kind(&name)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid import type"))
    }
}

impl Imported {
    fn build() -> Result<Self> {
        Ok(Self(owners::codec("EditPayload")?))
    }

    pub(super) fn kind(self) -> &'static str {
        self.0.name
    }

    pub(super) fn has_endpoint(self) -> bool {
        self.0.endpoint.is_some()
    }

    fn check_bytes<D>(self, pin: &ReadPin<'_, D>, bytes: u64) -> Result<()> {
        if self.kind() == "EditPayload" {
            let limits = crate::local::training_host::prospective_edit_limits(pin)?;
            crate::local::training_host::check_payload_bytes(bytes, limits.payload_bytes)?;
        }
        self.0.check_length(&Context::from_pin(pin, None), bytes)
    }

    fn import_demand(
        self,
        limits: &nacre_edit::Limits,
        bytes: u64,
        descriptor: u64,
        publication: u64,
    ) -> Result<Demand> {
        if self.kind() == "EditPayload" {
            return Demand::edit(limits, bytes, descriptor, publication);
        }
        Demand::checked(self.kind(), bytes, descriptor, publication)
    }

    fn resolve_endpoint<'a, S: CatalogSource, D: Clone>(
        self,
        node: &'a Coordinator<S, D>,
        pin: ReadPin<'a, D>,
        source: &mut Source,
        allowance: &mut Allowance,
    ) -> Result<ReadPin<'a, D>> {
        let Some(endpoint) = &self.0.endpoint else {
            return Ok(pin);
        };
        let bytes = source.bytes;
        let scan = endpoint.scan_bytes(bytes);
        let memory = self.verification_demand(scan)?.memory;
        allowance.charge(scan, memory)?;
        let block = source.pass(|input| endpoint.read(bytes, input))?;
        let height = Context::from_pin(&pin, None)
            .history
            .block_height(block)?
            .ok_or(Code::Unverified)?;
        node.read_on(pin.snapshot(), Select::Height(height))
            .map_err(|error| branch::read_code(&error))
    }

    pub(super) fn check(self, job: &Record) -> Result<()> {
        let output = job.state.output();
        if job.verified_build && (self.kind() != "EditPayload" || output.is_none()) {
            return Err(Code::Unverified);
        }
        if let Some(output) = output
            && ((!job.verified_build && output.page.bytes != job.total)
                || output
                    .parts
                    .is_some_and(|count| !self.0.is_paged() || count.get() > output.page.bytes / 4)
                || typed_descriptor(
                    job.at.into(),
                    output.page,
                    self.kind(),
                    output
                        .parts
                        .map_or_else(|| parts(output.page.bytes), NonZeroU64::get),
                )?
                .0 != output.descriptor)
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn output(
        self,
        at: At,
        digest: Hash,
        bytes: u64,
        count: Option<NonZeroU64>,
    ) -> Result<(Output, Vec<u8>)> {
        let page = ObjectRef { id: digest, bytes };
        let (descriptor, raw) = typed_descriptor(
            at,
            page,
            self.kind(),
            count.map_or_else(|| parts(bytes), NonZeroU64::get),
        )?;
        Ok((
            Output {
                descriptor,
                page,
                parts: count,
            },
            raw,
        ))
    }
}

fn parts(bytes: u64) -> u64 {
    bytes.div_ceil(PART_BYTES)
}

fn path_failure(error: io::Error) -> Failure {
    #[cfg(unix)]
    match error.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::LOOP | Errno::NOTDIR) => return Code::PermissionDenied.into(),
        Some(Errno::NAMETOOLONG) => return Code::InvalidArgument.into(),
        _ => {}
    }
    match error.kind() {
        io::ErrorKind::NotFound => Code::NotFound.into(),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => Code::InvalidArgument.into(),
        _ => storage_failure(error),
    }
}

const BINDING_MAGIC: &[u8; 8] = b"NACIMPT1";
const BINDING_BODY: usize = BINDING_MAGIC.len() + 2 * size_of::<Hash>();
const BINDING_BYTES: usize = BINDING_BODY + size_of::<Hash>();
const BINDING_WORK: u64 = (BINDING_BYTES + BINDING_BODY + size_of::<JobKey>()) as u64;

#[derive(Eq, PartialEq)]
struct SourceBinding {
    identity: Hash,
    digest: Hash,
}

impl SourceBinding {
    const DIRECTORY: &str = "import-bindings";

    fn directory(parent: &Directory, create: bool) -> Result<Option<Directory>> {
        open_dir(parent, Self::DIRECTORY, create).map_err(storage)
    }

    fn name((principal, job): JobKey) -> String {
        format!("import-{}-{}.binding", hex(principal), hex(job))
    }

    fn seal((principal, job): JobKey, body: &[u8]) -> Hash {
        let mut seal = blake3::Hasher::new_derive_key("nacre/local/import-binding/v1");
        seal.update(&principal);
        seal.update(&job);
        seal.update(body);
        *seal.finalize().as_bytes()
    }

    fn publish(&self, dir: &Directory, key: JobKey) -> Result<()> {
        let mut bytes = [0; BINDING_BYTES];
        bytes[..8].copy_from_slice(BINDING_MAGIC);
        bytes[8..40].copy_from_slice(&self.identity);
        bytes[40..BINDING_BODY].copy_from_slice(&self.digest);
        let seal = Self::seal(key, &bytes[..BINDING_BODY]);
        bytes[BINDING_BODY..].copy_from_slice(&seal);
        #[cfg(windows)]
        {
            use crate::local::journal::storage::{clear_stages, remove_if_present, replace};
            remove_if_present(dir, ".binding.tmp").map_err(storage)?;
            clear_stages(dir).map_err(storage)?;
            replace(dir, &Self::name(key), &bytes, &mut |_| Ok(())).map_err(storage)
        }
        #[cfg(unix)]
        {
            const STAGE: &str = ".binding.tmp";
            match fs::unlinkat(dir, STAGE, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(error) => return Err(storage(error.into())),
            }
            let mut file = File::from(
                fs::openat(
                    dir,
                    STAGE,
                    FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                    FILE_MODE,
                )
                .map_err(|error| storage(error.into()))?,
            );
            fs::fchmod(&file, FILE_MODE).map_err(|error| storage(error.into()))?;
            file.write_all(&bytes).map_err(storage)?;
            file.sync_all().map_err(storage)?;
            fs::renameat(dir, STAGE, dir, Self::name(key))
                .map_err(|error| storage(error.into()))?;
            dir.sync_all().map_err(storage)
        }
    }

    fn load(dir: &Directory, key: JobKey, allowance: &mut Allowance) -> Result<Self> {
        allowance.charge(BINDING_WORK, BINDING_BYTES as u64)?;
        let dir = Self::directory(dir, false)?.ok_or(Code::Unverified)?;
        #[cfg(unix)]
        let mut file = {
            let file = match fs::openat(
                &dir,
                Self::name(key),
                FILE_FLAGS | OFlags::RDONLY,
                Mode::empty(),
            ) {
                Ok(fd) => File::from(fd),
                Err(Errno::NOENT) => return Err(Code::Unverified),
                Err(error) => return Err(storage(error.into())),
            };
            let stat = fs::fstat(&file).map_err(|error| storage(error.into()))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || Mode::from_raw_mode(stat.st_mode) != FILE_MODE
                || stat.st_uid != nix::unistd::Uid::effective().as_raw()
                || stat.st_nlink != 1
                || u64::try_from(stat.st_size).ok() != Some(BINDING_BYTES as u64)
            {
                return Err(Code::Unverified);
            }
            file
        };
        #[cfg(windows)]
        let mut file = match PrivateFile::open(&dir, &Self::name(key), ReaderShare::Pinned) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Code::Unverified),
            result => result.map_err(storage)?,
        };
        #[cfg(windows)]
        if file_len(&file).map_err(storage)? != BINDING_BYTES as u64 {
            return Err(Code::Unverified);
        }
        let stamp = Stamp::of(&file, BINDING_BYTES as u64)?;
        let mut bytes = [0; BINDING_BYTES];
        file.read_exact(&mut bytes).map_err(object_read)?;
        if &bytes[..8] != BINDING_MAGIC
            || Self::seal(key, &bytes[..BINDING_BODY]) != bytes[BINDING_BODY..]
            || Stamp::of(&file, BINDING_BYTES as u64)? != stamp
        {
            return Err(Code::Unverified);
        }
        Ok(Self {
            identity: bytes[8..40].try_into().expect("binding identity width"),
            digest: bytes[40..BINDING_BODY]
                .try_into()
                .expect("binding digest width"),
        })
    }
}

pub(super) fn unbound_reservation(
    objects: &Directory,
    key: JobKey,
    job: Record,
    allowance: &mut Allowance,
) -> Result<bool> {
    if job.imported.is_none() || !matches!(job.state, State::Queued) {
        return Ok(false);
    }
    allowance.charge(1, 0)?;
    let Some(dir) = SourceBinding::directory(objects, false)? else {
        return Ok(true);
    };
    #[cfg(unix)]
    let unbound = match fs::statat(&dir, SourceBinding::name(key), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && stat.st_size >= 0
                && (stat.st_size as usize) < BINDING_BYTES,
        ),
        Err(Errno::NOENT) => Ok(true),
        Err(error) => Err(storage(error.into())),
    };
    #[cfg(windows)]
    let unbound = Ok(dir
        .probe(&Name::text(&SourceBinding::name(key)).map_err(storage)?)
        .map_err(storage)?
        .is_none_or(|stamp| {
            !stamp.directory && stamp.links == 1 && stamp.length < BINDING_BYTES as u64
        }));
    unbound
}

/// Keep the opened inode from admission through the copy. Reopening for the
/// identity check always walks from the approved capability.
pub(super) struct Source {
    root: Root,
    path: String,
    kind: &'static str,
    file: File,
    stamp: Stamp,
    bytes: u64,
    digest: Hash,
    job: Option<JobKey>,
    failure: Option<Failure>,
}

impl Source {
    pub(super) fn open(root: &Root, request: &Request) -> Result<Self> {
        let file = root
            .open_read(&request.path)
            .map_err(|error| path_failure(error).request_code())?;
        let stamp = source_stamp(&file, request.bytes)?;
        Ok(Self {
            root: root.clone(),
            path: request.path.clone(),
            kind: request.kind,
            file,
            stamp,
            bytes: request.bytes,
            digest: request.digest,
            job: None,
            failure: None,
        })
    }

    fn binding(&self, allowance: &mut Allowance) -> Result<SourceBinding> {
        #[cfg(unix)]
        let root_bytes = 16;
        #[cfg(windows)]
        let root_bytes = 24;
        let work =
            (self.path.len() + self.kind.len() + root_bytes + size_of::<u64>() + size_of::<Hash>())
                as u64;
        allowance.charge(work, 0)?;
        let mut identity = blake3::Hasher::new_derive_key("nacre/local/import-source/v1");
        #[cfg(unix)]
        {
            let root = self.root.launcher_dir().metadata().map_err(storage)?;
            identity.update(&root.dev().to_le_bytes());
            identity.update(&root.ino().to_le_bytes());
        }
        #[cfg(windows)]
        {
            let root = self.root.directory().identity();
            identity.update(&root.volume_serial.to_le_bytes());
            identity.update(&root.id);
        }
        identity.update(&self.stamp.0);
        identity.update(&(self.kind.len() as u64).to_le_bytes());
        identity.update(self.kind.as_bytes());
        identity.update(self.path.as_bytes());
        Ok(SourceBinding {
            identity: *identity.finalize().as_bytes(),
            digest: self.digest,
        })
    }

    fn check_binding(
        &self,
        key: JobKey,
        bytes: u64,
        expected: &SourceBinding,
        allowance: &mut Allowance,
    ) -> Result<()> {
        if self.job.is_some_and(|job| job != key)
            || self.bytes != bytes
            || self.binding(allowance)? != *expected
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn check(&self) -> Result<()> {
        let current = self.root.open_read(&self.path).map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied && error.raw_os_error().is_none() {
                return Code::Unverified;
            }
            match path_failure(error) {
                Failure::Interface(
                    Code::NotFound | Code::PermissionDenied | Code::InvalidArgument,
                ) => Code::Unverified,
                failure => failure.request_code(),
            }
        })?;
        if source_stamp(&self.file, self.bytes)? != self.stamp
            || source_stamp(&current, self.bytes)? != self.stamp
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn pass<T>(&mut self, verify: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.check()?;
        self.file.rewind().map_err(storage)?;
        self.failure = None;
        let (result, reason) = with_request_refusal(|| verify(self));
        if let Some(failure) = self.failure.take() {
            return Err(failure.request_code());
        }
        if let Err(code) = result {
            if reason.is_none() {
                self.check()?;
            }
            return Err(refusal(code, reason).request_code());
        }
        result
    }
}

impl Read for Source {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = capture_read(&mut self.file, out, &mut self.failure)?;
        if count == 0 && !out.is_empty() {
            let (checked, reason) = with_request_refusal(|| self.check());
            if let Err(code) = checked {
                self.failure = Some(refusal(code, reason));
                return Err(io::Error::other("import source changed"));
            }
        }
        Ok(count)
    }
}

// Owner decoders can collapse a stream failure into a format error. Return
// the first native read failure after verification.
fn capture_read(
    input: &mut dyn Read,
    out: &mut [u8],
    failure: &mut Option<Failure>,
) -> io::Result<usize> {
    match input.read(out) {
        Err(error) if error.kind() != io::ErrorKind::Interrupted => {
            let kind = error.kind();
            failure.get_or_insert_with(|| storage_failure(error));
            Err(kind.into())
        }
        result => result,
    }
}

#[cfg(unix)]
fn source_stamp(file: &File, length: u64) -> Result<Stamp> {
    Stamp::of(file, length)
}

#[cfg(windows)]
fn source_stamp(file: &File, length: u64) -> Result<Stamp> {
    let stamp = crate::local::journal::storage::file_stamp(file).map_err(storage)?;
    Stamp::from_windows(stamp, length)
}

struct CheckedCopy<'a> {
    input: &'a mut dyn Read,
    failure: Option<Failure>,
}

impl Read for CheckedCopy<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        capture_read(self.input, out, &mut self.failure)
    }
}

impl Imported {
    pub(super) fn manifest<D>(
        self,
        pin: &ReadPin<'_, D>,
        allowance: &mut Allowance,
    ) -> Result<Option<nacre_store::Manifest>> {
        if self.kind() != "ExportIndex" {
            return Ok(None);
        }
        let bytes = u64::try_from(
            pin.manifest_bytes()
                .map_err(|error| branch::read_code(&error))?,
        )
        .map_err(|_| Code::LimitExceeded)?;
        let memory = bytes.checked_mul(4).ok_or(Code::LimitExceeded)?;
        allowance.charge(memory, memory)?;
        allowance.memory -= memory;
        Ok(Some(
            pin.manifest().map_err(|error| branch::read_code(&error))?,
        ))
    }

    fn verify(
        self,
        context: &Context<'_>,
        expected: ObjectRef,
        input: &mut dyn Read,
    ) -> Result<Option<NonZeroU64>> {
        let (id, count) = self.0.verify_count(context, expected.bytes, input)?;
        if id != expected.id {
            return Err(Code::Unverified);
        }
        count
            .map(|count| NonZeroU64::new(count).ok_or(Code::Unverified))
            .transpose()
    }

    pub(super) fn verify_copy(
        self,
        context: &Context<'_>,
        expected: Output,
        file: &PrivateFile,
    ) -> Result<()> {
        #[cfg(unix)]
        let mut file = file;
        #[cfg(windows)]
        let mut file = file.snapshot();
        let mut copy = CheckedCopy {
            input: &mut file,
            failure: None,
        };
        let result = self
            .verify(context, expected.page, &mut copy)
            .and_then(|parts| {
                if expected.parts.is_some() && parts != expected.parts {
                    return Err(Code::Unverified);
                }
                Ok(())
            });
        if let Some(failure) = copy.failure {
            return Err(failure.request_code());
        }
        result.map_err(|error| match error {
            Code::InvalidArgument | Code::TooLarge => Code::Unverified,
            error => error,
        })
    }

    pub(super) fn verification_demand(self, bytes: u64) -> Result<Demand> {
        Demand::for_verification(self.kind(), bytes)
    }
}

#[derive(Default)]
pub(super) struct Demand {
    pub(super) work: u64,
    pub(super) memory: u64,
}

impl Demand {
    pub(super) fn for_verification(kind: &str, bytes: u64) -> Result<Self> {
        Self::checked(kind, bytes, 0, 0)
    }

    fn checked(kind: &str, bytes: u64, descriptor: u64, publication: u64) -> Result<Self> {
        let processed = bytes.checked_add(descriptor).ok_or(Code::LimitExceeded)?;
        // Source validation and hashing, the staged import and duplicate
        // check, and the final integrity read all fit in this allowance.
        let work = processed
            .checked_mul(16)
            .and_then(|work| work.checked_add(publication))
            .ok_or(Code::LimitExceeded)?;
        // The staged import decodes some owners into resident structures.
        // ExportFile is a streaming owner and uses only the copier's and
        // verifier's buffers.
        let buffered = if kind == "ExportFile" { 0 } else { bytes };
        let memory = buffered
            .checked_add(descriptor)
            .and_then(|bytes| bytes.checked_mul(32))
            .and_then(|bytes| bytes.checked_add(32_768))
            .ok_or(Code::LimitExceeded)?;
        Ok(Self { work, memory })
    }

    fn edit(
        limits: &nacre_edit::Limits,
        bytes: u64,
        descriptor: u64,
        publication: u64,
    ) -> Result<Self> {
        let work = bytes
            .checked_add(descriptor)
            .and_then(|bytes| bytes.checked_mul(16))
            .and_then(|work| work.checked_add(publication))
            .ok_or(Code::LimitExceeded)?;
        let memory = resources::edit_decode_memory(bytes, limits)?
            .checked_add(descriptor)
            .ok_or(Code::LimitExceeded)?;
        Ok(Self { work, memory })
    }
}

fn metadata_work(lengths: &[u64]) -> Result<u64> {
    let total = lengths.iter().try_fold(0_u64, |sum, &len| {
        sum.checked_add(len).ok_or(Code::LimitExceeded)
    })?;
    records::publication_work(total)
}

#[derive(Default)]
pub(in crate::local) struct BuildWorkspace {
    pub(in crate::local) memory_cap: Option<u64>,
    pub(in crate::local) retained: u64,
    pub(in crate::local) deadline: Option<std::time::Instant>,
}

impl BuildWorkspace {
    fn check_time(&self) -> Result<()> {
        if self
            .deadline
            .is_some_and(|end| std::time::Instant::now() >= end)
        {
            return Err(Code::LimitExceeded);
        }
        Ok(())
    }
}

impl Jobs {
    fn limit_edit_workspace(
        &self,
        measured: Allowance,
        allowance: &mut Allowance,
        retained: u64,
        cap: Option<u64>,
    ) -> Result<()> {
        let resident = if self.scoped_reopen {
            measured
                .memory
                .checked_sub(allowance.memory)
                .ok_or(Code::LimitExceeded)?
        } else {
            self.index.usage().resident()?
        };
        let memory = super::super::contributor::edit_memory(
            &self.data,
            measured.memory,
            cap,
            retained.checked_add(resident).ok_or(Code::LimitExceeded)?,
        )?;
        allowance.memory = allowance.memory.min(memory);
        Ok(())
    }

    fn reserve_edit_disk(&self, principal: Hash, objects: &[u64], records: &[u64]) -> Result<()> {
        let scope = records::principal_dir(&self.dir, principal, false)?;
        resources::reserve_edit_disk(
            self.objects.directory(),
            objects,
            scope.as_ref().unwrap_or(&self.dir),
            records,
        )
    }

    pub(in crate::local) fn preflight_edit_build<D>(
        &self,
        launch: &crate::agent::jobs::operation::Launch,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        review: Option<Hash>,
        workspace: (Option<u64>, u64),
    ) -> Result<()> {
        let principal = principal_key(&launch.principal);
        let job = Self::starting_record(
            (launch.job, crate::agent::build::OPERATION).into(),
            pin,
            (launch.caps, 1),
            (State::Running, None, &[], false),
        )?;
        let imported = Imported::build()?;
        let (output, _) = imported.output(pin.at(), reference.id(), reference.bytes(), None)?;
        let prepared = Record {
            state: State::Prepared(output),
            imported: Some(imported),
            verified_build: true,
            teacher_review: review,
            ..job
        };
        let complete = Record {
            state: State::Complete(output),
            done: job.total,
            ..prepared
        };
        let start = self.record_size(principal, job)?;
        let prepare = self.record_size(principal, prepared)?.max(start);
        let complete = self.record_size(principal, complete)?.max(prepare);
        let mut allowance = self.allowance()?;
        allowance.memory = super::super::contributor::edit_memory(
            &self.data,
            allowance.memory,
            workspace.0,
            workspace.1,
        )?;
        let scoped = self.read_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        index.check_start((principal, job.id))?;
        let publication = metadata_work(&[start, prepare, complete])?;
        let demand = Demand::edit(
            &pin.edit_limits(),
            reference.bytes(),
            output.descriptor.bytes,
            publication,
        )?;
        allowance.check(demand.work, demand.memory.max(complete))?;

        // The source is already on disk. Two successive atomic saves can
        // temporarily hold the old receipt and its replacement together.
        self.reserve_edit_disk(
            principal,
            &[reference.bytes().max(1), output.descriptor.bytes],
            &[
                prepare,
                complete,
                u64::from(!index.has_principal(principal)),
            ],
        )
    }

    /// Publish the exact EditPayload verified for an already running build.
    /// The caller holds the live read pin and an immutable, rewindable source.
    /// An identical receipt can recover the prepared result after reopening.
    pub(crate) fn accept_build<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        binding: JobBinding,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        payload: &VerifiedPayload,
        source: &mut (impl Read + Seek),
    ) -> Result<Reference> {
        self.accept_build_with_workspace(
            principal,
            node,
            pin,
            (binding, payload),
            source,
            BuildWorkspace::default(),
        )
    }

    pub(in crate::local) fn accept_build_with_workspace<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        (binding, payload): (JobBinding, &VerifiedPayload),
        source: &mut (impl Read + Seek),
        workspace: BuildWorkspace,
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        let scope = payload.scope();
        if scope.principal != principal || scope.job != binding {
            return Err(Code::PermissionDenied);
        }
        scope.check_pin(pin)?;
        let key = (principal, binding.id);
        self.with_writable_index(principal, |jobs, measured, allowance| {
            let entry = jobs.entry(key)?;
            let job = entry.record;
            if job.binding()? != binding {
                return Err(Code::PermissionDenied);
            }
            match job.state {
                State::Cancelled(_) => return Err(Code::Cancelled),
                State::Running if entry.running && job.imported.is_none() => {}
                State::Prepared(_) | State::Complete(_) if job.verified_build => {}
                _ => return Err(Code::StaleReference),
            }
            let live = job.pin(node)?;
            scope.check_pin(&live)?;
            let head = node
                .read(Select::Height(0))
                .map_err(|error| branch::read_code(&error))?
                .snapshot()
                .head
                .height;
            if job.state.active() && job.caps.expiry.is_some_and(|end| head >= end) {
                return Err(Code::Expired);
            }
            workspace.check_time()?;
            jobs.limit_edit_workspace(
                measured,
                allowance,
                workspace.retained,
                workspace.memory_cap,
            )?;
            jobs.accept_build_indexed(
                key,
                &live,
                (payload.edit_payload()?, scope.teacher_review, workspace),
                source,
                measured,
                allowance,
            )
        })
    }

    fn accept_build_indexed<D>(
        &mut self,
        key: JobKey,
        pin: &ReadPin<'_, D>,
        (reference, teacher_review, workspace): (Reference, Option<Hash>, BuildWorkspace),
        source: &mut (impl Read + Seek),
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<Reference> {
        let entry = self.entry(key)?;
        let job = entry.record;
        let (principal, _) = key;
        let imported = Imported::build()?;
        let context = Context::from_pin(pin, None);
        imported.check_bytes(pin, reference.bytes())?;
        let (output, descriptor) =
            imported.output(pin.at(), reference.id(), reference.bytes(), None)?;
        let artifact = output.descriptor.typed(ARTIFACT)?;
        if job
            .state
            .live_output()
            .is_some_and(|expected| expected != output || job.teacher_review != teacher_review)
        {
            return Err(Code::StaleReference);
        }
        let prepared = Record {
            state: State::Prepared(output),
            imported: Some(imported),
            verified_build: true,
            teacher_review,
            ..job
        };
        let complete = Record {
            state: State::Complete(output),
            done: job.total,
            ..prepared
        };
        let prepare_size = if matches!(job.state, State::Running) {
            self.record_size(principal, prepared)?
        } else {
            0
        };
        let complete_size = if matches!(job.state, State::Complete(_)) {
            0
        } else {
            self.record_size(principal, complete)?
        };
        if complete_size != 0 {
            self.growth(key, complete_size.max(prepare_size))?
                .check(measured)?;
        }
        let publication = metadata_work(&[prepare_size, complete_size])?;
        let demand = Demand::edit(
            &context.edit_limits,
            reference.bytes(),
            artifact.bytes(),
            publication,
        )?;
        allowance.check(
            demand.work,
            demand.memory.max(prepare_size).max(complete_size),
        )?;
        allowance.charge(demand.work - publication, demand.memory)?;

        source.rewind().map_err(storage)?;
        imported
            .verify(&context, output.page, source)
            .map_err(|error| match error {
                Code::InvalidArgument => Code::Unverified,
                error => error,
            })?;
        let scope = job.scope(principal);
        let have_payload = self
            .verified_import_copy(scope, imported, output, &context)?
            .is_some();
        let have_artifact = self.available_copy(scope, ARTIFACT, output.descriptor)?;
        if complete_size == 0 {
            return if have_payload && have_artifact {
                Ok(artifact)
            } else {
                Err(Code::MissingData)
            };
        }
        self.reserve_edit_disk(
            principal,
            &[
                if have_payload {
                    0
                } else {
                    reference.bytes().max(1)
                },
                if have_artifact { 0 } else { artifact.bytes() },
            ],
            &[prepare_size, complete_size],
        )?;
        workspace.check_time()?;
        if prepare_size != 0 {
            self.save(principal, prepared, true, measured, allowance)?;
        }
        if !have_payload {
            source.rewind().map_err(storage)?;
            let mut store = self.objects.scoped_job(principal, pin);
            #[cfg(test)]
            if let Some(bytes) = self.fail_import_copy_at.take() {
                return store.import(reference, &mut source.take(bytes));
            }
            store.import(reference, source)?;
            #[cfg(test)]
            if std::mem::take(&mut self.fail_import_after_copy) {
                return Err(Code::Unavailable);
            }
        }
        if !have_artifact {
            self.objects
                .scoped_job(principal, pin)
                .import(artifact, &mut descriptor.as_slice())?;
        }
        self.objects.sync_jobs()?;
        workspace.check_time()?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_before_complete) {
            return Err(Code::Unavailable);
        }
        self.save(principal, complete, false, measured, allowance)?;
        Ok(artifact)
    }

    pub(super) fn queue_import<D>(
        &mut self,
        binding: JobBinding,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        root: &Root,
        request: &Request,
    ) -> Result<(Value, Source)> {
        request.check(pin)?;
        let mut source = Source::open(root, request)?;
        source.job = Some((principal_key(principal), binding.id));
        let imported = Imported(import_kind(request.kind)?);
        let at = pin.at();
        if (at.network, at.fork) != (binding.net.network_id(), binding.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        let snapshot = pin.snapshot();
        let principal = principal_key(principal);
        let key = (principal, binding.id);
        let job = Record {
            id: binding.id,
            grant: binding.grant.map(|grant| grant.0),
            hosted: binding.hosting == Hosting::Hosted,
            at: at.into(),
            genesis: pin.genesis().hash(),
            head: snapshot.head.into(),
            split_id: snapshot.split_id,
            revision: snapshot.revision,
            caps: caps.into(),
            done: 0,
            total: request.bytes,
            state: State::Queued,
            collection: None,
            imported: Some(imported),
            verified_build: false,
            teacher_review: None,
            teacher_check: None,
            verification: None,
            follows_branch: false,
            chat: false,
            check_has_tips: false,
            operation: None,
        };
        self.with_writable_index(principal, |jobs, measured, allowance| {
            jobs.index.check_start(key)?;
            let bound = source.binding(allowance)?;
            allowance.charge(BINDING_WORK, BINDING_BYTES as u64)?;
            job.check()?;
            let record_size =
                records::size_with_work(principal, job, Some(&jobs.session), &mut allowance.work)?;
            let objects = jobs.objects.directory();
            let bindings = SourceBinding::directory(objects, false)?;
            if request.kind == "EditPayload" {
                jobs.limit_edit_workspace(measured, allowance, 0, None)?;
                let (output, _) = imported.output(at, request.digest, request.bytes, None)?;
                let prepared = Record {
                    state: State::Prepared(output),
                    done: job.total,
                    ..job
                };
                let complete = Record {
                    state: State::Complete(output),
                    ..prepared
                };
                let prepare_size = jobs.record_size(principal, prepared)?.max(record_size);
                let complete_size = jobs.record_size(principal, complete)?.max(prepare_size);
                jobs.growth(key, complete_size)?.check(measured)?;
                let publication = metadata_work(&[record_size, prepare_size, complete_size])?;
                let demand = Demand::edit(
                    &pin.edit_limits(),
                    request.bytes,
                    output.descriptor.bytes,
                    publication,
                )?;
                allowance.check(demand.work, demand.memory.max(complete_size))?;
                jobs.reserve_edit_disk(
                    principal,
                    &[
                        request.bytes,
                        request.bytes,
                        output.descriptor.bytes,
                        BINDING_BYTES as u64,
                        u64::from(bindings.is_none()),
                    ],
                    &[
                        prepare_size,
                        complete_size,
                        u64::from(!jobs.index.has_principal(principal)),
                    ],
                )?;
            }
            reserve_disk(
                &jobs.dir,
                &[
                    record_size,
                    BINDING_BYTES as u64,
                    u64::from(bindings.is_none()),
                    u64::from(!jobs.index.has_principal(principal)),
                ],
            )?;
            // The shared slot lock covers both publications. A source
            // binding on its own cannot consume a slot or acknowledge a job.
            jobs.save_reserved(
                principal,
                job,
                true,
                (measured, allowance),
                (record_size, &[]),
                |jobs| {
                    let dir = match bindings {
                        Some(dir) => dir,
                        None => SourceBinding::directory(jobs.objects.directory(), true)?
                            .ok_or(Code::Internal)?,
                    };
                    bound.publish(&dir, key)?;
                    jobs.objects.sync_jobs()
                },
            )
        })?;
        let reply = object([("job_id", Value::String(hex(binding.id)))]);
        Ok((reply, source))
    }

    pub(super) fn interrupt_import(&mut self, principal: &str, id: Hash, code: Code) -> Result<()> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, allowance| {
            let entry = jobs.entry((principal, id))?;
            if !entry.running || !entry.record.state.active() {
                return Ok(());
            }
            let mut job = entry.record;
            // Content refusals are final. A VM action stays unsupported on
            // every retry (spec 08 §11.3). Other errors leave the job paused.
            if matches!(job.state, State::Queued | State::Running)
                && matches!(
                    code,
                    Code::InvalidArgument | Code::Unverified | Code::TooLarge | Code::Unsupported
                )
            {
                job.state = State::FailedWithCode(StoredCode(code));
            }
            jobs.save(principal, job, false, measured, allowance)
        })
    }

    pub(super) fn stage_import<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        binding: JobBinding,
        node: &Coordinator<S, D>,
        source: Option<&mut Source>,
    ) -> Result<()> {
        let owner = principal;
        let principal = principal_key(owner);
        self.with_writable_index(principal, |jobs, measured, allowance| {
            jobs.stage_import_indexed(
                (owner, principal),
                binding,
                node,
                source,
                measured,
                allowance,
            )
        })
    }

    fn stage_import_indexed<S: CatalogSource, D: Clone>(
        &mut self,
        (owner, principal): (&str, Hash),
        binding: JobBinding,
        node: &Coordinator<S, D>,
        mut source: Option<&mut Source>,
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<()> {
        let key = (principal, binding.id);
        let entry = self.entry(key)?;
        let job = entry.record;
        let (imported, pin) = live_import(job, binding, node)?;
        let edit = imported.kind() == "EditPayload";
        if edit {
            self.limit_edit_workspace(measured, allowance, 0, None)?;
        }
        let (pin, expected) = if let State::Prepared(output) = job.state {
            (pin, output.page)
        } else {
            let input = source.as_deref_mut().ok_or(Code::MissingData)?;
            let bound = SourceBinding::load(self.objects.directory(), key, allowance)?;
            input.check_binding(key, job.total, &bound, allowance)?;
            let pin = imported.resolve_endpoint(node, pin, input, allowance)?;
            (
                pin,
                ObjectRef {
                    id: bound.digest,
                    bytes: job.total,
                },
            )
        };
        let manifest = imported.manifest(&pin, allowance)?;
        let context = Context::from_pin(&pin, manifest.as_ref());
        let (count, verified_source_work) = match job.state {
            State::Prepared(output) => (output.parts, 0),
            _ if imported.0.is_paged() => {
                let input = source.as_deref_mut().ok_or(Code::MissingData)?;
                let demand = imported.verification_demand(job.total)?;
                let work = job.total.checked_mul(4).ok_or(Code::LimitExceeded)?;
                allowance.charge(work, demand.memory)?;
                (
                    input.pass(|input| imported.verify(&context, expected, input))?,
                    work,
                )
            }
            _ => (None, 0),
        };
        let (output, descriptor) = imported.output(pin.at(), expected.id, expected.bytes, count)?;
        let prepared = matches!(job.state, State::Prepared(_));
        let running = Record {
            state: State::Running,
            ..job
        };
        let running_size = if matches!(job.state, State::Queued) {
            self.record_size(principal, running)?
        } else {
            0
        };

        // Check both record publications before reading or allocating for
        // the owner.
        let intent = Record {
            state: State::Prepared(output),
            at: pin.at().into(),
            done: job.total,
            ..job
        };
        let scope = intent.scope(principal);
        let intent_size = records::size(principal, intent, Some(&self.session))?.max(entry.bytes);
        let complete_size = records::size(
            principal,
            Record {
                state: State::Complete(output),
                ..intent
            },
            Some(&self.session),
        )?
        .max(intent_size);
        self.growth(key, complete_size)?.check(measured)?;
        let publication = metadata_work(&[running_size, intent_size, complete_size])?;
        let demand = imported.import_demand(
            &context.edit_limits,
            job.total,
            descriptor.len() as u64,
            publication,
        )?;
        let completion = completion_demand(imported, output, complete_size, &context.edit_limits)?;
        let stage_work = demand
            .work
            .checked_sub(verified_source_work)
            .ok_or(Code::Internal)?;
        allowance.check(
            stage_work.max(completion.work),
            demand.memory.max(completion.memory),
        )?;
        allowance.charge(stage_work - publication, demand.memory)?;

        let have_page = if prepared {
            self.verified_import_copy(scope, imported, output, &context)?
                .is_some()
        } else {
            false
        };
        let have_descriptor =
            prepared && self.available_copy(scope, ARTIFACT, output.descriptor)?;
        if imported.kind() == ITEM_DISPUTE {
            // Both copies an ItemDispute import still has to install, the job's
            // own and the evidence copy made on completion, fit the item-proof
            // store bounds before the first is staged (spec 13 §2). The
            // principal's jobs at this point share the job scope, so an earlier
            // import can already hold the job copy.
            let own = have_page
                || self
                    .verified_import_copy(scope, imported, output, &context)?
                    .is_some();
            let reference = output.page.typed(ITEM_DISPUTE)?;
            let copies =
                u64::from(!own) + u64::from(!self.objects.has_item_proof(owner, &pin, reference)?);
            match self.objects.item_proof_room(copies, job.total) {
                Err(Code::LimitExceeded) => {
                    return self.refuse_import(principal, job, measured, allowance);
                }
                result => result?,
            }
        }
        let object_lengths = [
            if have_page { 0 } else { job.total.max(1) },
            job.total.max(1),
            if have_descriptor {
                0
            } else {
                output.descriptor.bytes
            },
        ];
        let record_lengths = [
            running_size,
            if prepared { 0 } else { intent_size },
            complete_size,
        ];
        if edit {
            self.reserve_edit_disk(principal, &object_lengths, &record_lengths)?;
        } else {
            reserve_disk(&self.dir, &[object_lengths, record_lengths].concat())?;
        }

        if !have_page {
            let input = source.as_deref_mut().ok_or(Code::MissingData)?;
            if prepared {
                let bound = SourceBinding::load(self.objects.directory(), key, allowance)?;
                if bound.digest != output.page.id {
                    return Err(Code::Unverified);
                }
                input.check_binding(key, job.total, &bound, allowance)?;
                allowance.check(publication, complete_size)?;
            }
            if verified_source_work == 0 {
                let count = input.pass(|input| imported.verify(&context, output.page, input))?;
                if output.parts.is_some() && output.parts != count {
                    return Err(Code::Unverified);
                }
            }
        }

        if !prepared {
            if running_size != 0 {
                self.save(principal, running, true, measured, allowance)?;
            }
            self.save(principal, intent, true, measured, allowance)?;
        }

        if !have_page {
            let input = source.ok_or(Code::MissingData)?;
            let reference = output.page.typed(imported.kind())?;
            #[cfg(test)]
            let interrupted = self.fail_import_copy_at.take();
            input.pass(|input| {
                let mut scope = self
                    .objects
                    .scoped_job_at(principal, Context::from_pin(&pin, manifest.as_ref()));
                #[cfg(test)]
                if let Some(bytes) = interrupted {
                    return scope.import(reference, &mut input.take(bytes));
                }
                scope.import(reference, input)
            })?;
            #[cfg(test)]
            if std::mem::take(&mut self.fail_import_after_copy) {
                return Err(Code::Unavailable);
            }
        }
        if !have_descriptor {
            self.objects.scoped_job(principal, &pin).import(
                output.descriptor.typed(ARTIFACT)?,
                &mut descriptor.as_slice(),
            )?;
        }
        self.objects.sync_jobs()
    }

    pub(super) fn complete_import<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        binding: JobBinding,
        node: &Coordinator<S, D>,
    ) -> Result<Reference> {
        let owner = principal;
        let principal = principal_key(owner);
        self.with_writable_index(principal, |jobs, measured, allowance| {
            let job = jobs.entry((principal, binding.id))?.record;
            let (imported, pin) = live_import(job, binding, node)?;
            let edit = imported.kind() == "EditPayload";
            if edit {
                jobs.limit_edit_workspace(measured, allowance, 0, None)?;
            }
            let manifest = imported.manifest(&pin, allowance)?;
            let context = Context::from_pin(&pin, manifest.as_ref());
            let State::Prepared(output) = job.state else {
                return Err(Code::StaleReference);
            };
            let complete = Record {
                state: State::Complete(output),
                ..job
            };
            let size = jobs.record_size(principal, complete)?;
            let demand = completion_demand(imported, output, size, &context.edit_limits)?;
            allowance.check(demand.work, demand.memory)?;
            allowance.charge(demand.work - metadata_work(&[size])?, demand.memory)?;
            let scope = job.scope(principal);
            let mut file = jobs
                .verified_import_copy(scope, imported, output, &context)?
                .ok_or(Code::MissingData)?;
            if !jobs.available_copy(scope, ARTIFACT, output.descriptor)? {
                return Err(Code::MissingData);
            }
            // Give the ordinary owner resolver the same checked reference.
            // Its durable copy has the lifetime of a general import.
            file.rewind().map_err(storage)?;
            let reference = output.page.typed(imported.kind())?;
            if imported.kind() == ITEM_DISPUTE {
                if !jobs.objects.has_item_proof(owner, &pin, reference)? {
                    match jobs.objects.item_proof_room(1, output.page.bytes) {
                        Err(Code::LimitExceeded) => {
                            return jobs.refuse_import(principal, job, measured, allowance);
                        }
                        result => result?,
                    }
                }
                reserve_disk(&jobs.dir, &[size])?;
                jobs.objects
                    .retain_imported_item_proof(owner, &pin, reference, &mut file)?;
            } else {
                let general = jobs.objects.scoped(owner, &pin, manifest.as_ref());
                let present = match general.resolve(imported.kind(), reference) {
                    Ok(_) => true,
                    Err(Code::NotFound) => false,
                    Err(code) => return Err(code),
                };
                if !present {
                    if edit {
                        jobs.reserve_edit_disk(principal, &[output.page.bytes.max(1)], &[size])?;
                    } else {
                        reserve_disk(&jobs.dir, &[output.page.bytes.max(1), size])?;
                    }
                    jobs.objects
                        .scoped(owner, &pin, manifest.as_ref())
                        .import(reference, &mut file)?;
                }
            }
            jobs.objects.sync_jobs()?;
            jobs.save(principal, complete, false, measured, allowance)?;
            output.descriptor.typed(ARTIFACT)
        })
    }

    /// An item-proof store refusal (spec 13 §2) of an ItemDispute import is
    /// final and reported as `limit-exceeded`. A prepared copy is reclaimed
    /// with its descriptor.
    fn refuse_import<T>(
        &mut self,
        principal: Hash,
        job: Record,
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<T> {
        let code = Code::LimitExceeded;
        let failed = Record {
            state: State::FailedWithCode(StoredCode(code)),
            ..job
        };
        self.save(principal, failed, false, measured, allowance)?;
        if let State::Prepared(output) = job.state {
            self.reclaim_pair(&self.index, principal, &job, output)?;
            self.objects.sync_jobs()?;
        }
        Err(code)
    }

    pub(super) fn verified_import_copy(
        &self,
        scope: Hash,
        imported: Imported,
        output: Output,
        context: &Context<'_>,
    ) -> Result<Option<PrivateFile>> {
        let object = output.page;
        let file = match self.objects.open_job(scope, object.typed(imported.kind())?) {
            Ok(file) => file,
            Err(Code::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let before = Stamp::of(&file, object.bytes)?;
        imported.verify_copy(context, output, &file)?;
        if Stamp::of(&file, object.bytes)? != before {
            return Err(Code::Unverified);
        }
        Ok(Some(file))
    }
}

fn completion_demand(
    imported: Imported,
    output: Output,
    record_bytes: u64,
    limits: &nacre_edit::Limits,
) -> Result<Demand> {
    let verification = ReadCost::checked(output, false, 0)?;
    // The owner allowance includes verifying the job copy and publishing or
    // verifying the same bytes in the general reference scope.
    let owner = imported.import_demand(limits, output.page.bytes, 0, 0)?;
    let publication = metadata_work(&[record_bytes])?;
    Ok(Demand {
        work: verification
            .work
            .checked_add(owner.work)
            .and_then(|work| work.checked_add(publication))
            .ok_or(Code::LimitExceeded)?,
        memory: verification.memory.max(owner.memory).max(record_bytes),
    })
}

fn live_import<S: CatalogSource, D: Clone>(
    job: Record,
    binding: JobBinding,
    node: &Coordinator<S, D>,
) -> Result<(Imported, ReadPin<'_, D>)> {
    let installed = job.binding()?;
    if binding.grant.is_none()
        || installed.grant != binding.grant
        || installed.hosting != binding.hosting
    {
        return Err(Code::PermissionDenied);
    }
    match job.state {
        State::Cancelled(_) => return Err(Code::Cancelled),
        State::Complete(_) | State::Failed | State::FailedWithCode(_) => {
            return Err(Code::StaleReference);
        }
        _ => {}
    }
    let pin = checked_pin(binding.net, node, &job)?;
    job.check_expiry(node)?;
    let Some(imported) = job.imported.filter(|_| !job.verified_build) else {
        return Err(Code::InvalidArgument);
    };
    imported.check_bytes(&pin, job.total)?;
    Ok((imported, pin))
}

#[cfg(all(test, unix))]
#[test]
fn import_reads_keep_the_first_native_failure() {
    struct Faults(std::array::IntoIter<Errno, 3>);
    impl Read for Faults {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(self.0.next().unwrap().into())
        }
    }

    let mut faults = Faults([Errno::INTR, Errno::MFILE, Errno::ACCESS].into_iter());
    let mut copy = CheckedCopy {
        input: &mut faults,
        failure: None,
    };
    let mut bytes = [0];
    assert_eq!(
        copy.read(&mut bytes).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert!(copy.failure.is_none());
    assert!(copy.read(&mut bytes).is_err());
    assert!(copy.read(&mut bytes).is_err());
    let (code, reason) = with_request_refusal(|| copy.failure.unwrap().request_code());
    assert_eq!(code, Code::LimitExceeded);
    assert_eq!(reason, Some(RefusalReason::DescriptorShortage));
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        io::{Cursor, Write},
        os::unix::fs::symlink,
    };

    use nacre_codec::{Encode, HashContext, VarU64, h};

    use super::*;
    use crate::agent::build::Scope as BuildScope;
    use crate::local::jobs::operations::{
        Operations,
        tests::{ALICE, BOB, Fixture, call, cancel, dispatch, read, request, store, text},
    };
    use crate::local::{
        admit::{Admission, Attempt, Caller, Effect},
        bindings::Binding,
        codec::OperationCodec,
        journal::{AttemptId, EffectId},
    };

    const READ_OPS: &str = r#"["jobs/cancel","jobs/list","jobs/page","jobs/read","jobs/status"]"#;
    const IMPORT_OPS: &str = r#"["jobs/import"]"#;
    const CAPS: Caps = Caps {
        requests: 1,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };

    type Daemon = Admission<Operations>;

    fn numbered(n: u16) -> Hash {
        let mut id = [0; 32];
        id[..2].copy_from_slice(&n.to_le_bytes());
        id
    }

    fn import_request(path: &str, kind: &str, bytes: u64, digest: Hash) -> String {
        serde_json::json!({"path": path, "type": kind, "bytes": bytes.to_string(), "digest": hex(digest)})
            .to_string()
    }

    fn parse(
        codec: &OperationCodec,
        path: &str,
        kind: &str,
        bytes: u64,
        digest: Hash,
    ) -> Result<Request> {
        let wire = import_request(path, kind, bytes, digest);
        Request::parse(&codec.decode_request(wire.as_bytes())?, digest)
    }

    fn put(root: &Root, name: &str, raw: &[u8]) {
        root.create_private(name).unwrap().write_all(raw).unwrap();
    }

    fn queue(
        fixture: &Fixture,
        daemon: &Daemon,
        id: u16,
        root: &Root,
        request: &Request,
        caps: Caps,
    ) -> (JobBinding, Value, Source) {
        let binding = fixture.binding(numbered(id));
        let (reply, source) = store(daemon, |jobs, node| {
            jobs.queue_import(
                binding,
                ALICE.principal,
                &node.read(Select::Head).unwrap(),
                caps,
                root,
                request,
            )
        })
        .unwrap();
        (binding, reply, source)
    }

    fn assert_hidden(
        daemon: &Daemon,
        bearer: &str,
        binding: JobBinding,
        digest: Hash,
        descriptor: Hash,
    ) {
        let progress = call(daemon, ALICE, bearer, "jobs/status", &request(binding.id)).unwrap();
        assert_eq!(progress.get("result"), Some(&Value::Null));
        for id in [digest, descriptor] {
            assert_eq!(read(daemon, ALICE, bearer, id, 0, 1), Err(Code::NotFound));
        }
    }

    fn start_build(
        fixture: &Fixture,
        daemon: &Daemon,
        id: u8,
    ) -> (JobBinding, VerifiedPayload, Vec<u8>, Reference) {
        let binding = fixture.binding([id; 32]);
        store(daemon, |jobs, node| {
            let principal = ALICE.principal;
            let pin = node.read(Select::Head).unwrap();
            jobs.queue(binding, principal, &pin, CAPS, 1, None).unwrap();
            jobs.begin(principal, binding.id).unwrap();
            let scope = BuildScope::new(binding, principal_key(principal), &pin).unwrap();
            let (verified, raw) = VerifiedPayload::fixture(scope, &pin.edit_limits());
            let payload = verified.edit_payload().unwrap();
            let (output, _) = Imported::build()
                .unwrap()
                .output(pin.at(), payload.id(), payload.bytes(), None)
                .unwrap();
            (
                binding,
                verified,
                raw,
                output.descriptor.typed(ARTIFACT).unwrap(),
            )
        })
    }

    fn accept_build(
        daemon: &Daemon,
        binding: JobBinding,
        verified: &VerifiedPayload,
        raw: &[u8],
    ) -> Result<Reference> {
        store(daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            jobs.accept_build(
                ALICE.principal,
                binding,
                node,
                &pin,
                verified,
                &mut Cursor::new(raw),
            )
        })
    }

    #[test]
    fn build_result_recovers_each_publication() {
        let (fixture, mut daemon) = Fixture::new();
        let (_, alice) = fixture.attach(&daemon, ALICE, READ_OPS);
        let (binding, verified, raw, artifact) = start_build(&fixture, &daemon, 87);
        let digest = verified.edit_payload().unwrap().id();
        assert_hidden(&daemon, &alice, binding, digest, artifact.id());
        store(&daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let wrong_pin = node.read(Select::Height(0)).unwrap();
            assert_eq!(
                jobs.accept_build(
                    BOB.principal,
                    binding,
                    node,
                    &pin,
                    &verified,
                    &mut Cursor::new(&raw)
                ),
                Err(Code::PermissionDenied)
            );
            let wrong_binding = JobBinding {
                grant: Some(GrantId([19; 32])),
                ..binding
            };
            assert_eq!(
                jobs.accept_build(
                    ALICE.principal,
                    wrong_binding,
                    node,
                    &pin,
                    &verified,
                    &mut Cursor::new(&raw)
                ),
                Err(Code::PermissionDenied)
            );
            assert_eq!(
                jobs.accept_build(
                    ALICE.principal,
                    binding,
                    node,
                    &wrong_pin,
                    &verified,
                    &mut Cursor::new(&raw)
                ),
                Err(Code::StaleReference)
            );
            let other = BuildScope::new(
                fixture.binding([88; 32]),
                principal_key(ALICE.principal),
                &pin,
            )
            .unwrap();
            let (_, changed_bytes) = VerifiedPayload::fixture(other, &pin.edit_limits());
            assert_eq!(changed_bytes.len(), raw.len());
            assert_eq!(
                jobs.accept_build(
                    ALICE.principal,
                    binding,
                    node,
                    &pin,
                    &verified,
                    &mut Cursor::new(changed_bytes)
                ),
                Err(Code::Unverified)
            );
        });
        assert_hidden(&daemon, &alice, binding, digest, artifact.id());
        cancel(&daemon, &alice, binding.id, 87).unwrap();
        assert_eq!(
            accept_build(&daemon, binding, &verified, &raw),
            Err(Code::Cancelled)
        );
        assert_hidden(&daemon, &alice, binding, digest, artifact.id());

        for id in 90..=94 {
            let (binding, verified, raw, artifact) = start_build(&fixture, &daemon, id);
            let digest = verified.edit_payload().unwrap().id();
            store(&daemon, |jobs, _| match id {
                90 => jobs.fail_after_rename = true,
                91 => jobs.fail_import_copy_at = Some(raw.len() as u64 / 2),
                92 => jobs.fail_import_after_copy = true,
                93 | 94 => jobs.fail_before_complete = true,
                _ => unreachable!(),
            });
            let error = accept_build(&daemon, binding, &verified, &raw).unwrap_err();
            if id == 91 {
                assert!(
                    matches!(error, Code::InvalidArgument | Code::Unverified),
                    "{error:?}"
                );
            } else {
                assert_eq!(error, Code::Unavailable);
            }
            drop(daemon);
            daemon = fixture.reopen();
            let (_, alice) = fixture.attach(&daemon, ALICE, READ_OPS);
            assert_hidden(&daemon, &alice, binding, digest, artifact.id());
            if id == 93 {
                let mut changed = raw.clone();
                changed[0] ^= 1;
                assert_eq!(
                    accept_build(&daemon, binding, &verified, &changed),
                    Err(Code::Unverified)
                );
                assert_hidden(&daemon, &alice, binding, digest, artifact.id());
            }
            if id == 92 {
                cancel(&daemon, &alice, binding.id, id).unwrap();
                assert_eq!(
                    accept_build(&daemon, binding, &verified, &raw),
                    Err(Code::Cancelled)
                );
                assert_hidden(&daemon, &alice, binding, digest, artifact.id());
                continue;
            }
            if id == 94 {
                store(&daemon, |jobs, _| jobs.fail_after_rename = true);
                assert_eq!(
                    accept_build(&daemon, binding, &verified, &raw),
                    Err(Code::Unavailable)
                );
            } else {
                assert_eq!(
                    accept_build(&daemon, binding, &verified, &raw),
                    Ok(artifact)
                );
            }
            drop(daemon);
            daemon = fixture.reopen();
            let (_, alice) = fixture.attach(&daemon, ALICE, READ_OPS);
            let (_, bob) = fixture.attach(&daemon, BOB, READ_OPS);
            assert_eq!(
                accept_build(&daemon, binding, &verified, &raw),
                Ok(artifact)
            );
            let progress =
                call(&daemon, ALICE, &alice, "jobs/status", &request(binding.id)).unwrap();
            assert_eq!(text(&progress, "state"), "complete");
            assert_eq!(text(&progress, "done"), "1");
            assert_eq!(text(&progress, "total"), "1");
            assert_eq!(progress.get("result"), Some(&artifact.into_value()));
            let descriptor =
                read(&daemon, ALICE, &alice, artifact.id(), 0, READ_BYTES as u32).unwrap();
            let descriptor = decode_document(&descriptor, ARTIFACT).unwrap();
            assert_eq!(text(&descriptor, "kind"), "EditPayload");
            assert_eq!(text(&descriptor, "digest"), hex(digest));
            assert_eq!(text(&descriptor, "bytes"), raw.len().to_string());
            assert_eq!(
                text(&descriptor, "parts"),
                parts(raw.len() as u64).to_string()
            );
            assert_eq!(
                read(&daemon, ALICE, &alice, digest, 0, READ_BYTES as u32).unwrap(),
                raw
            );
            assert_eq!(
                call(&daemon, BOB, &bob, "jobs/status", &request(binding.id)),
                Err(Code::NotFound)
            );
            assert_eq!(
                call(&daemon, ALICE, &alice, "jobs/page", &request(binding.id)),
                Err(Code::InvalidArgument)
            );
            for id in [digest, artifact.id()] {
                assert_eq!(read(&daemon, BOB, &bob, id, 0, 1), Err(Code::NotFound));
            }
            cancel(&daemon, &alice, binding.id, id).unwrap();
            assert_eq!(
                read(&daemon, ALICE, &alice, digest, 0, READ_BYTES as u32).unwrap(),
                raw
            );
        }
    }

    #[test]
    fn build_result_checks_measured_resources() {
        let (fixture, daemon) = Fixture::new();
        for (id, delta) in [(96, 0), (97, 1)] {
            let (binding, verified, raw, artifact) = start_build(&fixture, &daemon, id);
            store(&daemon, |jobs, node| {
                let principal = ALICE.principal;
                let key = principal_key(principal);
                let pin = node.read(Select::Head).unwrap();
                let reference = verified.edit_payload().unwrap();
                let imported = Imported::build().unwrap();
                let (output, _) = imported
                    .output(pin.at(), reference.id(), reference.bytes(), None)
                    .unwrap();
                let job = jobs.entry((key, binding.id)).unwrap().record;
                let prepared = Record {
                    imported: Some(imported),
                    state: State::Prepared(output),
                    verified_build: true,
                    ..job
                };
                let complete = Record {
                    state: State::Complete(output),
                    done: job.total,
                    ..prepared
                };
                let prepare_size = jobs.record_size(key, prepared).unwrap();
                let complete_size = jobs.record_size(key, complete).unwrap();
                let work = metadata_work(&[prepare_size, complete_size]).unwrap();
                let demand = Demand::edit(
                    &pin.edit_limits(),
                    reference.bytes(),
                    artifact.bytes(),
                    work,
                )
                .unwrap();
                let memory = jobs.index.usage().resident().unwrap() + demand.memory;
                let blocks = [
                    reference.bytes(),
                    artifact.bytes(),
                    prepare_size,
                    complete_size,
                ]
                .into_iter()
                .map(|bytes| bytes.div_ceil(4096) + 1)
                .sum::<u64>();
                let mut accept = |work, memory, blocks, inodes| {
                    jobs.test_allowance = Some(Allowance { work, memory });
                    resources::TEST_DISK.set(Some((blocks, inodes)));
                    let result = jobs.accept_build(
                        principal,
                        binding,
                        node,
                        &pin,
                        &verified,
                        &mut Cursor::new(&raw),
                    );
                    resources::TEST_DISK.set(None);
                    jobs.test_allowance = None;
                    result
                };
                for (work, memory, blocks, inodes) in [
                    (demand.work - 1, memory, blocks, 4),
                    (demand.work, memory - 1, blocks, 4),
                    (demand.work, memory, blocks - 1, 4),
                    (demand.work, memory, blocks, 3),
                ] {
                    assert_eq!(
                        accept(work, memory, blocks, inodes),
                        Err(Code::LimitExceeded)
                    );
                }
                assert_eq!(
                    accept(
                        demand.work + delta,
                        memory + delta,
                        blocks + delta,
                        4 + delta
                    ),
                    Ok(artifact)
                );
            });
        }
    }

    fn assert_result(
        daemon: &Daemon,
        (alice, bob): (&str, &str),
        binding: JobBinding,
        expected: &Request,
        descriptor: Reference,
        raw: &[u8],
    ) {
        let progress = call(daemon, ALICE, alice, "jobs/status", &request(binding.id)).unwrap();
        assert_eq!(text(&progress, "state"), "complete");
        assert_eq!(progress.get("result"), Some(&descriptor.into_value()));
        assert_eq!(text(&progress, "done"), expected.bytes.to_string());
        assert_eq!(text(&progress, "total"), expected.bytes.to_string());
        let descriptor_raw =
            read(daemon, ALICE, alice, descriptor.id(), 0, READ_BYTES as u32).unwrap();
        assert_eq!(descriptor_raw.len() as u64, descriptor.bytes());
        let artifact = decode_document(&descriptor_raw, ARTIFACT).unwrap();
        assert_eq!(text(&artifact, "kind"), expected.kind);
        assert_eq!(text(&artifact, "digest"), hex(expected.digest));
        assert_eq!(text(&artifact, "bytes"), expected.bytes.to_string());
        assert_eq!(text(&artifact, "parts"), parts(expected.bytes).to_string());
        assert_eq!(artifact.get("at"), progress.get("at"));
        let mut joined = Vec::new();
        for offset in (0..raw.len()).step_by(READ_BYTES) {
            joined.extend(
                read(
                    daemon,
                    ALICE,
                    alice,
                    expected.digest,
                    offset as u64,
                    READ_BYTES as u32,
                )
                .unwrap(),
            );
        }
        assert_eq!(joined, raw);
        assert!(
            read(daemon, ALICE, alice, expected.digest, expected.bytes, 1)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            read(daemon, ALICE, alice, expected.digest, expected.bytes + 1, 1),
            Err(Code::InvalidArgument)
        );
        assert_eq!(
            call(daemon, BOB, bob, "jobs/status", &request(binding.id)),
            Err(Code::NotFound)
        );
        assert_eq!(
            call(daemon, ALICE, alice, "jobs/page", &request(binding.id)),
            Err(Code::InvalidArgument)
        );
        for id in [descriptor.id(), expected.digest] {
            assert_eq!(read(daemon, BOB, bob, id, 0, 1), Err(Code::NotFound));
        }
    }

    fn schema_and_root(codec: &OperationCodec, root: &Root, fixture: &Fixture, daemon: &Daemon) {
        if crate::local::registry::has_owner("jobs/status") {
            assert!(crate::local::registry::has_owner(OPERATION));
        }
        for (binding, spelling) in [
            (Binding::Cli, "nacre jobs import"),
            (Binding::Http, "/v1/jobs/import"),
            (Binding::Mcp, "nacre_jobs_import"),
        ] {
            let entries: Vec<_> = binding
                .operations()
                .filter(|(_, row)| row.name == OPERATION)
                .collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, spelling);
        }

        let digest = api_hasher("Settings").finalize();
        let prefix = vec!["x".repeat(127); 31].join("/");
        for len in [TEXT_BYTES - 1, TEXT_BYTES, TEXT_BYTES + 1] {
            let path = format!("{prefix}/{}", "y".repeat(len - prefix.len() - 1));
            let result = parse(codec, &path, "Settings", 0, digest);
            if len > TEXT_BYTES {
                assert!(
                    matches!(result, Err(Code::InvalidArgument | Code::TooLarge)),
                    "{result:?}",
                    result = result.err()
                );
            } else {
                put(root, &path, b"");
                Source::open(root, &result.unwrap()).unwrap();
            }
        }
        for len in [LABEL_BYTES - 1, LABEL_BYTES, LABEL_BYTES + 1] {
            let kind = "é".repeat(len / 2) + &"k".repeat(len % 2);
            let wire = import_request("file", &kind, 0, digest);
            assert_eq!(
                codec.decode_request(wire.as_bytes()).is_ok(),
                len <= LABEL_BYTES,
                "label {len}"
            );
            assert!(parse(codec, "file", &kind, 0, digest).is_err());
        }
        for kind in ["settings", ARTIFACT, "Unregistered"] {
            assert!(matches!(
                parse(codec, "file", kind, 0, digest),
                Err(Code::InvalidArgument)
            ));
        }
        for path in [
            "",
            "../empty",
            "/empty",
            "sub/../empty",
            "sub//empty",
            "./empty",
            "sub/%2e/empty",
            "C:/empty",
            "a\\empty",
        ] {
            let result = parse(codec, path, "Settings", 0, digest)
                .and_then(|input| Source::open(root, &input));
            assert!(matches!(result, Err(Code::InvalidArgument)), "{path}");
        }
        put(root, "empty", b"");
        let import_dir = fixture.tree.0.join("import");
        symlink("empty", import_dir.join("link")).unwrap();
        symlink(".", import_dir.join("directory-link")).unwrap();
        for path in ["link", "directory-link/empty"] {
            let parsed = parse(codec, path, "Settings", 0, digest).unwrap();
            assert!(
                matches!(Source::open(root, &parsed), Err(Code::PermissionDenied)),
                "{path}"
            );
        }
        for bytes in [0, 1, 2] {
            let input = parse(codec, "empty", "Settings", bytes, digest).unwrap();
            assert_eq!(Source::open(root, &input).is_ok(), bytes == 0);
        }

        let (_, secret) = fixture.attach(daemon, ALICE, IMPORT_OPS);
        let before = fixture.journal_bytes();
        let wire = import_request("empty", "Settings", 0, digest);
        assert_eq!(
            dispatch(
                daemon,
                Caller::Bearer {
                    invoking: ALICE,
                    secret: &secret
                },
                OPERATION,
                wire.as_bytes(),
                Attempt::Work {
                    id: AttemptId(numbered(8100)),
                    effect: EffectId(numbered(8101)),
                    kind: Effect::Local,
                },
            ),
            Err(Code::Unavailable),
        );
        assert_eq!(fixture.journal_bytes(), before);
    }

    fn owner_checks(codec: &OperationCodec, root: &Root, fixture: &Fixture, daemon: &Daemon) {
        store(daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for bytes in [
                nacre_export::MAX_FILE_BYTES - 1,
                nacre_export::MAX_FILE_BYTES,
                nacre_export::MAX_FILE_BYTES + 1,
            ] {
                let input = parse(codec, "missing", "ExportFile", bytes, [0; 32]).unwrap();
                assert_eq!(
                    input.check(&pin),
                    if bytes > nacre_export::MAX_FILE_BYTES {
                        Err(Code::TooLarge)
                    } else {
                        Ok(())
                    },
                );
            }
            put(root, "exact", b"xy");
            let digest = h(HashContext::ExportFile, b"xy");
            for bytes in [1, 2, 3] {
                let input = parse(codec, "exact", "ExportFile", bytes, digest).unwrap();
                assert_eq!(Source::open(root, &input).is_ok(), bytes == 2);
            }
            let c17 = owners::codec("ExportFile").unwrap();
            let context = Context::from_pin(&pin, None);
            for raw in [&b"x"[..], b"xy", b"xyz"] {
                assert_eq!(
                    c17.verify(&context, 2, &mut &*raw),
                    if raw.len() == 2 {
                        Ok(digest)
                    } else {
                        Err(Code::InvalidArgument)
                    },
                );
            }
            put(root, "swapped", b"xy");
            let input = parse(codec, "swapped", "ExportFile", 2, digest).unwrap();
            let binding = fixture.binding(numbered(200));
            let (_, mut source) = jobs
                .queue_import(binding, ALICE.principal, &pin, CAPS, root, &input)
                .unwrap();
            let dir = fixture.tree.0.join("import");
            fs::rename(dir.join("swapped"), dir.join("old")).unwrap();
            put(root, "swapped", b"xy");
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::Unverified)
            );
            assert!(jobs.cancel(ALICE.principal, binding.id).unwrap());

            let first = format!(
                r#"{{"items":[{{"at":{{"network":{},"fork":{},"height":"{}","block_id":"{}"}},"name":"x","unit":"count","value":"1"}}],"next_cursor":"next"}}"#,
                pin.at().network,
                pin.at().fork,
                pin.at().height,
                hex(pin.at().block_id)
            );
            let mut stream = (first.len() as u32).to_le_bytes().to_vec();
            stream.extend_from_slice(first.as_bytes());
            let last = br#"{"items":[],"next_cursor":nulX}"#;
            stream.extend_from_slice(&(last.len() as u32).to_le_bytes());
            stream.extend_from_slice(last);
            let mut hasher = api_hasher("Page<Metric>");
            hasher.update(&stream);
            put(root, "malformed-page", &stream);
            for (id, name, kind, bytes, digest, error) in [
                (
                    201,
                    "malformed-page",
                    "Page<Metric>",
                    stream.len() as u64,
                    hasher.finalize(),
                    Code::InvalidArgument,
                ),
                (202, "exact", "ExportFile", 2, [9; 32], Code::Unverified),
                (
                    203,
                    "exact",
                    "Settings",
                    2,
                    api_hasher("Settings").finalize(),
                    Code::InvalidArgument,
                ),
            ] {
                let input = parse(codec, name, kind, bytes, digest).unwrap();
                let binding = fixture.binding(numbered(id));
                let (_, mut source) = jobs
                    .queue_import(binding, ALICE.principal, &pin, CAPS, root, &input)
                    .unwrap();
                assert_eq!(
                    jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                    Err(error)
                );
                assert!(jobs.cancel(ALICE.principal, binding.id).unwrap());
                assert!(
                    !fixture
                        .object_file(
                            job_scope(
                                principal_key(ALICE.principal),
                                pin.genesis().hash(),
                                pin.at()
                            ),
                            kind,
                            digest
                        )
                        .exists()
                );
            }
        });
    }

    fn import_announcement(
        codec: &OperationCodec,
        root: &Root,
        fixture: &Fixture,
        daemon: &Daemon,
        handles: (&str, &str),
    ) {
        let (mut raw, quote) = store(daemon, |_, node| {
            let pin = node.read(Select::Head).unwrap();
            let at = pin.at();
            let mut quote = Vec::new();
            1u16.encode(&mut quote);
            at.network.encode(&mut quote);
            at.fork.encode(&mut quote);
            [21; 32].encode(&mut quote);
            9u64.encode(&mut quote);
            [23; 32].encode(&mut quote);
            1u8.encode(&mut quote);
            quote.extend_from_slice(&pin.ancestor_release(at.height).unwrap().encode());
            17u128.encode(&mut quote);
            19u128.encode(&mut quote);
            128u32.encode(&mut quote);
            31u32.encode(&mut quote);
            0u32.encode(&mut quote);
            72u64.encode(&mut quote);
            let digest = h(HashContext::ProviderQuote, &quote);
            (quote, digest)
        });
        VarU64(3374).encode(&mut raw);
        raw.extend_from_slice(&[0; 3374]);
        let locator = h(
            HashContext::TransportObject,
            &[&[1, 0, 58], raw.as_slice()].concat(),
        );
        assert_ne!(locator, quote);
        put(root, "announcement", &raw);
        let wrong = parse(
            codec,
            "announcement",
            "Announcement",
            raw.len() as u64,
            quote,
        )
        .unwrap();
        let (binding, _, mut source) = queue(fixture, daemon, 210, root, &wrong, CAPS);
        assert_eq!(
            store(daemon, |jobs, node| jobs.stage_import(
                ALICE.principal,
                binding,
                node,
                Some(&mut source)
            )),
            Err(Code::Unverified)
        );
        assert_eq!(
            read(daemon, ALICE, handles.0, quote, 0, 1),
            Err(Code::NotFound)
        );
        assert!(cancel(daemon, handles.0, binding.id, 56).is_ok());

        let expected = parse(
            codec,
            "announcement",
            "Announcement",
            raw.len() as u64,
            locator,
        )
        .unwrap();
        let (binding, _, mut source) = queue(fixture, daemon, 211, root, &expected, CAPS);
        let descriptor = store(daemon, |jobs, node| {
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap()
        });
        assert_result(daemon, handles, binding, &expected, descriptor, &raw);
        assert_eq!(
            read(daemon, ALICE, handles.0, quote, 0, 1),
            Err(Code::NotFound)
        );
    }

    fn parts_and_restarts(
        codec: &OperationCodec,
        root: &Root,
        fixture: &Fixture,
        mut daemon: Daemon,
    ) -> Daemon {
        let mut handles = (
            fixture.attach(&daemon, ALICE, READ_OPS).1,
            fixture.attach(&daemon, BOB, READ_OPS).1,
        );
        for (index, bytes) in [
            0,
            1,
            PART_BYTES - 1,
            PART_BYTES,
            PART_BYTES + 1,
            2 * PART_BYTES - 1,
            2 * PART_BYTES,
            2 * PART_BYTES + 1,
        ]
        .into_iter()
        .enumerate()
        {
            let id = index as u16;
            let name = format!("fixture-{id}");
            let raw = vec![id as u8; bytes as usize];
            let (kind, digest) = if bytes == 0 {
                ("Settings", api_hasher("Settings").finalize())
            } else {
                ("ExportFile", h(HashContext::ExportFile, &raw))
            };
            put(root, &name, &raw);
            let input = parse(codec, &name, kind, bytes, digest).unwrap();
            let (binding, job, mut source) = queue(fixture, &daemon, 300 + id, root, &input, CAPS);
            let progress = call(
                &daemon,
                ALICE,
                &handles.0,
                "jobs/status",
                &request(binding.id),
            )
            .unwrap();
            assert_eq!(text(&progress, "state"), "queued");
            assert_eq!(
                codec
                    .decode_response(&codec.encode_result(&job).unwrap())
                    .unwrap()
                    .get("data"),
                Some(&job)
            );
            let (descriptor, scope) = store(&daemon, |jobs, _| {
                let principal = principal_key(ALICE.principal);
                let job = jobs.entry((principal, binding.id)).unwrap().record;
                (
                    job.imported
                        .unwrap()
                        .output(job.at.into(), digest, bytes, None)
                        .unwrap()
                        .0
                        .descriptor,
                    job.scope(principal),
                )
            });
            assert_hidden(&daemon, &handles.0, binding, digest, descriptor.id);
            let restart = bytes == PART_BYTES;
            store(&daemon, |jobs, node| {
                if restart {
                    jobs.fail_import_copy_at = Some(2 * VERIFY_CHUNK + 1);
                    assert_eq!(
                        jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                        Err(Code::InvalidArgument),
                    );
                    assert!(!fixture.tree.0.join("data/local-objects/incoming").exists());
                    assert!(!fixture.object_file(scope, kind, digest).exists());
                }
                jobs.fail_import_after_copy = restart;
                assert_eq!(
                    jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                    if restart {
                        Err(Code::Unavailable)
                    } else {
                        Ok(())
                    },
                );
            });
            assert_hidden(&daemon, &handles.0, binding, digest, descriptor.id);
            if restart {
                assert!(fixture.object_file(scope, kind, digest).exists());
                assert!(!fixture.object_file(scope, ARTIFACT, descriptor.id).exists());
                // Simulate process loss with an incoming stage still present.
                let partial = fixture.tree.0.join("data/local-objects/incoming");
                fs::write(&partial, b"interrupted copy").unwrap();
                drop(daemon);
                daemon = fixture.reopen();
                assert!(!partial.exists());
                let alice = fixture.attach(&daemon, ALICE, READ_OPS).1;
                let progress =
                    call(&daemon, ALICE, &alice, "jobs/status", &request(binding.id)).unwrap();
                assert_eq!(text(&progress, "state"), "paused");
                assert_hidden(&daemon, &alice, binding, digest, descriptor.id);
                store(&daemon, |jobs, node| {
                    jobs.stage_import(ALICE.principal, binding, node, None)
                })
                .unwrap();
                assert!(fixture.object_file(scope, ARTIFACT, descriptor.id).exists());
                drop(daemon);
                daemon = fixture.reopen();
                handles = (
                    fixture.attach(&daemon, ALICE, READ_OPS).1,
                    fixture.attach(&daemon, BOB, READ_OPS).1,
                );
            }
            let reference = store(&daemon, |jobs, node| {
                jobs.complete_import(ALICE.principal, binding, node)
            })
            .unwrap();
            assert_result(
                &daemon,
                (&handles.0, &handles.1),
                binding,
                &input,
                reference,
                &raw,
            );
        }
        daemon
    }

    fn slots_and_denials(codec: &OperationCodec, root: &Root, fixture: &Fixture, daemon: &Daemon) {
        let input = parse(
            codec,
            "empty",
            "Settings",
            0,
            api_hasher("Settings").finalize(),
        )
        .unwrap();
        store(daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            for slot in 0..=ACTIVE_JOBS {
                let binding = fixture.binding(numbered(400 + slot as u16));
                assert_eq!(
                    jobs.queue_import(binding, ALICE.principal, &pin, CAPS, root, &input)
                        .map(|_| ()),
                    if slot < ACTIVE_JOBS {
                        Ok(())
                    } else {
                        Err(Code::Busy)
                    }
                );
                if slot == ACTIVE_JOBS {
                    jobs.queue_import(binding, BOB.principal, &pin, CAPS, root, &input)
                        .unwrap();
                    assert!(jobs.cancel(BOB.principal, binding.id).unwrap());
                }
            }
            for slot in 0..ACTIVE_JOBS {
                assert!(
                    jobs.cancel(ALICE.principal, numbered(400 + slot as u16))
                        .unwrap()
                );
            }
            for offset in [-1, 0, 1] {
                let binding = fixture.binding(numbered(500 + (offset + 1) as u16));
                let caps = Caps {
                    expiry: Some((pin.at().height as i64 + offset) as u64),
                    ..CAPS
                };
                let (_, mut source) = jobs
                    .queue_import(binding, ALICE.principal, &pin, caps, root, &input)
                    .unwrap();
                let result = jobs.stage_import(ALICE.principal, binding, node, Some(&mut source));
                assert_eq!(
                    result,
                    if offset > 0 {
                        Ok(())
                    } else {
                        Err(Code::Expired)
                    }
                );
                if offset > 0 {
                    let forged = JobBinding {
                        grant: Some(GrantId([19; 32])),
                        ..binding
                    };
                    assert_eq!(
                        jobs.complete_import(ALICE.principal, forged, node),
                        Err(Code::PermissionDenied)
                    );
                }
                assert!(jobs.cancel(ALICE.principal, binding.id).unwrap());
                assert_eq!(
                    jobs.complete_import(ALICE.principal, binding, node),
                    Err(Code::Cancelled)
                );
            }
        });
    }

    fn stale_completion(codec: &OperationCodec, root: &Root, fixture: &Fixture, daemon: &Daemon) {
        let bytes = b"staged before the branch moved";
        let digest = h(HashContext::ExportFile, bytes);
        put(root, "branch", bytes);
        let input = parse(codec, "branch", "ExportFile", bytes.len() as u64, digest).unwrap();
        let expiry = fixture.at.height + 1;
        let (expired, _, mut source) = queue(
            fixture,
            daemon,
            700,
            root,
            &input,
            Caps {
                expiry: Some(expiry),
                ..CAPS
            },
        );
        let (stale, _, mut other) = queue(fixture, daemon, 701, root, &input, CAPS);
        let principal = ALICE.principal;
        store(daemon, |jobs, node| {
            jobs.stage_import(principal, expired, node, Some(&mut source))
                .unwrap();
            jobs.stage_import(principal, stale, node, Some(&mut other))
                .unwrap();
            let head = node.read(Select::Head).unwrap().at();
            let appended = node.stage_fixture_payment(head.block_id, [1; 32]).unwrap();
            node.follow([]).unwrap();
            let head = node.read(Select::Head).unwrap().at();
            assert_eq!(head.block_id, appended);
            assert_eq!(head.height, expiry);
            assert_eq!(
                jobs.complete_import(principal, expired, node),
                Err(Code::Expired)
            );
            let genesis = node.read(Select::Height(0)).unwrap().at().block_id;
            let alternate = node.stage_fixture_payment(genesis, [2; 32]).unwrap();
            let alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
            let alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
            node.follow([]).unwrap();
            assert_eq!(node.read(Select::Head).unwrap().at().block_id, alternate);
            assert_eq!(
                jobs.complete_import(principal, stale, node),
                Err(Code::WrongBranch)
            );
            let key = principal_key(principal);
            let job = jobs.entry((key, stale.id)).unwrap().record;
            let scope = job.scope(key);
            let output = job.state.output().unwrap();
            for id in [output.page.id, output.descriptor.id] {
                assert!(!jobs.index.has_result(key, id));
            }
            assert!(jobs.cancel(principal, expired.id).unwrap());
            assert!(fixture.object_file(scope, input.kind, digest).exists());
            assert!(jobs.cancel(principal, stale.id).unwrap());
            assert!(!fixture.object_file(scope, input.kind, digest).exists());
            assert!(
                !fixture
                    .object_file(scope, ARTIFACT, output.descriptor.id)
                    .exists()
            );
        });
    }

    fn retained_slots(codec: &OperationCodec, root: &Root, fixture: &Fixture, daemon: &Daemon) {
        let input = parse(
            codec,
            "empty",
            "Settings",
            0,
            api_hasher("Settings").finalize(),
        )
        .unwrap();
        store(daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let principal = principal_key(ALICE.principal);
            let occupied = jobs.index.principal_entries(principal).len();
            for slot in occupied..=RETAINED_JOBS {
                let binding = fixture.binding(numbered(2000 + slot as u16));
                let result = jobs.queue_import(binding, ALICE.principal, &pin, CAPS, root, &input);
                if slot == RETAINED_JOBS {
                    assert!(matches!(result, Err(Code::Busy)));
                    jobs.queue_import(binding, BOB.principal, &pin, CAPS, root, &input)
                        .unwrap();
                } else {
                    result.unwrap();
                    assert!(jobs.cancel(ALICE.principal, binding.id).unwrap());
                    assert_eq!(jobs.index.principal_entries(principal).len(), slot + 1);
                }
            }
        });
    }

    fn resource_boundaries(
        codec: &OperationCodec,
        root: &Root,
        fixture: &Fixture,
        daemon: &Daemon,
    ) {
        let bytes = 8194;
        let raw = vec![0x34; bytes];
        let digest = h(HashContext::ExportFile, &raw);
        put(root, "resource", &raw);
        let input = parse(codec, "resource", "ExportFile", bytes as u64, digest).unwrap();
        let (binding, _, mut source) = queue(fixture, daemon, 600, root, &input, CAPS);
        store(daemon, |jobs, node| {
            let principal = principal_key(ALICE.principal);
            let entry = jobs.entry((principal, binding.id)).unwrap();
            let job = entry.record;
            let imported = job.imported.unwrap();
            let (output, descriptor) = imported
                .output(job.at.into(), digest, job.total, None)
                .unwrap();
            let preparing = Record {
                state: State::Prepared(output),
                done: job.total,
                ..job
            };
            let running = jobs
                .record_size(
                    principal,
                    Record {
                        state: State::Running,
                        ..job
                    },
                )
                .unwrap();
            let prepared = records::size(principal, preparing, Some(&jobs.session))
                .unwrap()
                .max(entry.bytes);
            let complete = records::size(
                principal,
                Record {
                    state: State::Complete(output),
                    ..preparing
                },
                Some(&jobs.session),
            )
            .unwrap()
            .max(prepared);
            let metadata = 3 * (running + prepared + complete);
            let binding_work = BINDING_WORK
                + (source.path.len() + source.kind.len() + 3 * size_of::<u64>() + size_of::<Hash>())
                    as u64;
            let stage = 16 * (job.total + descriptor.len() as u64) + metadata;
            let completion =
                completion_demand(imported, output, complete, &nacre_edit::Limits::default())
                    .unwrap();
            let work = stage.max(completion.work) + binding_work;
            let memory = 32 * descriptor.len() as u64 + 32768;
            let lengths = [
                job.total.max(1),
                job.total.max(1),
                descriptor.len() as u64,
                running,
                prepared,
                complete,
            ];
            let blocks = lengths
                .iter()
                .map(|len| len.div_ceil(4096) + 1)
                .sum::<u64>();

            jobs.test_allowance = Some(Allowance {
                work: work - 1,
                memory: 1 << 20,
            });
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::LimitExceeded)
            );
            jobs.test_allowance = Some(Allowance {
                work: 1 << 24,
                memory: memory - 1,
            });
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::LimitExceeded)
            );
            jobs.test_allowance = None;
            resources::TEST_DISK.set(Some((blocks - 1, 6)));
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::LimitExceeded)
            );
            resources::TEST_DISK.set(Some((blocks, 5)));
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::LimitExceeded)
            );
            assert!(matches!(
                jobs.entry((principal, binding.id)).unwrap().record.state,
                State::Queued
            ));

            jobs.test_allowance = Some(Allowance { work, memory });
            resources::TEST_DISK.set(Some((blocks, 6)));
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.test_allowance = Some(Allowance {
                work: work + 1,
                memory: memory + 1,
            });
            resources::TEST_DISK.set(Some((blocks + 1, 7)));
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            resources::TEST_DISK.set(None);
            jobs.test_allowance = Some(Allowance { work, memory });
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap();
            jobs.test_allowance = None;
        });
        assert!(matches!(
            Demand::checked("ExportFile", u64::MAX, 1, 0),
            Err(Code::LimitExceeded)
        ));
        assert!(matches!(
            Demand::checked("ExportFile", u64::MAX / 16 + 1, 0, 0),
            Err(Code::LimitExceeded)
        ));
        assert!(matches!(
            metadata_work(&[u64::MAX, 1]),
            Err(Code::LimitExceeded)
        ));
        assert_eq!(parts(u64::MAX), 1 << 44);
        assert!(
            Demand::checked("ExportFile", 4 * PART_BYTES, 100, 100)
                .unwrap()
                .work
                > Demand::checked("ExportFile", PART_BYTES, 100, 100)
                    .unwrap()
                    .work
        );
    }

    #[test]
    fn queued_import_accounts_for_binding_publication() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        put(&root, "item", b"data");
        let digest = h(HashContext::ExportFile, b"data");
        let input = parse(&codec, "item", "ExportFile", 4, digest).unwrap();
        records::RECORD_WORK.set(records::RecordWork::default());
        let (control, _, _) = queue(&fixture, &daemon, 602, &root, &input, CAPS);
        let passes = records::RECORD_WORK.replace(records::RecordWork::default());
        let principal = ALICE.principal;
        let owner = principal_key(principal);
        store(&daemon, |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let file = records::open_record(&jobs.dir, owner, control.id).unwrap();
            let record = file.metadata().unwrap().len();
            let mut raw = Vec::new();
            (&file).read_to_end(&mut raw).unwrap();
            let seal = raw.iter().position(|&byte| byte == b'\n').unwrap() as u64 + 1;
            assert_eq!(record, jobs.entry((owner, control.id)).unwrap().bytes);
            assert_eq!(passes.sizing_calls, 1);
            assert_eq!(passes.sizing, record - seal);
            assert_eq!(
                (passes.encoding, passes.sealing, passes.writing),
                (record, record - seal, record)
            );
            let source_work =
                (input.path.len() + input.kind.len() + 3 * size_of::<u64>() + size_of::<Hash>())
                    as u64;
            let measured_record = passes.sizing + passes.encoding + passes.sealing + passes.writing;
            // The common encoder reserves a full record for each pass.
            let work = measured_record + seal + BINDING_WORK + source_work;
            let memory = record + index::ENTRY_BYTES;
            let blocks = record.div_ceil(4096) + (BINDING_BYTES as u64).div_ceil(4096) + 6;
            let inodes = 4;
            println!(
                "queued import record={record} passes={passes:?} work={work} memory={memory} disk blocks={blocks} inodes={inodes}"
            );
            let mut item = 603;
            for (resource, demand) in [
                ("work", work),
                ("memory", memory),
                ("blocks", blocks),
                ("inodes", inodes),
            ] {
                for available in [demand - 1, demand, demand + 1] {
                    let path = fixture.tree.0.join(format!("import-data-{item}"));
                    fs::create_dir(&path).unwrap();
                    let data = Root::approve_data(path.to_str().unwrap()).unwrap();
                    let mut jobs = Jobs::open(&data).unwrap();
                    jobs.test_allowance = Some(Allowance {
                        work: if resource == "work" {
                            available
                        } else {
                            u64::MAX
                        },
                        memory: if resource == "memory" {
                            available
                        } else {
                            1 << 22
                        },
                    });
                    resources::TEST_DISK.set(Some((
                        if resource == "blocks" {
                            available
                        } else {
                            u64::MAX
                        },
                        if resource == "inodes" {
                            available
                        } else {
                            u64::MAX
                        },
                    )));
                    let binding = fixture.binding(numbered(item));
                    item += 1;
                    let result = jobs.queue_import(binding, principal, &pin, CAPS, &root, &input);
                    resources::TEST_DISK.set(None);
                    jobs.test_allowance = None;
                    if available < demand {
                        assert!(matches!(result, Err(Code::LimitExceeded)), "{resource}");
                        assert!(matches!(
                            jobs.entry((owner, binding.id)),
                            Err(Code::NotFound)
                        ));
                    } else {
                        result.unwrap();
                        assert!(jobs.cancel(principal, binding.id).unwrap());
                    }
                }
            }
        });
    }

    #[test]
    fn queued_import_reopens_with_only_the_bound_source() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        put(&root, "item", b"data");
        put(&root, "copy", b"data");
        let digest = h(HashContext::ExportFile, b"data");
        let input = parse(&codec, "item", "ExportFile", 4, digest).unwrap();
        let (binding, _, source) = queue(&fixture, &daemon, 601, &root, &input, CAPS);
        drop(source);
        drop(daemon);
        let daemon = fixture.reopen();
        let reopened_root = Root::test_approved(&path);
        let handle = fixture.attach(&daemon, ALICE, READ_OPS).1;
        let progress = call(&daemon, ALICE, &handle, "jobs/status", &request(binding.id)).unwrap();
        assert_eq!(text(&progress, "state"), "paused");
        let principal = ALICE.principal;
        store(&daemon, |jobs, node| {
            assert_eq!(
                jobs.stage_import(principal, binding, node, None),
                Err(Code::MissingData)
            );
            for (name, declared) in [("copy", digest), ("item", [1; 32])] {
                let request = parse(&codec, name, "ExportFile", 4, declared).unwrap();
                let mut other = Source::open(&reopened_root, &request).unwrap();
                assert_eq!(
                    jobs.stage_import(principal, binding, node, Some(&mut other)),
                    Err(Code::Unverified)
                );
            }
            assert!(matches!(
                jobs.queue_import(
                    binding,
                    principal,
                    &node.read(Select::Head).unwrap(),
                    CAPS,
                    &reopened_root,
                    &input
                ),
                Err(Code::StaleReference)
            ));
            let path = fixture
                .tree
                .0
                .join("data/local-objects")
                .join(SourceBinding::DIRECTORY)
                .join(SourceBinding::name((principal_key(principal), binding.id)));
            let bytes = fs::read(&path).unwrap();
            let mut altered = bytes.clone();
            altered[BINDING_BODY - 1] ^= 1;
            fs::write(&path, altered).unwrap();
            let mut original = Source::open(&reopened_root, &input).unwrap();
            assert_eq!(
                jobs.stage_import(principal, binding, node, Some(&mut original)),
                Err(Code::Unverified)
            );
            fs::write(&path, bytes).unwrap();
            let mut original = Source::open(&reopened_root, &input).unwrap();
            jobs.stage_import(principal, binding, node, Some(&mut original))
                .unwrap();
            let descriptor = jobs.complete_import(principal, binding, node).unwrap();
            let expected = typed_descriptor(
                fixture.at,
                ObjectRef {
                    id: digest,
                    bytes: 4,
                },
                "ExportFile",
                1,
            )
            .unwrap()
            .0;
            assert_eq!(descriptor.id(), expected.id);
        });
    }

    #[test]
    fn legacy_unbound_import_releases_its_slot_and_id() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        put(&root, "item", b"data");
        let digest = h(HashContext::ExportFile, b"data");
        let input = parse(&codec, "item", "ExportFile", 4, digest).unwrap();
        let (binding, _, source) = queue(&fixture, &daemon, 8103, &root, &input, CAPS);
        drop(source);
        drop(daemon);
        let data = fixture.tree.0.join("data");
        let owner = principal_key(ALICE.principal);
        let bindings = data.join("local-objects").join(SourceBinding::DIRECTORY);
        let name = SourceBinding::name((owner, binding.id));
        fs::remove_file(bindings.join(&name)).unwrap();
        let data = Root::approve_data(data.to_str().unwrap()).unwrap();
        assert_eq!(Jobs::stored_slots(&data, owner).unwrap(), (0, 0));

        let daemon = fixture.reopen();
        let alice = fixture.attach(&daemon, ALICE, READ_OPS).1;
        assert_eq!(
            call(&daemon, ALICE, &alice, "jobs/status", &request(binding.id)),
            Err(Code::NotFound)
        );
        let (reused, _, mut source) = queue(&fixture, &daemon, 8103, &root, &input, CAPS);
        assert_eq!(reused.id, binding.id);
        store(&daemon, |jobs, node| {
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap();
        });
        assert_eq!(Jobs::stored_slots(&data, owner).unwrap(), (0, 1));
    }

    #[test]
    fn import_admission_includes_completion_at_the_same_allowance() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        let raw = vec![1; PART_BYTES as usize];
        let digest = h(HashContext::ExportFile, &raw);
        put(&root, "item", &raw);
        let input = parse(&codec, "item", "ExportFile", raw.len() as u64, digest).unwrap();
        let (binding, _, mut source) = queue(&fixture, &daemon, 8104, &root, &input, CAPS);
        store(&daemon, |jobs, node| {
            jobs.test_allowance = Some(Allowance {
                work: 17 * PART_BYTES,
                memory: PART_BYTES,
            });
            assert_eq!(
                jobs.stage_import(ALICE.principal, binding, node, Some(&mut source)),
                Err(Code::LimitExceeded)
            );
            assert!(matches!(
                jobs.entry((principal_key(ALICE.principal), binding.id))
                    .unwrap()
                    .record
                    .state,
                State::Queued
            ));
            jobs.test_allowance = Some(Allowance {
                work: 19 * PART_BYTES,
                memory: PART_BYTES,
            });
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap();
        });
    }

    #[test]
    fn imported_settings_resolve_in_the_ordinary_owner_scope() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        let digest = api_hasher("Settings").finalize();
        put(&root, "settings", b"");
        let input = parse(&codec, "settings", "Settings", 0, digest).unwrap();
        let (binding, _, mut source) = queue(&fixture, &daemon, 8105, &root, &input, CAPS);
        let request = Reference::declared("Settings", 0, digest).unwrap();
        store(&daemon, |jobs, node| {
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            let pin = node.read(Select::Head).unwrap();
            assert!(matches!(
                jobs.objects
                    .scoped(ALICE.principal, &pin, None)
                    .resolve("Settings", request),
                Err(Code::NotFound)
            ));
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap();
        });
        drop(daemon);
        store(&fixture.reopen(), |jobs, node| {
            let pin = node.read(Select::Head).unwrap();
            let alice = jobs.objects.scoped(ALICE.principal, &pin, None);
            assert!(
                alice
                    .resolve("Settings", request)
                    .unwrap()
                    .read(0, 1)
                    .unwrap()
                    .is_empty()
            );
            let bob = jobs.objects.scoped(BOB.principal, &pin, None);
            assert!(matches!(
                bob.resolve("Settings", request),
                Err(Code::NotFound)
            ));
        });
    }

    #[test]
    fn imported_page_stream_counts_its_frames() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        let mut stream = Vec::new();
        for cursor in [serde_json::json!("next"), serde_json::Value::Null] {
            let page = serde_json::to_vec(&serde_json::json!({
                "items": [{
                    "at": {
                        "network": fixture.at.network, "fork": fixture.at.fork,
                        "height": fixture.at.height.to_string(), "block_id": hex(fixture.at.block_id)
                    },
                    "name": "fixture", "value": "1", "unit": "count"
                }],
                "next_cursor": cursor
            })).unwrap();
            stream.extend_from_slice(&(page.len() as u32).to_le_bytes());
            stream.extend_from_slice(&page);
        }
        let mut hash = api_hasher("Page<Metric>");
        hash.update(&stream);
        let digest = hash.finalize();
        put(&root, "pages", &stream);
        let input = parse(&codec, "pages", "Page<Metric>", stream.len() as u64, digest).unwrap();
        let (binding, _, mut source) = queue(&fixture, &daemon, 8106, &root, &input, CAPS);
        let descriptor = store(&daemon, |jobs, node| {
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap()
        });
        drop(daemon);
        let daemon = fixture.reopen();
        let alice = fixture.attach(&daemon, ALICE, READ_OPS).1;
        let progress = call(&daemon, ALICE, &alice, "jobs/status", &request(binding.id)).unwrap();
        assert_eq!(progress.get("result"), Some(&descriptor.into_value()));
        let raw = read(
            &daemon,
            ALICE,
            &alice,
            descriptor.id(),
            0,
            READ_BYTES as u32,
        )
        .unwrap();
        let artifact = decode_document(&raw, ARTIFACT).unwrap();
        assert_eq!(text(&artifact, "parts"), "2");
        assert_eq!(
            read(&daemon, ALICE, &alice, digest, 0, READ_BYTES as u32),
            Ok(stream)
        );
    }

    #[test]
    fn failed_import_keeps_the_owner_error_in_status_and_list() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("imports");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        put(&root, "item", b"data");
        let input = parse(&codec, "item", "ExportFile", 4, [1; 32]).unwrap();
        let (binding, _, mut source) = queue(&fixture, &daemon, 8107, &root, &input, CAPS);
        store(&daemon, |jobs, node| {
            let error = jobs
                .stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap_err();
            assert_eq!(error, Code::Unverified);
            jobs.fail(ALICE.principal, binding.id, error).unwrap();
        });
        drop(daemon);
        let daemon = fixture.reopen();
        let alice = fixture.attach(&daemon, ALICE, READ_OPS).1;
        let status = call(&daemon, ALICE, &alice, "jobs/status", &request(binding.id)).unwrap();
        assert_eq!(text(&status, "state"), "failed");
        assert_eq!(text(&status, "error"), "unverified");
        let list = call(&daemon, ALICE, &alice, "jobs/list", "{}").unwrap();
        assert_eq!(list.get("items").unwrap().as_array().unwrap(), &[status]);
    }

    #[test]
    fn export_index_import_uses_genesis_manifest_after_reopen() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("import");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        let raw_and_index = store(&daemon, |_, node| {
            let pin = node.read(Select::Height(0)).unwrap();
            let index = crate::local::objects::tests::full_f32_index(
                pin.release(),
                &pin.manifest().unwrap(),
            );
            (index.encode_to_vec(), index.id())
        });
        let (raw, digest) = raw_and_index;
        put(&root, "index.nbe", &raw);
        let input = parse(&codec, "index.nbe", "ExportIndex", raw.len() as u64, digest).unwrap();
        let binding = fixture.binding(numbered(8102));
        let descriptor = store(&daemon, |jobs, node| {
            let (_, mut source) = jobs
                .queue_import(
                    binding,
                    ALICE.principal,
                    &node.read(Select::Height(0)).unwrap(),
                    CAPS,
                    &root,
                    &input,
                )
                .unwrap();
            jobs.stage_import(ALICE.principal, binding, node, Some(&mut source))
                .unwrap();
            jobs.complete_import(ALICE.principal, binding, node)
                .unwrap()
        });
        let check = |daemon: &Daemon| {
            let alice = fixture.attach(daemon, ALICE, READ_OPS).1;
            let bob = fixture.attach(daemon, BOB, READ_OPS).1;
            assert_result(daemon, (&alice, &bob), binding, &input, descriptor, &raw);
        };
        check(&daemon);
        drop(daemon);
        check(&fixture.reopen());
    }

    #[test]
    fn pilot_handles_typed_import() {
        let (fixture, daemon) = Fixture::new();
        let path = fixture.tree.0.join("import");
        fs::create_dir(&path).unwrap();
        let root = Root::test_approved(&path);
        let codec = OperationCodec::new(OPERATION).unwrap();
        schema_and_root(&codec, &root, &fixture, &daemon);
        owner_checks(&codec, &root, &fixture, &daemon);
        let daemon = parts_and_restarts(&codec, &root, &fixture, daemon);
        let alice = fixture.attach(&daemon, ALICE, READ_OPS).1;
        let bob = fixture.attach(&daemon, BOB, READ_OPS).1;
        import_announcement(&codec, &root, &fixture, &daemon, (&alice, &bob));
        slots_and_denials(&codec, &root, &fixture, &daemon);
        stale_completion(&codec, &root, &fixture, &daemon);
        let (budget_fixture, budget_daemon) = Fixture::new();
        resource_boundaries(&codec, &root, &budget_fixture, &budget_daemon);
        retained_slots(&codec, &root, &budget_fixture, &budget_daemon);
    }
}
