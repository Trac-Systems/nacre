#[cfg(unix)]
use std::fs::File;
use std::io::Write;

#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags},
    io::Errno,
};

use super::super::journal::storage::{file_len, open_dir, remove, remove_if_present, visit_names};
use super::{index::ENTRY_BYTES, *};
#[cfg(unix)]
use crate::local::roots::{FILE_FLAGS, FILE_MODE};
#[cfg(windows)]
mod windows;

pub(super) const DIRECTORY: &str = "job-records";
const PREFIX: &str = "job-";
const SUFFIX: &str = ".v2";
const CHECK_LEN: usize = 65;
pub(super) const CHECK_INPUT_BYTES: usize = size_of::<Hash>() + size_of::<u64>();
pub(super) const CHAT_OUTPUT_BYTES: usize = 2 * CHECK_INPUT_BYTES;

#[derive(Debug)]
pub(super) enum LoadError {
    Io(io::Error),
    Record(Code),
}

impl From<io::Error> for LoadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Code> for LoadError {
    fn from(code: Code) -> Self {
        Self::Record(code)
    }
}

impl From<LoadError> for Failure {
    fn from(error: LoadError) -> Self {
        match error {
            LoadError::Io(error) => storage_failure(error),
            LoadError::Record(code) => code.into(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored<'a> {
    principal: Hash,
    job: Record,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    session: Option<&'a str>,
}

pub(super) fn name(principal: Hash, id: Hash) -> String {
    format!("{PREFIX}{}-{}{SUFFIX}", hex(principal), hex(id))
}

fn decode_name(file: &str) -> Option<JobKey> {
    let (principal, job) = file
        .strip_prefix(PREFIX)?
        .strip_suffix(SUFFIX)?
        .split_once('-')?;
    let key = (
        *blake3::Hash::from_hex(principal).ok()?.as_bytes(),
        *blake3::Hash::from_hex(job).ok()?.as_bytes(),
    );
    (name(key.0, key.1) == file).then_some(key)
}

fn clear_stage(dir: &Directory) -> io::Result<()> {
    remove_if_present(dir, STAGED)?;
    #[cfg(windows)]
    super::super::journal::storage::clear_stages(dir)?;
    Ok(())
}

/// Order-independent reopen charge: every indexed entry and the largest
/// record buffer coexist during loading; work reads and seals all files.
#[derive(Clone, Copy, Default)]
pub(super) struct Usage {
    count: u64,
    bytes: u64,
    largest: u64,
}

impl Usage {
    pub(super) fn add(mut self, bytes: u64) -> Result<Self> {
        self.count = self.count.checked_add(1).ok_or(Code::LimitExceeded)?;
        self.bytes = self.bytes.checked_add(bytes).ok_or(Code::LimitExceeded)?;
        self.largest = self.largest.max(bytes);
        Ok(self)
    }

    pub(super) fn grow(mut self, previous: u64, bytes: u64) -> Result<Self> {
        let added = bytes.checked_sub(previous).ok_or(Code::Internal)?;
        self.bytes = self.bytes.checked_add(added).ok_or(Code::LimitExceeded)?;
        self.largest = self.largest.max(bytes);
        Ok(self)
    }

    pub(super) fn record_work(bytes: u64) -> Result<u64> {
        // Read and seal the file, with one unit for the directory visit.
        bytes
            .checked_mul(2)
            .and_then(|work| work.checked_add(1))
            .ok_or(Code::LimitExceeded)
    }

    pub(super) fn resident(self) -> Result<u64> {
        self.count
            .checked_mul(ENTRY_BYTES)
            .ok_or(Code::LimitExceeded)
    }

    pub(super) fn needed(self) -> Result<Allowance> {
        Ok(Allowance {
            work: self
                .bytes
                .checked_mul(2)
                .and_then(|work| work.checked_add(self.count))
                .ok_or(Code::LimitExceeded)?,
            memory: self
                .resident()?
                .checked_add(self.largest)
                .ok_or(Code::LimitExceeded)?,
        })
    }

    pub(super) fn check(self, allowance: Allowance) -> Result<()> {
        let needed = self.needed()?;
        allowance.check(needed.work, needed.memory)
    }
}

pub(super) fn principal_dir(
    dir: &Directory,
    principal: Hash,
    create: bool,
) -> Result<Option<Directory>> {
    open_dir(dir, &hex(principal), create).map_err(storage)
}

fn layout_dir(parent: &Directory, name: &str) -> std::result::Result<Directory, Failure> {
    if let Some(dir) = open_dir(parent, name, false).map_err(storage_failure)? {
        return Ok(dir);
    }
    resources::reserve_disk_checked(parent, &[1])?;
    open_dir(parent, name, true)
        .map_err(storage_failure)?
        .ok_or_else(|| Code::Internal.into())
}

// Move the previous flat layout under the writer lock. The old name can
// identify a principal even if its record is corrupt. Keep such a record
// in that directory so recovery refuses the whole affected scope.
pub(super) fn open_layout(
    data: &Root,
    objects: &Directory,
) -> std::result::Result<Directory, Failure> {
    let dir = layout_dir(objects, DIRECTORY)?;
    clear_stage(objects).map_err(storage_failure)?;
    sync_dir(objects).map_err(storage_failure)?;
    // Check again after moving files. A directory cursor can skip entries
    // when the same directory is modified during iteration.
    #[cfg(unix)]
    while migrate_flat_records(data, objects, &dir)? {}
    #[cfg(windows)]
    windows::migrate_flat_records(data, objects, &dir)?;
    // Covers directory syncs whose results were uncertain on the last open.
    sync_dir(&dir).map_err(storage_failure)?;
    sync_dir(objects).map_err(storage_failure)?;
    Ok(dir)
}

#[cfg(unix)]
fn migrate_flat_records(
    data: &Root,
    objects: &Directory,
    dir: &Directory,
) -> std::result::Result<bool, Failure> {
    let mut ledger = None;
    let entries = Dir::read_from(objects).map_err(|error| storage_failure(error.into()))?;
    for entry in entries {
        let entry = entry.map_err(|error| storage_failure(error.into()))?;
        let Ok(file) = entry.file_name().to_str() else {
            continue;
        };
        if matches!(file, "." | ".." | DIRECTORY) {
            continue;
        }
        #[cfg(test)]
        VISITS.set(VISITS.get() + 1);
        let principal = if let Some(rest) = file.strip_prefix(PREFIX) {
            rest.split_once('-').map(|(principal, _)| principal)
        } else {
            file.strip_prefix("jobs-")
                .and_then(|rest| rest.strip_suffix(".v1"))
        };
        let Some(principal) = principal.and_then(decode_principal) else {
            // Leave entries without an identifiable owner in the shared directory.
            continue;
        };
        // A launch scan must see each record in one location. The usual
        // open with no migration needs no additional descriptor.
        if ledger.is_none() {
            ledger = Some(launch_job::lock_ledger(data)?);
        }
        let target = layout_dir(dir, &hex(principal))?;
        // Persist the directory before moving a record into it.
        sync_dir(dir).map_err(storage_failure)?;
        let destination = match fs::statat(&target, file, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => file.to_owned(),
            Ok(_) => {
                // Preserve every copy. The extra names invalidate the scope.
                let mut copy = 1u64;
                loop {
                    let extra = if copy == 1 {
                        format!("legacy-{file}")
                    } else {
                        format!("legacy-{copy}-{file}")
                    };
                    match fs::statat(&target, extra.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Err(Errno::NOENT) => break extra,
                        Ok(_) => copy = copy.checked_add(1).ok_or(Code::LimitExceeded)?,
                        Err(error) => return Err(storage_failure(error.into())),
                    }
                }
            }
            Err(error) => return Err(storage_failure(error.into())),
        };
        fs::renameat(objects, file, &target, destination.as_str())
            .map_err(|error| storage_failure(error.into()))?;
        sync_dir(&target).map_err(storage_failure)?;
        sync_dir(objects).map_err(storage_failure)?;
    }
    Ok(ledger.is_some())
}

fn decode_principal(name: &str) -> Option<Hash> {
    let hash = blake3::Hash::from_hex(name).ok()?;
    (hash.to_hex().as_str() == name).then_some(*hash.as_bytes())
}

fn visit(
    dir: &Directory,
    principal: Hash,
    mut visit_record: impl FnMut(JobKey, &mut PrivateFile, u64) -> std::result::Result<(), LoadError>,
) -> std::result::Result<(), LoadError> {
    visit_names(dir, |name| {
        let name = name.ok_or(Code::Unverified)?;
        if name == STAGED {
            return Ok(());
        }
        #[cfg(windows)]
        if windows::is_publication_entry(name) || super::super::journal::storage::is_stage(name) {
            return Ok(());
        }
        #[cfg(test)]
        VISITS.set(VISITS.get() + 1);
        let key = decode_name(name)
            .filter(|key| key.0 == principal)
            .ok_or(Code::Unverified)?;
        let mut file = open_file(dir, name)?;
        let len = file_len(&file)?;
        if len <= CHECK_LEN as u64 {
            return Err(Code::Unverified.into());
        }
        visit_record(key, &mut file, len)
    })
}

fn visit_principals(
    dir: &Directory,
    mut visit: impl FnMut(Hash, &Directory) -> std::result::Result<(), LoadError>,
) -> std::result::Result<(), LoadError> {
    visit_names(dir, |name| {
        let name = name.ok_or(Code::Unverified)?;
        if matches!(name, STAGED | MODEL_UPDATE) {
            return Ok(());
        }
        #[cfg(windows)]
        if windows::is_publication_entry(name) || super::super::journal::storage::is_stage(name) {
            return Ok(());
        }
        #[cfg(test)]
        VISITS.set(VISITS.get() + 1);
        let principal = decode_principal(name).ok_or(Code::Unverified)?;
        let scope = open_dir(dir, name, false)?.ok_or(Code::Unverified)?;
        visit(principal, &scope)
    })
}

pub(super) fn usage(dir: &Directory) -> Result<Usage> {
    let mut usage = Usage::default();
    visit_principals(dir, |principal, scope| {
        visit(scope, principal, |_, _, len| {
            usage = usage.add(len)?;
            Ok(())
        })
    })
    .map_err(|error| Failure::from(error).request_code())?;
    Ok(usage)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CheckInput {
    pub(crate) payload: Reference,
    pub(crate) proposed_tips: u128,
}

pub(super) fn check_input_bytes(has_tips: bool, has_build: bool) -> u64 {
    (CHECK_INPUT_BYTES
        + usize::from(has_tips) * size_of::<u128>()
        + usize::from(has_build) * size_of::<Hash>()) as u64
}

pub(super) fn check_trailer((input, build): (CheckInput, Option<CheckBuild>)) -> Vec<u8> {
    let mut trailer =
        Vec::with_capacity(check_input_bytes(input.proposed_tips != 0, build.is_some()) as usize);
    trailer.extend_from_slice(&input.payload.id());
    trailer.extend_from_slice(&input.payload.bytes().to_le_bytes());
    if input.proposed_tips != 0 {
        trailer.extend_from_slice(&input.proposed_tips.to_le_bytes());
    }
    if let Some(build) = build {
        trailer.extend_from_slice(&build.job);
    }
    trailer
}

fn decode_check_input(
    trailer: &[u8],
    review: Option<Hash>,
) -> Result<(CheckInput, Option<CheckBuild>)> {
    let (trailer, build) = if let Some(review) = review {
        let (trailer, raw) = trailer.split_at(
            trailer
                .len()
                .checked_sub(size_of::<Hash>())
                .ok_or(Code::Unverified)?,
        );
        let build = CheckBuild {
            job: raw.try_into().map_err(|_| Code::Unverified)?,
            review,
        };
        (trailer, Some(build))
    } else {
        (trailer, None)
    };
    let (payload, tips) = trailer
        .split_at_checked(CHECK_INPUT_BYTES)
        .ok_or(Code::Unverified)?;
    let (digest, bytes) = payload
        .split_at_checked(size_of::<Hash>())
        .ok_or(Code::Unverified)?;
    let digest = digest.try_into().map_err(|_| Code::Unverified)?;
    let bytes = u64::from_le_bytes(bytes.try_into().map_err(|_| Code::Unverified)?);
    if bytes == 0 {
        return Err(Code::Unverified);
    }
    let payload =
        Reference::declared("EditPayload", bytes, digest).map_err(|_| Code::Unverified)?;
    let proposed_tips = if tips.is_empty() {
        0
    } else {
        let tips = u128::from_le_bytes(tips.try_into().map_err(|_| Code::Unverified)?);
        if tips == 0 {
            return Err(Code::Unverified);
        }
        tips
    };
    Ok((
        CheckInput {
            payload,
            proposed_tips,
        },
        build,
    ))
}

pub(super) fn chat_trailer(chat: ChatObjects) -> [u8; CHAT_OUTPUT_BYTES] {
    let mut raw = [0; CHAT_OUTPUT_BYTES];
    for ((_, object), slot) in chat
        .objects()
        .into_iter()
        .zip(raw.as_chunks_mut::<CHECK_INPUT_BYTES>().0)
    {
        let (digest, bytes) = slot.split_at_mut(size_of::<Hash>());
        digest.copy_from_slice(&object.id);
        bytes.copy_from_slice(&object.bytes.to_le_bytes());
    }
    raw
}

fn decode_chat_output(raw: &[u8]) -> Result<ChatObjects> {
    let (prompt, generation) = raw
        .split_at_checked(CHECK_INPUT_BYTES)
        .ok_or(Code::Unverified)?;
    let object = |raw: &[u8]| -> Result<ObjectRef> {
        let (id, bytes) = raw
            .split_at_checked(size_of::<Hash>())
            .ok_or(Code::Unverified)?;
        let bytes = u64::from_le_bytes(bytes.try_into().map_err(|_| Code::Unverified)?);
        if bytes == 0 || bytes > 4 * nacre_scorer::T as u64 {
            return Err(Code::Unverified);
        }
        Ok(ObjectRef {
            id: id.try_into().map_err(|_| Code::Unverified)?,
            bytes,
        })
    };
    Ok(ChatObjects {
        prompt: object(prompt)?,
        generation: object(generation)?,
    })
}

pub(super) fn read_chat_output(
    dir: &Directory,
    key: JobKey,
    len: u64,
    allowance: &mut Allowance,
) -> Result<ChatObjects> {
    allowance.charge(Usage::record_work(len)?, len)?;
    let mut file = open_record(dir, key.0, key.1)?;
    let bytes = read_bytes(&mut file, len)?;
    let (stored, trailer) = decode(key, &bytes)?;
    if !stored.job.chat {
        return Err(Code::Unverified);
    }
    decode_chat_output(trailer)
}

fn read_bytes(file: &mut PrivateFile, len: u64) -> Result<Vec<u8>> {
    let size = usize::try_from(len).map_err(|_| Code::LimitExceeded)?;
    let mut bytes = buffer(size)?;
    file.read_exact(&mut bytes).map_err(object_read)?;
    if file.read(&mut [0]).map_err(storage)? != 0 {
        return Err(Code::Unverified);
    }
    Ok(bytes)
}

fn decode(key: JobKey, bytes: &[u8]) -> Result<(Stored<'_>, &[u8])> {
    let (header, raw) = bytes.split_at_checked(CHECK_LEN).ok_or(Code::Unverified)?;
    if header[64] != b'\n' || header[..64] != checksum(raw).to_hex().as_bytes()[..] {
        return Err(Code::Unverified);
    }
    // The seal covers the JSON, its reserved whitespace and the optional
    // binary trailer. The state determines whether the trailer is present.
    let mut json = serde_json::Deserializer::from_slice(raw).into_iter::<Stored<'_>>();
    let stored = json
        .next()
        .ok_or(Code::Unverified)?
        .map_err(|_| Code::Unverified)?;
    let len = usize::try_from(stored.job.trailer_len()?).map_err(|_| Code::Unverified)?;
    let padding_end = raw.len().checked_sub(len).ok_or(Code::Unverified)?;
    if !raw
        .get(json.byte_offset()..padding_end)
        .is_some_and(|padding| {
            padding
                .iter()
                .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        })
        || (stored.principal, stored.job.id) != key
    {
        return Err(Code::Unverified);
    }
    stored.job.check()?;
    Ok((stored, &raw[padding_end..]))
}

/// Recover a single sealed input without growing the resident index or
/// scanning other jobs. The object and point stay bound to the same record.
pub(super) fn read_check_input(
    dir: &Directory,
    key: JobKey,
    len: u64,
    allowance: &mut Allowance,
) -> Result<(CheckInput, Option<CheckBuild>)> {
    allowance.charge(Usage::record_work(len)?, len)?;
    let mut file = open_record(dir, key.0, key.1)?;
    let bytes = read_bytes(&mut file, len)?;
    let (stored, trailer) = decode(key, &bytes)?;
    if !stored.job.state.scheduled_check() {
        return Err(Code::Unverified);
    }
    decode_check_input(trailer, stored.job.check_review())
}

pub(super) fn load(
    dir: &Directory,
    objects: &Directory,
    principal: Option<Hash>,
    session: &str,
    allowance: &mut Allowance,
) -> Result<Index> {
    load_checked(dir, objects, principal, session, allowance)
        .map_err(|error| Failure::from(error).request_code())
}

pub(super) fn load_checked(
    dir: &Directory,
    objects: &Directory,
    principal: Option<Hash>,
    session: &str,
    allowance: &mut Allowance,
) -> std::result::Result<Index, LoadError> {
    let initial = *allowance;
    let mut index = Index::default();
    let mut load_scope = |principal, scope: &Directory| {
        clear_stage(scope)?;
        // Reconcile a previous publication before exposing any slots.
        #[cfg(unix)]
        sync_dir(scope)?;
        #[cfg(windows)]
        windows::recover(scope, principal, allowance)?;
        let mut unbound = Vec::new();
        visit(scope, principal, |key, file, len| {
            allowance.charge(Usage::record_work(len)?, len)?;
            let bytes = read_record(file, len)?;
            let (stored, trailer) = decode_record(&bytes, key)?;
            if stored.job.state.scheduled_check() {
                decode_check_input(trailer, stored.job.check_review())?;
            }
            if stored.job.chat {
                decode_chat_output(trailer)?;
            }
            if import::unbound_reservation(objects, key, stored.job, allowance)? {
                #[cfg(windows)]
                if windows::has_redo(scope, key.1)? {
                    return Err(Code::Unverified.into());
                }
                let bytes = size_of::<JobKey>() as u64;
                allowance.charge(bytes, bytes)?;
                unbound
                    .try_reserve_exact(1)
                    .map_err(|_| Code::LimitExceeded)?;
                allowance.memory -= bytes;
                unbound.push(key);
                return Ok(());
            }
            index.check_retained(key).map_err(|_| Code::Unverified)?;
            let usage = index.usage_after(key, len)?;
            allowance.check(0, len.checked_add(ENTRY_BYTES).ok_or(Code::LimitExceeded)?)?;
            if stored.job.state.active() {
                index.check_active(key.0).map_err(|_| Code::Unverified)?;
            }
            let running = stored.job.state.active() && stored.session == Some(session);
            allowance.memory -= ENTRY_BYTES;
            index.reserve(key.0, stored.job)?;
            index.apply(key, stored.job, running, len, usage);
            Ok(())
        })?;
        // Delete legacy interrupted reservations after the directory walk.
        // Counted records use distinct names and remain stable across retries.
        if !unbound.is_empty() {
            for (owner, id) in &unbound {
                remove(scope, &name(*owner, *id))?;
            }
            sync_dir(scope)?;
            allowance.memory += (size_of::<JobKey>() * unbound.len()) as u64;
        }
        Ok(())
    };
    if let Some(principal) = principal {
        if let Some(scope) = open_dir(dir, &hex(principal), false)? {
            load_scope(principal, &scope)?;
        }
    } else {
        visit_principals(dir, load_scope)?;
    }
    index.usage().check(initial)?;
    Ok(index)
}

fn read_record(file: &mut PrivateFile, len: u64) -> std::result::Result<Vec<u8>, LoadError> {
    let size = usize::try_from(len).map_err(|_| Code::LimitExceeded)?;
    let mut bytes = buffer(size)?;
    file.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Code::Unverified.into()
        } else {
            LoadError::Io(error)
        }
    })?;
    if file.read(&mut [0])? != 0 {
        return Err(Code::Unverified.into());
    }
    Ok(bytes)
}

fn decode_record(bytes: &[u8], key: JobKey) -> std::result::Result<(Stored<'_>, &[u8]), LoadError> {
    Ok(decode(key, bytes)?)
}

/// Count the owner's records without opening a second object writer. The
/// launch ledger lock covers creation, replacement and flat-layout migration.
pub(super) fn stored_slots(
    objects: &Directory,
    principal: Hash,
    allowance: &mut Allowance,
) -> std::result::Result<(usize, usize), LoadError> {
    let (mut active, mut retained) = (0, 0);
    let mut count =
        |key, file: &mut PrivateFile, len: u64, allowance: &mut Allowance, _dir: &Directory| {
            allowance.charge(Usage::record_work(len)?, len)?;
            let bytes = read_record(file, len)?;
            let (stored, _) = decode_record(&bytes, key)?;
            if import::unbound_reservation(objects, key, stored.job, allowance)? {
                #[cfg(windows)]
                if windows::has_redo(_dir, key.1)? {
                    return Err(Code::Unverified.into());
                }
                return Ok(());
            }
            active += usize::from(stored.job.state.active());
            retained += 1;
            Ok::<(), LoadError>(())
        };
    if let Some(dir) = open_dir(objects, DIRECTORY, false)?
        && let Some(scope) = open_dir(&dir, &hex(principal), false)?
    {
        // Make a visible replacement durable before granting its freed slot.
        #[cfg(unix)]
        sync_dir(&scope)?;
        #[cfg(windows)]
        windows::recover(&scope, principal, allowance)?;
        visit(&scope, principal, |key, file, len| {
            count(key, file, len, allowance, &scope)
        })?;
    }

    // A prior release or an interrupted migration may have flat records.
    let flat_prefix = format!("{PREFIX}{}-", hex(principal));
    let old_name = format!("jobs-{}.v1", hex(principal));
    sync_dir(objects)?;
    #[cfg(unix)]
    for entry in Dir::read_from(objects).map_err(io::Error::from)? {
        allowance.charge(1, 0)?;
        let entry = entry.map_err(io::Error::from)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name == old_name {
            return Err(Code::Unverified.into());
        }
        if name.starts_with(&flat_prefix) {
            let key = decode_name(name).ok_or(Code::Unverified)?;
            let mut file = open_file(objects, name)?;
            let len = file.metadata()?.len();
            if len <= CHECK_LEN as u64 {
                return Err(Code::Unverified.into());
            }
            count(key, &mut file, len, allowance, objects)?;
        }
    }
    #[cfg(windows)]
    visit_names(objects, |name| -> std::result::Result<(), LoadError> {
        allowance.charge(1, 0)?;
        let Some(name) = name else { return Ok(()) };
        if name == old_name {
            return Err(Code::Unverified.into());
        }
        if name.starts_with(&flat_prefix) {
            let key = decode_name(name).ok_or(Code::Unverified)?;
            let mut file = open_file(objects, name)?;
            let len = file_len(&file)?;
            if len <= CHECK_LEN as u64 {
                return Err(Code::Unverified.into());
            }
            count(key, &mut file, len, allowance, objects)?;
        }
        Ok(())
    })?;
    Ok((active, retained))
}

pub(super) fn open_record(dir: &Directory, principal: Hash, id: Hash) -> Result<PrivateFile> {
    let dir = principal_dir(dir, principal, false)?.ok_or(Code::Unverified)?;
    open_file(&dir, &name(principal, id)).map_err(|error| Failure::from(error).request_code())
}

#[cfg(unix)]
fn open_file(dir: &Directory, name: &str) -> std::result::Result<PrivateFile, LoadError> {
    let fd = fs::openat(dir, name, FILE_FLAGS | OFlags::RDONLY, Mode::empty())
        .map_err(io::Error::from)?;
    let stat = fs::fstat(&fd).map_err(io::Error::from)?;
    if stat.st_nlink != 1
        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(stat.st_mode) != FILE_MODE
        || stat.st_uid != nix::unistd::Uid::effective().as_raw()
    {
        return Err(Code::PermissionDenied.into());
    }
    Ok(fd.into())
}

#[cfg(windows)]
fn open_file(dir: &Directory, name: &str) -> std::result::Result<PrivateFile, LoadError> {
    use nacre_host::windows::files::ReaderShare;
    PrivateFile::open(dir, name, ReaderShare::Replaceable).map_err(LoadError::Io)
}

pub(super) fn size(principal: Hash, job: Record, session: Option<&str>) -> Result<u64> {
    let mut remaining = u64::MAX;
    size_with_work(principal, job, session, &mut remaining)
}

pub(super) fn size_with_work(
    principal: Hash,
    job: Record,
    session: Option<&str>,
    remaining: &mut u64,
) -> Result<u64> {
    struct Counter<'a>(&'a mut u64);
    impl Write for Counter<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            *self.0 = self
                .0
                .checked_sub(bytes.len() as u64)
                .ok_or_else(|| io::Error::other("job record sizing allowance"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let before = *remaining;
    // Use the cancelled state's width for a record with the same fields.
    // The sealed whitespace reserves room for cancellation and keeps an
    // equal-progress Complete record the same length as Prepared.
    // CheckPrepared has a longer tag than Cancelled for the same output.
    let sized = if matches!(
        job.state,
        State::Cancelled(_) | State::FailedWithCode(_) | State::CheckPrepared(_)
    ) {
        job
    } else {
        job.cancelled()
    };
    let result = serde_json::to_writer(
        Counter(remaining),
        &Stored {
            principal,
            job: sized,
            session,
        },
    );
    let sized_bytes = before - *remaining;
    #[cfg(test)]
    record_work(|work| {
        work.sizing_calls += 1;
        work.sizing += sized_bytes;
    });
    result.map_err(|error| {
        if error.is_io() {
            Code::LimitExceeded
        } else {
            Code::Internal
        }
    })?;
    let trailer = job.trailer_len()?;
    sized_bytes
        .checked_add(CHECK_LEN as u64)
        .and_then(|metadata| metadata.checked_add(trailer))
        .ok_or(Code::LimitExceeded)
}

pub(super) fn publication_work(bytes: u64) -> Result<u64> {
    #[cfg(unix)]
    let passes = 3;
    #[cfg(windows)]
    // Include record encoding and sealing, the host writes and readback, and
    // inspection of the previous (no larger) record at the same name.
    let passes = 12;
    bytes.checked_mul(passes).ok_or(Code::LimitExceeded)
}

#[cfg(test)]
pub(super) fn encode(
    principal: Hash,
    job: Record,
    size: u64,
    session: Option<&str>,
    allowance: &mut Allowance,
) -> Result<Vec<u8>> {
    encode_indexed(principal, job, size, session, allowance, &[])
}

pub(super) fn encode_indexed(
    principal: Hash,
    job: Record,
    size: u64,
    session: Option<&str>,
    allowance: &mut Allowance,
    trailer: &[u8],
) -> Result<Vec<u8>> {
    if trailer.len() as u64 != job.trailer_len()? {
        return Err(Code::Internal);
    }
    allowance.charge(publication_work(size)?, size)?;
    let mut bytes = buffer(usize::try_from(size).map_err(|_| Code::LimitExceeded)?)?;
    let trailer_start = bytes
        .len()
        .checked_sub(trailer.len())
        .ok_or(Code::Internal)?;
    let (metadata, destination) = bytes.split_at_mut(trailer_start);
    destination.copy_from_slice(trailer);
    let mut remaining = metadata.get_mut(CHECK_LEN..).ok_or(Code::Internal)?;
    serde_json::to_writer(
        &mut remaining,
        &Stored {
            principal,
            job,
            session,
        },
    )
    .map_err(|_| Code::Internal)?;
    remaining.fill(b' ');
    let seal = checksum(&bytes[CHECK_LEN..]).to_hex();
    bytes[..64].copy_from_slice(seal.as_bytes());
    bytes[64] = b'\n';
    #[cfg(test)]
    record_work(|work| {
        work.encoding += bytes.len() as u64;
        work.sealing += bytes[CHECK_LEN..].len() as u64;
    });
    Ok(bytes)
}

fn checksum(bytes: &[u8]) -> blake3::Hash {
    blake3::Hash::from_bytes(blake3::derive_key("nacre/local/job-record/v2", bytes))
}

pub(super) struct PublicationError {
    pub(super) source: io::Error,
    pub(super) uncertain: bool,
}

const MODEL_UPDATE: &str = "model-update";
pub(super) const MODEL_UPDATE_BYTES: u64 = 96;

pub(super) fn pending_model_update(dir: &Directory) -> Result<Option<JobKey>> {
    let mut file = match open_file(dir, MODEL_UPDATE) {
        Ok(file) => file,
        Err(LoadError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::from(error).request_code()),
    };
    let mut raw = [0; MODEL_UPDATE_BYTES as usize];
    file.read_exact(&mut raw).map_err(object_read)?;
    if file.read(&mut [0]).map_err(storage)? != 0 || checksum(&raw[..64]).as_bytes() != &raw[64..] {
        return Err(Code::Unverified);
    }
    Ok(Some((
        raw[..32].try_into().expect("principal key width"),
        raw[32..64].try_into().expect("job ID width"),
    )))
}

#[cfg(unix)]
pub(super) fn record_model_update(dir: &Directory, (principal, id): JobKey) -> Result<()> {
    clear_stage(dir).map_err(storage)?;
    let mut raw = [0; MODEL_UPDATE_BYTES as usize];
    raw[..32].copy_from_slice(&principal);
    raw[32..64].copy_from_slice(&id);
    let digest = checksum(&raw[..64]);
    raw[64..].copy_from_slice(digest.as_bytes());
    publish_named(dir, MODEL_UPDATE, &raw, false).map_err(|error| storage(error.source))
}

/// The marker is absent here: a pending update is settled before another
/// can finish. A stage published under a new name either appears whole or
/// leaves no marker.
#[cfg(windows)]
pub(super) fn record_model_update(dir: &Directory, (principal, id): JobKey) -> Result<()> {
    use nacre_host::windows::{commit::Stage, files::Name};

    let mut raw = [0; MODEL_UPDATE_BYTES as usize];
    raw[..32].copy_from_slice(&principal);
    raw[32..64].copy_from_slice(&id);
    let digest = checksum(&raw[..64]);
    raw[64..].copy_from_slice(digest.as_bytes());
    let mut stage = Stage::create(dir).map_err(storage)?;
    stage.write_at(0, &raw).map_err(storage)?;
    stage
        .publish_new(
            dir,
            &Name::text(MODEL_UPDATE).map_err(storage)?,
            &mut |_| Ok(()),
        )
        .map(drop)
        .map_err(|error| storage(error.into()))
}

pub(super) fn clear_model_update(dir: &Directory) -> Result<()> {
    remove(dir, MODEL_UPDATE).map_err(storage)?;
    sync_dir(dir).map_err(storage)
}

#[cfg(unix)]
pub(super) fn publish(
    dir: &Directory,
    principal: Hash,
    id: Hash,
    bytes: &[u8],
    fail_after_rename: bool,
) -> std::result::Result<(), PublicationError> {
    publish_named(dir, &name(principal, id), bytes, fail_after_rename)
}

#[cfg(unix)]
fn publish_named(
    dir: &Directory,
    name: &str,
    bytes: &[u8],
    fail_after_rename: bool,
) -> std::result::Result<(), PublicationError> {
    let mut created = false;
    let mut rename_attempted = false;
    let result = (|| -> io::Result<()> {
        let mut file = File::from(fs::openat(
            dir,
            STAGED,
            FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            FILE_MODE,
        )?);
        created = true;
        fs::fchmod(&file, FILE_MODE)?;
        file.write_all(bytes)?;
        #[cfg(test)]
        record_work(|work| work.writing += bytes.len() as u64);
        file.sync_all()?;
        rename_attempted = true;
        fs::renameat(dir, STAGED, dir, name)?;
        #[cfg(test)]
        PUBLICATIONS.set(PUBLICATIONS.get() + 1);
        if fail_after_rename {
            return Err(io::Error::other("job record directory sync"));
        }
        sync_dir(dir)
    })();
    result.map_err(|source| {
        if created && !rename_attempted {
            // Preserve the publication failure even when stage cleanup also fails.
            let _ = clear_stage(dir);
        }
        PublicationError {
            source,
            uncertain: rename_attempted,
        }
    })
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RecordWork {
    pub sizing_calls: u64,
    pub sizing: u64,
    pub encoding: u64,
    pub sealing: u64,
    pub writing: u64,
}

#[cfg(test)]
fn record_work(update: impl FnOnce(&mut RecordWork)) {
    let mut work = RECORD_WORK.get();
    update(&mut work);
    RECORD_WORK.set(work);
}

#[cfg(test)]
thread_local! {
    pub(super) static VISITS: Cell<usize> = const { Cell::new(0) };
    pub(super) static PUBLICATIONS: Cell<usize> = const { Cell::new(0) };
    pub(super) static RECORD_WORK: Cell<RecordWork> = Cell::new(RecordWork::default());
}

#[cfg(windows)]
pub(super) use windows::publish;
