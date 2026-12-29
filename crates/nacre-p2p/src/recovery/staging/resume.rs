//! Private recovery records. A committed range is a durable data write
//! followed by a durable record. Opening the record always rechecks its bytes
//! against an independently supplied detached range commitment.

use std::collections::BTreeSet;
#[cfg(windows)]
use std::fs;
#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

#[cfg(unix)]
use aws_lc_rs::digest::digest;
#[cfg(windows)]
use aws_lc_rs::digest::{SHA256, digest};
use nacre_codec::Encode;

#[cfg(windows)]
use super::windows::{private_directory, read_record, regular, remove_regular, sync_directory};
use super::*;
use crate::{Inv, gossip::possible_length, transfer::PART_BYTES};

const PREFIX: &str = ".nacre-resume-";
const HEADER_TAG: &[u8; 8] = b"NACRRS01";
/// A founding domain's staged parts are checked under `nacre-data/8`. A
/// separate tag keeps them apart from any earlier staging of the same route.
const FOUNDING_TAG: &[u8; 8] = b"NACRRS08";
const HEADER_BYTES: usize = 226;
const RANGE_BYTES: usize = 52;
const PART: u64 = PART_BYTES as u64;
const SCOPE: &str = "scope";
const DATA: &str = "data";

#[derive(Clone, Copy, Debug)]
pub(super) enum SyncPoint {
    CreateDirectory,
    CreateData,
    WriteScope,
    CommitScope,
    WriteData,
    WriteRange,
    CommitRange,
    RepairDirectory,
    TrimData,
    InstallFile,
    InstallDirectory,
    InvalidateScope,
    EraseCopy,
    RemoveDirectory,
}

pub(super) fn durable(_point: SyncPoint, sync: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    #[cfg(test)]
    crash_tests::cut(_point, false);
    sync()?;
    #[cfg(test)]
    crash_tests::cut(_point, true);
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub record_bytes: u64,
    pub ranges: u64,
    pub outstanding: u64,
    pub pending: u64,
}

#[derive(Clone, Copy, Default)]
struct Usage {
    data: u64,
    records: u64,
    ranges: u64,
}

impl Usage {
    fn disk(self) -> io::Result<u64> {
        add(self.data, self.records)
    }
}

#[derive(Default)]
struct Entry {
    usage: Usage,
    active: bool,
}

#[derive(Default)]
pub(super) struct RecoveryQuota {
    limits: Option<Limits>,
    entries: BTreeMap<PathBuf, Entry>,
    records: u64,
    ranges: u64,
    outstanding: u64,
    pending: u64,
    last_request: u64,
}

impl RecoveryQuota {
    pub(super) fn inventory(dir: &Path, limits: Option<Limits>) -> io::Result<(Self, u64)> {
        let mut book = Self {
            limits,
            ..Self::default()
        };
        let mut reserved = 0;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !object_name(entry.file_name().as_encoded_bytes()) || !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let usage = inventory(&path)?;
            reserved = add(reserved, usage.disk()?)?;
            book.records = add(book.records, usage.records)?;
            book.ranges = add(book.ranges, usage.ranges)?;
            if usage.disk()? != 0 || usage.ranges != 0 {
                book.entries.insert(
                    path,
                    Entry {
                        usage,
                        active: false,
                    },
                );
            }
        }
        Ok((book, reserved))
    }

    fn limits(&self) -> io::Result<Limits> {
        self.limits.ok_or_else(recovery_unavailable)
    }
}

pub(super) struct Session {
    quota: Arc<StagingQuota>,
    path: PathBuf,
    generation: u64,
    requests: BTreeMap<u64, Get>,
    records: BTreeSet<u64>,
}

impl Session {
    pub(super) fn claim(quota: &Arc<StagingQuota>, kind: u8, id: Hash) -> io::Result<Self> {
        let path = quota
            .dir
            .join(format!("{PREFIX}{kind:02x}-{}", hex::encode(id)));
        let mut state = quota.state();
        state.resume.limits()?;
        let entry = state.resume.entries.entry(path.clone()).or_default();
        if entry.active {
            return Err(pending("recovery copy in use"));
        }
        entry.active = true;
        Ok(Self {
            quota: Arc::clone(quota),
            path,
            generation: 0,
            requests: BTreeMap::new(),
            records: BTreeSet::new(),
        })
    }

    fn update_usage(
        &self,
        enforce: bool,
        change: impl FnOnce(Usage) -> io::Result<Usage>,
    ) -> io::Result<()> {
        let mut state = self.quota.state();
        #[cfg(unix)]
        let _ = state.retry_cleanup();
        let previous = state.resume.entries[&self.path].usage;
        let next = change(previous)?;
        let disk = add(state.reserved - previous.disk()?, next.disk()?)?;
        let records = add(state.resume.records - previous.records, next.records)?;
        let ranges = add(state.resume.ranges - previous.ranges, next.ranges)?;
        if enforce {
            let limits = state.resume.limits()?;
            if disk > self.quota.limit {
                return Err(pending("staging disk quota"));
            }
            if records > limits.record_bytes {
                return Err(pending("recovery record bytes"));
            }
            if ranges > limits.ranges {
                return Err(pending("recovery range count"));
            }
        }
        state.reserved = disk;
        state.resume.records = records;
        state.resume.ranges = ranges;
        state
            .resume
            .entries
            .get_mut(&self.path)
            .expect("claimed")
            .usage = next;
        Ok(())
    }

    fn refresh(&self, minimum: u64, enforce: bool) -> io::Result<()> {
        let mut usage = inventory(&self.path)?;
        usage.data = usage.data.max(minimum);
        self.update_usage(enforce, |_| Ok(usage))
    }

    pub(super) fn reserve_data(&self, length: u64) -> io::Result<()> {
        i64::try_from(length).map_err(|_| bad("recovery file offset"))?;
        self.update_usage(true, |mut usage| {
            usage.data = usage.data.max(length);
            Ok(usage)
        })
    }

    fn reserve_record(&mut self, offset: u64, total: u64) -> io::Result<()> {
        if self.records.contains(&offset) {
            return self.reserve_data(total);
        }
        i64::try_from(total).map_err(|_| bad("recovery file offset"))?;
        self.update_usage(true, |mut usage| {
            usage.data = usage.data.max(total);
            usage.records = add(usage.records, RANGE_BYTES as u64)?;
            usage.ranges = add(usage.ranges, 1)?;
            Ok(usage)
        })?;
        self.records.insert(offset);
        Ok(())
    }

    fn release_record(&mut self, offset: u64) -> io::Result<()> {
        let path = self.range_path(offset);
        remove_regular(&path)?;
        sync_directory(&self.path)?;
        self.update_usage(false, |mut usage| {
            usage.records -= RANGE_BYTES as u64;
            usage.ranges -= 1;
            Ok(usage)
        })?;
        self.records.remove(&offset);
        Ok(())
    }

    fn range_path(&self, offset: u64) -> PathBuf {
        self.path.join(format!("{:016x}.part", offset / PART))
    }

    fn create(&self, scope: &[u8], length: Option<u64>) -> io::Result<RecoveryFile> {
        let length = length.unwrap_or_default();
        i64::try_from(length).map_err(|_| bad("recovery file offset"))?;
        self.update_usage(true, |_| {
            Ok(Usage {
                data: length,
                records: HEADER_BYTES as u64,
                ranges: 0,
            })
        })?;
        #[cfg(unix)]
        DirBuilder::new().mode(0o700).create(&self.path)?;
        #[cfg(windows)]
        self.quota.windows.create_recovery_directory(&self.path)?;
        durable(SyncPoint::CreateDirectory, || {
            sync_directory(&self.quota.dir)
        })?;
        #[cfg(unix)]
        let data = OpenOptions::new()
            .mode(0o600)
            .read(true)
            .write(true)
            .create_new(true)
            .open(self.path.join(DATA))?;
        #[cfg(unix)]
        durable(SyncPoint::CreateData, || data.sync_all())?;
        #[cfg(windows)]
        let data = self
            .quota
            .windows
            .create_recovery_file(&self.path.join(DATA))?;
        #[cfg(windows)]
        durable(SyncPoint::CreateData, || data.flush())?;

        let mut header = Vec::with_capacity(HEADER_BYTES);
        header.extend_from_slice(scope);
        header.extend_from_slice(&length.to_le_bytes());
        let check = sha256(&header);
        header.extend_from_slice(&check);
        debug_assert_eq!(header.len(), HEADER_BYTES);
        self.write_record(&self.path.join(SCOPE), &header, SyncPoint::WriteScope)?;
        durable(SyncPoint::CommitScope, || sync_directory(&self.path))?;
        Ok(data)
    }

    fn write_record(&self, path: &Path, bytes: &[u8], point: SyncPoint) -> io::Result<()> {
        #[cfg(unix)]
        return write_record(path, bytes, point);
        #[cfg(windows)]
        self.quota.windows.write_recovery_record(path, bytes, point)
    }

    pub(super) fn erase(&self) -> io::Result<()> {
        let result = self.erase_files();
        let measured = self.refresh(0, false);
        result.and(measured)
    }

    fn erase_files(&self) -> io::Result<()> {
        if !private_directory(&self.path)? {
            return Ok(());
        }
        // Invalidate the scope before removing any pieces. A restart can
        // finish an interrupted erase without treating any pieces as current.
        remove_regular(&self.path.join(SCOPE))?;
        durable(SyncPoint::InvalidateScope, || sync_directory(&self.path))?;
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == DATA || range_index(name.as_encoded_bytes()).is_some() {
                remove_regular(&entry.path())?;
            }
        }
        durable(SyncPoint::EraseCopy, || sync_directory(&self.path))?;
        #[cfg(unix)]
        fs::remove_dir(&self.path)?;
        #[cfg(windows)]
        self.quota.windows.remove_recovery_directory(&self.path)?;
        durable(SyncPoint::RemoveDirectory, || {
            sync_directory(&self.quota.dir)
        })
    }

    pub(super) fn request(&mut self, generation: u64, mut get: Get) -> io::Result<Get> {
        self.check_generation(generation)?;
        let mut state = self.quota.state();
        let book = &mut state.resume;
        let limits = book.limits()?;
        let outstanding = add(book.outstanding, 1)?;
        let bytes = add(book.pending, u64::from(get.length))?;
        if outstanding > limits.outstanding {
            return Err(pending("recovery outstanding requests"));
        }
        if bytes > limits.pending {
            return Err(pending("recovery pending bytes"));
        }
        get.request = book
            .last_request
            .checked_add(1)
            .ok_or_else(|| pending("recovery request numbers exhausted"))?;
        book.last_request = get.request;
        book.outstanding = outstanding;
        book.pending = bytes;
        self.requests.insert(get.request, get);
        Ok(get)
    }

    fn check_generation(&self, generation: u64) -> io::Result<()> {
        if generation != self.generation {
            return Err(bad("stale recovery generation"));
        }
        Ok(())
    }

    fn check_request(&self, generation: u64, get: Get) -> io::Result<()> {
        self.check_generation(generation)?;
        if self.requests.get(&get.request) != Some(&get) {
            return Err(bad("stale recovery callback"));
        }
        Ok(())
    }

    pub(super) fn cancel(&mut self, generation: u64, get: Get) -> io::Result<()> {
        self.check_request(generation, get)?;
        self.requests.remove(&get.request);
        let mut state = self.quota.state();
        state.resume.outstanding -= 1;
        state.resume.pending -= u64::from(get.length);
        Ok(())
    }

    fn retire(&mut self) {
        let mut state = self.quota.state();
        state.resume.outstanding -= self.requests.len() as u64;
        for get in std::mem::take(&mut self.requests).into_values() {
            state.resume.pending -= u64::from(get.length);
        }
    }

    pub(super) fn reconnect(&mut self, generation: u64) -> io::Result<()> {
        if generation <= self.generation {
            return Err(bad("stale recovery generation"));
        }
        self.retire();
        self.generation = generation;
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.retire();
        // Keep the actual retained file lengths charged even when the owner
        // parks this session. If measurement fails, keep the previous charge.
        let _ = self.refresh(0, false);
        let mut state = self.quota.state();
        let entry = state.resume.entries.get_mut(&self.path).expect("claimed");
        entry.active = false;
        if entry.usage.data == 0 && entry.usage.records == 0 && entry.usage.ranges == 0 {
            state.resume.entries.remove(&self.path);
        }
    }
}

#[cfg(unix)]
type RecoveryFile = File;
#[cfg(windows)]
type RecoveryFile = Scratch;

pub(super) fn open(
    quota: Arc<StagingQuota>,
    hello: &Hello,
    anchor: Point,
    download: Download,
    generation: u64,
    verification_left: &mut u64,
    mut trusted: impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
) -> io::Result<StagedDownload> {
    hello.check().map_err(invalid)?;
    if hello.route != download.route || download.received != 0 || !download.parts.is_empty() {
        return Err(bad("recovery scope"));
    }
    let expected = download.total;
    let scope = scope(hello, anchor, &download);
    let mut session = Session::claim(&quota, download.kind, download.id)?;
    session.reconnect(generation)?;
    session.refresh(0, false)?;

    let data_path = session.path.join(DATA);
    let previous = if private_directory(&session.path)?
        && header_matches(&session.path, &scope, expected, download.kind)?
        && let Some(meta) = regular(&data_path)?
        && single_link(&meta)
    {
        #[cfg(unix)]
        let file = OpenOptions::new().read(true).write(true).open(&data_path)?;
        #[cfg(windows)]
        let file = windows::open_recovery_file(&data_path, meta)?;
        Some(file)
    } else {
        None
    };
    let file = match previous {
        Some(file) => {
            session.reserve_data(expected.unwrap_or_default())?;
            file
        }
        None => {
            session.erase()?;
            session.create(&scope, expected)?
        }
    };

    let mut staged = StagedDownload {
        download,
        expected,
        quota,
        reserved: expected.unwrap_or_default(),
        #[cfg(unix)]
        unix: Some(UnixStage {
            path: data_path,
            file,
        }),
        #[cfg(windows)]
        file: Some(file),
        offsets: BTreeMap::new(),
        resume: Some(session),
    };
    restore(&mut staged, verification_left, &mut trusted)?;
    Ok(staged)
}

fn restore(
    staged: &mut StagedDownload,
    work: &mut u64,
    trusted: &mut impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
) -> io::Result<()> {
    let dir = staged.session_mut()?.path.clone();
    #[cfg(unix)]
    let eof = staged.unix().file.metadata()?.len();
    #[cfg(windows)]
    let eof = staged.windows_file().length()?;
    let mut end = 0;
    let mut changed = false;
    let mut buffer = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = range_index(name.as_encoded_bytes()) else {
            continue;
        };
        let path = entry.path();
        let restored = match read_record::<RANGE_BYTES>(&path)? {
            Some(bytes) => restore_range(
                staged,
                index,
                Range::decode(bytes),
                eof,
                work,
                trusted,
                &mut buffer,
            )?,
            None => None,
        };
        if let Some(range) = restored {
            staged.expected = Some(range.total);
            end = end.max(range.end().expect("checked range end"));
            staged.offsets.insert(
                range.offset,
                Piece {
                    length: u64::from(range.length),
                    verified: true,
                },
            );
            staged.session_mut()?.records.insert(range.offset);
        } else {
            remove_regular(&path)?;
            changed = true;
        }
    }
    if changed {
        durable(SyncPoint::RepairDirectory, || sync_directory(&dir))?;
    }
    if eof != end {
        #[cfg(unix)]
        staged.unix().file.set_len(end)?;
        #[cfg(windows)]
        staged.windows_file().set_len(end)?;
        durable(SyncPoint::TrimData, || staged.sync_data())?;
    }
    let total = staged.download.total.unwrap_or_default();
    i64::try_from(total).map_err(|_| bad("recovery file offset"))?;
    staged.session_mut()?.refresh(total, true)?;
    #[cfg(windows)]
    staged
        .file
        .as_mut()
        .expect("active recovery file")
        .reserve_recovery(&staged.quota.windows, total, || Ok(()))?;
    staged.reserved = total;
    staged.advance();
    Ok(())
}

fn restore_range(
    staged: &mut StagedDownload,
    index: u64,
    range: Range,
    eof: u64,
    work: &mut u64,
    trusted: &mut impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<Range>> {
    let download = &staged.download;
    if index.checked_mul(PART) != Some(range.offset)
        || range.end().is_none_or(|end| end > eof)
        || range.total > download.budget
        || download.total.is_some_and(|total| total != range.total)
    {
        return Ok(None);
    }
    let Ok(get) = canonical_get(download, range.total, range.offset) else {
        return Ok(None);
    };
    if get.length != range.length || trusted(get, range.total)? != Some(range.evidence) {
        return Ok(None);
    }
    let size = range.length as usize;
    debit(work, u64::from(range.length))?;
    buffer
        .try_reserve(size.saturating_sub(buffer.len()))
        .map_err(|_| pending("recovery verification memory"))?;
    buffer.resize(size, 0);
    staged.read_exact_at(range.offset, buffer)?;
    if sha256(buffer) != range.evidence {
        return Ok(None);
    }
    staged.download.total = Some(range.total);
    Ok(Some(range))
}

pub(super) fn accept(
    staged: &mut StagedDownload,
    generation: u64,
    get: Get,
    reply: SidecarMessage,
    work: &mut u64,
    trusted: impl FnOnce(Get, u64) -> io::Result<Option<Hash>>,
) -> io::Result<()> {
    staged.session_mut()?.check_request(generation, get)?;
    let result = accept_matched(staged, get, reply, work, trusted);
    staged.session_mut()?.cancel(generation, get)?;
    result
}

fn accept_matched(
    staged: &mut StagedDownload,
    get: Get,
    reply: SidecarMessage,
    work: &mut u64,
    trusted: impl FnOnce(Get, u64) -> io::Result<Option<Hash>>,
) -> io::Result<()> {
    let data = staged.download.check_reply(get, reply).map_err(invalid)?;
    let Some(part) = data.content.as_ref() else {
        return Ok(());
    };
    // Offset zero can have been issued before learning the total. Use its
    // canonical detached range, never the request's maximum unknown length.
    let actual = canonical_get(&staged.download, data.total, get.offset)?;
    let previous = staged.offsets.get(&get.offset);
    if let Some(piece) = previous {
        staged.compare_staged(get.offset, part.as_slice())?;
        if piece.verified {
            return Ok(());
        }
    }
    let was_staged = previous.is_some();
    let record = if let Some(evidence) = trusted(actual, data.total)? {
        debit(work, u64::from(actual.length))?;
        if sha256(part.as_slice()) != evidence {
            return Err(bad("recovery range commitment"));
        }
        Some(Range {
            offset: get.offset,
            total: data.total,
            length: actual.length,
            evidence,
        })
    } else {
        None
    };
    if record.is_some() {
        staged
            .session_mut()?
            .reserve_record(get.offset, data.total)?;
    }
    let result = if was_staged {
        if let Some(record) = record {
            durable(SyncPoint::WriteData, || staged.sync_data())
                .and_then(|()| commit(staged, record))
                .map(|()| {
                    staged
                        .offsets
                        .get_mut(&get.offset)
                        .expect("staged range")
                        .verified = true;
                })
        } else {
            Ok(())
        }
    } else {
        staged.accept_checked(
            get,
            data,
            |_, _, _| Ok(record.is_some()),
            |staged| {
                durable(SyncPoint::WriteData, || staged.sync_data())?;
                if let Some(record) = record {
                    commit(staged, record)?;
                }
                Ok(())
            },
        )
    };
    if let Some(record) = record {
        if result.is_ok() {
            staged.expected = Some(record.total);
        } else {
            // A failed rollback keeps the reservation until retry or reopen.
            let _ = staged.session_mut()?.release_record(get.offset);
        }
    }
    result
}

fn commit(staged: &StagedDownload, record: Range) -> io::Result<()> {
    let session = staged.resume.as_ref().expect("recovery session");
    session.write_record(
        &session.range_path(record.offset),
        &record.encode(),
        SyncPoint::WriteRange,
    )?;
    durable(SyncPoint::CommitRange, || sync_directory(&session.path))
}

#[cfg(unix)]
pub(super) fn install(
    mut staged: StagedDownload,
    destination: &Path,
    validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
) -> io::Result<()> {
    let parent = destination
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_path = parent.canonicalize()?;
    let name = destination
        .file_name()
        .ok_or_else(|| bad("recovery destination name"))?;
    let root = &staged.quota.dir;
    if parent_path
        .strip_prefix(root)
        .ok()
        .and_then(|path| path.components().next())
        .is_some_and(|part| object_name(part.as_os_str().as_encoded_bytes()))
        || parent_path == *root
            && (object_name(name.as_encoded_bytes())
                || name == ".nacre-staging.lock"
                || name
                    .as_encoded_bytes()
                    .starts_with(STAGING_PREFIX.as_bytes()))
    {
        return Err(bad("recovery destination is reserved"));
    }
    if let Some(before) = regular(destination)? {
        let length = before.len();
        if staged.expected.is_some_and(|expected| expected != length)
            || length > staged.download.budget
            || !possible_length(staged.download.kind, length)
        {
            return Err(bad("installed recovery length"));
        }
        let mut file = File::open(destination)?;
        check_staging_name(destination, &before, same_staged_file)?;
        if !same_staged_file(&before, &file.metadata()?) {
            return Err(staged_file_changed());
        }
        let mut input = DigestReader {
            input: &mut file,
            digest: Context::new(&SHA256),
        };
        validate_owner(&mut input, length, staged.download.id, validate)?;
        let checked = input.digest.finish();
        file.sync_all()?;
        file.seek(SeekFrom::Start(0))?;
        let mut reread = DigestReader {
            input: (&mut file).take(length),
            digest: Context::new(&SHA256),
        };
        if io::copy(&mut reread, &mut io::sink())? != length
            || reread.digest.finish().as_ref() != checked.as_ref()
            || file.read_at(&mut [0], length)? != 0
            || !same_staged_file(&before, &file.metadata()?)
        {
            return Err(staged_file_changed());
        }
        check_staging_name(destination, &before, same_staged_file)?;
        durable(SyncPoint::InstallDirectory, || sync_directory(parent))?;
    } else {
        let mut point = SyncPoint::InstallFile;
        staged.install_checked(
            destination,
            validate,
            |file| {
                let result = durable(point, || file.sync_all());
                point = SyncPoint::InstallDirectory;
                result
            },
            same_staged_file,
        )?;
    }
    staged.discard()
}

#[cfg(windows)]
pub(super) fn install(
    staged: StagedDownload,
    destination: &Path,
    validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
) -> io::Result<()> {
    staged
        .quota
        .windows
        .install_recovery(&staged, destination, validate, &mut |barrier| {
            #[cfg(test)]
            crash_tests::cut_publication(barrier);
            let _ = barrier;
            Ok(())
        })?;
    staged.discard()
}

#[derive(Clone, Copy)]
struct Range {
    offset: u64,
    total: u64,
    length: u32,
    evidence: Hash,
}

impl Range {
    fn end(self) -> Option<u64> {
        self.offset.checked_add(u64::from(self.length))
    }

    fn encode(self) -> [u8; RANGE_BYTES] {
        let mut bytes = [0; RANGE_BYTES];
        bytes[..8].copy_from_slice(&self.offset.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.total.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.length.to_le_bytes());
        bytes[20..].copy_from_slice(&self.evidence);
        bytes
    }

    fn decode(bytes: [u8; RANGE_BYTES]) -> Self {
        Self {
            offset: u64::from_le_bytes(bytes[..8].try_into().expect("offset")),
            total: u64::from_le_bytes(bytes[8..16].try_into().expect("total")),
            length: u32::from_le_bytes(bytes[16..20].try_into().expect("length")),
            evidence: bytes[20..].try_into().expect("evidence"),
        }
    }
}

fn scope(hello: &Hello, anchor: Point, download: &Download) -> Vec<u8> {
    let tag = match hello.protocol {
        crate::DataProtocol::Origin => HEADER_TAG,
        crate::DataProtocol::Founding => FOUNDING_TAG,
    };
    let mut value = tag.to_vec();
    hello.route.encode(&mut value);
    hello.split.is_some().encode(&mut value);
    hello.split.unwrap_or_default().encode(&mut value);
    anchor.encode(&mut value);
    download.kind.encode(&mut value);
    download.id.encode(&mut value);
    download.peer.encode(&mut value);
    value
}

fn header_matches(dir: &Path, scope: &[u8], expected: Option<u64>, kind: u8) -> io::Result<bool> {
    let Some(header) = read_record::<HEADER_BYTES>(&dir.join(SCOPE))? else {
        return Ok(false);
    };
    let (body, checksum) = header.split_at(HEADER_BYTES - 32);
    let (stored_scope, length) = body.split_at(scope.len());
    let length = u64::from_le_bytes(length.try_into().expect("header length"));
    Ok(stored_scope == scope
        && sha256(body) == checksum
        && (length == 0 || possible_length(kind, length) && expected.is_none_or(|n| n == length)))
}

fn canonical_get(download: &Download, total: u64, offset: u64) -> io::Result<Get> {
    Get::from_inventory(
        0,
        Inv {
            net: download.route.net,
            kind: download.kind,
            id: download.id,
            length: total,
        },
        offset,
    )
    .map_err(invalid)
}

pub(super) fn is_hex(bytes: &[u8], length: usize) -> bool {
    bytes.len() == length && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn object_name(bytes: &[u8]) -> bool {
    bytes.strip_prefix(PREFIX.as_bytes()).is_some_and(|suffix| {
        suffix.len() == 67
            && suffix[2] == b'-'
            && is_hex(&suffix[..2], 2)
            && is_hex(&suffix[3..], 64)
    })
}

fn range_index(name: &[u8]) -> Option<u64> {
    let index = name
        .strip_suffix(b".part")
        .filter(|index| is_hex(index, 16))?;
    u64::from_str_radix(std::str::from_utf8(index).ok()?, 16).ok()
}

fn inventory(dir: &Path) -> io::Result<Usage> {
    let mut usage = Usage::default();
    if !private_directory(dir)? {
        return Ok(usage);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let is_range = range_index(name.as_encoded_bytes()).is_some();
        if is_range || name == DATA || name == SCOPE {
            let len = regular(&entry.path())?.map_or(0, |meta| file_length(&meta));
            if name == DATA {
                usage.data = len;
            } else {
                usage.records = add(usage.records, len)?;
                usage.ranges = add(usage.ranges, u64::from(is_range))?;
            }
        }
    }
    Ok(usage)
}

#[cfg(unix)]
fn file_length(meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(windows)]
fn file_length(meta: &nacre_host::windows::files::Stamp) -> u64 {
    meta.length
}

#[cfg(unix)]
fn single_link(meta: &fs::Metadata) -> bool {
    meta.nlink() == 1
}

#[cfg(windows)]
fn single_link(meta: &nacre_host::windows::files::Stamp) -> bool {
    meta.links == 1
}

#[cfg(unix)]
fn private_directory(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && meta.permissions().mode() & 0o077 == 0 => Ok(true),
        Ok(_) => Err(bad("recovery directory is not private")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn regular(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(bad("recovery path is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn read_record<const N: usize>(path: &Path) -> io::Result<Option<[u8; N]>> {
    if regular(path)?.is_none_or(|meta| meta.len() != N as u64 || meta.nlink() != 1) {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let mut bytes = [0; N];
    match file.read_exact(&mut bytes) {
        Ok(()) if file.read(&mut [0])? == 0 => Ok(Some(bytes)),
        Ok(()) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn write_record(path: &Path, bytes: &[u8], point: SyncPoint) -> io::Result<()> {
    if let Some(meta) = regular(path)? {
        if meta.nlink() != 1 {
            return Err(bad("recovery record has multiple links"));
        }
        fs::remove_file(path)?;
    }
    let mut file = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    durable(point, || file.sync_all())
}

#[cfg(unix)]
fn remove_regular(path: &Path) -> io::Result<()> {
    if let Some(meta) = regular(path)? {
        remove_staging(path, &meta)?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn sha256(bytes: &[u8]) -> Hash {
    digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 size")
}

fn debit(left: &mut u64, bytes: u64) -> io::Result<()> {
    *left = left
        .checked_sub(bytes)
        .ok_or_else(|| pending("recovery verification bytes"))?;
    Ok(())
}

fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| pending("recovery accounting overflow"))
}

fn pending(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, message)
}

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod crash_tests {
    #[cfg(windows)]
    use std::fs::File;
    use std::{env, process::Command};

    #[cfg(windows)]
    use nacre_host::windows::{
        commit::{Barrier, Operation},
        files::{Directory, Name},
    };

    use nacre_codec::{HashContext, List, h, h_reader};

    use super::*;
    use crate::Net;

    const SIZE: u64 = 17;
    const CONTENT: [u8; SIZE as usize] = [7; SIZE as usize];
    const PEER: Hash = [3; 32];
    const ROUTE: Route = Route {
        net: Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };
    const KIND: u8 = 6;
    const CUT: &str = "NACRE_B27A_SYNC_CUT";
    const ROOT: &str = "NACRE_B27A_SYNC_ROOT";
    #[cfg(windows)]
    const PUBLICATION_CUT: &str = "NACRE_RESUME_PUBLICATION_CUT";

    #[cfg(windows)]
    pub(super) fn cut_publication(barrier: Barrier) {
        if let Some(selected) = env::var_os(PUBLICATION_CUT)
            && selected == format!("{barrier:?}").as_str()
        {
            std::process::exit(73);
        }
    }

    #[cfg(windows)]
    fn windows_test_directory(leaf: &str) -> PathBuf {
        let root =
            PathBuf::from(env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"));
        Directory::open(&root)
            .unwrap()
            .create_private_child(&Name::text(leaf).unwrap())
            .unwrap();
        root.join(leaf)
    }

    pub(super) fn cut(point: SyncPoint, after: bool) {
        if let Some(selected) = env::var_os(CUT)
            && selected == format!("{point:?}/{after}").as_str()
        {
            std::process::exit(73);
        }
    }

    fn trusted(get: Get, total: u64) -> io::Result<Option<Hash>> {
        assert_eq!((get.offset, u64::from(get.length), total), (0, SIZE, SIZE));
        Ok(Some(sha256(&CONTENT)))
    }

    fn reopen(root: &Path) -> (Arc<StagingQuota>, StagedDownload) {
        reopen_with_commitment(root, &mut { SIZE }, trusted)
    }

    fn reopen_with_commitment(
        root: &Path,
        verification_left: &mut u64,
        trusted: impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
    ) -> (Arc<StagingQuota>, StagedDownload) {
        let quota = Arc::new(
            StagingQuota::new_recovery(root.to_path_buf(), 8192, 8192, 2, 1, SIZE).unwrap(),
        );
        let hello = Hello {
            protocol: crate::DataProtocol::Origin,
            route: ROUTE,
            split: None,
            kinds: List::new(vec![KIND]).unwrap(),
        };
        let id = h(HashContext::BlockBody, &CONTENT);
        let download = Download::new(ROUTE, PEER, KIND, id, Some(SIZE), SIZE).unwrap();
        let anchor = Point {
            index: 1,
            id: [7; 32],
        };
        let staged = StagedDownload::open_recovery(
            Arc::clone(&quota),
            &hello,
            anchor,
            download,
            1,
            verification_left,
            trusted,
        )
        .unwrap();
        (quota, staged)
    }

    fn receive(staged: &mut StagedDownload) {
        let get = staged.request_recovery(1, 0).unwrap();
        let reply = SidecarMessage::FetchResult {
            route: ROUTE,
            peer: PEER,
            data: Data {
                get,
                total: SIZE,
                content: Some(crate::Part::new(CONTENT.to_vec()).unwrap()),
            },
        };
        staged
            .accept_recovery(1, get, reply, &mut { SIZE }, trusted)
            .unwrap();
    }

    fn verify(input: &mut dyn Read) -> io::Result<Hash> {
        h_reader(HashContext::BlockBody, input).map(|(id, _)| id)
    }

    #[test]
    fn process_death_at_recovery_syncs() {
        if let Some(root) = env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let (_, mut staged) = reopen(&root);
            receive(&mut staged);
            if env::var(CUT).unwrap().starts_with("RepairDirectory")
                || env::var(CUT).unwrap().starts_with("TrimData")
            {
                let record = staged.session_mut().unwrap().range_path(0);
                File::options()
                    .write(true)
                    .open(record)
                    .unwrap()
                    .set_len(1)
                    .unwrap();
                drop(staged);
                let (_, repaired) = reopen(&root);
                staged = repaired;
            }
            staged.install(&root.join("installed"), verify).unwrap();
            panic!("requested sync cut was never reached");
        }

        let name = concat!(module_path!(), "::process_death_at_recovery_syncs");
        let (_, name) = name.split_once("::").expect("test module path");
        for (point, hole, published) in [
            (SyncPoint::CreateDirectory, Some(0), false),
            (SyncPoint::CreateData, Some(0), false),
            (SyncPoint::WriteScope, Some(0), false),
            (SyncPoint::CommitScope, Some(0), false),
            (SyncPoint::WriteData, Some(0), false),
            (SyncPoint::WriteRange, None, false),
            (SyncPoint::CommitRange, None, false),
            (SyncPoint::RepairDirectory, Some(0), false),
            (SyncPoint::TrimData, Some(0), false),
            (SyncPoint::InstallFile, None, false),
            // Unix has already linked the staging file and reopen requires a single link.
            #[cfg(unix)]
            (SyncPoint::InstallDirectory, Some(0), true),
            // Windows publishes the journal's file and keeps the flushed recovery data
            // and range record for reauthentication until discard.
            #[cfg(windows)]
            (SyncPoint::InstallDirectory, None, true),
            (SyncPoint::InvalidateScope, Some(0), true),
            (SyncPoint::EraseCopy, Some(0), true),
            (SyncPoint::RemoveDirectory, Some(0), true),
        ] {
            for after in [false, true] {
                let mut nonce = [0; 8];
                getrandom::fill(&mut nonce).unwrap();
                let leaf = format!("nacre-b27a-sync-{}", hex::encode(nonce));
                #[cfg(unix)]
                let root = {
                    let root = env::temp_dir().join(leaf);
                    DirBuilder::new().mode(0o700).create(&root).unwrap();
                    root
                };
                #[cfg(windows)]
                let root = windows_test_directory(&leaf);
                struct Remove(PathBuf);
                impl Drop for Remove {
                    fn drop(&mut self) {
                        fs::remove_dir_all(&self.0).unwrap();
                    }
                }
                let _remove = Remove(root.clone());
                let child = Command::new(env::current_exe().unwrap())
                    .args([name, "--exact", "--test-threads=1"])
                    .env(ROOT, &root)
                    .env(CUT, format!("{point:?}/{after}"))
                    .output()
                    .unwrap();
                assert_eq!(
                    child.status.code(),
                    Some(73),
                    "{point:?}/{after}: {child:?}"
                );
                let target = root.join("installed");
                assert_eq!(target.exists(), published, "{point:?}/{after}");
                #[cfg(unix)]
                let (quota, mut staged) = reopen(&root);
                #[cfg(windows)]
                let (quota, mut staged) = {
                    let mut verification_left = SIZE;
                    let mut commitment_checks = 0;
                    let reopened =
                        reopen_with_commitment(&root, &mut verification_left, |get, total| {
                            commitment_checks += 1;
                            trusted(get, total)
                        });
                    let verified_bytes = SIZE - verification_left;
                    println!(
                        "{point:?}/{after}: destination {published}, next range {:?}, \
                         commitment checks {commitment_checks}, verified bytes {verified_bytes}",
                        reopened.1.missing(),
                    );
                    assert_eq!(
                        commitment_checks,
                        usize::from(hole.is_none()),
                        "{point:?}/{after}: commitment checks",
                    );
                    assert_eq!(
                        verified_bytes,
                        if hole.is_none() { SIZE } else { 0 },
                        "{point:?}/{after}: verified bytes",
                    );
                    reopened
                };
                assert_eq!(staged.missing(), hole, "{point:?}/{after}");
                if !published && hole.is_some() {
                    receive(&mut staged);
                }
                staged.install(&target, verify).unwrap();
                assert_eq!(fs::read(&target).unwrap(), CONTENT);
                assert_eq!(quota.reserved(), 0);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn process_death_at_windows_publication() {
        if let Some(root) = env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let (_, mut staged) = reopen(&root);
            receive(&mut staged);
            staged.install(&root.join("installed"), verify).unwrap();
            panic!("requested publication cut was never reached");
        }

        let name = concat!(module_path!(), "::process_death_at_windows_publication");
        let (_, name) = name.split_once("::").expect("test module path");
        for (cut, published) in [
            (Barrier::Before(Operation::FlushStage), false),
            (Barrier::After(Operation::FlushIntent), false),
            (Barrier::Before(Operation::Rename), false),
            (Barrier::After(Operation::Rename), true),
            (Barrier::Before(Operation::FlushCompletion), true),
            (Barrier::After(Operation::FlushCompletion), true),
        ] {
            let mut nonce = [0; 8];
            getrandom::fill(&mut nonce).unwrap();
            let root =
                windows_test_directory(&format!("nacre-resume-publish-{}", hex::encode(nonce)));
            struct Remove(PathBuf);
            impl Drop for Remove {
                fn drop(&mut self) {
                    fs::remove_dir_all(&self.0).unwrap();
                }
            }
            let _remove = Remove(root.clone());
            let child = Command::new(env::current_exe().unwrap())
                .args([name, "--exact", "--test-threads=1"])
                .env(ROOT, &root)
                .env(PUBLICATION_CUT, format!("{cut:?}"))
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(73), "{cut:?}: {child:?}");
            let target = root.join("installed");
            let parent = Directory::open_private(&root).unwrap();
            let target_name = Name::text("installed").unwrap();
            let before = parent.probe(&target_name).unwrap();
            assert_eq!(before.is_some(), published, "{cut:?}");
            let (quota, staged) = reopen(&root);
            assert_eq!(staged.missing(), None, "{cut:?}");
            let mut checked = false;
            staged
                .install(&target, |input| {
                    checked = true;
                    verify(input)
                })
                .unwrap();
            assert!(checked, "{cut:?}: owner validator was not called");
            if let Some(before) = before {
                assert_eq!(
                    parent.probe(&target_name).unwrap().unwrap().identity,
                    before.identity,
                    "{cut:?}",
                );
            }
            assert_eq!(fs::read(&target).unwrap(), CONTENT);
            assert_eq!(quota.reserved(), 0, "{cut:?}");
        }
    }
}
