//! Typed job results and their on-disk page index.

use std::io::Write;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::*;
use crate::{
    failure::JsonString,
    local::{
        codec::{OperationCodec, write_value},
        manifest::{
            Output as ManifestOutput,
            schema::{PAGE_DEFAULT, PAGE_MAX, PAGE_MIN, TEXT_BYTES},
        },
        schema::{self, Shape},
    },
};

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Kind {
    Metric,
    Entry,
    AgentEntry,
}

/// The manifest row and canonical request are bound at admission. The key
/// stays in the private job record so cursors survive a process restart.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Collection {
    kind: Kind,
    limit: u8,
    key: Hash,
}

impl Collection {
    pub(crate) fn new(codec: &OperationCodec, input: &Value) -> Result<Self> {
        let kind = match codec.operation().output {
            ManifestOutput::StoredCollection("Metric") => Kind::Metric,
            ManifestOutput::StoredCollection("Entry")
                if codec.operation().name == crate::agent::jobs::START =>
            {
                Kind::AgentEntry
            }
            ManifestOutput::StoredCollection("Entry") => Kind::Entry,
            _ => return Err(Code::InvalidArgument),
        };
        let limit = input
            .get("limit")
            .map(|value| value.as_u32().ok_or(Code::InvalidArgument))
            .transpose()?
            .unwrap_or(PAGE_DEFAULT as u32);
        if !(PAGE_MIN as u32..=PAGE_MAX as u32).contains(&limit) {
            return Err(Code::InvalidArgument);
        }

        codec.encode_request(input).map_err(|error| match error {
            Code::Internal => Code::InvalidArgument,
            other => other,
        })?;
        let limit = limit as u8;
        let mut seed = [0; 32];
        getrandom::fill(&mut seed)
            .map_err(super::super::private::random_io)
            .map_err(storage)?;
        Ok(Self {
            kind,
            limit,
            key: query_key(codec, input, limit, seed)?,
        })
    }

    pub(super) fn check(self) -> Result<()> {
        if !(PAGE_MIN as u8..=PAGE_MAX as u8).contains(&self.limit) {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    pub(super) fn is_agent(self) -> bool {
        matches!(self.kind, Kind::AgentEntry)
    }

    pub(super) fn kind(self) -> &'static str {
        match self.kind {
            Kind::Metric => OUTPUT,
            Kind::Entry | Kind::AgentEntry => "Page<Entry>",
        }
    }
}

// Keep the admitted query binding in the private cursor key. A separate
// copy of the query hash would increase the resident cost of every job.
fn query_key(codec: &OperationCodec, input: &Value, limit: u8, seed: Hash) -> Result<Hash> {
    let mut query = blake3::Hasher::new_keyed(&seed);
    query.update(b"nacre local job query v2");
    query.update(codec.operation().name.as_bytes());
    query.update(&[0, limit]);
    for (field, value) in input.as_object().ok_or(Code::InvalidArgument)? {
        if field != "limit" {
            write!(query, "{}:", JsonString(field)).map_err(|_| Code::Internal)?;
            write_value(&mut query, value, 1).map_err(|_| Code::Internal)?;
            query.update(&[0]);
        }
    }
    Ok(*query.finalize().as_bytes())
}

struct Binding {
    collection: Collection,
    context: blake3::Hasher,
}

const CURSOR_BYTES: usize = 8 + 32;
const CURSOR_TEXT: usize = (CURSOR_BYTES * 8).div_ceil(6);

impl Binding {
    fn new(collection: Collection, principal: Hash, job: Record) -> Self {
        let mut context = blake3::Hasher::new_keyed(&collection.key);
        context.update(b"nacre local job pages v2");
        context.update(&principal);
        context.update(&job.id);
        context.update(collection.kind().as_bytes());
        context.update(&[collection.limit]);
        context.update(&job.genesis);
        context.update(&job.split_id);
        context.update(&job.revision.to_le_bytes());
        for point in [job.at, job.head] {
            context.update(&point.network.to_le_bytes());
            context.update(&point.fork.to_le_bytes());
            context.update(&point.height.to_le_bytes());
            context.update(&point.block_id);
        }
        Self {
            collection,
            context,
        }
    }

    fn cursor_bytes(&self, ordinal: u64) -> [u8; CURSOR_BYTES] {
        let mut bytes = [0; CURSOR_BYTES];
        bytes[..8].copy_from_slice(&ordinal.to_le_bytes());
        let mut mac = self.context.clone();
        mac.update(b"cursor");
        mac.update(&ordinal.to_le_bytes());
        bytes[8..].copy_from_slice(mac.finalize().as_bytes());
        bytes
    }

    fn ordinal(&self, text: &str, parts: u64) -> Result<u64> {
        let mut bytes = [0; CURSOR_BYTES];
        if text.len() != CURSOR_TEXT
            || URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) != Ok(bytes.len())
        {
            return Err(Code::StaleCursor);
        }
        let ordinal = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| Code::Internal)?);
        let tag = blake3::Hash::from_bytes(bytes[8..].try_into().map_err(|_| Code::Internal)?);
        if ordinal == 0 || ordinal >= parts || tag != self.cursor_bytes(ordinal)[8..] {
            return Err(Code::StaleCursor);
        }
        Ok(ordinal)
    }

    fn index_tag(&self, output: Output, ordinal: Option<u64>, bytes: &[u8]) -> blake3::Hash {
        let mut mac = self.context.clone();
        if let Some(ordinal) = ordinal {
            mac.update(b"offset");
            mac.update(&ordinal.to_le_bytes());
        } else {
            mac.update(b"stamps");
        }
        mac.update(&output.page.id);
        mac.update(&output.descriptor.id);
        mac.update(bytes);
        mac.finalize()
    }
}

// A fixed trailer in the sealed Complete record. Each slot contains an
// offset and end, authenticated independently for reads at arbitrary ordinals.
const STAMP_BYTES: usize = 2 * 32;
const INDEX_HEADER: usize = STAMP_BYTES + 32;
const SLOT_DATA: usize = 2 * 8 + 32;
const INDEX_SLOT: usize = SLOT_DATA + 32;

pub(super) fn index_len(parts: u64) -> Result<u64> {
    parts
        .checked_mul(INDEX_SLOT as u64)
        .and_then(|bytes| bytes.checked_add(INDEX_HEADER as u64))
        .ok_or(Code::LimitExceeded)
}

pub(super) fn slot_range(ordinal: u64, parts: u64) -> Result<std::ops::Range<u64>> {
    if ordinal >= parts {
        return Err(Code::StaleCursor);
    }
    Ok(index_len(ordinal)?..index_len(ordinal + 1)?)
}

fn stamp_bytes([descriptor, page]: [Stamp; 2]) -> [u8; STAMP_BYTES] {
    let mut bytes = [0; STAMP_BYTES];
    bytes[..32].copy_from_slice(&descriptor.0);
    bytes[32..].copy_from_slice(&page.0);
    bytes
}

struct Stream<'a> {
    binding: Binding,
    items: &'a [Value],
    parts: u64,
}

impl<'a> Stream<'a> {
    fn new(binding: Binding, items: &'a [Value]) -> Self {
        let parts = items
            .len()
            .div_ceil(binding.collection.limit as usize)
            .max(1) as u64;
        Self {
            binding,
            items,
            parts,
        }
    }

    fn write_page(&self, ordinal: u64, mut out: &mut dyn Write) -> io::Result<()> {
        let limit = self.binding.collection.limit as usize;
        let start = ordinal as usize * limit;
        let end = start.saturating_add(limit).min(self.items.len());
        out.write_all(b"{\"items\":[")?;
        for (i, item) in self.items[start..end].iter().enumerate() {
            if i != 0 {
                out.write_all(b",")?;
            }
            // Count the jobs/page success envelope as the outermost object.
            write_value(&mut out, item, 3)?;
        }
        out.write_all(b"],\"next_cursor\":")?;
        if ordinal + 1 == self.parts {
            out.write_all(b"null")?;
        } else {
            let mut cursor = [0; CURSOR_TEXT];
            URL_SAFE_NO_PAD
                .encode_slice(self.binding.cursor_bytes(ordinal + 1), &mut cursor)
                .map_err(io::Error::other)?;
            out.write_all(b"\"")?;
            out.write_all(&cursor)?;
            out.write_all(b"\"")?;
        }
        out.write_all(b"}")
    }

    fn prepare(&self, at: At, allowance: &mut Allowance) -> Result<Prepared> {
        let index = index_len(self.parts)?;
        allowance.charge(index, index)?;
        allowance.memory -= index;
        let mut trailer = buffer(usize::try_from(index).map_err(|_| Code::LimitExceeded)?)?;
        let kind = self.binding.collection.kind();
        let shape = Shape::compile(kind)?;
        let mut hash = api_hasher(kind);
        let mut offset = 0_u64;
        let mut peak = 0;
        for ordinal in 0..self.parts {
            let mut size = PageSize {
                bytes: 0,
                allowance,
            };
            self.write_page(ordinal, &mut size).map_err(page_write)?;
            let len = size.bytes;
            let framed = u64::from(len) + 4;
            let end = frame_end(offset, len)?;
            // One page of scratch, plus the shape checker and import decoder.
            let memory = page_memory(framed);
            allowance.charge(framed * 4, memory)?;
            let mut raw = Vec::new();
            raw.try_reserve_exact(len as usize)
                .map_err(|_| Code::LimitExceeded)?;
            self.write_page(ordinal, &mut raw).map_err(page_write)?;
            schema::validate(
                std::str::from_utf8(&raw).map_err(|_| Code::Internal)?,
                &shape,
            )?;
            hash.update(&len.to_le_bytes());
            hash.update(&raw);
            let slot = slot_range(ordinal, self.parts)?;
            let slot = &mut trailer[slot.start as usize..slot.end as usize];
            slot[..8].copy_from_slice(&offset.to_le_bytes());
            slot[8..16].copy_from_slice(&end.to_le_bytes());
            slot[16..SLOT_DATA].copy_from_slice(blake3::hash(&raw).as_bytes());
            offset = end;
            peak = peak.max(memory);
        }

        let page = ObjectRef {
            id: hash.finalize(),
            bytes: offset,
        };
        let (descriptor, raw) = typed_descriptor(at, page, kind, self.parts)?;
        let output = Output {
            descriptor,
            page,
            parts: NonZeroU64::new(self.parts),
        };
        allowance.charge(index, raw.len() as u64)?;
        allowance.memory -= raw.len() as u64;
        for (ordinal, slot) in trailer[INDEX_HEADER..]
            .as_chunks_mut::<INDEX_SLOT>()
            .0
            .iter_mut()
            .enumerate()
        {
            let tag = self
                .binding
                .index_tag(output, Some(ordinal as u64), &slot[..SLOT_DATA]);
            slot[SLOT_DATA..].copy_from_slice(tag.as_bytes());
        }
        Ok(Prepared {
            output,
            raw,
            trailer,
            peak,
        })
    }
}

/// The preflight sizing pass charges bytes even if a later page fails.
struct PageSize<'a> {
    bytes: u32,
    allowance: &'a mut Allowance,
}

impl Write for PageSize<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        self.allowance
            .charge(len, 0)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.bytes = page_size(u64::from(self.bytes).saturating_add(len))
            .map_err(|_| io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn page_size(bytes: u64) -> Result<u32> {
    if bytes > STORED_PAGE_BYTES as u64 {
        return Err(Code::TooLarge);
    }
    Ok(bytes as u32)
}

pub(super) fn frame_end(offset: u64, len: u32) -> Result<u64> {
    offset
        .checked_add(4 + u64::from(len))
        .ok_or(Code::LimitExceeded)
}

fn page_memory(framed: u64) -> u64 {
    // Includes the encoded page, owner decoder input and parsed values.
    framed * 32 + 32_768
}

fn page_write(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::OutOfMemory => Code::LimitExceeded,
        _ => Code::Internal,
    }
}

struct PageIndex {
    file: PrivateFile,
    start: u64,
    stamp: Stamp,
}

struct Prepared {
    output: Output,
    raw: Vec<u8>,
    trailer: Vec<u8>,
    peak: u64,
}

/// Re-encode the preflighted pages for the owner codec. Only the current
/// page buffer is retained. The object store checks the final exact digest.
struct Framed<'a> {
    stream: &'a Stream<'a>,
    slots: std::slice::Iter<'a, [u8; INDEX_SLOT]>,
    ordinal: u64,
    bytes: io::Cursor<Vec<u8>>,
}

impl Read for Framed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.bytes.position() == self.bytes.get_ref().len() as u64 {
            let Some(slot) = self.slots.next() else {
                return Ok(0);
            };
            let (start, end) = offsets(slot).map_err(|_| io::ErrorKind::InvalidData)?;
            let len = page_size(end - start - 4).map_err(|_| io::ErrorKind::InvalidData)?;
            let page = self.bytes.get_mut();
            page.clear();
            page.try_reserve_exact(len as usize + 4)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            page.extend_from_slice(&len.to_le_bytes());
            self.stream.write_page(self.ordinal, page)?;
            if page.len() != len as usize + 4 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.ordinal += 1;
            self.bytes.set_position(0);
        }
        self.bytes.read(buf)
    }
}

fn offsets(slot: &[u8]) -> Result<(u64, u64)> {
    let start = u64::from_le_bytes(slot[..8].try_into().map_err(|_| Code::Internal)?);
    let end = u64::from_le_bytes(slot[8..16].try_into().map_err(|_| Code::Internal)?);
    if end.checked_sub(start).is_none_or(|len| len < 4) {
        return Err(Code::Unverified);
    }
    Ok((start, end))
}

impl Jobs {
    /// Record an expired collection after its runner has drained. A previous
    /// completion attempt may have left output copies under a prepared record.
    /// An already committed completion is preserved and returns false.
    pub(crate) fn expire_collection(&mut self, principal: &str, id: Hash) -> Result<bool> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let entry = jobs.entry((principal, id))?;
            let job = entry.record;
            if job.collection.is_none() {
                return Err(Code::InvalidArgument);
            }
            match job.state {
                // A write may have reached disk before returning an error.
                State::Complete(_) => return Ok(false),
                State::FailedWithCode(StoredCode(Code::Expired)) => return Ok(true),
                State::Running | State::Prepared(_) if entry.running => {}
                _ => return Err(Code::StaleReference),
            }
            if let State::Prepared(output) = job.state {
                remaining.charge(3, 0)?;
                jobs.reclaim_pair(&jobs.index, principal, &job, output)?;
                jobs.objects.sync_jobs()?;
            }
            let failed = Record {
                state: State::FailedWithCode(StoredCode(Code::Expired)),
                ..job
            };
            jobs.save(principal, failed, false, measured, remaining)?;
            Ok(true)
        })
    }

    /// Complete a manifest collection using the producer's fixed item order.
    pub(crate) fn finish_collection<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        items: &[Value],
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, allowance| {
            let entry = jobs.entry((principal, id))?;
            let job = entry.record;
            match job.state {
                State::Queued | State::Failed | State::FailedWithCode(_) => {
                    return Err(Code::StaleReference);
                }
                State::Running if !entry.running => return Err(Code::StaleReference),
                State::Cancelled(_) => return Err(Code::Cancelled),
                _ => {}
            }
            let collection = job.collection.ok_or(Code::InvalidArgument)?;
            let pin = job.pin(node)?;
            if job.state.active() {
                job.check_expiry(node)?;
            }
            if !jobs.scoped_reopen {
                let resident = jobs.index.usage().resident()?;
                allowance.charge(0, resident)?;
                allowance.memory -= resident;
            }
            let stream = Stream::new(Binding::new(collection, principal, job), items);
            let prepared = stream.prepare(pin.at(), allowance)?;
            jobs.finish_collection_indexed(
                principal,
                job,
                (&pin, &stream),
                prepared,
                measured,
                allowance,
            )
        })
    }

    fn finish_collection_indexed<D>(
        &mut self,
        principal: Hash,
        job: Record,
        (pin, stream): (&ReadPin<'_, D>, &Stream<'_>),
        prepared: Prepared,
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<Reference> {
        let Prepared {
            output,
            raw,
            mut trailer,
            peak,
        } = prepared;
        let key = (principal, job.id);
        let kind = job.kind();
        let reference = output.descriptor.typed(ARTIFACT)?;
        if let Some(expected) = job.state.live_output() {
            if expected != output {
                return Err(Code::StaleReference);
            }
            if matches!(job.state, State::Complete(_)) {
                allowance.memory += (trailer.len() + raw.len()) as u64;
                drop(trailer);
                drop(raw);
                let entry = self.entry(key)?;
                self.checked_result(principal, entry, None, allowance)?;
                return Ok(reference);
            }
        }

        let intent = Record {
            state: State::Prepared(output),
            ..job
        };
        let complete = Record {
            done: job.total,
            state: State::Complete(output),
            ..job
        };
        let fresh = matches!(job.state, State::Running);
        let intent_size = if fresh {
            self.record_size(principal, intent)?
        } else {
            0
        };
        let complete_size = self.record_size(principal, complete)?.max(intent_size);
        self.growth(key, complete_size)?.check(measured)?;
        // Reserve import, copy verification and both record publications
        // before making the recovery intent durable.
        let bytes = output
            .page
            .bytes
            .checked_add(output.descriptor.bytes)
            .ok_or(Code::LimitExceeded)?;
        let import_work = bytes.checked_mul(16).ok_or(Code::LimitExceeded)?;
        let metadata_work = records::publication_work(
            complete_size
                .checked_add(intent_size)
                .ok_or(Code::LimitExceeded)?,
        )?;
        allowance.check(
            import_work
                .checked_add(metadata_work)
                .ok_or(Code::LimitExceeded)?,
            peak.max(complete_size),
        )?;
        allowance.charge(import_work, peak)?;
        let scope = job.scope(principal);
        let page_stamp = self.verified_copy(scope, kind, output.page)?;
        let descriptor_stamp = self.verified_copy(scope, ARTIFACT, output.descriptor)?;
        reserve_disk(
            &self.dir,
            &[
                if page_stamp.is_some() {
                    0
                } else {
                    output.page.bytes
                },
                if descriptor_stamp.is_some() {
                    0
                } else {
                    output.descriptor.bytes
                },
                intent_size,
                complete_size,
            ],
        )?;

        self.index.reserve(principal, complete)?;
        if fresh {
            self.save(principal, intent, true, measured, allowance)?;
        }
        let mut writer = self.objects.scoped_job(principal, pin);
        let page_ref = output.page.typed(kind)?;
        if page_stamp.is_none() {
            let mut framed = Framed {
                stream,
                slots: trailer[INDEX_HEADER..].as_chunks::<INDEX_SLOT>().0.iter(),
                ordinal: 0,
                bytes: io::Cursor::new(Vec::new()),
            };
            writer.import(page_ref, &mut framed)?;
        }
        if descriptor_stamp.is_none() {
            writer.import(reference, &mut raw.as_slice())?;
        }
        self.objects.sync_jobs()?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_before_complete) {
            return Err(Code::Unavailable);
        }

        let confirmed = |verified, kind, object| match verified {
            Some(stamp) => Ok(stamp),
            None => self
                .verified_copy(scope, kind, object)?
                .ok_or(Code::Unverified),
        };
        let stamps = [
            confirmed(descriptor_stamp, ARTIFACT, output.descriptor)?,
            confirmed(page_stamp, kind, output.page)?,
        ];
        let bytes = stamp_bytes(stamps);
        trailer[..STAMP_BYTES].copy_from_slice(&bytes);
        let tag = stream.binding.index_tag(output, None, &bytes);
        trailer[STAMP_BYTES..INDEX_HEADER].copy_from_slice(tag.as_bytes());
        self.save_indexed(principal, complete, false, measured, allowance, &trailer)?;
        Ok(reference)
    }

    /// The caller passes the decoded jobs/page request. Absence of the
    /// cursor selects page zero, while a present cursor must be Text.
    pub(crate) fn page<S: CatalogSource, D: Clone>(
        &mut self,
        auth: &Auth,
        invoking: Invoker<'_>,
        bearer: &str,
        node: &Coordinator<S, D>,
        input: &Value,
    ) -> Result<Value> {
        auth.authorize_operation(invoking, bearer, "jobs/page")?;
        let fields = input.as_object().ok_or(Code::InvalidArgument)?;
        if fields
            .keys()
            .any(|name| !matches!(name.as_str(), "job_id" | "cursor"))
        {
            return Err(Code::InvalidArgument);
        }
        let id = input
            .get("job_id")
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?;
        let key = blake3::Hash::from_hex(id).map_err(|_| Code::InvalidArgument)?;
        if key.to_hex().as_str() != id {
            return Err(Code::InvalidArgument);
        }
        let cursor = input.get("cursor").map(cursor_text).transpose()?;
        self.page_bound(
            invoking.principal,
            auth.active_net(),
            node,
            *key.as_bytes(),
            cursor,
            |code| code,
        )
    }

    /// Read the original page after the dispatcher checks the live grant.
    pub(super) fn page_bound<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
        cursor: Option<&str>,
        object_error: fn(Code) -> Code,
    ) -> Result<Value> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(principal, &mut allowance)?;
        let entry = scoped
            .as_ref()
            .unwrap_or(&self.index)
            .entry((principal, id))?;
        let job = entry.record;
        if job.imported.is_some() {
            checked_pin(net, node, &job)?;
            return Err(Code::InvalidArgument);
        }
        checked_pin(net, node, &job).map_err(|error| {
            if error == Code::WrongBranch && cursor.is_some() {
                Code::StaleCursor
            } else {
                error
            }
        })?;
        let State::Complete(output) = job.state else {
            return Err(if matches!(job.state, State::Cancelled(_)) {
                Code::Cancelled
            } else {
                Code::MissingData
            });
        };
        if let Some(collection) = job.collection {
            let parts = output.parts.ok_or(Code::Unverified)?.get();
            let binding = Binding::new(collection, principal, job);
            let ordinal = cursor.map_or(Ok(0), |text| binding.ordinal(text, parts))?;
            return self
                .indexed_page(
                    principal,
                    entry,
                    output,
                    (&binding, ordinal),
                    &mut allowance,
                )
                .map_err(object_error);
        }
        if cursor.is_some() {
            return Err(Code::StaleCursor);
        }
        let size = usize::try_from(output.page.bytes).map_err(|_| Code::LimitExceeded)?;
        allowance.check(
            ReadCost::checked(output, false, size)?.work,
            page_memory(size as u64),
        )?;
        let raw = self
            .checked_result(principal, entry, Some((false, 0, size)), &mut allowance)
            .map_err(object_error)?;
        decode_document(&raw[4..], OUTPUT)
    }

    pub(super) fn check_frozen_pair(
        &self,
        principal: Hash,
        entry: &Entry,
        output: Output,
        stamps: [Stamp; 2],
        allowance: &mut Allowance,
    ) -> Result<()> {
        if let Some(collection) = entry.record.collection {
            let binding = Binding::new(collection, principal, entry.record);
            self.checked_page_index(principal, entry, output, &binding, stamps, allowance)?;
        }
        Ok(())
    }

    fn checked_page_index(
        &self,
        principal: Hash,
        entry: &Entry,
        output: Output,
        binding: &Binding,
        stamps: [Stamp; 2],
        allowance: &mut Allowance,
    ) -> Result<PageIndex> {
        let parts = output.parts.ok_or(Code::Unverified)?.get();
        let file = records::open_record(&self.dir, principal, entry.record.id)?;
        let stamp = Stamp::of(&file, entry.bytes)?;
        let start = entry
            .bytes
            .checked_sub(index_len(parts)?)
            .ok_or(Code::Unverified)?;
        allowance.charge(2 * INDEX_HEADER as u64, INDEX_HEADER as u64)?;
        let mut header = [0; INDEX_HEADER];
        file.read_exact_at(&mut header, start)
            .map_err(object_read)?;
        let stamps = stamp_bytes(stamps);
        if header[..STAMP_BYTES] != stamps
            || binding.index_tag(output, None, &stamps) != header[STAMP_BYTES..]
            || stamp != Stamp::of(&file, entry.bytes)?
        {
            return Err(Code::Unverified);
        }
        Ok(PageIndex { file, start, stamp })
    }

    fn indexed_page(
        &self,
        principal: Hash,
        entry: &Entry,
        output: Output,
        (binding, ordinal): (&Binding, u64),
        allowance: &mut Allowance,
    ) -> Result<Value> {
        let job = entry.record;
        let parts = output.parts.ok_or(Code::Unverified)?.get();
        let scope = job.scope(principal);
        let slot = slot_range(ordinal, parts)?;
        let artifact = self
            .objects
            .open_job(scope, output.descriptor.typed(ARTIFACT)?)?;
        let page = self
            .objects
            .open_job(scope, output.page.typed(job.kind())?)?;
        let stamps = [
            Stamp::of(&artifact, output.descriptor.bytes)?,
            Stamp::of(&page, output.page.bytes)?,
        ];
        let index =
            self.checked_page_index(principal, entry, output, binding, stamps, allowance)?;
        allowance.charge(2 * INDEX_SLOT as u64, INDEX_SLOT as u64)?;
        let mut bytes = [0; INDEX_SLOT];
        index
            .file
            .read_exact_at(
                &mut bytes,
                index
                    .start
                    .checked_add(slot.start)
                    .ok_or(Code::Unverified)?,
            )
            .map_err(object_read)?;
        if binding.index_tag(output, Some(ordinal), &bytes[..SLOT_DATA]) != bytes[SLOT_DATA..] {
            return Err(Code::Unverified);
        }
        let (offset, end) = offsets(&bytes)?;
        if end > output.page.bytes
            || (ordinal == 0) != (offset == 0)
            || (ordinal + 1 == parts) != (end == output.page.bytes)
        {
            return Err(Code::Unverified);
        }

        let framed = end - offset;
        let size = page_size(framed - 4)?;
        let descriptor_size = output.descriptor.bytes;
        allowance.charge(4 * framed + 2 * descriptor_size, page_memory(framed))?;
        let mut descriptor_chunk = buffer(descriptor_size.min(VERIFY_CHUNK) as usize)?;
        verify_bytes(
            &artifact,
            ARTIFACT,
            output.descriptor,
            &mut descriptor_chunk,
        )?;
        drop(descriptor_chunk);
        let mut prefix = [0; 4];
        page.read_exact_at(&mut prefix, offset)
            .map_err(object_read)?;
        if u32::from_le_bytes(prefix) != size {
            return Err(Code::Unverified);
        }
        let mut raw = buffer(size as usize)?;
        page.read_exact_at(&mut raw, offset + 4)
            .map_err(object_read)?;
        if blake3::hash(&raw) != bytes[16..SLOT_DATA]
            || stamps
                != [
                    Stamp::of(&artifact, output.descriptor.bytes)?,
                    Stamp::of(&page, output.page.bytes)?,
                ]
            || index.stamp != Stamp::of(&index.file, entry.bytes)?
        {
            return Err(Code::Unverified);
        }
        decode_document(&raw, job.kind())
    }
}

pub(super) fn cursor_text(value: &Value) -> Result<&str> {
    let text = value.as_str().ok_or(Code::InvalidArgument)?;
    if text.len() > TEXT_BYTES {
        return Err(Code::TooLarge);
    }
    Ok(text)
}

#[cfg(test)]
pub(super) fn check_cursor_binding(
    principal: Hash,
    job: Record,
    codec: &OperationCodec,
    first: &Value,
    changed: &Value,
) {
    let mut collection = job.collection.unwrap();
    let seed = [42; 32];
    collection.key = query_key(codec, first, collection.limit, seed).unwrap();
    let changed_query = query_key(codec, changed, collection.limit, seed).unwrap();
    let other_operation = OperationCodec::new("work/probes").unwrap();
    let changed_operation = query_key(&other_operation, first, collection.limit, seed).unwrap();
    let binding = Binding::new(collection, principal, job);
    let cursor = URL_SAFE_NO_PAD.encode(binding.cursor_bytes(1));
    assert_eq!(binding.ordinal(&cursor, 3), Ok(1));

    let mut changed_ordinal = binding.cursor_bytes(1);
    changed_ordinal[..8].copy_from_slice(&2_u64.to_le_bytes());
    assert_eq!(
        binding.ordinal(&URL_SAFE_NO_PAD.encode(changed_ordinal), 3),
        Err(Code::StaleCursor)
    );
    for ordinal in [0, 3, 4] {
        assert_eq!(
            binding.ordinal(&URL_SAFE_NO_PAD.encode(binding.cursor_bytes(ordinal)), 3),
            Err(Code::StaleCursor)
        );
    }
    for (principal, job, collection) in [
        ([9; 32], job, collection),
        (principal, Record { id: [9; 32], ..job }, collection),
        (
            principal,
            Record {
                revision: job.revision + 1,
                ..job
            },
            collection,
        ),
        (
            principal,
            job,
            Collection {
                key: changed_query,
                ..collection
            },
        ),
        (
            principal,
            job,
            Collection {
                key: changed_operation,
                ..collection
            },
        ),
        (
            principal,
            job,
            Collection {
                limit: collection.limit + 1,
                ..collection
            },
        ),
        (
            principal,
            job,
            Collection {
                kind: Kind::Entry,
                ..collection
            },
        ),
    ] {
        assert_eq!(
            Binding::new(collection, principal, job).ordinal(&cursor, 3),
            Err(Code::StaleCursor)
        );
    }
}

#[cfg(all(test, windows))]
#[test]
fn replaced_index_rejects_transposed_slots_and_reopens_original_pages() {
    use super::test_node::open_node;
    use crate::local::journal::storage::TestTree;

    let tree = TestTree::new();
    let data = tree.root();
    let mut jobs = Jobs::open(&data).unwrap();
    let principal = principal_key("operator");
    let collection = Collection {
        kind: Kind::Metric,
        limit: 1,
        key: [7; 32],
    };
    let node = open_node(&tree.0.join("chain"));
    let pin = node.read(Select::Head).unwrap();
    let snapshot = pin.snapshot();
    let job = Record {
        collection: Some(collection),
        at: pin.at().into(),
        genesis: pin.genesis().hash(),
        head: snapshot.head.into(),
        split_id: snapshot.split_id,
        revision: snapshot.revision,
        done: 3,
        total: 3,
        ..super::tests::fixture_record()
    };
    let items = [0, 1, 2].map(|ordinal| {
        object([
            ("at", branch::at_value(job.at.into())),
            ("name", Value::String("fixture".to_owned())),
            ("unit", Value::String("count".to_owned())),
            ("value", Value::String(ordinal.to_string())),
        ])
    });
    let stream = Stream::new(Binding::new(collection, principal, job), &items);
    let measured = Allowance::measure().unwrap();
    let Prepared {
        output,
        raw,
        mut trailer,
        ..
    } = stream
        .prepare(job.at.into(), &mut measured.clone())
        .unwrap();
    let mut framed = Framed {
        stream: &stream,
        slots: trailer[INDEX_HEADER..].as_chunks::<INDEX_SLOT>().0.iter(),
        ordinal: 0,
        bytes: io::Cursor::new(Vec::new()),
    };
    let mut pages = Vec::new();
    framed.read_to_end(&mut pages).unwrap();
    {
        let mut scope = jobs.objects.scoped_job(principal, &pin);
        scope
            .import(
                output.descriptor.typed(ARTIFACT).unwrap(),
                &mut raw.as_slice(),
            )
            .unwrap();
        scope
            .import(output.page.typed(OUTPUT).unwrap(), &mut pages.as_slice())
            .unwrap();
    }
    jobs.objects.sync_jobs().unwrap();
    let stamps = [
        jobs.verified_copy(job.scope(principal), ARTIFACT, output.descriptor)
            .unwrap()
            .unwrap(),
        jobs.verified_copy(job.scope(principal), OUTPUT, output.page)
            .unwrap()
            .unwrap(),
    ];
    let stamps = stamp_bytes(stamps);
    trailer[..STAMP_BYTES].copy_from_slice(&stamps);
    trailer[STAMP_BYTES..INDEX_HEADER]
        .copy_from_slice(stream.binding.index_tag(output, None, &stamps).as_bytes());
    let job = Record {
        state: State::Complete(output),
        ..job
    };
    jobs.save_indexed(
        principal,
        job,
        false,
        measured,
        &mut measured.clone(),
        &trailer,
    )
    .unwrap();
    let binding = Binding::new(collection, principal, job);
    let cursor = URL_SAFE_NO_PAD.encode(binding.cursor_bytes(1));
    assert_eq!(
        (
            CURSOR_BYTES,
            cursor.len(),
            STAMP_BYTES,
            INDEX_HEADER,
            INDEX_SLOT
        ),
        (40, 54, 64, 96, 80)
    );
    assert_eq!(binding.ordinal(&cursor, 3), Ok(1));

    let read = |jobs: &Jobs, ordinal| {
        let entry = jobs.entry((principal, job.id)).unwrap();
        jobs.indexed_page(
            principal,
            entry,
            output,
            (&binding, ordinal),
            &mut measured.clone(),
        )
    };
    let visits = records::VISITS.get();
    let original = read(&jobs, 1).unwrap();
    assert_eq!(records::VISITS.get(), visits);
    assert_eq!(
        original.get("items").unwrap().as_array(),
        Some(&items[1..2])
    );
    let scope = records::principal_dir(&jobs.dir, principal, false)
        .unwrap()
        .unwrap();
    let mut original_record = Vec::new();
    records::open_record(&jobs.dir, principal, job.id)
        .unwrap()
        .read_to_end(&mut original_record)
        .unwrap();
    let mut changed = original_record.clone();
    let start = changed.len() - trailer.len();
    let (_, slots) = changed[start..].split_at_mut(INDEX_HEADER);
    let (slots, remainder) = slots.as_chunks_mut::<INDEX_SLOT>();
    assert!(remainder.is_empty());
    slots.swap(1, 2);
    records::publish(&scope, principal, job.id, &changed, false)
        .map_err(|error| error.source)
        .unwrap();
    assert_eq!(read(&jobs, 1), Err(Code::Unverified));
    assert!(read(&jobs, 0).is_ok());
    records::publish(&scope, principal, job.id, &original_record, false)
        .map_err(|error| error.source)
        .unwrap();
    drop(jobs);
    let jobs = Jobs::open(&data).unwrap();
    assert_eq!(read(&jobs, 1), Ok(original));
    assert_eq!(
        jobs.checked_result(
            principal,
            jobs.entry((principal, job.id)).unwrap(),
            Some((false, 0, pages.len())),
            &mut measured.clone(),
        ),
        Ok(pages)
    );

    for size in [
        STORED_PAGE_BYTES - 1,
        STORED_PAGE_BYTES,
        STORED_PAGE_BYTES + 1,
    ] {
        assert_eq!(
            page_size(size as u64),
            if size <= STORED_PAGE_BYTES {
                Ok(size as u32)
            } else {
                Err(Code::TooLarge)
            }
        );
    }
}
