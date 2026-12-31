//! Durable local job progress and reopening of frozen paged results.

use std::{
    cell::Cell,
    io::{self, Read},
    num::NonZeroU64,
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_exam::CatalogSource;
use nacre_order::node::{At, BranchSnapshot, Coordinator, ReadPin, Select};
use serde::{Deserialize, Serialize};
#[cfg(all(test, unix))]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};

use super::chain_history;

use crate::failure::{Failure, RefusalReason, with_request_refusal};

use super::{
    admit::{Hosting, JobBinding},
    auth::{Auth, Invoker},
    branch,
    codec::{OperationCodec, STORED_PAGE_BYTES, Value, decode_document, encode_document},
    journal::{
        GrantId,
        storage::{Directory, PrivateFile, sync_dir},
    },
    launch_job,
    manifest::{
        Operation,
        schema::{ACTIVE_JOBS, Code, READ_BYTES, READ_MIN, RETAINED_JOBS},
    },
    objects::{BALANCE_PROOF, ObjectStore, Reference, job_scope},
    owners::{Context, api_hasher},
    roots::Root,
};

type Result<T> = std::result::Result<T, Code>;
const OUTPUT: &str = "Page<Metric>";
const ARTIFACT: &str = "Artifact";
const RELEASE: &str = "Release";
const PATCH: &str = "Patch";
const EXPORT_INDEX: &str = "ExportIndex";
const VERDICT: &str = "Verdict";
const STAGED: &str = "jobs.next";
const VERIFY_CHUNK: u64 = 8192;
#[path = "jobs/import.rs"]
mod import;
mod index;
pub(crate) mod operations;
#[path = "jobs/pages.rs"]
mod pages;
mod records;
pub(super) mod resources;

pub(in crate::local) use import::BuildWorkspace;
use index::{Entry, Index, JobKey, Lineage};
pub(crate) use pages::Collection;
pub(crate) use records::CheckInput;
pub(super) use resources::Allowance;
use resources::{buffer, reserve_disk};

/// A prepared model version, activated at the job's branch commit.
type PreparedModel = nacre_store::PreparedVersion;

#[cfg_attr(
    windows,
    allow(
        clippy::large_enum_variant,
        reason = "A Windows store handle is larger; the value lives on the stack for one finish"
    )
)]
enum Finish<'a> {
    Page(&'a [u8]),
    Release(&'a [u8]),
    Publication {
        kind: &'static str,
        raw: &'a [u8],
        root: Option<&'a Root>,
    },
    ModelUpdate(&'a [u8], PreparedModel),
    ExportIndex(&'a [u8], &'a nacre_store::Manifest),
    Verdict(&'a [u8]),
    Id(&'a [u8]),
    Completion {
        prompt: &'a [u8],
        generation: &'a [u8],
        raw: &'a [u8],
    },
    ScheduledVerdict {
        raw: &'a [u8],
        measured: u64,
        teacher: Option<TeacherCheck>,
    },
}

/// Original ceilings for the admitted job. The admission journal owns all
/// debits and remains the source of truth for consumed allowance.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Caps {
    pub requests: u32,
    pub fee_cap: u128,
    pub spend_cap: u128,
    pub expiry: Option<u64>,
}

// Keep the v2 record's JSON numbers while storing the amounts without their
// u128 alignment padding in the resident job index.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(from = "Caps", into = "Caps")]
struct StoredCaps {
    requests: u32,
    fee_cap: [u8; 16],
    spend_cap: [u8; 16],
    expiry: Option<u64>,
}

impl From<Caps> for StoredCaps {
    fn from(caps: Caps) -> Self {
        Self {
            requests: caps.requests,
            fee_cap: caps.fee_cap.to_le_bytes(),
            spend_cap: caps.spend_cap.to_le_bytes(),
            expiry: caps.expiry,
        }
    }
}

impl From<StoredCaps> for Caps {
    fn from(caps: StoredCaps) -> Self {
        Self {
            requests: caps.requests,
            fee_cap: u128::from_le_bytes(caps.fee_cap),
            spend_cap: u128::from_le_bytes(caps.spend_cap),
            expiry: caps.expiry,
        }
    }
}

#[cfg(test)]
impl PartialEq<Caps> for StoredCaps {
    fn eq(&self, caps: &Caps) -> bool {
        Caps::from(*self) == *caps
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Point {
    network: u32,
    fork: u32,
    height: u64,
    block_id: Hash,
}

impl From<At> for Point {
    fn from(at: At) -> Self {
        Self {
            network: at.network,
            fork: at.fork,
            height: at.height,
            block_id: at.block_id,
        }
    }
}

impl From<Point> for At {
    fn from(point: Point) -> Self {
        Self {
            network: point.network,
            fork: point.fork,
            height: point.height,
            block_id: point.block_id,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ObjectRef {
    id: Hash,
    bytes: u64,
}

impl From<Reference> for ObjectRef {
    fn from(reference: Reference) -> Self {
        Self {
            id: reference.id(),
            bytes: reference.bytes(),
        }
    }
}

impl ObjectRef {
    fn typed(self, kind: &str) -> Result<Reference> {
        Reference::declared(kind, self.bytes, self.id)
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Output {
    descriptor: ObjectRef,
    page: ObjectRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parts: Option<NonZeroU64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ChatObjects {
    prompt: ObjectRef,
    generation: ObjectRef,
}

impl ChatObjects {
    fn objects(self) -> [(&'static str, ObjectRef); 2] {
        [("ChatPrompt", self.prompt), ("Generation", self.generation)]
    }
}

#[derive(Clone, Copy)]
struct StoredCode(Code);

impl Serialize for StoredCode {
    fn serialize<S: serde::Serializer>(&self, output: S) -> std::result::Result<S::Ok, S::Error> {
        output.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for StoredCode {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let code = String::deserialize(input)?;
        Code::parse(&code)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("invalid job error"))
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum State {
    Running,
    Prepared(Output),
    Complete(Output),
    Cancelled(Option<Output>),
    Queued,
    Failed,
    #[serde(alias = "ImportFailed")]
    FailedWithCode(StoredCode),
    CheckQueued,
    CheckRunning,
    CheckPrepared(Output),
}

impl State {
    fn active(self) -> bool {
        matches!(
            self,
            Self::Queued
                | Self::Running
                | Self::Prepared(_)
                | Self::CheckQueued
                | Self::CheckRunning
                | Self::CheckPrepared(_)
        )
    }

    fn scheduled_check(self) -> bool {
        matches!(
            self,
            Self::CheckQueued | Self::CheckRunning | Self::CheckPrepared(_)
        )
    }

    fn live_output(self) -> Option<Output> {
        match self {
            Self::Prepared(output) | Self::CheckPrepared(output) | Self::Complete(output) => {
                Some(output)
            }
            _ => None,
        }
    }

    fn output(self) -> Option<Output> {
        match self {
            Self::Cancelled(output) => output,
            _ => self.live_output(),
        }
    }
}

/// Keep a thin reference in the resident index and write the operation name
/// to disk so records survive manifest reordering.
#[derive(Clone, Copy)]
struct OperationName(&'static Operation);

impl OperationName {
    fn parse(name: &str) -> Result<Self> {
        Ok(Self(OperationCodec::new(name)?.operation()))
    }
}

impl Serialize for OperationName {
    fn serialize<S: serde::Serializer>(&self, output: S) -> std::result::Result<S::Ok, S::Error> {
        output.serialize_str(self.0.name)
    }
}

impl<'de> Deserialize<'de> for OperationName {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::parse(&name).map_err(|_| serde::de::Error::custom("unknown job operation"))
    }
}

pub(crate) struct JobStart(JobBinding, Option<&'static str>, Option<CheckBuild>);

impl From<JobBinding> for JobStart {
    fn from(binding: JobBinding) -> Self {
        Self(binding, None, None)
    }
}

impl From<(JobBinding, &'static str)> for JobStart {
    fn from((binding, operation): (JobBinding, &'static str)) -> Self {
        Self(binding, Some(operation), None)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: Hash,
    grant: Option<Hash>,
    hosted: bool,
    at: Point,
    genesis: Hash,
    head: Point,
    split_id: Hash,
    revision: u64,
    caps: StoredCaps,
    done: u64,
    total: u64,
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collection: Option<Collection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imported: Option<import::Imported>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    verified_build: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    teacher_review: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    teacher_check: Option<TeacherCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verification: Option<super::Verification>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    follows_branch: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    chat: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    check_has_tips: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation: Option<OperationName>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckBuild {
    job: Hash,
    review: Hash,
}

impl Record {
    fn check_review(&self) -> Option<Hash> {
        if self.operation() == Some(super::source::WORK_CHECK_LOCAL) {
            self.teacher_review
        } else {
            None
        }
    }

    fn operation(&self) -> Option<&'static str> {
        if let Some(operation) = self.operation {
            Some(operation.0.name)
        } else if self.verified_build {
            Some(crate::agent::build::OPERATION)
        } else if self.imported.is_some() {
            Some("jobs/import")
        } else if self.chat {
            Some("chat/complete")
        } else if self.follows_branch {
            Some("model/follow")
        } else if self
            .collection
            .is_some_and(|collection| collection.is_agent())
        {
            Some(crate::agent::jobs::START)
        } else {
            None
        }
    }

    fn scope(&self, principal: Hash) -> Hash {
        job_scope(principal, self.genesis, self.at.into())
    }

    fn chat_scope(&self, principal: Hash) -> Hash {
        super::objects::chat_scope(self.scope(principal), self.id)
    }

    fn domain(&self) -> (u32, u32) {
        // Proof imports keep their admission domain when their output is
        // anchored to a checked point across a fork activation.
        let point = if self.operation() == Some(super::chat::OPERATION)
            || self.imported.is_some_and(import::Imported::has_endpoint)
        {
            self.head
        } else {
            self.at
        };
        (point.network, point.fork)
    }

    fn binding(&self) -> Result<JobBinding> {
        let (network, fork) = self.domain();
        Ok(JobBinding {
            id: self.id,
            net: Net::new(network, fork).map_err(|_| Code::Unverified)?,
            grant: self.grant.map(GrantId),
            hosting: if self.hosted {
                Hosting::Hosted
            } else {
                Hosting::Standalone
            },
        })
    }

    fn check(&self) -> Result<()> {
        self.binding()?;
        if self.follows_branch
            && (self.grant.is_none()
                || self.hosted
                || self.collection.is_some()
                || self.imported.is_some())
        {
            return Err(Code::Unverified);
        }
        if self.done > self.total
            || matches!(self.state, State::Queued) && self.done != 0
            || matches!(self.state, State::Complete(_)) && self.done != self.total
            || self.at.height > self.head.height
            || self.at.network != self.head.network
            || Net::new(self.head.network, self.head.fork).is_err()
            || self.at.height == self.head.height && self.at != self.head
            || self.verification.is_some()
                && !matches!(
                    self.state,
                    State::FailedWithCode(StoredCode(Code::Unverified))
                )
            || self.verified_build && self.imported.is_none()
            || self.teacher_review.is_some()
                && (self.hosted
                    || self.grant.is_none()
                    || !self.verified_build && self.check_review().is_none())
            || self.teacher_check.is_some()
                && (self.operation() != Some(super::source::WORK_CHECK_LOCAL)
                    || self.hosted
                    || self.grant.is_none()
                    || self.kind() != VERDICT)
            || self
                .check_review()
                .zip(self.teacher_check)
                .is_some_and(|(review, checked)| review != checked.review)
        {
            return Err(Code::Unverified);
        }
        if self.state.scheduled_check() {
            let prepared = matches!(self.state, State::CheckPrepared(_));
            if self.grant.is_none()
                || self.hosted
                || self.verified_build
                || self.collection.is_some()
                || self.done != 0
                || prepared != (self.total != 0)
                || self.imported.map(import::Imported::kind) != prepared.then_some(VERDICT)
            {
                return Err(Code::Unverified);
            }
        }
        if let Some(collection) = self.collection {
            collection.check()?;
        }
        if self.chat && (self.state.output().is_none() || self.kind() != "Completion") {
            return Err(Code::Unverified);
        }
        if let Some(imported) = self.imported {
            if self.collection.is_some() {
                return Err(Code::Unverified);
            }
            return imported.check(self);
        }
        if let Some(output) = self.state.output() {
            if self.collection.is_some() != output.parts.is_some() {
                return Err(Code::Unverified);
            }
            let parts = output.parts.map_or(1, NonZeroU64::get);
            let bytes = u128::from(output.page.bytes);
            if bytes < 4 * u128::from(parts)
                || bytes > (STORED_PAGE_BYTES as u128 + 4) * u128::from(parts)
                || output.descriptor
                    != typed_descriptor(self.at.into(), output.page, self.kind(), parts)?.0
            {
                return Err(Code::Unverified);
            }
        }
        Ok(())
    }

    fn kind(&self) -> &'static str {
        if let Some(imported) = self.imported {
            return imported.kind();
        }
        self.collection.map_or(OUTPUT, Collection::kind)
    }

    fn trailer_len(&self) -> Result<u64> {
        match self.state {
            _ if self.chat => Ok(records::CHAT_OUTPUT_BYTES as u64),
            State::Complete(Output {
                parts: Some(parts), ..
            }) if self.collection.is_some() => pages::index_len(parts.get()),
            state if state.scheduled_check() => Ok(records::check_input_bytes(
                self.check_has_tips,
                self.check_review().is_some(),
            )),
            _ => Ok(0),
        }
    }

    fn cancelled(self) -> Self {
        Self {
            state: State::Cancelled(self.state.live_output()),
            ..self
        }
    }

    fn check_expiry<S: CatalogSource, D: Clone>(&self, node: &Coordinator<S, D>) -> Result<()> {
        if let Some(end) = self.caps.expiry {
            let height = node
                .read(Select::Height(0))
                .map_err(|error| branch::read_code(&error))?
                .snapshot()
                .head
                .height;
            if height >= end {
                return Err(Code::Expired);
            }
        }
        Ok(())
    }

    fn pin<'a, S: CatalogSource, D: Clone>(
        &self,
        node: &'a Coordinator<S, D>,
    ) -> Result<ReadPin<'a, D>> {
        let snapshot = BranchSnapshot {
            head: self.head.into(),
            split_id: self.split_id,
            revision: self.revision,
        };
        let pin = if self.follows_branch {
            node.read(Select::Head)
        } else if self.operation() == Some(super::chat::OPERATION) {
            node.read(Select::At(self.at.into()))
        } else {
            node.read_on(snapshot, Select::At(self.at.into()))
        }
        .map_err(|error| branch::read_code(&error))?;
        if pin.genesis().hash() != self.genesis
            || self.follows_branch
                && (pin.at().network, pin.at().fork) != (self.at.network, self.at.fork)
        {
            return Err(Code::WrongBranch);
        }
        Ok(pin)
    }
}

/// Failed saves of a stopped worker's pause, its own save included (spec 12 §5).
const PAUSE_ATTEMPTS: u32 = 12;

/// A worker that exited while its job's record may still name this session.
struct Stopped {
    key: JobKey,
    /// Worker passes since the last failed save.
    passes: u32,
    attempts: u32,
}

impl Stopped {
    /// The next save waits twice as many passes as the one before it.
    fn due(&self) -> bool {
        self.attempts < PAUSE_ATTEMPTS && self.passes >= 1 << (self.attempts - 1)
    }
}

/// The object-store writer lock also covers record publication and reclamation.
pub(crate) struct Jobs {
    data: Root,
    objects: ObjectStore,
    dir: Directory,
    session: String,
    index: Index,
    // If the full index exceeds current headroom, recover one principal at a
    // time. Keep reporting the whole store's reopen demand in this mode.
    scoped_reopen: bool,
    // Preserve the full-open growth guard when an already running store drops
    // its index. A cold scoped open has no validated whole-store usage.
    full_usage: Option<records::Usage>,
    /// Workers that exited before their job's pause was saved (spec 12 §5).
    stopped: Vec<Stopped>,
    #[cfg(test)]
    fixture_creation: bool,
    #[cfg(test)]
    fail_before_complete: bool,
    #[cfg(test)]
    pub(super) interrupt_model_update: bool,
    /// Fail the Complete save of a publication job once its release reached
    /// the host publication point.
    #[cfg(test)]
    pub(super) fail_after_publication: bool,
    /// Fill the volume once a publication job's release reached the host
    /// publication point. Record saves fail until `free_test_disk`.
    #[cfg(test)]
    pub(super) fill_after_publication: bool,
    /// Fail a result's descriptor install after its page install.
    #[cfg(test)]
    pub(super) fail_before_descriptor: bool,
    #[cfg(test)]
    fail_import_after_copy: bool,
    #[cfg(test)]
    fail_import_copy_at: Option<u64>,
    #[cfg(test)]
    fail_after_rename: bool,
    #[cfg(test)]
    fail_after_first_unlink: Cell<bool>,
    #[cfg(test)]
    test_allowance: Option<Allowance>,
}

impl Jobs {
    pub(crate) fn open_checked(data: &Root) -> std::result::Result<Self, Failure> {
        Self::open_measured(data, Allowance::measure_checked()?, draw_session)
    }

    #[cfg(test)]
    pub(crate) fn open(data: &Root) -> Result<Self> {
        Self::open_with(data, Allowance::measure()?)
    }

    #[cfg(test)]
    fn open_with(data: &Root, allowance: Allowance) -> Result<Self> {
        let mut jobs =
            Self::open_measured(data, allowance, draw_session).map_err(Failure::request_code)?;
        jobs.fixture_creation = true;
        Ok(jobs)
    }

    fn open_measured(
        data: &Root,
        allowance: Allowance,
        draw: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> std::result::Result<Self, Failure> {
        let (objects, reason) = with_request_refusal(|| ObjectStore::open(data));
        let objects = objects.map_err(|code| refusal(code, reason))?;
        let dir = records::open_layout(data, objects.directory())?;
        let mut session = [0; 16];
        draw(&mut session).map_err(storage_failure)?;
        let session = format!("{:032x}", u128::from_le_bytes(session));
        let mut remaining = allowance;
        #[cfg(windows)]
        let ledger = launch_job::lock_ledger(data)?;
        let (index, scoped_reopen) = match records::load_checked(
            &dir,
            objects.directory(),
            None,
            &session,
            &mut remaining,
        ) {
            Ok(index) => (index, false),
            Err(records::LoadError::Record(
                Code::LimitExceeded | Code::Unverified | Code::PermissionDenied,
            )) => (Index::default(), true),
            Err(error) => return Err(error.into()),
        };
        #[cfg(windows)]
        drop(ledger);
        let mut jobs = Self {
            data: data.clone(),
            objects,
            dir,
            session,
            index,
            scoped_reopen,
            full_usage: None,
            stopped: Vec::new(),
            #[cfg(test)]
            fixture_creation: false,
            #[cfg(test)]
            fail_before_complete: false,
            #[cfg(test)]
            interrupt_model_update: false,
            #[cfg(test)]
            fail_after_publication: false,
            #[cfg(test)]
            fill_after_publication: false,
            #[cfg(test)]
            fail_before_descriptor: false,
            #[cfg(test)]
            fail_import_after_copy: false,
            #[cfg(test)]
            fail_import_copy_at: None,
            #[cfg(test)]
            fail_after_rename: false,
            #[cfg(test)]
            fail_after_first_unlink: Cell::new(false),
            #[cfg(test)]
            test_allowance: None,
        };
        let (recovered, reason) =
            with_request_refusal(|| jobs.recover_cancellations(&jobs.index, &mut remaining));
        match (recovered, reason) {
            (Ok(()), _) => {}
            (Err(Code::LimitExceeded), None) => jobs.enter_scoped_mode(),
            (Err(code), reason) => return Err(refusal(code, reason)),
        }
        Ok(jobs)
    }

    #[cfg(test)]
    pub(crate) fn with_test_disk<T>(blocks: u64, inodes: u64, run: impl FnOnce() -> T) -> T {
        resources::TEST_DISK.set(Some((blocks, inodes)));
        let result = run();
        resources::TEST_DISK.set(None);
        result
    }

    /// End a full volume left by `fill_after_publication`.
    #[cfg(test)]
    pub(super) fn free_test_disk() {
        resources::TEST_DISK.set(None);
    }

    /// Drop the index as an uncertain record write does, so the next
    /// operation reloads it from the records.
    #[cfg(test)]
    pub(super) fn drop_index(&mut self) {
        self.index = Index::default();
        self.scoped_reopen = true;
        self.full_usage = None;
    }

    /// The failed pause saves of each stopped worker (spec 12 §5).
    #[cfg(test)]
    pub(super) fn pause_attempts(&self) -> Vec<u32> {
        self.stopped
            .iter()
            .map(|stopped| stopped.attempts)
            .collect()
    }

    /// Whether a Prepared job still has its page and descriptor files, or
    /// `None` when the job is not Prepared.
    #[cfg(test)]
    pub(super) fn prepared_copies(&mut self, principal: &str, id: Hash) -> Option<[bool; 2]> {
        let owner = principal_key(principal);
        self.with_writable_index(owner, |jobs, _, _| {
            let job = jobs.entry((owner, id))?.record;
            let State::Prepared(output) = job.state else {
                return Ok(None);
            };
            let scope = job.scope(owner);
            let present = |kind, object: ObjectRef| {
                Ok::<_, Code>(jobs.objects.open_job(scope, object.typed(kind)?).is_ok())
            };
            Ok(Some([
                present(job.kind(), output.page)?,
                present(ARTIFACT, output.descriptor)?,
            ]))
        })
        .unwrap()
    }

    pub(super) fn stored_slots(
        data: &Root,
        principal: Hash,
    ) -> std::result::Result<(usize, usize), Failure> {
        let objects = match data.open_objects_dir() {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(error) => return Err(storage_failure(error)),
        };
        records::stored_slots(&objects, principal, &mut Allowance::measure_checked()?)
            .map_err(Failure::from)
    }

    pub(crate) fn publisher_mut(&mut self) -> &mut ObjectStore {
        &mut self.objects
    }

    pub(crate) fn publisher(&self) -> &ObjectStore {
        &self.objects
    }

    /// Byte operations and buffer/index bytes to load all metadata when the
    /// current open had to fall back to scoped recovery.
    pub(crate) fn reopen_requirement(&self) -> Result<Option<(u64, u64)>> {
        if self.scoped_reopen {
            let needed = records::usage(&self.dir)?.needed()?;
            return Ok(Some((needed.work, needed.memory)));
        }
        Ok(None)
    }

    fn recover_cancellations(&self, index: &Index, allowance: &mut Allowance) -> Result<()> {
        // Reclamation is idempotent if a cancellation was interrupted.
        let mut reclaimed = false;
        for (&(principal, _), entry) in index.entries() {
            if let State::Cancelled(Some(output)) = entry.record.state {
                if !reclaimed {
                    allowance.charge(1, 0)?;
                }
                self.reclaim(index, principal, entry, output, allowance)?;
                reclaimed = true;
            }
        }
        if reclaimed {
            self.objects.sync_jobs()?;
        }
        Ok(())
    }

    /// Load the index from the records, as stored for this session. A
    /// stopped worker stays stopped although its record may still name this
    /// session (spec 12 §5).
    fn load_index(&self, principal: Option<Hash>, allowance: &mut Allowance) -> Result<Index> {
        let mut index = records::load(
            &self.dir,
            self.objects.directory(),
            principal,
            &self.session,
            allowance,
        )?;
        for stopped in &self.stopped {
            index.stop(stopped.key);
        }
        Ok(index)
    }

    fn enter_scoped_mode(&mut self) {
        self.full_usage = Some(self.index.usage());
        self.index = Index::default();
        self.scoped_reopen = true;
    }

    fn scoped_index(
        &mut self,
        principal: Hash,
        allowance: &mut Allowance,
    ) -> Result<Option<Index>> {
        if !self.scoped_reopen && self.index.usage().resident()? > allowance.memory {
            self.enter_scoped_mode();
        }
        if !self.scoped_reopen {
            allowance.memory -= self.index.usage().resident()?;
            return Ok(None);
        }
        #[cfg(windows)]
        let ledger = launch_job::lock_ledger(&self.data).map_err(Failure::request_code)?;
        let index = self.load_index(Some(principal), allowance)?;
        #[cfg(windows)]
        drop(ledger);
        self.recover_cancellations(&index, allowance)?;
        Ok(Some(index))
    }

    fn with_writable_index<T>(
        &mut self,
        principal: Hash,
        operation: impl FnOnce(&mut Self, Allowance, &mut Allowance) -> Result<T>,
    ) -> Result<T> {
        let measured = self.allowance()?;
        let mut remaining = measured;
        if !self.scoped_reopen && self.index.usage().resident()? > measured.memory {
            self.enter_scoped_mode();
        }
        if !self.scoped_reopen {
            return operation(self, measured, &mut remaining);
        }
        if self.full_usage.is_none() {
            #[cfg(windows)]
            let ledger = launch_job::lock_ledger(&self.data).map_err(Failure::request_code)?;
            let index = self.load_index(None, &mut remaining)?;
            #[cfg(windows)]
            drop(ledger);
            self.recover_cancellations(&index, &mut remaining)?;
            self.index = index;
            self.scoped_reopen = false;
            remaining.memory = measured.memory;
            return operation(self, measured, &mut remaining);
        }
        let usage = self.full_usage.ok_or(Code::LimitExceeded)?;
        usage.check(measured)?;
        self.index = self
            .scoped_index(principal, &mut remaining)?
            .ok_or(Code::Internal)?;
        let result = operation(self, measured, &mut remaining);
        self.index = Index::default();
        result
    }

    /// The operation owner calls this inside its admitted start. The binding
    /// and caps are those of that admission, and the pin is its checked At.
    pub(crate) fn start<D>(
        &mut self,
        binding: impl Into<JobStart>,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        total: u64,
    ) -> Result<()> {
        self.start_bound(
            binding.into(),
            principal,
            pin,
            (caps, total),
            (State::Running, None, &[], false),
        )
    }

    pub(crate) fn start_collection<D>(
        &mut self,
        binding: impl Into<JobStart>,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        total: u64,
        collection: Collection,
    ) -> Result<()> {
        self.start_bound(
            binding.into(),
            principal,
            pin,
            (caps, total),
            (State::Running, Some(collection), &[], false),
        )
    }

    /// Reserve a slot under the original admission before handing work to a
    /// queue. Its owner still admits each effect before moving it to Running.
    pub(crate) fn queue<D>(
        &mut self,
        binding: impl Into<JobStart>,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        total: u64,
        collection: Option<Collection>,
    ) -> Result<()> {
        self.start_bound(
            binding.into(),
            principal,
            pin,
            (caps, total),
            (State::Queued, collection, &[], false),
        )
    }

    pub(super) fn start_model_follow<D>(
        &mut self,
        binding: JobBinding,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
    ) -> Result<()> {
        self.start_bound(
            (binding, "model/follow").into(),
            principal,
            pin,
            (caps, 0),
            (State::Running, None, &[], true),
        )
    }

    /// Seal the exact reviewed payload reference with the admission and point.
    /// The result extent remains deferred until a worker measures its Verdict.
    pub(crate) fn queue_check<D>(
        &mut self,
        binding: impl Into<JobStart>,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        input: CheckInput,
    ) -> Result<()> {
        self.queue_check_for(binding, principal, pin, caps, input, None)
    }

    pub(crate) fn queue_check_for<D>(
        &mut self,
        binding: impl Into<JobStart>,
        principal: &str,
        pin: &ReadPin<'_, D>,
        caps: Caps,
        input: CheckInput,
        build: Option<crate::agent::build::Scope>,
    ) -> Result<()> {
        let payload = input.payload;
        if payload.bytes() == 0 || ObjectRef::from(payload).typed("EditPayload")? != payload {
            return Err(Code::InvalidArgument);
        }
        let mut start = binding.into();
        if let Some(build) = build {
            build.check_pin(pin)?;
            if build.principal != principal_key(principal) || build.job.grant != start.0.grant {
                return Err(Code::PermissionDenied);
            }
            start.2 = Some(CheckBuild {
                job: build.job.id,
                review: build.teacher_review.ok_or(Code::PermissionDenied)?,
            });
        }
        let trailer = records::check_trailer((input, start.2));
        self.start_bound(
            start,
            principal,
            pin,
            (caps, 0),
            (State::CheckQueued, None, &trailer, false),
        )
    }

    pub(crate) fn check_input<'a, S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        id: Hash,
        node: &'a Coordinator<S, D>,
    ) -> Result<(JobBinding, Caps, ReadPin<'a, D>, CheckInput)> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = if self.scoped_reopen {
            Some(self.load_index(Some(principal), &mut allowance)?)
        } else {
            allowance.memory = allowance
                .memory
                .checked_sub(self.index.usage().resident()?)
                .ok_or(Code::LimitExceeded)?;
            None
        };
        let entry = scoped
            .as_ref()
            .unwrap_or(&self.index)
            .entry((principal, id))?;
        let job = entry.record;
        if matches!(job.state, State::Cancelled(_)) {
            return Err(Code::Cancelled);
        }
        if !job.state.scheduled_check() {
            return Err(Code::StaleReference);
        }
        let pin = job.pin(node)?;
        let (input, _) =
            records::read_check_input(&self.dir, (principal, id), entry.bytes, &mut allowance)?;
        Ok((job.binding()?, job.caps.into(), pin, input))
    }

    /// The check owner calls this after fresh admission against the original
    /// binding. A different daemon session may claim the same admitted input.
    pub(crate) fn begin_check(&mut self, principal: &str, id: Hash) -> Result<()> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let entry = jobs.entry((principal, id))?;
            let mut job = entry.record;
            job.state = match job.state {
                State::CheckQueued => State::CheckRunning,
                State::CheckRunning | State::CheckPrepared(_) if entry.running => return Ok(()),
                State::CheckRunning | State::CheckPrepared(_) => job.state,
                State::Cancelled(_) => return Err(Code::Cancelled),
                _ => return Err(Code::StaleReference),
            };
            let input =
                records::read_check_input(&jobs.dir, (principal, id), entry.bytes, remaining)?;
            jobs.save_indexed(
                principal,
                job,
                true,
                measured,
                remaining,
                &records::check_trailer(input),
            )
        })
    }

    fn start_bound<D>(
        &mut self,
        JobStart(binding, operation, check_build): JobStart,
        principal: &str,
        pin: &ReadPin<'_, D>,
        (caps, total): (Caps, u64),
        (state, collection, trailer, follows_branch): (State, Option<Collection>, &[u8], bool),
    ) -> Result<()> {
        let job = Self::starting_record(
            JobStart(binding, operation, check_build),
            pin,
            (caps, total),
            (state, collection, trailer, follows_branch),
        )?;
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.index.check_start((principal, job.id))?;
            jobs.save_indexed(principal, job, true, measured, remaining, trailer)
        })
    }

    fn starting_record<D>(
        JobStart(binding, operation, check_build): JobStart,
        pin: &ReadPin<'_, D>,
        (caps, total): (Caps, u64),
        (state, collection, trailer, follows_branch): (State, Option<Collection>, &[u8], bool),
    ) -> Result<Record> {
        let at = pin.at();
        let snapshot = pin.snapshot();
        let admitted = if operation == Some(super::chat::OPERATION) {
            snapshot.head
        } else {
            at
        };
        if (admitted.network, admitted.fork) != (binding.net.network_id(), binding.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        Ok(Record {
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
            total,
            state,
            collection,
            imported: None,
            verified_build: false,
            teacher_review: check_build.map(|build| build.review),
            teacher_check: None,
            verification: None,
            follows_branch,
            chat: false,
            check_has_tips: state.scheduled_check()
                && trailer.len() as u64 == records::check_input_bytes(true, check_build.is_some()),
            operation: operation.map(OperationName::parse).transpose()?,
        })
    }

    pub(crate) fn begin(&mut self, principal: &str, id: Hash) -> Result<()> {
        self.transition_unprepared(principal, id, State::Running)
    }

    pub(super) fn check_running(&mut self, principal: &str, id: Hash) -> Result<()> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(principal, &mut allowance)?;
        let entry = scoped
            .as_ref()
            .unwrap_or(&self.index)
            .entry((principal, id))?;
        match entry.record.state {
            State::Running if entry.running => Ok(()),
            State::Cancelled(_) => Err(Code::Cancelled),
            _ => Err(Code::StaleReference),
        }
    }

    /// Move an active relay job whose starting head left selection to the
    /// current checked head in the same domain (spec 11 §6.3). A job whose head is
    /// still selected, or that is no longer active, is unchanged.
    pub(super) fn rebind_relay<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
    ) -> Result<()> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let entry = jobs.entry((principal, id))?;
            let mut job = entry.record;
            if !entry.running || !matches!(job.state, State::Queued | State::Running) {
                return Ok(());
            }
            match job.pin(node) {
                Err(Code::WrongBranch) => {}
                result => return result.map(drop),
            }
            let pin = node
                .read(Select::Head)
                .map_err(|error| branch::read_code(&error))?;
            let at = pin.at();
            if (at.network, at.fork, pin.genesis().hash())
                != (job.at.network, job.at.fork, job.genesis)
            {
                return Err(Code::WrongBranch);
            }
            let snapshot = pin.snapshot();
            job.at = at.into();
            job.head = snapshot.head.into();
            job.revision = snapshot.revision;
            job.split_id = snapshot.split_id;
            jobs.save(principal, job, true, measured, remaining)
        })
    }

    pub(crate) fn fail(&mut self, principal: &str, id: Hash, code: Code) -> Result<()> {
        self.transition_unprepared(principal, id, State::FailedWithCode(StoredCode(code)))
    }

    /// The worker's refusal for a publication job (spec 02 Local
    /// publication). Once its Prepared record exists, the host destination is
    /// reconciled by object ID before
    /// anything is reclaimed, independently of the job's own copies. A
    /// destination holding the object completes the job only when the job's
    /// page and descriptor also verify. Otherwise the job keeps its Prepared
    /// record and pauses, with nothing reclaimed. An unreadable destination,
    /// or a completion that cannot be saved, also pauses it. Only a
    /// destination without the object fails the job and reclaims its result.
    /// A worker that exits here without a saved pause is still reported
    /// paused, and later worker passes retry saving that pause (spec 12 §5).
    /// Returns whether the job is complete.
    pub(super) fn fail_publication(
        &mut self,
        principal: &str,
        id: Hash,
        code: Code,
        destination: Result<Option<Root>>,
    ) -> Result<bool> {
        let owner = principal_key(principal);
        let settled = self.with_writable_index(owner, |jobs, measured, remaining| {
            let job = jobs.entry((owner, id))?.record;
            let output = match job.state {
                State::Prepared(output) => output,
                // An uncertain Complete write that reached the record.
                State::Complete(_) => return Ok(Some(true)),
                _ => return Ok(None),
            };
            // Another publisher may have installed the same object while this
            // job's own copies are missing, so the host is checked alone.
            let hosted = destination.and_then(|root| match root {
                Some(root) => jobs.hosted(&root, job.kind(), output.page),
                None => Ok(None),
            });
            match hosted {
                Ok(None) => {
                    // The host never received this job's object.
                    let failed = Record {
                        state: State::FailedWithCode(StoredCode(code)),
                        imported: None,
                        ..job
                    };
                    jobs.save(owner, failed, false, measured, remaining)?;
                    jobs.reclaim_pair(&jobs.index, owner, &job, output)?;
                    jobs.objects.sync_jobs()?;
                    return Ok(Some(false));
                }
                Ok(Some(raw)) if jobs.holds_output(job.scope(owner), job.kind(), output, &raw) => {
                    let complete = Record {
                        done: job.total,
                        state: State::Complete(output),
                        ..job
                    };
                    match jobs
                        .objects
                        .sync_jobs()
                        .and_then(|()| jobs.save(owner, complete, false, measured, remaining))
                    {
                        Ok(()) => return Ok(Some(true)),
                        // An uncertain write dropped the index. The reload
                        // reads whichever record reached the disk.
                        Err(error) if jobs.entry((owner, id)).is_err() => return Err(error),
                        Err(_) => {}
                    }
                }
                // The host holds the object but a local copy does not verify.
                Ok(Some(_)) | Err(_) => {}
            }
            // Pause with the Prepared record kept, for an explicit retry.
            jobs.save(owner, job, false, measured, remaining)?;
            Ok(Some(false))
        });
        let settled = match settled {
            Ok(Some(complete)) => return Ok(complete),
            Ok(None) => self.fail(principal, id, code).map(|()| false),
            Err(error) => Err(error),
        };
        if settled.is_err() {
            self.stop_worker((owner, id));
        }
        settled
    }

    /// The verified host copy of this job's `page` under its object ID
    /// (spec 02 Local publication): canonical bytes of the job's kind whose
    /// store ID is the page ID. A missing entry or other bytes under that name
    /// is `None`.
    fn hosted(&self, root: &Root, kind: &str, page: ObjectRef) -> Result<Option<Vec<u8>>> {
        let name = blake3::Hash::from_bytes(page.id).to_hex();
        let raw = match super::private::read(root, name.as_str(), page.bytes) {
            Ok(raw) => raw,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::FileTooLarge
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(super::source::install::publication::io_code(error)),
        };
        let id = match kind {
            RELEASE => nacre_store::Release::decode(&raw)
                .ok()
                .filter(|release| release.encode()[..] == raw[..])
                .map(|release| release.id()),
            PATCH => nacre_store::Patch::decode(&raw)
                .ok()
                .filter(|patch| patch.encode().is_ok_and(|bytes| bytes == raw))
                .map(|patch| patch.id()),
            _ => None,
        };
        Ok((raw.len() as u64 == page.bytes && id == Some(page.id)).then_some(raw))
    }

    /// Whether both of the job's own result objects verify: the page equals
    /// the verified host bytes `raw` and the descriptor checks by its ID. A
    /// missing, damaged or unreadable copy does not.
    fn holds_output(&self, scope: Hash, kind: &str, output: Output, raw: &[u8]) -> bool {
        let page = || -> Result<bool> {
            let file = match self.objects.open_job(scope, output.page.typed(kind)?) {
                Ok(file) => file,
                Err(Code::NotFound) => return Ok(false),
                Err(error) => return Err(error),
            };
            Stamp::of(&file, output.page.bytes)?;
            let mut own = buffer(raw.len())?;
            file.read_exact_at(&mut own, 0).map_err(object_read)?;
            Ok(own == raw)
        };
        page().unwrap_or(false)
            && self
                .available_copy(scope, ARTIFACT, output.descriptor)
                .unwrap_or(false)
    }

    /// Report a job paused whose worker exited before its pause was saved
    /// (spec 12 §5). Its record may still name this session, so the mark is kept
    /// apart from the index and applied again whenever the index is
    /// reloaded. Worker passes retry the save through [`Self::retry_pauses`].
    fn stop_worker(&mut self, key: JobKey) {
        self.index.stop(key);
        if self.stopped.iter().all(|stopped| stopped.key != key)
            && self.stopped.try_reserve(1).is_ok()
        {
            self.stopped.push(Stopped {
                key,
                passes: 0,
                attempts: 1,
            });
        }
    }

    /// Retry saving the pause of each stopped worker (spec 12 §5). The model
    /// worker calls this on every pass. Attempts back off, 1, 2, 4, …
    /// passes apart, and end after [`PAUSE_ATTEMPTS`] failed saves. A saved
    /// record, or a job that is gone or no longer active, clears the mark.
    /// The index reports the job paused in every case.
    pub(in crate::local) fn retry_pauses(&mut self) {
        let mut at = 0;
        while let Some(stopped) = self.stopped.get_mut(at) {
            stopped.passes = stopped.passes.saturating_add(1);
            if !stopped.due() {
                at += 1;
                continue;
            }
            let key = stopped.key;
            let saved = self.with_writable_index(key.0, |jobs, measured, remaining| {
                let job = match jobs.entry(key) {
                    Ok(entry) => entry.record,
                    Err(Code::NotFound) => return Ok(()),
                    Err(error) => return Err(error),
                };
                if job.state.active() {
                    jobs.save(key.0, job, false, measured, remaining)?;
                }
                Ok(())
            });
            // A published record already cleared its own mark.
            match self.stopped.get_mut(at) {
                Some(stopped) if stopped.key == key => {
                    if saved.is_ok() {
                        self.stopped.remove(at);
                    } else {
                        stopped.attempts += 1;
                        stopped.passes = 0;
                        at += 1;
                    }
                }
                _ => {}
            }
        }
    }

    /// Fail a job whose cause has no interface code, such as a lost runner.
    pub(crate) fn fail_uncoded(&mut self, principal: &str, id: Hash) -> Result<()> {
        self.transition_unprepared(principal, id, State::Failed)
    }

    fn transition_unprepared(&mut self, principal: &str, id: Hash, state: State) -> Result<()> {
        let verification = match state {
            State::FailedWithCode(StoredCode(Code::Unverified)) => crate::failure::verification(),
            _ => None,
        };
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let entry = jobs.entry((principal, id))?;
            if !entry.running
                || !matches!(
                    (entry.record.state, state),
                    (
                        State::Queued,
                        State::Running | State::Failed | State::FailedWithCode(_)
                    ) | (
                        State::Running | State::CheckQueued | State::CheckRunning,
                        State::Failed | State::FailedWithCode(_)
                    )
                )
            {
                return Err(Code::StaleReference);
            }
            let job = Record {
                state,
                verification,
                ..entry.record
            };
            jobs.save(principal, job, state.active(), measured, remaining)
        })
    }

    pub(crate) fn advance<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        done: u64,
    ) -> Result<()> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let entry = jobs.entry((principal, id))?;
            let mut job = entry.record;
            if !matches!(job.state, State::Running) || !entry.running {
                return Err(Code::StaleReference);
            }
            job.pin(node)?;
            job.check_expiry(node)?;
            if !(job.done..=job.total).contains(&done) {
                return Err(Code::InvalidArgument);
            }
            if done == job.done {
                return Ok(());
            }
            job.done = done;
            jobs.save(principal, job, true, measured, remaining)
        })
    }

    /// Called by the owner after admission of jobs/cancel.
    pub(crate) fn cancel(&mut self, principal: &str, id: Hash) -> Result<bool> {
        let measured = self.allowance()?;
        let mut allowance = measured;
        if !self.scoped_reopen && self.index.usage().needed()?.memory > allowance.memory {
            self.enter_scoped_mode();
        }
        let principal = principal_key(principal);
        if records::pending_model_update(&self.dir)? == Some((principal, id)) {
            return Ok(false);
        }
        let scoped = self.scoped_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        let entry = index.entry((principal, id))?;
        let job = entry.record;
        if !job.state.active() {
            if scoped.is_none()
                && let State::Cancelled(Some(output)) = job.state
            {
                allowance.charge(1, 0)?;
                self.reclaim(index, principal, entry, output, &mut allowance)?;
                self.objects.sync_jobs()?;
            }
            return Ok(false);
        }

        let cancelled = job.cancelled();
        let output = cancelled.state.output();
        if output.is_some() {
            // Reserve the reference checks and directory sync before committing.
            allowance.charge(3 + 2 * u64::from(job.chat), 0)?;
        }
        let key = (principal, id);
        let chat = job
            .chat
            .then(|| records::read_chat_output(&self.dir, key, entry.bytes, &mut allowance))
            .transpose()?;
        let trailer = chat.map(records::chat_trailer);
        // Older records may predate the reserved cancellation padding.
        let len = records::size(principal, cancelled, None)?.max(entry.bytes);
        let usage = index.usage_after(key, len)?;
        let mut full_usage = self.full_usage;
        if len > entry.bytes {
            usage.check(measured)?;
            if let Some(full) = &mut full_usage {
                *full = full.grow(entry.bytes, len)?;
                full.check(measured)?;
            }
        }
        let bytes = records::encode_indexed(
            principal,
            cancelled,
            len,
            None,
            &mut allowance,
            trailer.as_ref().map_or(&[], |raw| raw.as_slice()),
        )?;
        let _ledger = self.lock_ledger()?;
        let dir = records::principal_dir(&self.dir, principal, false)?.ok_or(Code::Unverified)?;
        reserve_disk(&dir, &[len])?;
        self.publish(&dir, principal, id, &bytes)?;
        let mut scoped = scoped;
        let index = scoped.as_mut().unwrap_or(&mut self.index);
        index.apply(key, cancelled, false, len, usage);
        self.full_usage = full_usage;
        if let Some(output) = output {
            let index = scoped.as_ref().unwrap_or(&self.index);
            self.reclaim_pair(index, principal, &job, output)?;
            if let Some(chat) = chat {
                self.reclaim_chat(principal, &job, chat)?;
            }
            self.objects.sync_jobs()?;
        }
        Ok(true)
    }

    /// Freeze one final page. A prepared result can be recovered explicitly
    /// with the same bytes. Preparing or recovering bytes starts no job work.
    pub(crate) fn finish<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        page: &[u8],
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(principal, id, node, Finish::Page(page), measured, remaining)
        })
    }

    /// Finish an admitted check with its computed Verdict at the saved point.
    pub(crate) fn finish_verdict<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        verdict: &[u8],
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::Verdict(verdict),
                measured,
                remaining,
            )
        })
    }

    pub(super) fn finish_id<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        raw: &[u8],
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(principal, id, node, Finish::Id(raw), measured, remaining)
        })
    }

    pub(super) fn finish_chat<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        prompt: &[u8],
        generation: &[u8],
        completion: impl FnOnce(Reference) -> Result<Value>,
    ) -> Result<()> {
        let owner = principal_key(principal);
        self.with_writable_index(owner, |jobs, measured, remaining| {
            let bytes = generation.len() as u64;
            remaining.charge(bytes, 0)?;
            let digest = nacre_codec::h(nacre_codec::HashContext::InferOutput, generation);
            let reference = Reference::declared("Generation", bytes, digest)?;
            let raw = super::codec::encode_document(&completion(reference)?, "Completion")?;
            jobs.finish_indexed(
                owner,
                id,
                node,
                Finish::Completion {
                    prompt,
                    generation,
                    raw: &raw,
                },
                measured,
                remaining,
            )?;
            Ok(())
        })
    }

    pub(super) fn finish_release<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        release: &nacre_store::Release,
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::Release(&release.encode()),
                measured,
                remaining,
            )
        })
    }

    pub(super) fn finish_publication<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        (kind, raw): (&'static str, Vec<u8>),
        root: Option<&Root>,
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::Publication {
                    kind,
                    raw: &raw,
                    root,
                },
                measured,
                remaining,
            )
        })
    }

    pub(super) fn finish_model_update<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        release: &nacre_store::Release,
        prepared: nacre_store::PreparedVersion,
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::ModelUpdate(&release.encode(), prepared),
                measured,
                remaining,
            )
        })
    }

    /// Settle an interrupted activation before the installation can switch again.
    pub(super) fn recover_model_update(
        &mut self,
        installed: &std::path::Path,
        failure: Code,
    ) -> Result<Option<bool>> {
        use super::source::install::{open, store_failure};

        let Some((principal, id)) = records::pending_model_update(&self.dir)? else {
            return Ok(None);
        };
        let applied = self.with_writable_index(principal, |jobs, measured, remaining| {
            let job = jobs.entry((principal, id))?.record;
            let output = match job.state {
                State::Complete(_) => return Ok(true),
                State::FailedWithCode(_) => return Ok(false),
                State::Prepared(output) if job.kind() == RELEASE => Some(output),
                State::Running => None,
                _ => return Err(Code::Unverified),
            };
            let mut applied = false;
            if let Some(output) = output {
                let store = open(installed)?;
                if store
                    .current()
                    .map_err(store_failure)?
                    .is_some_and(|release| {
                        release.id() == output.page.id && At::from(release) == job.at.into()
                    })
                {
                    store.sync_current().map_err(store_failure)?;
                    applied = true;
                }
            }
            let settled = if applied {
                Record {
                    state: State::Complete(output.ok_or(Code::Internal)?),
                    done: job.total,
                    ..job
                }
            } else {
                Record {
                    state: State::FailedWithCode(StoredCode(failure)),
                    imported: None,
                    ..job
                }
            };
            jobs.save(principal, settled, false, measured, remaining)?;
            if !applied && let Some(output) = output {
                jobs.reclaim_pair(&jobs.index, principal, &job, output)?;
                jobs.objects.sync_jobs()?;
            }
            Ok(applied)
        })?;
        records::clear_model_update(&self.dir)?;
        Ok(Some(applied))
    }

    pub(super) fn finish_export_index<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        index: &nacre_export::ExportIndex,
        manifest: &nacre_store::Manifest,
    ) -> Result<Reference> {
        use nacre_codec::Encode;
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, measured, remaining| {
            let bytes = u64::try_from(index.encoded_len()).map_err(|_| Code::LimitExceeded)?;
            remaining.check(
                bytes.checked_mul(16).ok_or(Code::LimitExceeded)?,
                bytes
                    .checked_mul(32)
                    .and_then(|bytes| bytes.checked_add(32_768))
                    .ok_or(Code::LimitExceeded)?,
            )?;
            let raw = index.encode_to_vec();
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::ExportIndex(&raw, manifest),
                measured,
                remaining,
            )
        })
    }

    pub(crate) fn finish_scheduled_verdict<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        measured: u64,
        raw: &[u8],
    ) -> Result<Reference> {
        self.store_scheduled_verdict(principal, id, node, measured, raw, None)
    }

    pub(crate) fn store_scheduled_verdict<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        id: Hash,
        node: &Coordinator<S, D>,
        measured: u64,
        raw: &[u8],
        teacher: Option<TeacherCheck>,
    ) -> Result<Reference> {
        let principal = principal_key(principal);
        self.with_writable_index(principal, |jobs, capacity, remaining| {
            jobs.finish_indexed(
                principal,
                id,
                node,
                Finish::ScheduledVerdict {
                    raw,
                    measured,
                    teacher,
                },
                capacity,
                remaining,
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn interrupt_before_complete(&mut self) {
        self.fail_before_complete = true;
    }

    /// Restore the build receipt only from a completed, verified build at
    /// the exact selected point. The callback reads under the original scope.
    pub(crate) fn with_build_receipt<S: CatalogSource, D: Clone, T>(
        &mut self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        run: impl FnOnce(crate::agent::build::Scope, &mut ObjectStore) -> Result<T>,
    ) -> Result<T> {
        self.with_build_receipt_for(principal, node, pin, reference, None, run)
    }

    pub(crate) fn with_build_receipt_for<S: CatalogSource, D: Clone, T>(
        &mut self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        id: Option<Hash>,
        run: impl FnOnce(crate::agent::build::Scope, &mut ObjectStore) -> Result<T>,
    ) -> Result<T> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        let selection = id.map_or(BuildSelection::Any, BuildSelection::Job);
        let (receipt, _) = find_build(
            index,
            principal,
            node,
            pin,
            reference,
            selection,
            &mut allowance,
        )?;
        run(receipt, &mut self.objects)
    }

    /// The verified build behind a payload reference and that build job's
    /// caps, without recovering other jobs. Admission uses this read.
    pub(crate) fn build_receipt<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<(crate::agent::build::Scope, Caps)> {
        self.build_receipt_for(principal, node, pin, reference, None)
    }

    pub(in crate::local) fn build_receipt_for<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        id: Option<Hash>,
    ) -> Result<(crate::agent::build::Scope, Caps)> {
        self.select_build(
            principal,
            node,
            pin,
            reference,
            id.map_or(BuildSelection::Any, BuildSelection::Job),
        )
    }

    pub(in crate::local) fn build_receipt_for_review<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        (grant, review): (Hash, Hash),
    ) -> Result<(crate::agent::build::Scope, Caps)> {
        self.select_build(
            principal,
            node,
            pin,
            reference,
            BuildSelection::Review { grant, review },
        )
    }

    fn select_build<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        node: &Coordinator<S, D>,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        selection: BuildSelection,
    ) -> Result<(crate::agent::build::Scope, Caps)> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.read_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        find_build(
            index,
            principal,
            node,
            pin,
            reference,
            selection,
            &mut allowance,
        )
    }

    pub(crate) fn check_build(
        &self,
        principal: &str,
        id: Hash,
        build: crate::agent::build::Scope,
    ) -> Result<()> {
        let principal = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.read_index(principal, &mut allowance)?;
        let entry = scoped
            .as_ref()
            .unwrap_or(&self.index)
            .entry((principal, id))?;
        let record = entry.record;
        if At::from(record.at) != build.at
            || record.grant != build.job.grant.map(|grant| grant.0)
            || record.check_review() != build.teacher_review
        {
            return Err(Code::StaleReference);
        }
        if record.check_review().is_some() {
            let (_, saved) =
                records::read_check_input(&self.dir, (principal, id), entry.bytes, &mut allowance)?;
            if saved
                != build.teacher_review.map(|review| CheckBuild {
                    job: build.job.id,
                    review,
                })
            {
                return Err(Code::StaleReference);
            }
        }
        Ok(())
    }

    pub(crate) fn checked_teacher_verdict<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        build: crate::agent::build::Scope,
        payload: Reference,
        id: Hash,
    ) -> Result<(TeacherCheck, Value)> {
        let principal = build.principal;
        let mut allowance = self.allowance()?;
        let scoped = self.read_index(principal, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        let entry = index.entry((principal, id))?;
        let record = entry.record;
        let State::Complete(output) = record.state else {
            return Err(Code::StaleReference);
        };
        let verified = record.teacher_check.ok_or(Code::PermissionDenied)?;
        if record.grant != build.job.grant.map(|grant| grant.0)
            || verified.build != build.job.id
            || Some(verified.review) != build.teacher_review
            || verified.payload.typed("EditPayload")? != payload
        {
            return Err(Code::PermissionDenied);
        }
        let pin = record.pin(node)?;
        build.check_pin(&pin)?;
        let raw = self.checked_result_at(
            principal,
            entry,
            Some((
                false,
                0,
                usize::try_from(output.page.bytes).map_err(|_| Code::TooLarge)?,
            )),
            &mut allowance,
            Some(&pin),
            None,
        )?;
        let verdict = decode_document(&raw, VERDICT)?;
        if verdict.get("valid") != Some(&Value::Bool(true))
            || verdict.get("at") != Some(&branch::at_value(build.at))
            || !super::source::check::filing_evidence(&verdict)
        {
            return Err(Code::Unverified);
        }
        Ok((verified, verdict))
    }

    fn read_index(&self, principal: Hash, allowance: &mut Allowance) -> Result<Option<Index>> {
        let resident = self.index.usage().resident()?;
        if self.scoped_reopen || resident > allowance.memory {
            Ok(Some(self.load_index(Some(principal), allowance)?))
        } else {
            allowance.memory -= resident;
            Ok(None)
        }
    }

    fn finish_indexed<S: CatalogSource, D: Clone>(
        &mut self,
        principal: Hash,
        id: Hash,
        node: &Coordinator<S, D>,
        content: Finish<'_>,
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<Reference> {
        let key = (principal, id);
        let entry = self.entry(key)?;
        let mut job = entry.record;
        let running = entry.running;
        match job.state {
            State::Queued | State::CheckQueued | State::Failed | State::FailedWithCode(_) => {
                return Err(Code::StaleReference);
            }
            State::Running if !running => return Err(Code::StaleReference),
            State::CheckRunning | State::CheckPrepared(_) if !running => {
                return Err(Code::StaleReference);
            }
            State::Cancelled(_) => return Err(Code::Cancelled),
            _ => {}
        }
        let scheduled = job.state.scheduled_check();
        let model_update = matches!(content, Finish::ModelUpdate(..));
        if model_update
            && (records::pending_model_update(&self.dir)?.is_some()
                || !matches!(job.state, State::Running))
        {
            return Err(Code::Busy);
        }
        if job.collection.is_some()
            || scheduled != matches!(content, Finish::ScheduledVerdict { .. })
        {
            return Err(Code::InvalidArgument);
        }
        let total = match content {
            Finish::ScheduledVerdict { measured, .. } if job.total == 0 => measured,
            Finish::ScheduledVerdict { measured, .. } if measured != job.total => {
                return Err(Code::InvalidArgument);
            }
            Finish::Verdict(raw)
            | Finish::Id(raw)
            | Finish::ExportIndex(raw, _)
            | Finish::Completion { raw, .. }
            | Finish::Publication { raw, .. }
                if job.total == 0 =>
            {
                raw.len() as u64
            }
            _ => job.total,
        };
        let pin = match job.pin(node) {
            // A relay receipt names the transport object. Submission can
            // detach the starting head before that receipt is written.
            Err(Code::WrongBranch) if matches!(content, Finish::Id(_)) && running => {
                let pin = node
                    .read(Select::Head)
                    .map_err(|error| branch::read_code(&error))?;
                let at = pin.at();
                if (at.network, at.fork, pin.genesis().hash())
                    != (job.at.network, job.at.fork, job.genesis)
                {
                    return Err(Code::WrongBranch);
                }
                let snapshot = pin.snapshot();
                job.at = at.into();
                job.head = snapshot.head.into();
                job.revision = snapshot.revision;
                job.split_id = snapshot.split_id;
                pin
            }
            result => result?,
        };
        let manifest = match content {
            Finish::ExportIndex(_, manifest) => Some(manifest),
            _ => None,
        };
        let mut context = Context::from_pin(&pin, manifest);
        context.local_export = manifest.is_some();
        let attachments = match content {
            Finish::Completion {
                prompt, generation, ..
            } => {
                let mut verify = |kind, raw: &[u8]| -> Result<ObjectRef> {
                    let bytes = raw.len() as u64;
                    allowance.charge(bytes * 16, bytes * 4 + 32_768)?;
                    let codec = super::owners::codec(kind)?;
                    Ok(ObjectRef {
                        id: codec.verify(&context, bytes, &mut &raw[..])?,
                        bytes,
                    })
                };
                Some((
                    ChatObjects {
                        prompt: verify("ChatPrompt", prompt)?,
                        generation: verify("Generation", generation)?,
                    },
                    [prompt, generation],
                ))
            }
            _ => None,
        };
        let (output, prefix, descriptor, raw, imported, kind) = match content {
            Finish::Page(raw) if job.imported.is_none() => {
                if job.state.active() {
                    job.check_expiry(node)?;
                }
                let (output, prefix, descriptor) = prepare(pin.at(), raw, *allowance)?;
                (output, Some(prefix), descriptor, raw, None, OUTPUT)
            }
            Finish::Page(_) => return Err(Code::InvalidArgument),
            Finish::Release(raw)
            | Finish::Publication { raw, .. }
            | Finish::ModelUpdate(raw, _)
            | Finish::Verdict(raw)
            | Finish::Id(raw)
            | Finish::ExportIndex(raw, _)
            | Finish::ScheduledVerdict { raw, .. }
            | Finish::Completion { raw, .. } => {
                let kind = match content {
                    Finish::Release(_) | Finish::ModelUpdate(..) => RELEASE,
                    Finish::Publication { kind, .. } => kind,
                    Finish::ExportIndex(..) => EXPORT_INDEX,
                    Finish::Completion { .. } => "Completion",
                    Finish::Id(_) => "Id",
                    _ => VERDICT,
                };
                if job.verified_build
                    || job.imported.is_some_and(|imported| imported.kind() != kind)
                    || raw.len() as u128 != u128::from(total)
                {
                    return Err(Code::InvalidArgument);
                }
                if job.state.active() {
                    job.check_expiry(node)?;
                }
                let codec = super::owners::codec(kind)?;
                let len = raw.len() as u64;
                codec.check_length(&context, len)?;
                allowance.check(len * 4, len * 32 + 32_768)?;
                if kind == VERDICT
                    && decode_document(raw, VERDICT)?.get("at") != Some(&branch::at_value(pin.at()))
                {
                    return Err(Code::StaleReference);
                }
                if let Some((chat, _)) = attachments {
                    let document = decode_document(raw, "Completion")?;
                    if document.get("at") != Some(&branch::at_value(pin.at()))
                        || Reference::from_value(
                            document.get("generation").ok_or(Code::Internal)?,
                            "Generation",
                        )? != chat.generation.typed("Generation")?
                    {
                        return Err(Code::StaleReference);
                    }
                }
                let page = ObjectRef {
                    id: codec.verify(&context, len, &mut &raw[..])?,
                    bytes: len,
                };
                let (descriptor, descriptor_bytes) =
                    typed_descriptor(pin.at(), page, kind, len.div_ceil(READ_BYTES as u64))?;
                // Use the same type codec that restores a typed result from its sealed record.
                let imported = import::Imported::deserialize(serde::de::value::StrDeserializer::<
                    serde::de::value::Error,
                >::new(kind))
                .map_err(|_| Code::Internal)?;
                (
                    Output {
                        descriptor,
                        page,
                        parts: None,
                    },
                    None,
                    descriptor_bytes,
                    raw,
                    Some(imported),
                    kind,
                )
            }
        };
        let chat = attachments.map(|(objects, _)| objects);
        let chat_trailer = chat.map(records::chat_trailer);
        if job.state.live_output().is_some() {
            let previous = job
                .chat
                .then(|| records::read_chat_output(&self.dir, key, entry.bytes, allowance))
                .transpose()?;
            if previous != chat {
                return Err(Code::StaleReference);
            }
        }
        let reference = output.descriptor.typed(ARTIFACT)?;
        let teacher_check = match content {
            Finish::ScheduledVerdict { teacher, .. } => teacher,
            _ => None,
        };
        if let Some(expected) = job.state.live_output()
            && (expected != output || job.teacher_check != teacher_check)
        {
            return Err(Code::StaleReference);
        }
        if matches!(job.state, State::Complete(_)) {
            drop(descriptor);
            allowance.charge(4 * output.page.bytes, 0)?;
            self.checked_result_at(principal, entry, None, allowance, Some(&pin), None)?;
            return Ok(reference);
        }

        let complete = Record {
            done: total,
            total,
            state: State::Complete(output),
            imported,
            chat: chat.is_some(),
            teacher_check,
            ..job
        };
        let prepared = Record {
            total,
            chat: chat.is_some(),
            state: if scheduled {
                State::CheckPrepared(output)
            } else {
                State::Prepared(output)
            },
            imported,
            teacher_check,
            ..job
        };
        let prepared_size = if matches!(job.state, State::Running | State::CheckRunning) {
            self.record_size(principal, prepared)?
        } else {
            0
        };
        let bound = if scheduled && (prepared_size != 0 || job.check_review().is_some()) {
            let saved = records::read_check_input(&self.dir, key, entry.bytes, allowance)?;
            if let Some(teacher) = teacher_check
                && saved.1.is_some_and(|build| {
                    (build.job, build.review) != (teacher.build, teacher.review)
                        || teacher.payload.typed("EditPayload").ok() != Some(saved.0.payload)
                })
            {
                return Err(Code::StaleReference);
            }
            (prepared_size != 0).then(|| records::check_trailer(saved))
        } else {
            None
        };
        // The completed record retains the wider prepared record's padding.
        // Include that extent in the preflight before writing either record.
        let complete_size = self.record_size(principal, complete)?.max(prepared_size);

        // Check the final record before creating a recovery intent. Even
        // when index tables have room, both states carry the reopen charge
        // for every retained job and its persisted record.
        self.growth(key, complete_size)?.check(measured)?;
        if prepared_size != 0 {
            self.growth(key, prepared_size)?.check(measured)?;
        }

        let page_ref = output.page.typed(kind)?;
        // Cover hashing and JSON verification during preparation and import,
        // including the parse tree and the staged codec's input buffer.
        let bytes = output.page.bytes + output.descriptor.bytes;
        allowance.charge(bytes * 16, bytes * 32 + 32_768)?;
        // Both metadata publications must fit before the recovery intent is
        // made durable. The descriptor stays live across both publications.
        allowance.memory -= descriptor.len() as u64;
        let metadata_work = complete_size
            .checked_add(prepared_size)
            .and_then(|bytes| bytes.checked_mul(3))
            .ok_or(Code::LimitExceeded)?;
        allowance.check(metadata_work, complete_size.max(prepared_size))?;

        // An identical prepared retry can reuse a verified installed copy.
        // Each missing object's stage becomes its final inode by rename.
        let scope = job.scope(principal);
        let have_page = if matches!(
            kind,
            RELEASE | PATCH | EXPORT_INDEX | super::bounty::TEST_KIND
        ) {
            self.verified_import_copy(scope, imported.ok_or(Code::Internal)?, output, &context)?
                .is_some()
        } else {
            self.available_copy(scope, kind, output.page)?
        };
        let have_descriptor = self.available_copy(scope, ARTIFACT, output.descriptor)?;
        let mut missing = [None; 2];
        if let Some((chat, raws)) = attachments {
            for ((kind, object), (raw, slot)) in chat
                .objects()
                .into_iter()
                .zip(raws.into_iter().zip(&mut missing))
            {
                if self
                    .available_owner_copy(job.chat_scope(principal), &pin, object.typed(kind)?)?
                    .is_none()
                {
                    *slot = Some((object.typed(kind)?, raw));
                }
            }
        }
        let lengths = [
            missing[0].map_or(0, |(reference, _)| reference.bytes()),
            missing[1].map_or(0, |(reference, _)| reference.bytes()),
            if have_page { 0 } else { page_ref.bytes() },
            if have_descriptor {
                0
            } else {
                reference.bytes()
            },
            complete_size,
            prepared_size,
            if model_update {
                records::MODEL_UPDATE_BYTES
            } else {
                0
            },
            if matches!(content, Finish::Publication { root: Some(_), .. }) {
                page_ref.bytes()
            } else {
                0
            },
        ];
        reserve_disk(&self.dir, &lengths)?;
        // Prepared publishes the recovery intent before either object can
        // be installed. Complete publishes the result after both objects are
        // durable. An identical completed retry returns above with no write.
        if prepared_size != 0 && !model_update {
            self.save_indexed(
                principal,
                prepared,
                running,
                measured,
                allowance,
                bound
                    .as_deref()
                    .or_else(|| chat_trailer.as_ref().map(|raw| raw.as_slice()))
                    .unwrap_or(&[]),
            )?;
        }

        let mut scope = self.objects.scoped_job_at(principal, context);
        if !have_page {
            scope.import(page_ref, &mut prefix.as_slice().as_flattened().chain(raw))?;
        }
        if !have_descriptor {
            #[cfg(test)]
            if std::mem::take(&mut self.fail_before_descriptor) {
                return Err(Code::Unavailable);
            }
            scope.import(reference, &mut descriptor.as_slice())?;
        }
        if missing.iter().any(Option::is_some) {
            let mut scope = self.objects.scoped_chat(principal, &pin, id);
            for (reference, raw) in missing.into_iter().flatten() {
                scope.import(reference, &mut &raw[..])?;
            }
        }
        // Also covers retrying an install whose rename succeeded before its
        // directory sync reported an error.
        self.objects.sync_jobs()?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_before_complete) {
            return Err(Code::Unavailable);
        }
        if let Finish::Publication {
            root: Some(root), ..
        } = content
        {
            let name = blake3::Hash::from_bytes(output.page.id).to_hex();
            super::private::replace_durable(root, name.as_str(), raw)
                .map_err(super::source::install::publication::io_code)?;
            #[cfg(test)]
            if std::mem::take(&mut self.fail_after_publication) {
                return Err(Code::Unavailable);
            }
            #[cfg(test)]
            if std::mem::take(&mut self.fill_after_publication) {
                resources::TEST_DISK.set(Some((0, 0)));
            }
        }
        if let Finish::ModelUpdate(_, version) = content {
            records::record_model_update(&self.dir, key)?;
            self.save(principal, prepared, running, measured, allowance)?;
            version
                .activate()
                .map_err(super::source::install::store_failure)?;
            #[cfg(test)]
            if std::mem::take(&mut self.interrupt_model_update) {
                return Err(Code::Unavailable);
            }
        }
        self.save_indexed(
            principal,
            complete,
            false,
            measured,
            allowance,
            chat_trailer.as_ref().map_or(&[], |raw| raw.as_slice()),
        )?;
        if model_update {
            records::clear_model_update(&self.dir)?;
        }
        Ok(reference)
    }

    /// Run under the admission lock with the daemon's current auth and branch.
    pub(crate) fn status<S: CatalogSource, D: Clone>(
        &mut self,
        auth: &Auth,
        invoking: Invoker<'_>,
        bearer: &str,
        node: &Coordinator<S, D>,
        id: Hash,
    ) -> Result<Value> {
        auth.authorize_operation(invoking, bearer, "jobs/status")?;
        self.status_bound(invoking.principal, auth.active_net(), node, id, |code| code)
    }

    pub(super) fn check_agent<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
    ) -> Result<()> {
        let owner = principal_key(principal);
        let scoped = if self.scoped_reopen {
            Some(self.load_index(Some(owner), &mut self.allowance()?)?)
        } else {
            None
        };
        let row = &scoped
            .as_ref()
            .unwrap_or(&self.index)
            .entry((owner, id))?
            .record;
        if row
            .collection
            .is_none_or(|collection| !collection.is_agent())
        {
            return Err(Code::NotFound);
        }
        checked_pin(net, node, row).map(|_| ())
    }

    /// The `Progress.state` of the principal's own job.
    pub(super) fn state_label<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
    ) -> Result<&'static str> {
        let progress = self.status_bound(principal, net, node, id, missing_object)?;
        let state = progress.get("state").and_then(Value::as_str);
        [
            "queued",
            "running",
            "paused",
            "complete",
            "failed",
            "cancelled",
        ]
        .into_iter()
        .find(|label| Some(*label) == state)
        .ok_or(Code::Internal)
    }

    pub(super) fn status_bound<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
        object_error: fn(Code) -> Code,
    ) -> Result<Value> {
        let owner = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(owner, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        let entry = match index.entry((owner, id)) {
            Ok(entry) => entry,
            Err(Code::NotFound) => {
                let launches = launch_job::LaunchJobs::open(&self.data)?.ok_or(Code::NotFound)?;
                let progress = launches.progress(id, principal, &mut allowance)?;
                let pin = node
                    .read(Select::Head)
                    .map_err(|error| branch::read_code(&error))?;
                let at = launch_at(node, net, &pin, &progress)?;
                return Ok(progress_value(
                    (id, Some("node/start")),
                    at,
                    progress.state,
                    progress.done,
                    1,
                    Value::Null,
                    progress.error,
                ));
            }
            Err(code) => return Err(code),
        };
        let pin = checked_pin(net, node, &entry.record)?;
        let head = node
            .read(Select::Height(0))
            .map_err(|error| branch::read_code(&error))?
            .snapshot()
            .head
            .height;
        self.progress(owner, entry, &pin, head, &mut allowance, object_error)
    }

    fn progress<D>(
        &self,
        principal: Hash,
        entry: &Entry,
        pin: &ReadPin<'_, D>,
        height: u64,
        allowance: &mut Allowance,
        object_error: fn(Code) -> Code,
    ) -> Result<Value> {
        let job = &entry.record;
        let result = match job.state {
            State::Complete(output) => {
                self.checked_result_at(principal, entry, None, allowance, Some(pin), None)
                    .map_err(object_error)?;
                output.descriptor.typed(ARTIFACT)?.into_value()
            }
            _ => Value::Null,
        };
        let live = entry.running && job.caps.expiry.is_none_or(|end| height < end);
        let (state, error) = match job.state {
            state
                if state.scheduled_check()
                    && job.check_review().is_some()
                    && (!live || pin.at() != pin.published_head()) =>
            {
                let error = if job.caps.expiry.is_some_and(|end| height >= end) {
                    Code::Expired
                } else {
                    Code::StaleReference
                };
                ("failed", Some(error))
            }
            State::Queued | State::CheckQueued => (if live { "queued" } else { "paused" }, None),
            State::Running | State::Prepared(_) | State::CheckRunning | State::CheckPrepared(_) => {
                (if live { "running" } else { "paused" }, None)
            }
            State::Complete(_) => ("complete", None),
            State::Failed => ("failed", Some(Code::Internal)),
            State::FailedWithCode(error) => ("failed", Some(error.0)),
            State::Cancelled(_) => ("cancelled", Some(Code::Cancelled)),
        };
        let mut progress = progress_value(
            (job.id, job.operation()),
            pin.at(),
            state,
            job.done,
            job.total,
            result,
            error,
        );
        if let (Some(Code::Unverified), Some(check), Value::Object(fields)) =
            (error, job.verification, &mut progress)
        {
            fields.insert("message".into(), Value::String(check.text().0.into()));
        }
        Ok(progress)
    }

    /// Run under the admission lock with the daemon's current auth and branch.
    pub(crate) fn read<S: CatalogSource, D: Clone>(
        &mut self,
        auth: &Auth,
        invoking: Invoker<'_>,
        bearer: &str,
        node: &Coordinator<S, D>,
        id: Hash,
        range: (u64, u32),
    ) -> Result<Vec<u8>> {
        auth.authorize_operation(invoking, bearer, "jobs/read")?;
        self.read_bound(
            invoking.principal,
            auth.active_net(),
            node,
            id,
            range,
            |code| code,
        )
        .map(|(bytes, _)| bytes)
    }

    fn read_bound<S: CatalogSource, D: Clone>(
        &mut self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
        range: (u64, u32),
        missing: fn(Code) -> Code,
    ) -> Result<(Vec<u8>, Allowance)> {
        let (offset, length) = range;
        if !(READ_MIN..=READ_BYTES).contains(&(length as usize)) {
            return Err(Code::InvalidArgument);
        }
        let owner = principal_key(principal);
        let mut allowance = self.allowance()?;
        let scoped = self.scoped_index(owner, &mut allowance)?;
        let index = scoped.as_ref().unwrap_or(&self.index);
        if let Ok(entry) = index.entry((owner, id))
            && matches!(entry.record.state, State::Complete(_))
            && entry.record.chat
        {
            let pin = checked_pin(net, node, &entry.record)?;
            let chat =
                records::read_chat_output(&self.dir, (owner, id), entry.bytes, &mut allowance)?;
            let reference = chat.prompt.typed("ChatPrompt")?;
            let bytes =
                self.read_chat_object(owner, entry, &pin, reference, range, &mut allowance)?;
            return Ok((bytes, allowance));
        }
        if !index.has_result(owner, id) {
            let mut failed = None;
            // Attachment lookup stays within the caller's bounded job history.
            for (key, entry) in index.principal_entries(owner) {
                if !entry.record.chat || !matches!(entry.record.state, State::Complete(_)) {
                    continue;
                }
                let chat = records::read_chat_output(&self.dir, *key, entry.bytes, &mut allowance)?;
                if chat.generation.id != id {
                    continue;
                }
                let result = checked_pin(net, node, &entry.record).and_then(|pin| {
                    let reference = chat.generation.typed("Generation")?;
                    self.read_chat_object(owner, entry, &pin, reference, range, &mut allowance)
                });
                match result {
                    Ok(bytes) => return Ok((bytes, allowance)),
                    Err(
                        error @ (Code::WrongBranch
                        | Code::NotFound
                        | Code::Unverified
                        | Code::PermissionDenied
                        | Code::Unavailable),
                    ) => {
                        failed.get_or_insert(error);
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(error) = failed {
                return Err(missing(error));
            }
            let bytes = self.read_published(principal, net, node, id, range, &mut allowance)?;
            return Ok((bytes, allowance));
        }
        // A pin at zero obtains the current lineage even if inspection of
        // the tip is gated. Reopen each candidate's own checked pin below.
        let current = node
            .read(Select::Height(0))
            .map_err(|error| branch::read_code(&error))?;
        let mut branch_error = None;
        let candidates = match index.results(owner, id, Lineage::from_pin(&current, net)) {
            Ok(candidates) => Some(candidates),
            Err(Code::WrongBranch) => {
                branch_error = Some((Code::WrongBranch, None));
                None
            }
            Err(code) => return Err(code),
        };
        let mut attempted = None;
        let mut object_error = None;
        for entry in candidates.into_iter().flatten() {
            let (pin, reason) = with_request_refusal(|| checked_pin(net, node, &entry.record));
            let pin = match pin {
                Ok(pin) => pin,
                Err(error) => {
                    branch_error.get_or_insert((error, reason));
                    continue;
                }
            };
            let State::Complete(output) = entry.record.state else {
                return Err(Code::Unverified);
            };
            let pair = index::physical_pair(entry.record, output);
            if attempted == Some(pair) {
                continue;
            }
            let artifact = id == output.descriptor.id;
            let bytes = if artifact {
                output.descriptor.bytes
            } else {
                output.page.bytes
            };
            let len = read_length(bytes, offset, length)?;
            let mut record_check_failed = false;
            let (result, reason) = with_request_refusal(|| {
                self.checked_result_at(
                    owner,
                    entry,
                    Some((artifact, offset, len)),
                    &mut allowance,
                    Some(&pin),
                    Some(&mut record_check_failed),
                )
            });
            if !record_check_failed {
                attempted = Some(pair);
            }
            match result {
                Err(
                    error @ (Code::NotFound
                    | Code::Unverified
                    | Code::PermissionDenied
                    | Code::Unavailable),
                ) => {
                    object_error.get_or_insert((missing(error), reason));
                }
                Err(code) => return Err(refusal(code, reason).request_code()),
                Ok(bytes) => return Ok((bytes, allowance)),
            }
        }
        match with_request_refusal(|| {
            self.read_published(principal, net, node, id, range, &mut allowance)
        }) {
            (Ok(bytes), _) => return Ok((bytes, allowance)),
            (Err(Code::NotFound), _) => {}
            (Err(code), reason) => return Err(refusal(code, reason).request_code()),
        }
        let (code, reason) = object_error
            .or(branch_error)
            .unwrap_or((Code::Unverified, None));
        Err(refusal(code, reason).request_code())
    }

    fn read_published<S: CatalogSource, D: Clone>(
        &self,
        principal: &str,
        net: Net,
        node: &Coordinator<S, D>,
        id: Hash,
        (offset, length): (u64, u32),
        allowance: &mut Allowance,
    ) -> Result<Vec<u8>> {
        use nacre_order::node::Failure::{NotFound, WrongBranch};

        let block = match node.read_published_block(id) {
            Ok(pin) => Some(pin),
            Err(NotFound | WrongBranch) => None,
            Err(error) => return Err(branch::read_code(&error)),
        };
        let (pin, reference) = if let Some(pin) = block {
            let (kind, bytes) = pin
                .header()
                .map_or(("Genesis", nacre_rules::GENESIS_BYTES as u64), |header| {
                    ("BlockHeader", header.encoded_len() as u64)
                });
            (pin, Reference::declared(kind, bytes, id)?)
        } else {
            // Block proofs carry their target in the file. Other history
            // objects recover theirs from the checked execution index.
            let kinds = [BALANCE_PROOF, super::objects::ITEM_DISPUTE];
            for kind in kinds {
                match self
                    .objects
                    .resolve_block_proof(principal, net, node, (kind, id), |bytes| {
                        let demand = import::Demand::for_verification(kind, bytes)?;
                        allowance.charge(demand.work, demand.memory)
                    }) {
                    Ok(object) => {
                        let len = read_length(object.bytes(), offset, length)? as u64;
                        allowance.charge(len, len)?;
                        return object.read(offset, length);
                    }
                    Err(Code::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
            let head = node.read_status().map_err(|e| branch::read_code(&e))?;
            if (head.at().network, head.at().fork) == (net.network_id(), net.fork_id())
                && let Ok(checked) = node.read(Select::Head)
            {
                match self.objects.exam_inventory.read(
                    principal,
                    node,
                    checked.snapshot(),
                    id,
                    |bytes, memory| {
                        let len = read_length(bytes, offset, length)? as u64;
                        allowance.charge(bytes + len, memory)
                    },
                ) {
                    Ok(raw) => {
                        let len = read_length(raw.len() as u64, offset, length)?;
                        let offset = offset as usize;
                        return Ok(raw[offset..offset + len].to_vec());
                    }
                    Err(Code::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
            let (origin, reference) = match chain_history::object_location(&head, id) {
                Err(Code::NotFound) => {
                    let object = self.objects.resolve_record(
                        principal,
                        node,
                        &head,
                        id,
                        |kind, bytes| {
                            let demand = import::Demand::for_verification(kind, bytes)?;
                            allowance.charge(demand.work, demand.memory)
                        },
                    )?;
                    let len = read_length(object.bytes(), offset, length)? as u64;
                    allowance.charge(len, len)?;
                    return object.read(offset, length);
                }
                found => found?,
            };
            let pin = node
                .read_on(head.snapshot(), origin)
                .map_err(|e| branch::read_code(&e))?;
            (pin, reference)
        };
        let at = pin.snapshot().head;
        if (at.network, at.fork) != (net.network_id(), net.fork_id()) {
            return Err(Code::NotFound);
        }
        let bytes = reference.bytes();
        let demand = import::Demand::for_verification(reference.kind(), bytes)?;
        allowance.charge(demand.work, demand.memory)?;
        let object = self.objects.resolve_published(principal, &pin, reference)?;
        let len = read_length(bytes, offset, length)? as u64;
        allowance.charge(len, len)?;
        object.read(offset, length)
    }

    fn checked_result(
        &self,
        principal: Hash,
        entry: &Entry,
        range: Option<(bool, u64, usize)>,
        allowance: &mut Allowance,
    ) -> Result<Vec<u8>> {
        self.checked_result_at::<()>(principal, entry, range, allowance, None, None)
    }

    fn checked_result_at<D>(
        &self,
        principal: Hash,
        entry: &Entry,
        range: Option<(bool, u64, usize)>,
        allowance: &mut Allowance,
        pin: Option<&ReadPin<'_, D>>,
        record_check_failed: Option<&mut bool>,
    ) -> Result<Vec<u8>> {
        let output = entry.record.state.output().ok_or(Code::Unverified)?;
        let imported = entry.record.imported;
        if imported.is_some() && pin.is_none() {
            return Err(Code::InvalidArgument);
        }
        let scope = entry.record.scope(principal);
        let pair = (|| {
            let artifact = self
                .objects
                .open_job(scope, output.descriptor.typed(ARTIFACT)?)?;
            let page = self
                .objects
                .open_job(scope, output.page.typed(entry.record.kind())?)?;
            let stamps = [
                Stamp::of(&artifact, output.descriptor.bytes)?,
                Stamp::of(&page, output.page.bytes)?,
            ];
            Ok((artifact, page, stamps))
        })();
        let (artifact, page, stamps) = match pair {
            Ok(pair) => pair,
            Err(error) => {
                entry.verified.set(None);
                // An unavailable pair still consumes one cold verification
                // charge. Keep failed attempts within the request allowance.
                allowance.charge(ReadCost::checked(output, false, 0)?.work, 0)?;
                return Err(error);
            }
        };
        if let Err(error) = self.check_frozen_pair(principal, entry, output, stamps, allowance) {
            if let Some(failed) = record_check_failed {
                *failed = true;
            }
            entry.verified.set(None);
            return Err(error);
        }
        let cached = entry.verified.get() == Some(stamps);
        let len = range.map_or(0, |(_, _, len)| len);
        let cost = ReadCost::checked(output, cached, len)?;
        let owner = match (imported, cached) {
            (Some(imported), false) => imported.verification_demand(output.page.bytes)?,
            _ => import::Demand::default(),
        };
        let work = cost
            .work
            .checked_add(owner.work)
            .ok_or(Code::LimitExceeded)?;
        allowance.check(work, cost.memory.max(owner.memory))?;
        if !cached {
            allowance.charge(cost.work - 2 * len as u64, cost.chunk as u64)?;
            entry.verified.set(None);
            let mut chunk = buffer(cost.chunk)?;
            verify_bytes(&artifact, ARTIFACT, output.descriptor, &mut chunk)?;
            if let Some(imported) = imported {
                drop(chunk);
                allowance.charge(owner.work, owner.memory)?;
                let pin = pin.ok_or(Code::Internal)?;
                let memory = allowance.memory;
                let manifest = imported.manifest(pin, allowance)?;
                let mut context = Context::from_pin(pin, manifest.as_ref());
                // Imports have already passed the strict published owner
                // before this sealed record exists. Local writer results use
                // the same typed result with their separate derivative ID.
                context.local_export = imported.kind() == EXPORT_INDEX;
                let result = imported.verify_copy(&context, output, &page);
                allowance.memory = memory;
                result?;
            } else {
                verify_bytes(&page, entry.record.kind(), output.page, &mut chunk)?;
            }
        }
        allowance.charge(2 * len as u64, len as u64)?;
        let mut bytes = buffer(len)?;
        if let Some((is_artifact, offset, _)) = range
            && len != 0
        {
            let file = if is_artifact { &artifact } else { &page };
            file.read_exact_at(&mut bytes, offset)
                .map_err(object_read)?;
        }
        if stamps
            != [
                Stamp::of(&artifact, output.descriptor.bytes)?,
                Stamp::of(&page, output.page.bytes)?,
            ]
        {
            entry.verified.set(None);
            return Err(Code::Unverified);
        }
        entry.verified.set(Some(stamps));
        Ok(bytes)
    }

    fn read_chat_object<D>(
        &self,
        principal: Hash,
        entry: &Entry,
        pin: &ReadPin<'_, D>,
        reference: Reference,
        (offset, length): (u64, u32),
        allowance: &mut Allowance,
    ) -> Result<Vec<u8>> {
        let len = read_length(reference.bytes(), offset, length)?;
        self.checked_result_at(principal, entry, None, allowance, Some(pin), None)?;
        let demand = import::Demand::for_verification(reference.kind(), reference.bytes())?;
        allowance.charge(demand.work + len as u64, demand.memory.max(len as u64))?;
        let (file, before) = self
            .available_owner_copy(entry.record.chat_scope(principal), pin, reference)?
            .ok_or(Code::NotFound)?;
        let mut bytes = buffer(len)?;
        file.read_exact_at(&mut bytes, offset)
            .map_err(object_read)?;
        if Stamp::of(&file, reference.bytes())? != before {
            return Err(Code::Unverified);
        }
        Ok(bytes)
    }

    fn available_owner_copy<D>(
        &self,
        scope: Hash,
        pin: &ReadPin<'_, D>,
        reference: Reference,
    ) -> Result<Option<(PrivateFile, Stamp)>> {
        let mut file = match self.objects.open_job(scope, reference) {
            Ok(file) => file,
            Err(Code::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let before = Stamp::of(&file, reference.bytes())?;
        let codec = super::owners::codec(reference.kind())?;
        let id = codec.verify(&Context::from_pin(pin, None), reference.bytes(), &mut file)?;
        if id != reference.id() || Stamp::of(&file, reference.bytes())? != before {
            return Err(Code::Unverified);
        }
        Ok(Some((file, before)))
    }

    fn available_copy(&self, scope: Hash, kind: &str, expected: ObjectRef) -> Result<bool> {
        Ok(self.verified_copy(scope, kind, expected)?.is_some())
    }

    fn verified_copy(&self, scope: Hash, kind: &str, expected: ObjectRef) -> Result<Option<Stamp>> {
        let file = match self.objects.open_job(scope, expected.typed(kind)?) {
            Ok(file) => file,
            Err(Code::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let before = Stamp::of(&file, expected.bytes)?;
        let mut chunk = buffer(expected.bytes.min(VERIFY_CHUNK) as usize)?;
        verify_bytes(&file, kind, expected, &mut chunk)?;
        if Stamp::of(&file, expected.bytes)? != before {
            return Err(Code::Unverified);
        }
        Ok(Some(before))
    }

    fn reclaim(
        &self,
        index: &Index,
        principal: Hash,
        entry: &Entry,
        output: Output,
        allowance: &mut Allowance,
    ) -> Result<()> {
        let record = &entry.record;
        allowance.charge(2 + 2 * u64::from(record.chat), 0)?;
        self.reclaim_pair(index, principal, record, output)?;
        if record.chat {
            let chat = records::read_chat_output(
                &self.dir,
                (principal, record.id),
                entry.bytes,
                allowance,
            )?;
            self.reclaim_chat(principal, record, chat)?;
        }
        Ok(())
    }

    fn reclaim_pair(
        &self,
        index: &Index,
        principal: Hash,
        record: &Record,
        output: Output,
    ) -> Result<()> {
        let scope = record.scope(principal);
        let own_reference = index
            .entry((principal, record.id))
            .is_ok_and(|entry| entry.record.state.live_output() == Some(output));
        for reference in [
            output.descriptor.typed(ARTIFACT)?,
            output.page.typed(record.kind())?,
        ] {
            if index.references(scope, reference.id()) <= usize::from(own_reference) {
                self.objects.remove_job(scope, reference)?;
                #[cfg(test)]
                if self.fail_after_first_unlink.replace(false) {
                    return Err(Code::Unavailable);
                }
            }
        }
        Ok(())
    }

    fn reclaim_chat(&self, principal: Hash, record: &Record, chat: ChatObjects) -> Result<()> {
        for (kind, object) in chat.objects() {
            self.objects
                .remove_job(record.chat_scope(principal), object.typed(kind)?)?;
        }
        Ok(())
    }

    fn allowance(&self) -> Result<Allowance> {
        #[cfg(test)]
        if let Some(allowance) = self.test_allowance {
            return Ok(allowance);
        }
        Allowance::measure()
    }

    fn entry(&self, key: JobKey) -> Result<&Entry> {
        self.index.entry(key)
    }

    fn record_size(&self, principal: Hash, job: Record) -> Result<u64> {
        let previous = self.index.entry((principal, job.id)).ok();
        if matches!(job.state, State::Prepared(_) | State::Complete(_))
            && previous.is_some_and(|entry| {
                matches!(
                    entry.record.state,
                    State::Queued | State::Failed | State::FailedWithCode(_)
                )
            })
        {
            return Err(Code::StaleReference);
        }
        let size = records::size(principal, job, Some(&self.session))?;
        // Keep existing sealed padding on replacement. Admission and a later
        // cancellation can then update the aggregate without a history scan.
        Ok(size.max(previous.map_or(0, |entry| entry.bytes)))
    }

    fn growth(&self, key: JobKey, len: u64) -> Result<records::Usage> {
        match (self.full_usage, self.index.entry(key)) {
            (Some(full), Ok(entry)) => full.grow(entry.bytes, len),
            (Some(full), Err(_)) => full.add(len),
            (None, _) => self.index.usage_after(key, len),
        }
    }

    fn save(
        &mut self,
        principal: Hash,
        job: Record,
        running: bool,
        measured: Allowance,
        allowance: &mut Allowance,
    ) -> Result<()> {
        self.save_indexed(principal, job, running, measured, allowance, &[])
    }

    fn save_indexed(
        &mut self,
        principal: Hash,
        job: Record,
        running: bool,
        measured: Allowance,
        allowance: &mut Allowance,
        trailer: &[u8],
    ) -> Result<()> {
        job.check()?;
        let len = self.record_size(principal, job)?;
        self.save_sized(principal, job, running, measured, allowance, (len, trailer))
    }

    fn save_sized(
        &mut self,
        principal: Hash,
        job: Record,
        running: bool,
        measured: Allowance,
        allowance: &mut Allowance,
        (len, trailer): (u64, &[u8]),
    ) -> Result<()> {
        self.save_reserved(
            principal,
            job,
            running,
            (measured, allowance),
            (len, trailer),
            |_| Ok(()),
        )
    }

    fn save_reserved(
        &mut self,
        principal: Hash,
        job: Record,
        running: bool,
        (measured, allowance): (Allowance, &mut Allowance),
        (len, trailer): (u64, &[u8]),
        before_publish: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        let key = (principal, job.id);
        let creating = self.index.entry(key).is_err();
        let ledger = self.lock_ledger()?;
        if creating && let Some(ledger) = &ledger {
            launch_job::reserve_job(
                ledger,
                principal,
                self.index.active(principal),
                self.index.principal_entries(principal).len(),
            )
            .map_err(Failure::request_code)?;
        }
        let growth = self.growth(key, len)?;
        growth.check(measured)?;
        let usage = self.index.usage_after(key, len)?;
        if self.scoped_reopen && creating {
            allowance.charge(0, index::ENTRY_BYTES)?;
            allowance.memory -= index::ENTRY_BYTES;
        }
        let session = (running || !job.state.active()).then_some(self.session.as_str());
        let bytes = records::encode_indexed(principal, job, len, session, allowance, trailer)?;
        let scope = records::principal_dir(&self.dir, principal, false)?;
        reserve_disk(
            scope.as_ref().unwrap_or(&self.dir),
            &[len, u64::from(scope.is_none())],
        )?;
        let dir = match scope {
            Some(dir) => dir,
            None => records::principal_dir(&self.dir, principal, true)?.ok_or(Code::Internal)?,
        };
        if !self.index.has_principal(principal) {
            sync_dir(&self.dir).map_err(storage)?;
        }
        self.index.reserve(principal, job)?;
        before_publish(self)?;
        self.publish(&dir, principal, job.id, &bytes)?;
        self.index.apply(key, job, running, len, usage);
        if self.scoped_reopen {
            self.full_usage = Some(growth);
        }
        Ok(())
    }

    fn lock_ledger(&self) -> Result<Option<launch_job::Ledger>> {
        #[cfg(test)]
        if self.fixture_creation {
            return Ok(None);
        }
        launch_job::lock_ledger(&self.data)
            .map(Some)
            .map_err(Failure::request_code)
    }

    fn publish(&mut self, dir: &Directory, principal: Hash, id: Hash, bytes: &[u8]) -> Result<()> {
        #[cfg(test)]
        let fail_after_rename = std::mem::take(&mut self.fail_after_rename);
        #[cfg(not(test))]
        let fail_after_rename = false;
        records::publish(dir, principal, id, bytes, fail_after_rename).map_err(|error| {
            if error.uncertain {
                // Reload and sync the affected directory before serving it again.
                self.index = Index::default();
                self.scoped_reopen = true;
                self.full_usage = None;
            }
            storage(error.source)
        })?;
        // The published record now states whether the job runs (spec 12 §5).
        self.stopped
            .retain(|stopped| stopped.key != (principal, id));
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TeacherCheck {
    build: Hash,
    review: Hash,
    payload: ObjectRef,
    pub(crate) credit: u64,
    pub(crate) charge: u64,
    pub(crate) shrinks: bool,
}

impl TeacherCheck {
    pub(crate) fn verified(
        scope: crate::agent::build::Scope,
        payload: Reference,
        price: nacre_edit::EditPrice,
    ) -> Result<Self> {
        Ok(Self {
            build: scope.job.id,
            review: scope.teacher_review.ok_or(Code::PermissionDenied)?,
            payload: payload.into(),
            credit: price.credit.credit,
            charge: price.charge,
            shrinks: price.shrinks(),
        })
    }
}

fn draw_session(bytes: &mut [u8]) -> io::Result<()> {
    let draw = getrandom::fill;
    #[cfg(all(unix, nacre_nt1_cli_test))]
    let draw = |bytes: &mut [u8]| {
        super::daemon::descriptor_fixture::random_source("jobs-random", || draw(bytes))
    };
    draw(bytes).map_err(super::private::random_io)
}

fn refusal(code: Code, reason: Option<RefusalReason>) -> Failure {
    reason
        .filter(|reason| reason.code() == code)
        .map_or_else(|| code.into(), Failure::Refused)
}

fn checked_pin<'a, S: CatalogSource, D: Clone>(
    net: Net,
    node: &'a Coordinator<S, D>,
    job: &Record,
) -> Result<ReadPin<'a, D>> {
    if net != job.binding()?.net {
        return Err(Code::WrongBranch);
    }
    job.pin(node)
}

pub(super) fn progress_value(
    (id, operation): (Hash, Option<&str>),
    at: At,
    state: &str,
    done: u64,
    total: u64,
    result: Value,
    error: Option<Code>,
) -> Value {
    object([
        ("job_id", Value::String(hex(id))),
        (
            "operation",
            operation.map_or(Value::Null, |name| Value::String(name.into())),
        ),
        ("state", Value::String(state.into())),
        ("done", Value::String(done.to_string())),
        ("total", Value::String(total.to_string())),
        ("at", branch::at_value(at)),
        ("result", result),
        (
            "error",
            error.map_or(Value::Null, |code| Value::String(code.as_str().into())),
        ),
    ])
}

fn launch_at<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    net: Net,
    pin: &ReadPin<'_, D>,
    progress: &launch_job::Progress,
) -> Result<At> {
    let at = progress.at.unwrap_or_else(|| pin.at());
    if (at.network, at.fork) != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    node.read_on(pin.snapshot(), Select::At(at))
        .map_err(|error| branch::read_code(&error))?;
    Ok(at)
}

fn missing_object(code: Code) -> Code {
    if code == Code::NotFound {
        Code::MissingData
    } else {
        code
    }
}

fn read_length(bytes: u64, offset: u64, requested: u32) -> Result<usize> {
    // Clamp to EOF using subtraction. The requested range end need not fit u64.
    let remaining = bytes.checked_sub(offset).ok_or(Code::InvalidArgument)?;
    Ok(remaining.min(u64::from(requested)) as usize)
}

fn prepare(at: At, page: &[u8], allowance: Allowance) -> Result<(Output, [u8; 4], Vec<u8>)> {
    if page.len() > STORED_PAGE_BYTES {
        return Err(Code::TooLarge);
    }
    let bytes = page.len() as u64 + 4;
    allowance.check(bytes * 4, bytes * 32 + 32_768)?;
    if page.first() != Some(&b'{')
        || page.last() != Some(&b'}')
        || decode_document(page, OUTPUT)?.get("next_cursor") != Some(&Value::Null)
    {
        return Err(Code::InvalidArgument);
    }
    let prefix = (page.len() as u32).to_le_bytes();
    let mut hash = api_hasher(OUTPUT);
    hash.update(&prefix);
    hash.update(page);
    let page = ObjectRef {
        id: hash.finalize(),
        bytes,
    };
    let (descriptor, raw) = descriptor_ref(at, page)?;
    Ok((
        Output {
            descriptor,
            page,
            parts: None,
        },
        prefix,
        raw,
    ))
}

fn descriptor_ref(at: At, page: ObjectRef) -> Result<(ObjectRef, Vec<u8>)> {
    typed_descriptor(at, page, OUTPUT, 1)
}

fn typed_descriptor(
    at: At,
    page: ObjectRef,
    kind: &str,
    parts: u64,
) -> Result<(ObjectRef, Vec<u8>)> {
    let raw = descriptor_for(at, page, kind, parts)?;
    let mut hash = api_hasher(ARTIFACT);
    hash.update(&raw);
    Ok((
        ObjectRef {
            id: hash.finalize(),
            bytes: raw.len() as u64,
        },
        raw,
    ))
}

#[cfg(test)]
fn descriptor(at: At, page: ObjectRef) -> Result<Vec<u8>> {
    descriptor_for(at, page, OUTPUT, 1)
}

fn descriptor_for(at: At, page: ObjectRef, kind: &str, parts: u64) -> Result<Vec<u8>> {
    encode_document(
        &object([
            ("kind", Value::String(kind.into())),
            ("at", branch::at_value(at)),
            ("parts", Value::String(parts.to_string())),
            ("bytes", Value::String(page.bytes.to_string())),
            ("digest", Value::String(hex(page.id))),
        ]),
        ARTIFACT,
    )
}

// Preserve the eight-byte alignment of the resident verification cache.
#[repr(align(8))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp(Hash);

impl Stamp {
    #[cfg(unix)]
    fn of(file: &PrivateFile, len: u64) -> Result<Self> {
        let meta = file.metadata().map_err(storage)?;
        if meta.len() != len || meta.nlink() != 1 {
            return Err(Code::Unverified);
        }
        // Keep the resident verification cache compact while binding all
        // the device, inode and timestamp fields used to check a copy.
        let mut identity = [0; 48];
        let fields = [
            meta.dev().to_le_bytes(),
            meta.ino().to_le_bytes(),
            meta.mtime().to_le_bytes(),
            meta.mtime_nsec().to_le_bytes(),
            meta.ctime().to_le_bytes(),
            meta.ctime_nsec().to_le_bytes(),
        ];
        for (destination, field) in identity.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            *destination = field;
        }
        Ok(Self(blake3::derive_key(
            "nacre/local/job-file-stamp/v2",
            &identity,
        )))
    }

    #[cfg(windows)]
    fn of(file: &PrivateFile, len: u64) -> Result<Self> {
        Self::from_windows(file.stamp().map_err(storage)?, len)
    }

    #[cfg(windows)]
    fn from_windows(meta: nacre_host::windows::files::Stamp, len: u64) -> Result<Self> {
        if meta.length != len || meta.links != 1 || meta.delete_pending || meta.directory {
            return Err(Code::Unverified);
        }
        let mut identity = [0; 40];
        identity[..8].copy_from_slice(&meta.identity.volume_serial.to_le_bytes());
        identity[8..24].copy_from_slice(&meta.identity.id);
        identity[24..32].copy_from_slice(&meta.last_write.to_le_bytes());
        identity[32..].copy_from_slice(&meta.change.to_le_bytes());
        Ok(Self(blake3::derive_key(
            "nacre/local/job-file-stamp/windows/v1",
            &identity,
        )))
    }
}

struct ReadCost {
    chunk: usize,
    work: u64,
    memory: u64,
}

impl ReadCost {
    #[cfg(test)]
    fn new(output: Output, cached: bool, len: usize) -> Self {
        Self::checked(output, cached, len).unwrap()
    }

    fn checked(output: Output, cached: bool, len: usize) -> Result<Self> {
        let validation = if cached {
            0
        } else {
            output
                .descriptor
                .bytes
                .checked_add(output.page.bytes)
                .ok_or(Code::LimitExceeded)?
        };
        // Validation streams one file at a time. Its buffer is released
        // before any range allocation, including for a cold EOF read.
        let chunk = if cached {
            0
        } else {
            output
                .descriptor
                .bytes
                .max(output.page.bytes)
                .min(VERIFY_CHUNK) as usize
        };
        Ok(Self {
            chunk,
            work: validation
                .checked_add(len as u64)
                .and_then(|bytes| bytes.checked_mul(2))
                .ok_or(Code::LimitExceeded)?,
            memory: chunk.max(len) as u64,
        })
    }
}

/// The record binds the exact owner-checked stream accepted at preparation.
/// On reopen, verify those bytes without constructing a second page tree.
fn verify_bytes(
    file: &PrivateFile,
    kind: &str,
    reference: ObjectRef,
    chunk: &mut [u8],
) -> Result<()> {
    let mut hash = api_hasher(kind);
    let mut offset = 0;
    while offset < reference.bytes {
        let len = (reference.bytes - offset).min(chunk.len() as u64) as usize;
        let part = &mut chunk[..len];
        file.read_exact_at(part, offset).map_err(object_read)?;
        hash.update(part);
        offset += len as u64;
    }
    if hash.finalize() != reference.id {
        return Err(Code::Unverified);
    }
    Ok(())
}

fn object_read(error: io::Error) -> Code {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        Code::Unverified
    } else {
        storage(error)
    }
}

enum BuildSelection {
    Any,
    Job(Hash),
    Review { grant: Hash, review: Hash },
}

/// Find the verified build of `reference` for `principal` at the pin.
fn find_build<S: CatalogSource, D: Clone>(
    index: &Index,
    principal: Hash,
    node: &Coordinator<S, D>,
    pin: &ReadPin<'_, D>,
    reference: Reference,
    selection: BuildSelection,
    allowance: &mut Allowance,
) -> Result<(crate::agent::build::Scope, Caps)> {
    let at = pin.at();
    let net = Net::new(at.network, at.fork).map_err(|_| Code::WrongBranch)?;
    if !index.has_result(principal, reference.id()) {
        return Err(Code::NotFound);
    }
    let candidates = index.results(principal, reference.id(), Lineage::from_pin(pin, net))?;
    for entry in candidates {
        allowance.charge(size_of::<Entry>() as u64, 0)?;
        let record = entry.record;
        if !record.verified_build
            || At::from(record.at) != at
            || match selection {
                BuildSelection::Any => false,
                BuildSelection::Job(id) => record.id != id,
                BuildSelection::Review { grant, review } => {
                    record.grant != Some(grant) || record.teacher_review != Some(review)
                }
            }
        {
            continue;
        }
        let State::Complete(output) = record.state else {
            return Err(Code::Unverified);
        };
        if output.page.typed("EditPayload")? == reference {
            let original = record.pin(node)?;
            let mut receipt =
                crate::agent::build::Scope::new(record.binding()?, principal, &original)?;
            receipt.teacher_review = record.teacher_review;
            return Ok((receipt, record.caps.into()));
        }
    }
    Err(Code::NotFound)
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.map(|(key, value)| (key.to_owned(), value)).into())
}

pub(super) fn principal_key(principal: &str) -> Hash {
    blake3::derive_key("nacre/local/job-principal/v1", principal.as_bytes())
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn storage(error: io::Error) -> Code {
    storage_failure(error).request_code()
}

fn storage_failure(error: io::Error) -> Failure {
    #[cfg(windows)]
    if error.kind() == io::ErrorKind::WouldBlock {
        return Code::Busy.into();
    }
    Failure::required_io(error, Code::Unavailable)
}

#[cfg(test)]
pub(super) mod test_node;

#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, windows))]
#[path = "jobs/windows_tests.rs"]
mod tests;

#[cfg(test)]
#[test]
fn verification_buffer_tracks_the_8192_byte_boundary() {
    let output = |bytes| Output {
        descriptor: ObjectRef {
            id: [0; 32],
            bytes: 1,
        },
        page: ObjectRef { id: [0; 32], bytes },
        parts: None,
    };
    for bytes in [8191, 8192, 8193] {
        let cost = ReadCost::checked(output(bytes), false, 0).unwrap();
        assert_eq!(cost.chunk as u64, bytes.min(8192));
        assert_eq!(cost.work, (bytes + 1) * 2);
        assert_eq!(cost.memory, bytes.min(8192));
        assert_eq!(ReadCost::checked(output(bytes), true, 0).unwrap().chunk, 0);
    }
}

#[cfg(all(test, unix))]
#[test]
fn computed_verdict_recovers_prepared_job() {
    use operations::tests::{Fixture, store};

    let (fixture, admission) = Fixture::new();
    let id = [64; 32];
    let raw = encode_document(
        &object([
            ("at", branch::at_value(fixture.at)),
            ("valid", Value::Bool(true)),
            ("detail", Value::String("fixture edit".into())),
        ]),
        VERDICT,
    )
    .unwrap();
    let expected = store(&admission, |jobs, node| {
        let pin = node.read(Select::Head).unwrap();
        let net = Net::new(fixture.at.network, fixture.at.fork).unwrap();
        let binding = JobBinding {
            id,
            net,
            grant: None,
            hosting: Hosting::Standalone,
        };
        let caps = Caps {
            requests: 0,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        jobs.start(binding, "alice", &pin, caps, raw.len() as u64)
            .unwrap();
        jobs.fail_before_complete = true;
        assert_eq!(
            jobs.finish_verdict("alice", id, node, &raw),
            Err(Code::Unavailable)
        );
        let principal = principal_key("alice");
        let entry = jobs.entry((principal, id)).unwrap();
        let State::Prepared(output) = entry.record.state else {
            panic!("expected prepared Verdict");
        };
        assert!(!jobs.index.has_result(principal, output.page.id));
        assert!(!jobs.index.has_result(principal, output.descriptor.id));
        output.descriptor.typed(ARTIFACT).unwrap()
    });
    drop(admission);
    let admission = fixture.reopen();
    store(&admission, |jobs, node| {
        let mut changed = raw.clone();
        let index = changed
            .windows(7)
            .position(|bytes| bytes == b"fixture")
            .unwrap();
        changed[index] = b'F';
        assert_eq!(
            jobs.finish_verdict("alice", id, node, &changed),
            Err(Code::StaleReference)
        );
        for _ in 0..2 {
            assert_eq!(jobs.finish_verdict("alice", id, node, &raw), Ok(expected));
        }
        let entry = jobs.entry((principal_key("alice"), id)).unwrap();
        assert!(matches!(entry.record.state, State::Complete(_)));
    });
}
