//! Durable handoff for the trusted owners of edit and exam submissions.
//!
//! The daemon writer and admission lock own all transitions. Each replacement
//! publishes the sanitized history, the stop guard and the protected bytes in
//! one record. Opening the store never starts work or grants authority.

#[cfg(unix)]
use std::io::Write;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

use nacre_codec::Hash;
use nacre_crypto::{LocalSealingKey, Secret};
use nacre_order::{
    Trial, TrialHeights,
    node::{At, ReadPin},
};
#[cfg(unix)]
use rustix::{fs, io::Errno};
use serde::{Deserialize, Serialize};

use crate::{failure::Failure, training::reveal};

use super::{codec::check_size, manifest::schema::Code, private, roots::Root};

#[cfg(windows)]
use nacre_host::windows::{commit::Barrier as PublishStep, lease::Lease};
#[cfg(unix)]
use private::PublishStep;
#[cfg(windows)]
mod windows;

const KEY: &str = "key";
const STAGING: &str = "staging";
const MAX_SCHEDULED_OPENINGS: usize = 64;
const MAGIC: &[u8] = b"NACRE-OBLIGATION-1\0";

struct OpenedMaterial {
    bytes: Secret<Vec<u8>>,
    _memory: private::EditMemory,
}

impl OpenedMaterial {
    fn expose(&self) -> &[u8] {
        self.bytes.expose()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Kind {
    Edit,
    Exam,
    Safety,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Progress {
    Prepared,
    TransmissionUncertain,
    Included,
    Cancelled,
    Reorganized,
    Settled,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    #[serde(with = "StoredAt")]
    pub at: At,
    #[serde(with = "StoredTrial")]
    pub deadline: Trial,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "At")]
struct StoredAt {
    network: u32,
    fork: u32,
    height: u64,
    block_id: Hash,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Trial")]
struct StoredTrial {
    #[serde(with = "StoredHeights")]
    heights: TrialHeights,
    anchor: Hash,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "TrialHeights")]
struct StoredHeights {
    r: u64,
    j: u64,
    a: u64,
    c: u64,
    s: u64,
    f: u64,
    b: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    pub id: Hash,
    pub submission: Hash,
    pub kind: Kind,
    #[serde(with = "StoredAt")]
    pub at: At,
}

/// This projection contains only fixed fields that the owner can show to the
/// same principal. Material, credentials and authorization stay out of it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryEntry {
    pub enrollment: Enrollment,
    pub assignment: Option<Assignment>,
    pub progress: Progress,
    #[serde(with = "stored_optional_at")]
    pub inclusion: Option<At>,
    #[serde(with = "stored_optional_at")]
    pub settlement: Option<At>,
}

mod stored_optional_at {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Point(#[serde(with = "StoredAt")] At);

    pub(super) fn serialize<S: serde::Serializer>(
        at: &Option<At>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        at.map(Point).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<At>, D::Error> {
        Ok(Option::<Point>::deserialize(deserializer)?.map(|point| point.0))
    }
}

/// Observations supplied by the owner after checking the matching signed ID
/// and public receipts. A settlement point proves a terminal outcome, including
/// forfeiture. A mere timeout or a missing inclusion cannot settle a record.
#[allow(
    dead_code,
    reason = "The trusted transactions supply checked observations as their owners land."
)]
pub(super) enum Observation {
    Assigned(Assignment),
    Included(At),
    Reorganized,
    Settled(At),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SafetyDeadline {
    pub(super) reporter: Hash,
    pub(super) target: Hash,
    pub(super) review_cutoff: u64,
    pub(super) valid_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) commitment: Option<SafetySubmission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) opening: Option<SafetySubmission>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SafetySubmission {
    pub(super) id: Hash,
    #[serde(with = "StoredAt")]
    pub(super) at: At,
}

impl SafetyDeadline {
    pub(super) fn prepared(reporter: Hash, target: Hash, review_cutoff: u64) -> Self {
        Self {
            reporter,
            target,
            review_cutoff,
            valid_until: None,
            commitment: None,
            opening: None,
        }
    }

    pub(super) fn open_until(inclusion: Option<At>) -> Option<u64> {
        inclusion?.height.checked_add(32)
    }

    pub(super) fn expires(inclusion: Option<At>) -> Option<u64> {
        Self::open_until(inclusion)?.checked_add(1)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    principal: String,
    history: HistoryEntry,
    attempted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    disclosures: Vec<reveal::Decision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    disclosure_proofs: Vec<(Hash, Hash)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edit_outcome: Option<EditOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exam_expires: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    safety: Option<SafetyDeadline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheduled_opening: Option<ScheduledOpening>,
}

/// The signed bytes are a suffix of the sealed record material.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduledOpening {
    #[serde(with = "StoredAt")]
    pub at: At,
    pub parent: Hash,
    pub id: Hash,
    pub first: u64,
    pub last: u64,
    pub length: usize,
}

impl ScheduledOpening {
    fn split(self, material: &[u8]) -> Result<(&[u8], &[u8]), Code> {
        material
            .len()
            .checked_sub(self.length)
            .and_then(|offset| material.split_at_checked(offset))
            .ok_or(Code::Unverified)
    }
}

/// Aggregate results recorded by the trusted edit owner for this signed ID.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EditOutcome {
    #[serde(with = "stored_optional_at")]
    pub omitted_at: Option<At>,
    pub measured: Option<MeasuredOutcome>,
}

/// The contributor's private measurement of one signed ID. `at` is
/// the checked parent the comparison ran on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MeasuredOutcome {
    #[serde(with = "StoredAt")]
    pub at: At,
    pub gain: i64,
    pub standard_error: Option<u64>,
    pub wins: u64,
    pub losses: u64,
    pub ties: u64,
    /// The producer's own landing decision behind these values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<MeasuredDecision>,
}

/// Large values are decimal strings, exact in the JSON header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MeasuredDecision {
    pub draw: Hash,
    pub parent_model: Hash,
    pub child_model: Hash,
    pub floor: String,
    pub z_score: String,
    pub required_gain: String,
    pub gain_pass: bool,
    pub guards_pass: bool,
    pub guards: Vec<MeasuredGuard>,
    pub credit: u64,
    pub credited_gain: Option<u64>,
    pub demand: u64,
    pub accepted_gain: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repair_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MeasuredGuard {
    pub kind: u8,
    pub column: u8,
    pub rows: u64,
    pub baseline: String,
    pub child: String,
    pub allowance: String,
    pub pass: bool,
}

pub(super) struct Obligations {
    data: Root,
    dir: Root,
    key: LocalSealingKey,
    records: BTreeMap<Hash, Record>,
    submissions: BTreeSet<Hash>,
    pending: BTreeSet<Hash>,
    scheduled_openings: BTreeSet<Hash>,
    reopen_required: bool,
    frozen: bool,
    #[cfg(windows)]
    _writer: Lease,
    #[cfg(test)]
    pub(super) publish_hook: Option<Box<dyn Fn(PublishStep) + Send>>,
}

impl Obligations {
    /// Check space for the staged local filing together with its sealed duty
    /// when both directories occupy one volume. The existing duty already
    /// counts against available space during replacement.
    pub(super) fn check_edit_handoff(
        &self,
        training: &Root,
        training_files: &[u64],
        protected_bytes: u64,
    ) -> Result<(), Code> {
        let header = super::manifest::schema::JSON_BYTES as u64;
        let sealed = protected_bytes
            .checked_add((MAGIC.len() + 4 + 24 + 16) as u64)
            .and_then(|bytes| bytes.checked_add(header))
            .ok_or(Code::LimitExceeded)?;
        if private::same_volume(&self.dir, training).map_err(private::edit_io_code)? {
            let mut files = training_files.to_vec();
            files.push(sealed);
            private::check_edit_disk(training, &files).map_err(private::edit_io_code)
        } else {
            private::check_edit_disk(training, training_files).map_err(private::edit_io_code)?;
            private::check_edit_disk(&self.dir, &[sealed]).map_err(private::edit_io_code)
        }
    }

    pub(super) fn open(data: &Root) -> Result<Self, Failure> {
        Self::open_inner(data, |_| {}).map_err(|error| {
            let fallback = storage_fallback(&error);
            Failure::startup_io(error, fallback.into())
        })
    }

    pub(super) fn disclosures(
        &self,
        principal: &str,
        commit: Hash,
    ) -> Result<&[reveal::Decision], Code> {
        if self.reopen_required {
            return Err(Code::Unavailable);
        }
        Ok(self
            .records
            .get(&commit)
            .filter(|record| {
                record.principal == principal && record.history.enrollment.kind == Kind::Edit
            })
            .map_or(&[], |record| record.disclosures.as_slice()))
    }

    /// Bind the checked disclosure owner to one authenticated principal.
    #[allow(
        dead_code,
        reason = "The live reveal host supplies the protected opening handoff"
    )]
    pub(super) fn landing_disclosures(
        &self,
        height: u64,
    ) -> impl Iterator<Item = (&str, reveal::Decision)> {
        self.pending
            .iter()
            .filter_map(|id| self.records.get(id))
            .flat_map(move |record| {
                record
                    .disclosures
                    .iter()
                    .copied()
                    .filter(move |decision| decision.review.landing == height)
                    .map(|decision| (record.principal.as_str(), decision))
            })
    }

    pub(super) fn disclosure_proof(&self, commit: Hash, opening: Hash) -> Option<Hash> {
        self.records
            .get(&commit)?
            .disclosure_proofs
            .iter()
            .find_map(|&(id, digest)| (id == opening).then_some(digest))
    }

    pub(super) fn disclosure_journal(
        &mut self,
        principal: &str,
        proof: Option<Hash>,
    ) -> impl reveal::Journal + '_ {
        ReleaseJournal {
            obligations: self,
            principal: principal.to_owned(),
            proof,
        }
    }

    fn open_inner(data: &Root, step: impl Fn(PublishStep)) -> io::Result<Self> {
        let dir = startup_step!("obligations-dir", data.obligations())?;
        Self::load(data, dir, step)
    }

    /// The light follower's read of a stopped node's obligations.
    pub(super) fn open_existing(data: &Root) -> Result<Option<Self>, Code> {
        match data.open_obligations() {
            Ok(dir) => Self::load(data, dir, |_| {})
                .map(Some)
                .map_err(|_| Code::Unavailable),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(Code::Unavailable),
        }
    }

    fn load(data: &Root, dir: Root, step: impl Fn(PublishStep)) -> io::Result<Self> {
        private::check_private_dir(&dir)?;
        #[cfg(windows)]
        let writer = windows::lock_and_recover(&dir, &step)?;
        #[cfg(unix)]
        let ids = {
            let fd = dir.launcher_dir();
            match fs::unlinkat(fd, STAGING, fs::AtFlags::empty()) {
                Ok(()) => {}
                Err(Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
            fd.sync_all()?;
            let mut ids = Vec::new();
            for entry in startup_step!("obligations-scan", fs::Dir::read_from(fd))? {
                let entry = entry?;
                let name = entry.file_name().to_str().map_err(|_| invalid())?;
                if !matches!(name, "." | ".." | KEY) {
                    let id = name.parse::<blake3::Hash>().map_err(|_| invalid())?;
                    if id.to_hex().as_str() != name {
                        return Err(invalid());
                    }
                    ids.push(*id.as_bytes());
                }
            }
            ids
        };
        #[cfg(windows)]
        let ids = windows::record_ids(&dir)?;
        let key = match startup_step!("obligations-key", private::open(&dir, KEY)) {
            Ok(file) => LocalSealingKey::read(file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound && ids.is_empty() => {
                let key = LocalSealingKey::read(RandomBytes.take(32))?;
                #[cfg(unix)]
                startup_step!(
                    "obligations-publish-key",
                    private::publish_durable(
                        &dir,
                        STAGING,
                        KEY,
                        |file| file.write_all(key.bytes()),
                        &step,
                    )
                )?;
                #[cfg(windows)]
                windows::publish(&dir, KEY, &[key.bytes()], &step)?;
                key
            }
            Err(error) => return Err(error),
        };
        let mut store = Self {
            data: data.clone(),
            dir,
            key,
            records: BTreeMap::new(),
            submissions: BTreeSet::new(),
            pending: BTreeSet::new(),
            scheduled_openings: BTreeSet::new(),
            reopen_required: false,
            frozen: false,
            #[cfg(windows)]
            _writer: writer,
            #[cfg(test)]
            publish_hook: None,
        };
        for id in ids {
            let (record, _) = store.read(id)?;
            if !store
                .submissions
                .insert(record.history.enrollment.submission)
            {
                return Err(invalid());
            }
            store.index(id, record);
        }
        if store.scheduled_openings.len() > MAX_SCHEDULED_OPENINGS {
            return Err(invalid());
        }
        Ok(store)
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether a duty outside `proven` is pending. Status leaves out the
    /// edits the checked branch already proves final.
    pub(super) fn has_pending_except(&self, proven: &BTreeSet<Hash>) -> bool {
        !self.pending.is_subset(proven)
    }

    pub(super) fn nearest(&self) -> Option<Trial> {
        self.nearest_except(&BTreeSet::new())
    }

    /// The nearest assigned deadline among pending duties outside `proven`.
    pub(super) fn nearest_except(&self, proven: &BTreeSet<Hash>) -> Option<Trial> {
        self.pending
            .difference(proven)
            .filter_map(|id| {
                let history = &self.records[id].history;
                let deadline = history.assignment?.deadline;
                let due = match history.enrollment.kind {
                    Kind::Edit => deadline.heights.b,
                    Kind::Exam => deadline.heights.s.saturating_sub(1),
                    Kind::Safety => return None,
                };
                Some((due, deadline))
            })
            .min_by_key(|(due, deadline)| (*due, deadline.heights.a))
            .map(|(_, deadline)| deadline)
    }

    pub(super) fn branch_changed<D>(&self, pin: &ReadPin<'_, D>, proven: &BTreeSet<Hash>) -> bool {
        self.pending.difference(proven).any(|id| {
            let history = &self.records[id].history;
            history.progress == Progress::Reorganized
                || !on_branch(pin, history.enrollment.at)
                || history
                    .assignment
                    .is_some_and(|window| !on_branch(pin, window.at))
                || history.inclusion.is_some_and(|at| !on_branch(pin, at))
        })
    }

    pub(super) fn reopen_required(&self) -> bool {
        self.reopen_required
    }

    pub(super) fn edit_outcome(
        &self,
        principal: &str,
        commit: Hash,
    ) -> Result<Option<(&HistoryEntry, Option<&EditOutcome>)>, Code> {
        if self.reopen_required {
            return Err(Code::Unavailable);
        }
        Ok(self
            .records
            .get(&commit)
            .filter(|row| row.principal == principal && row.history.enrollment.kind == Kind::Edit)
            .map(|row| (&row.history, row.edit_outcome.as_ref())))
    }

    /// Record the producer's own measurement of this principal's signed
    /// edit on the checked parent it compared on. Repeating the same
    /// measurement writes nothing. A later comparison replaces it.
    pub(super) fn record_measurement<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        commit: Hash,
        measured: MeasuredOutcome,
    ) -> Result<(), Code> {
        self.writable()?;
        if self
            .records
            .get(&commit)
            .and_then(|row| row.edit_outcome.as_ref())
            .and_then(|outcome| outcome.measured.as_ref())
            == Some(&measured)
        {
            return Ok(());
        }
        let (mut record, material) = self.owned(principal, commit)?;
        if record.history.enrollment.kind != Kind::Edit {
            return Err(Code::Unverified);
        }
        if !on_branch(pin, measured.at) {
            return Err(Code::StaleReference);
        }
        record
            .edit_outcome
            .get_or_insert(EditOutcome {
                omitted_at: None,
                measured: None,
            })
            .measured = Some(measured);
        self.write(record, material.expose())
    }

    pub(super) fn flush(&self) -> Result<(), Code> {
        if self.reopen_required {
            return Err(Code::Unavailable);
        }
        #[cfg(unix)]
        let result = self.dir.launcher_dir().sync_all();
        #[cfg(windows)]
        let result = self
            .dir
            .private_directory()
            .and_then(|dir| super::journal::storage::sync_dir(&dir));
        result.map_err(storage_code)
    }

    pub(super) fn freeze(&mut self) {
        self.frozen = true;
    }

    fn writable(&self) -> Result<(), Code> {
        if self.frozen {
            return Err(Code::Busy);
        }
        if self.reopen_required {
            return Err(Code::Unavailable);
        }
        Ok(())
    }

    fn index(&mut self, id: Hash, record: Record) {
        if record.history.progress == Progress::Settled
            || (record.safety.is_some() && !record.attempted)
        {
            self.pending.remove(&id);
        } else {
            self.pending.insert(id);
        }
        if record
            .scheduled_opening
            .is_some_and(|opening| opening.length != 0)
        {
            self.scheduled_openings.insert(id);
        } else {
            self.scheduled_openings.remove(&id);
        }
        self.records.insert(id, record);
    }

    fn read(&self, id: Hash) -> io::Result<(Record, OpenedMaterial)> {
        self.read_bounded(id, None)
    }

    fn read_bounded(
        &self,
        id: Hash,
        expected_material: Option<u64>,
    ) -> io::Result<(Record, OpenedMaterial)> {
        let name = blake3::Hash::from_bytes(id).to_hex();
        let mut file = startup_step!(
            "obligations-record",
            private::open(&self.dir, name.as_str())
        )?;
        let mut magic = [0; MAGIC.len()];
        let mut size = [0; 4];
        file.read_exact(&mut magic)?;
        file.read_exact(&mut size)?;
        let size = u32::from_le_bytes(size) as usize;
        // The interface JSON bound applies to the header. Protected bytes
        // follow separately and use the space available to the node.
        if magic != MAGIC || check_size(size).is_err() {
            return Err(invalid());
        }
        let length = file
            .metadata()?
            .len()
            .checked_sub((MAGIC.len() + 4 + 24 + size) as u64)
            .filter(|&length| length >= 16)
            .ok_or_else(invalid)?;
        if expected_material.is_some_and(|expected| expected.checked_add(16) != Some(length)) {
            return Err(invalid());
        }
        let memory = length
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(size as u64))
            .ok_or(io::ErrorKind::OutOfMemory)?;
        let configured = private::duty_memory_limit(&self.data).map_err(|_| invalid())?;
        let mut memory = private::reserve_edit_memory(memory, configured)?;
        let mut header = vec![0; size];
        let mut nonce = [0; 24];
        file.read_exact(&mut header)?;
        file.read_exact(&mut nonce)?;
        let ciphertext = private::read_section(&mut file, length)?;
        private::require_eof(&mut file)?;
        let material = self
            .key
            .open(&header, &nonce, &ciphertext)
            .map_err(|_| invalid())?;
        drop(ciphertext);
        let record: Record = serde_json::from_slice(&header).map_err(|_| invalid())?;
        if record.history.enrollment.id != id
            || (record.history.enrollment.kind == Kind::Safety) != record.safety.is_some()
            || (record.safety.is_some()
                && record.history.inclusion.is_some()
                && SafetyDeadline::expires(record.history.inclusion).is_none())
        {
            return Err(invalid());
        }
        memory.reduce(material.expose().len() as u64);
        Ok((
            record,
            OpenedMaterial {
                bytes: material,
                _memory: memory,
            },
        ))
    }

    fn write(&mut self, record: Record, material: &[u8]) -> Result<(), Code> {
        let header = serde_json::to_vec(&record).map_err(|_| Code::Internal)?;
        check_size(header.len())?;
        let ciphertext_bytes = (material.len() as u64)
            .checked_add(16)
            .ok_or(Code::LimitExceeded)?;
        let header_bytes = (MAGIC.len() + 4 + 24 + header.len()) as u64;
        let record_bytes = ciphertext_bytes
            .checked_add(header_bytes)
            .ok_or(Code::LimitExceeded)?;
        let configured = private::duty_memory_limit(&self.data)?;
        let _memory = private::reserve_edit_memory(record_bytes, configured)
            .map_err(private::edit_io_code)?;
        private::check_edit_disk(&self.dir, &[record_bytes]).map_err(private::edit_io_code)?;
        let (nonce, ciphertext) = self
            .key
            .seal(&header, material)
            .map_err(|_| Code::Unavailable)?;
        let id = record.history.enrollment.id;
        let name = blake3::Hash::from_bytes(id).to_hex();
        #[cfg(test)]
        let step = |step| {
            if let Some(hook) = &self.publish_hook {
                hook(step);
            }
        };
        #[cfg(not(test))]
        let step = |_| {};
        #[cfg(unix)]
        let result = private::publish_durable(
            &self.dir,
            STAGING,
            name.as_str(),
            |file| {
                file.write_all(MAGIC)?;
                file.write_all(&(header.len() as u32).to_le_bytes())?;
                file.write_all(&header)?;
                file.write_all(&nonce)?;
                file.write_all(&ciphertext)
            },
            step,
        );
        #[cfg(windows)]
        let result = windows::publish(
            &self.dir,
            name.as_str(),
            &[
                MAGIC,
                &(header.len() as u32).to_le_bytes(),
                &header,
                &nonce,
                &ciphertext,
            ],
            &step,
        );
        if let Err(error) = result {
            self.reopen_required = true;
            return Err(storage_code(error));
        }
        self.submissions
            .insert(record.history.enrollment.submission);
        self.index(id, record);
        Ok(())
    }
}

// Fill the sealing key's zeroizing read buffer directly.
struct RandomBytes;

impl Read for RandomBytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        getrandom::fill(buf).map_err(private::random_io)?;
        Ok(buf.len())
    }
}

#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, windows))]
#[path = "obligations/windows_tests.rs"]
mod tests;

/// One durable record as the recovery adapter reads it. The protected
/// material stays sealed in its file.
pub(super) struct Recorded<'a> {
    pub history: &'a HistoryEntry,
    pub attempted: bool,
}

impl Obligations {
    /// Whether any duty is recorded for the signed ID `id`.
    pub(super) fn contains(&self, id: Hash) -> bool {
        self.records.contains_key(&id)
    }

    pub(super) fn final_edit_settled(&self, id: Hash) -> bool {
        self.records.get(&id).is_some_and(|record| {
            record.history.enrollment.kind == Kind::Edit
                && record.history.progress == Progress::Settled
                && record.history.settlement.is_some()
        })
    }

    /// Every durable record, settled ones included, in signed-ID order.
    pub(super) fn recorded(&self) -> impl Iterator<Item = Recorded<'_>> {
        self.records.values().map(|record| Recorded {
            history: &record.history,
            attempted: record.attempted,
        })
    }

    /// Construct a duty recovered from its durable
    /// commitment journal: the signed ID, kind and checked assignment, with
    /// the exact protected material in place of a placeholder. A duty whose
    /// send may have escaped stays consumed, so it can never be resent.
    #[cfg_attr(
        any(not(test), not(unix)),
        allow(
            dead_code,
            reason = "The checked training host hands over recovered duties"
        )
    )]
    pub(super) fn adopt<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        duty: &crate::training::recovery::Duty,
        submission: Hash,
        material: &[u8],
    ) -> Result<(), Code> {
        use crate::training::recovery;

        if !duty.pending() {
            return Err(Code::StaleReference);
        }
        // Enroll at the finalized checked point, which no reorganization
        // can move. The assignment is checked at the pinned tip.
        let at = pin
            .finalized()
            .map_err(|error| super::branch::read_code(&error))?;
        let kind = match duty.kind {
            recovery::Kind::Edit => Kind::Edit,
            recovery::Kind::Exam => Kind::Exam,
        };
        let enrollment = Enrollment {
            id: duty.id,
            submission,
            kind,
            at,
        };
        let assignment = duty.trial.map(|deadline| Assignment {
            at: pin.at(),
            deadline,
        });
        self.prepare(principal, pin, enrollment, assignment, material)?;
        let exposed = duty.exposed || duty.ever_included || duty.warning();
        let (mut record, material) = self.owned(principal, duty.id)?;
        if !exposed || record.attempted {
            return Ok(());
        }
        record.attempted = true;
        record.history.progress = Progress::TransmissionUncertain;
        self.write(record, material.expose())
    }

    /// Record a terminal outcome that the checked branch itself proves at a
    /// finalized height. No principal can supply this point: the recovery
    /// adapter reads it from the chain under the admission lock.
    pub(super) fn settle_checked<D>(
        &mut self,
        pin: &ReadPin<'_, D>,
        id: Hash,
        at: At,
    ) -> Result<(), Code> {
        self.writable()?;
        let principal = self
            .records
            .get(&id)
            .map(|record| record.principal.clone())
            .ok_or(Code::NotFound)?;
        self.observe(&principal, pin, id, Observation::Settled(at))
    }
}

// Transaction owners consume this interface as their edit and exam rows land.
#[allow(dead_code)]
impl Obligations {
    pub(super) fn history<'a>(
        &'a self,
        principal: &'a str,
    ) -> impl Iterator<Item = &'a HistoryEntry> {
        self.records
            .values()
            .filter(move |record| record.principal == principal)
            .map(|record| &record.history)
    }

    /// Keep the exact owner bytes, including any openings and transmission
    /// bytes. Repeating an identical preparation returns the existing record.
    pub(super) fn prepare<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        enrollment: Enrollment,
        assignment: Option<Assignment>,
        material: &[u8],
    ) -> Result<(), Code> {
        self.writable()?;
        if principal.is_empty() || material.is_empty() {
            return Err(Code::InvalidArgument);
        }
        let id = enrollment.id;
        if let Some(record) = self.records.get(&id) {
            if record.principal != principal || record.history.enrollment != enrollment {
                return Err(Code::StaleReference);
            }
            let (_, saved) = self.owned(principal, id)?;
            return if saved.expose() == material {
                Ok(())
            } else {
                Err(Code::StaleReference)
            };
        }
        if self.submissions.contains(&enrollment.submission) || !on_branch(pin, enrollment.at) {
            return Err(Code::StaleReference);
        }
        if let Some(window) = assignment {
            check_assignment(pin, window)?;
        }
        self.write(
            Record {
                principal: principal.to_owned(),
                history: HistoryEntry {
                    enrollment,
                    assignment,
                    progress: Progress::Prepared,
                    inclusion: None,
                    settlement: None,
                },
                attempted: false,
                disclosures: Vec::new(),
                disclosure_proofs: Vec::new(),
                edit_outcome: None,
                exam_expires: None,
                safety: None,
                scheduled_opening: None,
            },
            material,
        )
    }

    pub(super) fn prepare_safety<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        hidden: Hash,
        deadline: SafetyDeadline,
        material: &[u8],
    ) -> Result<(), Code> {
        self.writable()?;
        if principal.is_empty() || material.is_empty() || self.submissions.contains(&hidden) {
            return Err(Code::StaleReference);
        }
        let at = pin.at();
        if at != pin.snapshot().head || self.records.contains_key(&hidden) {
            return Err(Code::StaleReference);
        }
        self.write(
            Record {
                principal: principal.to_owned(),
                history: HistoryEntry {
                    enrollment: Enrollment {
                        id: hidden,
                        submission: hidden,
                        kind: Kind::Safety,
                        at,
                    },
                    assignment: None,
                    progress: Progress::Prepared,
                    inclusion: None,
                    settlement: None,
                },
                attempted: false,
                disclosures: Vec::new(),
                disclosure_proofs: Vec::new(),
                edit_outcome: None,
                exam_expires: None,
                safety: Some(deadline),
                scheduled_opening: None,
            },
            material,
        )
    }

    pub(super) fn record_safety_submission<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        hidden: Hash,
        id: Hash,
        valid_until: u64,
        opening: bool,
    ) -> Result<(), Code> {
        self.writable()?;
        let at = pin.at();
        let (mut record, material) = self.owned(principal, hidden)?;
        if at != pin.snapshot().head {
            return Err(Code::StaleReference);
        }
        if !on_branch(pin, record.history.enrollment.at) {
            record.history.enrollment.at = at;
            record.history.inclusion = None;
            record.history.settlement = None;
        }
        let deadline = record.safety.as_mut().ok_or(Code::NotFound)?;
        let attempt = Some(SafetySubmission { id, at });
        if opening {
            deadline.opening = attempt;
        } else {
            deadline.commitment = attempt;
            deadline.opening = None;
        }
        deadline.valid_until = Some(valid_until);
        record.history.progress = Progress::TransmissionUncertain;
        record.attempted = true;
        self.write(record, material.expose())
    }

    /// The private opening retained for a reservation's hidden seal.
    pub(super) fn safety_material(
        &self,
        principal: &str,
        hidden: Hash,
    ) -> Result<Secret<Vec<u8>>, Code> {
        let (record, material) = self.owned(principal, hidden)?;
        if record.safety.is_none() {
            return Err(Code::NotFound);
        }
        match record.scheduled_opening {
            Some(opening) => Ok(Secret::from_owned(
                opening.split(material.expose())?.0.to_vec(),
            )),
            None => Ok(material.bytes),
        }
    }

    pub(super) fn safety_deadline(&self, id: Hash) -> Option<u64> {
        let record = self.records.get(&id)?;
        SafetyDeadline::open_until(record.history.inclusion).or(record.safety?.valid_until)
    }

    pub(super) fn safety_filings<'a>(
        &'a self,
        principal: &'a str,
        account: Hash,
    ) -> impl Iterator<Item = (&'a HistoryEntry, SafetyDeadline)> {
        self.records.values().filter_map(move |record| {
            let deadline = record.safety?;
            (record.principal == principal && deadline.reporter == account)
                .then_some((&record.history, deadline))
        })
    }

    pub(super) fn retain_exam<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        enrollment: Enrollment,
        material: &[u8],
        expires: u64,
        attempted: bool,
    ) -> Result<(), Code> {
        self.writable()?;
        let id = enrollment.id;
        let mut combined;
        let mut material = material;
        let mut record = if self.records.contains_key(&id) {
            let (mut record, previous) = self.owned(principal, id)?;
            if record.history.enrollment.kind != Kind::Exam || record.exam_expires != Some(expires)
            {
                return Err(Code::Unverified);
            }
            if record.attempted || (!attempted && previous.expose() == material) {
                return Ok(());
            }
            if let Some(opening) = record.scheduled_opening {
                let (_, signed) = opening.split(previous.expose())?;
                combined = material.to_vec();
                combined.extend_from_slice(signed);
                material = &combined;
            }
            record.history.enrollment = enrollment;
            record
        } else {
            if self.submissions.contains(&enrollment.submission) || !on_branch(pin, enrollment.at) {
                return Err(Code::StaleReference);
            }
            Record {
                principal: principal.to_owned(),
                history: HistoryEntry {
                    enrollment,
                    assignment: None,
                    progress: Progress::Prepared,
                    inclusion: None,
                    settlement: None,
                },
                attempted: false,
                disclosures: Vec::new(),
                disclosure_proofs: Vec::new(),
                edit_outcome: None,
                exam_expires: Some(expires),
                safety: None,
                scheduled_opening: None,
            }
        };
        if attempted {
            record.attempted = true;
            record.history.progress = Progress::TransmissionUncertain;
        }
        self.write(record, material)
    }

    pub(super) fn retain_opening(
        &mut self,
        principal: &str,
        id: Hash,
        opening: ScheduledOpening,
        signed: &[u8],
        finalized: u64,
    ) -> Result<(), Code> {
        self.writable()?;
        if signed.is_empty() || signed.len() != opening.length || opening.first > opening.last {
            return Err(Code::InvalidArgument);
        }
        let (mut record, material) = self.owned(principal, id)?;
        let retained = match record.scheduled_opening {
            Some(previous) if previous == opening => return Ok(()),
            Some(previous) if previous.last > finalized => return Err(Code::Busy),
            Some(previous) => previous.split(material.expose())?.0,
            None => material.expose(),
        };
        if self.scheduled_openings.len() == MAX_SCHEDULED_OPENINGS {
            let expired: Vec<_> = self
                .scheduled_openings
                .iter()
                .copied()
                .filter(|id| {
                    self.records[id]
                        .scheduled_opening
                        .is_some_and(|opening| opening.last <= finalized)
                })
                .collect();
            for id in expired {
                let (mut record, material) = self.read(id).map_err(storage_code)?;
                let opening = record.scheduled_opening.as_mut().ok_or(Code::Unverified)?;
                let retained = opening.split(material.expose())?.0;
                opening.length = 0;
                self.write(record, retained)?;
            }
        }
        if self.scheduled_openings.len() >= MAX_SCHEDULED_OPENINGS {
            return Err(Code::LimitExceeded);
        }
        record.scheduled_opening = Some(opening);
        let mut combined = retained.to_vec();
        combined.extend_from_slice(signed);
        self.write(record, Secret::from_owned(combined).expose())
    }

    pub(super) fn scheduled_openings(
        &self,
        next: u64,
    ) -> impl Iterator<Item = (Hash, ScheduledOpening)> {
        self.scheduled_openings.iter().filter_map(move |id| {
            let record = &self.records[id];
            let opening = record.scheduled_opening?;
            ((opening.first..=opening.last).contains(&next)
                && record.history.progress != Progress::Cancelled)
                .then_some((*id, opening))
        })
    }

    pub(super) fn scheduled_opening(&self, id: Hash) -> Option<ScheduledOpening> {
        self.records.get(&id)?.scheduled_opening
    }

    pub(super) fn signed_opening(&self, id: Hash) -> Result<Secret<Vec<u8>>, Code> {
        let (record, material) = self.read(id).map_err(storage_code)?;
        let opening = record.scheduled_opening.ok_or(Code::NotFound)?;
        Ok(Secret::from_owned(
            opening.split(material.expose())?.1.to_vec(),
        ))
    }

    pub(super) fn exam_filings(&self) -> impl Iterator<Item = (&str, &HistoryEntry, u64)> {
        self.records.values().filter_map(|record| {
            record
                .exam_expires
                .map(|expires| (record.principal.as_str(), &record.history, expires))
        })
    }

    pub(super) fn update_exam(
        &mut self,
        principal: &str,
        history: HistoryEntry,
    ) -> Result<(), Code> {
        self.writable()?;
        let (mut record, material) = self.owned(principal, history.enrollment.id)?;
        if record.exam_expires.is_none() {
            return Err(Code::Unverified);
        }
        if record.history != history {
            record.history = history;
            self.write(record, material.expose())?;
        }
        Ok(())
    }

    /// Consume the one start for these signed submission bytes. The trusted
    /// owner supplies a live admission recheck for window, inclusion, consent,
    /// budget and authority. The callback starts exactly the checked effect
    /// and can return a completion handle to await outside the admission lock.
    pub(super) fn transmit<D, T>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        id: Hash,
        recheck: impl FnOnce(&HistoryEntry) -> Result<(), Code>,
        start: impl FnOnce(&[u8]) -> Result<T, Code>,
    ) -> Result<T, Code> {
        self.transmit_inner(principal, pin, id, false, recheck, start)
    }

    /// Retry after the enrollment journal proved an identical queue write
    /// eligible. Keep the existing protected material and exposure record.
    pub(super) fn transmit_edit_retry<D, T>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        id: Hash,
        start: impl FnOnce(&[u8]) -> Result<T, Code>,
    ) -> Result<T, Code> {
        self.transmit_inner(principal, pin, id, true, |_| Ok(()), start)
    }

    fn transmit_inner<D, T>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        id: Hash,
        retry: bool,
        recheck: impl FnOnce(&HistoryEntry) -> Result<(), Code>,
        start: impl FnOnce(&[u8]) -> Result<T, Code>,
    ) -> Result<T, Code> {
        self.writable()?;
        let (mut record, material) = self.owned(principal, id)?;
        let history = &mut record.history;
        let fresh = history.progress == Progress::Prepared && !record.attempted;
        let eligible_retry = retry
            && history.enrollment.kind == Kind::Edit
            && history.progress == Progress::TransmissionUncertain
            && history.inclusion.is_none()
            && record.disclosures.is_empty();
        if !(fresh || eligible_retry) {
            return Err(Code::Busy);
        }
        if pin.at() != pin.snapshot().head
            || !on_branch(pin, history.enrollment.at)
            || history
                .assignment
                .is_some_and(|window| !on_branch(pin, window.at))
            || (history.enrollment.kind == Kind::Edit && history.assignment.is_none())
        {
            return Err(Code::StaleReference);
        }
        recheck(history)?;
        history.progress = Progress::TransmissionUncertain;
        record.attempted = true;
        self.write(record, material.expose())?;
        start(material.expose())
    }

    /// Recover material for local review. This lends bytes to the owner and
    /// confers no authority to send them. An ambiguous send stays consumed.
    pub(super) fn review<T>(
        &self,
        principal: &str,
        id: Hash,
        review: impl FnOnce(&HistoryEntry, &[u8]) -> Result<T, Code>,
    ) -> Result<T, Code> {
        let (record, material) = self.owned(principal, id)?;
        review(&record.history, material.expose())
    }

    pub(super) fn review_edit<T>(
        &self,
        principal: &str,
        id: Hash,
        payload_bytes: u64,
        review: impl FnOnce(&HistoryEntry, &[u8]) -> Result<T, Code>,
    ) -> Result<T, Code> {
        let length = crate::training::commit::protected_length(payload_bytes)
            .map_err(super::capacity::payload_error)?;
        let (record, material) = self.owned_bounded(principal, id, Some(length))?;
        if record.history.enrollment.kind != Kind::Edit {
            return Err(Code::Unverified);
        }
        review(&record.history, material.expose())
    }

    pub(super) fn cancel(&mut self, principal: &str, id: Hash) -> Result<(), Code> {
        self.writable()?;
        let (mut record, material) = self.owned(principal, id)?;
        if record.history.progress == Progress::Settled {
            return Err(Code::StaleReference);
        }
        record.history.progress = Progress::Cancelled;
        self.write(record, material.expose())
    }

    /// An owner can explicitly close work that never reached transmission.
    pub(super) fn discard_unsent(&mut self, principal: &str, id: Hash) -> Result<(), Code> {
        self.writable()?;
        let (mut record, material) = self.owned(principal, id)?;
        if record.attempted || record.history.inclusion.is_some() {
            return Err(Code::Busy);
        }
        record.history.progress = Progress::Settled;
        self.write(record, material.expose())
    }

    pub(super) fn observe<D>(
        &mut self,
        principal: &str,
        pin: &ReadPin<'_, D>,
        id: Hash,
        observation: Observation,
    ) -> Result<(), Code> {
        self.writable()?;
        let (mut record, material) = self.owned(principal, id)?;
        let history = &mut record.history;
        if history.progress == Progress::Settled {
            return Err(Code::StaleReference);
        }
        match observation {
            Observation::Assigned(window) => {
                check_assignment(pin, window)?;
                if history
                    .assignment
                    .is_some_and(|old| old != window && on_branch(pin, old.at))
                {
                    return Err(Code::StaleReference);
                }
                history.assignment = Some(window);
            }
            Observation::Included(at) => {
                if !record.attempted
                    || !on_branch(pin, at)
                    || at.height < history.enrollment.at.height
                {
                    return Err(Code::StaleReference);
                }
                history.inclusion = Some(at);
                history.progress = Progress::Included;
            }
            Observation::Reorganized => {
                let changed = !on_branch(pin, history.enrollment.at)
                    || history
                        .assignment
                        .is_some_and(|window| !on_branch(pin, window.at))
                    || history.inclusion.is_some_and(|at| !on_branch(pin, at));
                if !changed {
                    return Err(Code::StaleReference);
                }
                history.progress = Progress::Reorganized;
            }
            Observation::Settled(at) => {
                let finalized = pin
                    .finalized()
                    .map_err(|error| super::branch::read_code(&error))?;
                if !on_branch(pin, at)
                    || at.height > finalized.height
                    || at.height < history.enrollment.at.height
                {
                    return Err(Code::StaleReference);
                }
                history.settlement = Some(at);
                history.progress = Progress::Settled;
            }
        }
        self.write(record, material.expose())
    }

    fn owned(&self, principal: &str, id: Hash) -> Result<(Record, OpenedMaterial), Code> {
        self.owned_bounded(principal, id, None)
    }

    fn owned_bounded(
        &self,
        principal: &str,
        id: Hash,
        expected_material: Option<u64>,
    ) -> Result<(Record, OpenedMaterial), Code> {
        if self.reopen_required {
            return Err(Code::Unavailable);
        }
        let indexed = self
            .records
            .get(&id)
            .filter(|record| record.principal == principal)
            .ok_or(Code::NotFound)?;
        let (stored, material) = self
            .read_bounded(id, expected_material)
            .map_err(storage_code)?;
        if stored != *indexed {
            return Err(Code::Unverified);
        }
        Ok((stored, material))
    }
}

fn check_assignment<D>(pin: &ReadPin<'_, D>, window: Assignment) -> Result<(), Code> {
    let Trial { heights, anchor } = window.deadline;
    if !on_branch(pin, window.at)
        || !heights
            .a
            .checked_sub(1)
            .is_some_and(|height| pin.ancestor(height).is_ok_and(|at| at.block_id == anchor))
        || !(heights.a <= heights.c
            && heights.c < heights.s
            && heights.s <= heights.f
            && heights.f <= heights.b)
    {
        return Err(Code::StaleReference);
    }
    Ok(())
}

fn on_branch<D>(pin: &ReadPin<'_, D>, at: At) -> bool {
    pin.ancestor(at.height).is_ok_and(|ancestor| ancestor == at)
}

struct ReleaseJournal<'a> {
    obligations: &'a mut Obligations,
    principal: String,
    proof: Option<Hash>,
}

impl reveal::Journal for ReleaseJournal<'_> {
    fn record(&mut self, decision: reveal::Decision) -> Result<(), reveal::Error> {
        let error = |code| match code {
            Code::LimitExceeded => reveal::Error::Capacity(crate::training::Error::HostCapacity(
                io::ErrorKind::OutOfMemory,
            )),
            _ => reveal::Error::Storage,
        };
        self.obligations.writable().map_err(error)?;
        let (mut record, material) = self
            .obligations
            .owned(&self.principal, decision.review.commit)
            .map_err(error)?;
        let history = &record.history;
        let trial = history
            .assignment
            .ok_or(reveal::Error::Enrollment)?
            .deadline
            .heights;
        if history.enrollment.kind != Kind::Edit
            || !record.attempted
            || matches!(history.progress, Progress::Cancelled | Progress::Settled)
            || decision.review.landing != trial.b
            || !decision
                .checked_through
                .checked_add(1)
                .is_some_and(|next| (trial.f..=trial.b).contains(&next))
        {
            return Err(reveal::Error::Enrollment);
        }
        if record
            .disclosures
            .iter()
            .any(|old| old.review.draw == decision.review.draw)
        {
            return Err(reveal::Error::Duplicate);
        }
        record.disclosures.push(decision);
        if let Some(proof) = self.proof {
            record
                .disclosure_proofs
                .push((decision.review.opening, proof));
        }
        self.obligations
            .write(record, material.expose())
            .map_err(error)
    }

    fn decisions(&self, commit: Hash) -> Result<Vec<reveal::Decision>, reveal::Error> {
        self.obligations
            .disclosures(&self.principal, commit)
            .map(<[_]>::to_vec)
            .map_err(|_| reveal::Error::Storage)
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn storage_code(error: io::Error) -> Code {
    let fallback = storage_fallback(&error);
    Failure::startup_io(error, fallback.into()).request_code()
}

fn storage_fallback(error: &io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        #[cfg(windows)]
        io::ErrorKind::WouldBlock => Code::Busy,
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Code::Unverified,
        io::ErrorKind::OutOfMemory | io::ErrorKind::StorageFull => Code::LimitExceeded,
        _ => Code::Unavailable,
    }
}
