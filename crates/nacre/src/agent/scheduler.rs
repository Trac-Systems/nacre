mod archive;

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

use nacre_codec::Hash;
use serde::{Deserialize, Serialize};

use super::{
    Error, MAX_IDENTIFIER_BYTES, Result, identifier,
    models::Model,
    policy::{Job, Role},
};
use crate::local::roots::Root;

use archive::{Segment, Space};

#[cfg(test)]
pub(super) use archive::TEST_SPACE;

const LOCK_FILE: &str = "agent-scheduler-v1.lock";

pub(super) struct Scheduler<'a>(pub &'a Root);

#[derive(Default)]
#[cfg_attr(test, derive(Serialize))]
pub(super) struct State {
    #[cfg_attr(test, serde(skip))]
    config: Option<Root>,
    live: Live,
    updates: BTreeMap<String, Update>,
    admission: bool,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Live {
    /// Overload and failure state by model ID.
    health: BTreeMap<String, Health>,
    active: BTreeMap<String, Reservation>,
    reconciling_stop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ledger_revision: Option<Hash>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Reservation {
    model: String,
    attempt: Attempt,
}

#[derive(Deserialize, Serialize)]
struct Update {
    entry: Entry,
    segments: Vec<Segment>,
}

#[derive(Clone, Deserialize, Serialize)]
enum Entry {
    Model(Run),
    Script(String),
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
struct Health {
    failures: u64,
    resume_at: u64,
    suspended: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct Run {
    role: Role,
    model: String,
    steps: usize,
    tail: Option<Hash>,
    pending: Option<Attempt>,
    sealed: bool,
}

impl Run {
    fn new(role: Role, model: String) -> Self {
        Self {
            role,
            model,
            steps: 0,
            tail: None,
            pending: None,
            sealed: false,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Receipt {
    pub id: String,
    pub input: Hash,
    pub output: Option<Hash>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Attempt {
    payload: Hash,
    key: String,
    status: Status,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
enum Status {
    Active,
    /// Not sent, or refused before it was processed: asked again with the
    /// same idempotency key.
    Retry,
    Failed,
    /// Sent with an unknown outcome. Its place is free, and the run
    /// continues only with the same request under the same idempotency key,
    /// unless the owner confirms its cancellation.
    Open,
}

pub(super) enum Outcome {
    Completed {
        id: String,
        output: Option<Hash>,
    },
    Unsent,
    Retry(Option<u64>),
    AmbiguousOverload {
        resume_at: Option<u64>,
        conflict: bool,
    },
    Failed,
    Conflict {
        completed: bool,
    },
    Unknown,
}

impl Scheduler<'_> {
    /// Hold one lock across reading, deciding and publishing a new snapshot.
    /// The lock inode is separate from the atomically replaced data file.
    pub(super) fn update<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.persist(change, false, Ok)
    }

    /// Only resolve or record the outcome of an existing attempt.
    pub(super) fn settle<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.persist(change, true, Ok)
    }

    pub(super) fn write_scratch<T>(&self, write: impl FnOnce(Space) -> Result<T>) -> Result<T> {
        self.update(|state| write(Space::measure(self.0)?.for_completions(&state.live)?))
    }

    pub(super) fn recipe<T, U>(
        &self,
        plan: impl FnOnce(&mut State) -> Result<T>,
        publish: impl FnOnce(T) -> Result<U>,
    ) -> Result<U> {
        self.persist(plan, false, publish)
    }

    fn persist<T, U>(
        &self,
        change: impl FnOnce(&mut State) -> Result<T>,
        settling: bool,
        after: impl FnOnce(T) -> Result<U>,
    ) -> Result<U> {
        let _lock = super::storage::lock(self.0, LOCK_FILE, settling)?;
        let live = archive::load(self.0)?;
        let mut state = State {
            config: Some(self.0.clone()),
            live: live.clone(),
            ..State::default()
        };
        let result = change(&mut state)?;
        if state.live != live || !state.updates.is_empty() {
            let reserve_space = state.admission || (!settling && !state.live.active.is_empty());
            archive::commit(self.0, state.live, state.updates, reserve_space)?;
        }
        after(result)
    }
}

impl State {
    fn entry(&self, id: &str) -> Result<Option<Entry>> {
        if let Some(update) = self.updates.get(id) {
            return Ok(Some(update.entry.clone()));
        }
        match &self.config {
            Some(config) => archive::entry(config, id),
            None => Ok(None),
        }
    }

    fn set_entry(&mut self, id: &str, entry: Entry, segment: Option<Segment>) {
        let update = self.updates.entry(id.into()).or_insert_with(|| Update {
            entry: entry.clone(),
            segments: Vec::new(),
        });
        update.entry = entry;
        update.segments.extend(segment);
    }

    pub(super) fn observe_stop(&mut self) {
        self.live.reconciling_stop = !self.live.active.is_empty();
    }

    fn settle_stop(&mut self) {
        if self.live.reconciling_stop {
            self.observe_stop();
        }
    }

    /// How many requests are in flight across every model.
    pub(super) fn in_flight(&self) -> usize {
        self.live.active.len()
    }

    /// Admit one request to `model`, which the job names, within the
    /// model's `max_in_flight`. The caller checks a list-wide limit first.
    pub(super) fn reserve(
        &mut self,
        job: &Job,
        role: Role,
        model: &Model,
        now: u64,
        payload: Hash,
    ) -> Result<String> {
        if self.live.reconciling_stop || model.id() != job.chat.model {
            return Err(Error::Capacity);
        }
        if self
            .live
            .active
            .values()
            .filter(|active| active.model == model.id())
            .count()
            >= model.max_in_flight()
        {
            return Err(Error::Capacity);
        }
        if self
            .live
            .health
            .get(model.id())
            .is_some_and(|health| health.suspended || now < health.resume_at)
        {
            return Err(Error::Capacity);
        }
        let mut run = match self.entry(&job.run)? {
            Some(Entry::Model(run)) => run,
            Some(Entry::Script(_)) => return Err(Error::Policy),
            None => Run::new(role, job.chat.model.clone()),
        };
        if run.sealed
            || run.role != role
            || run.model != job.chat.model
            || job.step != run.steps
            || self.live.active.contains_key(&job.run)
        {
            return Err(Error::Policy);
        }
        let mut attempt = match run.pending.take() {
            Some(attempt)
                if matches!(attempt.status, Status::Retry | Status::Open)
                    && attempt.payload == payload =>
            {
                attempt
            }
            Some(_) => return Err(Error::Policy),
            None => {
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).map_err(|_| Error::Storage)?;
                Attempt {
                    payload,
                    key: super::hex(&nonce),
                    status: Status::Active,
                }
            }
        };
        attempt.status = Status::Active;
        let key = attempt.key.clone();
        self.live.active.insert(
            job.run.clone(),
            Reservation {
                model: job.chat.model.clone(),
                attempt,
            },
        );
        self.set_entry(&job.run, Entry::Model(run), None);
        self.admission = true;
        Ok(key)
    }

    pub(super) fn finish(
        &mut self,
        job: &Job,
        key: &str,
        outcome: Outcome,
        now: SystemTime,
        jitter: u64,
        input: Hash,
    ) -> Result<()> {
        let rounded = deadline(now, 0).ok_or(Error::Storage)?;
        let now = seconds(now)?;
        let Some(Entry::Model(mut run)) = self.entry(&job.run)? else {
            return Err(Error::Storage);
        };
        if run.steps != job.step || run.model != job.chat.model {
            return Err(Error::Storage);
        }
        let health = self.live.health.entry(run.model.clone()).or_default();
        let Some(active) = self.live.active.get(&job.run) else {
            if run
                .pending
                .as_ref()
                .is_none_or(|attempt| attempt.key != key || attempt.status != Status::Failed)
            {
                return Err(Error::Storage);
            }
            // Cancellation releases the reservation. A late reply for the
            // confirmed attempt can still update the health of its model.
            match outcome {
                Outcome::Retry(resume_at) => health.record_overload(rounded, jitter, resume_at),
                Outcome::AmbiguousOverload {
                    resume_at,
                    conflict,
                } => {
                    health.suspended |= conflict;
                    health.record_overload(rounded, jitter, resume_at);
                }
                Outcome::Conflict { .. } => health.suspended = true,
                _ => return Err(Error::Storage),
            }
            return Ok(());
        };
        if active.attempt.key != key {
            return Err(Error::Storage);
        }
        let mut segment = None;
        let status = match outcome {
            Outcome::Completed { id, output } => {
                if !identifier(&id) {
                    return Err(Error::Storage);
                }
                segment = Some(Segment::append(
                    &mut run,
                    vec![
                        job.public_provenance
                            .then_some(Receipt { id, input, output }),
                    ],
                )?);
                if now >= health.resume_at {
                    health.failures = 0;
                    health.resume_at = 0;
                }
                if *health == Health::default() {
                    self.live.health.remove(&run.model);
                }
                None
            }
            Outcome::Unsent => Some(Status::Retry),
            Outcome::Retry(after) => {
                health.record_overload(rounded, jitter, after);
                Some(Status::Retry)
            }
            Outcome::AmbiguousOverload {
                resume_at,
                conflict,
            } => {
                health.suspended |= conflict;
                health.record_overload(rounded, jitter, resume_at);
                Some(Status::Open)
            }
            Outcome::Failed => {
                health.record_failure(rounded);
                Some(Status::Failed)
            }
            Outcome::Conflict { completed } => {
                health.suspended = true;
                Some(if completed {
                    Status::Failed
                } else {
                    Status::Open
                })
            }
            Outcome::Unknown => {
                health.record_failure(rounded);
                Some(Status::Open)
            }
        };
        let mut attempt = self
            .live
            .active
            .remove(&job.run)
            .ok_or(Error::Storage)?
            .attempt;
        run.pending = status.map(|status| {
            attempt.status = status;
            attempt
        });
        self.set_entry(&job.run, Entry::Model(run), segment);
        self.settle_stop();
        Ok(())
    }

    /// The owner may acknowledge a provider-confirmed cancellation of an
    /// abandoned attempt, in flight or with an unknown outcome. A cancelled
    /// logical request still cannot replay.
    pub(super) fn confirm_cancel(&mut self, id: &str, key: &str) -> Result<()> {
        let Some(Entry::Model(mut run)) = self.entry(id)? else {
            return Err(Error::Policy);
        };
        let mut attempt = match self.live.active.get(id) {
            Some(active) if active.attempt.key == key => {
                self.live.active.remove(id).ok_or(Error::Storage)?.attempt
            }
            Some(_) => return Err(Error::Policy),
            None => match run.pending.take() {
                Some(attempt) if attempt.status == Status::Open && attempt.key == key => attempt,
                _ => return Err(Error::Policy),
            },
        };
        attempt.status = Status::Failed;
        run.pending = Some(attempt);
        self.set_entry(id, Entry::Model(run), None);
        self.settle_stop();
        Ok(())
    }

    pub(super) fn recipe_space(
        &self,
        destination: &Root,
        new_dir: bool,
    ) -> Result<impl FnMut(usize) -> Result<()> + use<>> {
        let config = self.config.as_ref().ok_or(Error::Storage)?;
        let mut space = Space::measure(destination)?;
        if super::storage::same_volume(config, destination)? {
            space.before_recipe(&self.live, &self.updates)?;
        }
        if new_dir {
            space.charge_file(1)?;
        }
        Ok(move |len| space.charge_file(len))
    }

    pub(super) fn check_recipe_scratch(&self, id: &str, copy_ids: bool) -> Result<()> {
        let Some(Entry::Model(run)) = self.entry(id)? else {
            return Err(Error::Provenance);
        };
        let config = self.config.as_ref().ok_or(Error::Storage)?;
        let mut space = Space::measure(config)?;
        space.before_recipe(&self.live, &self.updates)?;
        space.charge_file(archive::ReceiptIds::storage_bytes(run.steps)?)?;
        if copy_ids {
            space.charge_file(
                run.steps
                    .checked_mul(MAX_IDENTIFIER_BYTES + 1)
                    .ok_or(Error::Storage)?,
            )?;
        }
        Ok(())
    }

    pub(super) fn verified_run(
        &mut self,
        id: &str,
        role: Role,
        expected_steps: Option<usize>,
        mut visit: impl FnMut(&Receipt) -> Result<()>,
    ) -> Result<String> {
        let Some(Entry::Model(mut run)) = self.entry(id)? else {
            return Err(Error::Provenance);
        };
        if run.role != role
            || self.live.active.contains_key(id)
            || run.pending.is_some()
            || run.steps == 0
            || expected_steps.is_some_and(|count| run.steps != count)
        {
            return Err(Error::Provenance);
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut disk_ids = self
            .config
            .as_ref()
            .map(|root| archive::ReceiptIds::new(root, run.steps))
            .transpose()?;
        let mut verify = |receipt: Option<Receipt>| {
            let receipt = receipt
                .filter(|receipt| receipt.output.is_some())
                .ok_or(Error::Provenance)?;
            if let Some(ids) = &mut disk_ids {
                ids.insert(&receipt.id)?;
            } else if !identifier(&receipt.id) || !ids.insert(receipt.id.clone()) {
                return Err(Error::Provenance);
            }
            visit(&receipt)
        };
        let buffered = self
            .updates
            .get(id)
            .map(|update| update.segments.as_slice())
            .unwrap_or_default();
        let mut archived = run.clone();
        if let Some(segment) = buffered.first() {
            segment.before(&mut archived);
        }
        if archived.steps != 0 {
            archive::receipts(
                self.config.as_ref().ok_or(Error::Storage)?,
                id,
                &archived,
                &mut verify,
            )?;
        }
        for segment in buffered {
            segment.steps.iter().cloned().try_for_each(&mut verify)?;
        }
        let model = run.model.clone();
        if !run.sealed {
            run.sealed = true;
            self.set_entry(id, Entry::Model(run), None);
        }
        Ok(model)
    }

    pub(super) fn seal_script(&mut self, id: &str, builder: &str) -> Result<()> {
        match self.entry(id)? {
            Some(Entry::Script(prior)) if prior == builder => Ok(()),
            Some(_) => Err(Error::Provenance),
            None => {
                self.set_entry(id, Entry::Script(builder.into()), None);
                Ok(())
            }
        }
    }
}

impl Health {
    fn record_overload(&mut self, now: u64, jitter: u64, resume_at: Option<u64>) {
        let seconds = backoff(self.failures, jitter);
        self.record_failure(now);
        self.resume_at = self
            .resume_at
            .max(resume_at.unwrap_or_else(|| now.saturating_add(seconds)));
    }

    fn record_failure(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        if self.failures.is_multiple_of(3) {
            self.resume_at = self.resume_at.max(now.saturating_add(600));
        }
    }
}

fn backoff(failures: u64, jitter: u64) -> u64 {
    let base = (5u64 << failures.min(5)).min(120);
    base + jitter % ((base / 2).min(120 - base) + 1)
}

pub(super) fn seconds(now: SystemTime) -> Result<u64> {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| Error::Capacity)
}

/// Persist whole Unix seconds, rounding fractional deadlines toward the future.
pub(super) fn deadline(now: SystemTime, delay: u64) -> Option<u64> {
    let elapsed = now.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(
        elapsed
            .saturating_add(Duration::from_secs(delay))
            .as_secs()
            .saturating_add(u64::from(elapsed.subsec_nanos() != 0)),
    )
}
