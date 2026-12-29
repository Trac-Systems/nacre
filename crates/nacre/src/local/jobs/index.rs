use std::collections::{HashMap, HashSet};

use super::*;

pub(super) type JobKey = (Hash, Hash);
type ResultKey = (Hash, Hash, Lineage);

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub(super) struct Lineage {
    genesis: Hash,
    split: Hash,
    revision: u64,
    domain: (u32, u32),
}

impl Lineage {
    pub(super) fn from_pin<D>(pin: &ReadPin<'_, D>, net: Net) -> Self {
        let snapshot = pin.snapshot();
        Self {
            genesis: pin.genesis().hash(),
            split: snapshot.split_id,
            revision: snapshot.revision,
            domain: (net.network_id(), net.fork_id()),
        }
    }

    fn from_record(job: Record) -> Self {
        Self {
            genesis: job.genesis,
            split: job.split_id,
            revision: job.revision,
            domain: job.domain(),
        }
    }
}

pub(super) struct Entry {
    pub(super) record: Record,
    pub(super) running: bool,
    pub(super) bytes: u64,
    pub(super) verified: Cell<Option<[Stamp; 2]>>,
}

#[derive(Default)]
struct Slots {
    active: usize,
    jobs: Vec<(JobKey, Entry)>,
}

impl Slots {
    fn position(&self, id: Hash) -> std::result::Result<usize, usize> {
        self.jobs.binary_search_by_key(&id, |((_, id), _)| *id)
    }
}

struct Candidate {
    job: Hash,
    next: Option<usize>,
}

#[derive(Default)]
pub(super) struct Index {
    slots: HashMap<Hash, Slots>,
    known: HashSet<(Hash, Hash)>,
    results: HashMap<ResultKey, usize>,
    candidates: Vec<Candidate>,
    live: HashMap<(Hash, Hash), usize>,
    usage: records::Usage,
}

// Keep the full-key and per-principal charge used by sealed-record recovery.
// It covers the per-principal vector, including the old
// allocation during growth and slack at the hash table's load factor.
pub(super) const ENTRY_BYTES: u64 = 8
    * (size_of::<(JobKey, Entry)>()
        + size_of::<(Hash, usize, usize)>()
        + 2 * size_of::<(Hash, Hash)>()
        + 2 * (size_of::<(ResultKey, usize)>() + size_of::<Candidate>())
        + 2 * size_of::<((Hash, Hash), usize)>()) as u64;

impl Index {
    pub(super) fn entries(&self) -> impl Iterator<Item = (&JobKey, &Entry)> {
        self.slots
            .values()
            .flat_map(|slots| slots.jobs.iter().map(|(key, entry)| (key, entry)))
    }

    pub(super) fn principal_entries(&self, principal: Hash) -> &[(JobKey, Entry)] {
        self.slots
            .get(&principal)
            .map_or(&[], |slots| slots.jobs.as_slice())
    }

    pub(super) fn entry(&self, key: JobKey) -> Result<&Entry> {
        let slots = self.slots.get(&key.0).ok_or(Code::NotFound)?;
        let at = slots.position(key.1).map_err(|_| Code::NotFound)?;
        Ok(&slots.jobs[at].1)
    }

    /// Report a job's worker as exited without a new record (spec 12 §5).
    pub(super) fn stop(&mut self, key: JobKey) {
        if let Some(slots) = self.slots.get_mut(&key.0)
            && let Ok(at) = slots.position(key.1)
        {
            slots.jobs[at].1.running = false;
        }
    }

    pub(super) fn has_result(&self, principal: Hash, id: Hash) -> bool {
        self.known.contains(&(principal, id))
    }

    pub(super) fn results(
        &self,
        principal: Hash,
        id: Hash,
        lineage: Lineage,
    ) -> Result<impl Iterator<Item = &Entry>> {
        let &first = self
            .results
            .get(&(principal, id, lineage))
            .ok_or(Code::WrongBranch)?;
        Ok(
            std::iter::successors(Some(first), |&i| self.candidates[i].next).map(move |i| {
                self.entry((principal, self.candidates[i].job))
                    .expect("indexed result candidate")
            }),
        )
    }

    pub(super) fn usage(&self) -> records::Usage {
        self.usage
    }

    pub(super) fn usage_after(&self, key: JobKey, bytes: u64) -> Result<records::Usage> {
        if let Ok(entry) = self.entry(key) {
            self.usage.grow(entry.bytes, bytes)
        } else {
            self.usage.add(bytes)
        }
    }

    pub(super) fn references(&self, scope: Hash, id: Hash) -> usize {
        self.live.get(&(scope, id)).copied().unwrap_or_default()
    }

    pub(super) fn has_principal(&self, principal: Hash) -> bool {
        self.slots.contains_key(&principal)
    }

    pub(super) fn check_retained(&self, key: JobKey) -> Result<()> {
        if self.entry(key).is_ok() {
            return Err(Code::StaleReference);
        }
        if self.principal_entries(key.0).len() >= RETAINED_JOBS {
            return Err(Code::Busy);
        }
        Ok(())
    }

    pub(super) fn active(&self, principal: Hash) -> usize {
        self.slots.get(&principal).map_or(0, |slots| slots.active)
    }

    pub(super) fn check_active(&self, principal: Hash) -> Result<()> {
        if self.active(principal) >= ACTIVE_JOBS {
            return Err(Code::Busy);
        }
        Ok(())
    }

    /// Check this ledger's slots. Creation also needs a cross-ledger reservation.
    pub(super) fn check_start(&self, key: JobKey) -> Result<()> {
        self.check_retained(key)?;
        self.check_active(key.0)
    }

    pub(super) fn reserve(&mut self, principal: Hash, record: Record) -> Result<()> {
        if !self.slots.contains_key(&principal) {
            self.slots.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
        }
        let slots = self.slots.entry(principal).or_default();
        let previous = match slots.position(record.id) {
            Ok(at) => Some(slots.jobs[at].1.record.state),
            Err(_) => {
                slots.jobs.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
                None
            }
        };
        if record.state.live_output().is_some() && previous.and_then(State::live_output).is_none() {
            self.live.try_reserve(2).map_err(|_| Code::LimitExceeded)?;
        }
        if matches!(record.state, State::Complete(_)) {
            self.known.try_reserve(2).map_err(|_| Code::LimitExceeded)?;
            self.results
                .try_reserve(2)
                .map_err(|_| Code::LimitExceeded)?;
            self.candidates
                .try_reserve(2)
                .map_err(|_| Code::LimitExceeded)?;
        }
        Ok(())
    }

    // Called after the record is durable, with the necessary capacity already
    // reserved. The file is the only durable publication of jobs and indexes.
    pub(super) fn apply(
        &mut self,
        key: JobKey,
        record: Record,
        running: bool,
        bytes: u64,
        usage: records::Usage,
    ) {
        self.usage = usage;
        let principal = key.0;
        let slots = self.slots.get_mut(&principal).expect("reserved principal");
        let entry = Entry {
            record,
            running,
            bytes,
            verified: Cell::new(None),
        };
        let previous = match slots.position(key.1) {
            Ok(at) => Some(std::mem::replace(&mut slots.jobs[at].1, entry).record.state),
            Err(at) => {
                slots.jobs.insert(at, (key, entry));
                None
            }
        };
        slots.active += usize::from(record.state.active());
        slots.active -= usize::from(previous.is_some_and(State::active));

        let before = previous.and_then(State::live_output);
        let after = record.state.live_output();
        if before != after {
            let scope = record.scope(principal);
            if let Some(output) = before {
                for object in [output.descriptor.id, output.page.id] {
                    let key = (scope, object);
                    let count = self.live.get_mut(&key).expect("indexed live object");
                    *count -= 1;
                    if *count == 0 {
                        self.live.remove(&key);
                    }
                }
            }
            if let Some(output) = after {
                for object in [output.descriptor.id, output.page.id] {
                    *self.live.entry((scope, object)).or_default() += 1;
                }
            }
        }

        // Try the earliest checked point first. Appends preserve the checked
        // prefix, and branch exclusions apply to a suffix of that prefix.
        if let State::Complete(output) = record.state {
            for object in [output.descriptor.id, output.page.id] {
                self.known.insert((principal, object));
                let result = (principal, object, Lineage::from_record(record));
                self.insert_candidate(result, record);
            }
        }
    }

    // Store all links in a single allocation so releasing the full index
    // under pressure does not walk and free a vector per unrelated result.
    fn insert_candidate(&mut self, key: ResultKey, record: Record) {
        let rank = priority(record);
        let mut previous = None;
        let mut next = self.results.get(&key).copied();
        while let Some(i) = next {
            let candidate = &self.candidates[i];
            let entry = self
                .entry((key.0, candidate.job))
                .expect("indexed result candidate");
            if priority(entry.record) >= rank {
                break;
            }
            previous = next;
            next = candidate.next;
        }
        let index = self.candidates.len();
        self.candidates.push(Candidate {
            job: record.id,
            next,
        });
        if let Some(i) = previous {
            self.candidates[i].next = Some(index);
        } else {
            self.results.insert(key, index);
        }
    }
}

// Within one result lineage the principal, genesis and domain are fixed.
// Group the exact on-disk pairs without changing which heights come first.
pub(super) fn physical_pair(record: Record, output: Output) -> (u64, Hash, Hash, Hash) {
    (
        record.at.height,
        record.at.block_id,
        output.descriptor.id,
        output.page.id,
    )
}

fn priority(record: Record) -> ((u64, Hash, Hash, Hash), u64, Hash) {
    let State::Complete(output) = record.state else {
        unreachable!("only complete records are result candidates");
    };
    (physical_pair(record, output), record.head.height, record.id)
}
