//! Resource accounting for checked jobs, under the admission journal's writer lock.

use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
};

use nacre_codec::Hash;
use nacre_order::node::At;
use serde::{Deserialize, Serialize};

use super::{
    AssetId, AttemptId, BaseAmount, Budget, Debit, EffectId, Error, GrantId, Reserve, Result,
    storage::{PrivateFile, file_len},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) enum Resource {
    Requests,
    Fees,
    Spend,
    Asset(Hash),
    ProviderRequests,
    ProviderTokens,
    DeviceMillis,
    ExternalCost(Hash),
}

/// One amount per resource, in its own units. Absent entries mean zero.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Cost(BTreeMap<Resource, u128>);

impl Cost {
    pub(in crate::local) fn review(&self) -> Vec<(Resource, String)> {
        self.0
            .iter()
            .map(|(&resource, units)| (resource, units.to_string()))
            .collect()
    }

    pub(crate) fn set(&mut self, resource: Resource, units: u128) {
        if units == 0 {
            self.0.remove(&resource);
        } else {
            self.0.insert(resource, units);
        }
    }

    pub(crate) fn get(&self, resource: Resource) -> u128 {
        self.0.get(&resource).copied().unwrap_or_default()
    }

    pub(crate) fn set_provider_tokens(&mut self, input: u64, output: u64) -> Result<()> {
        let tokens = input.checked_add(output).ok_or(Error::Overflow)?;
        self.set(Resource::ProviderTokens, tokens.into());
        Ok(())
    }

    fn overlay_budget(&mut self, budget: &Budget) {
        self.set(Resource::Requests, budget.requests.into());
        self.set(Resource::Fees, budget.amounts.fees.get());
        self.set(Resource::Spend, budget.amounts.spend.get());
        self.0
            .retain(|resource, _| !matches!(resource, Resource::Asset(_)));
        for (&asset, &amount) in &budget.amounts.assets {
            self.set(Resource::Asset(asset.get()), amount);
        }
    }

    pub(in crate::local) fn with_budget(mut self, budget: &Budget) -> Self {
        self.overlay_budget(budget);
        self
    }

    fn budget(&self) -> Result<Budget> {
        let mut amounts = Debit {
            fees: BaseAmount::new(self.get(Resource::Fees)),
            spend: BaseAmount::new(self.get(Resource::Spend)),
            ..Debit::default()
        };
        for (&resource, &amount) in &self.0 {
            if let Resource::Asset(id) = resource {
                amounts.set_asset(AssetId::new(id).ok_or(Error::Corrupt)?.amount(amount));
            }
        }
        Ok(Budget {
            requests: self
                .get(Resource::Requests)
                .try_into()
                .map_err(|_| Error::Overflow)?,
            amounts,
        })
    }

    fn add(&self, other: &Self) -> Result<Self> {
        let mut total = self.clone();
        for (&resource, &units) in &other.0 {
            total.set(
                resource,
                self.get(resource)
                    .checked_add(units)
                    .ok_or(Error::Overflow)?,
            );
        }
        Ok(total)
    }

    fn sub(&self, other: &Self) -> Result<Self> {
        let mut total = self.clone();
        for (&resource, &units) in &other.0 {
            total.set(
                resource,
                self.get(resource)
                    .checked_sub(units)
                    .ok_or(Error::Corrupt)?,
            );
        }
        Ok(total)
    }

    fn intersect(&mut self, other: &Self) {
        self.0.retain(|&resource, units| {
            *units = (*units).min(other.get(resource));
            *units != 0
        });
    }

    fn check(&self, caps: &Self) -> Result<()> {
        if self
            .0
            .iter()
            .any(|(&resource, &used)| used > caps.get(resource))
        {
            return Err(Error::LimitExceeded);
        }
        Ok(())
    }
}

impl Serialize for Cost {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.0)
    }
}

impl<'de> Deserialize<'de> for Cost {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let mut cost = BTreeMap::new();
        for (resource, units) in Vec::<(Resource, u128)>::deserialize(deserializer)? {
            if units == 0
                || matches!(resource, Resource::Asset(id) if id == [0; 32])
                || cost.insert(resource, units).is_some()
            {
                return Err(serde::de::Error::custom("invalid resource amount"));
            }
        }
        Ok(Self(cost))
    }
}

/// Provisioned identity of the grant. Jobs share its counters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Owner {
    pub(crate) principal: String,
    pub(crate) account: Hash,
    pub(crate) key_id: u32,
    pub(crate) network: u32,
    pub(crate) fork: u32,
}

/// Immutable checked source of a job, independent of the current live parent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Domain {
    pub(crate) network: u32,
    pub(crate) fork: u32,
    pub(crate) height: u64,
    pub(crate) block: Hash,
}

impl From<At> for Domain {
    fn from(at: At) -> Self {
        Self {
            network: at.network,
            fork: at.fork,
            height: at.height,
            block: at.block_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Ceiling {
    pub(crate) expiry: u64,
    pub(crate) cost: Cost,
}

impl Ceiling {
    fn intersect(&mut self, other: &Self) {
        self.expiry = self.expiry.min(other.expiry);
        self.cost.intersect(&other.cost);
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) enum Opening {
    #[default]
    None,
    /// A commitment must reserve the full checked opening requirement before send.
    Protect { id: Hash, through: u64, cost: Cost },
    /// Draw-bound work authorized by the live owner may use this hold.
    Use { id: Hash },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(in crate::local) struct Intent {
    pub(in crate::local) job: Hash,
    pub(in crate::local) domain: Domain,
    pub(in crate::local) effect: Hash,
    pub(in crate::local) operation: String,
    pub(in crate::local) kind: u8,
    pub(in crate::local) checked_intent: Hash,
    pub(in crate::local) upper: Cost,
    pub(in crate::local) opening: Opening,
}

#[derive(Clone, Copy)]
pub(crate) struct Receipt {
    grant: GrantId,
    attempt: AttemptId,
}

#[derive(Deserialize, Serialize)]
struct Provision {
    owner: Owner,
    original: Ceiling,
}

#[derive(Deserialize, Serialize)]
struct Job {
    domain: Domain,
    accepted: Ceiling,
    // Derived from attempts and openings when loading a checkpoint.
    #[serde(skip)]
    committed: Cost,
}

#[derive(Deserialize, Serialize)]
struct Hold {
    job: Hash,
    through: u64,
    remaining: Cost,
    required: Cost,
    resolved: bool,
}

#[derive(Deserialize, Serialize)]
struct Charge {
    intent: Intent,
    /// Portion of the upper bound drawn from a specific opening hold.
    from_hold: Cost,
    started: bool,
    actual: Option<Cost>,
}

#[derive(Deserialize, Serialize)]
struct GrantUsage {
    provision: Provision,
    used: Cost,
    held: Cost,
    clock: u64,
    closed: bool,
    #[serde(with = "hash_entries")]
    jobs: BTreeMap<Hash, Job>,
    #[serde(with = "hash_entries")]
    attempts: BTreeMap<Hash, Charge>,
    #[serde(with = "hash_entries")]
    openings: BTreeMap<Hash, Hold>,
}

// Array keys are encoded as pairs so amounts retain full integer precision.
mod hash_entries {
    use super::*;

    pub(in crate::local) fn serialize<V: Serialize, S: serde::Serializer>(
        entries: &BTreeMap<Hash, V>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(entries)
    }

    pub(in crate::local) fn deserialize<'de, V: Deserialize<'de>, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<Hash, V>, D::Error> {
        let mut entries = BTreeMap::new();
        for (key, value) in Vec::<(Hash, V)>::deserialize(deserializer)? {
            if entries.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate accounting ID"));
            }
        }
        Ok(entries)
    }
}

#[derive(Deserialize, Serialize)]
enum Event {
    Provision(Provision),
    Reserve {
        attempt: Hash,
        intent: Box<Intent>,
        accepted: Ceiling,
        height: u64,
        clock: u64,
    },
    Start {
        attempt: Hash,
        clock: u64,
    },
    Settle {
        attempt: Hash,
        measured: Cost,
    },
    Abandon {
        attempt: Hash,
    },
    Resolve {
        opening: Hash,
        job: Hash,
    },
    Close,
}

#[derive(Serialize, Deserialize)]
struct Record<T> {
    grant: Hash,
    body: T,
}

/// A change holds only the affected counters and entries. It is installed
/// after the frame is durable and never clones the history of the grant.
enum Change {
    Provision(Provision),
    Reserve {
        attempt: Hash,
        charge: Box<Charge>,
        accepted: Ceiling,
        committed: Cost,
        used: Cost,
        held: Cost,
        opening: Option<(Hash, Hold)>,
        clock: u64,
    },
    Start {
        attempt: Hash,
        clock: u64,
    },
    Settle {
        attempt: Hash,
        actual: Cost,
        committed: Cost,
        used: Cost,
        held: Cost,
        opening: Option<(Hash, Hold)>,
    },
    Resolve {
        opening: Hash,
        committed: Cost,
        held: Cost,
    },
    Close,
}

impl GrantUsage {
    fn new(provision: Provision) -> Self {
        Self {
            provision,
            used: Cost::default(),
            held: Cost::default(),
            clock: 0,
            closed: false,
            jobs: BTreeMap::new(),
            attempts: BTreeMap::new(),
            openings: BTreeMap::new(),
        }
    }

    fn restore_job_totals(&mut self) -> Result<()> {
        for charge in self.attempts.values() {
            let job = self
                .jobs
                .get_mut(&charge.intent.job)
                .ok_or(Error::Corrupt)?;
            let used = charge.actual.as_ref().unwrap_or(&charge.intent.upper);
            job.committed = job.committed.add(used)?;
        }
        for hold in self.openings.values() {
            let job = self.jobs.get_mut(&hold.job).ok_or(Error::Corrupt)?;
            job.committed = job.committed.add(&hold.remaining)?;
        }
        Ok(())
    }

    fn open(&self) -> Result<()> {
        if self.closed {
            Err(Error::ClosedGrant)
        } else {
            Ok(())
        }
    }

    fn verify_clock(&self, clock: u64) -> Result<()> {
        if clock < self.clock {
            Err(Error::LimitExceeded)
        } else {
            Ok(())
        }
    }

    fn job_ceiling(&self, intent: &Intent, mut live: Ceiling) -> Result<Ceiling> {
        let owner = &self.provision.owner;
        if (intent.domain.network, intent.domain.fork) != (owner.network, owner.fork) {
            return Err(Error::ConflictingAttempt);
        }
        live.intersect(&self.provision.original);
        if let Some(job) = self.jobs.get(&intent.job) {
            if job.domain != intent.domain {
                return Err(Error::ConflictingAttempt);
            }
            live.intersect(&job.accepted);
        }
        Ok(live)
    }

    fn check_ceiling(&self, intent: &Intent, ceiling: &Ceiling, height: u64) -> Result<()> {
        self.open()?;
        if height >= ceiling.expiry {
            return Err(Error::LimitExceeded);
        }
        match &intent.opening {
            Opening::None => {}
            Opening::Protect { through, cost, .. } => {
                if height > *through
                    || *through >= ceiling.expiry
                    || cost.get(Resource::Requests) == 0
                {
                    return Err(Error::LimitExceeded);
                }
            }
            Opening::Use { id } => {
                let hold = self.openings.get(id).ok_or(Error::ConflictingAttempt)?;
                if hold.resolved
                    || intent.job != hold.job
                    || height > hold.through
                    || hold.through >= ceiling.expiry
                {
                    return Err(Error::LimitExceeded);
                }
            }
        }
        Ok(())
    }

    fn check_live_grant(used: &Cost, held: &Cost, caps: Option<&Budget>) -> Result<()> {
        if let Some(caps) = caps {
            let committed = used.add(held)?;
            let limits = committed.clone().with_budget(caps);
            committed.check(&limits)?;
        }
        Ok(())
    }

    fn reserve(
        &self,
        attempt: Hash,
        intent: Intent,
        accepted: Ceiling,
        height: u64,
        clock: u64,
    ) -> Result<Change> {
        self.verify_clock(clock)?;
        let ceiling = self.job_ceiling(&intent, accepted.clone())?;
        self.check_ceiling(&intent, &ceiling, height)?;
        if self.attempts.contains_key(&attempt) || intent.upper.get(Resource::Requests) != 1 {
            return Err(Error::ConflictingAttempt);
        }
        let used = self.used.add(&intent.upper)?;
        let mut held = self.held.clone();
        let mut from_hold = Cost::default();
        let mut newly_held = Cost::default();
        let opening = match &intent.opening {
            Opening::None => None,
            Opening::Protect { id, through, cost } => {
                if let Some(hold) = self.openings.get(id) {
                    if hold.resolved
                        || hold.job != intent.job
                        || hold.through != *through
                        || hold.required != *cost
                    {
                        return Err(Error::ConflictingAttempt);
                    }
                    None
                } else {
                    held = held.add(cost)?;
                    newly_held = cost.clone();
                    Some((
                        *id,
                        Hold {
                            job: intent.job,
                            through: *through,
                            remaining: cost.clone(),
                            required: cost.clone(),
                            resolved: false,
                        },
                    ))
                }
            }
            Opening::Use { id } => {
                let hold = &self.openings[id];
                from_hold = intent.upper.clone();
                from_hold.intersect(&hold.remaining);
                held = held.sub(&from_hold)?;
                Some((
                    *id,
                    Hold {
                        job: hold.job,
                        through: hold.through,
                        remaining: hold.remaining.sub(&from_hold)?,
                        required: hold.required.clone(),
                        resolved: false,
                    },
                ))
            }
        };
        // Only new use beyond the hold consumes further job or grant capacity.
        let extra = intent.upper.sub(&from_hold)?.add(&newly_held)?;
        let committed = match self.jobs.get(&intent.job) {
            Some(job) => job.committed.add(&extra)?,
            None => extra,
        };
        used.add(&held)?.check(&self.provision.original.cost)?;
        committed.check(&ceiling.cost)?;
        Ok(Change::Reserve {
            attempt,
            charge: Box::new(Charge {
                intent,
                from_hold,
                started: false,
                actual: None,
            }),
            accepted: ceiling,
            committed,
            used,
            held,
            opening,
            clock,
        })
    }

    fn settle(&self, attempt: Hash, measured: &Cost, started: bool) -> Result<Option<Change>> {
        let charge = self
            .attempts
            .get(&attempt)
            .ok_or(Error::ConflictingAttempt)?;
        if charge.started != started {
            return Err(Error::ConflictingAttempt);
        }
        if measured.get(Resource::Requests) != 0 || measured.get(Resource::ProviderRequests) != 0 {
            return Err(Error::ConflictingAttempt);
        }
        let upper = &charge.intent.upper;
        let mut actual = measured.clone();
        // Request and provider request counters account for admitted attempts.
        for resource in [Resource::Requests, Resource::ProviderRequests] {
            actual.set(resource, upper.get(resource));
        }
        if let Some(prior) = &charge.actual {
            return if *prior == actual {
                Ok(None)
            } else {
                Err(Error::ConflictingAttempt)
            };
        }
        actual.check(upper)?;
        let unused = upper.sub(&actual)?;
        let used = self.used.sub(&unused)?;
        let mut held = self.held.clone();
        let mut opening = None;
        let mut released = unused;
        if let Opening::Use { id } = charge.intent.opening
            && let Some(hold) = self.openings.get(&id)
            && !hold.resolved
        {
            // Actual use draws from the hold first. Put its unused portion
            // back under protection, with the original opening deadline.
            let mut used_hold = charge.from_hold.clone();
            used_hold.intersect(&actual);
            let returned = charge.from_hold.sub(&used_hold)?;
            held = held.add(&returned)?;
            released = released.sub(&returned)?;
            opening = Some((
                id,
                Hold {
                    job: hold.job,
                    through: hold.through,
                    remaining: hold.remaining.add(&returned)?,
                    required: hold.required.clone(),
                    resolved: false,
                },
            ));
        }
        Ok(Some(Change::Settle {
            attempt,
            actual,
            committed: self.jobs[&charge.intent.job].committed.sub(&released)?,
            used,
            held,
            opening,
        }))
    }

    fn install(&mut self, change: Change) {
        match change {
            Change::Provision(_) => unreachable!("grant already exists"),
            Change::Reserve {
                attempt,
                charge,
                accepted,
                committed,
                used,
                held,
                opening,
                clock,
            } => {
                let intent = &charge.intent;
                let job = self.jobs.entry(intent.job).or_insert_with(|| Job {
                    domain: intent.domain,
                    accepted,
                    committed: Cost::default(),
                });
                job.committed = committed;
                self.attempts.insert(attempt, *charge);
                self.used = used;
                self.held = held;
                self.clock = clock;
                self.install_hold(opening);
            }
            Change::Start { attempt, clock } => {
                self.attempts
                    .get_mut(&attempt)
                    .expect("validated reservation")
                    .started = true;
                self.clock = clock;
            }
            Change::Settle {
                attempt,
                actual,
                committed,
                used,
                held,
                opening,
            } => {
                let charge = self
                    .attempts
                    .get_mut(&attempt)
                    .expect("validated measurement");
                charge.actual = Some(actual);
                self.jobs
                    .get_mut(&charge.intent.job)
                    .expect("validated job")
                    .committed = committed;
                self.used = used;
                self.held = held;
                self.install_hold(opening);
            }
            Change::Resolve {
                opening,
                committed,
                held,
            } => {
                let hold = self.openings.get_mut(&opening).expect("validated opening");
                self.jobs
                    .get_mut(&hold.job)
                    .expect("validated job")
                    .committed = committed;
                hold.remaining = Cost::default();
                hold.resolved = true;
                self.held = held;
            }
            Change::Close => self.closed = true,
        }
    }

    fn install_hold(&mut self, opening: Option<(Hash, Hold)>) {
        if let Some((id, hold)) = opening {
            self.openings.insert(id, hold);
        }
    }
}

pub(in crate::local) struct Store {
    file: PrivateFile,
    grants: BTreeMap<Hash, GrantUsage>,
    budgets: BTreeMap<Hash, Budget>,
    end: u64,
    snapshot_end: u64,
    failed: bool,
}

impl Store {
    pub(in crate::local) fn open(mut file: PrivateFile) -> Result<Self> {
        let size = file_len(&file)?;
        file.rewind()?;
        let (grants, budgets, end, snapshot_end) = {
            let mut reader = BufReader::new(&mut file);
            let (mut end, snapshot_end) = read_header(&mut reader, size)?;
            let mut grants = BTreeMap::new();
            while let Some(next) = read_frame(&mut reader, end, size)? {
                if end < snapshot_end {
                    if next > snapshot_end {
                        return Err(Error::Corrupt);
                    }
                    let Record { grant, mut body }: Record<GrantUsage> =
                        decode(&mut reader, next - end - FRAME_OVERHEAD)?;
                    body.restore_job_totals().map_err(|_| Error::Corrupt)?;
                    if grants.insert(grant, body).is_some() {
                        return Err(Error::Corrupt);
                    }
                } else {
                    let record = decode(&mut reader, next - end - FRAME_OVERHEAD)?;
                    let change = plan(&grants, &record).map_err(|_| Error::Corrupt)?;
                    if let Some(change) = change {
                        install(&mut grants, record.grant, change);
                    }
                }
                reader.seek(SeekFrom::Start(next))?;
                end = next;
            }
            if end < snapshot_end {
                return Err(Error::Corrupt);
            }
            let budgets = grants
                .iter()
                .map(|(&id, grant)| Ok((id, grant.used.budget()?)))
                .collect::<Result<_>>()?;
            (grants, budgets, end, snapshot_end)
        };
        if end != size {
            file.set_len(end)?;
        }
        file.sync_all()?;
        file.seek(SeekFrom::Start(end))?;
        Ok(Self {
            file,
            grants,
            budgets,
            end,
            snapshot_end,
            failed: false,
        })
    }

    pub(in crate::local) fn contains(&self, id: GrantId) -> bool {
        self.grants.contains_key(&id.0)
    }

    pub(in crate::local) fn ids(&self) -> impl Iterator<Item = GrantId> + '_ {
        self.grants.keys().copied().map(GrantId)
    }

    pub(in crate::local) fn usage(&self, id: GrantId) -> Option<&Budget> {
        self.budgets.get(&id.0)
    }

    pub(in crate::local) fn expiry(&self, id: GrantId, job: Hash) -> Result<u64> {
        let grant = self.grant(id)?;
        Ok(grant
            .jobs
            .get(&job)
            .map_or(grant.provision.original.expiry, |job| job.accepted.expiry))
    }

    pub(in crate::local) fn clock_floor(&self, id: GrantId) -> Result<u64> {
        Ok(self.grant(id)?.clock)
    }

    pub(in crate::local) fn owner(&self, id: GrantId) -> Result<&Owner> {
        Ok(&self.grant(id)?.provision.owner)
    }

    pub(in crate::local) fn resources(&self, id: GrantId) -> Result<&Cost> {
        Ok(&self.grant(id)?.used)
    }

    /// Headroom for a new job under the current and originally approved caps.
    pub(in crate::local) fn remaining(
        &self,
        id: GrantId,
        mut live: Ceiling,
        height: u64,
    ) -> Result<(u64, Cost)> {
        let grant = self.grant(id)?;
        live.intersect(&grant.provision.original);
        let mut remaining = Cost::default();
        if !grant.closed && height < live.expiry {
            let committed = grant.used.add(&grant.held)?;
            for (resource, cap) in live.cost.0 {
                remaining.set(resource, cap.saturating_sub(committed.get(resource)));
            }
        }
        Ok((live.expiry, remaining))
    }

    /// What the grant's unresolved opening holds still protect.
    pub(in crate::local) fn held(&self, id: GrantId) -> Result<&Cost> {
        Ok(&self.grant(id)?.held)
    }

    /// Outstanding device reservations on the node's active domain.
    /// Amounts already drawn from an opening hold are in the attempt only.
    pub(in crate::local) fn outstanding_device_millis(&self, domain: (u32, u32)) -> u128 {
        self.grants
            .values()
            .filter(|grant| (grant.provision.owner.network, grant.provision.owner.fork) == domain)
            .fold(0u128, |total, grant| {
                grant
                    .attempts
                    .values()
                    .filter(|attempt| attempt.actual.is_none())
                    .fold(
                        total.saturating_add(grant.held.get(Resource::DeviceMillis)),
                        |total, attempt| {
                            total.saturating_add(attempt.intent.upper.get(Resource::DeviceMillis))
                        },
                    )
            })
    }

    /// Unresolved opening holds that no outstanding attempt still needs:
    /// every attempt naming the hold, by protection or use, has settled or
    /// been abandoned. `(job, effect)` pairs in effect order.
    pub(in crate::local) fn unclaimed_openings(
        &self,
        id: GrantId,
    ) -> Result<Vec<(Hash, EffectId)>> {
        let grant = self.grant(id)?;
        Ok(grant
            .openings
            .iter()
            .filter(|(effect, hold)| {
                !hold.resolved
                    && !grant.attempts.values().any(|charge| {
                        charge.actual.is_none()
                            && match &charge.intent.opening {
                                Opening::Protect { id, .. } | Opening::Use { id } => id == *effect,
                                Opening::None => false,
                            }
                    })
            })
            .map(|(effect, hold)| (hold.job, EffectId(*effect)))
            .collect())
    }

    pub(in crate::local) fn opening(
        &self,
        id: GrantId,
        job: Hash,
        effect: EffectId,
    ) -> Result<Option<(u64, &Cost)>> {
        Ok(self
            .grant(id)?
            .openings
            .get(&effect.0)
            .filter(|hold| !hold.resolved && hold.job == job)
            .map(|hold| (hold.through, &hold.remaining)))
    }

    pub(in crate::local) fn ready(&self) -> Result<()> {
        if self.failed {
            Err(Error::ReopenRequired)
        } else {
            Ok(())
        }
    }

    fn grant(&self, id: GrantId) -> Result<&GrantUsage> {
        self.ready()?;
        self.grants.get(&id.0).ok_or(Error::UnknownGrant)
    }

    pub(in crate::local) fn provision(
        &mut self,
        id: GrantId,
        owner: Owner,
        original: Ceiling,
    ) -> Result<()> {
        original.cost.budget()?;
        self.event(id, Event::Provision(Provision { owner, original }))
    }

    pub(in crate::local) fn reserve_checked<E: From<Error>>(
        &mut self,
        id: GrantId,
        attempt: AttemptId,
        check: AdmissionCheck,
        before_append: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<Reserve, E> {
        let grant = self.grant(id)?;
        grant.open()?;
        if let Some(prior) = grant.attempts.get(&attempt.0) {
            return if prior.intent == check.intent {
                Ok(Reserve::AlreadyRecorded)
            } else {
                Err(Error::ConflictingAttempt.into())
            };
        }
        let record = Record {
            grant: id.0,
            body: Event::Reserve {
                attempt: attempt.0,
                intent: Box::new(check.intent),
                accepted: check.ceiling,
                height: check.height,
                clock: check.clock,
            },
        };
        let change = plan(&self.grants, &record)?.ok_or(Error::Corrupt)?;
        let Change::Reserve { used, held, .. } = &change else {
            return Err(Error::Corrupt.into());
        };
        GrantUsage::check_live_grant(used, held, check.live_grant.as_ref())?;
        before_append()?;
        self.append(&record, change)?;
        Ok(Reserve::Recorded)
    }

    pub(in crate::local) fn check_reserved(
        &self,
        id: GrantId,
        attempt: AttemptId,
        check: &AdmissionCheck,
    ) -> Result<()> {
        let grant = self.grant(id)?;
        let charge = grant
            .attempts
            .get(&attempt.0)
            .ok_or(Error::ConflictingAttempt)?;
        if charge.intent != check.intent || charge.started || charge.actual.is_some() {
            return Err(Error::ConflictingAttempt);
        }
        grant.verify_clock(check.clock)?;
        let ceiling = grant.job_ceiling(&check.intent, check.ceiling.clone())?;
        grant.check_ceiling(&check.intent, &ceiling, check.height)?;
        if let Opening::Protect { id, .. } = &check.intent.opening
            && grant.openings.get(id).is_none_or(|hold| hold.resolved)
        {
            return Err(Error::ConflictingAttempt);
        }
        grant
            .used
            .add(&grant.held)?
            .check(&grant.provision.original.cost)?;
        GrantUsage::check_live_grant(&grant.used, &grant.held, check.live_grant.as_ref())?;
        grant.jobs[&check.intent.job].committed.check(&ceiling.cost)
    }

    pub(in crate::local) fn start(
        &mut self,
        id: GrantId,
        attempt: AttemptId,
        clock: u64,
    ) -> Result<Receipt> {
        self.event(
            id,
            Event::Start {
                attempt: attempt.0,
                clock,
            },
        )?;
        Ok(Receipt { grant: id, attempt })
    }

    pub(in crate::local) fn settle(&mut self, receipt: Receipt, measured: Cost) -> Result<()> {
        self.event(
            receipt.grant,
            Event::Settle {
                attempt: receipt.attempt.0,
                measured,
            },
        )
    }

    pub(in crate::local) fn abandon(&mut self, grant: GrantId, attempt: AttemptId) -> Result<()> {
        self.event(grant, Event::Abandon { attempt: attempt.0 })
    }

    pub(in crate::local) fn receipt(
        &self,
        grant: GrantId,
        job: Hash,
        attempt: AttemptId,
        effect: EffectId,
    ) -> Result<Receipt> {
        let charge = self
            .grant(grant)?
            .attempts
            .get(&attempt.0)
            .ok_or(Error::ConflictingAttempt)?;
        if !charge.started || charge.intent.job != job || charge.intent.effect != effect.0 {
            return Err(Error::ConflictingAttempt);
        }
        Ok(Receipt { grant, attempt })
    }

    pub(in crate::local) fn resolve(
        &mut self,
        id: GrantId,
        job: Hash,
        opening: EffectId,
    ) -> Result<()> {
        self.event(
            id,
            Event::Resolve {
                opening: opening.0,
                job,
            },
        )
    }

    pub(in crate::local) fn close(&mut self, id: GrantId) -> Result<()> {
        self.event(id, Event::Close)
    }

    fn event(&mut self, id: GrantId, body: Event) -> Result<()> {
        self.ready()?;
        let record = Record { grant: id.0, body };
        if let Some(change) = plan(&self.grants, &record)? {
            self.append(&record, change)?;
        }
        Ok(())
    }

    fn append(&mut self, record: &Record<Event>, change: Change) -> Result<()> {
        let budget = match &change {
            Change::Provision(_) => Some(Budget::default()),
            Change::Reserve { used, .. } | Change::Settle { used, .. } => Some(used.budget()?),
            _ => None,
        };
        let length = encoded_len(record)?;
        let end = self
            .end
            .checked_add(length)
            .and_then(|end| end.checked_add(FRAME_OVERHEAD))
            .ok_or(Error::Overflow)?;
        self.failed = true;
        {
            let mut out = io::BufWriter::new(&mut self.file);
            write_frame(&mut out, record, length)?;
            out.flush()?;
        }
        self.file.sync_all()?;
        install(&mut self.grants, record.grant, change);
        if let Some(budget) = budget {
            self.budgets.insert(record.grant, budget);
        }
        self.end = end;
        self.failed = false;
        Ok(())
    }

    pub(in crate::local) fn compaction_due(&self) -> bool {
        self.end - self.snapshot_end >= self.snapshot_end
    }

    pub(in crate::local) fn checkpoint(&self, file: &mut PrivateFile) -> Result<u64> {
        self.ready()?;
        checkpoint(file, &self.grants)
    }

    /// The exact length `checkpoint` writes for the current grants.
    #[cfg(windows)]
    pub(in crate::local) fn checkpoint_len(&self) -> Result<u64> {
        self.grants
            .iter()
            .try_fold(HEADER, |bytes, (&grant, body)| {
                encoded_len(&Record { grant, body })?
                    .checked_add(FRAME_OVERHEAD)
                    .and_then(|frame| bytes.checked_add(frame))
                    .ok_or(Error::Overflow)
            })
    }

    /// The open usage file, which the Windows selection pointer identifies.
    #[cfg(windows)]
    pub(in crate::local) fn stamp(&self) -> io::Result<nacre_host::windows::files::Stamp> {
        self.file.stamp()
    }

    pub(in crate::local) fn adopt_checkpoint(&mut self, file: PrivateFile, end: u64) {
        self.file = file;
        self.end = end;
        self.snapshot_end = end;
    }
}

pub(in crate::local) struct AdmissionCheck {
    pub(in crate::local) intent: Intent,
    pub(in crate::local) ceiling: Ceiling,
    pub(in crate::local) live_grant: Option<Budget>,
    pub(in crate::local) height: u64,
    pub(in crate::local) clock: u64,
}

fn install(grants: &mut BTreeMap<Hash, GrantUsage>, id: Hash, change: Change) {
    match change {
        Change::Provision(provision) => {
            grants.insert(id, GrantUsage::new(provision));
        }
        change => grants
            .get_mut(&id)
            .expect("validated grant")
            .install(change),
    }
}

fn plan(grants: &BTreeMap<Hash, GrantUsage>, record: &Record<Event>) -> Result<Option<Change>> {
    let grant = grants.get(&record.grant);
    if let Event::Provision(provision) = &record.body {
        return match grant {
            None => Ok(Some(Change::Provision(Provision {
                owner: provision.owner.clone(),
                original: provision.original.clone(),
            }))),
            Some(grant)
                if grant.provision.owner == provision.owner
                    && grant.provision.original == provision.original =>
            {
                Ok(None)
            }
            Some(_) => Err(Error::ConflictingAttempt),
        };
    }
    let grant = grant.ok_or(Error::UnknownGrant)?;
    let change = match &record.body {
        Event::Provision(_) => unreachable!(),
        Event::Reserve {
            attempt,
            intent,
            accepted,
            height,
            clock,
        } => grant.reserve(
            *attempt,
            intent.as_ref().clone(),
            accepted.clone(),
            *height,
            *clock,
        )?,
        Event::Start { attempt, clock } => {
            grant.open()?;
            grant.verify_clock(*clock)?;
            let charge = grant
                .attempts
                .get(attempt)
                .ok_or(Error::ConflictingAttempt)?;
            if charge.started || charge.actual.is_some() {
                return Err(Error::ConflictingAttempt);
            }
            Change::Start {
                attempt: *attempt,
                clock: *clock,
            }
        }
        Event::Settle { attempt, measured } => return grant.settle(*attempt, measured, true),
        Event::Abandon { attempt } => return grant.settle(*attempt, &Cost::default(), false),
        Event::Resolve { opening, job } => {
            let hold = grant
                .openings
                .get(opening)
                .ok_or(Error::ConflictingAttempt)?;
            if hold.job != *job {
                return Err(Error::ConflictingAttempt);
            }
            if hold.resolved {
                return Ok(None);
            }
            Change::Resolve {
                opening: *opening,
                committed: grant
                    .jobs
                    .get(job)
                    .ok_or(Error::Corrupt)?
                    .committed
                    .sub(&hold.remaining)?,
                held: grant.held.sub(&hold.remaining)?,
            }
        }
        Event::Close if grant.closed => return Ok(None),
        Event::Close => Change::Close,
    };
    Ok(Some(change))
}

const MAGIC: [u8; 8] = *b"NACUSE1\0";
const HEADER: u64 = 24;
const FRAME_OVERHEAD: u64 = 48;

#[cfg(unix)]
pub(in crate::local) fn empty(file: &mut PrivateFile) -> Result<()> {
    checkpoint(file, &BTreeMap::new()).map(|_| ())
}

/// The length of an empty usage log: its header alone.
#[cfg(windows)]
pub(in crate::local) const EMPTY_BYTES: u64 = HEADER;

/// Write an empty usage log into a new Windows stage.
#[cfg(windows)]
pub(in crate::local) fn write_empty(out: &mut (impl Write + Seek)) -> Result<u64> {
    write_checkpoint(out, &BTreeMap::new())
}

/// The checkpoint extent a valid usage header publishes.
#[cfg(windows)]
pub(in crate::local) fn checkpoint_end(file: &mut PrivateFile) -> Result<u64> {
    let size = file_len(file)?;
    file.rewind()?;
    read_header(&mut BufReader::new(file), size).map(|(_, end)| end)
}

fn checkpoint(file: &mut PrivateFile, grants: &BTreeMap<Hash, GrantUsage>) -> Result<u64> {
    let end = write_checkpoint(file, grants)?;
    file.sync_all()?;
    Ok(end)
}

fn write_checkpoint(
    out: &mut (impl Write + Seek),
    grants: &BTreeMap<Hash, GrantUsage>,
) -> Result<u64> {
    let mut writer = io::BufWriter::new(out);
    writer.write_all(&MAGIC)?;
    writer.write_all(&[0; 16])?;
    for (&grant, body) in grants {
        let record = Record { grant, body };
        write_frame(&mut writer, &record, encoded_len(&record)?)?;
    }
    let end = writer.stream_position()?;
    writer.seek(SeekFrom::Start(8))?;
    writer.write_all(&end.to_le_bytes())?;
    writer.write_all(&end.to_le_bytes())?;
    writer.seek(SeekFrom::Start(end))?;
    writer.flush()?;
    Ok(end)
}

fn read_header(reader: &mut impl Read, size: u64) -> Result<(u64, u64)> {
    let magic = read::<8>(reader)?;
    let end = u64::from_le_bytes(read(reader)?);
    let repeated = u64::from_le_bytes(read(reader)?);
    if magic != MAGIC || end != repeated || !(HEADER..=size).contains(&end) {
        return Err(Error::Corrupt);
    }
    Ok((HEADER, end))
}

// A torn final frame may be discarded. Complete frames and the published
// snapshot extent must agree with their checksums and lengths.
fn read_frame(reader: &mut (impl Read + Seek), end: u64, size: u64) -> Result<Option<u64>> {
    if size - end < 16 {
        return Ok(None);
    }
    let length = u64::from_le_bytes(read(reader)?);
    if u64::from_le_bytes(read(reader)?) != !length || length == 0 {
        return Err(Error::Corrupt);
    }
    let next = end
        .checked_add(length)
        .and_then(|end| end.checked_add(FRAME_OVERHEAD))
        .ok_or(Error::Corrupt)?;
    if next > size {
        return Ok(None);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&MAGIC);
    hasher.update(&length.to_le_bytes());
    let mut data = reader.take(length);
    io::copy(
        &mut data,
        &mut HashWriter {
            out: io::sink(),
            hasher: &mut hasher,
        },
    )?;
    if data.limit() != 0 || read::<32>(reader)? != *hasher.finalize().as_bytes() {
        return Err(Error::Corrupt);
    }
    reader.seek(SeekFrom::Start(end + 16))?;
    Ok(Some(next))
}

fn decode<T: serde::de::DeserializeOwned>(reader: &mut impl Read, length: u64) -> Result<T> {
    serde_json::from_reader(reader.take(length)).map_err(|error| {
        error
            .io_error_kind()
            .map_or(Error::Corrupt, |kind| io::Error::from(kind).into())
    })
}

fn read<const N: usize>(reader: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::Corrupt
        } else {
            error.into()
        }
    })?;
    Ok(bytes)
}

#[derive(Default)]
struct Count(u64);

impl Write for Count {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(data.len() as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encoded_len(record: &impl Serialize) -> Result<u64> {
    let mut count = Count::default();
    serde_json::to_writer(&mut count, record).map_err(|_| Error::Overflow)?;
    Ok(count.0)
}

struct HashWriter<'a, W> {
    out: W,
    hasher: &'a mut blake3::Hasher,
}

impl<W: Write> Write for HashWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.out.write(data)?;
        self.hasher.update(&data[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn write_frame(out: &mut impl Write, record: &impl Serialize, length: u64) -> Result<()> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&MAGIC);
    hasher.update(&length.to_le_bytes());
    out.write_all(&length.to_le_bytes())?;
    out.write_all(&(!length).to_le_bytes())?;
    serde_json::to_writer(
        HashWriter {
            out: &mut *out,
            hasher: &mut hasher,
        },
        record,
    )
    .map_err(io::Error::other)?;
    out.write_all(hasher.finalize().as_bytes())?;
    Ok(())
}
