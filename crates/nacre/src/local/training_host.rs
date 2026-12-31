//! Foreground training owners on the checked daemon publication.

use std::{
    fs::File,
    io,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use nacre_codec::{Hash, HashContext};
use nacre_crypto::Net;
use serde::{Deserialize, Serialize};

use super::{
    admit::{
        Admission, Check, Identity,
        budget::{Ceiling, Cost, Owner, Resource},
    },
    branch::read_code,
    daemon::Node,
    journal::{Budget, Debit, GrantId, Journal},
    manifest::schema::Code,
    private,
    roots::Root,
    spend::{Limits, journal_error},
    units::{BaseAmount, BudgetExpiry, WorkHeight},
};

pub(super) mod agents;
pub(super) mod commit_operation;
pub(super) mod edit_capacity;
pub(super) mod enrollment;
mod fixture;
pub(super) mod opening;
mod period;
pub(super) mod prepare;
mod producer;
pub(super) mod reveal_operation;
pub(super) mod teacher;
mod turn;
pub(super) use turn::{Hold, Turn};

pub(super) use enrollment::{commit, reveal};
#[cfg(all(test, unix))]
pub(super) use producer::produce_once;
pub(super) use producer::{
    Decided, Landing, Request, first, local_landings, local_registrations, pin_trial,
    preview_payout, record_decisions, trial_rows, trial_target,
};
#[cfg(all(test, unix))]
pub(super) use producer::{produce_empty_here, produce_here};
#[cfg(test)]
pub(super) use producer::{publish, trial_hold};

const POLICY_BYTES: u64 = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    payout: Option<Hash>,
    grants: Vec<Grant>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    principal: String,
    network: u32,
    fork: u32,
    account: Hash,
    work: Hash,
    filing: Hash,
    requests: u32,
    expiry: u64,
    fees: u128,
    device_millis: u64,
    /// The operator's reviewed device allowance for one opening of a commitment
    /// the node prepares (spec 13 §2). It is reserved per filing within
    /// `device_millis`. Without it the node prepares no commitment.
    #[serde(default)]
    opening_millis: Option<u64>,
    build_payload: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_teacher_methods"
    )]
    teacher_build: Option<Vec<teacher::Method>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_provision"
    )]
    provision: Option<teacher::Provision>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_fetch_limits"
    )]
    fetch_limits: Option<FetchLimits>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rebase: bool,
    #[serde(default, skip_serializing_if = "Objectives::all_enabled")]
    objectives: Objectives,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_reporter"
    )]
    reporter: Option<Reporter>,
    bounty: Option<BountyGrant>,
    /// Blocks per allowance period, chosen by the person. With a period,
    /// `requests`, `fees` and `device_millis` apply to each period instead of
    /// the grant's lifetime (spec 13 §2).
    #[serde(default)]
    period: Option<u64>,
    /// The work and filing grants' usage when the current period began.
    #[serde(skip)]
    starts: [period::Start; 2],
}

fn present_teacher_methods<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Vec<teacher::Method>>, D::Error> {
    Vec::deserialize(input).map(Some)
}

fn present_provision<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<teacher::Provision>, D::Error> {
    teacher::Provision::deserialize(input).map(Some)
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FetchLimits {
    output_bytes: u64,
    ratio: u64,
    record_bytes: u64,
    depth: u64,
}

impl FetchLimits {
    fn within(self, ceiling: Self) -> bool {
        self.output_bytes <= ceiling.output_bytes
            && self.ratio <= ceiling.ratio
            && self.record_bytes <= ceiling.record_bytes
            && self.depth <= ceiling.depth
    }
}

fn present_fetch_limits<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<FetchLimits>, D::Error> {
    use serde::de::Error as _;

    let limits = FetchLimits::deserialize(input)?;
    if [
        limits.output_bytes,
        limits.ratio,
        limits.record_bytes,
        limits.depth,
    ]
    .contains(&0)
    {
        return Err(D::Error::custom("fetch limits must be positive"));
    }
    Ok(Some(limits))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Objectives {
    repair: bool,
    bounties: bool,
    safety_reports: bool,
}

impl Default for Objectives {
    fn default() -> Self {
        Self {
            repair: true,
            bounties: true,
            safety_reports: true,
        }
    }
}

impl Objectives {
    fn all_enabled(&self) -> bool {
        self.repair && self.bounties && self.safety_reports
    }
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
struct FilingTerms {
    repair_only: bool,
    expected: Option<Hash>,
    bounty: Option<Hash>,
}

impl FilingTerms {
    fn is_ordinary(&self) -> bool {
        *self == Self::default()
    }

    fn from_core(core: &nacre_rules::admission::CommitmentCore<'_>, repair_only: bool) -> Self {
        Self {
            repair_only,
            expected: core.expected,
            bounty: core.bounty,
        }
    }

    fn validate(self) -> Result<(), Code> {
        if self.repair_only && self.expected.is_none()
            || self.bounty.is_some() && (self.repair_only || self.expected.is_some())
        {
            return Err(Code::InvalidArgument);
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reporter {
    id: Hash,
    account: Hash,
    executable: Hash,
    lane: u16,
    expiry: u64,
    requests: u32,
    fees: u128,
    principal_limit: u128,
}

fn present_reporter<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Reporter>, D::Error> {
    Reporter::deserialize(input).map(Some)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BountyGrant {
    id: Hash,
    key_id: u32,
    requests: u32,
    expiry: u64,
    fees: u128,
    spend: u128,
}

impl BountyGrant {
    fn ceiling(&self, limits: &Limits) -> Ceiling {
        Ceiling {
            expiry: self.expiry,
            cost: Cost::default().with_budget(&limits.caps),
        }
    }

    fn limits(&self) -> Limits {
        let mut amounts = Debit::default();
        amounts.fees = BaseAmount::new(self.fees);
        amounts.spend = BaseAmount::new(self.spend);
        Limits {
            grant: GrantId(self.id),
            caps: Budget {
                requests: self.requests,
                amounts,
            },
            expiry: Some(BudgetExpiry(WorkHeight::new(self.expiry))),
        }
    }
}

impl Grant {
    /// The cumulative requests, fees and device time this grant allows now:
    /// its lifetime totals, or with a period the usage at the period's start
    /// plus one allowance.
    fn allowance(&self, filing: bool) -> (u32, u128, u64) {
        let fees = if filing { self.fees } else { 0 };
        match self.period {
            None => (self.requests, fees, self.device_millis),
            Some(_) => {
                self.starts[usize::from(filing)].ceiling(self.requests, fees, self.device_millis)
            }
        }
    }

    fn limits(&self, filing: bool) -> Limits {
        let (requests, fees, _) = self.allowance(filing);
        let mut amounts = Debit::default();
        amounts.fees = BaseAmount::new(fees);
        Limits {
            grant: GrantId(if filing { self.filing } else { self.work }),
            caps: Budget { requests, amounts },
            expiry: Some(BudgetExpiry(WorkHeight::new(self.expiry))),
        }
    }

    fn ceiling(&self, filing: bool) -> Ceiling {
        let (_, _, device_millis) = self.allowance(filing);
        let mut cost = Cost::default();
        cost.set(Resource::DeviceMillis, device_millis.into());
        Ceiling {
            expiry: self.expiry,
            cost: cost.with_budget(&self.limits(filing).caps),
        }
    }

    /// The ceiling the journal provisions. A periodic grant's live ceiling
    /// moves each period, so it is provisioned without a lifetime total.
    fn original(&self, filing: bool) -> Ceiling {
        if self.period.is_none() {
            return self.ceiling(filing);
        }
        let mut budget = period::unbounded();
        if !filing {
            budget.amounts.fees = BaseAmount::new(0);
        }
        let mut cost = Cost::default();
        cost.set(Resource::DeviceMillis, u64::MAX.into());
        Ceiling {
            expiry: self.expiry,
            cost: cost.with_budget(&budget),
        }
    }
}

pub(super) struct TrainingHost {
    root: Option<Root>,
    payout: Option<Hash>,
    enrollment: enrollment::Enrollments,
    agents: agents::Agents,
    /// Advanced after each queued commitment and released opening.
    inputs: Arc<AtomicU64>,
    /// The person's `models.json` as the node read it at start.
    models: Option<super::agent::Models>,
    model_config: Option<Root>,
    /// Where each periodic grant's current period began.
    periods: period::Periods,
    /// Whether the training producer or a host miner makes blocks.
    turn: Arc<Turn>,
}

pub(in crate::local) fn principal_status(
    call: super::registry::Start<'_>,
) -> Result<super::codec::Value, Code> {
    if call.is_policy::<super::light::Light>() {
        let (_, super::light::Intent::Principal(principal), _) =
            call.into_parts::<super::light::Light>()?
        else {
            return Err(Code::Internal);
        };
        return Ok(principal_value(principal, super::codec::Value::Null, None));
    }
    let (node, intent, _, control) = call.into_parts_with_control::<Node>()?;
    let read = intent.read()?;
    let net = Net::new(read.at.network, read.at.fork).map_err(|_| Code::Unverified)?;
    let approval = node
        .13
        .work_approval(&read.principal, net, read.at.height, control.journal)?;
    let author = match node.13.grant(&read.principal, net) {
        Ok(grant) => Some(grant.account),
        Err(Code::HumanActionRequired) => None,
        Err(code) => return Err(code),
    };
    Ok(principal_value(&read.principal, approval, author))
}

fn principal_value(
    principal: &str,
    approval: super::codec::Value,
    author: Option<Hash>,
) -> super::codec::Value {
    use super::{
        jobs::principal_key,
        title::{hash, object, text},
    };
    object([
        ("principal", text(principal)),
        ("work_account", hash(principal_key(principal))),
        (
            "training_account",
            author.map_or(super::codec::Value::Null, hash),
        ),
        ("work_approval", approval),
    ])
}

impl TrainingHost {
    pub(super) fn open(data: &Root) -> Result<Self, Code> {
        let root = match data.open_dir("training") {
            Ok(root) => {
                private::check_private_dir(&root).map_err(storage)?;
                Some(root)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(storage(error)),
        };
        let policy = policy(root.as_ref())?;
        Ok(Self {
            enrollment: enrollment::Enrollments::open(root.as_ref())?,
            periods: period::Periods::open(root.as_ref())?,
            root,
            payout: policy.and_then(|policy| policy.payout),
            agents: agents::Agents::new(),
            inputs: Arc::default(),
            models: None,
            model_config: None,
            turn: Arc::default(),
        })
    }

    /// The model list the node read at start. Changing it takes a restart.
    pub(super) fn with_models(
        mut self,
        config: &Root,
        models: Option<super::agent::Models>,
    ) -> Self {
        self.models = models;
        self.model_config = Some(config.clone());
        self
    }

    pub(super) fn models(&self) -> Option<&super::agent::Models> {
        self.models.as_ref()
    }

    #[cfg(all(test, unix))]
    pub(super) fn set_models(&mut self, models: Option<super::agent::Models>) {
        self.models = models;
    }

    /// A training payout, as `training/policy.json` names one.
    #[cfg(all(test, unix))]
    pub(super) fn set_payout(&mut self, payout: Option<Hash>) {
        self.payout = payout;
    }

    /// Run reviewed agent fixtures in `data`'s training directory, the path
    /// of the opened data root (spec 13 §7). Ends any run group that a previous
    /// node left behind.
    pub(super) fn with_agent_storage(mut self, data: &std::path::Path) -> Self {
        if let Some(storage) = self
            .root
            .as_ref()
            .and_then(|root| fixture::Storage::checked(root, data))
        {
            self.agents.set_storage(storage);
        }
        self
    }

    /// The live agent jobs, which `jobs/cancel` stops too (spec 13 §7).
    pub(super) fn agents_mut(&mut self) -> &mut agents::Agents {
        &mut self.agents
    }

    /// The producer input generation. It advances whenever a new queued
    /// commitment or released opening may change the next block.
    pub(super) fn inputs(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.inputs)
    }

    /// Which producer makes blocks: a host miner the page started holds
    /// the turn while it runs, and the training producer waits meanwhile.
    pub(super) fn turn(&self) -> Arc<Turn> {
        Arc::clone(&self.turn)
    }

    fn advance(&self) {
        self.inputs.fetch_add(1, Ordering::AcqRel);
    }

    /// [`Self::provision_at`] at the genesis child, for fixtures.
    #[cfg(test)]
    pub(super) fn provision(&self, journal: &mut Journal, net: Net) -> Result<(), Code> {
        self.provision_at(journal, net, 0)
    }

    /// Register every grant the policy holds for `net` and begin the period
    /// of each periodic grant at the child of `head`. A conflicting revision
    /// leaves its registered terms in place. The node calls this at
    /// start and at each published head, so a new grant needs no restart.
    pub(super) fn provision_at(
        &self,
        journal: &mut Journal,
        net: Net,
        head: u64,
    ) -> Result<(), Code> {
        let mut first = Ok(());
        if let Some(policy) = policy(self.root.as_ref())? {
            let mut periodic = Vec::new();
            for grant in policy.grants.iter().filter(|grant| grant.matches(net)) {
                match grant.bind_teacher(self.root()?, Some(journal)) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(code) => {
                        first = first.and(Err(code));
                        continue;
                    }
                }
                if let Some(blocks) = grant.period
                    && grant.teacher_build.is_none()
                {
                    periodic.extend([(grant.work, blocks), (grant.filing, blocks)]);
                }
                let owner = Owner {
                    principal: grant.principal.clone(),
                    account: grant.account,
                    key_id: 0,
                    network: grant.network,
                    fork: grant.fork,
                };
                if let Some(bounty) = &grant.bounty {
                    let mut owner = owner.clone();
                    owner.key_id = bounty.key_id;
                    let limits = bounty.limits();
                    let provisioned = journal
                        .provision_metered(limits.grant, owner, bounty.ceiling(&limits))
                        .map_err(journal_error);
                    first = first.and(provisioned);
                }
                for filing in [false, true] {
                    let mut owner = owner.clone();
                    if !filing {
                        owner.account = super::jobs::principal_key(&grant.principal);
                    }
                    let provisioned = journal
                        .provision_metered(
                            grant.limits(filing).grant,
                            owner,
                            grant.original(filing),
                        )
                        .map_err(journal_error);
                    let provisioned = provisioned.and_then(|()| {
                        if let Some(blocks) = grant.period
                            && grant.teacher_build.is_some()
                        {
                            period::advance_dedicated(
                                self.root()?,
                                journal,
                                grant.limits(filing).grant.0,
                                period::window(head, blocks),
                            )?;
                        }
                        Ok(())
                    });
                    first = first.and(provisioned);
                }
            }
            self.periods
                .advance(self.root.as_ref(), journal, head, &periodic)?;
        }
        first
    }

    pub(super) fn release_settled_openings(
        &self,
        duties: &super::obligations::Obligations,
        journal: &mut Journal,
    ) -> Result<(), Code> {
        let filing: Vec<Hash> = policy(self.root.as_ref())?
            .map(|policy| policy.grants.iter().map(|grant| grant.filing).collect())
            .unwrap_or_default();
        self.enrollment
            .release_settled_openings(duties, journal, &filing)
    }

    pub(super) fn bounty(
        &self,
        principal: &str,
        net: Net,
        account: Hash,
        key_id: u32,
    ) -> Result<(Limits, Ceiling), Code> {
        let grant = self.grant(principal, net)?;
        let bounty = grant.bounty.ok_or(Code::HumanActionRequired)?;
        if (grant.account, bounty.key_id) != (account, key_id) {
            return Err(Code::PermissionDenied);
        }
        let limits = bounty.limits();
        let ceiling = bounty.ceiling(&limits);
        Ok((limits, ceiling))
    }

    pub(super) fn payout(&self) -> Result<Hash, Code> {
        self.payout.ok_or(Code::Unavailable)
    }

    fn grant(&self, principal: &str, net: Net) -> Result<Grant, Code> {
        let mut grant = policy(self.root.as_ref())?
            .and_then(|policy| {
                policy
                    .grants
                    .into_iter()
                    .find(|grant| grant.matches(net) && grant.principal == principal)
            })
            .ok_or(Code::HumanActionRequired)?;
        if !grant.bind_teacher(self.root()?, None)? {
            return Err(Code::PermissionDenied);
        }
        if grant.period.is_some() {
            let start = |id| {
                if grant.teacher_build.is_some() {
                    period::dedicated_start(self.root()?, id)?.ok_or(Code::HumanActionRequired)
                } else {
                    Ok(self.periods.start(id))
                }
            };
            grant.starts = [start(grant.work)?, start(grant.filing)?];
        }
        Ok(grant)
    }

    fn work_approval(
        &self,
        principal: &str,
        net: Net,
        height: u64,
        journal: &Journal,
    ) -> Result<super::codec::Value, Code> {
        use super::{
            codec::Value,
            title::{number, object},
        };
        let grant = match self.grant(principal, net) {
            Ok(grant) => grant,
            Err(Code::HumanActionRequired) => return Ok(Value::Null),
            Err(code) => return Err(code),
        };
        let id = GrantId(grant.work);
        let store = journal.metered().map_err(journal_error)?;
        if !store.contains(id) {
            return Ok(Value::Null);
        }
        let owner = store.owner(id).map_err(journal_error)?;
        if (
            owner.principal.as_str(),
            owner.account,
            owner.network,
            owner.fork,
            owner.key_id,
        ) != (
            principal,
            super::jobs::principal_key(principal),
            grant.network,
            grant.fork,
            0,
        ) {
            return Err(Code::Unverified);
        }
        let (expiry, left) = store
            .remaining(id, grant.ceiling(false), height)
            .map_err(journal_error)?;
        let requests = u32::try_from(left.get(Resource::Requests)).map_err(|_| Code::Unverified)?;
        Ok(object([
            ("height", number(height)),
            ("expiry", number(expiry)),
            ("requests_remaining", Value::Integer(requests.into())),
            (
                "device_millis_remaining",
                number(left.get(Resource::DeviceMillis)),
            ),
        ]))
    }

    pub(super) fn owns_any_account(
        &self,
        principal: &str,
        net: Net,
        accounts: &[Hash],
    ) -> Result<bool, Code> {
        match self.grant(principal, net) {
            Ok(grant) => Ok(accounts.contains(&grant.account)),
            Err(Code::HumanActionRequired) => Ok(false),
            Err(code) => Err(code),
        }
    }

    pub(super) fn configured(&self) -> bool {
        self.root.is_some()
    }

    fn root(&self) -> Result<&Root, Code> {
        self.root.as_ref().ok_or(Code::HumanActionRequired)
    }
}

impl Grant {
    fn matches(&self, net: Net) -> bool {
        (self.network, self.fork) == (net.network_id(), net.fork_id())
    }

    fn allows_teacher(&self, method: teacher::Method) -> bool {
        self.teacher_build
            .as_ref()
            .is_some_and(|methods| methods.contains(&method))
    }

    fn provision_mode(&self) -> teacher::Provision {
        self.provision.unwrap_or_default()
    }

    fn valid_teacher(&self) -> bool {
        match &self.teacher_build {
            None => {
                self.provision.is_none()
                    && self.fetch_limits.is_none()
                    && !self.rebase
                    && self.objectives.all_enabled()
                    && self.reporter.is_none()
            }
            Some(methods) => {
                !methods.is_empty()
                    && methods
                        .iter()
                        .copied()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == methods.len()
                    && self.build_payload.is_none()
                    && self.bounty.is_none()
                    && (self.fetch_limits.is_none()
                        || self.provision_mode() == teacher::Provision::Fetched)
                    && self.opening_millis.is_some_and(|opening| opening > 0)
            }
        }
    }

    /// Keep the approved methods and ceilings attached to the same two IDs
    /// across restarts and periods. Both IDs are claimed before provisioning.
    fn bind_teacher(&self, root: &Root, provision: Option<&Journal>) -> Result<bool, Code> {
        let expected = self
            .teacher_build
            .as_ref()
            .map(|_| {
                // Preserve the existing pin for the default and explicit teacher mode.
                let mut canonical = self.clone();
                if canonical.provision_mode() == teacher::Provision::Teacher {
                    canonical.provision = None;
                }
                serde_json::to_vec(&canonical)
                    .map(|raw| blake3::derive_key("nacre/local/teacher-grant/v1", &raw))
                    .map_err(|_| Code::Internal)
            })
            .transpose()?;
        let mut missing = Vec::new();
        for id in [self.work, self.filing] {
            let file = name("teacher-grant", id, "pin");
            match (read_grant_pin(root, &file)?.as_deref(), expected.as_ref()) {
                (Some(pinned), Some(expected)) if pinned == expected => {}
                (None, None) => {}
                (None, Some(expected)) => {
                    let journal = provision.ok_or(Code::HumanActionRequired)?;
                    if journal
                        .metered()
                        .map_err(journal_error)?
                        .contains(GrantId(id))
                    {
                        return Ok(false);
                    }
                    missing.push((file, expected));
                }
                _ => return Ok(false),
            }
        }
        for (file, expected) in missing {
            match private::publish_new_durable(root, &file, expected) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if read_grant_pin(root, &file)?.as_deref() != Some(expected) {
                        return Ok(false);
                    }
                }
                Err(error) => return Err(storage(error)),
            }
        }
        Ok(true)
    }
}

fn read_grant_pin(root: &Root, name: &str) -> Result<Option<Vec<u8>>, Code> {
    match private::read(root, name, 32) {
        Ok(bytes) if bytes.len() == 32 => Ok(Some(bytes)),
        Ok(_) => Err(Code::Unverified),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(error)),
    }
}

fn policy(root: Option<&Root>) -> Result<Option<PolicyFile>, Code> {
    let Some(root) = root else { return Ok(None) };
    let Some(policy): Option<PolicyFile> = optional_json(root, "policy.json", POLICY_BYTES)? else {
        return Ok(None);
    };
    let mut ids = std::collections::BTreeSet::new();
    let mut owners = std::collections::BTreeSet::new();
    let mut authors = std::collections::BTreeSet::new();
    if policy.version != 1
        || policy.grants.iter().any(|grant| {
            grant.principal.is_empty()
                || grant.requests == 0
                || grant.expiry == 0
                || grant.period == Some(0)
                || !grant.valid_teacher()
                || grant.teacher_build.is_some()
                    && !authors.insert((grant.account, grant.network, grant.fork))
                || grant
                    .opening_millis
                    .is_some_and(|opening| opening > grant.device_millis)
                || Net::new(grant.network, grant.fork).is_err()
                || !owners.insert((&grant.principal, grant.network, grant.fork))
                || !ids.insert(grant.work)
                || !ids.insert(grant.filing)
                || grant.bounty.as_ref().is_some_and(|bounty| {
                    bounty.requests == 0 || bounty.expiry == 0 || !ids.insert(bounty.id)
                })
                || grant.reporter.as_ref().is_some_and(|reporter| {
                    reporter.account == grant.account
                        || reporter.requests == 0
                        || reporter.expiry == 0
                        || !ids.insert(reporter.id)
                })
        })
    {
        return Err(Code::Unverified);
    }
    Ok(Some(policy))
}

fn optional_json<T: serde::de::DeserializeOwned>(
    root: &Root,
    name: &str,
    max: u64,
) -> Result<Option<T>, Code> {
    match private::read(root, name, max) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Code::Unverified),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(error)),
    }
}

/// Whether the staged opening that a recorded decision permits the producer
/// to consume is gone (13:924–929). Such a decision keeps its attempt
/// consumed and is shown for operator review. Nothing restages it.
pub(super) fn released_missing<D>(
    node: &Node,
    pin: &nacre_order::node::ReadPin<'_, D>,
    review: &crate::training::reveal::Review,
) -> Result<bool, Code> {
    use nacre_order::{DrawInput, OrderParameters, node::Select};

    let root = node.13.root()?;
    let authority = nacre_ledger::AuthorityPolicy::from_table(pin.parameters())
        .map_err(|_| Code::Unavailable)?;
    let signed = match enrollment::read_signed(
        root,
        "released",
        review.opening,
        review.signed_length,
        authority.reveal_bytes as u128,
        HashContext::Reveal,
    ) {
        Err(Code::MissingData | Code::StaleReference) => return Ok(true),
        result => result?,
    };
    let core = reveal_core(pin, &signed)?;
    if (
        core.commit,
        core.author,
        core.draw,
        core.payload,
        core.length,
        core.signals,
    ) != (
        review.commit,
        review.author,
        review.draw,
        review.payload,
        review.length,
        review.signals,
    ) {
        return Err(Code::Unverified);
    }
    let (proof, digest) = match enrollment::checked_proof(root, review.opening) {
        Err(Code::MissingData) => return Ok(true),
        result => result?,
    };
    let start = core.context.start;
    let trial = pin
        .training_trial(start)
        .map_err(|error| read_code(&error))?;
    let input = pin
        .ancestor(trial.heights.s)
        .map_err(|error| read_code(&error))?;
    if (
        proof.anchor,
        proof.start,
        proof.trial,
        proof.draw_height,
        proof.draw_block,
        proof.seed,
    ) != (
        trial.anchor,
        start,
        trial.heights.j,
        input.height,
        review.input,
        review.seed,
    ) || input.block_id != review.input
        || trial.heights.b != review.landing
    {
        return Err(Code::Unverified);
    }
    if let Some(expected) = node.5.disclosure_proof(review.commit, review.opening) {
        return if digest == expected {
            Ok(false)
        } else {
            Err(Code::Unverified)
        };
    }
    // Older disclosures have no stored digest of the checked proof.
    let anchor = start.checked_sub(1).ok_or(Code::Unverified)?;
    let anchor = node
        .0
        .read_on(pin.snapshot(), Select::Height(anchor))
        .map_err(|error| read_code(&error))?;
    let parameters =
        OrderParameters::from_checked(anchor.parameters()).map_err(|_| Code::Unverified)?;
    let draw = DrawInput {
        network: input.network,
        fork: input.fork,
        s: input.height,
        block_id: input.block_id,
    };
    if proof
        .delay
        .verify(&draw, &parameters)
        .map_err(|_| Code::Unverified)?
        .hash()
        != review.seed
    {
        return Err(Code::Unverified);
    }
    Ok(false)
}

pub(super) fn check_payload_bytes(bytes: u64, bound: u128) -> Result<(), Code> {
    if u128::from(bytes) > bound {
        return Err(Code::TooLarge);
    }
    Ok(())
}

pub(super) fn payload_bound(frozen: &nacre_edit::Limits, landing: &nacre_edit::Limits) -> u128 {
    frozen
        .payload_bytes
        .min(landing.payload_bytes)
        .min(landing.block_payload_bytes)
}

/// Byte terms for a sole edit at the next start of the selected point.
pub(super) fn prospective_edit_limits<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
) -> Result<nacre_edit::Limits, Code> {
    let start = pin.at().height.checked_add(1).ok_or(Code::LimitExceeded)?;
    let mut limits = pin
        .training_wire(start)
        .map_err(|error| read_code(&error))?
        .edit;
    let landing = pin
        .training_landing(start)
        .map_err(|error| read_code(&error))?
        .limits;
    limits.payload_bytes = payload_bound(&limits, &landing);
    Ok(limits)
}

fn open_sized(
    root: &Root,
    name: &str,
    bound: u128,
    exact: Option<u64>,
) -> Result<(File, u64), Code> {
    let file = private::open(root, name).map_err(storage)?;
    let bytes = file.metadata().map_err(storage)?.len();
    if exact.is_some_and(|exact| bytes != exact) {
        return Err(Code::StaleReference);
    }
    check_payload_bytes(bytes, bound)?;
    Ok((file, bytes))
}

fn edit_code(error: nacre_edit::Error) -> Code {
    match error {
        nacre_edit::Error::Limit("allocation") => Code::LimitExceeded,
        nacre_edit::Error::Io(error) => storage(error),
        _ => Code::Unverified,
    }
}

fn read_exact_chunks(
    input: impl Read,
    bytes: u64,
    deadline: Instant,
    mut accept: impl FnMut(&[u8]),
) -> Result<(), Code> {
    let mut reader = input.take(bytes);
    let mut buffer = [0; 8192];
    while reader.limit() != 0 {
        if Instant::now() >= deadline {
            return Err(Code::LimitExceeded);
        }
        let n = match reader.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            read => read.map_err(storage)?,
        };
        if n == 0 {
            return Err(Code::StaleReference);
        }
        accept(&buffer[..n]);
    }
    if reader.into_inner().read(&mut [0]).map_err(storage)? != 0 {
        return Err(Code::StaleReference);
    }
    Ok(())
}

fn name(prefix: &str, id: Hash, extension: &str) -> String {
    format!(
        "{prefix}-{}.{extension}",
        blake3::Hash::from_bytes(id).to_hex()
    )
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        io::ErrorKind::OutOfMemory | io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => {
            Code::LimitExceeded
        }
        _ => Code::Unavailable,
    }
}

fn principal<'a, I>(check: &Check<'a, (), I>) -> Result<&'a str, Code> {
    match check.identity {
        Identity::Scoped { invoking, .. } => Ok(invoking.principal),
        _ => Err(Code::PermissionDenied),
    }
}

pub(super) fn dedicated_filing(
    node: &Node,
    check: &Check<'_, (), super::head::Intent>,
    hosting: super::admit::Hosting,
    journal: &Journal,
) -> Result<(), Code> {
    if !matches!(
        check.operation,
        prepare::OPERATION | "work/commit" | "work/reveal"
    ) {
        return Ok(());
    }
    let Ok(owner) = principal(check) else {
        return Ok(());
    };
    let grant = match node.13.grant(owner, check.net) {
        Ok(grant)
            if grant.teacher_build.is_some()
                || super::training_keys::install::training_id(&node.2, grant.account)?
                    .is_some() =>
        {
            grant
        }
        Ok(_) | Err(Code::HumanActionRequired) => return Ok(()),
        Err(code) => return Err(code),
    };
    if hosting != super::admit::Hosting::Standalone {
        return Err(Code::PermissionDenied);
    }
    dedicated_cli(check, &grant)?;
    if let Some(key_id) = super::training_keys::install::training_id(&node.2, grant.account)? {
        if !matches!(check.identity, Identity::Scoped { invoking, .. }
            if invoking.client == super::grants::Client::Cli)
        {
            return Err(Code::PermissionDenied);
        }
        let pin = snapshot(node)?;
        let row = super::training_keys::install::managed(
            node,
            &pin,
            owner,
            grant.account,
            key_id,
            false,
        )?
        .ok_or(Code::PermissionDenied)?;
        let limits = row.check(&node.20, key_id)?;
        if check.operation == "work/reveal"
            && journal.usage(limits.grant)?.requests >= limits.caps.requests
        {
            return Err(Code::LimitExceeded);
        }
    }
    if check.operation == "work/reveal" {
        let id = super::branch::hash(check.input, "commit")?;
        let usage = journal.metered().map_err(journal_error)?;
        let hold = usage
            .opening(GrantId(grant.filing), id, super::journal::EffectId(id))
            .map_err(journal_error)?;
        let pin = snapshot(node)?;
        let next = pin.at().height.checked_add(1).ok_or(Code::Expired)?;
        let expected = grant.opening_millis.ok_or(Code::PermissionDenied)?;
        if next >= grant.expiry {
            return Err(Code::Expired);
        }
        let (_, remaining) = usage
            .remaining(GrantId(grant.filing), grant.ceiling(true), pin.at().height)
            .map_err(journal_error)?;
        if !hold.is_some_and(|(through, cost)| {
            next <= through
                && cost
                    .get(Resource::Requests)
                    .saturating_add(remaining.get(Resource::Requests))
                    > 0
                && cost
                    .get(Resource::DeviceMillis)
                    .saturating_add(remaining.get(Resource::DeviceMillis))
                    >= u128::from(expected)
        }) {
            let revealed = node.5.disclosures(owner, id)?;
            if revealed
                .iter()
                .any(|entry| entry.attempt.grant == grant.filing && entry.review.commit == id)
            {
                return Err(Code::FilingInProgress);
            }
            return Err(Code::LimitExceeded);
        }
    }
    Ok(())
}

fn dedicated_cli<I>(check: &Check<'_, (), I>, grant: &Grant) -> Result<(), Code> {
    if grant.teacher_build.is_some()
        && !matches!(check.identity, Identity::Scoped { invoking, .. }
            if invoking.client == super::auth::Client::Cli)
    {
        return Err(Code::PermissionDenied);
    }
    Ok(())
}

pub(super) use super::trials::timing::clock;

/// The leading u16 of a commitment or opening locates its trial. That
/// trial's frozen training rules select the version, and the two must agree
/// (06:171–175; spec 08 §5, Policy 1 transaction selection), as the object
/// owners check. A version 8 record belongs to a founding-profile trial,
/// whose rules keep the version 7 grammar around the version 8 tag.
fn trial_version<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
    raw: &[u8],
) -> Result<nacre_rules::trials::TrainingVersion, Code> {
    let context = record_context(raw)?;
    let wire = pin
        .training_wire(context.start)
        .map_err(|error| read_code(&error))?;
    let agrees = if crate::training::pledged(raw) {
        wire.authority.safety
    } else {
        crate::training::claimed_version(raw) == Some(wire.authority.training_version)
    };
    if !agrees {
        return Err(Code::Unverified);
    }
    Ok(wire.authority.training_version)
}

/// The trial context leading a signed commitment or opening of version 6,
/// 7 or 8.
fn record_context(raw: &[u8]) -> Result<nacre_rules::trials::TrainingContext, Code> {
    let mut reader = nacre_codec::Reader::new(raw);
    if crate::training::pledged(raw) {
        nacre_rules::trials::decode_pledged_context(&mut reader)
    } else {
        let version = crate::training::claimed_version(raw).ok_or(Code::Unverified)?;
        nacre_rules::trials::decode_context_for(&mut reader, version)
    }
    .map_err(|_| Code::Unverified)
}

/// A signed opening's core under its trial's frozen training version.
fn reveal_core<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
    signed: &[u8],
) -> Result<nacre_rules::trials::RevealCore, Code> {
    let version = trial_version(pin, signed)?;
    let mut reader = nacre_codec::Reader::new(signed);
    if crate::training::pledged(signed) {
        nacre_rules::trials::RevealCore::decode_pledged(&mut reader)
    } else {
        nacre_rules::trials::RevealCore::decode_for(&mut reader, version)
    }
    .map_err(|_| Code::Unverified)
}

/// The commitment, payload and trial start a signed opening names, under
/// its trial's frozen training version on `pin` (11 §2.2 relay checks).
pub(super) fn opening_fields<D>(
    pin: &nacre_order::node::ReadPin<'_, D>,
    signed: &[u8],
) -> Result<(Hash, Hash, u64), Code> {
    let core = reveal_core(pin, signed)?;
    Ok((core.commit, core.payload, core.context.start))
}

fn snapshot(node: &Node) -> Result<nacre_order::node::ReadPin<'_>, Code> {
    node.0
        .read(nacre_order::node::Select::Head)
        .map_err(|error| read_code(&error))
}

pub(super) fn start_worker(
    admission: &std::sync::Arc<Admission<Node>>,
) -> tokio::task::JoinHandle<()> {
    producer::start(admission)
}

/// Record the commitments a staged head registered, as the foreground
/// producer does after publishing its own candidate.
pub(super) fn observe_registered(
    node: &mut Node,
    registered: &[Hash],
    at: nacre_order::node::At,
) -> Result<(), Code> {
    enrollment::observe(node, registered, at)
}

pub(super) fn meter_check(
    node: &Node,
    plan: &super::source::check::node::CheckIntent,
    hosting: super::admit::Hosting,
) -> Result<Option<super::admit::budget::MeteredEffect>, Code> {
    let grant = match node.13.grant(&plan.principal, plan.binding.net) {
        Ok(grant) if plan.binding.grant == Some(GrantId(grant.work)) => grant,
        Ok(_) | Err(Code::HumanActionRequired) => return Ok(None),
        Err(code) => return Err(code),
    };
    if grant.teacher_build.is_some() != plan.has_teacher_review() {
        return Err(Code::PermissionDenied);
    }
    if hosting != super::admit::Hosting::Standalone {
        return Err(Code::PermissionDenied);
    }
    Ok(Some(super::admit::budget::MeteredEffect {
        job: plan.binding,
        domain: plan.at,
        intent: plan.reference.id(),
        live: grant.ceiling(false),
        upper: Cost::default(),
        opening: super::admit::budget::Opening::None,
    }))
}

pub(in crate::local) fn applicable_build(
    node: &Node,
    principal: &str,
    net: Net,
    pin: &nacre_order::node::ReadPin<'_>,
    payload: super::objects::Reference,
) -> Result<(crate::agent::build::Scope, super::jobs::Caps), Code> {
    match node.13.grant(principal, net) {
        Ok(grant) => teacher::applicable_build(node, principal, &grant, pin, payload),
        Err(Code::HumanActionRequired) => node.7.build_receipt(principal, &node.0, pin, payload),
        Err(code) => Err(code),
    }
}

#[cfg(test)]
mod payload_tests {
    use super::*;

    struct Counted(u64);

    impl Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self.0.min(buf.len() as u64) as usize;
            self.0 -= count as u64;
            buf[..count].fill(0);
            Ok(count)
        }
    }

    #[test]
    fn payload_length_counts_the_exact_stream_and_leaves_other_bounds_separate() {
        let network = 4_294_967_296u128;
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        for bytes in [16 << 20, (16 << 20) + 1, 100_145_791, 628_638_164] {
            assert_eq!(check_payload_bytes(bytes, network), Ok(()));
            assert_eq!(
                check_payload_bytes(bytes, u128::from(bytes) - 1),
                Err(Code::TooLarge)
            );
            let mut seen = 0;
            read_exact_chunks(Counted(bytes), bytes, deadline, |chunk| {
                seen += chunk.len() as u64
            })
            .unwrap();
            assert_eq!(seen, bytes);
        }
        assert_eq!(check_payload_bytes(network as u64, network), Ok(()));
        assert_eq!(
            check_payload_bytes(network as u64 + 1, network),
            Err(Code::TooLarge)
        );
        for actual in [7, 9] {
            assert_eq!(
                read_exact_chunks(Counted(actual), 8, deadline, |_| {}),
                Err(Code::StaleReference)
            );
        }
        assert_eq!(
            read_exact_chunks(Counted(8), 8, Instant::now(), |_| {}),
            Err(Code::LimitExceeded)
        );
    }
}

/// Only existing dedicated service subjects participate in host setup.
pub(super) fn services(data: &Root, net: Net) -> Result<Vec<(String, String)>, Code> {
    let root = match data.open_dir("training") {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(storage(error)),
    };
    private::check_private_dir(&root).map_err(storage)?;
    policy(Some(&root))?.into_iter().flat_map(|file|file.grants)
        .filter(|grant|grant.matches(net) && grant.teacher_build.is_some())
        .map(|grant| {
            let author=super::training_keys::review::address(net, grant.account)?;
            let fees=super::training_keys::review::money(grant.fees);
            Ok((grant.principal, format!("Training account {author}. {} requests, {fees} in fees, {} device ms including {} opening ms, expiry block {}.",
                grant.requests,grant.device_millis,grant.opening_millis.unwrap_or(0),grant.expiry)))
        }).collect()
}

pub(super) fn service_for(data: &Root, net: Net, author: Hash) -> Result<String, Code> {
    let root = match data.open_dir("training") {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("training".into()),
        Err(error) => return Err(storage(error)),
    };
    private::check_private_dir(&root).map_err(storage)?;
    let mut matches = policy(Some(&root))?
        .into_iter()
        .flat_map(|file| file.grants)
        .filter(|g| g.matches(net) && g.account == author && g.teacher_build.is_some());
    let Some(grant) = matches.next() else {
        return Ok("training".into());
    };
    if matches.next().is_some() {
        return Err(Code::PermissionDenied);
    }
    Ok(grant.principal)
}

impl TrainingHost {
    /// The first approved grant can land after daemon startup.
    pub(super) fn open_if_created(&mut self, data: &Root) -> Result<(), Code> {
        if self.root.is_none() {
            let root = data.open_dir("training").map_err(storage)?;
            private::check_private_dir(&root).map_err(storage)?;
            self.enrollment = enrollment::Enrollments::open(Some(&root))?;
            self.periods = period::Periods::open(Some(&root))?;
            self.root = Some(root);
        }
        Ok(())
    }
    pub(super) fn binding(&self, principal: &str, net: Net) -> Result<Hash, Code> {
        let grant = self.grant(principal, net)?;
        Ok(*blake3::hash(&serde_json::to_vec(&grant).map_err(|_| Code::Internal)?).as_bytes())
    }
}

/// Keep existing approvals and their counters. A new standalone grant is
/// reviewed separately from model, data, payout and source approvals.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServicePlan {
    grant: Grant,
    create: bool,
    replace: Option<Hash>,
}
impl ServicePlan {
    pub(super) fn build(
        data: &Root,
        session: &super::session::Addition,
        interval: u64,
        blocks: u64,
        ids: [Hash; 2],
        replace: Option<Hash>,
    ) -> Result<Self, Code> {
        let net = Net::new(session.network, session.fork).map_err(|_| Code::WrongBranch)?;
        let root = match data.open_dir("training") {
            Ok(root) => {
                private::check_private_dir(&root).map_err(storage)?;
                Some(root)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(storage(error)),
        };
        if let Some(grant) = policy(root.as_ref())?
            .into_iter()
            .flat_map(|file| file.grants)
            .find(|g| g.matches(net) && g.principal == session.principal)
        {
            if grant.account != session.account
                || grant.teacher_build.is_none()
                || grant.opening_millis.is_none_or(|v| v == 0)
                || grant.work == grant.filing
            {
                return Err(Code::PermissionDenied);
            }
            let existing = Self {
                grant,
                create: false,
                replace: None,
            };
            if let Some(expected) = replace {
                if existing.binding()? != expected {
                    return Err(Code::StaleReference);
                }
            } else {
                return Ok(existing);
            }
        } else if replace.is_some() {
            return Err(Code::StaleReference);
        }
        let grant = Grant {
            principal: session.principal.clone(),
            network: session.network,
            fork: session.fork,
            account: session.account,
            work: ids[0],
            filing: ids[1],
            requests: session.requests,
            expiry: session.expiry,
            fees: session.fees,
            device_millis: blocks.checked_mul(interval).ok_or(Code::LimitExceeded)?,
            opening_millis: Some(interval),
            build_payload: None,
            teacher_build: Some(vec![
                teacher::Method::WeightSpace,
                teacher::Method::Gradient,
            ]),
            provision: Some(teacher::Provision::Teacher),
            fetch_limits: None,
            rebase: false,
            objectives: Objectives {
                repair: false,
                bounties: false,
                safety_reports: false,
            },
            reporter: None,
            bounty: None,
            period: None,
            starts: Default::default(),
        };
        Ok(Self {
            grant,
            create: true,
            replace,
        })
    }
    pub(super) fn renewable(&self) -> Result<Option<Hash>, Code> {
        self.create.then(|| self.binding()).transpose()
    }
    pub(super) fn expiry(&self) -> u64 {
        self.grant.expiry
    }
    pub(super) fn describe(&self) -> String {
        let g = &self.grant;
        let methods = g
            .teacher_build
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|method| match method {
                teacher::Method::WeightSpace => "weight space",
                teacher::Method::Gradient => "gradient",
                teacher::Method::Grow => "grow",
            })
            .collect::<Vec<_>>()
            .join(", ");
        let provision = match g.provision_mode() {
            teacher::Provision::Teacher => "teacher",
            teacher::Provision::Fetched => "fetched data",
        };
        let period = g
            .period
            .map_or_else(|| "in total".to_owned(), |n| format!("per {n} blocks"));
        let enabled = |value| if value { "on" } else { "off" };
        format!(
            "{} training policy. Methods {methods}, provision {provision}, rebase {}, repair {}, bounties {}, reports {}. {} requests, {} in fees and {} device ms including {} opening ms {period}, first invalid block {}.",
            if self.replace.is_some() {
                "Renew with fresh accounting IDs for the"
            } else if self.create {
                "Create"
            } else {
                "Keep"
            },
            enabled(g.rebase),
            enabled(g.objectives.repair),
            enabled(g.objectives.bounties),
            enabled(g.objectives.safety_reports),
            g.requests,
            super::training_keys::review::money(g.fees),
            g.device_millis,
            g.opening_millis.unwrap_or(0),
            g.expiry
        )
    }
    pub(super) fn binding(&self) -> Result<Hash, Code> {
        Ok(*blake3::hash(&serde_json::to_vec(&self.grant).map_err(|_| Code::Internal)?).as_bytes())
    }
    pub(super) fn include(&self, current: Option<&[u8]>) -> Result<Vec<u8>, Code> {
        let mut policy: PolicyFile = if let Some(raw) = current {
            serde_json::from_slice(raw).map_err(|_| Code::Unverified)?
        } else {
            PolicyFile {
                version: 1,
                payout: None,
                grants: vec![],
            }
        };
        if !self.create {
            return current.map(Vec::from).ok_or(Code::PermissionDenied);
        }
        let g = &self.grant;
        if let Some(expected) = self.replace {
            let position = policy
                .grants
                .iter()
                .position(|row| {
                    row.network == g.network
                        && row.fork == g.fork
                        && row.principal == g.principal
                        && row.account == g.account
                })
                .ok_or(Code::StaleReference)?;
            let previous = policy.grants.remove(position);
            if (Self {
                grant: previous,
                create: false,
                replace: None,
            })
            .binding()?
                != expected
            {
                return Err(Code::StaleReference);
            }
        }
        if policy.grants.iter().any(|row| {
            row.network == g.network
                && row.fork == g.fork
                && (row.principal == g.principal
                    || (row.teacher_build.is_some() && row.account == g.account))
        }) {
            return Err(Code::Busy);
        }
        policy.grants.push(g.clone());
        let bytes = serde_json::to_vec(&policy).map_err(|_| Code::Internal)?;
        if bytes.len() as u64 > POLICY_BYTES {
            return Err(Code::TooLarge);
        }
        Ok(bytes)
    }
}
