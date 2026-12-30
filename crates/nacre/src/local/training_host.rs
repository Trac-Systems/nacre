//! Foreground training owners on the checked daemon publication.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use serde::Deserialize;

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
pub(super) mod enrollment;
mod fixture;
pub(super) mod opening;
mod period;
pub(super) mod prepare;
mod producer;
pub(super) mod reveal_operation;
mod turn;
pub(super) use turn::{Hold, Turn};

pub(super) use enrollment::{commit, reveal};
#[cfg(all(test, unix))]
pub(super) use producer::produce_here;
#[cfg(all(test, unix))]
pub(super) use producer::produce_once;
pub(super) use producer::{
    Decided, Landing, Request, first, local_landings, local_registrations, pin_trial,
    preview_payout, record_decisions, trial_rows, trial_target,
};
#[cfg(test)]
pub(super) use producer::{publish, trial_hold};

const POLICY_BYTES: u64 = 256 * 1024;
const MAX_INPUT: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    payout: Option<Hash>,
    grants: Vec<Grant>,
}

#[derive(Clone, Deserialize)]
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

#[derive(Clone, Deserialize)]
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
        return Ok(principal_value(principal, super::codec::Value::Null));
    }
    let (node, intent, _, control) = call.into_parts_with_control::<Node>()?;
    let read = intent.read()?;
    let net = Net::new(read.at.network, read.at.fork).map_err(|_| Code::Unverified)?;
    let approval = node
        .13
        .work_approval(&read.principal, net, read.at.height, control.journal)?;
    Ok(principal_value(&read.principal, approval))
}

fn principal_value(principal: &str, approval: super::codec::Value) -> super::codec::Value {
    use super::{
        jobs::principal_key,
        title::{hash, object, text},
    };
    object([
        ("principal", text(principal)),
        ("work_account", hash(principal_key(principal))),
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
            turn: Arc::default(),
        })
    }

    /// The model list the node read at start. Changing it takes a restart.
    pub(super) fn with_models(mut self, models: Option<super::agent::Models>) -> Self {
        self.models = models;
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
    /// of each periodic grant at the child of `head`. A grant whose terms
    /// conflict with its registered ones does not stop the others; the first
    /// such error is returned after all are tried. The node calls this at
    /// start and at each published head, so a new grant needs no restart.
    pub(super) fn provision_at(
        &self,
        journal: &mut Journal,
        net: Net,
        head: u64,
    ) -> Result<(), Code> {
        let mut first = Ok(());
        if let Some(policy) = policy(self.root.as_ref())? {
            for grant in policy.grants.iter().filter(|grant| grant.matches(net)) {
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
                    first = first.and(provisioned);
                }
            }
            let periodic: Vec<_> = policy
                .grants
                .iter()
                .filter(|grant| grant.matches(net))
                .filter_map(|grant| grant.period.map(|period| (grant, period)))
                .flat_map(|(grant, period)| [(grant.work, period), (grant.filing, period)])
                .collect();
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
        if grant.period.is_some() {
            grant.starts = [
                self.periods.start(grant.work),
                self.periods.start(grant.filing),
            ];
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

    fn root(&self) -> Result<&Root, Code> {
        self.root.as_ref().ok_or(Code::HumanActionRequired)
    }
}

impl Grant {
    fn matches(&self, net: Net) -> bool {
        (self.network, self.fork) == (net.network_id(), net.fork_id())
    }
}

fn policy(root: Option<&Root>) -> Result<Option<PolicyFile>, Code> {
    let Some(root) = root else { return Ok(None) };
    let Some(policy): Option<PolicyFile> = optional_json(root, "policy.json", POLICY_BYTES)? else {
        return Ok(None);
    };
    let mut ids = std::collections::BTreeSet::new();
    let mut owners = std::collections::BTreeSet::new();
    if policy.version != 1
        || policy.grants.iter().any(|grant| {
            grant.principal.is_empty()
                || grant.requests == 0
                || grant.expiry == 0
                || grant.period == Some(0)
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

fn input(root: &Root, prefix: &str, id: Hash, size: u64) -> Result<Vec<u8>, Code> {
    if size > MAX_INPUT {
        return Err(Code::TooLarge);
    }
    let bytes = private::read(root, &name(prefix, id, "nbe"), size).map_err(storage)?;
    if bytes.len() as u64 != size {
        return Err(Code::StaleReference);
    }
    Ok(bytes)
}

/// Whether the staged opening that a recorded decision permits the producer
/// to consume is gone (13:924–929). Such a decision keeps its attempt
/// consumed and is shown for operator review. Nothing restages it.
pub(super) fn released_missing(
    node: &Node,
    review: &crate::training::reveal::Review,
) -> Result<bool, Code> {
    match input(
        node.13.root()?,
        "released",
        review.opening,
        review.signed_length,
    ) {
        Ok(_) => Ok(false),
        Err(Code::MissingData | Code::StaleReference) => Ok(true),
        Err(code) => Err(code),
    }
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
        _ => Code::Unavailable,
    }
}

fn principal<'a, I>(check: &Check<'a, (), I>) -> Result<&'a str, Code> {
    match check.identity {
        Identity::Scoped { invoking, .. } => Ok(invoking.principal),
        _ => Err(Code::PermissionDenied),
    }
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
