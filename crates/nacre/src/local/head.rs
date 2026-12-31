//! Admission for the daemon's checked chain reads, local jobs, and node stop.

use nacre_codec::Encode;
use nacre_codec::Hash;
use nacre_order::node::{At, BranchSnapshot, Failure, Select};

use super::{
    admit::{Authorized, Check, Identity, Policy, SessionMode},
    branch::{at_value, read_code, select},
    codec::{OperationCodec, Value},
    daemon::Node,
    diagnostic,
    jobs::operations as jobs,
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    serve_reads,
    status::{self, StatusAnchor},
    tabs,
    units::WorkHeight,
};
// The checks host, training host, agent jobs and the wallet transaction
// hosts (sessions, relays, bounties, dispute review) on both platforms.
use super::{
    admit::{
        Hosting,
        budget::{Cost, MeteredEffect},
    },
    bounty, filing,
    source::check::node::{self as checks, CheckIntent},
    spend::{Session, Training},
    training_host::{self, agents, enrollment},
};
use super::{
    chat, export,
    journal::Debit,
    peers, retention,
    source::{
        MODEL_INFO,
        diagnostics::node::NodeIntent,
        install::{self, Plan as ModelPlan},
        release,
    },
    verification, wallet_reads,
};

#[derive(PartialEq, Eq)]
pub(super) struct ReadIntent {
    pub(super) branch: BranchSnapshot,
    pub(super) at: At,
    pub(super) principal: String,
    pub(super) status: Option<StatusAnchor>,
    continuation: bool,
}

#[derive(PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing read intent inline."
)]
pub(super) enum Intent {
    Read(ReadIntent),
    Bounty(Box<bounty::Filing>),
    Diff(release::DiffIntent),
    Export(export::Plan),
    Model(ModelPlan),
    Chat(std::sync::Arc<chat::Plan>),
    ModelFollow(install::follow::Plan),
    Diagnostics(NodeIntent),
    Check(CheckIntent),
    Agent(crate::agent::jobs::operation::Intent),
    Commit(Box<enrollment::CommitPlan>),
    Reveal(Box<enrollment::RevealPlan>),
    /// `work/commit-prepare` (spec 13 §2).
    Prepare(Box<super::training_host::prepare::PrepareIntent>),
    Job(jobs::Intent),
    Import(jobs::ImportIntent),
    ItemDispute(super::item_disputes::Request),
    Wallet(wallet_reads::Local),
    Signals(super::upgrades::SignalIntent),
    TabTotal(Box<tabs::Plan>),
    /// `serve/tab-key-create` (spec 09 §7).
    TabKey(super::tab_keys::Plan),
    Relay(Box<super::human_tx::op40::Plan>),
    /// An unsigned transaction reviewed before sensitive scoped admission.
    UnsignedSession(Box<[u8]>),
    Stop,
    /// A manual 11 transport key for AddPeer.
    PeerAdd(Hash),
    /// Direct mode 0 and its key list.
    RelaySet(nacre_p2p::RelayMode, Vec<Hash>),
    /// The daemon follow job. Trusted boundaries are not admitted here.
    Sync,
    /// Provider controls and request consent (spec 14 §§6.1–6.3).
    Service(Box<super::service_host::Plan>),
    /// `serve/stop` (spec 13 §2).
    ServiceStop,
    /// A decision on a data source or the controls of a contributor loop. It
    /// changes a local file and pins no chain state.
    Contributor,
    /// A waiting review read or decided by the dashboard. The auth state
    /// answers it, so it pins no chain state.
    Approval,
    /// The page's mining setup read and its stop. The host mining file
    /// answers them, so they pin no chain state and hold while finality
    /// is stopped.
    Page,
}

impl Intent {
    pub(super) fn wallet(&self) -> Result<&wallet_reads::Local, Code> {
        match self {
            Self::Wallet(wallet) => Ok(wallet),
            _ => Err(Code::Internal),
        }
    }

    pub(super) fn read(&self) -> Result<&ReadIntent, Code> {
        match self {
            Self::Read(read) => Ok(read),
            Self::Job(_)
            | Self::Import(_)
            | Self::ItemDispute(_)
            | Self::Signals(_)
            | Self::TabTotal(_)
            | Self::TabKey(_)
            | Self::Diff(_)
            | Self::Model(_)
            | Self::Chat(_)
            | Self::ModelFollow(_)
            | Self::Diagnostics(_)
            | Self::Export(_)
            | Self::PeerAdd(_)
            | Self::RelaySet(..)
            | Self::Sync
            | Self::Wallet(_)
            | Self::Stop
            | Self::Service(_)
            | Self::ServiceStop
            | Self::Contributor
            | Self::Approval
            | Self::Page => Err(Code::Internal),
            Self::Bounty(_)
            | Self::Check(_)
            | Self::Agent(_)
            | Self::Commit(_)
            | Self::Reveal(_)
            | Self::Prepare(_)
            | Self::Relay(_)
            | Self::UnsignedSession(_) => Err(Code::Internal),
        }
    }
}

/// The checkpoint each read operation resolves before admission.
fn read_source(check: &Check<'_, (), Intent>, node: &Node) -> Result<Select, Code> {
    Ok(match check.operation {
        retention::CHECK => retention::select(node, check.input)?,
        "chain/head"
        | "model/selection"
        | "model/skipped"
        | "safety/findings"
        | "safety/payments"
        | "consent/status"
        | "chain/item-proof"
        | "chain/tx"
        | "chain/search"
        | "chain/pending"
        | "work/mining-status"
        | "work/mining-templates"
        | "node/status"
        | "node/start-info"
        | "node/principal"
        | "work/agent-profiles"
        | "exam/posts"
        | "serve/tab-keys"
        | "wallet/holdings"
        | "wallet/locks"
        | "wallet/recurring-payments"
        | "wallet/storage-price"
        | "wallet/history"
        | "wallet/earnings"
        | "wallet/estimate-fee"
        | "wallet/sponsor-estimate"
        | "wallet/swap-plan"
        | super::upgrades::SHOW
        | super::upgrades::MY_SIGNALS
        | serve_reads::STATUS
        | serve_reads::EARNINGS
        | serve_reads::TABS
        | tabs::CHECK
        | super::compute::BACKENDS
        | "node/peers"
        | "node/transport"
        | "node/logs"
        | "node/relay-status"
        | super::contributor::STATUS
        | super::contributor::HISTORY
        | "work/training-reports"
        | super::contributor::SOURCES
        | super::training_keys::MACHINES
        | "wallet/accounts"
        | "wallet/receive" => Select::Head,
        "exam/post-status"
        | "bounty/show"
        | super::bounty::TOKENIZE
        | filing::REVIEW
        | super::human_tx::REVIEW
        | "wallet/recovery"
        | "wallet/session-keys"
        | super::session::STATUS
        | "work/my-edits"
        | "work/results" => Select::Head,
        "wallet/balance"
        | "wallet/safety"
        | "safety/status"
        | "chain/block"
        | "chain/blocks"
        | "chain/receipts"
        | "chain/trials"
        | "exam/view"
        | "exam/plan"
        | "exam/plan-view"
        | "compute/budget"
        | "work/parent-status"
        | "work/predicted-risk"
        | "work/release-status"
        | "work/mining-exposure"
        | super::upgrades::PROPOSALS
        | super::upgrades::SIGNAL_WINDOW
        | serve_reads::PROVIDERS
        | MODEL_INFO
        | release::VERSIONS => select(check.input.get("source").ok_or(Code::InvalidArgument)?)?,
        "wallet/resolve" => select(check.input.get("source").ok_or(Code::InvalidArgument)?)?,
        "bounty/list" | "bounty/status" => {
            select(check.input.get("source").ok_or(Code::InvalidArgument)?)?
        }
        "exam/inventory" => {
            if !matches!(check.identity, Identity::Scoped { invoking, .. }
                if invoking.client == super::auth::Client::Cli)
            {
                return Err(Code::PermissionDenied);
            }
            Select::Head
        }
        "work/edit-activity" => select(check.input.get("source").ok_or(Code::InvalidArgument)?)?,
        "verify/state" | "verify/transaction" | "verify/receipt" | "verify/ancestry" => Select::At(
            super::branch::at(check.input.get("at").ok_or(Code::InvalidArgument)?)?,
        ),
        _ => return Err(Code::PermissionDenied),
    })
}

/// Checked discovery and tab reads are suspended while finality is stopped.
fn suspended_while_stopped(operation: &str) -> bool {
    if serve_reads::is_read(operation) {
        return true;
    }
    if matches!(
        operation,
        super::training_keys::MACHINES
            | filing::REVIEW
            | "wallet/recovery"
            | "wallet/session-keys"
            | super::session::STATUS
    ) {
        return true;
    }
    matches!(
        operation,
        "wallet/balance"
            | "wallet/history"
            | "wallet/earnings"
            | "wallet/estimate-fee"
            | "wallet/sponsor-estimate"
            | "wallet/swap-plan"
            | "serve/tab-keys"
            | "wallet/holdings"
            | "wallet/locks"
            | "wallet/recurring-payments"
            | "wallet/storage-price"
    ) || (diagnostic::tracks(operation) && !status::is_read(operation))
}

/// Paged reads resume from the cursor's checked point.
fn paged(operation: &str) -> bool {
    matches!(
        operation,
        "bounty/list"
            | "model/skipped"
            | "safety/findings"
            | "safety/payments"
            | "work/agent-profiles"
            | "exam/posts"
            | "serve/tab-keys"
            | "wallet/holdings"
            | "wallet/locks"
            | "wallet/recurring-payments"
            | "wallet/session-keys"
            | "work/my-edits"
            | "work/results"
            | "chain/trials"
            | "work/edit-activity"
            | "chain/blocks"
            | "chain/receipts"
            | "chain/search"
            | "chain/pending"
            | "compute/budget"
            | "exam/inventory"
            | "exam/plan-view"
            | "work/mining-exposure"
            | "wallet/history"
            | "wallet/earnings"
            | "wallet/swap-plan"
            | super::upgrades::PROPOSALS
            | serve_reads::PROVIDERS
            | serve_reads::EARNINGS
            | serve_reads::TABS
            | super::compute::BACKENDS
            | release::VERSIONS
            | "node/peers"
            | "node/logs"
            | "node/relay-status"
            | super::contributor::HISTORY
            | "work/training-reports"
            | super::contributor::SOURCES
            | "wallet/accounts"
    )
}

impl Policy for Node {
    type Intent = Intent;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight, Code> {
        Ok(WorkHeight::new(self.checked_head()?.height))
    }

    fn approval_point(&self) -> Result<At, Code> {
        self.checked_head()
    }

    fn approval_effect(&self, intent: &Intent) -> Result<serde_json::Value, Code> {
        use nacre_ledger::{AuthorityPolicy, UnsignedTx};

        if !matches!(
            intent,
            Intent::UnsignedSession(_) | Intent::Relay(_) | Intent::Bounty(_)
        ) {
            return Ok(serde_json::Value::Null);
        }
        let pin = super::human_tx::op40::head(self)?;
        let policy =
            AuthorityPolicy::from_table(pin.parameters()).map_err(super::fees::quote_error)?;
        let core = match intent {
            Intent::UnsignedSession(core) => core,
            Intent::Relay(plan) => super::human_tx::signed_tx(&plan.bytes, policy)?.core,
            Intent::Bounty(plan) => super::human_tx::signed_tx(&plan.bytes, policy)?.core,
            _ => return Ok(serde_json::Value::Null),
        };
        let tx = UnsignedTx::read(core, policy).map_err(super::fees::quote_error)?;
        let (ledger, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        super::auth::decision::transaction(&tx, core, &ledger)
    }

    fn check_open(&self) -> Result<(), Code> {
        self.6.check_open()
    }

    fn sources_held(&self) -> bool {
        super::contributor::held(&self.2)
    }

    /// Use the same private profile gate for admission and restart.
    fn closed_profiles(&self) -> bool {
        !self.19.profile_open()
    }

    fn effect_preflight(
        &self,
        check: &Check<'_, (), Intent>,
        hosting: Hosting,
        journal: &super::journal::Journal,
    ) -> Result<(), Code> {
        super::training_host::dedicated_filing(self, check, hosting, journal)?;
        enrollment::reconcile_send_hold(self, check, journal)
    }

    fn local_control(&self, check: &Check<'_, (), Intent>) -> Result<Option<Intent>, Code> {
        let scoped = matches!(check.identity, Identity::Scoped { .. });
        if scoped && check.operation == "node/stop" {
            return Ok(Some(Intent::Stop));
        }
        // Deciding a review changes no node data, so it needs no writable node.
        if scoped && super::auth::approvals::confirms(check.operation) {
            return Ok(Some(Intent::Approval));
        }
        // Stopping service only removes activity, so it stays available
        // read-only (spec 13 §2).
        if scoped && check.operation == super::service_host::STOP {
            return Ok(Some(Intent::ServiceStop));
        }
        // The loop's files are not chain data, so a read-only node takes them.
        if let Some(intent) = super::contributor::admit(check, self.13.models())? {
            return Ok(Some(intent));
        }
        if check.operation != super::page_actions::MINING_STOP
            && !(check.operation == super::training_host::prepare::OPERATION
                && check.input.get("recover").and_then(Value::as_bool) == Some(true))
        {
            self.check_writable()?;
        }
        if let Some(intent) = super::page_actions::admit(self, check)? {
            return Ok(Some(intent));
        }
        if scoped {
            // Transport controls carry no work or spend reservation. An
            // undefined relay mode or key returns before any transport effect.
            match check.operation {
                "node/peer-add" => return Ok(Some(Intent::PeerAdd(peers::key(check.input)?))),
                "node/relay-set" => {
                    let (mode, keys) = peers::relay(check.input)?;
                    return Ok(Some(Intent::RelaySet(mode, keys)));
                }
                // A local preparation stores the principal's protected
                // salt and payload and spends nothing (spec 13 §2).
                super::training_host::prepare::OPERATION => {
                    return super::training_host::prepare::admit(self, check).map(Some);
                }
                _ => {}
            }
        }
        if let Some(intent) = super::upgrades::admit_local(self, check)? {
            return Ok(Some(intent));
        }
        if let Some(intent) = super::tab_keys::admit(self, check)? {
            return Ok(Some(intent));
        }
        wallet_reads::admit_local(self, check)
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
        if super::auth::approvals::is_route(check.operation) {
            return Ok(Intent::Approval);
        }
        if check.operation == super::training_keys::MACHINES {
            super::page_actions::check_reader(check)?;
        }
        if check.operation == super::page_actions::MINING_SETUP {
            super::page_actions::check_reader(check)?;
            return Ok(Intent::Page);
        }
        if check.operation == super::item_disputes::VERIFY {
            return super::item_disputes::Request::admit(check);
        }
        if check.operation == crate::agent::jobs::STATUS {
            let job = crate::agent::jobs::operation::target(check)?;
            agents::check_target(self, &job)?;
            return Ok(Intent::Agent(
                crate::agent::jobs::operation::Intent::Status(job),
            ));
        }
        if matches!(
            check.operation,
            "jobs/status" | "jobs/list" | "jobs/page" | "jobs/read"
        ) {
            return jobs::Intent::read(check, &self.0).map(Intent::Job);
        }
        if NodeIntent::is_diagnostic(check.operation) {
            return NodeIntent::read(self, check).map(Intent::Diagnostics);
        }
        if matches!(
            check.operation,
            install::VERIFY | install::CHECK_TRIAL | super::compute::BENCHMARK
        ) || verification::handles(check.operation)
        {
            return ModelPlan::admit(self, check).map(Intent::Model);
        }
        let principal = match check.identity {
            Identity::Scoped { invoking, .. } | Identity::Job { invoking, .. } => {
                invoking.principal
            }
            Identity::Human(_) => return Err(Code::PermissionDenied),
        };
        if matches!(check.operation, export::PREVIEW | export::VERIFY) {
            return export::Plan::admit(self, check).map(Intent::Export);
        }
        if check.operation == release::DIFF {
            return release::DiffIntent::read(self, check, principal).map(Intent::Diff);
        }
        let edit_capacity = check.operation == training_host::edit_capacity::OPERATION;
        let source = if edit_capacity {
            training_host::edit_capacity::admit(self, check)?;
            Select::Head
        } else {
            read_source(check, self)?
        };
        if (edit_capacity || suspended_while_stopped(check.operation)) && self.finality_stopped() {
            return Err(Code::Unverified);
        }
        let continuation = if paged(check.operation) {
            let codec = OperationCodec::new(check.operation)?;
            self.1.continuation(principal, &codec, check.input)?
        } else {
            None
        };
        if check.operation == "exam/inventory" {
            let at = super::branch::at(check.input.get("at").ok_or(Code::InvalidArgument)?)?;
            let pin = self
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?;
            let code = if continuation.is_some() {
                Code::StaleCursor
            } else {
                Code::StaleReference
            };
            if pin.at() != at
                || continuation
                    .is_some_and(|(branch, point)| branch != pin.snapshot() || point != at)
            {
                return Err(code);
            }
        }
        let status_read = status::is_read(check.operation) || check.operation == "node/principal";
        let selection_stopped = check.operation == "model/selection" && self.finality_stopped();
        let pin = match continuation {
            Some((branch, at)) => self.0.read_on(branch, Select::At(at)),
            None if status_read || selection_stopped => self.0.read_status(),
            None => self.0.read(source),
        }
        .map_err(|error| checked_read_code(&error, continuation.is_some()))?;
        if edit_capacity {
            training_host::edit_capacity::check_head(&pin, check.input)?;
        }
        Ok(Intent::Read(ReadIntent {
            branch: pin.snapshot(),
            at: pin.at(),
            principal: principal.to_owned(),
            status: status_read
                .then(|| StatusAnchor::capture(self, &pin))
                .transpose()?,
            continuation: continuation.is_some(),
        }))
    }

    fn read_position(&self, intent: &Intent) -> Option<At> {
        intent.read().ok().map(|read| read.at)
    }

    fn finality_stopped(&self) -> bool {
        self.0.conflict().is_some()
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<(), Code> {
        match intent {
            Intent::Agent(crate::agent::jobs::operation::Intent::Status(job)) => {
                if crate::agent::jobs::operation::target(check)? != *job {
                    return Err(Code::PermissionDenied);
                }
                return agents::check_target(self, job);
            }
            Intent::Job(intent) => return intent.read_live(check, &self.0),
            Intent::ItemDispute(_) | Intent::Approval | Intent::Page => return Ok(()),
            Intent::Diff(intent) => return intent.read_live(self),
            Intent::Export(intent) => return intent.read_live(self),
            Intent::Model(intent) => return intent.read_live(self, check),
            Intent::Diagnostics(intent) => return intent.read_live(self, check),
            _ => {}
        }
        let intent = intent.read()?;
        if check.operation == "exam/inventory" {
            let head = self
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?;
            return if head.snapshot() == intent.branch {
                Ok(())
            } else {
                Err(intent.stale())
            };
        }
        if check.operation == training_host::edit_capacity::OPERATION {
            return training_host::edit_capacity::admit(self, check);
        }
        if intent.status.is_some() {
            return status::read_at(self, intent).map(|_| ());
        }
        if check.operation == "model/selection" && self.finality_stopped() {
            let pin = self
                .0
                .read_status()
                .map_err(|error| intent.execution_error(&error))?;
            return if pin.at() == intent.at && pin.snapshot() == intent.branch {
                Ok(())
            } else {
                Err(Code::StaleReference)
            };
        }
        self.0
            .read_on(intent.branch, Select::At(intent.at))
            .map(|_| ())
            .map_err(|error| intent.execution_error(&error))
    }

    fn session(
        &self,
        check: &Check<'_, (), Intent>,
        mode: SessionMode,
    ) -> Result<Authorized<Intent, Session>, Code> {
        match check.operation {
            super::human_tx::op40::RELAY => super::human_tx::op40::authorize_relay(self, check),
            name if super::human_tx::op41::SUBMITS.contains(&name) => {
                super::human_tx::op41::authorize_submit(self, check, mode)
            }
            _ => bounty::authorize(self, check, mode),
        }
    }

    fn anchor(&self, _check: &Check<'_, (), Intent>, intent: &Intent) -> Result<Option<At>, Code> {
        match intent {
            Intent::Relay(_) => super::human_tx::op40::anchor(self),
            Intent::Bounty(_) | Intent::UnsignedSession(_) => self.checked_head().map(Some),
            _ => Ok(None),
        }
    }

    fn training(
        &self,
        check: &Check<'_, (), Intent>,
    ) -> Result<Authorized<Intent, Training>, Code> {
        self.check_writable()?;
        match check.operation {
            crate::agent::build::OPERATION | crate::agent::jobs::START => {
                agents::authorize(self, check)
            }
            "work/commit" => enrollment::authorize_commit(self, check),
            "work/reveal" => enrollment::authorize_reveal(self, check),
            _ => checks::authorize(self, check)
                .map_err(|code| super::Verification::CheckAdmission.context(code)),
        }
    }

    /// Only the host's tab grants delegate a fixed tab key. Provider service
    /// and requests stay closed while 09 §5 disables private transport; a
    /// fixture with the simulated profile reaches their consent (spec 14 §6.2).
    fn service(
        &self,
        check: &Check<'_, (), Intent>,
    ) -> Result<Authorized<Intent, super::spend::Service>, Code> {
        match check.operation {
            tabs::TOTAL => {
                self.check_writable()?;
                tabs::authorize(self, check)
            }
            super::service_host::START
            | super::service_host::PRICE
            | super::service_host::REQUEST => {
                self.check_writable()?;
                super::service_host::authorize(self, check)
            }
            // A separately approved checker payment (spec 08 §11.2).
            super::service_host::PAID_CHECK => {
                self.check_writable()?;
                super::service_host::authorize_paid(self, check)
            }
            _ => Err(Code::HumanActionRequired),
        }
    }

    fn metered(
        &self,
        check: &Check<'_, (), Intent>,
        intent: &Intent,
        hosting: Hosting,
    ) -> Result<Option<MeteredEffect>, Code> {
        match intent {
            Intent::Agent(crate::agent::jobs::operation::Intent::Start(launch)) => {
                agents::meter(self, launch, hosting)
            }
            Intent::Bounty(plan) => plan.meter(check, hosting),
            Intent::Commit(plan) => enrollment::meter_commit(self, check, plan, hosting),
            Intent::Reveal(plan) => enrollment::meter_reveal(self, check, plan, hosting),
            Intent::Check(plan) => training_host::meter_check(self, plan, hosting),
            _ => Ok(None),
        }
    }

    fn dispatch_usage(&self, _: &str, intent: &Intent, _: &Result<Value, Code>) -> Option<Cost> {
        match intent {
            Intent::Bounty(plan) => Some(plan.liability()),
            Intent::Agent(crate::agent::jobs::operation::Intent::Start(launch)) => {
                agents::dispatch_usage(self, launch)
            }
            _ => None,
        }
    }

    fn failed_start(
        &self,
        intent: &Intent,
        journal: &mut super::journal::Journal,
        started: Option<super::journal::usage::Receipt>,
    ) -> Result<(), Code> {
        match intent {
            Intent::Commit(plan) => enrollment::release_failed_start(self, plan, journal, started),
            _ => Ok(()),
        }
    }

    fn meter_clock(&self) -> Result<u64, Code> {
        training_host::clock()
    }

    fn provisions_local_grant(&self, operation: &str) -> bool {
        if operation == crate::agent::jobs::STOP {
            return true;
        }
        if matches!(
            operation,
            "node/sync"
                | super::item_disputes::RELAY
                | export::EXPORT
                | chat::OPERATION
                | install::PULL
                | install::UPDATE
                | install::publication::RELEASE
                | install::publication::PATCH
                | install::follow::OPERATION
        ) {
            return true;
        }
        matches!(operation, "jobs/import" | "jobs/cancel")
    }

    fn local(&self, check: &Check<'_, (), Intent>) -> Result<Authorized<Intent, ()>, Code> {
        if let Some(allowed) = self.local_owners(check)? {
            return Ok(allowed);
        }
        let (intent, limits, debit) = if check.operation == "jobs/import" {
            let allowed = self.8.authorize(check, &self.0)?;
            (
                Intent::Import(allowed.intent),
                allowed.limits,
                allowed.debit,
            )
        } else {
            let allowed = jobs::Intent::authorize_cancel(check, &self.7, &self.0, |_, _| {
                jobs::local_limits(check)
            })?;
            (Intent::Job(allowed.intent), allowed.limits, allowed.debit)
        };
        Ok(Authorized {
            intent,
            authority: (),
            limits,
            debit,
        })
    }
}

impl Node {
    /// The common local owners: exports, model installs, chat, the follow
    /// job, agent stops and follow cancellation. None of these is a job read.
    fn local_owners(
        &self,
        check: &Check<'_, (), Intent>,
    ) -> Result<Option<Authorized<Intent, ()>>, Code> {
        if check.operation != "jobs/cancel" {
            self.check_writable()?;
        }
        if check.operation == super::item_disputes::RELAY {
            return Ok(Some(Authorized {
                intent: super::item_disputes::Request::admit(check)?,
                authority: (),
                limits: jobs::local_limits(check)?,
                debit: Debit::default(),
            }));
        }
        if check.operation == export::EXPORT {
            return export::Plan::authorize(self, check).map(Some);
        }
        if check.operation == install::follow::OPERATION {
            return install::follow::authorize(self, check).map(Some);
        }
        if check.operation == chat::OPERATION {
            return chat::authorize(self, check).map(Some);
        }
        // Disclosure to the one consented checker (spec 14 §6.6).
        if check.operation == super::service_host::CHECK_EXTERNAL {
            return super::service_host::authorize_external(self, check).map(Some);
        }
        if matches!(
            check.operation,
            install::PULL
                | install::UPDATE
                | install::publication::RELEASE
                | install::publication::PATCH
        ) {
            return ModelPlan::authorize(self, check).map(Some);
        }
        if check.operation == crate::agent::jobs::STOP {
            let job = crate::agent::jobs::operation::target(check)?;
            agents::check_target(self, &job)?;
            return Ok(Some(Authorized {
                intent: Intent::Agent(crate::agent::jobs::operation::Intent::Stop(job)),
                authority: (),
                limits: jobs::local_limits(check)?,
                debit: Default::default(),
            }));
        }
        let (intent, limits, debit) = if check.operation == "node/sync" {
            // A named trusted boundary must be finalized history this node
            // replayed. The job then follows from the checked head (spec 12 §4).
            super::snapshots::trusted_boundary(self, check)?;
            (Intent::Sync, jobs::local_limits(check)?, Debit::default())
        } else if check.operation == "jobs/cancel"
            && let Some(id) = jobs::job_id(check.input)
            && let Identity::Scoped { invoking, .. } = check.identity
            && self.17.owns(invoking.principal, check.net, id)
        {
            (
                Intent::Job(jobs::Intent::follow_cancel(check)?),
                jobs::local_limits(check)?,
                Debit::default(),
            )
        } else {
            return Ok(None);
        };
        Ok(Some(Authorized {
            intent,
            authority: (),
            limits,
            debit,
        }))
    }
}

impl crate::agent::jobs::operation::LaunchIntent for Intent {
    fn launch(&self) -> Option<&crate::agent::jobs::operation::Launch> {
        use crate::agent::jobs::operation::Intent as AgentIntent;
        if let Self::Agent(AgentIntent::Start(launch)) = self {
            Some(launch)
        } else {
            None
        }
    }
}

impl ReadIntent {
    pub(super) fn stale(&self) -> Code {
        if self.continuation {
            Code::StaleCursor
        } else {
            Code::StaleReference
        }
    }

    pub(super) fn execution_error(&self, error: &Failure) -> Code {
        checked_read_code(error, self.continuation)
    }
}

fn checked_read_code(error: &Failure, continuation: bool) -> Code {
    match error {
        Failure::WrongBranch if continuation => Code::StaleCursor,
        _ => read_code(error),
    }
}

impl Node {
    pub(super) fn checked_head(&self) -> Result<At, Code> {
        self.0
            .read(Select::Head)
            .map(|pin| pin.at())
            .map_err(|error| checked_read_code(&error, false))
    }
}

pub(super) fn start_import(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Import(intent) = intent else {
        return Err(Code::Internal);
    };
    node.8.queue(
        intent,
        control.local_job.ok_or(Code::Internal)?,
        &node.0,
        &mut node.7,
    )
}

pub(super) fn start_job(call: Start<'_>, operation: &'static str) -> Result<Value, Code> {
    jobs::start(call, operation, |node, intent| {
        let Intent::Job(intent) = intent else {
            return Err(Code::Internal);
        };
        Ok((
            intent,
            jobs::Store {
                node: &node.0,
                pager: &node.1,
                jobs: &mut node.7,
                follow: Some(&mut node.17),
                trials: Some(&node.11.trials),
                agents: Some(node.13.agents_mut()),
            },
        ))
    })
}

pub(super) fn start_sync(call: Start<'_>) -> Result<Value, Code> {
    let (node, Intent::Sync, control) = call.into_control::<Node>()? else {
        return Err(Code::Internal);
    };
    let permit = control.local_job.ok_or(Code::Internal)?;
    let binding = permit.binding();
    node.17.start(permit.principal(), binding.net, binding.id)
}

pub(super) fn start(call: Start<'_>) -> Result<Value, Code> {
    let (_, intent, _) = call.into_parts::<Node>()?;
    Ok(at_value(intent.read()?.at))
}

pub(super) fn block(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let (kind, id, bytes) = block_object(&pin);
    if id != intent.at.block_id {
        return Err(Code::Unverified);
    }
    let reference = Reference::declared(kind, bytes.len() as u64, id)?;
    let verified = node
        .7
        .publisher_mut()
        .scoped(&intent.principal, &pin, None)
        .retain_checked(reference, &mut bytes.as_slice())?;
    Ok(verified.into_value())
}

/// The checked object of one selected point: its header, or genesis at
/// height zero, with its ID and exact bytes.
fn block_object<D>(pin: &nacre_order::node::ReadPin<'_, D>) -> (&'static str, Hash, Vec<u8>) {
    match pin.header() {
        Some(header) => header_object(header, pin.header_envelope()),
        None => {
            let genesis = pin.genesis();
            ("Genesis", genesis.hash(), genesis.encode_to_vec())
        }
    }
}

/// The header under the version its checked block was accepted in: the
/// historical BlockHeader encoding is version 6 only, so a version 7 or 8
/// header keeps its own ID and bytes.
fn header_object(
    header: &nacre_order::BlockHeader,
    envelope: Option<&nacre_order::HeaderEnvelope>,
) -> (&'static str, Hash, Vec<u8>) {
    match envelope {
        Some(envelope) => ("BlockHeader", envelope.id(), envelope.encode_to_vec()),
        None => ("BlockHeader", header.id(), header.encode_to_vec()),
    }
}

/// A version 8 header keeps its own ID and bytes: the ID the selected
/// point names and BlockHeader 8, which the owner codec frames.
#[cfg(test)]
#[test]
fn founding_block_object_keeps_its_version() {
    use nacre_order::{BlockHeader, BlockVersion, HeaderEnvelope};
    use nacre_rules::{ParameterTable, SafetyMoney};

    let table = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    let header = BlockHeader {
        network: 4,
        fork: 0,
        genesis: [1; 32],
        height: 1,
        parent: [1; 32],
        time_ms: 1,
        work: 1,
        producer: [2; 32],
        rules: [3; 32],
        parameters: table.hash(),
        pool: [4; 32],
        guards: [5; 32],
        model: [6; 32],
        state: [7; 32],
        tx_count: 0,
        tx_root: nacre_codec::merkle_empty(),
        witness_root: nacre_codec::merkle_empty(),
        receipt_root: nacre_codec::merkle_empty(),
        item_count: 0,
        item_root: nacre_codec::merkle_empty(),
        gain: 0,
        last_target: 1,
        improvements: 0,
        body_id: [8; 32],
        package_bytes: 9,
        part_root: [9; 32],
        bond: 0,
        score_auth: None,
        nonce: 0,
    };
    let envelope = HeaderEnvelope::new(BlockVersion::Founding, header.clone());
    let (kind, id, bytes) = header_object(&header, Some(&envelope));
    assert_eq!(kind, "BlockHeader");
    assert_eq!(id, header.founding_id());
    assert_eq!(bytes, header.founding_bytes());
    assert_eq!(bytes[..2], [8, 0]);
    assert_eq!(super::owners::decode_header(&bytes), Ok(envelope));
    // A version 6 header keeps the historical encoding.
    let prepared = HeaderEnvelope::new(BlockVersion::Prepared, header.clone());
    let (_, id, bytes) = header_object(&header, Some(&prepared));
    assert_eq!((id, bytes), (header.id(), header.encode_to_vec()));
}

#[cfg(all(test, unix))]
mod tests {
    use std::{collections::BTreeMap, fs, path::Path};

    use serde_json::json;

    use super::*;
    use crate::local::{
        admit::{Attempt, Caller, Effect},
        auth::{Auth, Client, Invoker, Peer},
        daemon::tests::descriptor_budget_fixture,
        journal::{AttemptId, EffectId},
    };

    #[tokio::test]
    async fn scoped_activity_selects_history_and_admits_mcp() {
        let (_tree, admission, _) = descriptor_budget_fixture().await;
        admission
            .update(|_, node| {
                let at = node.checked_head().unwrap();
                for (client, source, expected) in [
                    (Client::Cli, json!({"height":"0"}), Select::Height(0)),
                    (Client::Mcp, json!({"head":true}), Select::Head),
                ] {
                    let identity = Identity::Scoped {
                        invoking: Invoker {
                            principal: "reader",
                            client,
                        },
                        handle: super::super::auth::GrantId::from_wire("test"),
                    };
                    let input = OperationCodec::new("work/edit-activity")
                        .unwrap()
                        .decode_request(json!({"source":source,"after":"0"}).to_string().as_bytes())
                        .unwrap();
                    let check = Check {
                        identity: &identity,
                        browser: false,
                        operation: "work/edit-activity",
                        action_tag: None,
                        training_tag: None,
                        net: nacre_crypto::Net::new(at.network, at.fork).unwrap(),
                        input: &input,
                        attempt: Attempt::Read,
                        budget: None,
                        pinned: None,
                    };
                    assert_eq!(read_source(&check, node), Ok(expected));
                }
            })
            .unwrap();
    }

    #[tokio::test]
    async fn tagged_preparation_reaches_the_training_grant_check() {
        let (_tree, admission, _) = descriptor_budget_fixture().await;
        admission
            .update(|_, node| {
                let at = node.checked_head().unwrap();
                let identity = Identity::Scoped {
                    invoking: Invoker {
                        principal: "reader",
                        client: Client::Cli,
                    },
                    handle: super::super::auth::GrantId::from_wire("test"),
                };
                let input = OperationCodec::new("work/commit-prepare")
                    .unwrap()
                    .decode_request(
                        json!({
                            "payload": {"type":"EditPayload", "id":"11".repeat(32), "bytes":"1"},
                            "bounty": "22".repeat(32),
                        })
                        .to_string()
                        .as_bytes(),
                    )
                    .unwrap();
                let check = Check {
                    identity: &identity,
                    browser: false,
                    operation: "work/commit-prepare",
                    action_tag: None,
                    training_tag: None,
                    net: nacre_crypto::Net::new(at.network, at.fork).unwrap(),
                    input: &input,
                    attempt: Attempt::Read,
                    budget: None,
                    pinned: None,
                };
                assert!(matches!(
                    node.local_control(&check),
                    Err(Code::HumanActionRequired)
                ));
            })
            .unwrap();
    }

    fn files(path: &Path) -> BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
        let mut contents = BTreeMap::new();
        for entry in path.read_dir().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                contents.insert(path.clone(), None);
                contents.extend(files(&path));
            } else {
                contents.insert(path.clone(), Some(fs::read(path).unwrap()));
            }
        }
        contents
    }

    #[tokio::test]
    async fn job_registry_uses_daemon_policy() {
        let (tree, admission, _) = descriptor_budget_fixture().await;
        let invoking = Invoker {
            principal: "steady",
            client: Client::Cli,
        };
        let scope = [
            "jobs/cancel",
            "jobs/import",
            "jobs/list",
            "jobs/page",
            "jobs/read",
            "jobs/status",
        ];
        let (at, root, genesis, genesis_id) = admission
            .update(|_, node| {
                let pin = node.0.read(Select::Height(0)).unwrap();
                let genesis = pin.genesis();
                (
                    node.checked_head().unwrap(),
                    node.2.clone(),
                    genesis.encode_to_vec(),
                    genesis.hash(),
                )
            })
            .unwrap();
        let grant = json!({"principal": invoking.principal, "client": "cli",
            "network": at.network, "fork": at.fork, "operations": scope});
        let policy = json!({"version": 1, "grants": [grant.clone()]});
        admission
            .replace_grant_policy(policy.to_string().as_bytes())
            .unwrap();

        let bootstrap = Auth::read_bootstrap(&root).unwrap();
        let mut attach = grant;
        attach["seconds"] = json!(60);
        let reply = admission
            .update(|auth, _| {
                auth.dispatch(
                    "/v1/auth/attach",
                    attach.to_string().as_bytes(),
                    Peer::test_launcher(invoking),
                    Some(&bootstrap),
                )
            })
            .unwrap()
            .unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        let secret = reply["data"]["handle"].as_str().unwrap();
        let dispatch = |who, operation, input: serde_json::Value, attempt| {
            admission.dispatch(
                Caller::Bearer {
                    invoking: who,
                    secret,
                },
                operation,
                input.to_string().as_bytes(),
                attempt,
            )
        };
        let id = "11".repeat(32);
        let request = json!({"job_id":id});
        let list = dispatch(invoking, "jobs/list", json!({}), Attempt::Read).unwrap();
        assert_eq!(list.get("items").unwrap().as_array().unwrap().len(), 0);
        assert_eq!(list.get("next_cursor"), Some(&Value::Null));
        for operation in ["jobs/status", "jobs/page"] {
            assert_eq!(
                dispatch(invoking, operation, request.clone(), Attempt::Read),
                Err(Code::NotFound)
            );
        }
        assert_eq!(
            dispatch(
                invoking,
                "jobs/read",
                json!({"id": id, "offset": "0", "length": 1}),
                Attempt::Read
            ),
            Err(Code::NotFound)
        );
        let other = Invoker {
            principal: "other",
            ..invoking
        };
        assert_eq!(
            dispatch(other, "jobs/list", json!({}), Attempt::Read),
            Err(Code::PermissionDenied)
        );

        let data = tree.0.join("data");
        let source = tree.0.join("import-source");
        fs::write(&source, &genesis).unwrap();
        let snapshot = || {
            (
                files(&data.join("journal")),
                files(&data.join("local-objects")),
                fs::read(&source).unwrap(),
            )
        };
        let before = snapshot();
        let attempt = Attempt::Work {
            id: AttemptId([2; 32]),
            effect: EffectId([3; 32]),
            kind: Effect::Local,
        };
        assert_eq!(
            dispatch(invoking, "jobs/cancel", request, attempt),
            Err(Code::NotFound)
        );
        let mut import = json!({"path": source, "type": "Genesis", "bytes": genesis.len().to_string(),
            "digest": blake3::Hash::from_bytes(genesis_id).to_hex().to_string()});
        assert_eq!(
            dispatch(invoking, "jobs/import", import.clone(), attempt),
            Err(Code::PermissionDenied)
        );
        import["bytes"] = json!(u64::MAX.to_string());
        assert_eq!(
            dispatch(invoking, "jobs/import", import.clone(), attempt),
            Err(Code::TooLarge)
        );
        import["type"] = json!("Artifact");
        assert_eq!(
            dispatch(invoking, "jobs/import", import, attempt),
            Err(Code::InvalidArgument)
        );
        assert_eq!(snapshot(), before);
    }
}
