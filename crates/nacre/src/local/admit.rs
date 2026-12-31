//! Shared admission and effect commit for daemon owners and reviewed local work.

use std::sync::{Mutex, MutexGuard};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::node::At;

use super::journal::{AttemptId, EffectId, GrantId};

use super::{
    agent_reads::AgentReads,
    agent_standing,
    auth::{Auth, Client, GrantId as HandleId, Invoker, approvals, decision},
    branch,
    codec::{OperationCodec, Value},
    diagnostic,
    journal::{self, Budget, Debit, Journal, Reservation},
    manifest::{Operation, Output, Role, schema::Code},
    spend::{self, Authority, Limits, RequestedBudget, Service, Session, Training},
    units::WorkHeight,
};

type Result<T> = std::result::Result<T, Code>;

pub(crate) mod budget;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Effect {
    Local = 0,
    Work = 1,
    ExternalRequest = 2,
    Signature = 3,
    Filing = 4,
    Payment = 5,
    Unknown = 6,
}

impl Effect {
    fn review_label(self) -> &'static str {
        match self {
            Self::Local => "local change",
            Self::Work => "work",
            Self::ExternalRequest => "external request",
            Self::Signature => "signature",
            Self::Filing => "filing",
            Self::Payment => "payment",
            Self::Unknown => "unknown",
        }
    }
}

/// The effect of an attempt as a review names it.
fn effect_label(attempt: Attempt, role: Role) -> &'static str {
    match (attempt, role) {
        (Attempt::Read, _) => "protected read",
        (
            Attempt::Work {
                kind: Effect::Work, ..
            },
            Role::S,
        ) => "sign or queue a session transaction",
        (
            Attempt::Work {
                kind: Effect::Work, ..
            },
            Role::P,
        ) => "use delegated service authority",
        (Attempt::Work { kind, .. }, _) => kind.review_label(),
    }
}

/// The initial operation and its first effect share one Work descriptor.
/// Every separately authorized effect or retry has a fresh AttemptId.
/// Packet retransmission stays with the transport that started that attempt.
#[derive(Clone, Copy)]
pub(crate) enum Attempt {
    Read,
    Work {
        id: AttemptId,
        effect: EffectId,
        kind: Effect,
    },
}

/// Persisted job identity, domain and original accounting grant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct JobBinding {
    pub id: Hash,
    pub net: Net,
    pub grant: Option<GrantId>,
    pub hosting: Hosting,
}

pub(crate) enum Caller<'a, 'secret, H> {
    Bearer {
        invoking: Invoker<'a>,
        secret: &'secret str,
    },
    Unattended {
        invoking: Invoker<'a>,
        secret: &'secret str,
    },
    Decided {
        invoking: Invoker<'a>,
        secret: &'secret str,
        decision: &'secret str,
    },
    /// A browser request. The cookie and its CSRF value resolve together.
    Session {
        invoking: Invoker<'a>,
        cookie: &'secret str,
        csrf: &'secret str,
    },
    /// State restored by a trusted job owner. Spending jobs carry their
    /// original accounting ID even after an explicit handle reattachment.
    Job {
        invoking: Invoker<'a>,
        handle: &'secret HandleId,
        binding: JobBinding,
    },
    /// A trusted local CLI review object supplied by the policy owner.
    Human(&'a H),
}

pub(crate) enum Identity<'a, H> {
    Scoped {
        invoking: Invoker<'a>,
        handle: HandleId,
    },
    Job {
        invoking: Invoker<'a>,
        handle: HandleId,
        binding: JobBinding,
    },
    Human(&'a H),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Hosting {
    Standalone,
    Hosted,
}

#[derive(Clone, Copy)]
pub(crate) enum SessionMode {
    Preview,
    Admit,
}

pub(crate) struct Check<'a, H, I> {
    pub browser: bool,
    pub identity: &'a Identity<'a, H>,
    pub operation: &'static str,
    pub action_tag: Option<u8>,
    pub training_tag: Option<u8>,
    pub net: Net,
    pub input: &'a Value,
    pub attempt: Attempt,
    pub budget: Option<RequestedBudget>,
    /// Existing intent on a live recheck. Check current authority against
    /// these resolved terms without resolving a mutable selector again.
    pub pinned: Option<&'a I>,
}

impl<'a, H, I> Check<'a, H, I> {
    pub(crate) fn with_pin<J>(&self, pinned: Option<&'a J>) -> Check<'a, H, J> {
        Check {
            identity: self.identity,
            browser: self.browser,
            operation: self.operation,
            action_tag: self.action_tag,
            training_tag: self.training_tag,
            net: self.net,
            input: self.input,
            attempt: self.attempt,
            budget: self.budget,
            pinned,
        }
    }
}

pub(crate) struct Authorized<I, A> {
    /// Immutable owner execution plan. Equality must include the resolved
    /// branch, references, recipients, bounds and other consented terms.
    pub intent: I,
    pub authority: A,
    pub limits: Limits,
    pub debit: Debit,
}

impl<I, A> Authorized<I, A> {
    pub(crate) fn map_intent<J>(self, map: impl FnOnce(I) -> J) -> Authorized<J, A> {
        Authorized {
            intent: map(self.intent),
            authority: self.authority,
            limits: self.limits,
            debit: self.debit,
        }
    }
}

/// Trusted, read-only policy checks. Implementations resolve checked owner
/// state and verify the exact effect in Check. Keep live state changes in the
/// same serialization boundary as effect commit.
pub(crate) trait Policy {
    type Intent: Eq;
    type HumanReview;

    /// Synchronize fixture admission with a history publisher in another process.
    #[cfg(test)]
    fn lock_fixture_history(&self) -> Result<Option<std::fs::File>> {
        Ok(None)
    }

    fn height(&self) -> Result<WorkHeight>;

    fn approval_point(&self) -> Result<At> {
        Err(Code::Unavailable)
    }

    fn approval_effect(&self, _intent: &Self::Intent) -> Result<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }

    fn check_open(&self) -> Result<()> {
        Ok(())
    }

    /// Whether another program holds the list of data sources right now.
    fn sources_held(&self) -> bool {
        false
    }

    /// Closed profiles refuse VM actions, disabled private service and
    /// their batches before any authority or effect. Only an admission test
    /// fixture that simulates a later enabled profile turns them off.
    fn closed_profiles(&self) -> bool {
        true
    }

    /// An authenticated local control with no work or spend reservation.
    fn local_control(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
    ) -> Result<Option<Self::Intent>> {
        Ok(None)
    }

    /// Identify a permanently retired accounting grant, including rights that
    /// have been revoked, passed their final deadline, or had their budget
    /// closed. An exhausted per-request ceiling can still have pending permits.
    fn grant_ended(&self, _grant: GrantId, _used: &Budget) -> bool {
        false
    }

    /// Class L owners can provision accounting for an approved local attempt.
    fn provisions_local_grant(&self, _operation: &str) -> bool {
        false
    }

    /// Resolve authenticated hosted attachments on a standalone daemon.
    fn hosting(&self, _identity: &Identity<'_, Self::HumanReview>) -> Result<Hosting> {
        Ok(Hosting::Standalone)
    }

    fn effect_preflight(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _hosting: Hosting,
        _journal: &Journal,
    ) -> Result<()> {
        Ok(())
    }

    /// Confirm read scope, including the owner and branch of any references.
    fn read(&self, _check: &Check<'_, Self::HumanReview, Self::Intent>) -> Result<Self::Intent> {
        Err(Code::PermissionDenied)
    }

    /// Recheck live owner conditions using the original read plan. Its
    /// resolved selectors and immutable references stay fixed.
    fn read_live(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _intent: &Self::Intent,
    ) -> Result<()> {
        Err(Code::PermissionDenied)
    }

    fn read_position(&self, _intent: &Self::Intent) -> Option<At> {
        None
    }

    fn finality_stopped(&self) -> bool {
        false
    }

    /// Report the current checked parent for a branch-sensitive effect.
    /// The owner can derive the parent context from the immutable intent.
    /// An effect carrying an explicit At requires a parent from this hook.
    fn anchor(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _intent: &Self::Intent,
    ) -> Result<Option<At>> {
        Ok(None)
    }

    fn local(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
    ) -> Result<Authorized<Self::Intent, ()>> {
        Err(Code::PermissionDenied)
    }

    /// Check the live 08 session, its asserted key ID (including zero), every
    /// nested action, recipient, per-asset ring and any separate sponsor.
    fn session(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _mode: SessionMode,
    ) -> Result<Authorized<Self::Intent, Session>> {
        Err(Code::HumanActionRequired)
    }

    /// Check the direct 06 authority, including 48/49 in their trial context.
    fn training(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
    ) -> Result<Authorized<Self::Intent, Training>> {
        Err(Code::HumanActionRequired)
    }

    /// Check exact 14 provider or tab authority and consent for this liability.
    fn service(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
    ) -> Result<Authorized<Self::Intent, Service>> {
        Err(Code::HumanActionRequired)
    }

    /// Check a local review for the named H or explicitly human-authorized S
    /// effect. This hook receives the review through Identity::Human.
    fn human(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
    ) -> Result<Authorized<Self::Intent, Hash>> {
        Err(Code::HumanActionRequired)
    }

    /// Confirm hosted consent for the exact resolved intent and effect, and
    /// return the host's cumulative ceilings.
    fn hosted(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _intent: &Self::Intent,
        _debit: &Debit,
    ) -> Result<Budget> {
        Err(Code::PermissionDenied)
    }

    fn metered(
        &self,
        _check: &Check<'_, Self::HumanReview, Self::Intent>,
        _intent: &Self::Intent,
        _hosting: Hosting,
    ) -> Result<Option<budget::MeteredEffect>> {
        Ok(None)
    }

    /// Trusted monotone sample in the meter's durable clock domain. The
    /// default leaves metered effects paused without a clock source.
    fn meter_clock(&self) -> Result<u64> {
        Err(Code::Unavailable)
    }

    /// Return a final measurement for a synchronous registered effect.
    /// An owner without a final observation leaves the reservation charged.
    fn dispatch_usage(
        &self,
        _operation: &str,
        _intent: &Self::Intent,
        _outcome: &Result<Value>,
    ) -> Option<budget::Cost> {
        None
    }

    fn opening_resolved(&self, _job: JobBinding, _opening: EffectId) -> Result<()> {
        Err(Code::PermissionDenied)
    }

    /// A metered start failed: its live recheck refused and the attempt was
    /// abandoned (`started` is `None`), or the started effect returned an
    /// error. The owner may settle an effect that certainly did not happen
    /// and release an opening hold only it needed. The default
    /// leaves both charged.
    fn failed_start(
        &self,
        _intent: &Self::Intent,
        _journal: &mut Journal,
        _started: Option<budget::Receipt>,
    ) -> Result<()> {
        Ok(())
    }
}

struct State<P> {
    auth: Auth,
    journal: Journal,
    policy: P,
}

impl<P: Policy> State<P> {
    fn compact_if_due(&mut self) -> Result<()> {
        if self.journal.compaction_due() {
            self.compact()?;
        }
        Ok(())
    }

    fn compact(&mut self) -> Result<()> {
        self.journal
            .compact_ended(|grant, used| self.policy.grant_ended(grant, used))
            .map_err(spend::journal_error)
    }
}

/// One daemon-owned boundary for auth changes, durable reservations and effect
/// starts. Auth controls and live policy transitions use the same lock.
pub(crate) struct Admission<P: Policy> {
    state: Mutex<State<P>>,
    hosting: Hosting,
    /// The read allowlist for scoped agent requests, fixed at start.
    reads: AgentReads,
    /// The person's standing consent for named agent principals and rows.
    standing: agent_standing::Source,
}

struct Request<'a, H> {
    identity: Identity<'a, H>,
    scoped_client: Option<Client>,
    /// The dashboard's own authenticated browser session.
    browser: bool,
    approval: Option<(decision::Binding, u64)>,
    operation: &'static Operation,
    net: Net,
    input: Value,
    attempt: Attempt,
    budget: Option<RequestedBudget>,
}

struct DiagnosticScope {
    handle: HandleId,
    operation: &'static str,
    payout: Option<Hash>,
}

impl<H> Request<'_, H> {
    /// A scoped bearer request without a decision. Its approval refusal
    /// leaves a review that waits for the dashboard.
    fn awaits_review(&self) -> bool {
        matches!(self.identity, Identity::Scoped { .. })
            && self.scoped_client.is_some()
            && self.approval.is_none()
            && !self.browser
    }

    fn diagnostic_scope(&self) -> Option<DiagnosticScope> {
        let operation = self.operation.name;
        if !matches!(self.attempt, Attempt::Read) || !diagnostic::tracks(operation) {
            return None;
        }
        let Identity::Scoped { handle, .. } = &self.identity else {
            return None;
        };
        let payout = self
            .input
            .get("payout")
            .and_then(Value::as_str)
            .and_then(|id| blake3::Hash::from_hex(id).ok())
            .map(|id| *id.as_bytes());
        Some(DiagnosticScope {
            handle: handle.clone(),
            operation,
            payout,
        })
    }
}

impl<P: Policy> State<P> {
    fn read_error(&self, scope: Option<&DiagnosticScope>, code: Code) -> diagnostic::Error {
        if matches!(code, Code::MissingData | Code::Unverified)
            && let Some(scope) = scope
        {
            return diagnostic::Error::diagnosed(
                code,
                self.policy.finality_stopped(),
                self.auth
                    .checked_status(&scope.handle, scope.operation, scope.payout),
            );
        }
        code.into()
    }
}

struct Charged {
    grant: GrantId,
    authority: Authority,
    id: AttemptId,
    reservation: Reservation,
    caps: Budget,
    provision: bool,
    /// The same reservation against the host consent's own counter.
    hub: Option<HubCharge>,
}

struct HubCharge {
    grant: GrantId,
    caps: Budget,
}

/// The original class L reservation and handle for a queued local effect.
pub(super) struct LocalJobPermit {
    principal: String,
    client: Client,
    handle: HandleId,
    operation: &'static str,
    binding: JobBinding,
    attempt: AttemptId,
    reservation: Reservation,
    caps: Budget,
}

impl LocalJobPermit {
    pub(super) fn binding(&self) -> JobBinding {
        self.binding
    }

    pub(super) fn principal(&self) -> &str {
        &self.principal
    }

    pub(super) fn requests(&self) -> u32 {
        self.caps.requests
    }
}

struct Checked<I> {
    intent: Option<I>,
    anchor: Option<At>,
    hosting: Hosting,
    expires_ms: Option<u64>,
    charge: Option<Charged>,
    metered: Option<super::journal::usage::AdmissionCheck>,
    grant_expiry: Option<u64>,
}

#[must_use]
pub(crate) struct EffectPermit<'a, P: Policy> {
    admission: &'a Admission<P>,
    request: Request<'a, P::HumanReview>,
    intent: P::Intent,
    anchor: Option<At>,
    hosting: Hosting,
    charged: Option<Charged>,
    metered: bool,
}

impl<P: Policy> Admission<P> {
    pub(crate) fn new(auth: Auth, journal: Journal, policy: P, hosting: Hosting) -> Self {
        Self {
            state: Mutex::new(State {
                auth,
                journal,
                policy,
            }),
            hosting,
            reads: AgentReads::default(),
            standing: agent_standing::Source::default(),
        }
    }

    /// The operator's read allowlist from the start's `agent-reads.json`.
    /// Nothing after the start changes it.
    pub(super) fn agent_reads(&self) -> AgentReads {
        self.reads
    }

    pub(super) fn with_reads(mut self, reads: AgentReads) -> Self {
        self.reads = reads;
        self
    }

    fn standing_covers<H>(&self, identity: &Identity<'_, H>, row: &Operation) -> bool {
        let (Identity::Scoped { invoking, .. } | Identity::Job { invoking, .. }) = identity else {
            return false;
        };
        super::auth::unix_ms().is_ok_and(|now| {
            self.standing
                .current()
                .covers(invoking.principal, invoking.client, row, now)
        })
    }

    /// Where the standing agent consent is read for each request that would
    /// otherwise wait for a one-use decision.
    pub(super) fn with_standing(mut self, standing: agent_standing::Source) -> Self {
        self.standing = standing;
        self
    }

    fn lock(&self) -> Result<MutexGuard<'_, State<P>>> {
        self.state.lock().map_err(|_| Code::Internal)
    }

    /// Start a phase of an already counted local effect under its original
    /// handle and reservation. Both staging and publication use this check.
    pub(super) fn execute_local_job<T>(
        &self,
        permit: &LocalJobPermit,
        start: impl FnOnce(&mut P) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.lock()?;
        state.policy.check_open()?;
        if state.auth.active_net() != permit.binding.net {
            return Err(Code::WrongBranch);
        }
        let expires = state.auth.authorize_job(
            &permit.handle,
            Invoker {
                principal: &permit.principal,
                client: permit.client,
            },
            permit.operation,
        )?;
        // A hosted local job rechecks the host's live consent at each phase.
        if permit.binding.hosting == Hosting::Hosted {
            state
                .auth
                .hub(&permit.handle)?
                .ok_or(Code::PermissionDenied)?
                .permit_network(permit.operation)?;
        }
        let grant = permit.binding.grant.ok_or(Code::Internal)?;
        if state.policy.grant_ended(
            grant,
            state.journal.usage(grant).map_err(spend::journal_error)?,
        ) {
            return Err(Code::PermissionDenied);
        }
        state
            .journal
            .check_reserved(grant, permit.attempt, &permit.reservation, &permit.caps)
            .map_err(spend::journal_error)?;
        state.auth.check_deadline(Some(expires))?;
        start(&mut state.policy)
    }

    /// Trusted daemon entry for auth controls, branch and consent transitions.
    pub(crate) fn update<T>(&self, update: impl FnOnce(&mut Auth, &mut P) -> T) -> Result<T> {
        let State { auth, policy, .. } = &mut *self.lock()?;
        Ok(update(auth, policy))
    }

    /// [`Self::update`] for a step that can publish a checked head. A head
    /// in another domain provisions that domain's grants in this journal
    /// before the lock is released, so no request sees them missing.
    pub(crate) fn update_publishing<T>(
        &self,
        update: impl FnOnce(&mut Auth, &mut Journal, &mut P) -> T,
    ) -> Result<T> {
        let State {
            auth,
            journal,
            policy,
        } = &mut *self.lock()?;
        Ok(update(auth, journal, policy))
    }

    /// The owner with its journal, for fixtures that charge or inspect it.
    #[cfg(test)]
    pub(crate) fn update_journal<T>(
        &self,
        update: impl FnOnce(&mut P, &mut Journal) -> T,
    ) -> Result<T> {
        let State {
            policy, journal, ..
        } = &mut *self.lock()?;
        Ok(update(policy, journal))
    }

    pub(super) fn auth_control<T>(&self, update: impl FnOnce(&mut Auth) -> T) -> Result<T> {
        let mut state = self.lock()?;
        state.policy.check_open()?;
        Ok(update(&mut state.auth))
    }

    /// Publish host approval from the trusted daemon under the effect commit lock.
    /// Use this entry point for a withdrawal that must order against effect start.
    /// Independent file edits are seen by the next policy read. An operation
    /// that already read the old file can finish its current check and start.
    pub(crate) fn replace_grant_policy(&self, bytes: &[u8]) -> Result<()> {
        self.lock()?.auth.replace_grant_policy(bytes)
    }

    pub(crate) fn register_grant(&self, grant: GrantId) -> Result<()> {
        let mut state = self.lock()?;
        state.compact_if_due()?;
        state
            .journal
            .register_grant(grant)
            .map_err(spend::journal_error)
    }

    /// Provision a metered grant with reviewed original ceilings. Repeating
    /// provisioning for the same grant preserves usage and its original terms.
    pub(crate) fn register_metered_grant(
        &self,
        grant: GrantId,
        owner: budget::Owner,
        original: budget::Ceiling,
    ) -> Result<()> {
        let mut state = self.lock()?;
        state.compact_if_due()?;
        state.journal.provision_metered(grant, owner, original)?;
        Ok(())
    }

    /// Accept a final measurement from the owner that started the effect.
    /// Unknown outcomes keep the entire upper bound charged.
    pub(crate) fn settle_usage(
        &self,
        receipt: budget::Receipt,
        measured: budget::Cost,
    ) -> Result<()> {
        self.lock()?
            .journal
            .metered_mut()?
            .settle(receipt, measured)?;
        Ok(())
    }

    /// Release a hold once the trusted owner has verified final resolution.
    /// A timeout, pause or reversible branch change leaves the hold pending.
    pub(crate) fn resolve_opening(&self, job: JobBinding, opening: EffectId) -> Result<()> {
        let grant = job.grant.ok_or(Code::PermissionDenied)?;
        let mut state = self.lock()?;
        state.policy.opening_resolved(job, opening)?;
        state
            .journal
            .metered_mut()?
            .resolve(grant, job.id, opening)?;
        Ok(())
    }

    pub(crate) fn protected_opening(
        &self,
        job: JobBinding,
        opening: EffectId,
    ) -> Result<Option<(u64, budget::Cost)>> {
        let grant = job.grant.ok_or(Code::PermissionDenied)?;
        let state = self.lock()?;
        Ok(state
            .journal
            .metered()?
            .opening(grant, job.id, opening)?
            .map(|(through, cost)| (through, cost.clone())))
    }

    /// Recover a measurement receipt once the owner has matched a final
    /// observation to the exact started effect and original job.
    pub(crate) fn recover_usage_receipt(
        &self,
        job: JobBinding,
        attempt: AttemptId,
        effect: EffectId,
    ) -> Result<budget::Receipt> {
        let grant = job.grant.ok_or(Code::PermissionDenied)?;
        Ok(self
            .lock()?
            .journal
            .metered()?
            .receipt(grant, job.id, attempt, effect)?)
    }

    /// Retire an accounting grant permanently on final expiry, revocation or
    /// budget closure. A handle may expire or be replaced while its accounting
    /// grant still authorizes a different handle, so those lifetimes are distinct.
    pub(crate) fn close_grant(&self, grant: GrantId) -> Result<()> {
        let mut state = self.lock()?;
        state.compact_if_due()?;
        state
            .journal
            .close_grant(grant)
            .map_err(spend::journal_error)
    }

    pub(crate) fn compact(&self) -> Result<()> {
        self.lock()?.compact()
    }

    /// Start a registered operation through the same admission path as later effects.
    pub(crate) fn dispatch(
        &self,
        caller: Caller<'_, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> Result<Value>
    where
        P: 'static,
        P::Intent: 'static,
    {
        self.dispatch_diagnosed(caller, operation, raw, attempt)
            .map_err(|error| error.code)
    }

    pub(super) fn dispatch_diagnosed(
        &self,
        caller: Caller<'_, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> std::result::Result<Value, diagnostic::Error>
    where
        P: 'static,
        P::Intent: 'static,
    {
        super::registry::dispatch::operation(self, caller, operation, raw, attempt)
    }

    /// Validate the exact manifest request, check live authority and commit a
    /// reservation before handing off any counted work.
    pub(crate) fn admit<'a>(
        &'a self,
        caller: Caller<'a, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> Result<EffectPermit<'a, P>> {
        self.admit_diagnosed(caller, operation, raw, attempt)
            .map_err(|error| error.code)
    }

    pub(super) fn admit_diagnosed<'a>(
        &'a self,
        caller: Caller<'a, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> std::result::Result<EffectPermit<'a, P>, diagnostic::Error> {
        let codec = OperationCodec::new(operation)?;
        let input = codec.decode_request(raw)?;
        let budget = RequestedBudget::from_input(&input)?;
        let mut state = self.lock()?;
        #[cfg(test)]
        let _history = state.policy.lock_fixture_history()?;
        let (scoped_client, reference) = match &caller {
            Caller::Bearer { invoking, .. } | Caller::Unattended { invoking, .. } => {
                (Some(invoking.client), None)
            }
            Caller::Decided {
                invoking, decision, ..
            } => (Some(invoking.client), Some(*decision)),
            _ => (None, None),
        };
        let browser = matches!(caller, Caller::Session { .. });
        let unattended = matches!(caller, Caller::Unattended { .. });
        let identity = Self::identify(&state.auth, caller)?;
        let net = match identity {
            Identity::Job { binding, .. } => binding.net,
            _ => state.auth.active_net(),
        };
        let mut request = Request {
            identity,
            scoped_client,
            browser,
            approval: None,
            operation: codec.operation(),
            net,
            input,
            attempt,
            budget,
        };
        if let Some(reference) = reference {
            request.attempt = state.auth.reviewed_attempt(reference, request.attempt)?;
            let binding = self.review(&state, &request, &codec)?.binding()?;
            let deadline = state.auth.take_decision(reference, binding)?;
            state.auth.check_deadline(Some(deadline))?;
            request.approval = Some((binding, deadline));
        }
        let checked = match self.check(&state, &request, None, SessionMode::Admit) {
            Ok(checked) => checked,
            Err(Code::HumanActionRequired) if !unattended && request.awaits_review() => {
                return Err(self.await_review(&mut state, &request, &codec).into());
            }
            Err(code) => return Err(state.read_error(request.diagnostic_scope().as_ref(), code)),
        };
        let intent = checked.intent.ok_or(Code::Internal)?;
        let metered = checked.metered.is_some();
        let charged = if let Some(charge) = checked.charge {
            state.compact_if_due()?;
            let State { auth, journal, .. } = &mut *state;
            if charge.provision {
                auth.check_deadline(checked.expires_ms)?;
                journal
                    .register_grant(charge.grant)
                    .map_err(spend::journal_error)?;
            }
            let deadline = || auth.check_deadline(checked.expires_ms);
            let reserved = if let Some(metered) = checked.metered {
                // Metered effects are standalone. A hosted attempt needs a
                // single record for both grants.
                if charge.hub.is_some() {
                    return Err(Code::PermissionDenied.into());
                }
                journal
                    .metered_mut()
                    .map_err(spend::journal_error)?
                    .reserve_checked(charge.grant, charge.id, metered, deadline)?
            } else {
                let host = charge.hub.as_ref().map(|hub| (hub.grant, &hub.caps));
                if let Some((id, _)) = host {
                    journal.register_grant(id).map_err(spend::journal_error)?;
                }
                journal.reserve_checked(
                    charge.grant,
                    charge.id,
                    charge.reservation.clone(),
                    &charge.caps,
                    host,
                    deadline,
                )?
            };
            if reserved == journal::Reserve::AlreadyRecorded {
                return Err(Code::PermissionDenied.into());
            }
            Some(charge)
        } else {
            state.auth.check_deadline(checked.expires_ms)?;
            None
        };
        Ok(EffectPermit {
            admission: self,
            request,
            intent,
            anchor: checked.anchor,
            hosting: checked.hosting,
            charged,
            metered,
        })
    }

    /// Preflight the browser review without constructing a new signature or
    /// reserving anything. Admission validates signed terms after consent.
    pub(super) fn preview_browser(
        &self,
        caller: Caller<'_, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> std::result::Result<(), diagnostic::Error> {
        if !matches!(caller, Caller::Session { .. }) {
            return Err(Code::PermissionDenied.into());
        }
        let codec = OperationCodec::new(operation)?;
        let input = codec.decode_request(raw)?;
        let budget = RequestedBudget::from_input(&input)?;
        let state = self.lock()?;
        let request = Request {
            identity: Self::identify(&state.auth, caller)?,
            scoped_client: None,
            browser: true,
            approval: None,
            operation: codec.operation(),
            net: state.auth.active_net(),
            input,
            attempt,
            budget,
        };
        let checked = self
            .check(&state, &request, None, SessionMode::Preview)
            .map_err(|code| state.read_error(request.diagnostic_scope().as_ref(), code))?;
        state.auth.check_deadline(checked.expires_ms)?;
        Ok(())
    }

    pub(super) fn review_operation(
        &self,
        caller: Caller<'_, '_, P::HumanReview>,
        operation: &str,
        raw: &[u8],
        attempt: Attempt,
    ) -> Result<decision::Review> {
        let Caller::Bearer { invoking, .. } = &caller else {
            return Err(Code::PermissionDenied);
        };
        let codec = OperationCodec::new(operation)?;
        let input = codec.decode_request(raw)?;
        let budget = RequestedBudget::from_input(&input)?;
        let state = self.lock()?;
        #[cfg(test)]
        let _history = state.policy.lock_fixture_history()?;
        let request = Request {
            scoped_client: Some(invoking.client),
            identity: Self::identify(&state.auth, caller)?,
            browser: false,
            approval: None,
            operation: codec.operation(),
            net: state.auth.active_net(),
            input,
            attempt,
            budget,
        };
        self.review(&state, &request, &codec)
    }

    /// Keep a refused request for the dashboard. It is refused either way:
    /// nothing is reviewed, reserved or started before a person looks at it.
    fn await_review(
        &self,
        state: &mut State<P>,
        request: &Request<'_, P::HumanReview>,
        codec: &OperationCodec,
    ) -> Code {
        let Identity::Scoped { handle, .. } = &request.identity else {
            return Code::HumanActionRequired;
        };
        let Ok(body) = codec.encode_request(&request.input) else {
            return Code::HumanActionRequired;
        };
        let hosted = self.hosting == Hosting::Hosted
            || state.auth.hub(handle).is_ok_and(|hub| hub.is_some())
            || state
                .policy
                .hosting(&request.identity)
                .is_ok_and(|hosting| hosting == Hosting::Hosted);
        state.auth.wait_for_review(approvals::Asked {
            handle,
            row: request.operation,
            input: &request.input,
            body,
            attempt: request.attempt,
            hosted,
            effect: effect_label(request.attempt, request.operation.role),
        })
    }

    /// Review a waiting request again, as its caller would be reviewed now.
    fn review_waiting(
        &self,
        state: &State<P>,
        target: &approvals::Target,
    ) -> Result<decision::Review> {
        let codec = OperationCodec::new(target.operation)?;
        let input = codec.decode_request(&target.body)?;
        let budget = RequestedBudget::from_input(&input)?;
        let request = Request {
            identity: Identity::Scoped {
                invoking: Invoker {
                    principal: &target.principal,
                    client: target.client,
                },
                handle: target.handle.clone(),
            },
            scoped_client: Some(target.client),
            browser: false,
            approval: None,
            operation: codec.operation(),
            net: state.auth.active_net(),
            input,
            attempt: target.attempt,
            budget,
        };
        self.review(state, &request, &codec)
    }

    fn review(
        &self,
        state: &State<P>,
        request: &Request<'_, P::HumanReview>,
        codec: &OperationCodec,
    ) -> Result<decision::Review> {
        let Identity::Scoped { handle, .. } = &request.identity else {
            return Err(Code::PermissionDenied);
        };
        let point = state.policy.approval_point()?;
        let checked = self.check(state, request, None, SessionMode::Preview)?;
        state.auth.check_deadline(checked.expires_ms)?;
        let intent = checked.intent.as_ref().ok_or(Code::Internal)?;
        let position = state.policy.read_position(intent).or(checked.anchor);
        let kind = effect_label(request.attempt, request.operation.role);
        let effect = match request.attempt {
            Attempt::Read => None,
            Attempt::Work { effect, .. } => super::http::work_filing(request.operation.name)
                .map(|_| blake3::Hash::from_bytes(effect.0).to_hex().to_string()),
        };
        let charge = checked.charge.as_ref().map(|charge| {
            serde_json::json!({
                "authority": charge.authority,
                "accounting_grant": blake3::Hash::from_bytes(charge.grant.0).to_hex().as_str(),
                "unsigned_preflight_debit": charge.reservation.debit.review(),
                "effective_caps": charge.caps.review(),
                "grant_height_expiry": checked.grant_expiry.map(|height| height.to_string()),
            })
        });
        let metered = checked.metered.as_ref().map(|check| {
            serde_json::json!({
                "intent": blake3::Hash::from_bytes(check.intent.checked_intent).to_hex().as_str(),
                "upper": check.intent.upper.review(),
                "ceiling": check.ceiling.cost.review(),
                "ceiling_height_expiry": check.ceiling.expiry.to_string(),
            })
        });
        state.auth.decision_review(
            handle,
            request.operation.name,
            &codec.encode_request(&request.input)?,
            WorkHeight::new(point.height),
            request.attempt,
            serde_json::json!({
                "point": decision::point(point),
                "operation_point": position.map(decision::point),
                "effect": kind,
                "effect_reference": effect,
                "effect_details": state.policy.approval_effect(intent)?,
                "metered_caps": metered,
                "money_sensitive": request.operation.money_sensitive,
                "hosted": checked.hosting == Hosting::Hosted,
                "charge": charge,
            }),
        )
    }

    fn identify<'a>(
        auth: &Auth,
        caller: Caller<'a, '_, P::HumanReview>,
    ) -> Result<Identity<'a, P::HumanReview>> {
        Ok(match caller {
            Caller::Bearer { invoking, secret }
            | Caller::Unattended { invoking, secret }
            | Caller::Decided {
                invoking, secret, ..
            } => Identity::Scoped {
                invoking,
                handle: auth.resolve_handle(secret)?,
            },
            Caller::Session {
                invoking,
                cookie,
                csrf,
            } => Identity::Scoped {
                invoking,
                handle: auth.resolve_session(cookie, csrf)?,
            },
            Caller::Job {
                invoking,
                handle,
                binding,
            } => Identity::Job {
                invoking,
                handle: handle.clone(),
                binding,
            },
            Caller::Human(review) => Identity::Human(review),
        })
    }

    fn check(
        &self,
        state: &State<P>,
        request: &Request<'_, P::HumanReview>,
        saved: Option<&EffectPermit<'_, P>>,
        session_mode: SessionMode,
    ) -> Result<Checked<P::Intent>> {
        let row = request.operation;
        let expires_ms = match &request.identity {
            Identity::Scoped { invoking, handle }
            | Identity::Job {
                invoking, handle, ..
            } => Some(state.auth.authorize_job(handle, *invoking, row.name)?),
            Identity::Human(_) => None,
        };
        let expires_ms = if let Some((_, approved_until)) = request.approval {
            state.auth.check_deadline(Some(approved_until))?;
            expires_ms.map(|handle_deadline| handle_deadline.min(approved_until))
        } else {
            expires_ms
        };
        let human = expires_ms.is_none();
        if state.auth.active_net() != request.net {
            return Err(Code::WrongBranch);
        }
        // Closed profiles answer after the scope check, before role authority,
        // budget, signing, reservation or any other effect.
        if state.policy.closed_profiles() && row.closed(&request.input) {
            return Err(Code::Unsupported);
        }
        let mcp = matches!(
            request.identity,
            Identity::Scoped { invoking, .. } | Identity::Job { invoking, .. }
                if invoking.client == Client::Mcp
        );
        if !human
            && (row.requires_human(&request.input) || (mcp && row.mcp_disclosure(&request.input)))
        {
            return Err(Code::HumanActionRequired);
        }
        state.policy.check_open()?;
        // Host consent answers next, before role authority, budget,
        // signing, reservation or any other effect.
        let hub = match &request.identity {
            Identity::Scoped { handle, .. } | Identity::Job { handle, .. } => {
                state.auth.hub(handle)?
            }
            Identity::Human(_) => None,
        };
        if let Some(hub) = &hub {
            hub.permit(row, request.attempt)?;
        }
        let check = Check {
            identity: &request.identity,
            browser: request.browser,
            operation: row.name,
            action_tag: row.tag(),
            training_tag: row.training_tag(),
            net: request.net,
            input: &request.input,
            attempt: request.attempt,
            budget: request.budget,
            pinned: saved.map(|permit| &permit.intent),
        };
        let policy = &state.policy;
        let hosting = if self.hosting == Hosting::Hosted
            || hub.is_some()
            || matches!(request.identity, Identity::Job { binding, .. } if binding.hosting == Hosting::Hosted)
        {
            Hosting::Hosted
        } else {
            policy.hosting(&request.identity)?
        };
        policy.effect_preflight(&check, hosting, &state.journal)?;
        if matches!(
            row.name,
            crate::agent::build::OPERATION | crate::agent::jobs::START
        ) && super::training_host::teacher::requested(&request.input)
            || row.name == super::training_host::edit_capacity::OPERATION
        {
            let Identity::Scoped { invoking, handle } = &request.identity else {
                return Err(Code::PermissionDenied);
            };
            if row.name == crate::agent::jobs::START
                || hosting != Hosting::Standalone
                || invoking.client != Client::Cli
            {
                return Err(Code::PermissionDenied);
            }
            // The CLI attaches a handle for the one operation it sends; the
            // standing grant row must allow the whole standalone service.
            state.auth.authorize_standing(
                handle,
                *invoking,
                super::training_host::teacher::OPERATIONS,
            )?;
        }
        if row.name == "exam/inventory" && hosting != Hosting::Standalone {
            return Err(Code::PermissionDenied);
        }
        // Decisions on waiting reviews belong to the person at the node's own
        // dashboard. No bearer, MCP, job or hosted caller reaches them.
        if (approvals::is_route(row.name) || super::training_keys::is_route(row.name))
            && (!request.browser || hosting == Hosting::Hosted)
        {
            return Err(Code::PermissionDenied);
        }
        // MCP and hosted requests need a fresh one-use decision, except the
        // read allowlist: the default public reads and the operator's
        // eligible reads, each for its own canonical row only (spec 16,
        // Admission and launch). So does money moved by any other scoped
        // bearer except the local CLI's own, which runs the person's command
        // on this machine. The dashboard confirms money in its browser
        // session, a step a bearer never takes. The person's standing
        // consent for this principal, client and row stands in for the
        // decision; every later check still applies. Nothing is reserved,
        // signed or started before this answers.
        if request.scoped_client.is_some_and(|client| {
            client == Client::Mcp
                || hosting == Hosting::Hosted
                || (row.money_sensitive && client != Client::Cli)
        }) && !(self.reads.allows(row) && matches!(request.attempt, Attempt::Read))
            && request.approval.is_none()
            && matches!(session_mode, SessionMode::Admit)
            && !self.standing_covers(&request.identity, row)
        {
            return Err(Code::HumanActionRequired);
        }
        let (id, effect, kind) = match request.attempt {
            Attempt::Read if matches!(row.role, Role::R) && !human => {
                let intent = if let Some(saved) = saved {
                    policy.read_live(&check, &saved.intent)?;
                    Self::consent(
                        policy,
                        hosting,
                        hub.as_ref(),
                        &check,
                        &saved.intent,
                        &Debit::default(),
                    )?;
                    None
                } else {
                    let intent = policy.read(&check)?;
                    Self::consent(
                        policy,
                        hosting,
                        hub.as_ref(),
                        &check,
                        &intent,
                        &Debit::default(),
                    )?;
                    Some(intent)
                };
                return Ok(Checked {
                    intent,
                    anchor: None,
                    hosting,
                    expires_ms,
                    charge: None,
                    metered: None,
                    grant_expiry: None,
                });
            }
            Attempt::Work { id, effect, kind } => (id, effect, kind),
            _ => return Err(Code::PermissionDenied),
        };
        if matches!(row.role, Role::R)
            || kind == Effect::Unknown
            || (!row.money_sensitive
                && matches!(kind, Effect::Signature | Effect::Filing | Effect::Payment))
        {
            return Err(Code::PermissionDenied);
        }

        if matches!(row.role, Role::L)
            && !human
            && !row.money_sensitive
            && kind == Effect::Local
            && let Some(intent) = policy.local_control(&check)?
        {
            Self::consent(
                policy,
                hosting,
                hub.as_ref(),
                &check,
                &intent,
                &Debit::default(),
            )?;
            return Ok(Checked {
                intent: Some(intent),
                anchor: None,
                hosting,
                expires_ms,
                charge: None,
                metered: None,
                grant_expiry: None,
            });
        }

        if let Some(saved) = saved {
            branch::check_anchor(saved.anchor, policy.anchor(&check, &saved.intent)?)?;
        }
        let allowed = match (row.role, human) {
            (Role::L, false) => policy.local(&check)?.with_authority(|()| Authority::Local),
            (Role::S, false) => policy
                .session(&check, session_mode)?
                .with_authority(Authority::Session),
            (Role::T, false) => policy.training(&check)?.with_authority(Authority::Training),
            (Role::P, false) => policy.service(&check)?.with_authority(Authority::Service),
            (Role::H | Role::S, true) => policy.human(&check)?.with_authority(Authority::Human),
            (Role::H, false) => return Err(Code::HumanActionRequired),
            _ => return Err(Code::PermissionDenied),
        };
        match (allowed.authority, kind) {
            (Authority::Training(Training::WorkOnly { .. }), Effect::Payment)
            | (Authority::Training(Training::Submission { .. }), Effect::Signature) => {
                return Err(Code::PermissionDenied);
            }
            _ => {}
        }
        if !row.money_sensitive && !allowed.debit.is_zero() {
            return Err(Code::PermissionDenied);
        }
        let anchor = if let Some(saved) = saved {
            saved.anchor
        } else {
            let current = policy.anchor(&check, &allowed.intent)?;
            if let Some(expected) = branch::submitted_at(&request.input)? {
                branch::check_anchor(Some(expected), current)?;
            }
            current
        };
        let hosted = Self::consent(
            policy,
            hosting,
            hub.as_ref(),
            &check,
            &allowed.intent,
            &allowed.debit,
        )?;
        let grant = allowed.limits.grant;
        if matches!(request.identity, Identity::Job { binding, .. } if binding.grant != Some(grant))
        {
            return Err(Code::PermissionDenied);
        }
        let provision = matches!(request.identity, Identity::Scoped { .. })
            && allowed.authority == Authority::Local
            && policy.provisions_local_grant(row.name);
        let empty = Budget::default();
        let used = match state.journal.usage(grant) {
            Ok(used) => used,
            Err(journal::Error::UnknownGrant) if provision && saved.is_none() => &empty,
            Err(error) => return Err(spend::journal_error(error)),
        };
        if policy.grant_ended(grant, used) {
            return Err(Code::PermissionDenied);
        }
        let height = policy.height()?;
        let caps = Limits {
            grant,
            caps: allowed.limits.caps.clone(),
            expiry: allowed.limits.expiry,
        }
        .effective(
            allowed.authority,
            request.budget,
            hosted.clone(),
            height,
            &allowed.debit,
        )?;
        // Every counted money attempt of a hosted subject also counts against
        // the host's cumulative caps under the consent's durable ID.
        let hub = match hub {
            Some(hub) if row.money_sensitive => Some(HubCharge {
                grant: hub.grant,
                caps: hub.caps(height)?,
            }),
            _ => None,
        };
        let grant_expiry = allowed.limits.expiry.map(|expiry| expiry.0.get());
        let mut metered = budget::check(
            &state.journal,
            policy,
            &check,
            &allowed,
            &caps,
            hosting,
            height,
        )?;
        if let Some(check) = &mut metered {
            // The request can narrow the job while current authority and host
            // consent can also narrow the grant as a whole.
            check.live_grant = Some(allowed.limits.effective(
                allowed.authority,
                None,
                hosted,
                height,
                &allowed.debit,
            )?);
        }
        Ok(Checked {
            intent: Some(allowed.intent),
            anchor,
            hosting,
            expires_ms,
            metered,
            grant_expiry,
            charge: Some(Charged {
                grant,
                authority: allowed.authority,
                id,
                reservation: Reservation {
                    effect,
                    debit: allowed.debit,
                },
                caps,
                provision,
                hub,
            }),
        })
    }

    /// A host consent record carries the approval and its own cumulative caps.
    /// Otherwise, a hosted request needs the owner's hosted consent.
    fn consent(
        policy: &P,
        hosting: Hosting,
        hub: Option<&super::hub::Consent>,
        check: &Check<'_, P::HumanReview, P::Intent>,
        intent: &P::Intent,
        debit: &Debit,
    ) -> Result<Option<Budget>> {
        match (hosting, hub) {
            (Hosting::Standalone, _) | (Hosting::Hosted, Some(_)) => Ok(None),
            (Hosting::Hosted, None) => policy.hosted(check, intent, debit).map(Some),
        }
    }
}

impl<I, A> Authorized<I, A> {
    fn with_authority(self, bind: impl FnOnce(A) -> Authority) -> Authorized<I, Authority> {
        Authorized {
            intent: self.intent,
            authority: bind(self.authority),
            limits: self.limits,
            debit: self.debit,
        }
    }
}

impl<P: Policy> EffectPermit<'_, P> {
    /// Run reversible preparation outside the commit lock after checking that
    /// the reservation is still live. The returned permit carries the same
    /// reservation, including for the first effect of the initial operation.
    pub(crate) fn prepare<T>(
        self,
        prepare: impl FnOnce(&P::Intent) -> Result<T>,
    ) -> Result<(Self, T)> {
        let live = {
            let state = self.admission.lock()?;
            #[cfg(test)]
            let _history = state.policy.lock_fixture_history()?;
            self.check_live(&state)
        };
        match live.and_then(|_| prepare(&self.intent)) {
            Ok(prepared) => Ok((self, prepared)),
            Err(error) => {
                self.abandon_metered()?;
                Err(error)
            }
        }
    }

    /// Cancel a permit before any effect starts and keep its counted attempt.
    pub(crate) fn abandon_metered(self) -> Result<()> {
        if let Some(charge) = self.charged.filter(|_| self.metered) {
            self.admission
                .lock()?
                .journal
                .metered_mut()?
                .abandon(charge.grant, charge.id)?;
        }
        Ok(())
    }

    /// Consume the permit at the point where work becomes effective. The
    /// callback starts exactly the checked effect before returning. It can
    /// return a completion handle so I/O waits run outside the commit lock.
    pub(crate) fn execute<T>(
        self,
        start: impl FnOnce(&mut P, &P::Intent, Value) -> Result<T>,
    ) -> Result<T> {
        if self.metered {
            return Err(Code::Unavailable);
        }
        self.execute_inner(
            |policy, intent, input, _| start(policy, intent, input),
            |_, _, _, _| {},
        )
        .map_err(|error| error.code)
    }

    fn local_job_permit(&self) -> Option<LocalJobPermit> {
        let charge = self.charged.as_ref()?;
        let Identity::Scoped { invoking, handle } = &self.request.identity else {
            return None;
        };
        if !charge.provision
            || !matches!(self.request.operation.output, Output::Job(_))
            || charge.authority != Authority::Local
        {
            return None;
        }
        Some(LocalJobPermit {
            principal: invoking.principal.to_owned(),
            client: invoking.client,
            handle: handle.clone(),
            operation: self.request.operation.name,
            binding: JobBinding {
                id: charge.reservation.effect.0,
                net: self.request.net,
                grant: Some(charge.grant),
                hosting: self.hosting,
            },
            attempt: charge.id,
            reservation: charge.reservation.clone(),
            caps: charge.caps.clone(),
        })
    }

    pub(super) fn draft_session(&self) -> Result<super::training_keys::Browser> {
        let Identity::Scoped { handle, .. } = &self.request.identity else {
            return Err(Code::PermissionDenied);
        };
        if !self.request.browser || self.hosting == Hosting::Hosted {
            return Err(Code::PermissionDenied);
        }
        self.admission.lock()?.auth.draft_session(handle)
    }

    pub(super) fn grant_status(&self) -> Result<Value> {
        let Identity::Scoped { handle, .. } = &self.request.identity else {
            return Err(Code::PermissionDenied);
        };
        self.admission.lock()?.auth.grant_status(handle)
    }

    pub(super) fn consent_status(&self) -> Result<Value> {
        let Identity::Scoped { handle, .. } = &self.request.identity else {
            return Err(Code::PermissionDenied);
        };
        let state = self.admission.lock()?;
        self.check_live(&state)?;
        let mut status = state.auth.grant_status(handle)?;
        let host = match state.auth.hub(handle)? {
            Some(consent) => {
                let unused = Budget::default();
                let used = match state.journal.usage(consent.grant) {
                    Ok(used) => used,
                    Err(journal::Error::UnknownGrant) => &unused,
                    Err(error) => return Err(spend::journal_error(error)),
                };
                let bytes = serde_json::to_string(&consent.status(state.policy.height()?, used))
                    .map_err(|_| Code::Internal)?;
                super::schema::decode(&bytes, &super::schema::Shape::compile("HostConsentStatus")?)?
            }
            None => Value::Null,
        };
        let Value::Object(fields) = &mut status else {
            return Err(Code::Internal);
        };
        fields.insert("host".into(), host);
        Ok(status)
    }

    /// Answer an approval route from the auth state once, under the commit
    /// lock and after the live recheck.
    pub(super) fn execute_approval(self) -> Result<Value> {
        let mut state = self.admission.lock()?;
        #[cfg(test)]
        let _history = state.policy.lock_fixture_history()?;
        self.check_live(&state)?;
        let Identity::Scoped { invoking, handle } = &self.request.identity else {
            return Err(Code::PermissionDenied);
        };
        if !self.request.browser || self.hosting == Hosting::Hosted {
            return Err(Code::PermissionDenied);
        }
        let operation = self.request.operation.name;
        let input = &self.request.input;
        // A show or an approval reviews the waiting request now, under this
        // lock, so the page sees and approves the terms admission checks.
        let target = state.auth.approval_target(handle, operation, input)?;
        let review = target
            .as_ref()
            .map(|target| self.admission.review_waiting(&state, target));
        if let Some(target) = &target {
            state.auth.release_target(target);
        }
        state
            .auth
            .answer_approval(handle, *invoking, operation, input, review)
    }

    pub(super) fn execute_operation(
        self,
        start: impl FnOnce(
            &mut P,
            &P::Intent,
            Value,
            &mut Journal,
            Option<LocalJobPermit>,
        ) -> Result<Value>,
    ) -> std::result::Result<Value, diagnostic::Error> {
        if self.metered {
            // A metered owner settles its measured dispatch cost in the same
            // commit section that starts it.
            let operation = self.request.operation.name;
            return self
                .start_metered(|state, intent, input, receipt| {
                    let outcome = start(&mut state.policy, intent, input, &mut state.journal, None);
                    if let Some(cost) = state.policy.dispatch_usage(operation, intent, &outcome) {
                        state.journal.metered_mut()?.settle(receipt, cost)?;
                    } else if outcome.is_err() {
                        // The start's own error is the one reported.
                        let _ =
                            state
                                .policy
                                .failed_start(intent, &mut state.journal, Some(receipt));
                    }
                    outcome
                })
                .map_err(Into::into);
        }
        let job = self.local_job_permit();
        self.execute_inner(
            |policy, intent, input, journal| start(policy, intent, input, journal, job),
            |state, scope, intent, result| {
                if let Some(scope) = scope
                    && let Some(at) = state.policy.read_position(intent)
                    && let Some(checked) = diagnostic::Checked::capture(result, at)
                {
                    state.auth.remember_status(
                        &scope.handle,
                        scope.operation,
                        scope.payout,
                        checked,
                    );
                }
            },
        )
    }

    fn execute_inner<T>(
        self,
        start: impl FnOnce(&mut P, &P::Intent, Value, &mut Journal) -> Result<T>,
        completed: impl FnOnce(&mut State<P>, Option<&DiagnosticScope>, &P::Intent, &T),
    ) -> std::result::Result<T, diagnostic::Error> {
        let mut state = self.admission.lock()?;
        #[cfg(test)]
        let _history = state.policy.lock_fixture_history()?;
        let scope = self.request.diagnostic_scope();
        let scope = scope.as_ref();
        self.check_live(&state)
            .map_err(|code| state.read_error(scope, code))?;
        let State {
            policy, journal, ..
        } = &mut *state;
        let result = start(policy, &self.intent, self.request.input, journal);
        match result {
            Ok(value) => {
                completed(&mut state, scope, &self.intent, &value);
                Ok(value)
            }
            Err(code) => Err(state.read_error(scope, code)),
        }
    }

    /// Start a metered effect once. The measurement receipt can leave the
    /// commit lock along with the transport's completion handle.
    pub(crate) fn execute_metered<T>(
        self,
        start: impl FnOnce(&mut P, &P::Intent, Value, budget::Receipt) -> Result<T>,
    ) -> Result<T> {
        self.start_metered(|state, intent, input, receipt| {
            start(&mut state.policy, intent, input, receipt)
        })
    }

    fn start_metered<T>(
        self,
        start: impl FnOnce(&mut State<P>, &P::Intent, Value, budget::Receipt) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.admission.lock()?;
        let charge = self
            .charged
            .as_ref()
            .filter(|_| self.metered)
            .ok_or(Code::PermissionDenied)?;
        let (clock, expires_ms) = match self.check_live(&state) {
            Ok(live) => live.ok_or(Code::Internal)?,
            Err(error) => {
                state
                    .journal
                    .metered_mut()?
                    .abandon(charge.grant, charge.id)?;
                // The recheck's own error is the one reported.
                let State {
                    policy, journal, ..
                } = &mut *state;
                let _ = policy.failed_start(&self.intent, journal, None);
                return Err(error);
            }
        };
        let receipt = state
            .journal
            .metered_mut()?
            .start(charge.grant, charge.id, clock)?;
        if let Err(error) = state.auth.check_deadline(expires_ms) {
            state
                .journal
                .metered_mut()?
                .settle(receipt, budget::Cost::default())?;
            let State {
                policy, journal, ..
            } = &mut *state;
            let _ = policy.failed_start(&self.intent, journal, None);
            return Err(error);
        }
        start(&mut state, &self.intent, self.request.input, receipt)
    }

    fn check_live(&self, state: &State<P>) -> Result<Option<(u64, Option<u64>)>> {
        if let Some((approved, deadline)) = self.request.approval {
            state.auth.check_deadline(Some(deadline))?;
            let codec = OperationCodec::new(self.request.operation.name)?;
            let current = self
                .admission
                .review(state, &self.request, &codec)?
                .binding()?;
            if current != approved {
                return Err(Code::StaleReference);
            }
        }
        let checked = self
            .admission
            .check(state, &self.request, Some(self), SessionMode::Admit)?;
        if checked.hosting != self.hosting {
            return Err(Code::PermissionDenied);
        }
        if checked.intent.is_some_and(|intent| intent != self.intent) {
            return Err(Code::StaleReference);
        }
        match (&self.charged, checked.charge, &checked.metered) {
            (None, None, None) => Ok(()),
            (Some(saved), Some(live), metered)
                if saved.grant == live.grant
                    && saved.authority == live.authority
                    && saved.reservation == live.reservation
                    && saved.hub.as_ref().map(|hub| hub.grant)
                        == live.hub.as_ref().map(|hub| hub.grant)
                    && self.metered == metered.is_some() =>
            {
                if let Some(hub) = &live.hub {
                    state
                        .journal
                        .check_reserved(hub.grant, saved.id, &saved.reservation, &hub.caps)
                        .map_err(spend::journal_error)?;
                }
                if let Some(metered) = metered {
                    state
                        .journal
                        .metered()?
                        .check_reserved(saved.grant, saved.id, metered)?;
                    Ok(())
                } else {
                    state
                        .journal
                        .check_reserved(saved.grant, saved.id, &saved.reservation, &live.caps)
                        .map_err(spend::journal_error)
                }
            }
            _ => Err(Code::PermissionDenied),
        }?;
        state.auth.check_deadline(checked.expires_ms)?;
        Ok(checked
            .metered
            .map(|metered| (metered.clock, checked.expires_ms)))
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests;

#[cfg(all(test, windows))]
#[path = "admit/windows_tests.rs"]
mod tests;
