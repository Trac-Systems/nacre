//! Requests that wait for a person, and the dashboard's decisions on them.
//!
//! Admission keeps each request it refuses with `human-action-required`
//! because an MCP or hosted caller needs a fresh human approval: the caller,
//! the operation and the exact request bytes. The dashboard's own session
//! lists them. Showing or approving one has admission build its review then,
//! as the host console does, so a request that is not otherwise admissible
//! gets no decision. An approval issues one single-use decision with
//! [`decision::issue`], the path the host console uses, and the caller
//! redeems it with the same request through the unchanged admission. A
//! session approves only requests whose role its own grant holds, so it never
//! gains the main key's authority.
//!
//! A caller is its subject (principal, client, network) under its host
//! consent, whatever handle carried the request: an MCP client attaches a
//! fresh handle for each call. One request waits per caller, and a newer one
//! replaces it.
//!
//! Everything here lives in the daemon's memory. A restart forgets every
//! request, and decisions are bound to the running daemon instance. A changed
//! grant, scope or host consent, revoking the handle that asked and expiry
//! each end a request and cancel its unused decision.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value as Json, json};

use super::{Auth, Client, GrantId, Invoker, decision, grants};
use crate::local::hub;
use crate::local::{
    admit::Attempt,
    codec::{self, OperationCodec, Value},
    manifest::{
        OPERATIONS, Operation, Role,
        schema::{Code, PAGE_DEFAULT, PAGE_MAX, PAGE_MIN, TICKET_SECONDS},
    },
    schema::{self, Shape},
};

pub(in crate::local) const LIST: &str = "approval/list";
pub(in crate::local) const SHOW: &str = "approval/show";
pub(in crate::local) const APPROVE: &str = "approval/approve";
pub(in crate::local) const DENY: &str = "approval/deny";

/// A larger request stays with the host console.
const REQUEST_BYTES: usize = 256 * 1024;
/// Arguments larger than this are shown by their digest only.
const ARGUMENT_BYTES: usize = 16 * 1024;
/// Settled requests kept for the page's list, besides the open ones.
const SETTLED: usize = decision::MAX_PENDING;
const CURSOR_BODY: usize = 16;
const CURSOR_BYTES: usize = CURSOR_BODY + 32;

/// Routes only the dashboard's own session reaches.
pub(in crate::local) fn is_route(operation: &str) -> bool {
    matches!(operation, LIST | SHOW | APPROVE | DENY)
}

/// Decisions on a request need the page's explicit confirmation as well.
pub(in crate::local) fn confirms(operation: &str) -> bool {
    matches!(operation, APPROVE | DENY)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Approved,
    Used,
    Denied,
    Expired,
    Stale,
}

impl State {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Used => "used",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Stale => "stale",
        }
    }

    const fn open(self) -> bool {
        matches!(self, Self::Pending | Self::Approved)
    }
}

/// Why a request ended without being used.
const DENIED: &str = "denied";
const CHANGED_LIMITS: &str = "changed-limits";
const SUPERSEDED: &str = "superseded";
/// The decision was redeemed with other terms, so it is spent.
const CHANGED: &str = "changed";
/// Admission refused the request when the page asked for its review.
const NOT_ALLOWED: &str = "not-allowed";

/// Refusals of a review that a later look would repeat.
fn definite(code: Code) -> bool {
    matches!(
        code,
        Code::PermissionDenied
            | Code::HumanActionRequired
            | Code::InvalidArgument
            | Code::LimitExceeded
            | Code::InsufficientFunds
            | Code::Unsupported
    )
}

/// A refused request, as the caller sent it.
pub(in crate::local) struct Asked<'a> {
    pub(in crate::local) handle: &'a GrantId,
    pub(in crate::local) row: &'static Operation,
    pub(in crate::local) input: &'a Value,
    /// The canonical request bytes.
    pub(in crate::local) body: Vec<u8>,
    pub(in crate::local) attempt: Attempt,
    pub(in crate::local) hosted: bool,
    /// The effect as the review names it.
    pub(in crate::local) effect: &'static str,
}

/// A waiting request admission has to review again for the page, with a
/// short-lived handle of its caller. [`Auth::release_target`] revokes it.
pub(in crate::local) struct Target {
    pub(in crate::local) handle: GrantId,
    pub(in crate::local) principal: String,
    pub(in crate::local) client: Client,
    pub(in crate::local) operation: &'static str,
    pub(in crate::local) body: Vec<u8>,
    pub(in crate::local) attempt: Attempt,
}

struct Waiting {
    id: String,
    /// The handle that asked. Revoking it ends the request.
    handle: GrantId,
    subject: grants::Subject,
    /// The caller's host consent when it asked.
    consent: Option<nacre_codec::Hash>,
    hosted: bool,
    operation: &'static str,
    role: Role,
    effect: &'static str,
    body: Vec<u8>,
    attempt: Attempt,
    /// The operation and its exact arguments.
    request: blake3::Hash,
    arguments: Option<Json>,
    /// The caller's approved scope when it asked.
    scope: Vec<&'static str>,
    /// The latest review admission made for the page, with its binding.
    review: Option<(decision::Review, decision::Binding)>,
    created_ms: u64,
    /// The end of the request, or of its decision once approved.
    expires_ms: u64,
    settled_ms: Option<u64>,
    state: State,
    reason: Option<&'static str>,
    decision: Option<String>,
}

impl Waiting {
    /// A decided or ended request keeps only what its summary names.
    fn settle(&mut self, state: State, reason: Option<&'static str>, now: u64) {
        self.state = state;
        self.reason = reason;
        self.settled_ms = Some(now);
        self.body = Vec::new();
        self.arguments = None;
    }

    fn caller(&self, subject: &grants::Subject, consent: Option<nacre_codec::Hash>) -> bool {
        self.subject == *subject && self.consent == consent
    }

    fn target(&self, handle: GrantId) -> Target {
        Target {
            handle,
            principal: self.subject.principal.clone(),
            client: self.subject.client,
            operation: self.operation,
            body: self.body.clone(),
            attempt: self.attempt,
        }
    }

    /// What the latest review debits besides fees, once one was made.
    fn amount(&self) -> Option<&str> {
        let (review, _) = self.review.as_ref()?;
        review
            .terms()
            .get("checked")?
            .get("charge")?
            .get("unsigned_preflight_debit")?
            .get("spend")?
            .as_str()
            .filter(|spend| *spend != "0")
    }

    fn summary(&self, session: &[&'static str]) -> Json {
        let amount = self.amount();
        json!({
            "id": self.id,
            "state": self.state.as_str(),
            "operation": self.operation,
            "effect": self.effect,
            "amount": amount,
            "asset": amount.map(|_| "0".repeat(64)),
            "created_ms": self.created_ms.to_string(),
            "expires_ms": self.expires_ms.to_string(),
            "settled_ms": self.settled_ms.map(|ms| ms.to_string()),
            "reason": self.reason,
            "principal": self.subject.principal,
            "client": self.subject.client.as_str(),
            "hosted": self.hosted,
            "role": self.role.code(),
            "console": !within(self.role, session),
        })
    }
}

/// The waiting requests of one daemon instance, oldest first.
pub(super) struct Reviews {
    items: Vec<Waiting>,
    /// Changes with every visible change, so an old cursor turns stale.
    revision: u64,
    key: [u8; 32],
}

impl Reviews {
    pub(super) fn new() -> Result<Self, Code> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| Code::Internal)?;
        Ok(Self {
            items: Vec::new(),
            revision: 0,
            key,
        })
    }

    fn open(&self) -> usize {
        self.items.iter().filter(|item| item.state.open()).count()
    }

    /// Drop the oldest settled requests beyond the kept history.
    fn trim(&mut self) {
        let mut settled = self.items.iter().filter(|item| !item.state.open()).count();
        self.items.retain(|item| {
            if settled > SETTLED && !item.state.open() {
                settled -= 1;
                false
            } else {
                true
            }
        });
    }

    fn find(&mut self, id: &str) -> Result<&mut Waiting, Code> {
        self.items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or(Code::NotFound)
    }

    fn tag(&self, principal: &str, body: &[u8]) -> blake3::Hash {
        let mut mac = blake3::Hasher::new_keyed(&self.key);
        mac.update(b"nacre local approval page v1");
        mac.update(body);
        mac.update(&(principal.len() as u64).to_le_bytes());
        mac.update(principal.as_bytes());
        mac.finalize()
    }

    fn seal(&self, principal: &str, offset: u64) -> String {
        let mut bytes = Vec::with_capacity(CURSOR_BYTES);
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&self.revision.to_le_bytes());
        let tag = self.tag(principal, &bytes);
        bytes.extend_from_slice(tag.as_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// The offset of a cursor this instance handed out for the same list.
    fn unseal(&self, principal: &str, text: &str) -> Result<usize, Code> {
        let mut bytes = [0; CURSOR_BYTES];
        if text.len() != (CURSOR_BYTES * 8).div_ceil(6)
            || URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) != Ok(CURSOR_BYTES)
        {
            return Err(Code::StaleCursor);
        }
        let (body, tag) = bytes.split_at(CURSOR_BODY);
        let (offset, revision) = body.split_at(8);
        let number = |bytes: &[u8]| bytes.try_into().map(u64::from_le_bytes);
        if self.tag(principal, body).as_bytes() != tag
            || number(revision).map_err(|_| Code::Internal)? != self.revision
        {
            return Err(Code::StaleCursor);
        }
        usize::try_from(number(offset).map_err(|_| Code::Internal)?).map_err(|_| Code::StaleCursor)
    }
}

/// The roles of the operations a grant names.
fn roles(scope: &grants::Scope) -> Vec<&'static str> {
    let mut roles: Vec<_> = scope
        .names()
        .filter_map(|name| OPERATIONS.iter().find(|row| row.name == name))
        .filter(|row| !row.role.human_guarded())
        .map(|row| row.role.code())
        .collect();
    roles.sort_unstable();
    roles.dedup();
    roles
}

/// Whether a session with these roles may approve a request of this role.
/// Nothing a session holds reaches the main key's human-only rows.
fn within(role: Role, session: &[&'static str]) -> bool {
    !role.human_guarded() && session.contains(&role.code())
}

fn request_key(operation: &str, body: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(operation.len() as u64).to_le_bytes());
    hasher.update(operation.as_bytes());
    hasher.update(body);
    hasher.finalize()
}

/// The arguments without private fields, unless they are too large to show.
fn visible(input: &Value) -> Option<Json> {
    let mut bytes = Vec::new();
    codec::write_value(&mut bytes, &decision::visible_arguments(input.clone()), 0).ok()?;
    (bytes.len() <= ARGUMENT_BYTES)
        .then(|| serde_json::from_slice(&bytes).ok())
        .flatten()
}

fn shaped(value: &Json, shape: &str) -> Result<Value, Code> {
    let text = serde_json::to_string(value).map_err(|_| Code::Internal)?;
    schema::decode(&text, &Shape::compile(shape)?)
}

fn random_id() -> Result<String, Code> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Internal)?;
    Ok(blake3::Hash::from_bytes(id).to_hex().to_string())
}

impl Auth {
    /// Keep a request admission refused for a fresh human approval and
    /// return the code to answer with. A denied request answers `cancelled`
    /// until its two minutes are over. Nothing is reviewed, reserved or
    /// started here. Any failure to keep it leaves the plain refusal: the
    /// host console can still decide.
    pub(in crate::local) fn wait_for_review(&mut self, asked: Asked<'_>) -> Code {
        match self.keep_request(asked) {
            Ok(true) => Code::Cancelled,
            Ok(false) | Err(_) => Code::HumanActionRequired,
        }
    }

    fn keep_request(&mut self, asked: Asked<'_>) -> Result<bool, Code> {
        let now = self.sweep_reviews()?;
        let handle = asked.handle;
        let subject = self
            .grants
            .get(handle)
            .ok_or(Code::Unauthenticated)?
            .subject
            .clone();
        let consent = hub::consent(&self.config, &subject)?.map(|consent| consent.id);
        let request = request_key(asked.row.name, &asked.body);
        let reviews = &mut self.reviews;
        let denied = |item: &Waiting| {
            item.state == State::Denied
                && item.caller(&subject, consent)
                && item.request == request
                && now < item.expires_ms
        };
        if reviews.items.iter().any(denied) {
            return Ok(true);
        }
        // The same caller asks again for the same request: keep it.
        if reviews.items.iter().any(|item| {
            item.state.open() && item.caller(&subject, consent) && item.request == request
        }) {
            return Ok(false);
        }
        // One request per caller. A newer one replaces the older.
        let mut superseded = Vec::new();
        for item in reviews.items.iter_mut() {
            if item.state.open() && item.caller(&subject, consent) {
                superseded.extend(item.decision.take());
                item.settle(State::Stale, Some(SUPERSEDED), now);
                reviews.revision += 1;
            }
        }
        for id in superseded {
            self.cancel_decision(&id);
        }
        if self.reviews.open() >= decision::MAX_PENDING || asked.body.len() > REQUEST_BYTES {
            return Ok(false);
        }
        let scope = grants::approved_scope(&self.config, &subject)
            .map_err(|failure| failure.details().1)?
            .names()
            .collect();
        let lifetime = 1000 * TICKET_SECONDS as u64;
        let expires_ms = now.checked_add(lifetime).ok_or(Code::Internal)?;
        let waiting = Waiting {
            id: random_id()?,
            handle: handle.clone(),
            subject,
            consent,
            hosted: asked.hosted,
            operation: asked.row.name,
            role: asked.row.role,
            effect: asked.effect,
            arguments: visible(asked.input),
            body: asked.body,
            attempt: asked.attempt,
            request,
            scope,
            review: None,
            created_ms: now,
            expires_ms,
            settled_ms: None,
            state: State::Pending,
            reason: None,
            decision: None,
        };
        self.reviews.items.push(waiting);
        self.reviews.revision += 1;
        self.reviews.trim();
        Ok(false)
    }

    /// Note a redeemed decision. Admission has consumed it already.
    pub(super) fn review_used(&mut self, decision: &str) {
        let Ok(now) = (self.clock)() else { return };
        if let Some(item) = self
            .reviews
            .items
            .iter_mut()
            .find(|item| item.decision.as_deref() == Some(decision))
        {
            item.decision = None;
            item.settle(State::Used, None, now);
            self.reviews.revision += 1;
        }
    }

    fn cancel_decision(&self, id: &str) {
        // A decision that is gone already needs no cancelling.
        let _ = decision::cancel(&self.config, id);
    }

    /// Whether the caller's grant, scope and host consent are those it asked
    /// under. The handle that carried the request may have ended since.
    fn request_still_holds(&self, item: &Waiting) -> bool {
        item.subject.net == self.active_net
            && grants::approved_scope(&self.config, &item.subject)
                .is_ok_and(|scope| scope.names().eq(item.scope.iter().copied()))
            && hub::consent(&self.config, &item.subject)
                .is_ok_and(|live| live.map(|consent| consent.id) == item.consent)
    }

    /// End the requests whose asking handle a revocation just removed.
    /// `watched` holds the handles that were live before it.
    pub(super) fn end_revoked(&mut self, watched: Vec<GrantId>) -> Result<(), Code> {
        let now = (self.clock)()?;
        let mut ended = Vec::new();
        for item in self.reviews.items.iter_mut() {
            if item.state.open()
                && watched.contains(&item.handle)
                && self.grants.get(&item.handle).is_none()
            {
                ended.extend(item.decision.take());
                item.settle(State::Stale, Some(CHANGED_LIMITS), now);
                self.reviews.revision += 1;
            }
        }
        for id in ended {
            self.cancel_decision(&id);
        }
        Ok(())
    }

    /// The asking handles of open requests that are still live.
    pub(super) fn watched_handles(&self) -> Vec<GrantId> {
        self.reviews
            .items
            .iter()
            .filter(|item| item.state.open() && self.grants.get(&item.handle).is_some())
            .map(|item| item.handle.clone())
            .collect()
    }

    /// End every open request whose time, grant or decision is over, and
    /// cancel the decisions nobody can use any more.
    pub(super) fn sweep_reviews(&mut self) -> Result<u64, Code> {
        let now = (self.clock)()?;
        let issued = decision::issued(&self.config).ok();
        let mut ended = Vec::new();
        for index in 0..self.reviews.items.len() {
            let item = &self.reviews.items[index];
            if !item.state.open() {
                continue;
            }
            let (state, reason) = if now >= item.expires_ms {
                (State::Expired, None)
            } else if !self.request_still_holds(item) {
                (State::Stale, Some(CHANGED_LIMITS))
            } else if let (Some(id), Some(issued)) = (&item.decision, &issued)
                && !issued.contains(id)
            {
                // Redeemed with other terms, or cancelled on the console.
                (State::Stale, Some(CHANGED))
            } else {
                continue;
            };
            let item = &mut self.reviews.items[index];
            ended.extend(item.decision.take());
            item.settle(state, reason, now);
            self.reviews.revision += 1;
        }
        for id in ended {
            self.cancel_decision(&id);
        }
        self.reviews.trim();
        Ok(now)
    }

    /// The roles of a standalone dashboard session, or a refusal for any
    /// other caller.
    fn approver(&self, session: &GrantId) -> Result<Vec<&'static str>, Code> {
        let grant = self.grants.get(session).ok_or(Code::Unauthenticated)?;
        if grant.csrf.is_none()
            || grant.subject.client != Client::Dashboard
            || grant.hub.is_some()
            || self.hub(session)?.is_some()
        {
            return Err(Code::PermissionDenied);
        }
        Ok(roles(&grant.scope))
    }

    /// The session and the handles it descends from. A request can never
    /// approve itself, so none of them may be the handle that asked.
    fn lineage(&self, session: &GrantId) -> Vec<GrantId> {
        let mut lineage = vec![session.clone()];
        while let Some(parent) = lineage
            .last()
            .and_then(|id| self.grants.get(id))
            .and_then(|grant| grant.parent())
        {
            lineage.push(parent.clone());
        }
        lineage
    }

    /// The open request a decision names, once the session may make it.
    fn decidable(
        &mut self,
        session: &GrantId,
        operation: &str,
        input: &Value,
    ) -> Result<&mut Waiting, Code> {
        let roles = self.approver(session)?;
        self.sweep_reviews()?;
        let lineage = self.lineage(session);
        let item = self.reviews.find(grants::text(input, "id")?)?;
        if !item.state.open() || (operation != DENY && item.state != State::Pending) {
            return Err(Code::StaleReference);
        }
        if operation == APPROVE && (!within(item.role, &roles) || lineage.contains(&item.handle)) {
            return Err(Code::PermissionDenied);
        }
        Ok(item)
    }

    /// Check an approval or denial before the page asks for its confirmation,
    /// so a request the session cannot decide gets no confirmation. An
    /// approval names the terms of the latest review the page was shown.
    pub(in crate::local) fn preflight_approval(
        &mut self,
        session: &GrantId,
        operation: &str,
        body: &[u8],
    ) -> Result<(), Code> {
        let input = OperationCodec::new(operation)?.decode_request(body)?;
        let item = self.decidable(session, operation, &input)?;
        if operation == APPROVE {
            let shown = item.review.as_ref().map(|(_, binding)| binding.terms_hex());
            if shown.as_deref() != Some(grants::text(&input, "terms")?) {
                return Err(Code::StaleReference);
            }
        }
        Ok(())
    }

    /// The request admission reviews for a show or an approval, after the
    /// session's checks. Other routes need no review.
    pub(in crate::local) fn approval_target(
        &mut self,
        session: &GrantId,
        operation: &str,
        input: &Value,
    ) -> Result<Option<Target>, Code> {
        if !matches!(operation, SHOW | APPROVE) {
            self.approver(session)?;
            return Ok(None);
        }
        let item = self.decidable(session, operation, input)?;
        let (subject, asked) = (item.subject.clone(), item.operation);
        // A handle of the caller for this one operation, as the host console
        // attaches one for its review. The caller's own may have ended.
        let operations = Value::Array(vec![Value::String(asked.into())]);
        let scope =
            grants::Scope::decode(&Value::Object([("operations".into(), operations)].into()))?;
        grants::check_policy(&self.config, &subject, &scope)?;
        let hub = hub::consent(&self.config, &subject)?.map(|consent| consent.id);
        let expires_ms = (self.clock)()?
            .checked_add(1000 * TICKET_SECONDS as u64)
            .ok_or(Code::Internal)?;
        let issued = self
            .grants
            .issue(subject, scope, expires_ms, self.bootstrap)?;
        if let Some(grant) = self.grants.get_mut(&issued.id) {
            grant.hub = hub;
        }
        let item = self.reviews.find(grants::text(input, "id")?)?;
        Ok(Some(item.target(issued.id)))
    }

    /// Revoke the review handle of a target.
    pub(in crate::local) fn release_target(&mut self, target: &Target) {
        self.grants.revoke(&target.handle);
    }

    /// Answer one approval route for a dashboard session. `review` is the
    /// review admission made just now for a show or an approval.
    pub(in crate::local) fn answer_approval(
        &mut self,
        session: &GrantId,
        invoking: Invoker<'_>,
        operation: &str,
        input: &Value,
        review: Option<Result<decision::Review, Code>>,
    ) -> Result<Value, Code> {
        let roles = self.approver(session)?;
        let now = self.sweep_reviews()?;
        let review = match review {
            Some(Err(code)) if definite(code) => {
                let item = self.decidable(session, operation, input)?;
                item.settle(State::Stale, Some(NOT_ALLOWED), now);
                self.reviews.revision += 1;
                return Err(code);
            }
            review => review,
        };
        match operation {
            LIST => self.list_reviews(invoking.principal, input, &roles),
            SHOW => {
                let review = review.ok_or(Code::Internal)??;
                let binding = review.binding()?;
                let item = self.decidable(session, operation, input)?;
                let shown = json!({
                    "id": item.id,
                    "terms": binding.terms_hex(),
                    "created_ms": item.created_ms.to_string(),
                    "expires_ms": item.expires_ms.to_string(),
                    "role": item.role.code(),
                    "console": !within(item.role, &roles),
                    "review": {
                        "actor": review.actor(),
                        "terms": review.terms(),
                        "arguments": item.arguments,
                    },
                });
                item.review = Some((review, binding));
                self.reviews.revision += 1;
                shaped(&shown, "ApprovalReview")
            }
            APPROVE => {
                let review = review.ok_or(Code::Internal)??;
                let binding = review.binding()?;
                if grants::text(input, "terms")? != binding.terms_hex() {
                    return Err(Code::StaleReference);
                }
                self.decidable(session, operation, input)?;
                let deadline = decision::expires(now)?;
                let reference = decision::issue(&self.config, binding, deadline, &self.clock)?;
                let item = self.reviews.find(grants::text(input, "id")?)?;
                item.review = Some((review, binding));
                item.decision = Some(reference.clone());
                item.expires_ms = deadline;
                item.settle(State::Approved, None, now);
                self.reviews.revision += 1;
                shaped(
                    &json!({"id": reference, "expires_ms": deadline.to_string()}),
                    "ApprovalDecision",
                )
            }
            DENY => {
                let item = self.decidable(session, operation, input)?;
                let unused = item.decision.take();
                item.settle(State::Denied, Some(DENIED), now);
                self.reviews.revision += 1;
                if let Some(id) = unused {
                    self.cancel_decision(&id);
                }
                Ok(Value::Object(
                    [("accepted".into(), Value::Bool(true))].into(),
                ))
            }
            _ => Err(Code::NotFound),
        }
    }

    /// Newest first, in pages. Any change to the list makes a cursor stale.
    fn list_reviews(
        &self,
        principal: &str,
        input: &Value,
        roles: &[&'static str],
    ) -> Result<Value, Code> {
        let limit = input
            .get("limit")
            .map(|value| value.as_u32().ok_or(Code::InvalidArgument))
            .transpose()?
            .map_or(PAGE_DEFAULT, |value| value as usize);
        if !(PAGE_MIN..=PAGE_MAX).contains(&limit) {
            return Err(Code::InvalidArgument);
        }
        let offset = input
            .get("cursor")
            .map(|value| {
                let text = value.as_str().ok_or(Code::InvalidArgument)?;
                self.reviews.unseal(principal, text)
            })
            .transpose()?
            .unwrap_or(0);
        let total = self.reviews.items.len();
        if offset > total {
            return Err(Code::StaleCursor);
        }
        let items = self
            .reviews
            .items
            .iter()
            .rev()
            .skip(offset)
            .take(limit)
            .map(|item| shaped(&item.summary(roles), "ApprovalSummary"))
            .collect::<Result<Vec<_>, Code>>()?;
        let end = offset + items.len();
        let next = (end < total).then(|| self.reviews.seal(principal, end as u64));
        Ok(Value::Object(
            [
                ("items".into(), Value::Array(items)),
                (
                    "next_cursor".into(),
                    next.map_or(Value::Null, Value::String),
                ),
            ]
            .into(),
        ))
    }
}

#[cfg(test)]
impl Auth {
    pub(in crate::local) fn approval_inbox(&self) -> Result<Value, Code> {
        self.list_reviews("operator", &Value::Object(Default::default()), &[])
    }

    /// The operations of the requests that wait for the person.
    pub(in crate::local) fn waiting_operations(&self) -> Vec<&'static str> {
        self.reviews
            .items
            .iter()
            .filter(|item| item.state.open())
            .map(|item| item.operation)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The main key's rows stay out of reach of every dashboard session.
    #[test]
    fn a_session_never_holds_the_main_key() {
        let mut names: Vec<_> = OPERATIONS.iter().map(|row| row.name).collect();
        names.sort_unstable();
        let names = names.into_iter().map(|name| Value::String(name.into()));
        let every = Value::Object([("operations".into(), Value::Array(names.collect()))].into());
        let roles = roles(&grants::Scope::decode(&every).unwrap());
        assert_eq!(roles, ["L", "P", "R", "S", "T"]);
        let human = OPERATIONS
            .iter()
            .find(|row| row.role.human_guarded())
            .unwrap();
        assert!(!within(human.role, &roles));
        // Even a list that named the role would not reach it.
        assert!(!within(human.role, &["H", "L", "P", "R", "S", "T"]));
        let session = OPERATIONS
            .iter()
            .find(|row| row.role.code() == "S")
            .unwrap();
        assert!(within(session.role, &roles));
        assert!(!within(session.role, &["L", "R"]));
    }

    #[test]
    fn cursors_name_their_list_and_principal() {
        let mut reviews = Reviews::new().unwrap();
        let cursor = reviews.seal("operator", 20);
        assert_eq!(reviews.unseal("operator", &cursor), Ok(20));
        assert_eq!(reviews.unseal("other", &cursor), Err(Code::StaleCursor));
        assert_eq!(reviews.unseal("operator", "x"), Err(Code::StaleCursor));
        reviews.revision += 1;
        assert_eq!(reviews.unseal("operator", &cursor), Err(Code::StaleCursor));
    }
}
