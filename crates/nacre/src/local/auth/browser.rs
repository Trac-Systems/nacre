//! One-use dashboard tickets and CSRF-bound session grants.

use std::collections::{HashMap, hash_map::Entry};

use nacre_crypto::Net;

use super::{Auth, Client, Code, GrantId, Grants, Invoker, Issued, grants};
use crate::local::manifest::schema::{SESSION_SECONDS, TICKET_SECONDS};

struct Ticket {
    parent: GrantId,
    origin: String,
    expires_ms: u64,
}

#[derive(Default)]
pub(super) struct Tickets(HashMap<blake3::Hash, Ticket>);

pub(in crate::local) struct IssuedTicket {
    pub(in crate::local) secret: String,
    pub(in crate::local) expires_ms: u64,
}

impl Tickets {
    pub(super) fn prune(&mut self, grants: &Grants, now: u64) {
        self.0
            .retain(|_, t| now < t.expires_ms && grants.get(&t.parent).is_some());
    }

    pub(super) fn remove_revoked(&mut self, grants: &Grants) {
        self.0.retain(|_, t| grants.get(&t.parent).is_some());
    }
}

/// The one request a browser session has open for review. It names the exact
/// request bytes, so a changed term is another request.
struct Consent {
    secret: blake3::Hash,
    terms: blake3::Hash,
    expires_ms: u64,
}

#[derive(Default)]
pub(super) struct Consents(HashMap<GrantId, Consent>);

fn terms(net: Net, operation: &str, body: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&net.network_id().to_le_bytes());
    hasher.update(&net.fork_id().to_le_bytes());
    hasher.update(operation.as_bytes());
    hasher.update(&[0]);
    hasher.update(body);
    hasher.finalize()
}

fn deadline(now: u64, seconds: usize) -> Result<u64, Code> {
    now.checked_add(1000 * seconds as u64).ok_or(Code::Internal)
}

impl Auth {
    /// Releasing a browser grant also drops its private draft lease.
    pub(in crate::local) fn draft_session(
        &mut self,
        id: &GrantId,
    ) -> Result<crate::local::training_keys::Browser, Code> {
        let grant = self.grants.get_mut(id).ok_or(Code::Unauthenticated)?;
        if grant.csrf.is_none() || grant.subject.client != Client::Dashboard || grant.hub.is_some()
        {
            return Err(Code::PermissionDenied);
        }
        let browser = crate::local::training_keys::Browser {
            session: *blake3::hash(id.as_str().as_bytes()).as_bytes(),
            expires: grant.expires_ms,
        };
        if grant.draft_lease.is_none() {
            grant.draft_lease = Some(browser.hold(&self.data)?);
        }
        Ok(browser)
    }

    pub(in crate::local) fn issue_ticket(
        &mut self,
        bearer: &str,
        origin: &str,
    ) -> Result<IssuedTicket, Code> {
        let (principal, client) = self.bearer_invoker(bearer)?;
        if client != Client::Dashboard {
            return Err(Code::PermissionDenied);
        }
        let (parent, grant) = self.live_bearer(
            Invoker {
                principal: &principal,
                client,
            },
            grants::fingerprint(bearer)?,
        )?;
        let now = (self.clock)()?;
        let expires_ms = grant.expires_ms.min(deadline(now, TICKET_SECONDS)?);
        if now >= expires_ms {
            return Err(Code::Unauthenticated);
        }
        let parent = parent.clone();
        let secret =
            grants::random_secret().map_err(|e| grants::host_io(e, Code::Internal).details().1)?;
        let fingerprint = grants::fingerprint(&secret)?;
        self.tickets.prune(&self.grants, now);
        self.tickets
            .0
            .try_reserve(1)
            .map_err(|_| Code::LimitExceeded)?;
        let Entry::Vacant(slot) = self.tickets.0.entry(fingerprint) else {
            return Err(Code::Internal);
        };
        slot.insert(Ticket {
            parent,
            origin: origin.into(),
            expires_ms,
        });
        Ok(IssuedTicket { secret, expires_ms })
    }

    pub(in crate::local) fn exchange_ticket(
        &mut self,
        ticket: &str,
        origin: &str,
    ) -> Result<(Issued, String), Code> {
        let now = (self.clock)()?;
        self.tickets.prune(&self.grants, now);
        let fingerprint = grants::fingerprint(ticket)?;
        let ticket = self
            .tickets
            .0
            .get(&fingerprint)
            .ok_or(Code::Unauthenticated)?;
        if ticket.origin != origin {
            return Err(Code::Unauthenticated);
        }
        let parent = self
            .grants
            .get(&ticket.parent)
            .ok_or(Code::Unauthenticated)?;
        let invoking = Invoker {
            principal: &parent.subject.principal,
            client: parent.subject.client,
        };
        self.live(&ticket.parent, invoking)?;
        let now = (self.clock)()?;
        if now >= ticket.expires_ms {
            self.tickets.0.remove(&fingerprint);
            return Err(Code::Unauthenticated);
        }
        let session = self.grants.session(
            ticket.parent.clone(),
            deadline(now, SESSION_SECONDS)?,
            self.bootstrap,
        )?;
        self.tickets.0.remove(&fingerprint);
        Ok(session)
    }

    /// Whole seconds until an exclusive deadline, for a cookie's Max-Age.
    pub(in crate::local) fn seconds_left(&self, expires_ms: u64) -> Result<u64, Code> {
        Ok(expires_ms.saturating_sub((self.clock)()?) / 1000)
    }

    pub(in crate::local) fn resolve_session(
        &self,
        cookie: &str,
        csrf: &str,
    ) -> Result<GrantId, Code> {
        let id = self
            .grants
            .find_session(grants::fingerprint(cookie)?, grants::fingerprint(csrf)?)
            .ok_or(Code::Unauthenticated)?;
        let grant = self.grants.get(id).ok_or(Code::Unauthenticated)?;
        self.check_deadline(Some(grant.expires_ms))?;
        Ok(id.clone())
    }

    pub(in crate::local) fn session_invoker(
        &self,
        cookie: &str,
        csrf: &str,
    ) -> Result<(String, Client), Code> {
        let id = self.resolve_session(cookie, csrf)?;
        let grant = self.grants.get(&id).ok_or(Code::Unauthenticated)?;
        let invoking = Invoker {
            principal: &grant.subject.principal,
            client: grant.subject.client,
        };
        self.live(&id, invoking)?;
        Ok((invoking.principal.to_owned(), invoking.client))
    }

    pub(in crate::local) fn revoke_session(
        &mut self,
        cookie: &str,
        csrf: &str,
        target: &str,
    ) -> Result<(), Code> {
        self.session_invoker(cookie, csrf)?;
        let id = self.resolve_session(cookie, csrf)?;
        if id.as_str() != target {
            return Err(Code::PermissionDenied);
        }
        self.grants
            .revoke(&id)
            .then_some(())
            .ok_or(Code::Unauthenticated)
    }

    /// Open a request for review by the person at the browser. A session holds
    /// one review, and a new one replaces it. Nothing is reserved here.
    pub(in crate::local) fn open_review(
        &mut self,
        session: &GrantId,
        operation: &str,
        body: &[u8],
    ) -> Result<String, Code> {
        let now = (self.clock)()?;
        let grant = self.grants.get(session).ok_or(Code::Unauthenticated)?;
        let expires_ms = grant.expires_ms.min(deadline(now, TICKET_SECONDS)?);
        let secret =
            grants::random_secret().map_err(|e| grants::host_io(e, Code::Internal).details().1)?;
        let consent = Consent {
            secret: grants::fingerprint(&secret)?,
            terms: terms(self.active_net, operation, body),
            expires_ms,
        };
        let live = &self.grants;
        self.consents
            .0
            .retain(|id, held| now < held.expires_ms && live.get(id).is_some());
        self.consents
            .0
            .try_reserve(1)
            .map_err(|_| Code::LimitExceeded)?;
        self.consents.0.insert(session.clone(), consent);
        Ok(secret)
    }

    /// Consume the consent for exactly the reviewed request. A second use, an
    /// expired review, other terms and another session all read as stale.
    pub(in crate::local) fn take_consent(
        &mut self,
        session: &GrantId,
        operation: &str,
        body: &[u8],
        secret: &str,
    ) -> Result<(), Code> {
        let now = (self.clock)()?;
        let secret = grants::fingerprint(secret)?;
        let Entry::Occupied(held) = self.consents.0.entry(session.clone()) else {
            return Err(Code::StaleReference);
        };
        if held.get().secret != secret {
            return Err(Code::StaleReference);
        }
        let held = held.remove();
        (now < held.expires_ms && held.terms == terms(self.active_net, operation, body))
            .then_some(())
            .ok_or(Code::StaleReference)
    }
}
