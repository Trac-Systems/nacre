//! Daemon-side authentication for the private launcher and its scoped clients.

use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::fs::TryLockError;

use nacre_crypto::Net;
#[cfg(windows)]
use nacre_host::windows::{
    files::Name,
    lease::{Lease, Mode as LeaseMode},
    pipe::ApiServer,
};
#[cfg(unix)]
use nix::unistd::Uid;
#[cfg(unix)]
use rustix::fs::{self, Mode, OFlags};

pub(crate) use super::grants::{Client, GrantId, Issued};
#[cfg(unix)]
use super::roots::WriterLock;
use super::{
    codec::Value,
    grants::{self, Grant, Grants, Scope, Subject},
    manifest::schema::{Code, SESSION_SECONDS},
    private,
    registry::controls::{self, ControlRegistration},
    roots::Root,
};
use crate::failure::Failure;

pub(in crate::local) mod approvals;
mod archive_reads;
mod browser;
pub(in crate::local) mod decision;

#[cfg(unix)]
pub(super) type DataLock = WriterLock;
#[cfg(windows)]
pub(super) type DataLock = Lease;

const TOKEN_FILE: &str = "api.token";
const TOKEN_BYTES: u64 = 43;
#[cfg(windows)]
pub(super) const DATA_LEASE: &str = "daemon.lease";

pub(super) const OWNERS: &[ControlRegistration] = &[
    ControlRegistration::new("/v1/auth/attach", Some(Auth::attach)),
    ControlRegistration::new("/v1/auth/revoke", Some(Auth::revoke)),
    ControlRegistration::new("/v1/auth/ticket", None),
    ControlRegistration::new("/v1/auth/exchange", None),
];

/// Trusted request context. The launcher binds this identity before attachment.
/// The transport verifies the private peer before launcher authentication.
#[derive(Clone, Copy)]
pub(crate) struct Invoker<'a> {
    pub principal: &'a str,
    pub client: Client,
}

#[derive(Clone, Copy)]
pub(crate) enum Peer<'a> {
    #[cfg(unix)]
    UnixLauncher(UnixLauncher<'a>),
    #[cfg(unix)]
    HostUnix(Uid),
    #[cfg(windows)]
    HostPipe(PipeLauncher),
    /// The test network fixture daemon binds the launcher identity it selected.
    #[cfg(all(test, windows))]
    BoundPipe(Invoker<'a>),
    Scoped(Invoker<'a>),
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) struct UnixLauncher<'a> {
    uid: Uid,
    invoking: Invoker<'a>,
}

#[cfg(windows)]
#[derive(Clone, Copy)]
pub(crate) struct PipeLauncher(());

impl<'a> Peer<'a> {
    #[cfg(windows)]
    pub(super) fn from_host_pipe<C: Send + Sync + 'static>(
        stream: &ApiServer<C>,
    ) -> Result<Self, Code> {
        stream.peer().check_live().map_err(peer_error)?;
        Ok(Self::HostPipe(PipeLauncher(())))
    }

    /// The pipe peer is live-checked as for the host launcher. The fixture
    /// supplies the invoker that a Unix fixture binds to its peer UID.
    #[cfg(all(test, windows))]
    pub(super) fn from_pipe_launcher<C: Send + Sync + 'static>(
        stream: &ApiServer<C>,
        invoking: Invoker<'a>,
    ) -> Result<Self, Code> {
        stream.peer().check_live().map_err(peer_error)?;
        Ok(Self::BoundPipe(invoking))
    }

    #[cfg(unix)]
    pub(crate) fn from_unix_launcher(
        stream: &tokio::net::UnixStream,
        invoking: Invoker<'a>,
    ) -> Result<Self, Code> {
        let credentials = stream.peer_cred().map_err(peer_error)?;
        Ok(Self::UnixLauncher(UnixLauncher {
            uid: Uid::from_raw(credentials.uid()),
            invoking,
        }))
    }

    #[cfg(unix)]
    pub(super) fn from_host_unix(stream: &tokio::net::UnixStream) -> Result<Self, Code> {
        let credentials = stream.peer_cred().map_err(peer_error)?;
        Ok(Self::HostUnix(Uid::from_raw(credentials.uid())))
    }

    fn invoking(self) -> Result<Invoker<'a>, Code> {
        match self {
            #[cfg(unix)]
            Self::UnixLauncher(UnixLauncher { invoking, .. }) => Ok(invoking),
            Self::Scoped(invoking) => Ok(invoking),
            #[cfg(unix)]
            Self::HostUnix(_) => Err(Code::Unauthenticated),
            #[cfg(windows)]
            Self::HostPipe(_) => Err(Code::Unauthenticated),
            #[cfg(all(test, windows))]
            Self::BoundPipe(invoking) => Ok(invoking),
        }
    }

    fn is_launcher(self) -> bool {
        match self {
            #[cfg(unix)]
            Self::UnixLauncher(launcher) => launcher.uid == Uid::effective(),
            #[cfg(unix)]
            Self::HostUnix(uid) => uid == Uid::effective(),
            #[cfg(windows)]
            Self::HostPipe(_) => true,
            #[cfg(all(test, windows))]
            Self::BoundPipe(_) => true,
            Self::Scoped(_) => false,
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn test_launcher(invoking: Invoker<'a>) -> Self {
        Self::UnixLauncher(UnixLauncher {
            uid: Uid::effective(),
            invoking,
        })
    }

    #[cfg(all(test, windows))]
    pub(super) fn test_launcher(invoking: Invoker<'a>) -> Self {
        Self::BoundPipe(invoking)
    }

    /// The host launcher identity of a live private pipe peer.
    #[cfg(all(test, windows))]
    pub(super) fn test_host() -> Self {
        Self::HostPipe(PipeLauncher(()))
    }
}

pub(crate) struct Auth {
    data: Root,
    config: Root,
    active_net: Net,
    bootstrap: blake3::Hash,
    grants: Grants,
    archive_reads: archive_reads::ArchiveReads,
    tickets: browser::Tickets,
    consents: browser::Consents,
    /// Waiting reviews for the dashboard. They end with this instance.
    reviews: approvals::Reviews,
    /// Drawn at each start and bound into every decision review, so no
    /// decision outlives the daemon instance that reviewed it.
    instance: String,
    clock: Box<dyn Fn() -> Result<u64, Code> + Send + Sync>,
    // Hold the writer exclusion for the whole daemon instance. On Unix it is
    // an independent lock released before close.
    _data_lock: DataLock,
}

fn peer_error(error: std::io::Error) -> Code {
    grants::host_io(error, Code::Unauthenticated).details().1
}

impl Auth {
    pub(super) fn start(data: &Root, config: Root, active_net: Net) -> Result<Self, Code> {
        let lock = Self::lock_data_for_start(data, &config).map_err(|error| error.details().1)?;
        Self::start_locked(data, config, active_net, lock).map_err(|error| error.details().1)
    }

    #[cfg(test)]
    pub(super) fn lock_data(data: &Root, config: &Root) -> Result<DataLock, Code> {
        Self::lock_data_for_start(data, config).map_err(|error| error.details().1)
    }

    pub(super) fn lock_data_for_start(data: &Root, config: &Root) -> Result<DataLock, Failure> {
        let denied = |error| grants::host_io(error, Code::PermissionDenied);
        private::check_private_dir(data).map_err(denied)?;
        private::check_private_dir(config).map_err(denied)?;
        config.check_outside(&[data]).map_err(denied)?;

        Self::acquire_data_lock(data)
    }

    #[cfg(unix)]
    fn acquire_data_lock(data: &Root) -> Result<DataLock, Failure> {
        let lock = fs::openat(
            data.launcher_dir(),
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| Failure::startup_io(error.into(), Code::Internal.into()))?;
        let lock = WriterLock::acquire(lock.into()).map_err(|error| match error {
            TryLockError::WouldBlock => Code::Busy.into(),
            TryLockError::Error(error) => Failure::startup_io(error, Code::Internal.into()),
        })?;
        Ok(lock)
    }
    #[cfg(windows)]
    fn acquire_data_lock(data: &Root) -> Result<DataLock, Failure> {
        // The lifetime lock is in the reserved grants directory. Publication
        // takes the separate redo root writer lease only for the update.
        let fail = |error| grants::host_io(error, Code::Unavailable);
        let grants = data.storage_root("grants", true).map_err(fail)?;
        let name = Name::text(DATA_LEASE).map_err(fail)?;
        Lease::try_acquire(grants.directory(), &name, LeaseMode::Exclusive)
            .map_err(fail)?
            .ok_or_else(|| Code::Busy.into())
    }

    pub(super) fn start_locked(
        data: &Root,
        config: Root,
        active_net: Net,
        lock: DataLock,
    ) -> Result<Self, Failure> {
        let token =
            grants::random_secret().map_err(|error| grants::host_io(error, Code::Internal))?;
        let bootstrap = grants::fingerprint(&token).map_err(|_| Code::Internal)?;
        private::replace_bootstrap(data, TOKEN_FILE, token.as_bytes())
            .map_err(|error| grants::host_io(error, Code::Internal))?;
        let instance = grants::random_secret()
            .map_err(|error| grants::host_io(error, Code::Internal))
            .and_then(|secret| Ok(grants::fingerprint(&secret)?.to_hex().to_string()))?;
        let mut grants = Grants::default();
        let archive_reads = archive_reads::ArchiveReads::load(data, &mut grants, bootstrap)?;
        Ok(Self {
            data: data.clone(),
            config,
            active_net,
            bootstrap,
            grants,
            archive_reads,
            tickets: browser::Tickets::default(),
            consents: browser::Consents::default(),
            reviews: approvals::Reviews::new()?,
            instance,
            clock: Box::new(unix_ms),
            _data_lock: lock,
        })
    }

    /// The bootstrap credential stays inside the trusted CLI launcher.
    #[cfg(test)]
    pub(super) fn read_bootstrap(data: &Root) -> Result<String, Code> {
        Self::read_bootstrap_for_request(data).map_err(|failure| failure.details().1)
    }

    pub(super) fn read_bootstrap_for_request(data: &Root) -> Result<String, Failure> {
        private::check_private_dir(data)
            .map_err(|error| grants::host_io(error, Code::PermissionDenied))?;
        let bytes = private::read(data, TOKEN_FILE, TOKEN_BYTES).map_err(|error| {
            match error.kind() {
                #[cfg(unix)]
                std::io::ErrorKind::NotFound => Failure::input_io(error),
                #[cfg(windows)]
                std::io::ErrorKind::NotFound => Code::MissingData.into(),
                // Invalid ownership or mode makes the token untrusted.
                std::io::ErrorKind::PermissionDenied if error.raw_os_error().is_none() => {
                    Code::Unauthenticated.into()
                }
                _ => grants::host_io(error, Code::Unauthenticated),
            }
        })?;
        let secret = String::from_utf8(bytes).map_err(|_| Code::Unauthenticated)?;
        grants::fingerprint(&secret)?;
        Ok(secret)
    }

    pub(crate) fn set_active_net(&mut self, active_net: Net) {
        self.active_net = active_net;
    }

    pub(super) fn active_net(&self) -> Net {
        self.active_net
    }

    /// The host configuration and data roots and the daemon's clock, where a
    /// test plays the person who approves a request on the host console.
    #[cfg(test)]
    pub(super) fn host_console(&self) -> Result<(Root, Root, u64), Code> {
        Ok((self.config.clone(), self.data.clone(), (self.clock)()?))
    }

    pub(super) fn replace_grant_policy(&mut self, bytes: &[u8]) -> Result<(), Code> {
        private::check_private_dir(&self.config)
            .map_err(|error| grants::host_io(error, Code::PermissionDenied).details().1)?;
        private::replace(&self.config, grants::POLICY_FILE, bytes)
            .map_err(|error| grants::host_io(error, Code::Internal).details().1)?;
        #[cfg(unix)]
        self.config
            .launcher_dir()
            .sync_all()
            .map_err(|error| grants::host_io(error, Code::Internal).details().1)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_test_clock(&mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) {
        self.clock = Box::new(move || Ok(clock()));
    }

    /// The listener hands off a bounded body and trusted authentication
    /// context after validating method, framing and credential headers.
    pub(crate) fn dispatch(
        &mut self,
        path: &str,
        raw: &[u8],
        peer: Peer<'_>,
        bearer: Option<&str>,
    ) -> Result<Vec<u8>, Code> {
        controls::dispatch_control(self, path, raw, peer, bearer).map(|(_, body)| body)
    }

    fn is_bootstrap(&self, peer: Peer<'_>, fingerprint: blake3::Hash) -> bool {
        peer.is_launcher() && fingerprint == self.bootstrap
    }

    fn attach(
        &mut self,
        input: Value,
        peer: Peer<'_>,
        credential: blake3::Hash,
    ) -> Result<Value, Code> {
        if !self.is_bootstrap(peer, credential) {
            return Err(Code::Unauthenticated);
        }
        let subject = Subject::decode(&input)?;
        match peer {
            #[cfg(unix)]
            Peer::HostUnix(_) => {
                let approved = super::launcher::Launcher::subject(&self.config, subject.client)?;
                if approved != subject {
                    return Err(Code::PermissionDenied);
                }
            }
            #[cfg(windows)]
            Peer::HostPipe(_) => {
                let approved = grants::launcher_subject(&self.config, subject.client)
                    .map_err(|error| error.details().1)?;
                if approved != subject {
                    return Err(Code::PermissionDenied);
                }
            }
            _ => Self::check_invoker(peer.invoking()?, &subject)?,
        }
        self.check_net(&subject)?;
        let seconds = u64::from(grants::number(&input, "seconds")?);
        let scope = Scope::decode(&input)?;
        let durable = seconds == 0
            && subject.client == Client::Cli
            && scope.names().eq([super::retention::CHECK]);
        if !durable && !(1..=SESSION_SECONDS as u64).contains(&seconds) {
            return Err(Code::InvalidArgument);
        }
        grants::check_policy(&self.config, &subject, &scope)?;
        // Bind the host's live consent, if any, to this attachment.
        let hub = super::hub::consent(&self.config, &subject)?.map(|consent| consent.id);
        let now = (self.clock)()?;
        let expires_ms = if durable {
            if hub.is_some() {
                return Err(Code::PermissionDenied);
            }
            archive_reads::ACTIVE_UNTIL_REVOKED
        } else {
            now.checked_add(1000 * seconds).ok_or(Code::Internal)?
        };
        self.grants.prune(now);
        self.tickets.prune(&self.grants, now);
        let issued = self
            .grants
            .issue(subject.clone(), scope, expires_ms, self.bootstrap)?;
        if durable && let Err(error) = self.archive_reads.issue(&self.data, &issued, &subject) {
            self.grants.revoke(&issued.id);
            return Err(error);
        }
        if let Some(grant) = self.grants.get_mut(&issued.id) {
            grant.hub = hub;
        }
        Ok(Value::Object(
            [
                ("id".into(), Value::String(issued.id.as_str().into())),
                ("handle".into(), Value::String(issued.secret)),
                (
                    "expires_ms".into(),
                    Value::String(issued.expires_ms.to_string()),
                ),
            ]
            .into(),
        ))
    }

    fn revoke(
        &mut self,
        input: Value,
        peer: Peer<'_>,
        credential: blake3::Hash,
    ) -> Result<Value, Code> {
        let target = GrantId::from_wire(grants::text(&input, "id")?);
        if !self.is_bootstrap(peer, credential) {
            let (own, _) = self.live_bearer(peer.invoking()?, credential)?;
            if *own != target {
                return Err(Code::PermissionDenied);
            }
        }
        self.archive_reads.revoke(&self.data, &target)?;
        let watched = self.watched_handles();
        if !self.grants.revoke(&target) {
            return Err(Code::NotFound);
        }
        self.tickets.remove_revoked(&self.grants);
        // Requests the revoked handle asked end, with any decision on them.
        self.end_revoked(watched)?;
        Ok(Value::Object(
            [("accepted".into(), Value::Bool(true))].into(),
        ))
    }

    fn check_invoker(invoking: Invoker<'_>, subject: &Subject) -> Result<(), Code> {
        if invoking.client != subject.client || invoking.principal != subject.principal {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    fn check_net(&self, subject: &Subject) -> Result<(), Code> {
        if subject.net != self.active_net {
            return Err(Code::WrongBranch);
        }
        Ok(())
    }

    fn live(&self, id: &GrantId, invoking: Invoker<'_>) -> Result<&Grant, Code> {
        let grant = self.grants.get(id).ok_or(Code::Unauthenticated)?;
        self.check_deadline(Some(grant.expires_ms))?;
        Self::check_invoker(invoking, &grant.subject)?;
        self.check_net(&grant.subject)?;
        grants::check_policy(&self.config, &grant.subject, &grant.scope)?;
        Ok(grant)
    }

    fn live_bearer(
        &self,
        invoking: Invoker<'_>,
        fingerprint: blake3::Hash,
    ) -> Result<(&GrantId, &Grant), Code> {
        let id = self.grants.find(fingerprint).ok_or(Code::Unauthenticated)?;
        Ok((id, self.live(id, invoking)?))
    }

    /// Check the live handle and named scope for effect admission.
    /// The returned ID binds a job to the same live handle.
    pub(super) fn authorize_operation(
        &self,
        invoking: Invoker<'_>,
        bearer: &str,
        operation: &str,
    ) -> Result<GrantId, Code> {
        let id = self.resolve_handle(bearer)?;
        self.authorize_job(&id, invoking, operation)?;
        Ok(id)
    }

    /// Resolve a bearer to an internal ID. The lookup alone conveys no scope.
    pub(super) fn resolve_handle(&self, bearer: &str) -> Result<GrantId, Code> {
        self.grants
            .find(grants::fingerprint(bearer)?)
            .cloned()
            .ok_or(Code::Unauthenticated)
    }

    /// HTTP clients prove possession of a handle. The subject comes from the
    /// daemon's grant state, and admission rechecks it before starting work.
    pub(super) fn bearer_invoker(&self, bearer: &str) -> Result<(String, Client), Code> {
        let id = self.resolve_handle(bearer)?;
        let grant = self.grants.get(&id).ok_or(Code::Unauthenticated)?;
        self.check_deadline(Some(grant.expires_ms))?;
        self.check_net(&grant.subject)?;
        Ok((grant.subject.principal.clone(), grant.subject.client))
    }

    /// Background work uses the ID captured at authorization time and must
    /// check it again before each use. An ID is never a bearer credential.
    pub(super) fn authorize_job(
        &self,
        id: &GrantId,
        invoking: Invoker<'_>,
        operation: &str,
    ) -> Result<u64, Code> {
        let grant = self.live(id, invoking)?;
        grant.scope.authorize(operation)?;
        Ok(grant.expires_ms)
    }

    /// Check a live handle, then the standing grants.json row of its
    /// subject, for every named operation.
    pub(super) fn authorize_standing(
        &self,
        id: &GrantId,
        invoking: Invoker<'_>,
        operations: &[&str],
    ) -> Result<(), Code> {
        let grant = self.live(id, invoking)?;
        grants::check_standing(&self.config, &grant.subject, operations)
    }

    pub(super) fn grant_status(&self, id: &GrantId) -> Result<Value, Code> {
        let grant = self.grants.get(id).ok_or(Code::Unauthenticated)?;
        Ok(super::daemon::object([
            (
                "operations",
                Value::Array(
                    grant
                        .scope
                        .names()
                        .map(|name| Value::String(name.into()))
                        .collect(),
                ),
            ),
            ("expires_ms", Value::String(grant.expires_ms.to_string())),
        ]))
    }

    pub(super) fn checked_status(
        &self,
        id: &GrantId,
        operation: &str,
        payout: Option<nacre_codec::Hash>,
    ) -> Option<&super::diagnostic::Checked> {
        let grant = self.grants.get(id)?;
        self.check_deadline(Some(grant.expires_ms)).ok()?;
        let (saved_payout, checked) = grant.checked.get(operation)?;
        (payout == *saved_payout).then_some(checked)
    }

    pub(super) fn remember_status(
        &mut self,
        id: &GrantId,
        operation: &'static str,
        payout: Option<nacre_codec::Hash>,
        checked: super::diagnostic::Checked,
    ) {
        if let Some(grant) = self.grants.get_mut(id) {
            grant.checked.insert(operation, (payout, checked));
        }
    }

    /// The live host consent of a handle. A handle attached without
    /// consent stays standalone only while its subject has none. A withdrawn
    /// or replaced consent, or one recorded after attach, needs a reattach.
    pub(super) fn hub(&self, id: &GrantId) -> Result<Option<super::hub::Consent>, Code> {
        let grant = self.grants.get(id).ok_or(Code::Unauthenticated)?;
        let live = super::hub::consent(&self.config, &grant.subject)?;
        match (grant.hub, live) {
            (None, None) => Ok(None),
            (Some(bound), Some(live)) if live.id == bound => Ok(Some(live)),
            _ => Err(Code::PermissionDenied),
        }
    }

    pub(super) fn check_reviewer(
        &self,
        peer: Option<Peer<'_>>,
        bootstrap: &str,
    ) -> Result<(), Code> {
        let fingerprint = grants::fingerprint(bootstrap)?;
        peer.is_some_and(|peer| self.is_bootstrap(peer, fingerprint))
            .then_some(())
            .ok_or(Code::Unauthenticated)
    }

    pub(super) fn decision_review(
        &self,
        handle: &GrantId,
        operation: &str,
        body: &[u8],
        height: super::units::WorkHeight,
        attempt: super::admit::Attempt,
        mut checked: serde_json::Value,
    ) -> Result<decision::Review, Code> {
        let grant = self.grants.get(handle).ok_or(Code::Unauthenticated)?;
        let scope =
            grants::approved_scope(&self.config, &grant.subject).map_err(Failure::request_code)?;
        scope.authorize(operation)?;
        checked["host_scope"] = serde_json::json!(scope.names().collect::<Vec<_>>());
        if let Some(consent) = self.hub(handle)? {
            consent.caps(height)?;
            checked["host_consent"] = consent.review();
        } else {
            checked["host_consent"] = serde_json::Value::Null;
        }
        Ok(
            decision::Review::new(&self.data, &grant.subject, operation, body, checked)?
                .bound_to(&self.instance)
                .for_attempt(attempt),
        )
    }

    /// The attempt a redemption starts: the reviewed one for work.
    pub(super) fn reviewed_attempt(
        &self,
        id: &str,
        fresh: super::admit::Attempt,
    ) -> Result<super::admit::Attempt, Code> {
        decision::reviewed_attempt(&self.config, id, fresh)
    }

    pub(super) fn take_decision(
        &mut self,
        id: &str,
        binding: decision::Binding,
    ) -> Result<u64, Code> {
        // Reviews whose grant changed or ended give up their decisions first.
        self.sweep_reviews()?;
        let deadline = decision::take(&self.config, id, binding, &self.clock)?;
        self.review_used(id);
        Ok(deadline)
    }

    /// Sample the daemon clock at the handoff while the admission lock is held.
    /// A locally reviewed human request has no handle deadline.
    pub(super) fn check_deadline(&self, expires_ms: Option<u64>) -> Result<(), Code> {
        if let Some(expires_ms) = expires_ms
            && (self.clock)()? >= expires_ms
        {
            return Err(Code::Unauthenticated);
        }
        Ok(())
    }

    /// Trusted derivation for later session and effect owners. Every child
    /// inherits the same policy bindings and exclusive deadline.
    pub(crate) fn derive(&mut self, invoking: Invoker<'_>, parent: &str) -> Result<Issued, Code> {
        let (id, _) = self.live_bearer(invoking, grants::fingerprint(parent)?)?;
        self.grants.derive(id.clone(), self.bootstrap)
    }

    /// One authorization below a live grant, as background work holds.
    #[cfg(test)]
    pub(super) fn derive_id(&mut self, parent: &GrantId) -> Result<GrantId, Code> {
        Ok(self.grants.derive(parent.clone(), self.bootstrap)?.id)
    }
}

pub(super) fn unix_ms() -> Result<u64, Code> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Code::Internal)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| Code::Internal)
}

#[cfg(all(test, unix))]
mod tests;
