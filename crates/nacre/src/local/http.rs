//! The shared JSON dispatcher and request policy for the local HTTP binding.

use hyper::{
    HeaderMap, Method, StatusCode,
    header::{self, HeaderName},
};

use super::{
    admit::{Admission, Attempt, Caller, Effect, Policy},
    auth::{Auth, Invoker, Peer, approvals, decision},
    codec::{ControlCodec, OperationCodec, Value, check_size, encode_error},
    contributor, diagnostic, grants,
    journal::{AttemptId, EffectId},
    manifest::{Role, entries::CONTROLS, schema::Code},
    objects::Reference,
    registry::{self, controls::dispatch_control},
};

const EXCHANGE: &str = "/v1/auth/exchange";
pub(super) const TICKET: &str = "/v1/auth/ticket";
const REVOKE: &str = "/v1/auth/revoke";
const SESSION_COOKIE: &str = "nacre_session";
const CSRF: HeaderName = HeaderName::from_static("x-nacre-csrf");
/// One approval by the person at the browser. The node hands it out with the
/// refusal of an unapproved request and takes it back with the same request.
const CONSENT: HeaderName = HeaderName::from_static("x-nacre-consent");
const REVIEW: HeaderName = HeaderName::from_static("x-nacre-review");
const DECISION: HeaderName = HeaderName::from_static("x-nacre-decision");
const UNATTENDED: HeaderName = HeaderName::from_static("x-nacre-unattended");
const FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
/// The Host of the private peer: the Unix socket or the Windows pipe.
pub(super) const PRIVATE_HOST: &str = "localhost";

pub(super) const JSON: &str = "application/json";

pub(super) struct Request<'a> {
    pub(super) path: &'a str,
    pub(super) length: usize,
    credential: Credential<'a>,
    decision: Option<decision::Header<'a>>,
    origin: Option<&'a str>,
}

enum Credential<'a> {
    Bearer(&'a str),
    Exchange,
    Session {
        cookie: &'a str,
        csrf: &'a str,
        consent: Option<&'a str>,
    },
}

impl<'a> Request<'a> {
    // Tests check the daemon binding without a browser origin.
    #[cfg(test)]
    pub(super) fn validate(
        method: &Method,
        version: &str,
        target: &'a str,
        headers: &'a HeaderMap,
        host: &str,
    ) -> Result<Self, Code> {
        Self::validate_with_origin(method, version, target, headers, host, None)
    }

    pub(super) fn validate_with_origin(
        method: &Method,
        version: &str,
        target: &'a str,
        headers: &'a HeaderMap,
        host: &str,
        origin: Option<&'a str>,
    ) -> Result<Self, Code> {
        if *method != Method::POST
            || version != "HTTP/1.1"
            || !target.starts_with('/')
            || target.starts_with("//")
            || target.contains(['?', '#'])
            || single(headers, header::HOST) != Some(host.as_bytes())
            || single(headers, header::ACCEPT) != Some(JSON.as_bytes())
            || single(headers, header::CONTENT_TYPE) != Some(JSON.as_bytes())
            || [
                header::TRANSFER_ENCODING,
                header::CONTENT_ENCODING,
                header::EXPECT,
                header::UPGRADE,
                header::TRAILER,
            ]
            .into_iter()
            .any(|name| headers.contains_key(name))
        {
            return Err(Code::InvalidArgument);
        }

        if headers.contains_key(header::COOKIE) && !headers.contains_key(header::ORIGIN) {
            return Err(Code::InvalidArgument);
        }
        if origin.is_none() && headers.contains_key(header::ORIGIN) {
            return Err(Code::InvalidArgument);
        }
        let length = json_length(headers)?;

        let credential = if headers.contains_key(header::ORIGIN) {
            Self::browser_credential(
                target,
                headers,
                (host != PRIVATE_HOST).then_some(origin).flatten(),
            )?
        } else {
            if origin.is_some() && (headers.contains_key(CSRF) || headers.contains_key(CONSENT)) {
                return Err(Code::InvalidArgument);
            }
            Credential::Bearer(Self::bearer(headers)?)
        };
        let approval_header = |name| {
            single(headers, name)
                .and_then(|value| std::str::from_utf8(value).ok())
                .ok_or(Code::InvalidArgument)
        };
        let decision = match (
            headers.contains_key(REVIEW),
            headers.contains_key(DECISION),
            headers.contains_key(UNATTENDED),
        ) {
            (false, false, false) => None,
            (true, false, false)
                if matches!(credential, Credential::Bearer(_)) && host == PRIVATE_HOST =>
            {
                let key = approval_header(REVIEW)?;
                grants::fingerprint(key)?;
                Some(decision::Header::Review(key))
            }
            (false, true, false) if matches!(credential, Credential::Bearer(_)) => Some(
                decision::Header::Use(decision::id(approval_header(DECISION)?)?),
            ),
            (false, false, true)
                if host == PRIVATE_HOST
                    && matches!(credential, Credential::Bearer(_))
                    && approval_header(UNATTENDED)? == "1" =>
            {
                Some(decision::Header::Unattended)
            }
            _ => return Err(Code::InvalidArgument),
        };
        Ok(Self {
            path: target,
            length,
            credential,
            decision,
            origin,
        })
    }

    fn bearer(headers: &HeaderMap) -> Result<&str, Code> {
        if headers.contains_key(header::COOKIE) {
            return Err(Code::InvalidArgument);
        }
        let bearer = single(headers, header::AUTHORIZATION)
            .and_then(|value| value.strip_prefix(b"Bearer "))
            .and_then(|secret| std::str::from_utf8(secret).ok())
            .ok_or(Code::Unauthenticated)?;
        grants::fingerprint(bearer)?;
        Ok(bearer)
    }

    /// The page is served from exactly this origin, so a browser request names
    /// it. The Host header has already matched the bound loopback address.
    fn browser_credential(
        path: &str,
        headers: &'a HeaderMap,
        origin: Option<&str>,
    ) -> Result<Credential<'a>, Code> {
        let origin = origin.ok_or(Code::InvalidArgument)?;
        if single(headers, header::ORIGIN) != Some(origin.as_bytes())
            || headers.contains_key(header::AUTHORIZATION)
            || headers.contains_key(FETCH_SITE)
                && single(headers, FETCH_SITE) != Some(b"same-origin".as_slice())
        {
            return Err(Code::InvalidArgument);
        }
        if path == EXCHANGE {
            // An older session cookie is ignored here. A page cannot leave it
            // out of a same-origin request that may set the next one.
            if headers.contains_key(CSRF) {
                return Err(Code::InvalidArgument);
            }
            return Ok(Credential::Exchange);
        }
        if matches!(path, "/v1/auth/attach" | TICKET) {
            return Err(Code::Unauthenticated);
        }
        let cookie = session_cookie(headers)?;
        let csrf = single(headers, CSRF)
            .and_then(|value| std::str::from_utf8(value).ok())
            .ok_or(Code::Unauthenticated)?;
        grants::fingerprint(cookie)?;
        grants::fingerprint(csrf)?;
        let consent = if headers.contains_key(CONSENT) {
            let consent = single(headers, CONSENT)
                .and_then(|value| std::str::from_utf8(value).ok())
                .filter(|value| grants::fingerprint(value).is_ok());
            Some(consent.ok_or(Code::InvalidArgument)?)
        } else {
            None
        };
        Ok(Credential::Session {
            cookie,
            csrf,
            consent,
        })
    }

    pub(super) fn dispatch<P: Policy + 'static>(
        self,
        admission: &Admission<P>,
        launcher: Option<Peer<'_>>,
        body: &[u8],
    ) -> Reply
    where
        P::Intent: 'static,
    {
        self.dispatch_inner(admission, launcher, body)
            .unwrap_or_else(|error| {
                error
                    .encode()
                    .map(|body| Reply::new(Some(error.code), body))
                    .unwrap_or_else(Reply::error)
            })
    }

    fn dispatch_inner<P: Policy + 'static>(
        self,
        admission: &Admission<P>,
        launcher: Option<Peer<'_>>,
        body: &[u8],
    ) -> Result<Reply, diagnostic::Error>
    where
        P::Intent: 'static,
    {
        let bearer = match self.credential {
            Credential::Bearer(bearer) => bearer,
            Credential::Exchange => return self.exchange(admission, body).map_err(Into::into),
            Credential::Session {
                cookie,
                csrf,
                consent,
            } => {
                return self.session(admission, body, cookie, csrf, consent);
            }
        };
        if self.path == super::agent_reads::ACTIVE_PATH {
            admission.auth_control(|auth| auth.check_reviewer(launcher, bearer))??;
            if self.decision.is_some() {
                return Err(Code::InvalidArgument.into());
            }
            super::codec::decode_document(body, "{}")?;
            return Ok(Reply::new(None, admission.agent_reads().encode()?));
        }
        if self.decision.is_some() && CONTROLS.iter().any(|entry| entry.path == self.path) {
            return Err(Code::InvalidArgument.into());
        }
        // Waiting requests and the page's own actions answer only the
        // dashboard's own session. As for a declared row without an owner, a
        // bearer caller (MCP and the CLI too) is checked against its live
        // grant, and only a granted one learns that the route is not found
        // here.
        if let Some(operation) = self.path.strip_prefix("/v1/").filter(|operation| {
            approvals::is_route(operation) || super::page_actions::is_route(operation)
        }) {
            admission.update(|auth, _| {
                let (principal, client) = auth.bearer_invoker(bearer)?;
                let invoking = Invoker {
                    principal: &principal,
                    client,
                };
                auth.authorize_operation(invoking, bearer, operation)
                    .map(drop)
            })??;
            return Err(Code::NotFound.into());
        }
        if self.path == TICKET {
            return self.ticket(admission, body, bearer).map_err(Into::into);
        }
        if CONTROLS.iter().any(|entry| entry.path == self.path) {
            let (code, body) = admission.auth_control(|auth| {
                let subject = match auth.bearer_invoker(bearer) {
                    Ok(subject) => Some(subject),
                    Err(Code::Unauthenticated) => None,
                    Err(code) => return Err(code),
                };
                let peer = match &subject {
                    Some((principal, client)) => Peer::Scoped(Invoker {
                        principal,
                        client: *client,
                    }),
                    None => launcher.ok_or(Code::Unauthenticated)?,
                };
                dispatch_control(auth, self.path, body, peer, Some(bearer))
            })??;
            return Ok(Reply::new(code, body));
        }

        let (principal, client) = admission.update(|auth, _| auth.bearer_invoker(bearer))??;
        let invoking = Invoker {
            principal: &principal,
            client,
        };
        let caller = Caller::Bearer {
            invoking,
            secret: bearer,
        };
        match self.decision {
            Some(decision::Header::Review(bootstrap)) => {
                admission.auth_control(|auth| auth.check_reviewer(launcher, bootstrap))??;
                let operation = self.path.strip_prefix("/v1/").ok_or(Code::NotFound)?;
                if !registry::has_owner(operation) {
                    return Err(Code::NotFound.into());
                }
                let codec = OperationCodec::new(operation)?;
                let review = admission.review_operation(
                    caller,
                    operation,
                    body,
                    initial_attempt(&codec, body)?,
                )?;
                Ok(Reply::new(None, review.encode()?))
            }
            Some(decision::Header::Use(decision)) => self.operation(
                admission,
                Caller::Decided {
                    invoking,
                    secret: bearer,
                    decision,
                },
                launcher.is_some(),
                body,
            ),
            Some(decision::Header::Unattended) => {
                // Check the policy on the node that will serve the companion.
                // A restart between discovery and the request can change it.
                if launcher.is_none() || client != super::grants::Client::Mcp {
                    return Err(Code::PermissionDenied.into());
                }
                self.operation(
                    admission,
                    Caller::Unattended {
                        invoking,
                        secret: bearer,
                    },
                    true,
                    body,
                )
            }
            None => self.operation(admission, caller, launcher.is_some(), body),
        }
    }

    /// `launched` is true only for a request on the launcher's own peer.
    fn operation<P: Policy + 'static>(
        &self,
        admission: &Admission<P>,
        caller: Caller<'_, '_, P::HumanReview>,
        launched: bool,
        body: &[u8],
    ) -> Result<Reply, diagnostic::Error>
    where
        P::Intent: 'static,
    {
        let operation = self.path.strip_prefix("/v1/").ok_or(Code::NotFound)?;
        // A custody claim answers only the launcher's own peer: the Unix
        // private socket or the Windows host pipe, never loopback TCP or a
        // dashboard session.
        if operation == super::retention::CHECK && !launched {
            return Err(Code::PermissionDenied.into());
        }
        let codec = OperationCodec::new(operation).map_err(|_| Code::NotFound)?;
        let role = codec.operation().role;
        if role.human_guarded() {
            return Err(Code::HumanActionRequired.into());
        }
        // A hosted handle uses the loopback listener only with the host's
        // localhost approval (spec 13 §6).
        if !launched {
            admission.update(|auth, _| loopback_consent(auth, &caller))??;
        }
        let value = admission.dispatch_diagnosed(
            caller,
            operation,
            body,
            initial_attempt(&codec, body)?,
        )?;
        Ok(Reply::new(None, codec.encode_result(&value)?))
    }

    fn ticket<P: Policy>(
        &self,
        admission: &Admission<P>,
        body: &[u8],
        bearer: &str,
    ) -> Result<Reply, Code> {
        let codec = control_codec(TICKET)?;
        let input = codec.decode_request(body)?;
        let origin = self.origin.ok_or(Code::Unavailable)?;
        if grants::text(&input, "origin")? != origin {
            return Err(Code::PermissionDenied);
        }
        let ticket = admission.auth_control(|auth| auth.issue_ticket(bearer, origin))??;
        Ok(Reply::new(
            None,
            codec.encode_result(&Value::Object(
                [
                    ("ticket".into(), Value::String(ticket.secret)),
                    (
                        "expires_ms".into(),
                        Value::String(ticket.expires_ms.to_string()),
                    ),
                ]
                .into(),
            ))?,
        ))
    }

    fn exchange<P: Policy>(&self, admission: &Admission<P>, body: &[u8]) -> Result<Reply, Code> {
        let codec = control_codec(EXCHANGE)?;
        let input = codec.decode_request(body)?;
        let ticket = grants::text(&input, "ticket")?;
        let origin = self.origin.ok_or(Code::Unavailable)?;
        let (session, csrf, seconds) = admission.auth_control(|auth| {
            let (session, csrf) = auth.exchange_ticket(ticket, origin)?;
            let seconds = auth.seconds_left(session.expires_ms)?;
            Ok::<_, Code>((session, csrf, seconds))
        })??;
        let mut reply = Reply::new(
            None,
            codec.encode_result(&Value::Object(
                [
                    ("id".into(), Value::String(session.id.as_str().into())),
                    ("csrf".into(), Value::String(csrf)),
                    (
                        "expires_ms".into(),
                        Value::String(session.expires_ms.to_string()),
                    ),
                ]
                .into(),
            ))?,
        );
        // The browser drops the cookie when the daemon stops accepting it.
        reply.header = Some(("Set-Cookie", set_cookie(&session.secret, seconds)));
        Ok(reply)
    }

    fn session<P: Policy + 'static>(
        &self,
        admission: &Admission<P>,
        body: &[u8],
        cookie: &str,
        csrf: &str,
        consent: Option<&str>,
    ) -> Result<Reply, diagnostic::Error>
    where
        P::Intent: 'static,
    {
        if self.path == REVOKE {
            let codec = control_codec(REVOKE)?;
            let input = codec.decode_request(body)?;
            let id = grants::text(&input, "id")?;
            admission.auth_control(|auth| auth.revoke_session(cookie, csrf, id))??;
            let mut reply = Reply::new(
                None,
                codec.encode_result(&Value::Object(
                    [("accepted".into(), Value::Bool(true))].into(),
                ))?,
            );
            reply.header = Some(("Set-Cookie", set_cookie("", 0)));
            return Ok(reply);
        }
        let (principal, client) =
            admission.auth_control(|auth| auth.session_invoker(cookie, csrf))??;
        let caller = Caller::Session {
            invoking: Invoker {
                principal: &principal,
                client,
            },
            cookie,
            csrf,
        };
        let operation = self.path.strip_prefix("/v1/").ok_or(Code::NotFound)?;
        let codec = OperationCodec::new(operation).map_err(|_| Code::NotFound)?;
        let row = codec.operation();
        // A person approves each request that can cost something, each
        // decision on someone else's request, what a contributor loop does
        // and trains on, and each change the page makes to the node's keys
        // or miner. The guard of human-only operations answers before this.
        let confirmed = row.money_sensitive
            || approvals::confirms(operation)
            || contributor::confirms(operation)
            || super::page_actions::confirms(operation);
        if confirmed && !row.role.human_guarded() {
            let Some(consent) = consent else {
                if !registry::has_owner(operation) {
                    return Err(Code::NotFound.into());
                }
                admission.preview_browser(
                    caller,
                    operation,
                    body,
                    initial_attempt(&codec, body)?,
                )?;
                let consent = admission.auth_control(|auth| {
                    let session = auth.resolve_session(cookie, csrf)?;
                    // A review this session cannot decide gets no confirmation.
                    if approvals::confirms(operation) {
                        auth.preflight_approval(&session, operation, body)?;
                    }
                    auth.open_review(&session, operation, body)
                })??;
                let mut reply = Reply::error(Code::HumanActionRequired);
                reply.header = Some(("X-Nacre-Consent", consent));
                return Ok(reply);
            };
            admission.auth_control(|auth| {
                let session = auth.resolve_session(cookie, csrf)?;
                auth.take_consent(&session, operation, body, consent)
            })??;
        } else if consent.is_some() {
            return Err(Code::InvalidArgument.into());
        }
        self.operation(admission, caller, false, body)
    }
}

fn set_cookie(secret: &str, seconds: u64) -> String {
    format!("{SESSION_COOKIE}={secret}; Path=/v1/; HttpOnly; SameSite=Strict; Max-Age={seconds}")
}

/// Other pages on 127.0.0.1 can add their own cookies to this header. Require
/// exactly one with our name.
fn session_cookie(headers: &HeaderMap) -> Result<&str, Code> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b';'))
        .filter_map(|pair| {
            pair.trim_ascii()
                .strip_prefix(SESSION_COOKIE.as_bytes())?
                .strip_prefix(b"=")
        });
    match (found.next(), found.next()) {
        (Some(value), None) => std::str::from_utf8(value).map_err(|_| Code::Unauthenticated),
        _ => Err(Code::Unauthenticated),
    }
}

pub(super) fn control_codec(path: &str) -> Result<ControlCodec, Code> {
    CONTROLS
        .iter()
        .find(|entry| entry.path == path)
        .map(ControlCodec)
        .ok_or(Code::Internal)
}

pub(super) fn single(headers: &HeaderMap, name: HeaderName) -> Option<&[u8]> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let value = values.next()?;
    values.next().is_none().then_some(value.as_bytes())
}

pub(super) fn json_length(headers: &HeaderMap) -> Result<usize, Code> {
    let length = single(headers, header::CONTENT_LENGTH).ok_or(Code::InvalidArgument)?;
    if length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
        return Err(Code::InvalidArgument);
    }
    let length = length.iter().try_fold(0_usize, |size, digit| {
        let size = size
            .checked_mul(10)
            .and_then(|size| size.checked_add(usize::from(digit - b'0')))
            .ok_or(Code::TooLarge)?;
        check_size(size)?;
        Ok::<_, Code>(size)
    })?;
    if length == 0 {
        return Err(Code::InvalidArgument);
    }
    Ok(length)
}

pub(super) fn work_filing(operation: &str) -> Option<(&'static str, &'static str)> {
    match operation {
        "work/commit" => Some(("commit", "Commitment")),
        "work/reveal" => Some(("opening", "Reveal")),
        _ => None,
    }
}

fn initial_attempt(codec: &OperationCodec, body: &[u8]) -> Result<Attempt, Code> {
    let role = codec.operation().role;
    if matches!(role, Role::R) {
        return Ok(Attempt::Read);
    }
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Internal)?;
    if let Some((field, kind)) = work_filing(codec.operation().name) {
        let input = codec.decode_request(body)?;
        let effect = match (input.get(field), input.get("commit")) {
            (Some(value), _) => Reference::from_value(value, kind)?.id(),
            // An opening the node signs itself does not exist yet: its
            // attempt names the commitment.
            (None, Some(commit)) if codec.operation().name == "work/reveal" => {
                let commit = commit
                    .as_str()
                    .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                    .ok_or(Code::InvalidArgument)?;
                super::training_host::opening::effect(*commit.as_bytes())
            }
            _ => return Err(Code::InvalidArgument),
        };
        return Ok(Attempt::Work {
            id: AttemptId(id),
            effect: EffectId(effect),
            kind: Effect::Filing,
        });
    }
    let mut effect = [0; 32];
    getrandom::fill(&mut effect).map_err(|_| Code::Internal)?;
    Ok(Attempt::Work {
        id: AttemptId(id),
        effect: EffectId(effect),
        kind: match codec.operation().name {
            "bounty/open" | "bounty/reveal" | "bounty/settle" => Effect::Filing,
            _ if matches!(role, Role::L) => Effect::Local,
            _ => Effect::Work,
        },
    })
}

fn loopback_consent<H>(auth: &Auth, caller: &Caller<'_, '_, H>) -> Result<(), Code> {
    let handle = match caller {
        Caller::Bearer { secret, .. } | Caller::Decided { secret, .. } => {
            auth.resolve_handle(secret)?
        }
        #[cfg(windows)]
        Caller::Session { cookie, csrf, .. } => auth.resolve_session(cookie, csrf)?,
        _ => return Ok(()),
    };
    match auth.hub(&handle)? {
        Some(consent) => consent.permit_loopback(),
        None => Ok(()),
    }
}

pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) body: Vec<u8>,
    /// The session cookie or a consent. Only the browser binding sets one.
    pub(super) header: Option<(&'static str, String)>,
}

impl Reply {
    fn new(code: Option<Code>, body: Vec<u8>) -> Self {
        Self {
            status: status(code),
            body,
            header: None,
        }
    }

    pub(super) fn error(code: Code) -> Self {
        Self::new(
            Some(code),
            encode_error(code, None).expect("fixed interface error envelope"),
        )
    }
}

pub(super) fn status(code: Option<Code>) -> StatusCode {
    match code {
        None => StatusCode::OK,
        Some(Code::InvalidArgument) => StatusCode::BAD_REQUEST,
        Some(Code::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
        Some(Code::Unauthenticated | Code::Expired) => StatusCode::UNAUTHORIZED,
        Some(Code::PermissionDenied | Code::HumanActionRequired) => StatusCode::FORBIDDEN,
        Some(Code::NotFound) => StatusCode::NOT_FOUND,
        Some(Code::Internal) => StatusCode::INTERNAL_SERVER_ERROR,
        Some(_) => StatusCode::CONFLICT,
    }
}
