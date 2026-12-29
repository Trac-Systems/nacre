//! The loopback listener and its HTTP handling.
//!
//! Requests are read with the local binding's head reader and bounds. Every
//! reply closes its connection. A generation streams as server-sent events,
//! chunked on HTTP/1.1. A client that closes its connection cancels its
//! generation at the next ID, or its wait for the generation turn.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hyper::{HeaderMap, Method, StatusCode, header};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket},
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinSet,
    time::timeout,
};

use super::super::{
    admit::Admission,
    chat::{Engine, Limit, Plan, Sink},
    connection::{Head, read_head},
    daemon::Node,
    http::single,
    manifest::{
        OPERATIONS,
        schema::{Code, JSON_BYTES},
    },
    roots::Root,
    stable::{Refusal, Selection, Source},
};
use super::{
    LATEST, MODEL, MODELS, key,
    reply::{self, ApiError, Meta, Phase, Usage},
    request::{self, ChatRequest},
    stream::Deltas,
};

const MAX_CONNECTIONS: usize = 8;
/// Requests that may wait behind the one running generation.
pub(in crate::local) const QUEUE: usize = 4;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const EVENTS: usize = 64;
/// The plan's principal label. The adapter records no job under it.
const PRINCIPAL: &str = "openai";

pub(super) struct Listener {
    tcp: TcpListener,
    port: u16,
}

impl Listener {
    /// Bind 127.0.0.1 only. Any other address is refused before a socket opens.
    pub(super) async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let addr = match addr {
            SocketAddr::V4(addr) if *addr.ip() == Ipv4Addr::LOCALHOST => addr,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the OpenAI-compatible listener binds 127.0.0.1 only",
                ));
            }
        };
        let socket = TcpSocket::new_v4()?;
        // Windows lets SO_REUSEADDR take over a bound port, so keep it Unix.
        #[cfg(unix)]
        socket.set_reuseaddr(true)?;
        socket.bind(addr.into())?;
        let tcp = socket.listen(128)?;
        let port = tcp.local_addr()?.port();
        Ok(Self { tcp, port })
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    pub(super) async fn serve(self, server: Arc<Server>, mut stop: watch::Receiver<bool>) {
        let mut connections = JoinSet::new();
        loop {
            let accepting = connections.len() < MAX_CONNECTIONS;
            let failed = tokio::select! {
                _ = stop.wait_for(|stopping| *stopping) => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => false,
                accepted = self.tcp.accept(), if accepting => match accepted {
                    Ok((stream, _)) => {
                        connections.spawn(Arc::clone(&server).connection(stream));
                        false
                    }
                    Err(_) => true,
                },
            };
            // Descriptor exhaustion and similar refusals recover without a busy loop.
            if failed {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
        drop(self.tcp);
        while connections.join_next().await.is_some() {}
    }
}

pub(super) struct Server {
    admission: Arc<Admission<Node>>,
    data: Root,
    hosts: [String; 2],
    slots: AtomicUsize,
    #[cfg(test)]
    pub(super) after_generation: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

enum Route {
    Models,
    Model(String),
    Chat,
    Unknown,
}

impl Server {
    pub(super) fn new(admission: Arc<Admission<Node>>, data: Root, port: u16) -> Self {
        Self {
            admission,
            data,
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            slots: AtomicUsize::new(0),
            #[cfg(test)]
            after_generation: Default::default(),
        }
    }

    /// Serve one connection: one request and its reply.
    pub(super) async fn connection<S>(self: Arc<Self>, stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);
        // Malformed or incomplete heads close silently, as on the local binding.
        let Ok(Ok(head)) = timeout(HEAD_TIMEOUT, read_head(&mut reader)).await else {
            return;
        };
        let response = Response {
            write: &mut write,
            chunked: head.version == "HTTP/1.1",
        };
        let _ = self.respond(head, reader, response).await;
        let _ = timeout(WRITE_TIMEOUT, write.shutdown()).await;
    }

    async fn respond<R, W>(
        &self,
        head: Head,
        reader: BufReader<R>,
        mut response: Response<'_, W>,
    ) -> io::Result<()>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Unpin,
    {
        if let Err(error) = self.check(&head) {
            return response.error(&error).await;
        }
        let route = match (&head.method, head.target.as_str()) {
            (&Method::GET, "/v1/models") => Route::Models,
            (&Method::GET, path) => match path.strip_prefix("/v1/models/") {
                Some(id) => Route::Model(id.into()),
                None => Route::Unknown,
            },
            (&Method::POST, "/v1/chat/completions") => Route::Chat,
            _ => Route::Unknown,
        };
        if !self.authenticated(&head.headers) {
            return response.error(&ApiError::unauthenticated()).await;
        }
        if matches!(route, Route::Models | Route::Model(_))
            && let Err(error) = bodyless(&head.headers)
        {
            return response.error(&error).await;
        }
        match route {
            Route::Models => {
                let mut models = Vec::new();
                for alias in MODELS {
                    models.push(reply::model(alias, self.selection(alias).await));
                }
                response.json(200, &reply::models(models), "").await
            }
            Route::Model(id) if MODELS.contains(&id.as_str()) => {
                let alias = if id == MODEL { MODEL } else { LATEST };
                let body = reply::model(alias, self.selection(alias).await)
                    .to_string()
                    .into_bytes();
                response.json(200, &body, "").await
            }
            Route::Model(id) => response.error(&ApiError::model_not_found(&id)).await,
            // This listener runs no local operation. One reserved for a person
            // at the private terminal answers as it does on the local binding.
            Route::Unknown if head.method == Method::POST && human_only(&head.target) => {
                response.error(&ApiError::human_only()).await
            }
            Route::Unknown => {
                let error = ApiError::unknown_url(head.method.as_str(), &head.target);
                response.error(&error).await
            }
            Route::Chat => self.chat(&head, reader, response).await,
        }
    }

    /// Refuse other hosts (DNS rebinding) and any browser context.
    fn check(&self, head: &Head) -> Result<(), ApiError> {
        let host =
            single(&head.headers, header::HOST).and_then(|host| std::str::from_utf8(host).ok());
        if !host.is_some_and(|host| self.hosts.iter().any(|own| own.eq_ignore_ascii_case(host))) {
            return Err(ApiError::host());
        }
        if head.headers.contains_key(header::ORIGIN) {
            return Err(ApiError::browser("Origin"));
        }
        if head.headers.contains_key(header::COOKIE) {
            return Err(ApiError::browser("Cookie"));
        }
        if !head.target.starts_with('/') || head.target.contains(['?', '#']) {
            return Err(ApiError::invalid(
                "Query strings and absolute URLs are not supported.",
            ));
        }
        if [header::TRANSFER_ENCODING, header::CONTENT_ENCODING]
            .into_iter()
            .any(|name| head.headers.contains_key(name))
        {
            return Err(ApiError::invalid(
                "Send the body with a Content-Length and no transfer or content encoding.",
            ));
        }
        Ok(())
    }

    /// The bearer must equal the key file's current key. Reading it on every
    /// request makes a rotation take effect at once.
    fn authenticated(&self, headers: &HeaderMap) -> bool {
        // The scheme name is case-insensitive (RFC 9110 §11.1).
        let Some(presented) = single(headers, header::AUTHORIZATION)
            .and_then(|value| value.split_at_checked(7))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(b"Bearer "))
            .map(|(_, presented)| presented)
        else {
            return false;
        };
        matches!(key::read(&self.data), Ok(Some(expected)) if key::matches(&expected, presented))
    }

    /// The Selection a request for `alias` would resolve now.
    async fn selection(&self, alias: &'static str) -> Result<Selection, Refusal> {
        let admission = Arc::clone(&self.admission);
        let source = if alias == MODEL {
            Source::Stable
        } else {
            Source::Latest
        };
        tokio::task::spawn_blocking(move || {
            admission
                .update(|auth, node| node.15.select(&node.0, auth.active_net(), source))
                .map_err(Refusal::Code)
                .and_then(|selection| selection)
        })
        .await
        .unwrap_or(Err(Refusal::Code(Code::Internal)))
    }

    /// Requests holding a queue place, running or waiting.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.slots.load(Ordering::SeqCst)
    }

    fn slot(&self) -> Option<Slot<'_>> {
        self.slots
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken <= QUEUE).then_some(taken + 1)
            })
            .ok()
            .map(|_| Slot(&self.slots))
    }

    async fn chat<R, W>(
        &self,
        head: &Head,
        mut reader: BufReader<R>,
        mut response: Response<'_, W>,
    ) -> io::Result<()>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Unpin,
    {
        let length = match content_length(&head.headers) {
            Ok(length) => length,
            Err(error) => return response.error(&error).await,
        };
        if single(&head.headers, header::EXPECT)
            .is_some_and(|expect| expect.eq_ignore_ascii_case(b"100-continue"))
        {
            response.send(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let mut body = Vec::new();
        if body.try_reserve_exact(length).is_err() {
            return response
                .error(&ApiError::from_code(Code::LimitExceeded, Phase::Generation))
                .await;
        }
        body.resize(length, 0);
        match timeout(BODY_TIMEOUT, reader.read_exact(&mut body)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let Some(_slot) = self.slot() else {
            return response.error(&ApiError::busy(QUEUE)).await;
        };
        let request = request::parse(&body);
        drop(body);
        let request = match request {
            Ok(request) => request,
            Err(error) => return response.error(&error).await,
        };
        let cancel = Arc::new(Cancel::default());
        let watcher = tokio::spawn(watch_disconnect(reader, Arc::clone(&cancel)));
        let result = self.generate(request, &cancel, response).await;
        watcher.abort();
        result
    }

    async fn generate<W: AsyncWrite + Unpin>(
        &self,
        request: ChatRequest,
        cancel: &Arc<Cancel>,
        mut response: Response<'_, W>,
    ) -> io::Result<()> {
        let ChatRequest {
            model: alias,
            chat,
            default_limit,
            stream,
            include_usage,
        } = request;
        let admission = Arc::clone(&self.admission);
        // Resolve under the admission lock, off the listener's thread.
        let prepared = tokio::task::spawn_blocking(move || {
            admission
                .update(|auth, node| {
                    node.6.check_open()?;
                    Ok(
                        Plan::resolve(node, auth.active_net(), PRINCIPAL, &chat).map(|mut plan| {
                            if default_limit {
                                plan.extend_to_context();
                            }
                            (plan, node.15.engine())
                        }),
                    )
                })
                .and_then(|prepared| prepared)
                .map_err(Refusal::Code)
                .and_then(|prepared| prepared)
        })
        .await
        .unwrap_or(Err(Refusal::Code(Code::Internal)));
        // An unavailable selection fails before generation, with nothing
        // substituted.
        let (plan, engine) = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => return response.error(&ApiError::selection(refusal)).await,
        };
        let Engine {
            tokenizer,
            model,
            turn,
        } = engine;
        // One generation at a time, shared with chat/complete jobs.
        let turn = tokio::select! {
            turn = turn.lock_owned() => turn,
            () = cancel.wait() => return Ok(()),
        };
        let plan = Arc::new(plan);
        let meta = Meta {
            id: random_id(),
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            model: alias,
            fingerprint: hex(plan.selection().fingerprint()),
            selection: reply::selection_json(plan.selection()),
        };
        let (ready, started) = oneshot::channel();
        let (events, mut generated) = mpsc::channel(EVENTS);
        #[cfg(test)]
        let after_generation = self.after_generation.lock().unwrap().take();
        let mut job = {
            let admission = Arc::clone(&self.admission);
            let plan = Arc::clone(&plan);
            let cancel = Arc::clone(cancel);
            let tokenizer = Arc::clone(&tokenizer);
            let limit = if default_limit {
                Limit::Fit
            } else {
                Limit::Exact
            };
            tokio::task::spawn_blocking(move || {
                let _turn = turn;
                let check = || {
                    if cancel.is_set() {
                        return Err(Code::Cancelled);
                    }
                    // Track the pinned selection while generating: an
                    // orphan or a new cut stops the reply, never swaps it.
                    check_selection(&admission, &plan)
                };
                let mut sink = Forward {
                    ready: Some(ready),
                    events: stream.then_some(events),
                };
                let generation = plan.generate(&model, limit, check, &mut sink)?;
                #[cfg(test)]
                if let Some(after_generation) = after_generation {
                    after_generation();
                }
                let parsed = plan.parse_output(&tokenizer, &generation);
                Ok::<_, Code>((generation, parsed))
            })
        };
        if !stream {
            let outcome = job.await.unwrap_or(Err(Code::Internal));
            if cancel.is_set() {
                return Ok(());
            }
            return match outcome {
                Ok((generation, Ok(parsed))) => {
                    let usage = Usage::of(plan.prompt_len(), &generation.ids);
                    let body = meta.completion(&parsed, &usage);
                    match check_selection(&self.admission, &plan) {
                        Ok(()) => response.json(200, &body, "").await,
                        Err(code) => {
                            response
                                .error(&ApiError::from_code(code, Phase::Generation))
                                .await
                        }
                    }
                }
                Ok((_, Err(code))) => {
                    response
                        .error(&ApiError::from_code(code, Phase::Output))
                        .await
                }
                Err(code) => {
                    response
                        .error(&ApiError::from_code(code, Phase::Generation))
                        .await
                }
            };
        }
        // Failures before generation starts keep their HTTP status.
        if started.await.is_err() {
            let outcome = job.await.unwrap_or(Err(Code::Internal));
            if cancel.is_set() {
                return Ok(());
            }
            let code = outcome.err().unwrap_or(Code::Internal);
            return response
                .error(&ApiError::from_code(code, Phase::Generation))
                .await;
        }
        let check = || check_selection(&self.admission, &plan);
        let (mut events, mut stopped) = response
            .start_events(
                &meta.role_chunk(include_usage),
                cancel,
                &mut generated,
                &mut job,
                check,
            )
            .await?;
        let mut deltas = Deltas::new(tokenizer);
        let mut fed = 0;
        let mut alive = true;
        while stopped.is_none()
            && let Some(id) = generated.recv().await
        {
            if let Err(code) = check() {
                stopped = Some(code);
                break;
            }
            fed += 1;
            if let Some(delta) = deltas.push(id) {
                alive = events
                    .send(&meta.delta_chunk(&delta, include_usage))
                    .await
                    .is_ok();
            }
            if !alive {
                cancel.set();
                break;
            }
        }
        generated.close();
        let outcome = job.await.unwrap_or(Err(Code::Internal));
        if !alive || cancel.is_set() {
            return Ok(());
        }
        let failure = match stopped.map_or(outcome, Err) {
            Ok((generation, Ok(parsed))) => 'complete: {
                // The generator returns its final ID without feeding it back.
                for &id in generation.ids.get(fed..).unwrap_or_default() {
                    if let Some(delta) = deltas.push(id) {
                        if let Err(code) = check() {
                            break 'complete Some(ApiError::from_code(code, Phase::Generation));
                        }
                        events
                            .send(&meta.delta_chunk(&delta, include_usage))
                            .await?;
                    }
                }
                if deltas.matches(&parsed) {
                    if !parsed.calls.is_empty() {
                        if let Err(code) = check() {
                            break 'complete Some(ApiError::from_code(code, Phase::Generation));
                        }
                        events
                            .send(&meta.calls_chunk(&parsed.calls, include_usage))
                            .await?;
                    }
                    let finish = meta.finish_chunk(parsed.finish, include_usage);
                    let usage = include_usage.then(|| {
                        let usage = Usage::of(plan.prompt_len(), &generation.ids);
                        meta.usage_chunk(&usage)
                    });
                    if let Err(code) = check() {
                        break 'complete Some(ApiError::from_code(code, Phase::Generation));
                    }
                    events
                        .send_all(
                            std::iter::once(finish.as_slice())
                                .chain(usage.as_deref())
                                .chain([b"[DONE]".as_slice()]),
                        )
                        .await?;
                    return events.finish().await;
                } else {
                    Some(ApiError::from_code(Code::Internal, Phase::Generation))
                }
            }
            Ok((_, Err(code))) => Some(ApiError::from_code(code, Phase::Output)),
            Err(code) => Some(ApiError::from_code(code, Phase::Generation)),
        };
        if let Some(error) = failure {
            events.send(&error.body()).await?;
        }
        events.send(b"[DONE]").await?;
        events.finish().await
    }
}

fn check_selection(admission: &Admission<Node>, plan: &Plan) -> Result<(), Code> {
    admission.update(|_, node| {
        node.6.check_open()?;
        plan.reopen(node).map(drop)
    })?
}

fn content_length(headers: &HeaderMap) -> Result<usize, ApiError> {
    let length = single(headers, header::CONTENT_LENGTH)
        .ok_or_else(|| ApiError::invalid("A single Content-Length header is required."))?;
    if length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
        return Err(ApiError::invalid(
            "Content-Length must be a decimal byte count.",
        ));
    }
    match decimal(length).ok_or_else(too_large)? {
        0 => Err(ApiError::invalid("The request body is empty.")),
        length if length > JSON_BYTES => Err(too_large()),
        length => Ok(length),
    }
}

/// Discovery reads no body. A declared decimal length over the local request
/// limit gets the chat route's bounded refusal before any release is
/// selected. A request without one, or with a smaller one, is unchanged.
fn bodyless(headers: &HeaderMap) -> Result<(), ApiError> {
    let excess = headers
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .map(|value| value.as_bytes())
        .filter(|length| !length.is_empty() && length.iter().all(u8::is_ascii_digit))
        .any(|length| decimal(length).is_none_or(|length| length > JSON_BYTES));
    if excess { Err(too_large()) } else { Ok(()) }
}

/// A target naming a manifest operation that only a person at the private
/// terminal runs.
fn human_only(target: &str) -> bool {
    target.strip_prefix("/v1/").is_some_and(|name| {
        OPERATIONS
            .iter()
            .any(|row| row.name == name && row.role.human_guarded())
    })
}

/// ASCII digits as a byte count. None when it does not fit.
fn decimal(digits: &[u8]) -> Option<usize> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn too_large() -> ApiError {
    ApiError::too_large(format!(
        "The body exceeds the local {JSON_BYTES}-byte request limit."
    ))
}

/// A queue place, held from admission to the end of the reply.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Cancel {
    set: AtomicBool,
    notify: Notify,
}

impl Cancel {
    fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    async fn wait(&self) {
        loop {
            // Registered before the check, so no wakeup is lost.
            let notified = self.notify.notified();
            if self.is_set() {
                return;
            }
            notified.await;
        }
    }
}

/// A client sends nothing after its request. End of stream or an error
/// means it left.
async fn watch_disconnect<R: AsyncRead + Unpin>(mut reader: BufReader<R>, cancel: Arc<Cancel>) {
    let mut buffer = [0; 1024];
    while matches!(reader.read(&mut buffer).await, Ok(read) if read != 0) {}
    cancel.set();
}

struct Forward {
    ready: Option<oneshot::Sender<()>>,
    events: Option<mpsc::Sender<u32>>,
}

impl Sink for Forward {
    fn ready(&mut self) {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(());
        }
    }

    fn token(&mut self, id: u32) -> Result<(), Code> {
        match &self.events {
            Some(events) => events.blocking_send(id).map_err(|_| Code::Cancelled),
            None => Ok(()),
        }
    }
}

struct Response<'a, W> {
    write: &'a mut W,
    chunked: bool,
}

impl<'a, W: AsyncWrite + Unpin> Response<'a, W> {
    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        timeout(WRITE_TIMEOUT, async {
            self.write.write_all(bytes).await?;
            self.write.flush().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    async fn json(&mut self, status: u16, body: &[u8], extra: &str) -> io::Result<()> {
        let mut reply = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n",
            StatusCode::from_u16(status)
                .ok()
                .and_then(|status| status.canonical_reason())
                .unwrap_or(""),
            body.len(),
        )
        .into_bytes();
        reply.extend_from_slice(body);
        self.send(&reply).await
    }

    async fn error(&mut self, error: &ApiError) -> io::Result<()> {
        let mut extra = String::new();
        if error.status == 429 {
            extra.push_str("Retry-After: 1\r\n");
        }
        if !error.retry {
            extra.push_str("X-Should-Retry: false\r\n");
        }
        self.json(error.status, &error.body(), &extra).await
    }

    async fn events(mut self) -> io::Result<Events<'a, W>> {
        let encoding = if self.chunked {
            "Transfer-Encoding: chunked\r\n"
        } else {
            ""
        };
        self.send(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nX-Accel-Buffering: no\r\n{encoding}\r\n"
            )
            .as_bytes(),
        )
        .await?;
        Ok(Events(self))
    }

    async fn start_events<T>(
        self,
        role: &[u8],
        cancel: &Cancel,
        generated: &mut mpsc::Receiver<u32>,
        job: &mut tokio::task::JoinHandle<T>,
        check: impl FnOnce() -> Result<(), Code>,
    ) -> io::Result<(Events<'a, W>, Option<Code>)> {
        let started = async {
            let mut events = self.events().await?;
            let stopped = check().err();
            if stopped.is_none() {
                events.send(role).await?;
            }
            Ok((events, stopped))
        }
        .await;
        if started.is_err() {
            cancel.set();
            generated.close();
            let _ = job.await;
        }
        started
    }
}

/// Server-sent events on a started reply.
struct Events<'a, W>(Response<'a, W>);

impl<W: AsyncWrite + Unpin> Events<'_, W> {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_all([data]).await
    }

    async fn send_all<'a>(&mut self, data: impl IntoIterator<Item = &'a [u8]>) -> io::Result<()> {
        let mut frame = Vec::new();
        for data in data {
            if self.0.chunked {
                frame.extend_from_slice(format!("{:x}\r\n", data.len() + 8).as_bytes());
            }
            frame.extend_from_slice(b"data: ");
            frame.extend_from_slice(data);
            frame.extend_from_slice(b"\n\n");
            if self.0.chunked {
                frame.extend_from_slice(b"\r\n");
            }
        }
        self.0.send(&frame).await
    }

    async fn finish(mut self) -> io::Result<()> {
        if self.0.chunked {
            self.0.send(b"0\r\n\r\n").await?;
        }
        Ok(())
    }
}

fn hex(bytes: [u8; 32]) -> String {
    blake3::Hash::from_bytes(bytes).to_hex().to_string()
}

fn random_id() -> String {
    let mut id = [0; 32];
    // A failed draw still yields a unique-enough local reply ID: the time.
    if getrandom::fill(&mut id).is_err() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        id[..16].copy_from_slice(&now.to_le_bytes());
    }
    hex(id)
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use super::*;

    struct FailAfter(usize);

    impl AsyncWrite for FailAfter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.0 == 0 {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.0 -= 1;
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn initial_sse_write_failures_cancel_and_join_generation() {
        for (write, accepted) in [("header", 0), ("role", 1)] {
            let mut writer = FailAfter(accepted);
            let response = Response {
                write: &mut writer,
                chunked: true,
            };
            let cancel = Arc::new(Cancel::default());
            let (events, mut generated) = mpsc::channel(EVENTS);
            let mut job = tokio::spawn({
                let cancel = Arc::clone(&cancel);
                async move {
                    // Prefill has not sent any IDs. Only cancellation and
                    // closing the receiver let this worker finish.
                    cancel.wait().await;
                    events.closed().await;
                }
            });
            let result = timeout(
                Duration::from_secs(5),
                response.start_events(b"role", &cancel, &mut generated, &mut job, || Ok(())),
            )
            .await
            .expect("initial SSE failure must finish the worker");
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
            assert!(cancel.is_set(), "the failed {write} must cancel generation");
            assert!(job.is_finished(), "the failed {write} must join generation");
        }
    }
}
