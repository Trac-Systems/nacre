use std::{
    io::{Read, Write},
    path::Path,
    thread,
    time::{Duration, SystemTime},
};

#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::Client;

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use super::{
    Error, MAX_BYTES, Result, identifier,
    models::{Endpoint, Model, Models},
    policy::Job,
    scheduler::{Holder, Outcome, deadline},
};
use crate::local::{private, roots::Root};

const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";
const MAX_KEY_BYTES: u64 = 4096;

/// The key for the configured endpoint, read from the person's key file
/// right before a request and sent only in its Authorization header.
pub(super) struct Credential(String);

impl Credential {
    /// The key itself, for tests that check which file was read.
    #[cfg(all(test, unix))]
    pub(super) fn expose(&self) -> &str {
        &self.0
    }

    /// Read `path`, a key file of `models.json`. The file must be private
    /// to the effective user, with one link and no link in its place, and it
    /// may not lie inside an approved data, import, export or backup root.
    pub(super) fn load(path: &Path, approved: &[&Root]) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Credential)?;
        let dir = key_dir(path).map_err(credential_error)?;
        dir.check_outside(approved).map_err(credential_error)?;
        Self::read(&dir, name)
    }

    pub(super) fn read(dir: &Root, name: &str) -> Result<Self> {
        let bytes = private::read(dir, name, MAX_KEY_BYTES).map_err(credential_error)?;
        let mut key = String::from_utf8(bytes).map_err(|_| Error::Credential)?;
        key.truncate(key.trim_end_matches(['\r', '\n']).len());
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~+/=".contains(&byte))
        {
            return Err(Error::Credential);
        }
        Ok(Self(key))
    }
}

/// The key file's folder, resolved once and then opened without links.
#[cfg(unix)]
fn key_dir(path: &Path) -> std::io::Result<Root> {
    let parent = path
        .parent()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .canonicalize()?;
    Root::approve(
        parent.to_str().ok_or(std::io::ErrorKind::InvalidInput)?,
        None,
    )
}

#[cfg(windows)]
fn key_dir(path: &Path) -> std::io::Result<Root> {
    Root::open_native(path.parent().ok_or(std::io::ErrorKind::InvalidInput)?)
}

fn credential_error(error: std::io::Error) -> Error {
    #[cfg(windows)]
    if matches!(
        error.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::OutOfMemory
    ) {
        return error.into();
    }
    let _ = error;
    Error::Credential
}

/// Where one request goes and what it carries besides the body: the
/// configured endpoint, the key if the list names a key file, and the
/// model's own headers.
pub(super) struct Route<'a> {
    pub endpoint: &'a Endpoint,
    pub key: Option<&'a Credential>,
    pub headers: &'a [(String, String)],
}

impl<'a> Route<'a> {
    pub(super) fn new(models: &'a Models, model: &'a Model, key: Option<&'a Credential>) -> Self {
        Self {
            endpoint: models.endpoint(),
            key,
            headers: model.headers(),
        }
    }
}

pub(super) fn payload(job: &Job) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&job.chat).map_err(|_| Error::Policy)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::OutputTooLarge);
    }
    Ok(bytes)
}

pub(super) fn input_digest(payload: &[u8]) -> nacre_codec::Hash {
    super::digest(payload)
}

/// Reopen a response captured by this client after successful transport
/// verification. Run the same content and public ID checks as the first read.
pub(super) fn checked_saved_reply(job: &Job, text: &str) -> Result<Delivery> {
    let outcome = if job.chat.stream {
        stream_reply(text.as_bytes(), &job.chat.model)
    } else {
        json_reply(text, &job.chat.model)
    }
    .map_err(|_| super::Error::Provenance)?;
    Ok(Delivery {
        outcome,
        response: Some(text.to_owned()),
        refusal: None,
    })
}

pub(super) struct Delivery {
    pub outcome: Outcome,
    pub response: Option<String>,
    pub refusal: Option<Error>,
}

impl Delivery {
    pub(super) fn failed(outcome: Outcome) -> Self {
        Self {
            outcome,
            response: None,
            refusal: None,
        }
    }

    /// A completed request whose reply cannot reach the caller whole: it is
    /// refused as too large and ends its run, as asking again would return
    /// the same reply.
    pub(super) fn too_large(outcome: Outcome) -> Self {
        Self {
            refusal: Some(Error::OutputTooLarge),
            ..Self::failed(outcome)
        }
    }
}

#[cfg(unix)]
pub(super) struct Client;

#[cfg(unix)]
impl Client {
    pub(super) fn resolve() -> Result<Self> {
        Ok(Self)
    }

    fn exchange(
        &self,
        job: &Job,
        body: &[u8],
        route: &Route<'_>,
        idempotency: &str,
        holder: &Holder,
        stopped: impl Fn(bool) -> bool,
    ) -> Result<PipeReply> {
        let mut child = command(route.endpoint, job.timeout_seconds, holder)?
            .spawn()
            .map_err(|_| Error::Capacity)?;
        let input = child.stdin.take().ok_or(Error::Transport)?;
        let output = child.stdout.take().ok_or(Error::Transport)?;
        exchange_pipes(input, output, job, body, route, idempotency, |ready| {
            let exit = loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        break status.code().and_then(|code| u32::try_from(code).ok());
                    }
                    Ok(None) if ready && !stopped(false) => {
                        thread::sleep(Duration::from_millis(50))
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.kill();
                        break None;
                    }
                }
            };
            let _ = child.wait();
            Ok(exit)
        })
    }
}

impl Client {
    /// Send one request while `holder`, the caller's holder lock, keeps its
    /// place: the transport child ends before this returns, and on Unix it
    /// also keeps a duplicate of the lock while it runs.
    pub(super) fn send(
        &self,
        job: &Job,
        body: &[u8],
        route: &Route<'_>,
        idempotency: &str,
        holder: &Holder,
        stopped: impl Fn(bool) -> bool,
    ) -> Delivery {
        if stopped(true) {
            return Delivery::failed(Outcome::Unsent);
        }
        delivery(
            self.exchange(job, body, route, idempotency, holder, stopped),
            job,
            route.key,
        )
    }
}

/// The outcome of one exchange. A response over the reader's bound, or one
/// curl refused under `--max-filesize`, is the terminal too-large outcome,
/// never a transport failure asked again; a changed model it names still
/// suspends that model.
fn delivery(exchange: Result<PipeReply>, job: &Job, key: Option<&Credential>) -> Delivery {
    match exchange {
        Ok(reply)
            if reply.refusal == Some(Error::OutputTooLarge)
                || reply.exit == Some(FILESIZE_EXCEEDED) =>
        {
            let checked = check_response(&reply.bytes, job, key, SystemTime::now(), false);
            Delivery::too_large(match checked.outcome {
                Outcome::Conflict { .. } => Outcome::Conflict { completed: true },
                _ => Outcome::Failed,
            })
        }
        Ok(reply) if reply.bytes.is_empty() && reply.exit.is_some_and(unsent_exit) => Delivery {
            refusal: reply.refusal,
            ..Delivery::failed(Outcome::Unsent)
        },
        Ok(reply) => Delivery {
            refusal: reply.refusal,
            ..check_response(&reply.bytes, job, key, SystemTime::now(), reply.complete)
        },
        Err(error) => {
            let unsent = error == Error::Capacity;
            #[cfg(windows)]
            let unsent = unsent || error == Error::Unavailable;
            Delivery {
                refusal: cfg!(windows).then_some(error),
                ..Delivery::failed(if unsent {
                    Outcome::Unsent
                } else {
                    Outcome::Unknown
                })
            }
        }
    }
}

struct PipeReply {
    bytes: Vec<u8>,
    complete: bool,
    /// curl's exit code when it ended by itself, not when it was stopped.
    exit: Option<u32>,
    refusal: Option<Error>,
}

/// curl exit codes that end a transfer before any byte of the request is
/// sent: an unusable URL or protocol, a host name that does not resolve, a
/// refused or unreachable connection, or a failed TLS handshake or
/// certificate check. A request that ends so was never sent.
fn unsent_exit(code: u32) -> bool {
    matches!(
        code,
        1 | 2 | 3 | 6 | 7 | 35 | 51 | 58 | 59 | 60 | 77 | 83 | 90 | 91
    )
}

/// curl's exit code for a response over `--max-filesize`.
const FILESIZE_EXCEEDED: u32 = 63;

fn exchange_pipes(
    mut input: impl Write + Send,
    output: impl Read + Send,
    job: &Job,
    body: &[u8],
    route: &Route<'_>,
    idempotency: &str,
    // The exit code once curl ends, or `None` when it was stopped.
    wait: impl FnOnce(bool) -> Result<Option<u32>>,
) -> Result<PipeReply> {
    thread::scope(|scope| {
        let config = thread::Builder::new().spawn_scoped(scope, move || {
            write_config(&mut input, job, body, route, idempotency)
        });
        let reader = thread::Builder::new().spawn_scoped(scope, move || read_response(output));
        let exited = wait(config.is_ok() && reader.is_ok());
        let configured = config.is_ok_and(|config| matches!(config.join(), Ok(Ok(()))));
        let (bytes, read) = reader
            .map_err(|_| Error::Transport)?
            .join()
            .map_err(|_| Error::Transport)?;
        Ok(PipeReply {
            bytes,
            complete: exited == Ok(Some(0)) && configured && read.is_ok(),
            exit: exited.unwrap_or(None),
            // The reader's size refusal on every platform; on Windows any
            // read failure as well.
            refusal: exited.err().or_else(|| {
                read.err()
                    .filter(|error| cfg!(windows) || *error == Error::OutputTooLarge)
            }),
        })
    })
}

fn read_response(output: impl Read) -> (Vec<u8>, Result<()>) {
    let mut bytes = Vec::new();
    let status = output
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map(|_| ())
        .map_err(|_| Error::Transport);
    let status = if bytes.len() as u64 > MAX_BYTES {
        bytes.truncate(MAX_BYTES as usize);
        Err(Error::OutputTooLarge)
    } else {
        status
    };
    (bytes, status)
}

/// The arguments that pin curl to `endpoint`: no configuration files, no
/// proxy, no redirect and no URL globbing, one protocol and bounded time and
/// size. Everything else, the key included, arrives on standard input.
fn curl_args<'a>(endpoint: &'a Endpoint, timeout: &'a str, size: &'a str) -> [&'a str; 29] {
    [
        "--disable",
        "--silent",
        "--no-buffer",
        "--include",
        "--http1.1",
        "--globoff",
        "--path-as-is",
        "--proto",
        endpoint.protocol(),
        "--proto-redir",
        "-all",
        "--proxy",
        "",
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "--retry",
        "0",
        "--max-time",
        timeout,
        "--max-filesize",
        size,
        "--request",
        "POST",
        "--url",
        endpoint.url(),
        "--config",
        "-",
    ]
}

/// The curl command for one request. Its standard error, where `--silent`
/// writes nothing, is a duplicate of the caller's locked holder descriptor:
/// the place stays held until both curl and the caller have ended, even when
/// only the caller dies with the transfer still running.
#[cfg(unix)]
fn command(endpoint: &Endpoint, timeout_seconds: u64, holder: &Holder) -> Result<Command> {
    let lock = holder.lock().try_clone().map_err(|_| Error::Capacity)?;
    let mut command = Command::new("/usr/bin/curl");
    command
        .env_clear()
        .args(curl_args(
            endpoint,
            &timeout_seconds.to_string(),
            &MAX_BYTES.to_string(),
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(lock));
    Ok(command)
}

/// The node's own headers, then the model's configured ones, which may not
/// repeat any of them. Without a key file no Authorization header is sent.
fn request_headers(job: &Job, route: &Route<'_>, idempotency: &str) -> Vec<String> {
    let accept = if job.chat.stream {
        "Accept: text/event-stream"
    } else {
        "Accept: application/json"
    };
    let mut headers = Vec::with_capacity(4 + route.headers.len());
    if let Some(key) = route.key {
        headers.push(format!("Authorization: Bearer {}", key.0));
    }
    headers.push(format!("Idempotency-Key: {idempotency}"));
    headers.push("Content-Type: application/json".into());
    headers.push(accept.into());
    headers.extend(
        route
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}")),
    );
    headers
}

fn write_config(
    input: &mut impl Write,
    job: &Job,
    body: &[u8],
    route: &Route<'_>,
    idempotency: &str,
) -> Result<()> {
    #[cfg(unix)]
    let pipe_body = false;
    #[cfg(windows)]
    let pipe_body = true;
    write_request(input, job, body, route, idempotency, pipe_body)
}

fn write_request(
    input: &mut impl Write,
    job: &Job,
    body: &[u8],
    route: &Route<'_>,
    idempotency: &str,
    pipe_body: bool,
) -> Result<()> {
    for header in request_headers(job, route, idempotency) {
        flag(input, "header", &header)?;
    }
    flag(input, "header", "Expect:")?;
    let payload = std::str::from_utf8(body).map_err(|_| Error::Transport)?;
    if pipe_body {
        // curl reads @- from the same stdin stream it uses for --config -.
        // This is the last option, followed by the exact body up to EOF.
        // The serialized JSON has no raw CR, LF or Windows text-mode EOF byte.
        flag(input, "data-binary", "@-")?;
        input.write_all(body)?;
    } else {
        flag(input, "data-binary", payload)?;
    }
    Ok(())
}

fn flag(output: &mut impl Write, name: &str, value: &str) -> std::io::Result<()> {
    write!(output, "{name} = \"")?;
    for byte in value.bytes() {
        match byte {
            b'\\' | b'"' => output.write_all(&[b'\\', byte])?,
            b'\n' => output.write_all(b"\\n")?,
            b'\r' => output.write_all(b"\\r")?,
            b'\t' => output.write_all(b"\\t")?,
            _ => output.write_all(&[byte])?,
        }
    }
    output.write_all(b"\"\n")
}

fn check_response(
    raw: &[u8],
    job: &Job,
    key: Option<&Credential>,
    now: SystemTime,
    complete: bool,
) -> Delivery {
    let Some((head, body)) = parse_http(raw) else {
        return Delivery::failed(Outcome::Unknown);
    };
    let overloaded = matches!(head.code, 429 | 503);
    if head.code != 200 && !overloaded {
        return Delivery::failed(if !complete || head.code >= 500 {
            Outcome::Unknown
        } else {
            Outcome::Failed
        });
    }
    let text = std::str::from_utf8(body);
    let valid_utf8 = text.is_ok();
    let text = text.unwrap_or_else(|error| {
        std::str::from_utf8(&body[..error.valid_up_to()]).expect("valid UTF-8 prefix")
    });
    let streamed = head.event_stream
        || body
            .strip_prefix(UTF8_BOM)
            .unwrap_or(body)
            .split(|byte| matches!(byte, b'\r' | b'\n'))
            .any(|line| line.starts_with(b"data:"));
    let parsed = if streamed {
        stream_reply(body, &job.chat.model)
    } else {
        json_reply(text, &job.chat.model)
    };
    let conflict = matches!(parsed, Err(Outcome::Conflict { .. }));
    if overloaded {
        let resume_at = head.retry_after.and_then(|value| retry_after(value, now));
        return Delivery::failed(if complete && !head.event_stream && rejection_body(body) {
            Outcome::Retry(resume_at)
        } else {
            Outcome::AmbiguousOverload {
                resume_at,
                conflict,
            }
        });
    }
    if !complete
        || !valid_utf8
        || key.is_some_and(|key| mentions(text, streamed, &key.0))
        || streamed != head.event_stream
        || head.event_stream != job.chat.stream
    {
        return Delivery::failed(if conflict {
            Outcome::Conflict { completed: false }
        } else {
            Outcome::Unknown
        });
    }
    match parsed {
        Ok(outcome) => Delivery {
            outcome,
            response: Some(text.to_owned()),
            refusal: None,
        },
        Err(outcome) => Delivery::failed(outcome),
    }
}

/// Whether the reply body holds `key` in any form a reader could recover:
/// the raw text, any decoded JSON string or field name of the body or of a
/// stream event, all of those joined in order, or the streamed text joined.
/// A key written with escapes such as `\u0041`, or split over two deltas, is
/// found as well as a plain one.
fn mentions(text: &str, streamed: bool, key: &str) -> bool {
    if text.contains(key) {
        return true;
    }
    let mut strings = Vec::new();
    let mut joined = String::new();
    let mut visit = |text: &str| {
        let mut decoder = serde_json::Deserializer::from_str(text);
        let _ = Strings(&mut strings).deserialize(&mut decoder);
        if let Ok(packet) = serde_json::from_str::<Packet>(text) {
            for choice in packet.choices {
                for message in [choice.message, choice.delta].into_iter().flatten() {
                    joined.push_str(message.content.as_deref().unwrap_or_default());
                }
            }
        }
    };
    if streamed {
        stream_events(text.as_bytes())
            .iter()
            .filter_map(|event| std::str::from_utf8(event).ok())
            .for_each(&mut visit);
    } else {
        visit(text);
    }
    nested(&joined, key)
        || strings.iter().any(|text| nested(text, key))
        || nested(&strings.concat(), key)
}

/// Rounds of JSON escape resolution a reply's text gets before the key
/// check: a reader that parses JSON written inside the text, such as a plan
/// in a model's answer, decodes one more round each time.
const ESCAPE_ROUNDS: usize = 4;

/// Whether `text` holds `key`, as written or once JSON escapes in it are
/// resolved, round by round.
fn nested(text: &str, key: &str) -> bool {
    let mut current = std::borrow::Cow::Borrowed(text);
    for _ in 0..=ESCAPE_ROUNDS {
        if current.contains(key) {
            return true;
        }
        match unescape(&current) {
            Some(next) => current = std::borrow::Cow::Owned(next),
            None => return false,
        }
    }
    false
}

/// `text` with the JSON string escapes in it resolved, or `None` when it
/// has none. An escape that names no character stays as written.
fn unescape(text: &str) -> Option<String> {
    if !text.contains('\\') {
        return None;
    }
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        output.push_str(&rest[..at]);
        let escape = &rest[at..];
        let mut chars = escape.chars();
        chars.next();
        let (resolved, used) = match chars.next() {
            Some('u') => match escape
                .get(2..6)
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .and_then(char::from_u32)
            {
                Some(char) => (Some(char), 6),
                None => (None, 1),
            },
            Some(letter @ ('"' | '\\' | '/')) => (Some(letter), 2),
            Some('n') => (Some('\n'), 2),
            Some('t') => (Some('\t'), 2),
            Some('r') => (Some('\r'), 2),
            Some('b') => (Some('\u{8}'), 2),
            Some('f') => (Some('\u{c}'), 2),
            _ => (None, 1),
        };
        match resolved {
            Some(char) => output.push(char),
            None => output.push('\\'),
        }
        rest = &escape[used..];
    }
    output.push_str(rest);
    (output != text).then_some(output)
}

/// Every decoded string and field name of a JSON value, in order. A
/// repeated field name keeps every value.
struct Strings<'a>(&'a mut Vec<String>);

impl<'de> DeserializeSeed<'de> for Strings<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> std::result::Result<(), D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strings<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<(), E> {
        self.0.push(value.into());
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> std::result::Result<(), A::Error> {
        while items.next_element_seed(Strings(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> std::result::Result<(), A::Error> {
        while let Some(name) = fields.next_key::<String>()? {
            self.0.push(name);
            fields.next_value_seed(Strings(self.0))?;
        }
        Ok(())
    }
}

/// The data of each event of a stream, the last one even without its end.
fn stream_events(body: &[u8]) -> Vec<Vec<u8>> {
    let mut events = Vec::new();
    let mut event = Vec::new();
    let mut has_data = false;
    let mut after_cr = false;
    let body = body.strip_prefix(UTF8_BOM).unwrap_or(body);
    for line in body.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')) {
        let skip = after_cr && line == b"\n";
        after_cr = line.ends_with(b"\r");
        if skip {
            continue;
        }
        let line = line
            .strip_suffix(b"\n")
            .or_else(|| line.strip_suffix(b"\r"))
            .unwrap_or(line);
        if let Some(data) = line.strip_prefix(b"data:") {
            if has_data {
                event.push(b'\n');
            }
            has_data = true;
            event.extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
        } else if line.is_empty() && has_data {
            events.push(std::mem::take(&mut event));
            has_data = false;
        }
    }
    if has_data {
        events.push(event);
    }
    events
}

/// A capacity status is replayable only with an empty body or a structured
/// rejection containing no completion fields.
fn rejection_body(body: &[u8]) -> bool {
    if body.is_empty() {
        return true;
    }
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(body) else {
        return false;
    };
    fields.is_empty()
        || (fields.len() == 1
            && matches!(
                fields.get("error"),
                Some(serde_json::Value::Object(_) | serde_json::Value::String(_))
            ))
}

struct Head<'a> {
    code: u16,
    retry_after: Option<&'a str>,
    event_stream: bool,
}

fn parse_http(raw: &[u8]) -> Option<(Head<'_>, &[u8])> {
    let mut remaining = raw;
    loop {
        let boundary = remaining
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")?;
        let (header, body) = remaining.split_at(boundary);
        let mut lines = std::str::from_utf8(header).ok()?.split("\r\n");
        let status = lines.next()?.strip_prefix("HTTP/1.")?;
        let code = status.split_ascii_whitespace().nth(1)?.parse().ok()?;
        remaining = &body[4..];
        if matches!(code, 100 | 102 | 103) {
            continue;
        }
        let mut retry_after = None;
        let mut event_stream = false;
        for line in lines {
            let (field, value) = line.split_once(':')?;
            if field.eq_ignore_ascii_case("retry-after") {
                if retry_after.replace(value.trim()).is_some() {
                    return None;
                }
            } else if field.eq_ignore_ascii_case("content-type") {
                event_stream |= value
                    .split(';')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("text/event-stream");
            }
        }
        return Some((
            Head {
                code,
                retry_after,
                event_stream,
            },
            remaining,
        ));
    }
}

fn retry_after(value: &str, now: SystemTime) -> Option<u64> {
    if let Ok(delay) = value.parse() {
        deadline(now, delay)
    } else {
        deadline(httpdate::parse_http_date(value).ok()?, 0)
    }
}

#[derive(Deserialize)]
struct Packet {
    id: Option<String>,
    model: Option<String>,
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    index: u32,
    finish_reason: Option<String>,
    message: Option<Message>,
    delta: Option<Message>,
}

#[derive(Deserialize)]
struct Message {
    content: Option<String>,
}

fn conflicting_model(body: &str, expected: &str) -> bool {
    struct Identity<'a>(&'a str);

    impl<'de> Visitor<'de> for Identity<'_> {
        type Value = bool;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a response packet")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<bool, A::Error> {
            let mut conflict = false;
            while let Some(key) = map.next_key::<String>()? {
                if key == "model" {
                    let model = map.next_value::<serde_json::Value>()?;
                    conflict |= model.as_str().is_some_and(|model| model != self.0);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(conflict)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<bool, A::Error> {
            seq.next_element::<IgnoredAny>()?;
            let model = seq.next_element::<serde_json::Value>()?;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(model
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .is_some_and(|model| model != self.0))
        }
    }

    let mut decoder = serde_json::Deserializer::from_str(body);
    decoder
        .deserialize_any(Identity(expected))
        .is_ok_and(|conflict| conflict && decoder.end().is_ok())
}

fn json_reply(body: &str, model: &str) -> std::result::Result<Outcome, Outcome> {
    if conflicting_model(body, model) {
        return Err(Outcome::Conflict { completed: true });
    }
    let packet: Packet = serde_json::from_str(body).map_err(|_| Outcome::Failed)?;
    if packet.model.as_deref() != Some(model) {
        return Err(Outcome::Conflict { completed: true });
    }
    let id = packet
        .id
        .as_deref()
        .filter(|id| identifier(id))
        .ok_or(Outcome::Failed)?;
    let [choice] = packet.choices.as_slice() else {
        return Err(Outcome::Failed);
    };
    if choice.index != 0 || choice.message.is_none() {
        return Err(Outcome::Failed);
    }
    finish(
        id,
        choice.finish_reason.as_deref(),
        choice
            .message
            .as_ref()
            .and_then(|message| message.content.as_deref()),
    )
}

#[derive(Default)]
struct StreamContent {
    id: Option<String>,
    output: String,
    terminal: Option<String>,
}

impl StreamContent {
    fn record(&mut self, packet: Packet) -> Option<()> {
        if packet.choices.is_empty() {
            return Some(());
        }
        let current_id = packet.id.filter(|id| identifier(id))?;
        let [choice]: [Choice; 1] = packet.choices.try_into().ok()?;
        if choice.index != 0
            || packet.model.is_none()
            || self.id.as_ref().is_some_and(|prior| prior != &current_id)
            || self.terminal.is_some()
        {
            return None;
        }
        self.id.get_or_insert(current_id);
        if let Some(text) = choice.delta.and_then(|delta| delta.content) {
            self.output.push_str(&text);
        }
        self.terminal = choice.finish_reason;
        Some(())
    }
}

fn stream_reply(body: &[u8], model: &str) -> std::result::Result<Outcome, Outcome> {
    let mut content = StreamContent::default();
    let mut done = false;
    let mut malformed = false;
    let mut conflict = false;
    let mut event = Vec::new();
    let mut has_data = false;
    let mut after_cr = false;
    let body = body.strip_prefix(UTF8_BOM).unwrap_or(body);
    for line in body.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')) {
        let skip = after_cr && line == b"\n";
        after_cr = line.ends_with(b"\r");
        if skip {
            continue;
        }
        let line = line
            .strip_suffix(b"\n")
            .or_else(|| line.strip_suffix(b"\r"))
            .unwrap_or(line);
        if let Some(data) = line.strip_prefix(b"data:") {
            if has_data {
                event.push(b'\n');
            }
            has_data = true;
            event.extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
        } else if line.is_empty() && has_data {
            // Keep checking complete events for conflicting identities after a malformed event.
            malformed |= done;
            if event == b"[DONE]" {
                done = true;
            } else if let Ok(text) = std::str::from_utf8(&event) {
                conflict |= conflicting_model(text, model);
                if !malformed {
                    if let Ok(packet) = serde_json::from_str::<Packet>(text) {
                        conflict |= packet
                            .model
                            .as_deref()
                            .is_some_and(|reported| reported != model);
                        malformed = content.record(packet).is_none();
                    } else {
                        malformed = true;
                    }
                }
            } else {
                malformed = true;
            }
            event.clear();
            has_data = false;
        }
    }
    let completed = !malformed && done && !has_data && content.terminal.is_some();
    if conflict {
        return Err(Outcome::Conflict { completed });
    }
    if !completed {
        return Err(Outcome::Unknown);
    }
    finish(
        &content.id.ok_or(Outcome::Unknown)?,
        content.terminal.as_deref(),
        Some(&content.output),
    )
}

/// The step a complete reply finishes: a finish reason of "stop" with text.
/// Another finish reason, or no text, leaves it unfinished, and the
/// identical request may be asked again. A tool call is final.
fn finish(
    id: &str,
    reason: Option<&str>,
    text: Option<&str>,
) -> std::result::Result<Outcome, Outcome> {
    match reason {
        Some("stop") => {}
        // A text-only client never takes a tool call.
        Some("tool_calls" | "function_call") => return Err(Outcome::Failed),
        // Such as "length" at max_tokens: another sample may finish.
        _ => return Err(Outcome::Unfinished),
    }
    let text = text
        .filter(|text| !text.is_empty())
        .ok_or(Outcome::Unfinished)?;
    Ok(Outcome::Completed {
        id: id.into(),
        output: Some(super::blob_id(text.as_bytes())),
    })
}

#[cfg(test)]
mod tests;
