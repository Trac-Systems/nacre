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
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};

use super::{
    Error, MAX_BYTES, Result, identifier,
    policy::{ENDPOINT, Job, Role},
    scheduler::{Outcome, deadline},
};
use crate::local::{private, roots::Root};

const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";
/// The role credentials live in `nacre-agent-private/credentials` in the
/// account home (spec 09 §7).
const ACCOUNT_DIRECTORY: &str = "nacre-agent-private";
const CREDENTIAL_ROOT: &str = "credentials";

/// Open the private credential folder in `home`. The account folder and the
/// approved and config roots may not contain one another.
fn credential_root(home: &Path, approved: &[&Root], config: &Root) -> Result<Root> {
    let account = open_home(home)
        .and_then(|home| private_child(&home, ACCOUNT_DIRECTORY))
        .map_err(credential_error)?;
    let dir = private_child(&account, CREDENTIAL_ROOT).map_err(credential_error)?;
    account.check_outside(approved).map_err(credential_error)?;
    account.check_outside(&[config]).map_err(credential_error)?;
    for root in approved.iter().copied().chain([config]) {
        root.check_outside(&[&account]).map_err(credential_error)?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn open_home(home: &Path) -> std::io::Result<Root> {
    Root::approve(home.to_str().ok_or(std::io::ErrorKind::InvalidInput)?, None)
}

#[cfg(windows)]
fn open_home(home: &Path) -> std::io::Result<Root> {
    Root::open_native(home)
}

#[cfg(unix)]
fn private_child(parent: &Root, name: &str) -> std::io::Result<Root> {
    let dir = parent.open_dir(name)?;
    private::check_private_dir(&dir)?;
    Ok(dir)
}

#[cfg(windows)]
fn private_child(parent: &Root, name: &str) -> std::io::Result<Root> {
    parent.private_child(name, false)
}

pub(super) struct Credential(String);

impl Credential {
    pub(super) fn load(approved_roots: &[&Root], config: &Root, role: Role) -> Result<Self> {
        #[cfg(unix)]
        let home = private::account_home().map_err(|_| Error::Credential)?;
        #[cfg(windows)]
        let home = nacre_host::windows::security::profile_dir().map_err(|_| Error::Unavailable)?;
        Self::read(&credential_root(&home, approved_roots, config)?, role)
    }

    pub(super) fn read(dir: &Root, role: Role) -> Result<Self> {
        private::check_private_dir(dir).map_err(credential_error)?;
        let bytes = private::read(dir, role.credential(), 4096).map_err(credential_error)?;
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

pub(super) fn payload(job: &Job) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&job.chat).map_err(|_| Error::Policy)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::OutputTooLarge);
    }
    Ok(bytes)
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
        key: &Credential,
        idempotency: &str,
        stopped: impl Fn(bool) -> bool,
    ) -> Result<PipeReply> {
        let mut child = command(job.timeout_seconds)
            .spawn()
            .map_err(|_| Error::Capacity)?;
        let input = child.stdin.take().ok_or(Error::Transport)?;
        let output = child.stdout.take().ok_or(Error::Transport)?;
        exchange_pipes(input, output, job, body, key, idempotency, |ready| {
            let complete = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status.success(),
                    Ok(None) if ready && !stopped(false) => {
                        thread::sleep(Duration::from_millis(50))
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.kill();
                        break false;
                    }
                }
            };
            let _ = child.wait();
            Ok(complete)
        })
    }
}

impl Client {
    pub(super) fn send(
        &self,
        job: &Job,
        body: &[u8],
        key: &Credential,
        idempotency: &str,
        stopped: impl Fn(bool) -> bool,
    ) -> Delivery {
        if stopped(true) {
            return Delivery::failed(Outcome::Unsent);
        }
        match self.exchange(job, body, key, idempotency, stopped) {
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
}

struct PipeReply {
    bytes: Vec<u8>,
    complete: bool,
    refusal: Option<Error>,
}

fn exchange_pipes(
    mut input: impl Write + Send,
    output: impl Read + Send,
    job: &Job,
    body: &[u8],
    key: &Credential,
    idempotency: &str,
    wait: impl FnOnce(bool) -> Result<bool>,
) -> Result<PipeReply> {
    thread::scope(|scope| {
        let config = thread::Builder::new().spawn_scoped(scope, move || {
            write_config(&mut input, job, body, key, idempotency)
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
            complete: exited == Ok(true) && configured && read.is_ok(),
            refusal: exited
                .err()
                .or_else(|| if cfg!(windows) { read.err() } else { None }),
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

fn curl_args<'a>(timeout: &'a str, size: &'a str) -> [&'a str; 27] {
    [
        "--disable",
        "--silent",
        "--no-buffer",
        "--include",
        "--http1.1",
        "--proto",
        "=https",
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
        ENDPOINT,
        "--config",
        "-",
    ]
}

#[cfg(unix)]
fn command(timeout_seconds: u64) -> Command {
    let mut command = Command::new("/usr/bin/curl");
    command
        .env_clear()
        .args(curl_args(
            &timeout_seconds.to_string(),
            &MAX_BYTES.to_string(),
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn request_headers(job: &Job, key: &Credential, idempotency: &str) -> Vec<String> {
    let accept = if job.chat.stream {
        "Accept: text/event-stream"
    } else {
        "Accept: application/json"
    };
    vec![
        format!("Authorization: Bearer {}", key.0),
        format!("Idempotency-Key: {idempotency}"),
        "Content-Type: application/json".into(),
        accept.into(),
        "X-Mayhem-Max-Wait-Ms: 0".into(),
    ]
}

fn write_config(
    input: &mut impl Write,
    job: &Job,
    body: &[u8],
    key: &Credential,
    idempotency: &str,
) -> Result<()> {
    #[cfg(unix)]
    let pipe_body = false;
    #[cfg(windows)]
    let pipe_body = true;
    write_request(input, job, body, key, idempotency, pipe_body)
}

fn write_request(
    input: &mut impl Write,
    job: &Job,
    body: &[u8],
    key: &Credential,
    idempotency: &str,
    pipe_body: bool,
) -> Result<()> {
    for header in request_headers(job, key, idempotency) {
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
    key: &Credential,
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
        || text.contains(&key.0)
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

fn finish(
    id: &str,
    reason: Option<&str>,
    text: Option<&str>,
) -> std::result::Result<Outcome, Outcome> {
    if reason != Some("stop") {
        return Err(Outcome::Failed);
    }
    let text = text
        .filter(|text| !text.is_empty())
        .ok_or(Outcome::Failed)?;
    Ok(Outcome::Completed {
        id: id.into(),
        output: Some(super::blob_id(text.as_bytes())),
    })
}

#[cfg(test)]
mod tests;
