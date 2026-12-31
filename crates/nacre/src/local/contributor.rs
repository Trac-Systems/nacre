//! The files a contributor loop and this node share under `contributor/` in
//! the data directory: what the loop does, what became of its attempts, the
//! data sources and the controls.
//!
//! The loop is another program. It writes `status.json` and `history.jsonl`,
//! and it adds entries to `sources.json` with the status "pending". The node
//! reads all of them within fixed bounds and shows only fields it knows. A
//! person decides on a source and sets `control.json` through this node. The
//! dashboard confirms each of these writes, and an MCP or hosted caller needs
//! a fresh approval for one.
//!
//! Both programs change `sources.json`, so each takes `sources.json.lock`
//! first and reads the list again while it holds it.
//!
//! Plans come from the steering choice in `control.json`: "auto" (the first
//! model with the contributor role in the order of `models.json`), "off"
//! (built-in plans only) or the ID of one model that `models.json` lists with
//! the contributor role. A choice that names no such model counts as "auto",
//! here, in `nacre agent models` and so in the loop.

use std::{
    io::{self, Read, Seek, SeekFrom},
    time::Duration,
};

use serde_json::{Map, Value as Json, json};

use super::{
    admit::{Admission, Check, Identity, Policy},
    agent::{MAX_ID_BYTES, MAX_MODELS, Models, steering, steering_choice},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    head::Intent,
    manifest::schema::{Code, HASH_HEX_CHARS, LABEL_BYTES, TEXT_BYTES},
    page::Page,
    private,
    registry::Start,
    roots::Root,
};

pub(super) const STATUS: &str = "work/training-status";
pub(super) const HISTORY: &str = "work/training-history";
pub(super) const SOURCES: &str = "work/data-sources";
pub(super) const CONTROL: &str = "work/training-control";
pub(super) const SOURCE_ADD: &str = "work/source-add";
pub(super) const SOURCE_DECIDE: &str = "work/source-decide";

const DIRECTORY: &str = "contributor";
const STATUS_FILE: &str = "status.json";
const HISTORY_FILE: &str = "history.jsonl";
const SOURCES_FILE: &str = "sources.json";
const CONTROL_FILE: &str = "control.json";

const STATUS_BYTES: u64 = 256 << 10;
const CONTROL_BYTES: u64 = 16 << 10;
const SOURCES_BYTES: u64 = 2 << 20;
const SOURCE_ROWS: usize = 1_000;
/// The newest attempts, read from the end of the file within `HISTORY_BYTES`.
const HISTORY_ROWS: usize = 200;
const HISTORY_BYTES: u64 = 2 << 20;
/// Lists inside one plan.
const PLAN_ROWS: usize = 64;
const SOURCE_ID_BYTES: usize = 96;
const NOTE_BYTES: usize = 1_000;
const URL_BYTES: usize = 1_024;
const MILLION: f64 = 1e6;
const GIGABYTE: f64 = 1e9;

type Result<T> = std::result::Result<T, Code>;

/// The node and the loop change `sources.json` only while this file is theirs.
/// Whoever creates it owns it until they delete it.
const LOCK_FILE: &str = "sources.json.lock";
const LOCK_BYTES: u64 = 4 << 10;
const LOCK_PAUSE: Duration = Duration::from_millis(50);
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// The owner of an older lock is gone.
const LOCK_STALE_MS: u64 = 30_000;

/// These change what the loop does or trains on, so the dashboard asks first.
pub(super) fn confirms(operation: &str) -> bool {
    matches!(operation, CONTROL | SOURCE_ADD | SOURCE_DECIDE)
}

/// They change a local file only and depend on no block. `models` is the
/// list the node read at start, which steering may name.
pub(super) fn admit(
    check: &Check<'_, (), Intent>,
    models: Option<&Models>,
) -> Result<Option<Intent>> {
    if !confirms(check.operation) {
        return Ok(None);
    }
    let Identity::Scoped { .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    // The review of a request already says what is wrong with it.
    match check.operation {
        CONTROL => control_file(check.input, models).map(drop)?,
        SOURCE_ADD => new_source(check.input).map(drop)?,
        _ => decision(check.input).map(drop)?,
    }
    Ok(Some(Intent::Contributor))
}

// ---- the lock both programs take

/// What a lock file says and when it was written.
struct Held {
    raw: Vec<u8>,
    written: u64,
}

fn lock_file(directory: &Root) -> Result<Option<Held>> {
    let Some(file) = found(private::open_owned(directory, LOCK_FILE))? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    (&file)
        .take(LOCK_BYTES)
        .read_to_end(&mut raw)
        .map_err(storage)?;
    Ok(Some(Held {
        raw,
        written: written(&file)?,
    }))
}

fn stale(held: &Held, now: u64) -> bool {
    now.abs_diff(held.written) > LOCK_STALE_MS
}

/// Whether the loop holds the list and is still alive.
pub(super) fn held(data: &Root) -> bool {
    let Ok(Some(directory)) = directory(data) else {
        return false;
    };
    match (lock_file(&directory), now()) {
        (Ok(Some(held)), Ok(now)) => !stale(&held, now),
        _ => false,
    }
}

/// Wait until the loop is done with the list. One thread answers every
/// request of the node, so this waits before a request takes the admission
/// state and lets the others go on.
pub(super) async fn settle<P: Policy>(admission: &Admission<P>, operation: &str) {
    if !matches!(operation, SOURCE_ADD | SOURCE_DECIDE) {
        return;
    }
    let end = tokio::time::Instant::now() + LOCK_WAIT;
    while admission
        .update(|_, policy| policy.sources_held())
        .unwrap_or(false)
        && tokio::time::Instant::now() < end
    {
        tokio::time::sleep(LOCK_PAUSE).await;
    }
}

/// The lock while the node changes the list.
struct Lock {
    directory: Root,
    raw: Vec<u8>,
}

impl Lock {
    /// Create the lock file. A stale one is removed once. [`settle`] did the
    /// waiting, so a live one is refused here at once.
    fn take(data: &Root) -> Result<Self> {
        Self::take_at(writable(data)?)
    }

    fn take_at(directory: Root) -> Result<Self> {
        for last in [false, true] {
            let now = now()?;
            let raw = json!({"pid": std::process::id(), "at": now, "by": "node"})
                .to_string()
                .into_bytes();
            match private::stage(&directory, LOCK_FILE, &raw) {
                Ok(()) => return Ok(Self { directory, raw }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(storage(error)),
            }
            // Its owner can delete it before this look. The next try takes it then.
            let Some(held) = lock_file(&directory)? else {
                continue;
            };
            if last || !stale(&held, now) {
                return Err(Code::Busy);
            }
            remove(&directory, &held.raw)?;
        }
        Err(Code::Busy)
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // One that stays behind is stale after a while.
        let _ = remove(&self.directory, &self.raw);
    }
}

/// Read approvals and any standing policy in one registry snapshot.
pub(super) fn with_source_registry<T>(
    data: &Root,
    check: impl FnOnce(&Root, &[Json]) -> Result<T>,
) -> Result<T> {
    let lock = Lock::take_at(directory(data)?.ok_or(Code::MissingData)?)?;
    let raw = private::read(&lock.directory, SOURCES_FILE, SOURCES_BYTES).map_err(storage)?;
    super::training_host::teacher::validate_unique_json(&raw)?;
    let registry: Json = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    let entries = Registry::entries(&registry)?;
    check(&lock.directory, entries)
}

/// Delete the lock with these bytes. Another owner's lock stays.
fn remove(directory: &Root, raw: &[u8]) -> Result<()> {
    if lock_file(directory)?.is_some_and(|held| held.raw == raw) {
        found(private::remove(directory, LOCK_FILE))?;
    }
    Ok(())
}

// ---- files

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}

fn found<T>(result: io::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(error)),
    }
}

fn directory(data: &Root) -> Result<Option<Root>> {
    let Some(directory) = found(data.open_dir(DIRECTORY))? else {
        return Ok(None);
    };
    private::check_owned_dir(&directory).map_err(storage)?;
    Ok(Some(directory))
}

/// One JSON file and when it was written. A missing file is no error.
fn read_json(directory: &Root, name: &str, max: u64) -> Result<Option<(Json, u64)>> {
    let Some(file) = found(private::open_owned(directory, name))? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    (&file)
        .take(max + 1)
        .read_to_end(&mut raw)
        .map_err(storage)?;
    if raw.len() as u64 > max {
        return Err(Code::TooLarge);
    }
    if name == SOURCES_FILE {
        super::training_host::teacher::validate_unique_json(&raw)?;
    }
    let value = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    Ok(Some((value, written(&file)?)))
}

fn written(file: &std::fs::File) -> Result<u64> {
    let time = file
        .metadata()
        .and_then(|data| data.modified())
        .map_err(storage)?;
    let since = time.duration_since(std::time::UNIX_EPOCH);
    Ok(since.map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }))
}

// ---- values another program wrote

/// A whole number, as JSON or as decimal text.
fn whole(value: &Json) -> Option<i128> {
    match value {
        Json::String(text) => text.parse().ok(),
        Json::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|value| value.fract() == 0.0 && value.abs() < 1e30)
                    .map(|value| value as i128)
            }),
        _ => None,
    }
}

/// A fraction in whole steps of `1 / scale`.
fn scaled(value: &Json, scale: f64) -> Option<i128> {
    let scaled = value.as_f64()? * scale;
    (scaled.is_finite() && scaled.abs() < 1e30).then(|| scaled.round() as i128)
}

fn decimal(value: Option<i128>) -> Value {
    value.map_or(Value::Null, |value| Value::String(value.to_string()))
}

/// For fields that cannot be below zero.
fn unsigned(value: Option<i128>) -> Value {
    decimal(value.filter(|value| *value >= 0))
}

/// For fields that also have to fit 64 bits.
fn small(value: Option<i128>) -> Value {
    decimal(value.filter(|value| u64::try_from(*value).is_ok()))
}

/// Text cut to `max` bytes at a character, without control characters.
fn short(text: &str, max: usize) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

fn text(value: &Json, max: usize) -> Value {
    value
        .as_str()
        .map_or(Value::Null, |text| Value::String(short(text, max)))
}

fn reason(value: &Json) -> Value {
    let Some(value) = value.as_str() else {
        return Value::Null;
    };
    let lower = value.to_ascii_lowercase();
    if lower.contains("authorization:")
        || lower.contains("bearer ")
        || lower.contains("traceback")
        || lower.contains("api_key")
        || lower.contains("password=")
        || value.split_whitespace().any(|word| {
            let word = word.trim_start_matches(['\'', '"', '(', '[']);
            word.starts_with('/') || word.starts_with("~/") || word.contains(":\\")
        })
    {
        return Value::Null;
    }
    Value::String(short(value, TEXT_BYTES))
}

fn label(value: &Json) -> Value {
    text(value, LABEL_BYTES)
}

fn is_hash(text: &str) -> bool {
    text.len() == HASH_HEX_CHARS
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash(value: &Json) -> Value {
    value
        .as_str()
        .filter(|text| is_hash(text))
        .map_or(Value::Null, |text| Value::String(text.into()))
}

fn trial(value: &Json) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    object([
        ("anchor", hash(&value["anchor"])),
        ("start", small(whole(&value["start"]))),
        ("seal", small(whole(&value["seal"]))),
        ("draw_height", small(whole(&value["draw_height"]))),
        ("last", small(whole(&value["last"]))),
    ])
}

fn weights(value: &Json) -> Value {
    let rows = value.as_array().map_or(&[][..], Vec::as_slice);
    Value::Array(
        rows.iter()
            .filter(|row| row["source"].is_string())
            .take(PLAN_ROWS)
            .map(|row| {
                object([
                    ("source", label(&row["source"])),
                    ("weight", unsigned(scaled(&row["weight"], MILLION))),
                ])
            })
            .collect(),
    )
}

fn plan(value: &Json) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let regions = value["regions"].as_array().map_or(&[][..], Vec::as_slice);
    object([
        ("method", label(&value["method"])),
        (
            "regions",
            Value::Array(
                regions
                    .iter()
                    .filter(|region| region.is_string())
                    .take(PLAN_ROWS)
                    .map(label)
                    .collect(),
            ),
        ),
        ("data", weights(&value["data"])),
        ("rationale", text(&value["rationale"], TEXT_BYTES)),
        ("steering", label(&value["steering"]["model"])),
    ])
}

/// What the loop last said about itself.
fn loop_value(status: &Json, written: u64) -> Value {
    let local = &status["local"];
    let resources = &status["resources"];
    let duty = &status["duty"];
    let paused = reason(&status["paused_reason"]);
    let paused = duty_status(duty, written).map_or(paused.clone(), |duty| {
        let text = paused
            .as_str()
            .map_or_else(|| duty.clone(), |paused| format!("{duty} {paused}"));
        Value::String(short(&text, TEXT_BYTES))
    });
    object([
        ("state", label(&status["state"])),
        ("since", small(whole(&status["since"]))),
        ("written", small(Some(written.into()))),
        ("paused_reason", paused),
        ("machine", label(&status["machine"])),
        (
            "trial",
            trial(
                duty.get("trial")
                    .filter(|trial| trial.is_object())
                    .unwrap_or(&status["trial"]),
            ),
        ),
        ("plan", plan(&status["plan"])),
        (
            "local",
            object([
                ("exam_gain", decimal(whole(&local["exam_gain"]))),
                ("floor", decimal(whole(&local["floor"]))),
                (
                    "heldout_before",
                    decimal(scaled(&local["heldout_before"], MILLION)),
                ),
                (
                    "heldout_after",
                    decimal(scaled(&local["heldout_after"], MILLION)),
                ),
            ]),
        ),
        (
            "resources",
            object([
                ("memory", small(scaled(&resources["memory_gb"], GIGABYTE))),
                (
                    "memory_cap",
                    small(scaled(&resources["memory_cap_gb"], GIGABYTE)),
                ),
                ("gpu", label(&resources["gpu"])),
            ]),
        ),
    ])
}

fn duty_status(duty: &Json, written: u64) -> Option<String> {
    let message = match duty["phase"].as_str()? {
        "signed" | "filed" => "Registration is unconfirmed. Checking the signed ID again.",
        "registered" if duty["blocked"] == true => {
            "The registered edit has a blocked opening. Checking its deadline."
        }
        "registered" | "opened" => "The edit is registered. Checking the opening window.",
        "revealed" => "Checking the registered edit for a network verdict.",
        _ => return None,
    };
    let next = duty["next_check"]
        .as_u64()
        .map(|next| next.saturating_sub(written).div_ceil(1000));
    Some(match next {
        Some(0) => format!("{message} The next check is due."),
        Some(seconds) => format!("{message} The next check is in {seconds} seconds."),
        None => message.into(),
    })
}

/// The controls in force. The loop runs without a file, so its absence says so.
/// A steering choice that names no listed model with the contributor role
/// shows as "auto".
fn control_value(control: Option<&Json>, models: Option<&Models>) -> Value {
    let control = control.unwrap_or(&Json::Null);
    object([
        ("run", Value::Bool(control["run"].as_bool().unwrap_or(true))),
        (
            "max_memory",
            small(scaled(&control["max_memory_gb"], GIGABYTE).filter(|bytes| *bytes > 0)),
        ),
        (
            "steering",
            Value::String(steering(control["steering"].as_str(), models).into()),
        ),
    ])
}

/// The steering choice in force for the data directory `data`, as the
/// dashboard shows it.
pub(in crate::local) fn steering_in_force(data: &Root, models: Option<&Models>) -> Result<String> {
    let control = match directory(data)? {
        Some(directory) => read_json(&directory, CONTROL_FILE, CONTROL_BYTES)?,
        None => None,
    };
    let choice = control
        .as_ref()
        .and_then(|(control, _)| control["steering"].as_str());
    Ok(steering(choice, models).into())
}

pub(super) fn training_memory(data: &Root) -> Result<Option<u64>> {
    memory_limit(data, true)
}

pub(super) fn memory_limit(data: &Root, require_running: bool) -> Result<Option<u64>> {
    let Some(directory) = directory(data)? else {
        return Ok(None);
    };
    let Some((control, _)) = read_json(&directory, CONTROL_FILE, CONTROL_BYTES)? else {
        return Ok(None);
    };
    if require_running && control["run"] == false {
        return Err(Code::Cancelled);
    }
    if let Some(value) = control
        .get("max_memory_gb")
        .filter(|value| !value.is_null())
    {
        let bytes = scaled(value, GIGABYTE)
            .filter(|bytes| *bytes > 0)
            .ok_or(Code::Unverified)?;
        return u64::try_from(bytes)
            .map(Some)
            .map_err(|_| Code::LimitExceeded);
    }
    Ok(None)
}

/// Available edit workspace after the operator cap, job cap and memory
/// already held for this edit. Callers hold the node admission lock.
pub(super) fn edit_memory(
    data: &Root,
    measured: u64,
    job_cap: Option<u64>,
    reserved: u64,
) -> Result<u64> {
    measured
        .min(training_memory(data)?.unwrap_or(u64::MAX))
        .min(job_cap.unwrap_or(u64::MAX))
        .checked_sub(reserved)
        .ok_or(Code::LimitExceeded)
}

const OBJECTIVE_SWITCHES: [&str; 3] = ["repair", "bounties", "safety_reports"];

fn objective_switches(status: &Json) -> Result<Value> {
    let switches = status.get("objectives");
    if let Some(switches) = switches {
        let map = switches.as_object().ok_or(Code::Unverified)?;
        if map.iter().any(|(name, value)| {
            !OBJECTIVE_SWITCHES.contains(&name.as_str()) || !value.is_boolean()
        }) {
            return Err(Code::Unverified);
        }
    }
    Ok(object(OBJECTIVE_SWITCHES.map(|name| {
        let enabled = switches
            .and_then(|switches| switches[name].as_bool())
            .unwrap_or(true);
        (name, Value::Bool(enabled))
    })))
}

fn objective_fields(projection: Value, row: &Json) -> Value {
    let Value::Object(mut fields) = projection else {
        unreachable!("training projection");
    };
    if let Some(objective @ ("improvement" | "repair" | "bounty")) = row["objective"].as_str() {
        fields.insert("objective".into(), Value::String(objective.into()));
        fields.insert("episode".into(), small(whole(&row["episode"])));
        fields.insert("bounty".into(), hash(&row["bounty"]));
    }
    Value::Object(fields)
}

fn attempt(line: &Json) -> Value {
    let projection = object([
        ("time", small(whole(&line["time"]))),
        ("trial", trial(&line["trial"])),
        ("commit", hash(&line["commit"])),
        ("method", label(&line["method"])),
        ("data", weights(&line["data"])),
        ("rationale", text(&line["rationale"], TEXT_BYTES)),
        ("steering", label(&line["steering_model"])),
        ("exam_gain", decimal(whole(&line["exam_gain"]))),
        ("floor", decimal(whole(&line["floor"]))),
        (
            "heldout_change",
            decimal(scaled(&line["heldout_change"], MILLION)),
        ),
        ("submitted", Value::Bool(line["submitted"] == true)),
        ("why", reason(&line["why"])),
        ("next", reason(&line["next"])),
        ("outcome", label(&line["outcome"])),
        ("verdict", label(&line["verdict"])),
        ("gain", decimal(whole(&line["gain"]))),
        ("award", unsigned(whole(&line["award"]))),
        ("burn", unsigned(whole(&line["burn"]))),
        ("fees", unsigned(whole(&line["fees"]))),
    ]);
    objective_fields(projection, line)
}

// ---- reads

pub(super) fn status(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    intent.read()?;
    read_status(&node.2, node.13.models())
}

/// The IDs a steering choice may name: the models with the contributor
/// role, in the order of `models.json`.
fn model_ids(models: Option<&Models>) -> Value {
    Value::Array(models.map_or_else(Vec::new, |models| {
        models
            .planners()
            .take(MAX_MODELS)
            .map(|model| Value::String(model.id().into()))
            .collect()
    }))
}

fn read_status(data: &Root, models: Option<&Models>) -> Result<Value> {
    let (status, control) = match directory(data)? {
        Some(directory) => (
            read_json(&directory, STATUS_FILE, STATUS_BYTES)?,
            read_json(&directory, CONTROL_FILE, CONTROL_BYTES)?,
        ),
        None => (None, None),
    };
    let status = status.as_ref().map(|(status, written)| (status, *written));
    let observed = status.map_or(&Json::Null, |(status, _)| status);
    let projection = object([
        (
            "loop",
            status.map_or(Value::Null, |(status, written)| loop_value(status, written)),
        ),
        (
            "control",
            control_value(control.as_ref().map(|(control, _)| control), models),
        ),
        ("models", model_ids(models)),
        ("objectives", objective_switches(observed)?),
    ]);
    Ok(objective_fields(projection, observed))
}

pub(super) fn history(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let (rows, digest) = attempts(&node.2)?;
    node.1
        .page_slice(
            &read.principal,
            &OperationCodec::new(HISTORY)?,
            &input,
            (read.branch, read.at),
            (&rows, digest),
            |row| Ok(attempt(row)),
        )
        .map(Page::into_value)
}

/// The newest attempts first. A line the loop is still writing is left out.
fn attempts(data: &Root) -> Result<(Vec<Json>, blake3::Hash)> {
    let none = || (Vec::new(), blake3::hash(b""));
    let Some(directory) = directory(data)? else {
        return Ok(none());
    };
    let Some(mut file) = found(private::open_owned(&directory, HISTORY_FILE))? else {
        return Ok(none());
    };
    let size = file.metadata().map_err(storage)?.len();
    let start = size.saturating_sub(HISTORY_BYTES);
    file.seek(SeekFrom::Start(start)).map_err(storage)?;
    let mut raw = Vec::new();
    file.take(size - start)
        .read_to_end(&mut raw)
        .map_err(storage)?;
    // Neither end can supply a row until its line boundary is known.
    let mut lines = raw.split(|byte| *byte == b'\n');
    if start > 0 {
        lines.next();
    }
    lines.next_back();
    let mut cycles = std::collections::BTreeSet::new();
    let rows: Vec<Json> = lines
        .rev()
        .filter_map(|line| serde_json::from_slice::<Json>(line).ok())
        .filter(Json::is_object)
        .filter(|row| {
            row["cycle"]
                .as_u64()
                .is_none_or(|cycle| cycles.insert(cycle))
        })
        .take(HISTORY_ROWS)
        .collect();
    let mut digest = blake3::Hasher::new();
    for row in &rows {
        digest.update(row.to_string().as_bytes());
    }
    Ok((rows, digest.finalize()))
}

pub(super) fn sources(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let registry = Registry::read(&node.2)?;
    let mut digest = blake3::Hasher::new();
    for entry in &registry.entries {
        digest.update(entry.to_string().as_bytes());
    }
    node.1
        .page_slice(
            &read.principal,
            &OperationCodec::new(SOURCES)?,
            &input,
            (read.branch, read.at),
            (&registry.entries, digest.finalize()),
            |entry| Ok(source_value(entry)),
        )
        .map(Page::into_value)
}

/// Names exactly the entry a person looked at. A changed one needs a new look.
fn digest(entry: &Json) -> String {
    let mut digest = blake3::Hasher::new_derive_key("nacre/local/data-source/v1");
    digest.update(entry.to_string().as_bytes());
    digest.finalize().to_hex().to_string()
}

fn source_value(entry: &Json) -> Value {
    let status = entry["status"].as_str();
    let origin = entry["origin"].as_str();
    // The loop trains only on an approval a person gave, one by one or through
    // their standing source policy, so nothing else reads as one.
    let status = match status {
        Some("approved") if entry["decided_by"] == "human" || entry["decided_by"] == "policy" => {
            "approved"
        }
        Some("rejected") => "rejected",
        _ => "pending",
    };
    object([
        ("id", label(&entry["id"])),
        ("digest", Value::String(digest(entry))),
        ("name", label(&entry["name"])),
        ("url", text(&entry["url"], URL_BYTES)),
        ("revision", label(&entry["revision"])),
        ("license", label(&entry["license"])),
        (
            "license_evidence_url",
            text(&entry["license_evidence_url"], URL_BYTES),
        ),
        ("size", small(whole(&entry["size_bytes"]))),
        (
            "origin",
            origin.map_or(Value::Null, |origin| {
                Value::String(short(origin, LABEL_BYTES))
            }),
        ),
        ("note", text(&entry["provenance_note"], TEXT_BYTES)),
        ("status", Value::String(status.into())),
        ("decided_at", small(whole(&entry["decided_at"]))),
    ])
}

// ---- writes

/// `sources.json` with every field its writers gave an entry.
struct Registry {
    raw: Option<Json>,
    entries: Vec<Json>,
}

impl Registry {
    fn read(data: &Root) -> Result<Self> {
        let raw = match directory(data)? {
            Some(directory) => read_json(&directory, SOURCES_FILE, SOURCES_BYTES)?,
            None => None,
        }
        .map(|(raw, _)| raw);
        let entries = match &raw {
            None => Vec::new(),
            Some(file) => Self::entries(file)?.to_vec(),
        };
        Ok(Self { raw, entries })
    }

    fn entries(file: &Json) -> Result<&[Json]> {
        let entries = file["sources"]
            .as_array()
            .filter(|_| file["version"] == 1)
            .ok_or(Code::Unverified)?;
        if entries.len() > SOURCE_ROWS {
            return Err(Code::TooLarge);
        }
        let mut seen = std::collections::BTreeSet::new();
        for entry in entries {
            let id = entry["id"].as_str().ok_or(Code::Unverified)?;
            if id.is_empty() || id.len() > LABEL_BYTES || !seen.insert(id) {
                return Err(Code::Unverified);
            }
            super::training_host::teacher::validate_fetch_pin(entry)?;
        }
        Ok(entries)
    }

    /// Replace the file in one rename under the lock. A writer that takes no
    /// lock still cannot lose its change here.
    fn write(self, data: &Root) -> Result<()> {
        let file = json!({"version": 1, "sources": self.entries});
        let mut raw = serde_json::to_vec_pretty(&file).map_err(|_| Code::Internal)?;
        raw.push(b'\n');
        if raw.len() as u64 > SOURCES_BYTES {
            return Err(Code::LimitExceeded);
        }
        let directory = writable(data)?;
        let now = read_json(&directory, SOURCES_FILE, SOURCES_BYTES)?.map(|(raw, _)| raw);
        if now != self.raw {
            return Err(Code::StaleReference);
        }
        private::replace_durable(&directory, SOURCES_FILE, &raw).map_err(storage)
    }
}

fn writable(data: &Root) -> Result<Root> {
    if let Some(directory) = directory(data)? {
        return Ok(directory);
    }
    data.create_dir(DIRECTORY).map_err(storage)
}

fn required<'a>(input: &'a Value, name: &str) -> Result<&'a Value> {
    input.get(name).ok_or(Code::InvalidArgument)
}

fn flag(input: &Value, name: &str) -> Result<bool> {
    required(input, name)?
        .as_bool()
        .ok_or(Code::InvalidArgument)
}

fn number(value: &Value) -> Result<u64> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or(Code::InvalidArgument)
}

/// Plain text of a person, 1 to `max` bytes on one line.
fn line<'a>(input: &'a Value, name: &str, max: usize) -> Result<&'a str> {
    required(input, name)?
        .as_str()
        .filter(|text| {
            !text.is_empty()
                && text.len() <= max
                && text.trim() == *text
                && !text.chars().any(char::is_control)
        })
        .ok_or(Code::InvalidArgument)
}

/// A web address. The page links to it, so nothing but https is taken.
fn link<'a>(input: &'a Value, name: &str) -> Result<&'a str> {
    let text = line(input, name, URL_BYTES)?;
    let host = text
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .filter(|host| !host.is_empty() && !host.contains('@'));
    if host.is_none() || text.contains(char::is_whitespace) {
        return Err(Code::InvalidArgument);
    }
    Ok(text)
}

struct Decision<'a> {
    id: &'a str,
    digest: &'a str,
    status: &'static str,
}

fn decision(input: &Value) -> Result<Decision<'_>> {
    Ok(Decision {
        id: line(input, "id", LABEL_BYTES)?,
        digest: line(input, "digest", HASH_HEX_CHARS)?,
        status: if flag(input, "approve")? {
            "approved"
        } else {
            "rejected"
        },
    })
}

pub(super) fn source_decide(call: Start<'_>) -> Result<Value> {
    let (node, Intent::Contributor, input) = call.into_parts::<Node>()? else {
        return Err(Code::Internal);
    };
    decide(&node.2, &decision(&input)?, now()?)
}

fn decide(data: &Root, decision: &Decision<'_>, at: u64) -> Result<Value> {
    let _lock = Lock::take(data)?;
    let mut registry = Registry::read(data)?;
    let entry = registry
        .entries
        .iter_mut()
        .find(|entry| entry["id"] == decision.id)
        .ok_or(Code::NotFound)?;
    if digest(entry) != decision.digest {
        return Err(Code::StaleReference);
    }
    // For one source the later decision counts, whatever the clocks say.
    let before = whole(&entry["decided_at"]).and_then(|old| u64::try_from(old).ok());
    let at = before.map_or(at, |old| at.max(old.saturating_add(1)));
    let entry = entry.as_object_mut().ok_or(Code::Unverified)?;
    entry.insert("status".into(), decision.status.into());
    entry.insert("decided_by".into(), "human".into());
    entry.insert("decided_at".into(), at.into());
    registry.write(data)?;
    Ok(accepted())
}

/// Everything about a source that a person names. Adding it approves nothing.
fn new_source(input: &Value) -> Result<Map<String, Json>> {
    let size = match input.get("size") {
        Some(size) => Json::from(number(size)?),
        None => Json::Null,
    };
    let note = match input.get("note") {
        Some(_) => line(input, "note", NOTE_BYTES)?,
        None => "",
    };
    let Json::Object(entry) = json!({
        "name": line(input, "name", LABEL_BYTES)?,
        "url": link(input, "url")?,
        "revision": line(input, "revision", LABEL_BYTES)?,
        "license": line(input, "license", LABEL_BYTES)?,
        "license_evidence_url": link(input, "license_evidence_url")?,
        "size_bytes": size,
        "origin": "added-by-human",
        "provenance_note": note,
        "status": "pending",
        "decided_by": null,
        "decided_at": null,
    }) else {
        return Err(Code::Internal);
    };
    Ok(entry)
}

pub(super) fn source_add(call: Start<'_>) -> Result<Value> {
    let (node, Intent::Contributor, input) = call.into_parts::<Node>()? else {
        return Err(Code::Internal);
    };
    add(&node.2, new_source(&input)?)
}

fn add(data: &Root, mut entry: Map<String, Json>) -> Result<Value> {
    let _lock = Lock::take(data)?;
    let mut registry = Registry::read(data)?;
    let same = |field: &str, old: &Json| old[field] == entry[field];
    if registry
        .entries
        .iter()
        .any(|old| same("url", old) && same("revision", old))
    {
        return Err(Code::InvalidArgument);
    }
    if registry.entries.len() >= SOURCE_ROWS {
        return Err(Code::LimitExceeded);
    }
    let name = entry["name"].as_str().ok_or(Code::Internal)?;
    let id = free_id(name, &registry.entries);
    entry.insert("id".into(), id.into());
    registry.entries.push(Json::Object(entry));
    registry.write(data)?;
    Ok(accepted())
}

/// Lowercase letters, digits, dots and dashes of the name, with a number
/// behind it when an entry has that ID already.
fn free_id(name: &str, entries: &[Json]) -> String {
    let mut id = String::new();
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || (matches!(ch, '.' | '_') && !id.is_empty()) {
            id.push(ch);
        } else if !id.is_empty() && !id.ends_with('-') {
            id.push('-');
        }
        // Room for the number.
        if id.len() >= SOURCE_ID_BYTES - 6 {
            break;
        }
    }
    let id = match id.trim_end_matches('-') {
        "" => "source",
        id => id,
    };
    let taken = |id: &str| entries.iter().any(|entry| entry["id"] == id);
    if !taken(id) {
        return id.into();
    }
    (2..)
        .map(|number: u32| format!("{id}-{number}"))
        .find(|id| !taken(id))
        .expect("the list is bounded")
}

fn control_file(input: &Value, models: Option<&Models>) -> Result<Json> {
    let choice = line(input, "steering", MAX_ID_BYTES)?;
    if !steering_choice(choice, models) {
        return Err(Code::InvalidArgument);
    }
    let memory = match input.get("max_memory") {
        None => Json::Null,
        Some(bytes) => match number(bytes)? {
            0 => return Err(Code::InvalidArgument),
            bytes => json!(bytes as f64 / GIGABYTE),
        },
    };
    Ok(json!({
        "run": flag(input, "run")?,
        "max_memory_gb": memory,
        "steering": choice,
    }))
}

pub(super) fn control(call: Start<'_>) -> Result<Value> {
    let (node, Intent::Contributor, input) = call.into_parts::<Node>()? else {
        return Err(Code::Internal);
    };
    set_control(&node.2, &control_file(&input, node.13.models())?)
}

fn set_control(data: &Root, control: &Json) -> Result<Value> {
    let mut raw = serde_json::to_vec_pretty(control).map_err(|_| Code::Internal)?;
    raw.push(b'\n');
    private::replace_durable(&writable(data)?, CONTROL_FILE, &raw).map_err(storage)?;
    Ok(accepted())
}

fn accepted() -> Value {
    object([("accepted", Value::Bool(true))])
}

fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
        .ok_or(Code::Unavailable)
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(test)]
#[test]
fn training_reads_project_the_objective_and_switches() {
    let source = serde_json::json!({
        "objective": "repair", "episode": "42", "bounty": null, "cycle": 1,
        "submitted": false, "why": "Registration is unconfirmed.",
        "next": "Check the signed ID again."
    });
    let row = attempt(&source);
    assert_eq!(row.get("objective").and_then(Value::as_str), Some("repair"));
    assert_eq!(row.get("episode").and_then(Value::as_str), Some("42"));
    assert_eq!(row.get("bounty"), Some(&Value::Null));
    let tree = crate::training::enroll::tests::Scratch::new();
    let root = Root::test_approved(&tree.0);
    let directory = root.create_dir("contributor").unwrap();
    std::io::Write::write_all(
        &mut directory.create_private(STATUS_FILE).unwrap(),
        source.to_string().as_bytes(),
    )
    .unwrap();
    let status = read_status(&root, None).unwrap();
    assert_eq!(
        status.get("objective").and_then(Value::as_str),
        Some("repair")
    );
    assert_eq!(status.get("episode").and_then(Value::as_str), Some("42"));
    assert_eq!(status.get("bounty"), Some(&Value::Null));
    for name in ["repair", "bounties", "safety_reports"] {
        assert_eq!(
            status.get("objectives").unwrap().get(name),
            Some(&Value::Bool(true))
        );
    }
}

#[cfg(test)]
#[test]
fn training_attempt_keeps_reason_and_recovery_step_separate() {
    let source = serde_json::json!({
        "cycle": 1, "submitted": false, "why": "Registration is unconfirmed.",
        "next": "Check the signed ID again."
    });
    let row = attempt(&source);
    assert_eq!(
        row.get("why").and_then(Value::as_str),
        Some("Registration is unconfirmed.")
    );
    assert_eq!(
        row.get("next").and_then(Value::as_str),
        Some("Check the signed ID again.")
    );
    assert_eq!(
        attempt(&serde_json::json!({})).get("next"),
        Some(&Value::Null)
    );
}
