//! The person's model list, `models.json` in the launcher configuration
//! directory.
//!
//! Only the person writes the file; no agent, request or node operation
//! changes it. Without it the built-in model client is off and the person's
//! own agent drives the node through MCP or the CLI. The order of the models
//! in the file is the order of preference for each role.
//!
//! The file is read through the private config reader: a regular file owned
//! by the effective user, mode 0600 on Unix and owner-only on Windows, one
//! link and no link in its place. Every field is checked and an unknown field
//! refuses the whole file. A refusal names the field, never a value, because a
//! header value can be a secret.

use std::{
    collections::BTreeSet,
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};

use crate::{
    failure::Failure,
    local::{manifest::schema::Code, private, roots::Root},
};

pub(in crate::local) const FILE: &str = "models.json";
const MAX_FILE_BYTES: u64 = 64 << 10;
pub(in crate::local) const MAX_MODELS: usize = 16;
/// A model ID fits a label, so status, plans and history show it whole.
pub(in crate::local) const MAX_ID_BYTES: usize = crate::local::manifest::schema::LABEL_BYTES;
/// The steering choices that are not model IDs.
const STEERING_WORDS: [&str; 2] = ["auto", "off"];
const MAX_HEADERS: usize = 8;
const MAX_IN_FLIGHT: u64 = 8;
/// The bound of the list-wide limit: every model at its own largest limit.
const MAX_TOTAL_IN_FLIGHT: u64 = MAX_IN_FLIGHT * MAX_MODELS as u64;
const MAX_ENDPOINT_BYTES: usize = 2048;
const MAX_KEY_PATH_BYTES: usize = 4096;
const MAX_HEADER_NAME_BYTES: usize = 64;
const MAX_HEADER_VALUE_BYTES: usize = 1024;

/// Header names the client sets itself, framing headers and the ones the
/// endpoint address or the key file decide.
const RESERVED_HEADERS: [&str; 10] = [
    "accept",
    "authorization",
    "connection",
    "content-length",
    "content-type",
    "expect",
    "host",
    "idempotency-key",
    "proxy-authorization",
    "transfer-encoding",
];

/// What a configured model may be used for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::local) enum ModelRole {
    Interactive,
    Contributor,
    Teacher,
}

impl ModelRole {
    pub(in crate::local) const ALL: [Self; 3] =
        [Self::Interactive, Self::Contributor, Self::Teacher];

    pub(in crate::local) fn name(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Contributor => "contributor",
            Self::Teacher => "teacher",
        }
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The checked contents of `models.json`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::local) struct Models {
    endpoint: Endpoint,
    key_file: Option<PathBuf>,
    /// The key file of a role, in place of `key_file` for that role.
    role_keys: Vec<(ModelRole, PathBuf)>,
    /// How many requests may run at once across every model.
    max_in_flight: Option<u8>,
    models: Vec<Model>,
}

/// The one address every request goes to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::local) struct Endpoint {
    url: String,
    https: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::local) struct Model {
    id: String,
    roles: u8,
    headers: Vec<(String, String)>,
    max_in_flight: u8,
}

impl Models {
    /// The list in `config`, or `None` without the file.
    pub(in crate::local) fn read(config: &Root) -> Result<Option<Self>, Failure> {
        match private::read_config(config, FILE, MAX_FILE_BYTES) {
            Ok(raw) => Self::parse(&raw).map(Some).map_err(Invalid::failure),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::FileTooLarge => Err(Invalid(format!(
                "models.json is larger than {MAX_FILE_BYTES} bytes."
            ))
            .failure()),
            Err(error) => Err(Failure::startup_io(
                error,
                Invalid("models.json could not be read.".into()).failure(),
            )),
        }
    }

    pub(in crate::local) fn parse(raw: &[u8]) -> Result<Self, Invalid> {
        let Strict(value) = serde_json::from_slice(raw).map_err(Invalid::syntax)?;
        let Value::Object(fields) = value else {
            return Err(Invalid::new("models.json must hold one JSON object."));
        };
        let fields = Fields::new(
            fields,
            "models.json",
            &[
                "version",
                "endpoint",
                "key_file",
                "key_files",
                "max_in_flight",
                "models",
            ],
        )?;
        if fields.require("version")?.as_u64() != Some(1) {
            return Err(Invalid::new("`version` must be 1."));
        }
        let endpoint = Endpoint::parse(
            fields
                .require("endpoint")?
                .as_str()
                .ok_or_else(|| Invalid::new("`endpoint` must be a text address."))?,
        )?;
        let key_file = fields
            .optional("key_file")
            .map(|path| {
                key_file(
                    path.as_str()
                        .ok_or_else(|| Invalid::new("`key_file` must be a text path."))?,
                )
            })
            .transpose()?;
        let role_keys = match fields.optional("key_files") {
            None => Vec::new(),
            Some(Value::Object(paths)) => role_keys(paths)?,
            Some(_) => return Err(Invalid::new("`key_files` must be an object.")),
        };
        let max_in_flight = fields
            .optional("max_in_flight")
            .map(|value| {
                value
                    .as_u64()
                    .filter(|count| (1..=MAX_TOTAL_IN_FLIGHT).contains(count))
                    .and_then(|count| u8::try_from(count).ok())
                    .ok_or_else(|| {
                        Invalid(format!(
                            "`max_in_flight` must be a whole number from 1 to {MAX_TOTAL_IN_FLIGHT}."
                        ))
                    })
            })
            .transpose()?;
        let Value::Array(entries) = fields.require("models")? else {
            return Err(Invalid::new("`models` must be a list."));
        };
        if !(1..=MAX_MODELS).contains(&entries.len()) {
            return Err(Invalid(format!(
                "`models` must list 1 to {MAX_MODELS} models."
            )));
        }
        let mut ids = BTreeSet::new();
        let mut models = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let model = Model::parse(entry, index)?;
            if !ids.insert(model.id.clone()) {
                return Err(Invalid(format!(
                    "`models[{index}].id` repeats the ID of an earlier model."
                )));
            }
            models.push(model);
        }
        Ok(Self {
            endpoint,
            key_file,
            role_keys,
            max_in_flight,
            models,
        })
    }

    pub(in crate::local) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub(in crate::local) fn key_file(&self) -> Option<&Path> {
        self.key_file.as_deref()
    }

    /// The key file for work that needs `role`: its own entry in
    /// `key_files`, otherwise `key_file`. A role with an entry never falls
    /// back to another role's key, also when its own file is unavailable.
    pub(in crate::local) fn key_file_for(&self, role: ModelRole) -> Option<&Path> {
        self.role_keys
            .iter()
            .find(|(named, _)| *named == role)
            .map(|(_, path)| path.as_path())
            .or(self.key_file())
    }

    /// How many requests may run at once across every model, counted across
    /// every caller, or `None` when only each model's own limit applies.
    pub(in crate::local) fn max_in_flight(&self) -> Option<usize> {
        self.max_in_flight.map(usize::from)
    }

    /// Every configured model in the order of the file.
    pub(in crate::local) fn models(&self) -> &[Model] {
        &self.models
    }

    pub(in crate::local) fn model(&self, id: &str) -> Option<&Model> {
        self.models.iter().find(|model| model.id == id)
    }

    /// The models that may plan unattended attempts, in the order of the file.
    pub(in crate::local) fn planners(&self) -> impl Iterator<Item = &Model> {
        self.models
            .iter()
            .filter(|model| model.has(ModelRole::Contributor))
    }
}

impl Model {
    fn parse(entry: &Value, index: usize) -> Result<Self, Invalid> {
        let at = format!("models[{index}]");
        let Value::Object(fields) = entry else {
            return Err(Invalid(format!("`{at}` must be an object.")));
        };
        let fields = Fields::new(
            fields.clone(),
            &at,
            &["id", "roles", "headers", "max_in_flight"],
        )?;
        let id = fields
            .require("id")?
            .as_str()
            .filter(|id| model_id(id))
            .ok_or_else(|| {
                Invalid(format!(
                    "`{at}.id` must be 1 to {MAX_ID_BYTES} ASCII letters, digits or the signs / _ . -, \
                     and not \"auto\" or \"off\" in any letter case"
                ))
            })?
            .to_owned();
        let Value::Array(names) = fields.require("roles")? else {
            return Err(Invalid(format!("`{at}.roles` must be a list.")));
        };
        let mut roles = 0;
        for name in names {
            let role = ModelRole::ALL
                .into_iter()
                .find(|role| name.as_str() == Some(role.name()))
                .ok_or_else(|| {
                    Invalid(format!(
                        "`{at}.roles` may hold only \"interactive\", \"contributor\" and \"teacher\"."
                    ))
                })?;
            if roles & role.bit() != 0 {
                return Err(Invalid(format!(
                    "`{at}.roles` names \"{}\" twice.",
                    role.name()
                )));
            }
            roles |= role.bit();
        }
        if roles == 0 {
            return Err(Invalid(format!(
                "`{at}.roles` must name at least one role."
            )));
        }
        let headers = match fields.optional("headers") {
            None => Vec::new(),
            Some(Value::Object(headers)) => headers_of(headers, &at)?,
            Some(_) => return Err(Invalid(format!("`{at}.headers` must be an object."))),
        };
        let max_in_flight = match fields.optional("max_in_flight") {
            None => 1,
            Some(value) => value
                .as_u64()
                .filter(|count| (1..=MAX_IN_FLIGHT).contains(count))
                .and_then(|count| u8::try_from(count).ok())
                .ok_or_else(|| {
                    Invalid(format!(
                        "`{at}.max_in_flight` must be a whole number from 1 to {MAX_IN_FLIGHT}."
                    ))
                })?,
        };
        Ok(Self {
            id,
            roles,
            headers,
            max_in_flight,
        })
    }

    pub(in crate::local) fn id(&self) -> &str {
        &self.id
    }

    pub(in crate::local) fn has(&self, role: ModelRole) -> bool {
        self.roles & role.bit() != 0
    }

    /// Whether the contributor agent may use it, in either mode.
    pub(in crate::local) fn contributes(&self) -> bool {
        self.has(ModelRole::Interactive) || self.has(ModelRole::Contributor)
    }

    pub(in crate::local) fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub(in crate::local) fn max_in_flight(&self) -> usize {
        usize::from(self.max_in_flight)
    }
}

impl Endpoint {
    fn parse(url: &str) -> Result<Self, Invalid> {
        let refuse = || {
            Invalid::new(
                "`endpoint` must be an https address with a host and a path, such as \
                 https://models.example/v1/chat/completions, or an http address on \
                 127.0.0.1, localhost or [::1].",
            )
        };
        if url.len() > MAX_ENDPOINT_BYTES {
            return Err(Invalid(format!(
                "`endpoint` is longer than {MAX_ENDPOINT_BYTES} bytes."
            )));
        }
        let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(rest), _) => (true, rest),
            (None, Some(rest)) => (false, rest),
            (None, None) => return Err(refuse()),
        };
        let split = rest.find('/').ok_or_else(refuse)?;
        let (authority, path) = rest.split_at(split);
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (address, port) = bracketed.split_once(']').ok_or_else(refuse)?;
                address.parse::<Ipv6Addr>().map_err(|_| refuse())?;
                (Host::V6(address), port)
            }
            None => match authority.rsplit_once(':') {
                Some((host, _)) => (
                    Host::named(host).ok_or_else(refuse)?,
                    &authority[host.len()..],
                ),
                None => (Host::named(authority).ok_or_else(refuse)?, ""),
            },
        };
        if !port.is_empty() {
            let digits = port.strip_prefix(':').ok_or_else(refuse)?;
            if digits.is_empty()
                || digits.len() > 5
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
                || !(1..=65_535).contains(&digits.parse::<u32>().map_err(|_| refuse())?)
            {
                return Err(refuse());
            }
        }
        if !https && !host.loopback() {
            return Err(Invalid::new(
                "`endpoint` may use http only on 127.0.0.1, localhost or [::1]; use https elsewhere.",
            ));
        }
        if !url_path(path) {
            return Err(Invalid::new(
                "`endpoint` has a character its path may not hold: use letters, digits, \
                 percent escapes and - . _ ~ ! $ & ' ( ) * + , ; = : @ / ?, and no #.",
            ));
        }
        if dot_segment(path) {
            return Err(Invalid::new(
                "`endpoint` has a . or .. segment in its path; write the path the server uses.",
            ));
        }
        Ok(Self {
            url: url.into(),
            https,
        })
    }

    pub(in crate::local) fn url(&self) -> &str {
        &self.url
    }

    /// The only protocol curl may use for this address.
    pub(in crate::local) fn protocol(&self) -> &'static str {
        if self.https { "=https" } else { "=http" }
    }
}

enum Host<'a> {
    Name(&'a str),
    V4(Ipv4Addr),
    V6(&'a str),
}

impl<'a> Host<'a> {
    fn named(host: &'a str) -> Option<Self> {
        if let Ok(address) = host.parse::<Ipv4Addr>() {
            return Some(Self::V4(address));
        }
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        (host.len() <= 253 && host.split('.').all(label)).then_some(Self::Name(host))
    }

    fn loopback(&self) -> bool {
        match self {
            Self::Name(name) => name.eq_ignore_ascii_case("localhost"),
            Self::V4(address) => *address == Ipv4Addr::LOCALHOST,
            Self::V6(address) => address.parse::<Ipv6Addr>() == Ok(Ipv6Addr::LOCALHOST),
        }
    }
}

fn url_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if !bytes
                .get(index + 1..index + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte)) {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether the path, before any query, has a `.` or `..` segment, written
/// plainly or with percent escapes. Clients resolve such segments
/// differently, so the address would not name one target.
fn dot_segment(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    path.split('/').any(|segment| {
        let plain = segment.to_ascii_lowercase().replace("%2e", ".");
        matches!(plain.as_str(), "." | "..")
    })
}

/// A model ID as an edit recipe records it, never one of the steering words.
pub(in crate::local) fn model_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_.-".contains(&byte))
        && !STEERING_WORDS
            .iter()
            .any(|word| id.eq_ignore_ascii_case(word))
}

/// Who plans unattended attempts under the steering choice `choice`:
/// "off", "auto", or the ID of a listed model with the contributor role.
/// A choice that names no such model, or no longer does, counts as "auto".
pub(in crate::local) fn steering<'a>(choice: Option<&'a str>, models: Option<&Models>) -> &'a str {
    match choice {
        Some("off") => "off",
        Some(id) if models.is_some_and(|models| models.planners().any(|model| model.id == id)) => {
            id
        }
        _ => "auto",
    }
}

/// Whether a person may set `choice` as the steering choice now.
pub(in crate::local) fn steering_choice(choice: &str, models: Option<&Models>) -> bool {
    steering(Some(choice), models) == choice
}

fn key_file(path: &str) -> Result<PathBuf, Invalid> {
    let refuse = || {
        Invalid::new(
            "`key_file` must be the absolute path of a file, without . or .. parts, \
             or be left out for an endpoint that needs no key.",
        )
    };
    // Components drop inner "." parts, so the text is checked as written.
    if path.len() > MAX_KEY_PATH_BYTES
        || path.ends_with(['/', '\\'])
        || path
            .split(['/', '\\'])
            .any(|part| matches!(part, "." | ".."))
    {
        return Err(refuse());
    }
    let path = Path::new(path);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(refuse());
    }
    Ok(path.to_path_buf())
}

/// The `key_files` object: one checked path for each role it names.
fn role_keys(paths: &Map<String, Value>) -> Result<Vec<(ModelRole, PathBuf)>, Invalid> {
    if paths.is_empty() {
        return Err(Invalid::new("`key_files` must name at least one role."));
    }
    paths
        .iter()
        .map(|(name, path)| {
            let role = ModelRole::ALL
                .into_iter()
                .find(|role| role.name() == name)
                .ok_or_else(|| {
                    Invalid::new(
                        "`key_files` may name only \"interactive\", \"contributor\" and \"teacher\".",
                    )
                })?;
            let at = format!("key_files.{}", role.name());
            let path = path
                .as_str()
                .ok_or_else(|| Invalid(format!("`{at}` must be a text path.")))?;
            let named = |Invalid(message): Invalid| {
                Invalid(message.replacen("`key_file`", &format!("`{at}`"), 1))
            };
            key_file(path).map(|path| (role, path)).map_err(named)
        })
        .collect()
}

fn headers_of(headers: &Map<String, Value>, at: &str) -> Result<Vec<(String, String)>, Invalid> {
    if headers.len() > MAX_HEADERS {
        return Err(Invalid(format!(
            "`{at}.headers` may hold at most {MAX_HEADERS} headers."
        )));
    }
    let mut seen = BTreeSet::new();
    let mut checked = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let token = (1..=MAX_HEADER_NAME_BYTES).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
        if !token {
            return Err(Invalid(format!(
                "`{at}.headers` has a name that is not 1 to {MAX_HEADER_NAME_BYTES} letters, digits \
                 or the signs ! # $ % & ' * + - . ^ _ ` | ~"
            )));
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(Invalid(format!(
                "`{at}.headers` may not set `{name}`; the node sets it itself."
            )));
        }
        if !seen.insert(lower) {
            return Err(Invalid(format!(
                "`{at}.headers` names `{name}` twice, in any letter case."
            )));
        }
        let value = value
            .as_str()
            .filter(|value| {
                (1..=MAX_HEADER_VALUE_BYTES).contains(&value.len())
                    && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
                    && !value.starts_with(' ')
                    && !value.ends_with(' ')
            })
            .ok_or_else(|| {
                Invalid(format!(
                    "`{at}.headers.{name}` must be 1 to {MAX_HEADER_VALUE_BYTES} printable ASCII \
                     characters without a space at either end."
                ))
            })?;
        checked.push((name.clone(), value.to_owned()));
    }
    Ok(checked)
}

/// An object's fields, refusing names outside `known`.
struct Fields(Map<String, Value>);

impl Fields {
    fn new(fields: Map<String, Value>, at: &str, known: &[&str]) -> Result<Self, Invalid> {
        if let Some(name) = fields.keys().find(|name| !known.contains(&name.as_str())) {
            let shown: String = name.chars().take(64).collect();
            return Err(Invalid(format!("`{at}` has an unknown field `{shown}`.")));
        }
        Ok(Self(fields))
    }

    fn require(&self, name: &str) -> Result<&Value, Invalid> {
        self.0
            .get(name)
            .ok_or_else(|| Invalid(format!("The field `{name}` is missing.")))
    }

    fn optional(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }
}

/// The refusal of a built-in client request without `models.json`.
pub(in crate::local) fn off() -> Failure {
    Failure::StatusRead {
        code: Code::Unavailable,
        message: "The built-in model client is off.",
        hint: "Write models.json in the launcher configuration directory to name an endpoint \
               and its models, or drive the node with your own agent."
            .into(),
    }
}

/// Why `models.json` was refused, naming the field and never its value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::local) struct Invalid(pub(in crate::local) String);

impl Invalid {
    fn new(message: &str) -> Self {
        Self(message.into())
    }

    fn syntax(error: serde_json::Error) -> Self {
        let place = format!("line {}, column {}", error.line(), error.column());
        Self(match error.classify() {
            serde_json::error::Category::Data => {
                format!("models.json repeats a field name in one object ({place}).")
            }
            _ => format!("models.json is not valid JSON ({place})."),
        })
    }

    pub(in crate::local) fn failure(self) -> Failure {
        Failure::StatusRead {
            code: Code::InvalidArgument,
            message: "The model list in models.json is invalid.",
            hint: format!(
                "{} Fix models.json in the launcher configuration directory, or remove it to \
                 turn the built-in model client off.",
                self.0
            ),
        }
    }
}

/// A JSON value whose objects never repeat a field name.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number outside JSON"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.into()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(value)) = items.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(name) = entries.next_key::<String>()? {
            let Strict(value) = entries.next_value()?;
            if fields.insert(name, value).is_some() {
                return Err(de::Error::custom("repeated field name"));
            }
        }
        Ok(Value::Object(fields))
    }
}

#[cfg(test)]
pub(super) mod tests;
