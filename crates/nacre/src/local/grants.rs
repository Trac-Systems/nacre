//! Host policy and live, daemon-local grants for the local interface.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_crypto::Net;

use crate::failure::Failure;
#[cfg(unix)]
use crate::failure::RefusalReason;

use super::{
    codec::Value,
    manifest::{OPERATIONS, Operation, schema::Code},
    private,
    roots::Root,
    schema::{self, Shape},
};

pub(super) mod access;
mod memory;
#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, windows))]
#[path = "grants/windows_tests.rs"]
mod tests;

pub(super) const POLICY_FILE: &str = "grants.json";
const POLICY_ROW: &str = "{principal:Label,client:Label,network:U,fork:U,operations:[Label,256]}";
// Lower bound for a structurally valid row, before checking its field values.
const MIN_ROW_BYTES: usize =
    br#"{"principal":"","client":"","network":0,"fork":0,"operations":[]}"#.len();

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Client {
    Cli,
    Mcp,
    Dashboard,
}

impl Client {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Mcp => "mcp",
            Self::Dashboard => "dashboard",
        }
    }

    fn parse(name: &str) -> Result<Self, Code> {
        match name {
            "cli" => Ok(Self::Cli),
            "mcp" => Ok(Self::Mcp),
            "dashboard" => Ok(Self::Dashboard),
            _ => Err(Code::InvalidArgument),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Subject {
    pub principal: String,
    pub client: Client,
    pub net: Net,
}

impl Subject {
    pub(super) fn decode(value: &Value) -> Result<Self, Code> {
        let principal = text(value, "principal")?;
        if principal.is_empty() {
            return Err(Code::InvalidArgument);
        }
        let client = Client::parse(text(value, "client")?)?;
        let net = Net::new(number(value, "network")?, number(value, "fork")?)
            .map_err(|_| Code::InvalidArgument)?;
        Ok(Self {
            principal: principal.into(),
            client,
            net,
        })
    }

    fn key(&self) -> (Client, String, u32, u32) {
        (
            self.client,
            self.principal.clone(),
            self.net.network_id(),
            self.net.fork_id(),
        )
    }
}

pub(super) fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Code> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(Code::Internal)
}

pub(super) fn number(value: &Value, field: &str) -> Result<u32, Code> {
    value
        .get(field)
        .and_then(Value::as_u32)
        .ok_or(Code::Internal)
}

#[derive(Clone)]
pub(super) struct Scope(Vec<&'static Operation>);

impl Scope {
    pub(super) fn decode(value: &Value) -> Result<Self, Code> {
        Self::decode_operations(value)?.require_sorted()
    }

    fn decode_policy(value: &Value) -> Result<Self, Code> {
        // Host policy lists approved operations in any order. Keep the scope
        // sorted for lookup and apply the same duplicate check as on the wire.
        let mut scope = Self::decode_operations(value)?;
        scope.0.sort_unstable_by_key(|operation| operation.name);
        scope.require_sorted()
    }

    fn decode_operations(value: &Value) -> Result<Self, Code> {
        let values = value
            .get("operations")
            .and_then(Value::as_array)
            .ok_or(Code::Internal)?;
        if values.is_empty() {
            return Err(Code::InvalidArgument);
        }
        let mut operations = Vec::with_capacity(values.len());
        for value in values {
            let name = value.as_str().ok_or(Code::Internal)?;
            operations.push(
                OPERATIONS
                    .iter()
                    .find(|row| row.name == name)
                    .ok_or(Code::InvalidArgument)?,
            );
        }
        Ok(Self(operations))
    }

    fn require_sorted(self) -> Result<Self, Code> {
        self.0
            .is_sorted_by(|left, right| left.name < right.name)
            .then_some(self)
            .ok_or(Code::InvalidArgument)
    }

    fn find(&self, name: &str) -> Option<&'static Operation> {
        self.0
            .binary_search_by(|row| row.name.cmp(name))
            .ok()
            .map(|index| self.0[index])
    }

    pub(super) fn authorize(&self, name: &str) -> Result<(), Code> {
        let operation = self.find(name).ok_or(Code::PermissionDenied)?;
        if operation.role.human_guarded() {
            return Err(Code::HumanActionRequired);
        }
        Ok(())
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &'static str> {
        self.0.iter().map(|row| row.name)
    }
}

/// The file contains policy only. The launcher opens the fixed config
/// directory and neither a request nor the active data root can select it.
pub(super) fn check_policy(config: &Root, subject: &Subject, scope: &Scope) -> Result<(), Code> {
    let budget = policy_budget(config).map_err(request_code)?;
    check_policy_with_budget(config, subject, scope, PolicyBudget::Measured(budget))
}

enum PolicyBudget {
    Measured(u64),
    Supplied(u64),
}

impl From<u64> for PolicyBudget {
    fn from(bytes: u64) -> Self {
        Self::Supplied(bytes)
    }
}

impl PolicyBudget {
    fn bytes(&self) -> u64 {
        match *self {
            Self::Measured(bytes) | Self::Supplied(bytes) => bytes,
        }
    }

    fn exceeded(&self) -> Failure {
        match self {
            Self::Measured(_) => policy_shortage(),
            Self::Supplied(_) => Code::TooLarge.into(),
        }
    }
}

fn policy_budget(config: &Root) -> Result<u64, Failure> {
    #[cfg(all(
        unix,
        any(not(nacre_nt1_cli_test), target_os = "linux", target_os = "android")
    ))]
    let sample = || startup_step!("legacy-memory", memory::available_bytes());
    #[cfg(all(
        unix,
        nacre_nt1_cli_test,
        not(any(target_os = "linux", target_os = "android"))
    ))]
    let sample =
        || super::daemon::descriptor_fixture::file_source("legacy-memory", memory::available_bytes);
    #[cfg(windows)]
    let sample = memory::available_bytes;
    policy_budget_with(config, sample)
}

fn policy_budget_with(
    config: &Root,
    sample: impl FnOnce() -> io::Result<u64>,
) -> Result<u64, Failure> {
    private::check_private_dir(config).map_err(|error| host_io(error, Code::PermissionDenied))?;
    // Allow room for the input buffer, decoded principals, and the duplicate
    // index (including its prior allocation while growing).
    #[cfg(unix)]
    let available = sample().map_err(|error| {
        Failure::startup_io(
            error,
            Failure::Refused(RefusalReason::MeasurementUnavailable),
        )
    })?;
    #[cfg(windows)]
    let available = sample().map_err(|_| Failure::Interface(Code::Unavailable))?;
    Ok(available / 8)
}

pub(super) fn select_subject(config: &Root, client: Client) -> Result<Subject, Failure> {
    let mut subjects = 0;
    let mut selected = None;
    let result = visit_policy(
        config,
        PolicyBudget::Measured(policy_budget(config)?),
        |subject, _| {
            if subject.client == client {
                subjects += 1;
                selected = Some(subject);
            }
        },
    );
    #[cfg(unix)]
    let result = result.inspect_err(Failure::remember_refusal);
    result?;
    if subjects == 1 {
        selected.ok_or_else(|| Code::Internal.into())
    } else {
        Err(Code::PermissionDenied.into())
    }
}

pub(super) fn approved_scope(config: &Root, subject: &Subject) -> Result<Scope, Failure> {
    let mut scope = None;
    visit_policy(
        config,
        PolicyBudget::Measured(policy_budget(config)?),
        |owner, approved| {
            if &owner == subject {
                scope = Some(approved);
            }
        },
    )?;
    scope.ok_or_else(|| Code::PermissionDenied.into())
}

/// The subject's standing policy row allows every named operation.
pub(super) fn check_standing(
    config: &Root,
    subject: &Subject,
    operations: &[&str],
) -> Result<(), Code> {
    let approved = approved_scope(config, subject).map_err(request_code)?;
    operations
        .iter()
        .try_for_each(|operation| approved.authorize(operation))
}

fn check_policy_with_budget(
    config: &Root,
    subject: &Subject,
    scope: &Scope,
    budget: impl Into<PolicyBudget>,
) -> Result<(), Code> {
    let mut permitted = false;
    visit_policy(config, budget.into(), |owner, approved| {
        if &owner == subject {
            permitted = scope.0.iter().all(|row| approved.find(row.name).is_some());
        }
    })
    .map_err(request_code)?;
    permitted.then_some(()).ok_or(Code::PermissionDenied)
}

fn visit_policy(
    config: &Root,
    budget: PolicyBudget,
    mut visit: impl FnMut(Subject, Scope),
) -> Result<(), Failure> {
    #[cfg(unix)]
    let read = startup_step!(
        "legacy-grants",
        private::read_config(config, POLICY_FILE, budget.bytes())
    );
    #[cfg(windows)]
    let read = private::read_config(config, POLICY_FILE, budget.bytes());
    let bytes = read.map_err(|error| {
        let code = match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => Code::PermissionDenied,
            // The bounded reader reports an exhausted byte budget without
            // an errno. A native file size limit is a separate failure.
            io::ErrorKind::FileTooLarge if error.raw_os_error().is_none() => {
                return budget.exceeded();
            }
            io::ErrorKind::OutOfMemory => return budget.exceeded(),
            io::ErrorKind::FileTooLarge => Code::TooLarge,
            _ => Code::Internal,
        };
        host_io(error, code)
    })?;
    let input = std::str::from_utf8(&bytes).map_err(|_| Code::Internal)?;
    let mut seen = HashSet::new();
    let mut allocation_refused = false;
    schema::visit_versioned_rows(
        input,
        "grants",
        Shape::compile(POLICY_ROW)?,
        bytes.len() / MIN_ROW_BYTES,
        |approval| {
            let owner = Subject::decode(&approval).map_err(|_| Code::Internal)?;
            let approved = Scope::decode_policy(&approval).map_err(|_| Code::Internal)?;
            seen.try_reserve(1).map_err(|_| {
                allocation_refused = true;
                Code::TooLarge
            })?;
            if !seen.insert(owner.key()) {
                return Err(Code::Internal);
            }
            visit(owner, approved);
            Ok(())
        },
    )
    .map_err(|code| match code {
        Code::TooLarge if allocation_refused => budget.exceeded(),
        Code::TooLarge => code.into(),
        _ => Code::Internal.into(),
    })
}

#[cfg(unix)]
fn policy_shortage() -> Failure {
    Failure::CapacityShort
}

#[cfg(windows)]
fn policy_shortage() -> Failure {
    Code::LimitExceeded.into()
}

#[cfg(unix)]
pub(super) fn host_io(error: io::Error, fallback: Code) -> Failure {
    Failure::startup_io(error, fallback.into())
}

#[cfg(windows)]
pub(super) fn host_io(error: io::Error, fallback: Code) -> Failure {
    let code = match error.kind() {
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        io::ErrorKind::Unsupported | io::ErrorKind::TimedOut => Code::Unavailable,
        io::ErrorKind::OutOfMemory => Code::LimitExceeded,
        io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy => Code::Busy,
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Code::LimitExceeded,
        _ => fallback,
    };
    code.into()
}

fn request_code(error: Failure) -> Code {
    #[cfg(unix)]
    return error.request_code();
    #[cfg(windows)]
    return error.details().1;
}

#[cfg(windows)]
pub(super) fn launcher_subject(config: &Root, client: Client) -> Result<Subject, Failure> {
    let raw = match private::read_config(config, &format!("{}.json", client.as_str()), 4096) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return select_subject(config, client);
        }
        Err(error) => return Err(host_io(error, Code::PermissionDenied)),
    };
    let Value::Object(mut fields) =
        super::codec::decode_document(&raw, "{version:U,principal:Label,network:U,fork:U}")
            .map_err(|_| Code::PermissionDenied)?
    else {
        return Err(Code::Internal.into());
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return Err(Code::PermissionDenied.into());
    }
    fields.insert("client".into(), Value::String(client.as_str().into()));
    Subject::decode(&Value::Object(fields)).map_err(|_| Code::PermissionDenied.into())
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct GrantId(String);

impl GrantId {
    pub(super) fn from_wire(id: &str) -> Self {
        Self(id.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn random() -> Result<Self, Code> {
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|error| random_error_code(private::random_io(error)))?;
        Ok(Self(blake3::Hash::from_bytes(id).to_hex().to_string()))
    }
}

pub(super) fn random_secret() -> io::Result<String> {
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(private::random_io)?;
    Ok(URL_SAFE_NO_PAD.encode(secret))
}

fn random_error_code(error: io::Error) -> Code {
    request_code(host_io(error, Code::Internal))
}

pub(super) fn fingerprint(secret: &str) -> Result<blake3::Hash, Code> {
    let bytes = secret.as_bytes();
    if bytes.len() != 43 {
        return Err(Code::Unauthenticated);
    }
    let mut decoded = [0; 32];
    if URL_SAFE_NO_PAD.decode_slice(bytes, &mut decoded) != Ok(decoded.len()) {
        return Err(Code::Unauthenticated);
    }
    Ok(blake3::hash(&decoded))
}

pub(crate) struct Issued {
    pub id: GrantId,
    pub secret: String,
    pub expires_ms: u64,
}

pub(super) struct Grant {
    pub(super) draft_lease: Option<std::fs::File>,
    pub(super) checked:
        HashMap<&'static str, (Option<nacre_codec::Hash>, super::diagnostic::Checked)>,
    pub subject: Subject,
    pub scope: Scope,
    pub expires_ms: u64,
    fingerprint: blake3::Hash,
    pub(super) csrf: Option<blake3::Hash>,
    /// The host consent ID bound at attach (spec 13 §6). Derived handles inherit it.
    pub(super) hub: Option<nacre_codec::Hash>,
    parent: Option<GrantId>,
    children: HashSet<GrantId>,
}

impl Grant {
    /// The grant this one was derived from, if any.
    pub(super) fn parent(&self) -> Option<&GrantId> {
        self.parent.as_ref()
    }
}

/// Only fingerprints and grant metadata live here. Dropping the store drops
/// every credential and all lineage. Child grants inherit their parent's
/// complete subject, scope and deadline.
#[derive(Default)]
pub(super) struct Grants {
    by_id: HashMap<GrantId, Grant>,
    by_secret: HashMap<blake3::Hash, GrantId>,
}

impl Grants {
    pub(super) fn find(&self, secret: blake3::Hash) -> Option<&GrantId> {
        let id = self.by_secret.get(&secret)?;
        if self.by_id.get(id)?.csrf.is_some() {
            return None;
        }
        Some(id)
    }

    pub(super) fn get(&self, id: &GrantId) -> Option<&Grant> {
        self.by_id.get(id)
    }

    pub(super) fn get_mut(&mut self, id: &GrantId) -> Option<&mut Grant> {
        self.by_id.get_mut(id)
    }

    pub(super) fn issue(
        &mut self,
        subject: Subject,
        scope: Scope,
        expires_ms: u64,
        bootstrap: blake3::Hash,
    ) -> Result<Issued, Code> {
        self.insert(subject, scope, expires_ms, bootstrap, None)
    }

    pub(super) fn restore_archive(
        &mut self,
        id: GrantId,
        fingerprint: blake3::Hash,
        subject: Subject,
        scope: Scope,
        expires_ms: u64,
    ) -> Result<(), Code> {
        if self.by_id.contains_key(&id) || self.by_secret.contains_key(&fingerprint) {
            return Err(Code::Unverified);
        }
        self.by_id.insert(
            id.clone(),
            Grant {
                draft_lease: None,
                checked: HashMap::new(),
                subject,
                scope,
                expires_ms,
                fingerprint,
                csrf: None,
                hub: None,
                parent: None,
                children: HashSet::new(),
            },
        );
        self.by_secret.insert(fingerprint, id);
        Ok(())
    }

    pub(super) fn derive(
        &mut self,
        parent: GrantId,
        bootstrap: blake3::Hash,
    ) -> Result<Issued, Code> {
        let grant = self.by_id.get(&parent).ok_or(Code::Unauthenticated)?;
        self.insert(
            grant.subject.clone(),
            grant.scope.clone(),
            grant.expires_ms,
            bootstrap,
            Some(parent),
        )
    }

    pub(super) fn session(
        &mut self,
        parent: GrantId,
        deadline: u64,
        bootstrap: blake3::Hash,
    ) -> Result<(Issued, String), Code> {
        let grant = self.by_id.get(&parent).ok_or(Code::Unauthenticated)?;
        let csrf = random_secret().map_err(random_error_code)?;
        let csrf_hash = fingerprint(&csrf)?;
        let issued = self.insert(
            grant.subject.clone(),
            grant.scope.clone(),
            grant.expires_ms.min(deadline),
            bootstrap,
            Some(parent),
        )?;
        self.by_id.get_mut(&issued.id).expect("issued session").csrf = Some(csrf_hash);
        Ok((issued, csrf))
    }

    pub(super) fn find_session(
        &self,
        cookie: blake3::Hash,
        csrf: blake3::Hash,
    ) -> Option<&GrantId> {
        let id = self.by_secret.get(&cookie)?;
        (self.by_id.get(id)?.csrf == Some(csrf)).then_some(id)
    }

    fn insert(
        &mut self,
        subject: Subject,
        scope: Scope,
        expires_ms: u64,
        bootstrap: blake3::Hash,
        parent: Option<GrantId>,
    ) -> Result<Issued, Code> {
        let id = GrantId::random()?;
        let secret = random_secret().map_err(random_error_code)?;
        let fingerprint = fingerprint(&secret)?;
        if fingerprint == bootstrap || self.by_secret.contains_key(&fingerprint) {
            return Err(Code::Internal);
        }
        #[cfg(windows)]
        {
            self.by_id.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
            self.by_secret
                .try_reserve(1)
                .map_err(|_| Code::LimitExceeded)?;
            if let Some(parent) = &parent {
                self.by_id
                    .get_mut(parent)
                    .ok_or(Code::Unauthenticated)?
                    .children
                    .try_reserve(1)
                    .map_err(|_| Code::LimitExceeded)?;
            }
        }
        let hub = parent
            .as_ref()
            .and_then(|parent| self.by_id.get(parent))
            .and_then(|parent| parent.hub);
        let Entry::Vacant(slot) = self.by_id.entry(id.clone()) else {
            return Err(Code::Internal);
        };
        slot.insert(Grant {
            draft_lease: None,
            checked: HashMap::new(),
            subject,
            scope,
            expires_ms,
            fingerprint,
            csrf: None,
            hub,
            parent: parent.clone(),
            children: HashSet::new(),
        });
        if let Some(parent) = parent {
            self.by_id
                .get_mut(&parent)
                .expect("live parent")
                .children
                .insert(id.clone());
        }
        self.by_secret.insert(fingerprint, id.clone());
        Ok(Issued {
            id,
            secret,
            expires_ms,
        })
    }

    pub(super) fn revoke(&mut self, id: &GrantId) -> bool {
        let Some(grant) = self.remove(id) else {
            return false;
        };
        if let Some(parent) = grant.parent.and_then(|id| self.by_id.get_mut(&id)) {
            parent.children.remove(id);
        }
        let mut pending: Vec<_> = grant.children.into_iter().collect();
        while let Some(id) = pending.pop() {
            if let Some(grant) = self.remove(&id) {
                pending.extend(grant.children);
            }
        }
        true
    }

    fn remove(&mut self, id: &GrantId) -> Option<Grant> {
        let grant = self.by_id.remove(id)?;
        self.by_secret.remove(&grant.fingerprint);
        Some(grant)
    }

    pub(super) fn prune(&mut self, now: u64) {
        let expired: Vec<_> = self
            .by_id
            .iter()
            .filter(|(_, grant)| now >= grant.expires_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.revoke(&id);
        }
    }
}
