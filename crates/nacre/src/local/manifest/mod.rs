//! Spec 13 interface declarations. Shape expressions use the closed §1.1 vocabulary.

use std::borrow::Cow;

pub(super) mod entries;
mod rows;
pub(crate) mod schema;

pub(super) use rows::OPERATIONS;

#[derive(Clone, Copy)]
pub(super) enum Role {
    R,
    L,
    S,
    T,
    P,
    H,
}

impl Role {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::R => "R",
            Self::L => "L",
            Self::S => "S",
            Self::T => "T",
            Self::P => "P",
            Self::H => "H",
        }
    }

    const fn money_sensitive(self) -> bool {
        matches!(self, Self::S | Self::T | Self::P | Self::H)
    }

    pub(super) const fn human_guarded(self) -> bool {
        matches!(self, Self::H)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Field {
    pub name: &'static str,
    pub schema: &'static str,
    pub required: bool,
}

impl Field {
    const fn required(name: &'static str, schema: &'static str) -> Self {
        Self {
            name,
            schema,
            required: true,
        }
    }

    const fn optional(name: &'static str, schema: &'static str) -> Self {
        Self {
            required: false,
            ..Self::required(name, schema)
        }
    }

    pub(super) fn cli_flag(self) -> String {
        format!("--{}", self.name.replace('_', "-"))
    }
}

// A parenthesized shape makes a field optional. Nullability belongs to the shape.
macro_rules! fields {
    (@field $name:ident ($schema:literal)) => {
        super::Field::optional(stringify!($name), $schema)
    };
    (@field $name:ident $schema:expr) => {
        super::Field::required(stringify!($name), $schema)
    };
    ($($name:ident: $schema:tt),* $(,)?) => {
        &[$(fields!(@field $name $schema)),*]
    };
}
use fields;

#[derive(Clone, Copy)]
pub(super) enum Output {
    Immediate(&'static str),
    Page(&'static str),
    Job(&'static str),
    StoredCollection(&'static str),
    StoredPage(&'static str, &'static str),
}

const JOB: &str = "Job";
const PAGE_LIMIT: Field = Field::optional("limit", "U");
const PAGE_CURSOR: Field = Field::optional("cursor", "Text");

impl Output {
    fn paging_fields(self) -> &'static [Field] {
        match self {
            Self::Page(_) => &[PAGE_LIMIT, PAGE_CURSOR],
            Self::StoredCollection(_) => &[PAGE_LIMIT],
            Self::StoredPage(..) => &[PAGE_CURSOR],
            Self::Immediate(_) | Self::Job(_) => &[],
        }
    }

    pub(super) fn schemas(self) -> (Cow<'static, str>, Option<Cow<'static, str>>) {
        match self {
            Self::Immediate(schema) => (schema.into(), None),
            Self::Page(item) => (format!("Page<{item}>").into(), None),
            Self::Job(schema) => (JOB.into(), Some(schema.into())),
            Self::StoredCollection(item) => (JOB.into(), Some(format!("Page<{item}>").into())),
            Self::StoredPage(first, second) => {
                (format!("Page<{first}> or Page<{second}>").into(), None)
            }
        }
    }

    pub(super) const fn stored_collection(self) -> bool {
        matches!(self, Self::StoredCollection(_))
    }
}

pub(super) const SAFETY_COMMIT: u8 = 58;
pub(super) const SAFETY_OPEN: u8 = 59;
pub(super) const SAFETY_TX_VERSION: u16 = 3;
pub(super) const SAFETY_TRAINING_VERSION: u16 = 8;
const DIRECT_DISCLOSURE_TAGS: &[u8] = &[53, 56, 57, SAFETY_OPEN];
pub(super) const DISCLOSURE_TAGS: &[u8] = &[53, 56, 57, SAFETY_COMMIT, SAFETY_OPEN];
/// Closed profiles. 08 §9 keeps the VM actions disabled until a 10
/// RuleSet selects a VM profile.
pub(super) const VM_TAGS: &[u8] = &[40, 41];
/// Network service, requests and external checks that need the 09 §5
/// `nacre-infer/1` profile, which stays disabled (13:651-654).
const CLOSED_SERVICE: &[&str] = &[
    "serve/start",
    "serve/set-price",
    "serve/request",
    "serve/check-external",
    "serve/paid-check",
];
pub(super) const UNIQUE_TRANSFER_ROLE: Role = Role::H;
const SUBMIT: Field = Field::required("submit", "Submit");
const ACTION: Field = Field::required("action", "Wire<Action>");
const TRANSFER_FIELDS: &[Field] = &[Field::required("submit", "TransferSubmit"), ACTION];
const TAGGED_FIELDS: &[Field] = &[SUBMIT, ACTION];
const DISCLOSE: Field = Field::required("disclose", "true");
/// Without `sender_proof` the node signs with the approved session key.
const BOUNTY_FIELDS: &[Field] = &[
    SUBMIT,
    ACTION,
    Field::optional("sender_proof", "Wire<Proof>"),
];
const BATCH_FIELDS: &[Field] = &[
    SUBMIT,
    Field::required("actions", schema::ACTION_BATCH_SHAPE),
    Field {
        required: false,
        ..DISCLOSE
    },
];

#[derive(Clone, Copy)]
enum Action {
    None,
    Tagged(u8),
    Batch,
    Training(u8),
    SignedWithDisclosure,
}

pub(super) struct Operation {
    pub name: &'static str,
    pub role: Role,
    pub money_sensitive: bool,
    pub output: Output,
    pub requires_owner: bool,
    fields: &'static [Field],
    action: Action,
}

impl Operation {
    /// The scoped approval policy is stricter than the manifest's R role.
    /// An R row can expose local data, publish an artifact or start a job.
    /// This is the default read allowlist. `agent_reads` can add rows from
    /// its fixed eligible set at start.
    pub(super) fn unattended_read(&self) -> bool {
        self.plain_read() && matches!(self.name, "chain/head" | "model/info" | "model/versions")
    }

    /// An R row that answers at once or by page, without a job.
    pub(super) fn plain_read(&self) -> bool {
        matches!(self.role, Role::R)
            && matches!(self.output, Output::Immediate(_) | Output::Page(_))
    }

    const fn new(name: &'static str, role: Role, fields: &'static [Field], output: Output) -> Self {
        Self {
            name,
            role,
            money_sensitive: role.money_sensitive(),
            output,
            requires_owner: false,
            fields,
            action: Action::None,
        }
    }

    const fn tagged(name: &'static str, role: Role, tag: u8) -> Self {
        let fields = if tag <= 1 {
            TRANSFER_FIELDS
        } else {
            TAGGED_FIELDS
        };
        Self {
            action: Action::Tagged(tag),
            ..Self::new(name, role, fields, Output::Immediate("Id"))
        }
    }

    const fn bounty(name: &'static str, tag: u8) -> Self {
        Self {
            action: Action::Tagged(tag),
            requires_owner: true,
            ..Self::new(name, Role::S, BOUNTY_FIELDS, Output::Immediate("Id"))
        }
    }

    const fn batch(name: &'static str) -> Self {
        Self {
            action: Action::Batch,
            ..Self::new(name, Role::S, BATCH_FIELDS, Output::Immediate("Id"))
        }
    }

    pub(super) fn fields(&self) -> impl Iterator<Item = &Field> {
        let disclose: &[_] = match self.action {
            Action::Tagged(tag) if DIRECT_DISCLOSURE_TAGS.contains(&tag) => &[DISCLOSE],
            _ => &[],
        };
        self.fields
            .iter()
            .chain(self.output.paging_fields())
            .chain(disclose)
    }

    pub(super) const fn tag(&self) -> Option<u8> {
        match self.action {
            Action::Tagged(tag) => Some(tag),
            _ => None,
        }
    }

    pub(super) const fn training_tag(&self) -> Option<u8> {
        match self.action {
            Action::Training(tag) => Some(tag),
            _ => None,
        }
    }

    pub(super) fn disclosure_tags(&self) -> &[u8] {
        match &self.action {
            Action::Tagged(tag) if DIRECT_DISCLOSURE_TAGS.contains(tag) => {
                std::slice::from_ref(tag)
            }
            Action::Batch | Action::SignedWithDisclosure => DISCLOSURE_TAGS,
            _ => &[],
        }
    }

    pub(super) fn mcp_disclosure(&self, input: &super::codec::Value) -> bool {
        matches!(self.name, "serve/check-external" | "serve/paid-check")
            && input.get("disclose").and_then(super::codec::Value::as_bool) == Some(true)
    }

    pub(super) fn requires_human(&self, input: &super::codec::Value) -> bool {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        if self.role.human_guarded() {
            return true;
        }
        let safety_action = |value: &super::codec::Value| {
            value
                .as_str()
                .and_then(|wire| URL_SAFE_NO_PAD.decode(wire).ok())
                .is_some_and(|bytes| matches!(bytes.first(), Some(&SAFETY_COMMIT | &SAFETY_OPEN)))
        };
        match self.action {
            Action::Batch => input
                .get("actions")
                .and_then(super::codec::Value::as_array)
                .is_some_and(|actions| actions.iter().any(safety_action)),
            Action::Tagged(_) => input.get("action").is_some_and(safety_action),
            _ => false,
        }
    }

    /// A closed row: VM actions (08 §9) and service paths that need the
    /// disabled private profile (09 §5).
    pub(super) fn closed_row(&self) -> bool {
        matches!(self.action, Action::Tagged(tag) if VM_TAGS.contains(&tag))
            || CLOSED_SERVICE.contains(&self.name)
    }

    /// A closed request returns unsupported to an approved principal before
    /// any authority, reservation or effect. A batch is closed when
    /// any of its actions is a VM action. Malformed action bytes are
    /// left to the row's own argument checks.
    pub(super) fn closed(&self, input: &super::codec::Value) -> bool {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        if self.closed_row() {
            return true;
        }
        if !matches!(self.action, Action::Batch) {
            return false;
        }
        let Some(actions) = input.get("actions").and_then(super::codec::Value::as_array) else {
            return false;
        };
        actions.iter().any(|action| {
            action
                .as_str()
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .and_then(|raw| raw.first().copied())
                .is_some_and(|tag| VM_TAGS.contains(&tag))
        })
    }
}
