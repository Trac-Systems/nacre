//! Spec 13 binding entries outside the shared operation manifest.

use super::{DISCLOSURE_TAGS, Field, Role, fields};

pub(in crate::local) struct Control {
    pub path: &'static str,
    pub credential: &'static str,
    pub fields: &'static [Field],
    pub result: &'static str,
    pub sets_session_cookie: bool,
}

pub(in crate::local) const CONTROLS: &[Control] = &[
    Control {
        path: "/v1/auth/attach",
        credential: "bootstrap",
        fields: fields!(
            principal: "Label", client: "Label", network: "U", fork: "U",
            operations: "[Label,256]", seconds: "U",
        ),
        result: "{id:H,handle:Text,expires_ms:N}",
        sets_session_cookie: false,
    },
    Control {
        path: "/v1/auth/revoke",
        credential: "bootstrap or named handle",
        fields: fields!(id: "H"),
        result: "Ack",
        sets_session_cookie: false,
    },
    Control {
        path: "/v1/auth/ticket",
        credential: "launcher handle approved for dashboard",
        fields: fields!(origin: "Text"),
        result: "{ticket:Text,expires_ms:N}",
        sets_session_cookie: false,
    },
    Control {
        path: "/v1/auth/exchange",
        credential: "same-origin browser without credential",
        fields: fields!(ticket: "Text"),
        result: "{id:H,csrf:Text,expires_ms:N}",
        sets_session_cookie: true,
    },
];

#[derive(Clone, Copy)]
pub(in crate::local) enum McpLocal {
    None,
    Launcher {
        name: &'static str,
        result: &'static str,
    },
    Operation(&'static str),
}

pub(in crate::local) struct LocalEntry {
    pub command: &'static str,
    pub role: Option<Role>,
    pub fields: &'static [Field],
    pub result: &'static str,
    pub authority: &'static str,
    pub mcp: McpLocal,
    pub disclosure_tags: &'static [u8],
}

impl LocalEntry {
    const fn new(
        command: &'static str,
        role: Option<Role>,
        fields: &'static [Field],
        result: &'static str,
        authority: &'static str,
    ) -> Self {
        Self {
            command,
            role,
            fields,
            result,
            authority,
            mcp: McpLocal::None,
            disclosure_tags: &[],
        }
    }
}

pub(in crate::local) const LOCAL_ENTRIES: &[LocalEntry] = &[
    LocalEntry {
        mcp: McpLocal::Launcher {
            name: "nacre_node_start",
            result: "Job",
        },
        ..LocalEntry::new(
            "node start",
            Some(Role::L),
            fields!(kind: ("Label"), relay: ("B"), home_router: ("B"), check: ("Label")),
            "foreground Status, eventual exit",
            "host-permitted",
        )
    },
    LocalEntry::new(
        "node stop-check",
        Some(Role::R),
        &[],
        "{running:B,pending:Deadline|null}",
        "local CLI with node/status access when running",
    ),
    LocalEntry::new(
        "node provision",
        Some(Role::L),
        fields!(bundle: "Text", genesis: "H"),
        "{genesis:H}",
        "host with approved data and import directories",
    ),
    LocalEntry::new(
        "mcp",
        None,
        &[],
        "stdio session, eventual exit",
        "local launcher",
    ),
    LocalEntry::new(
        "approval approve",
        None,
        fields!(operation: "Label", client: ("Label"), request: "Text"),
        "single-use decision reference",
        "local human console",
    ),
    LocalEntry::new(
        "approval cancel",
        None,
        fields!(id: "H"),
        "no response",
        "local human console",
    ),
    LocalEntry::new(
        "dashboard",
        None,
        fields!(ticket: ("B")),
        "single-use URL ≤4096 bytes",
        "local principal or AgentHub dashboard.ticket",
    ),
    LocalEntry {
        mcp: McpLocal::Operation("work/agent-start"),
        ..LocalEntry::new(
            "agent",
            Some(Role::T),
            fields!(agent: "Agent"),
            "Job",
            "training handle",
        )
    },
    LocalEntry::new(
        "wallet create",
        Some(Role::H),
        fields!(recovery_file: ("Text")),
        "Account",
        "human CLI, private terminal",
    ),
    LocalEntry::new(
        "wallet restore",
        Some(Role::H),
        fields!(backup: ("Text"), scan: ("U")),
        "Account",
        "human CLI, private terminal",
    ),
    LocalEntry::new(
        "wallet create-account",
        Some(Role::H),
        fields!(label: "Label"),
        "Account",
        "human CLI",
    ),
    LocalEntry::new(
        "wallet backup",
        Some(Role::H),
        fields!(path: "Text"),
        "Ack",
        "human CLI, encrypted backup",
    ),
    LocalEntry::new(
        "wallet export-key",
        Some(Role::H),
        fields!(account: "H", path: "Text"),
        "Ack",
        "human CLI, encrypted export",
    ),
    LocalEntry::new(
        "wallet unlock",
        Some(Role::H),
        fields!(seconds: "U"),
        "Ack",
        "bounded human CLI signing context",
    ),
    LocalEntry::new(
        "wallet training-access",
        Some(Role::H),
        &[],
        "Ack",
        "human CLI, private host review",
    ),
    LocalEntry::new(
        "wallet approve-request",
        Some(Role::H),
        fields!(id: "H"),
        "Ack",
        "human CLI, private terminal",
    ),
    LocalEntry::new(
        "wallet join-request",
        Some(Role::H),
        fields!(id: "H"),
        "Ack",
        "human CLI, private terminal",
    ),
    LocalEntry::new(
        "wallet session-key-new",
        Some(Role::H),
        fields!(account: "H", key_id: "U"),
        "Wire<PublicKey>",
        "human CLI, session seed in the approved sessions directory, public output only",
    ),
    LocalEntry::new(
        "mining key-create",
        None,
        &[],
        "Wire<PublicKey>",
        "isolated host setup, public output only",
    ),
    LocalEntry::new(
        "mining run",
        None,
        fields!(payout: "H", grant: ("H")),
        "foreground MiningStatus, eventual exit",
        "host-configured local service",
    ),
    LocalEntry::new(
        "wallet training-grant",
        Some(Role::H),
        fields!(anchor: "H", start: "N", trial: "N", author: "H", delegate: "Wire<Key>"),
        "Wire<Sig>",
        "human CLI, nonspending grant",
    ),
    LocalEntry::new(
        "exam prepare",
        Some(Role::H),
        fields!(candidate: "H"),
        "ExamPrepared",
        "human CLI, protected draft",
    ),
    LocalEntry::new(
        "exam open-seal",
        Some(Role::H),
        fields!(seal: "H", submit: "Submit", disclose: "true"),
        "Id",
        "human CLI, protected draft",
    ),
    LocalEntry {
        disclosure_tags: DISCLOSURE_TAGS,
        ..LocalEntry::new(
            "wallet sign",
            Some(Role::H),
            fields!(tx: "Ref<Tx>", disclose: ("true")),
            "Wire<Proof>",
            "human CLI primary or recovery, reviewed locally",
        )
    },
];

pub(in crate::local) const ALIASES: &[(&str, &str)] = &[
    ("node peer add", "node/peer-add"),
    ("wallet lock", "wallet/time-lock"),
    ("wallet vesting", "wallet/stream-open"),
    ("wallet swap-open", "wallet/hash-lock"),
    ("wallet swap-claim", "wallet/claim"),
    ("wallet swap-refund", "wallet/refund"),
];

pub(in crate::local) const MCP_RESOURCES: &[&str] = &[
    "nacre://manual",
    "nacre://contributor-manual",
    "nacre://status",
];
