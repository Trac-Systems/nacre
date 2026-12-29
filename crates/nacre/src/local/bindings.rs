//! Expand the shared operations and the binding-specific entries for spec 13.

use nacre_text::JsonValue as Value;

use super::{
    manifest::{
        DISCLOSURE_TAGS, Field, OPERATIONS, Operation, UNIQUE_TRANSFER_ROLE,
        entries::{ALIASES, CONTROLS, LOCAL_ENTRIES, LocalEntry, MCP_RESOURCES, McpLocal},
        schema::{self, Code},
    },
    owners::REF_OWNER_VERSIONS,
    registry,
};

#[derive(Clone, Copy)]
pub(super) enum Binding {
    Cli,
    Http,
    Mcp,
}

impl Binding {
    fn spelling(self, operation: &Operation) -> String {
        match self {
            Self::Cli => cli_name(&operation.name.replace('/', " ")),
            Self::Http => format!("/v1/{}", operation.name),
            Self::Mcp => format!("nacre_{}", operation.name.replace(['/', '-'], "_")),
        }
    }

    pub(super) fn operations(self) -> impl Iterator<Item = (String, &'static Operation)> {
        OPERATIONS.iter().map(move |row| (self.spelling(row), row))
    }

    fn guard_error(self, operation: &Operation) -> Option<&'static str> {
        (matches!(self, Self::Http | Self::Mcp) && operation.role.human_guarded())
            .then_some(Code::HumanActionRequired.as_str())
    }

    fn export_operations(self) -> Value {
        array(self.operations().map(|(spelling, row)| {
            let (result, job_result) = row.output.schemas();
            let fields = [
                ("spelling", text(spelling)),
                ("name", text(row.name)),
                ("role", text(row.role.code())),
                ("input", self.input(row.fields())),
                ("result", text(result)),
                ("job", Value::Bool(job_result.is_some())),
                ("job_result", job_result.map_or(Value::Null, text)),
                (
                    "stored_collection",
                    Value::Bool(row.output.stored_collection()),
                ),
                ("money_sensitive", Value::Bool(row.money_sensitive)),
                ("human_guarded", Value::Bool(row.role.human_guarded())),
                (
                    "guard_error",
                    self.guard_error(row).map_or(Value::Null, text),
                ),
                ("action_tag", row.tag().map_or(Value::Null, number)),
                (
                    "training_action_tag",
                    row.training_tag().map_or(Value::Null, number),
                ),
                (
                    "disclosure_tags",
                    array(row.disclosure_tags().iter().copied().map(number)),
                ),
                ("errors", array(Code::ALL.iter().copied().map(text))),
                (
                    "handler_registered",
                    Value::Bool(registry::has_owner(row.name)),
                ),
            ];
            object(fields.into_iter().chain(matches!(self, Self::Cli).then(|| {
                (
                    "private_terminal",
                    Value::Bool(super::cli::terminal(row.name)),
                )
            })))
        }))
    }

    fn input<'a>(self, fields: impl IntoIterator<Item = &'a Field>) -> Value {
        let fields = array(fields.into_iter().map(|field| {
            let mut shape = [
                ("name".to_owned(), text(field.name)),
                ("schema".to_owned(), text(field.schema)),
                ("required".to_owned(), Value::Bool(field.required)),
            ]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
            if matches!(self, Self::Cli) {
                shape.insert("cli_flag".into(), text(field.cli_flag()));
            }
            Value::Object(shape)
        }));
        object([
            ("type", text("object")),
            ("additional_properties", Value::Bool(false)),
            ("fields", fields),
        ])
    }
}

fn cli_name(command: &str) -> String {
    format!("nacre {command}")
}

fn local_entry(binding: Binding, spelling: String, entry: &LocalEntry) -> Value {
    let (mcp_name, mcp_result, mcp_operation) = match entry.mcp {
        McpLocal::None => (None, None, None),
        McpLocal::Launcher { name, result } => (Some(name), Some(result), None),
        McpLocal::Operation(operation) => (None, None, Some(operation)),
    };
    let result = if matches!(binding, Binding::Mcp) {
        mcp_result.unwrap_or(entry.result)
    } else {
        entry.result
    };
    object([
        ("spelling", text(spelling)),
        ("cli_name", text(cli_name(entry.command))),
        (
            "role",
            entry.role.map_or(Value::Null, |role| text(role.code())),
        ),
        ("input", binding.input(entry.fields)),
        ("result", text(result)),
        ("cli_result", text(entry.result)),
        ("authority", text(entry.authority)),
        ("mcp_name", mcp_name.map_or(Value::Null, text)),
        ("mcp_result", mcp_result.map_or(Value::Null, text)),
        ("mcp_operation", mcp_operation.map_or(Value::Null, text)),
        (
            "disclosure_tags",
            array(entry.disclosure_tags.iter().copied().map(number)),
        ),
    ])
}

/// Versioned declaration export. Entries retain their manifest order within
/// each binding, and the shared shape dictionary is keyed by exact schema name.
pub(crate) fn inventory() -> String {
    use schema::*;

    let aliases = array(ALIASES.iter().map(|&(command, operation)| {
        object([
            ("spelling", text(cli_name(command))),
            ("operation", text(operation)),
        ])
    }));
    let local_entries = array(
        LOCAL_ENTRIES
            .iter()
            .map(|entry| local_entry(Binding::Cli, cli_name(entry.command), entry)),
    );
    let launchers = array(LOCAL_ENTRIES.iter().filter_map(|entry| match entry.mcp {
        McpLocal::Launcher { name, .. } => Some(local_entry(Binding::Mcp, name.into(), entry)),
        _ => None,
    }));
    let controls = array(CONTROLS.iter().map(|control| {
        object([
            ("spelling", text(control.path)),
            ("credential", text(control.credential)),
            ("input", Binding::Http.input(control.fields)),
            ("result", text(control.result)),
            (
                "sets_session_cookie",
                Value::Bool(control.sets_session_cookie),
            ),
        ])
    }));

    let bounds = object([
        ("json_bytes", number(JSON_BYTES)),
        ("json_depth", number(JSON_DEPTH)),
        ("text_bytes", number(TEXT_BYTES)),
        ("label_bytes", number(LABEL_BYTES)),
        ("hash_hex_chars", number(HASH_HEX_CHARS)),
        ("template_fanout", number(TEMPLATE_FANOUT)),
        ("template_depth", number(TEMPLATE_DEPTH)),
        ("template_arguments", number(TEMPLATE_ARGUMENTS)),
        ("f32_settings_bytes", number(F32_SETTINGS_BYTES)),
        ("submit_lanes", number(SUBMIT_LANES)),
        (
            "page",
            object([
                ("min", number(PAGE_MIN)),
                ("default", number(PAGE_DEFAULT)),
                ("max", number(PAGE_MAX)),
            ]),
        ),
        (
            "read_bytes",
            object([("min", number(READ_MIN)), ("max", number(READ_BYTES))]),
        ),
        ("active_jobs", number(ACTIVE_JOBS)),
        ("retained_jobs", number(RETAINED_JOBS)),
        ("ticket_seconds", number(TICKET_SECONDS)),
        ("session_seconds", number(SESSION_SECONDS)),
    ]);
    let actions = object([
        (
            "disclosure_tags",
            array(DISCLOSURE_TAGS.iter().copied().map(number)),
        ),
        ("unique_transfer_role", text(UNIQUE_TRANSFER_ROLE.code())),
        (
            "batch_limits",
            array([number(ACTION_BATCH_MIN), number(ACTION_BATCH_MAX)]),
        ),
    ]);
    let registries = object([
        (
            "cli",
            object([
                ("operations", Binding::Cli.export_operations()),
                ("aliases", aliases),
                ("local_entries", local_entries),
            ]),
        ),
        (
            "http",
            object([
                ("method", text("POST")),
                ("operations", Binding::Http.export_operations()),
                ("controls", controls),
            ]),
        ),
        (
            "mcp",
            object([
                ("operations", Binding::Mcp.export_operations()),
                ("launchers", launchers),
                ("resources", array(MCP_RESOURCES.iter().copied().map(text))),
            ]),
        ),
    ]);
    object([
        ("version", number(1_u8)),
        (
            "schemas",
            object(SCHEMAS.iter().map(|&(name, shape)| (name, text(shape)))),
        ),
        (
            "primitives",
            object(PRIMITIVES.iter().map(|&(name, shape)| (name, text(shape)))),
        ),
        (
            "ref_owner_versions",
            object(
                REF_OWNER_VERSIONS
                    .iter()
                    .map(|&(name, version)| (name, number(version))),
            ),
        ),
        (
            "enum_values",
            object(
                ENUM_VALUES
                    .iter()
                    .map(|&(field, values)| (field, array(values.iter().copied().map(text)))),
            ),
        ),
        ("response_envelope", text(RESPONSE_ENVELOPE)),
        ("errors", array(Code::ALL.iter().copied().map(text))),
        ("bounds", bounds),
        ("actions", actions),
        ("registries", registries),
    ])
    .to_json()
    .expect("static interface inventory fits JSON limits")
}

fn object<'a>(fields: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
}

fn array(values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(values.into_iter().collect())
}

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn number(value: impl Into<usize>) -> Value {
    let number = i32::try_from(value.into()).expect("inventory number fits i32");
    number.into()
}
