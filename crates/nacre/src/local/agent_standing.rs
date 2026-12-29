//! The person's standing consent for named agent principals (spec 16,
//! Admission and launch).
//!
//! An MCP, hosted or money-sensitive scoped request normally needs a one-use
//! decision from the person. `agent-standing.json` in the protected config
//! root records a standing consent instead: for one principal and client it
//! lists rows from the fixed eligible set below, with an optional expiry the
//! person chooses. Only the host writes the file. The node reads it at start,
//! where a malformed file refuses the start, and again for each request that
//! would otherwise wait for a decision, so a changed file applies without a
//! restart. A file that stops parsing while the node runs grants nothing.
//!
//! The consent replaces only the one-use decision. Every other check still
//! applies: the grant that names the row, its budget and ceilings, the
//! approval files, closed profiles, rows that always require a person and
//! hosted consent. Rows that execute or publish model output, and payments
//! to someone else, are not eligible and keep their per-call decision.

use std::io;

use crate::failure::Failure;

use super::{
    codec::{Value, decode_document},
    grants::Client,
    manifest::{Operation, schema::Code},
    private,
    roots::Root,
};

pub(super) const CONFIG: &str = "agent-standing.json";
const SHAPE: &str =
    "{version:U,grants:[{principal:Label,client:Label,rows:[Label,8],until_ms?:N},16]}";
const MAX_BYTES: u64 = 8192;

/// Rows a standing consent may cover. Each files, prepares or imports the
/// person's own training and bounty work within the limits of its grant and
/// approval files. None runs or publishes model output and none pays
/// someone the caller chooses.
const ELIGIBLE: &[&str] = &[
    "work/build",
    "work/commit-prepare",
    "work/commit",
    "work/reveal",
    "jobs/import",
    "bounty/open",
    "bounty/reveal",
    "bounty/settle",
];

#[derive(Clone, Eq, PartialEq)]
struct Entry {
    principal: String,
    client: Client,
    rows: u16,
    until_ms: Option<u64>,
}

/// The standing consents in force. The default is none: every request that
/// needs a decision asks the person.
#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct AgentStanding(Vec<Entry>);

impl AgentStanding {
    /// Whether a standing consent covers this principal, client and exact
    /// canonical row at `now_ms`.
    pub(super) fn covers(
        &self,
        principal: &str,
        client: Client,
        row: &Operation,
        now_ms: u64,
    ) -> bool {
        let Some(index) = ELIGIBLE.iter().position(|name| *name == row.name) else {
            return false;
        };
        self.0.iter().any(|entry| {
            entry.principal == principal
                && entry.client == client
                && entry.rows & (1 << index) != 0
                && entry.until_ms.is_none_or(|until| now_ms < until)
        })
    }
}

fn invalid() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The standing agent consent is invalid.",
        hint: "Write version 1 with a grants list, each naming a principal, a client (cli, mcp \
               or dashboard), distinct rows and an optional until_ms, to agent-standing.json in \
               the launcher configuration directory, or remove the file."
            .into(),
    }
}

fn ineligible() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The standing agent consent names a row that always needs a decision.",
        hint: format!(
            "List only these rows in agent-standing.json: {}. Or remove the file.",
            ELIGIBLE.join(", ")
        ),
    }
}

/// The consents from `agent-standing.json`, or none without the file. An
/// unreadable or malformed file, or a row outside the eligible set, is an
/// error: a consent the person wrote is never silently changed.
pub(super) fn read(config: &Root) -> Result<AgentStanding, Failure> {
    let raw = match private::read_config(config, CONFIG, MAX_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(AgentStanding::default());
        }
        Err(error) => return Err(Failure::startup_io(error, invalid())),
    };
    parse(&raw)
}

pub(super) fn parse(raw: &[u8]) -> Result<AgentStanding, Failure> {
    let Ok(Value::Object(fields)) = decode_document(raw, SHAPE) else {
        return Err(invalid());
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return Err(invalid());
    }
    let grants = fields
        .get("grants")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut entries = Vec::with_capacity(grants.len());
    for grant in grants {
        let Value::Object(grant) = grant else {
            return Err(invalid());
        };
        let text = |name| grant.get(name).and_then(Value::as_str).ok_or_else(invalid);
        let principal = text("principal")?.to_owned();
        let client = match text("client")? {
            "cli" => Client::Cli,
            "mcp" => Client::Mcp,
            "dashboard" => Client::Dashboard,
            _ => return Err(invalid()),
        };
        let mut rows = 0u16;
        for row in grant
            .get("rows")
            .and_then(Value::as_array)
            .ok_or_else(invalid)?
        {
            let name = row.as_str().ok_or_else(invalid)?;
            let index = ELIGIBLE
                .iter()
                .position(|eligible| *eligible == name)
                .ok_or_else(ineligible)?;
            if rows & (1 << index) != 0 {
                return Err(invalid());
            }
            rows |= 1 << index;
        }
        let until_ms = match grant.get("until_ms") {
            None => None,
            Some(Value::String(until)) => Some(until.parse().map_err(|_| invalid())?),
            Some(_) => return Err(invalid()),
        };
        if rows == 0
            || entries
                .iter()
                .any(|entry: &Entry| entry.principal == principal && entry.client == client)
        {
            return Err(invalid());
        }
        entries.push(Entry {
            principal,
            client,
            rows,
            until_ms,
        });
    }
    Ok(AgentStanding(entries))
}

/// Where the admission reads the consents in force: the config root, read
/// again at each use. Without one, for example on a follower, none applies.
#[derive(Clone, Default)]
pub(super) struct Source(Option<Root>);

impl Source {
    pub(super) fn config(config: Root) -> Self {
        Self(Some(config))
    }

    /// The consents in force now. A file that no longer reads grants nothing.
    pub(super) fn current(&self) -> AgentStanding {
        self.0
            .as_ref()
            .and_then(|config| read(config).ok())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::codec::OperationCodec;

    fn row(name: &str) -> &'static Operation {
        OperationCodec::new(name).unwrap().operation()
    }

    #[test]
    fn every_eligible_row_is_named_and_neither_a_read_nor_human_guarded() {
        for name in ELIGIBLE {
            let row = row(name);
            assert_eq!(row.name, *name);
            assert!(!row.plain_read() && !row.role.human_guarded(), "{name}");
        }
    }

    #[test]
    fn standing_consent_covers_only_named_principal_client_rows_and_time() {
        let standing = parse(
            br#"{"version":1,"grants":[{"principal":"trainer","client":"mcp","rows":["work/build","work/commit","work/reveal"],"until_ms":"2000"},{"principal":"author","client":"dashboard","rows":["bounty/open"]}]}"#,
        )
        .unwrap();
        assert!(standing.covers("trainer", Client::Mcp, row("work/commit"), 1999));
        assert!(standing.covers("trainer", Client::Mcp, row("work/build"), 0));
        // Expiry, another principal, another client or an unlisted row ask.
        assert!(!standing.covers("trainer", Client::Mcp, row("work/commit"), 2000));
        assert!(!standing.covers("other", Client::Mcp, row("work/commit"), 0));
        assert!(!standing.covers("trainer", Client::Dashboard, row("work/commit"), 0));
        assert!(!standing.covers("trainer", Client::Mcp, row("jobs/import"), 0));
        assert!(standing.covers("author", Client::Dashboard, row("bounty/open"), u64::MAX));
        // Payments to others and rows outside the eligible set never qualify.
        assert!(!standing.covers("author", Client::Dashboard, row("wallet/send"), 0));
    }

    #[test]
    fn standing_consent_refuses_ineligible_duplicate_and_malformed_files() {
        for raw in [
            &br#"{"version":2,"grants":[]}"#[..],
            br#"{"version":1,"grants":[{"principal":"t","client":"other","rows":["work/build"]}]}"#,
            br#"{"version":1,"grants":[{"principal":"t","client":"mcp","rows":[]}]}"#,
            br#"{"version":1,"grants":[{"principal":"t","client":"mcp","rows":["work/build","work/build"]}]}"#,
            br#"{"version":1,"grants":[{"principal":"t","client":"mcp","rows":["work/build"]},{"principal":"t","client":"mcp","rows":["work/commit"]}]}"#,
        ] {
            assert!(parse(raw).is_err(), "{}", String::from_utf8_lossy(raw));
        }
        let Err(Failure::StatusRead { message, .. }) = parse(
            br#"{"version":1,"grants":[{"principal":"t","client":"mcp","rows":["wallet/send"]}]}"#,
        ) else {
            panic!("an ineligible row must refuse");
        };
        assert!(message.contains("always needs a decision"));
    }

    #[test]
    fn standing_consent_rereads_the_config_root_without_restart() {
        let tree = crate::local::roots::tests::TestTree::new();
        let config = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let source = Source::config(config.clone());
        assert!(source.current() == AgentStanding::default());
        let raw = br#"{"version":1,"grants":[{"principal":"trainer","client":"mcp","rows":["work/commit"]}]}"#;
        private::replace(&config, CONFIG, raw).unwrap();
        assert!(
            source
                .current()
                .covers("trainer", Client::Mcp, row("work/commit"), 0)
        );
        private::replace(&config, CONFIG, b"{").unwrap();
        assert!(source.current() == AgentStanding::default());
        assert!(read(&config).is_err());
    }
}
