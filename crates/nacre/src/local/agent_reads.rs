//! The operator's read allowlist for agents (spec 16, Admission and launch).
//!
//! An authenticated scoped MCP or hosted request needs a one-use decision
//! from the person unless its operation is on the explicit read allowlist.
//! The default list is `chain/head`, `model/info` and `model/versions`.
//! `agent-reads.json` in the protected config root can add reads from the
//! fixed eligible set below, for example the reads that keep a miner in
//! care. Only the host writes the file. The node reads it once at start, so
//! no MCP, dashboard or bearer request can change the list in force.
//!
//! An entry covers its own canonical operation only. An alias, a name prefix,
//! a nested call, a companion request or a batch member never inherits it,
//! and the operation still needs a grant that names it.

use std::io;

use crate::failure::Failure;

use super::{
    codec::{Value, decode_document, encode_document},
    manifest::{Operation, schema::Code},
    private,
    roots::Root,
};

pub(super) const CONFIG: &str = "agent-reads.json";
pub(super) const ACTIVE_PATH: &str = "/internal/agent-reads";
const SHAPE: &str = "{version:U,reads:[Label,32]}";
const MAX_BYTES: u64 = 4096;

/// The reads an operator may list. Each reply is already checked local
/// public data: no job, no network fetch, no mutation and no private
/// content (secrets, private requests, private paths or raw triggers).
///
/// Left out on purpose, with the reason taken from each reply:
/// - `chain/tx`, `chain/receipts`, `chain/block` and `wallet/balance` answer
///   with a reference that the node first retains for the caller in its
///   object store, a local write.
/// - `wallet/history` adds payment funding rows from the person's own wallet
///   records for the accounts they hold.
/// - `wallet/safety` lists the person's local safety filings, including
///   reports that are not yet open.
/// - `node/start-info` is another name for the `node/status` reply. An
///   alias never inherits an entry, so it is not listed separately.
/// - Rows that answer with a job or a stored collection, and every row of
///   another role.
const ELIGIBLE: &[&str] = &[
    // The default allowlist. These three always apply.
    "chain/head",
    "model/info",
    "model/versions",
    // The local status projection: checked points, counters, fixed warning
    // texts, resource use and labels. The caller's own unsettled records
    // appear only as shortened labels with their deadlines, never their
    // material, and no path, key or request data appears.
    "node/status",
    // The peer table: public transport keys and link flags, no addresses.
    "node/peers",
    // The node's own public swarm key and the domain it offers.
    "node/transport",
    // Only fixed messages and the operator's cap values can enter this log.
    "node/logs",
    // The checked grant ledger and the host miner's labelled state.
    "work/mining-status",
    // The host miner's own template records, checked against the chain.
    "work/mining-templates",
    // Grant exposure rows from the checked ledger.
    "work/mining-exposure",
    // Checked ancestor points.
    "chain/blocks",
    // Checked history matches: IDs, kinds and the public accounts.
    "chain/search",
    // Pay entries from the checked ledger and its wallet events. Unlike
    // wallet/history it reads no local wallet record.
    "wallet/earnings",
    // The checked release choice and the configured wait.
    "model/selection",
    // Ranges skipped after public safety findings.
    "model/skipped",
];
const DEFAULT: u32 = 0b111;

/// The read allowlist in force. Without a file it is the default list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AgentReads(u32);

impl Default for AgentReads {
    fn default() -> Self {
        Self(DEFAULT)
    }
}

impl AgentReads {
    /// Whether `row` may answer an authenticated scoped read without a
    /// decision. The exact canonical row decides, never its spelling.
    pub(super) fn allows(self, row: &Operation) -> bool {
        row.unattended_read() || (row.plain_read() && self.lists(row.name))
    }

    fn lists(self, name: &str) -> bool {
        ELIGIBLE
            .iter()
            .position(|eligible| *eligible == name)
            .is_some_and(|index| self.0 & (1 << index) != 0)
    }

    /// The reads in force, in the order of the eligible set.
    pub(super) fn names(self) -> impl Iterator<Item = &'static str> {
        ELIGIBLE
            .iter()
            .enumerate()
            .filter(move |(index, _)| self.0 & (1 << index) != 0)
            .map(|(_, name)| *name)
    }

    pub(super) fn encode(self) -> Result<Vec<u8>, Code> {
        encode_document(
            &super::daemon::object([
                ("version", Value::Integer(1)),
                (
                    "reads",
                    Value::Array(
                        self.names()
                            .map(|name| Value::String(name.into()))
                            .collect(),
                    ),
                ),
            ]),
            SHAPE,
        )
    }

    /// The node log line that shows the list in force.
    pub(super) fn text(self) -> String {
        let names: Vec<_> = self.names().collect();
        format!("Agent reads without approval: {}.", names.join(", "))
    }
}

fn invalid() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The agent read allowlist is invalid.",
        hint: "Write version 1 with a reads list of distinct operation names to \
               agent-reads.json in the launcher configuration directory, or remove the file."
            .into(),
    }
}

fn ineligible() -> Failure {
    Failure::StatusRead {
        code: Code::InvalidArgument,
        message: "The agent read allowlist names an operation that agents cannot read without \
                  approval.",
        hint: format!(
            "List only these reads in agent-reads.json: {}. Or remove the file.",
            ELIGIBLE.join(", ")
        ),
    }
}

/// The allowlist from `agent-reads.json`, or `None` without the file. An
/// unreadable or malformed file, or an entry outside the eligible set,
/// refuses the start: a list the operator wrote is never silently changed.
pub(super) fn read(config: &Root) -> Result<Option<AgentReads>, Failure> {
    let raw = match private::read_config(config, CONFIG, MAX_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::startup_io(error, invalid())),
    };
    parse(&raw).map(Some)
}

pub(super) fn parse(raw: &[u8]) -> Result<AgentReads, Failure> {
    let Ok(Value::Object(fields)) = decode_document(raw, SHAPE) else {
        return Err(invalid());
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return Err(invalid());
    }
    let reads = fields
        .get("reads")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut listed = DEFAULT;
    let mut seen = 0u32;
    for read in reads {
        let name = read.as_str().ok_or_else(invalid)?;
        let index = ELIGIBLE
            .iter()
            .position(|eligible| *eligible == name)
            .ok_or_else(ineligible)?;
        if seen & (1 << index) != 0 {
            return Err(invalid());
        }
        seen |= 1 << index;
        listed |= 1 << index;
    }
    Ok(AgentReads(listed))
}

#[cfg(test)]
mod tests;
