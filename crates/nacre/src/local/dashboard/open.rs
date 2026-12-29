//! `nacre dashboard`: one single-use link for the local user or AgentHub.

use std::{
    io::{self, Write},
    path::Path,
};

use serde_json::{Value as Json, json};

use crate::{
    failure::Failure,
    local::{cli::daemon_runtime, codec::Value, launcher::approved, manifest::schema::Code},
};

/// Print the link once. It is never written to a file or a log.
pub(in crate::local) fn run(
    data: Option<&Path>,
    fields: &Value,
    json: bool,
) -> Result<(), Failure> {
    let launcher = approved(data)?;
    let link = daemon_runtime()?.block_on(launcher.dashboard_ticket())?;
    let hub = fields.get("ticket") == Some(&Value::Bool(true));
    write(&link, io::stdout().lock(), json, hub)
        .map_err(|error| Failure::required_io(error, Code::Unavailable))
}

/// AgentHub reads `url` and `expiresIn` at the top level, so its command
/// (`dashboard --ticket --json`) uses that form. Plain `--json` keeps the
/// usual envelope.
pub(super) fn write(link: &Json, mut out: impl Write, json: bool, hub: bool) -> io::Result<()> {
    match (json, hub) {
        (true, true) => writeln!(out, "{link}"),
        (true, false) => writeln!(out, "{}", json!({ "ok": true, "data": link })),
        (false, _) => writeln!(
            out,
            "{}\nOpen this link in your browser. It works once and expires in {} seconds.",
            link["url"].as_str().ok_or(io::ErrorKind::InvalidData)?,
            link["expiresIn"],
        ),
    }?;
    out.flush()
}
