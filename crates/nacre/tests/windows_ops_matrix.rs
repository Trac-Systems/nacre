//! The operations matrix cases whose hosts Windows runs. Each case file in
//! `ops_matrix/` is shared with the Unix `ops_matrix` target, which runs
//! every case; this target mounts the shared ones on the same support code.
#![cfg(windows)]

#[path = "support/action_wire.rs"]
mod action_wire;
#[allow(dead_code)]
#[path = "support/cargo.rs"]
mod cargo;
#[allow(dead_code)]
#[path = "support/c23.rs"]
mod checked_archive;
#[allow(dead_code)]
#[path = "support/clients.rs"]
mod clients;
#[allow(dead_code)]
#[path = "support/daemon_process.rs"]
mod daemon_process;
#[allow(dead_code)]
#[path = "support/fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/foreground.rs"]
mod foreground;
#[allow(dead_code)]
#[path = "support/mcp.rs"]
mod mcp;
// The fixture's console driver types approvals into a real console.
#[allow(dead_code)]
#[path = "support/native_helper.rs"]
mod native_helper;
#[allow(dead_code)]
#[path = "support/terminal.rs"]
mod terminal;

#[path = "ops_matrix/fresh_data.rs"]
mod fresh_data;
#[path = "ops_matrix/safety_local.rs"]
mod safety_local_checks;

mod safety_local {
    #[test]
    fn caller_matrix() {
        super::safety_local_checks::exercise(&super::clients::Fixture::new(super::binaries()));
    }
}

use std::sync::OnceLock;

use clients::Binaries;
use serde_json::{Value, json};

/// The test network test CLI and fixture daemon, built once per run as `ops_matrix`
/// builds them, below Cargo's integration-test scratch directory.
fn binaries() -> &'static Binaries {
    static BINARIES: OnceLock<Binaries> = OnceLock::new();
    BINARIES.get_or_init(|| {
        Binaries::build_in(&std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ops-matrix"))
    })
}

/// The error envelope, as `ops_matrix` spells it.
fn error(code: &str) -> Value {
    let (message, hint) = match code {
        "invalid-argument" => (
            "Invalid operation arguments.",
            "Check the declared request fields and value formats.",
        ),
        "permission-denied" => (
            "Permission denied.",
            "Use a handle approved for this operation.",
        ),
        "not-found" => ("The requested item was not found.", ""),
        _ => return json!({"ok":false,"error":{"code":code}}),
    };
    json!({"ok":false,"error":{"code":code,"message":message,"hint":hint,"deadline":null}})
}
