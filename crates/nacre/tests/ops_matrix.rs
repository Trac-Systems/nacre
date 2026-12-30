//! Operations matrix cases on the foreground daemon. Each card's cases live
//! in `ops_matrix/opNN.rs`. Every exposed case compares the daemon HTTP
//! envelope on both listeners, CLI `--json` and the MCP stdio tool result.
#![cfg(unix)]

// Scored templates admit scorer buffers through live heap accounting, which
// refuses with a typed measurement error without the counting allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

#[path = "support/action_wire.rs"]
mod action_wire;
#[allow(dead_code)]
#[path = "support/cargo.rs"]
mod cargo;
#[allow(dead_code)]
#[path = "support/c23.rs"]
mod checked_archive;
#[allow(dead_code)]
#[path = "support/c24.rs"]
mod checked_payments;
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
#[path = "support/trainhost.rs"]
mod trainhost;

#[path = "ops_matrix/support.rs"]
mod support;

#[path = "ops_matrix/accrual.rs"]
mod accrual;
#[path = "ops_matrix/activation_10081.rs"]
mod activation_10081;
#[path = "ops_matrix/ahreads.rs"]
mod ahreads;
#[path = "ops_matrix/archive_claim.rs"]
mod archive_claim;
#[path = "ops_matrix/archive_custody.rs"]
mod archive_custody;
#[path = "ops_matrix/checked_quotes.rs"]
mod checked_quotes;
#[path = "ops_matrix/checker_choice.rs"]
mod checker_choice;
#[path = "ops_matrix/claim_edges.rs"]
mod claim_edges;
#[path = "ops_matrix/edit_outcomes.rs"]
mod edit_outcomes;
#[path = "ops_matrix/estimate_gross.rs"]
mod estimate_gross;
#[path = "ops_matrix/feed.rs"]
mod feed;
#[path = "ops_matrix/founding.rs"]
mod founding;
#[path = "ops_matrix/fresh_data.rs"]
mod fresh_data;
#[path = "ops_matrix/fresh_install.rs"]
mod fresh_install;
#[path = "ops_matrix/grant_509.rs"]
mod grant_509;
#[path = "ops_matrix/held_bounty.rs"]
mod held_bounty;
#[path = "ops_matrix/hub_attach.rs"]
mod hub_attach;
#[path = "ops_matrix/hub_limits.rs"]
mod hub_limits;
#[path = "ops_matrix/isolated_job.rs"]
mod isolated_job;
#[path = "ops_matrix/keyless.rs"]
mod keyless;
#[path = "ops_matrix/measured_backend.rs"]
mod measured_backend;
#[path = "ops_matrix/op01.rs"]
mod op01;
#[path = "ops_matrix/op07.rs"]
mod op07;
#[path = "ops_matrix/op10.rs"]
mod op10;
#[path = "ops_matrix/op12.rs"]
mod op12;
#[path = "ops_matrix/op13.rs"]
mod op13;
#[path = "ops_matrix/op32.rs"]
mod op32;
#[path = "ops_matrix/op33.rs"]
mod op33;
#[path = "ops_matrix/op44.rs"]
mod op44;
#[path = "ops_matrix/op45.rs"]
mod op45;
#[path = "ops_matrix/op48.rs"]
mod op48;
#[path = "ops_matrix/open_503.rs"]
mod open_503;
#[path = "ops_matrix/pin_conflict.rs"]
mod pin_conflict;
#[path = "ops_matrix/plan_visibility.rs"]
mod plan_visibility;
#[path = "ops_matrix/prepared_plan.rs"]
mod prepared_plan;
#[path = "ops_matrix/promote_archive.rs"]
mod promote_archive;
#[path = "ops_matrix/proof_paths.rs"]
mod proof_paths;
#[path = "ops_matrix/publish_release.rs"]
mod publish_release;
#[path = "ops_matrix/safety_local.rs"]
mod safety_local_checks;

mod safety_local {
    #[test]
    fn caller_matrix() {
        super::safety_local_checks::exercise(&super::Fixture::new(super::binaries()));
    }
}
#[path = "ops_matrix/slice_flags.rs"]
mod slice_flags;
#[path = "ops_matrix/tab_12100.rs"]
mod tab_12100;
#[path = "ops_matrix/tab_key.rs"]
mod tab_key;

#[path = "ops_matrix/relay_mismatch.rs"]
mod relay_mismatch;

#[path = "ops_matrix/service_offline.rs"]
mod service_offline;

#[path = "ops_matrix/signal_window.rs"]
mod signal_window;
#[path = "ops_matrix/transport_view.rs"]
mod transport_view;
#[path = "ops_matrix/trusted_boundary.rs"]
mod trusted_boundary;

#[path = "ops_matrix/uvw_risk.rs"]
mod uvw_risk;

#[path = "support/ops_matrix.rs"]
mod matrix;

use std::sync::OnceLock;

use clients::{Binaries, Fixture};
use matrix::Clients;
use serde_json::{Value, json};

/// The NT1 test CLI and fixture daemon, built once per run into a target
/// below Cargo's integration-test scratch directory so reruns reuse it.
fn binaries() -> &'static Binaries {
    static BINARIES: OnceLock<Binaries> = OnceLock::new();
    BINARIES.get_or_init(|| {
        Binaries::build_in(&std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ops-matrix"))
    })
}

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

#[test]
fn production_routes() {
    op01::run();
}

mod model_jobs {
    use super::*;

    #[test]
    fn model_job_clients() {
        matrix::model_jobs::model_job_clients(&Fixture::new(binaries()));
    }
}

mod op26 {
    use super::*;

    #[test]
    fn release_identity() {
        matrix::op26::release_identity(&Fixture::new(binaries()));
    }
}

#[test]
fn publish_release() {
    publish_release::run(&Fixture::new(binaries()));
}

mod op52 {
    use super::*;

    #[test]
    fn checked_diagnostics() {
        matrix::op52::checked_diagnostics(&Fixture::new(binaries()));
    }
}

mod op54 {
    use super::*;

    #[test]
    fn build_to_check() {
        matrix::op54::build_to_check(&Fixture::new(binaries()));
    }
}

/// Mine without a wallet on checked templates. The shipping `mining run`
/// pins the host-configured payout, mines rowless keyless blocks beside
/// the served node, drains on a guarded `node/stop` and restarts on the
/// new head. The same host runner then replays a pool template with one
/// bounded full comparison, refuses a changed payout, package length or
/// part root, cancels stale work on stop and restart, and lands the block.
#[test]
fn keyless_host() {
    keyless::keyless_host();
}

/// A running node mines blocks that carry training work. The shipping
/// `mining run` mines the registration of an inert committed edit, then
/// on the fixture branch the scored landing of its released opening, and
/// `work/results` shows the landed edit.
#[test]
fn mined_training_work() {
    feed::mined_training_work(feed::Start::Foreground);
}

/// The same training work, mined by the host miner the dashboard page
/// started, on a plain `node start` of a node with a training payout.
#[test]
fn page_mined_training_work() {
    feed::mined_training_work(feed::Start::Page);
}
