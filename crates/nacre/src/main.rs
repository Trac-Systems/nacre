//! `nacre`: one binary for the node, CLI, MCP server and dashboard.

use std::{
    ffi::{OsStr, OsString},
    path::Path,
    process::ExitCode,
};

#[cfg(feature = "fixture-verifier")]
use {
    nacre_replay::{Archive, Stage, Traces},
    std::fmt::Write,
};

mod agent {
    #[path = "build.rs"]
    #[allow(
        dead_code,
        reason = "The daemon does not yet provision a reviewed build owner or a typed job publisher"
    )]
    pub(crate) mod build;
    #[path = "jobs.rs"]
    pub(crate) mod jobs;
    #[path = "lease.rs"]
    #[allow(
        dead_code,
        reason = "The operator telemetry and process-control handoff is pending"
    )]
    pub(crate) mod lease;
    #[path = "provider.rs"]
    #[allow(
        dead_code,
        reason = "The reviewed provider transport and artifact importer handoff is pending"
    )]
    pub(crate) mod provider;
    #[path = "../agent.rs"]
    #[allow(dead_code, reason = "The native isolation handoff is pending")]
    pub(crate) mod runner;
}

#[path = "analysis.rs"]
#[allow(dead_code, reason = "The offline custody handoff is pending")]
mod analysis;
// The cold verification tests own the path-included catalog fixtures in the
// binary unit harness.
// The production CLI registers the catalog once at its crate root.
#[cfg(not(test))]
#[allow(
    dead_code,
    reason = "The offline CLI uses the checked catalog entry points"
)]
#[path = "catalog/build.rs"]
mod build;
mod bundle;
#[cfg(not(test))]
#[allow(dead_code, reason = "The offline CLI replays reviewed catalog records")]
#[path = "catalog.rs"]
mod catalog;
#[path = "genesis/cold.rs"]
mod cold;
#[path = "report.rs"]
mod decision;
mod default_relays;
mod failure;
#[path = "genesis.rs"]
mod genesis;
#[cfg(not(test))]
#[allow(
    dead_code,
    reason = "The offline CLI uses the checked genesis review path"
)]
#[path = "catalog/inventory.rs"]
mod inventory;
#[path = "report/learning.rs"]
#[allow(dead_code, reason = "The offline custody handoff is pending")]
mod learning;
#[cfg(all(test, unix))]
#[path = "node/lifecycle.rs"]
mod lifecycle;
mod local;
// The host mining work with the host runner behind `mining run`,
// the isolated signer and the human grant path.
mod mining {
    #[path = "../mining.rs"]
    #[allow(
        dead_code,
        reason = "Pool transport and fixture diagnostics are not wired to the foreground runner"
    )]
    #[allow(
        clippy::duplicate_mod,
        reason = "The registered reveal test keeps its own delay queue copy"
    )]
    mod work;
    pub(crate) use work::{host, lifecycle};

    work::declare_signer!();
    #[path = "grant.rs"]
    pub(crate) mod grant;
}
#[path = "node.rs"]
mod node;
mod operator;
#[cfg(not(test))]
#[allow(dead_code, reason = "The offline CLI replays sealed catalog recipes")]
#[path = "catalog/prefixes.rs"]
mod prefixes;
#[allow(
    dead_code,
    reason = "The private checked relay has no enabled service entry point"
)]
#[path = "proofs.rs"]
mod proofs;
#[cfg(all(test, unix))]
use proofs::sync;
#[cfg(not(test))]
#[allow(
    dead_code,
    reason = "The offline CLI reopens operator-published records"
)]
#[path = "catalog/records.rs"]
mod records;
#[path = "report/replication.rs"]
#[allow(dead_code, reason = "The offline custody handoff is pending")]
mod replication;
#[cfg(not(test))]
#[allow(
    dead_code,
    reason = "The offline CLI rebuilds the checked catalog report"
)]
#[path = "catalog/report.rs"]
mod report;
// Host-only mining and guarded shutdown on the private archive.
#[cfg(all(test, unix))]
#[path = "node/shutdown.rs"]
mod shutdown;
mod status;

mod training;
#[allow(
    dead_code,
    reason = "The standalone fixtures exercise additional path-based custody entry points"
)]
mod wallet;

use failure::Failure;

// Measure scoped host allocations through Rust's global allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

const USAGE: &str = "Usage:
  nacre [--json] [--data PATH] GROUP METHOD [OPTIONS]
  nacre [--data PATH] mcp
  nacre [--json] node start --data PATH [--kind KIND] [--check sample|all] [--home-router] [--relay] [--openai-port PORT]
  nacre [--json] relay serve --data DIR [--port PORT]
  nacre [--json] relay (status | key) --data DIR
  nacre [--json] reporter (install-key | check | status | stop | run) --state DIR
  nacre [--json] [--data PATH] chat key [--rotate]
  nacre [--json] agent --agent-file MEMBER [--data PATH]
  nacre [--json] --version
  nacre interface inventory --json
  nacre approve-dir (--data | --import | --export | --backup) PATH
  nacre agent OPERATION --data PATH
  nacre exam import --inventory MEMBER --objects PATH --tokenizer MEMBER
  nacre exam build --objects PATH --report MEMBER
  nacre exam stage --definition MEMBER --objects PATH --tokenizer MEMBER
  nacre [--json] [--data PATH] exam prepare --candidate H
  nacre [--json] [--data PATH] exam post --submit JSON --action WIRE --disclose true
  nacre [--json] [--data PATH] exam open-seal --seal H --submit JSON --disclose true
  nacre [--json] [--data PATH] exam post-status --id H
  nacre [--json] [--data PATH] bounty list --source SELECT [--limit N] [--cursor CURSOR]
  nacre [--json] [--data PATH] bounty show --id H
  nacre [--json] [--data PATH] bounty tokenize --text TEXT [--store]
  nacre [--json] [--data PATH] bounty (open | reveal | settle) --submit JSON --action WIRE [--sender-proof PROOF]
  nacre genesis check --definition MEMBER --data PATH
  nacre node provision --bundle MEMBER --genesis HASH --data PATH [--json]
  nacre [--json] [--data PATH] compute budget --source SELECT [--limit N] [--cursor CURSOR]
  nacre [--json] [--data PATH] work parent-status COMMIT --source SELECT
  nacre [--json] [--data PATH] work predicted-risk --source SELECT --attempts JSON --complete BOOL [--proposed JSON]
  nacre [--json] [--data PATH] work release-status COMMIT --source SELECT
  nacre [--json] [--data PATH] work check-trial --opening REF --source SELECT [--limit N]
  nacre [--json] [--data PATH] chain trials --source SELECT [--limit N] [--cursor CURSOR]
  nacre [--json] [--data PATH] work mining-status PAYOUT
  nacre [--json] [--data PATH] work mining-exposure PAYOUT --source SELECT [--limit N] [--cursor CURSOR]
  nacre [--json] [--data PATH] dashboard [--ticket]
  nacre [--json] [--data PATH] wallet create [--recovery-file PATH]
  nacre [--json] [--data PATH] wallet restore [--backup PATH] [--scan N]
  nacre [--json] [--data PATH] wallet create-account --label LABEL
  nacre [--json] [--data PATH] wallet backup --path PATH
  nacre [--json] [--data PATH] wallet export-key --account H --path PATH
  nacre [--json] [--data PATH] wallet unlock --seconds N
  nacre [--json] [--data PATH] wallet session-key-new --account H --key-id N
  nacre [--json] [--data PATH] mining key-create
  nacre [--json] [--data PATH] wallet estimate-fee --tx REF
  nacre [--json] [--data PATH] wallet sponsor-estimate --tx REF
  nacre [--json] [--data PATH] wallet sign --tx REF [--disclose true]
  nacre [--json] [--data PATH] wallet sponsor-sign --tx REF [--disclose true]
  nacre [--json] [--data PATH] wallet submit --signed REF [--disclose true]
  nacre [--json] [--data PATH] wallet training-grant --anchor H --start N --trial N --author H --delegate KEY
Use --option=VALUE for operation values that begin with --.
Use --option:=JSON to pass a Text or Label as a JSON string.
Wallet backup and recovery file paths are relative to the approved backup directory.
Wallet create shows the recovery phrase once on the private terminal, never with --json.
--recovery-file writes it to a new owner-only file instead.
Wallet unlock accepts 1–300 seconds.";

// The cold verification uses Unix approved roots and DiskCatalog.
#[cfg(unix)]
impl cold::CheckedGenesis<'_> {
    #[allow(dead_code, reason = "The private launch remains an offline plan")]
    fn private_domain(&self, split: node::Split) -> Result<node::CheckedDomain, node::Error> {
        let checked = self.definition();
        node::CheckedDomain::from_definition(&checked.bundle.genesis, &checked.history, split)
    }
}

#[cfg(windows)]
#[allow(
    dead_code,
    reason = "The cold archive verifier requires Unix approved roots"
)]
fn checked_private_domain() -> Result<node::CheckedDomain, node::Error> {
    Err(node::Error::Unavailable("cold archive verification"))
}

fn main() -> ExitCode {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if let Err(error) = nacre_host::windows::security::own_new_objects() {
        let count = strip_json_options(&mut args);
        let json = count != 0 && !local::cli::is_mcp(&args);
        return Failure::startup_io(error, local::manifest::schema::Code::Unavailable.into())
            .report(json);
    }
    if let Some(exit) = local::launch_job::internal(&args) {
        return exit;
    }
    // The supervisor starts this mode itself, before it launches the sidecar.
    // It holds the job's name past a Core crash and needs no node state.
    #[cfg(windows)]
    if args == [nacre_host::windows::fence::FenceKeeper::ARGUMENT] {
        return match nacre_host::windows::fence::FenceKeeper::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let json_count = strip_json_options(&mut args);
    if json_count == 1 && args == ["interface", "inventory"] {
        return failure::success_json(local::bindings::inventory());
    }
    let json = json_count != 0 && !local::cli::is_mcp(&args);
    if json_count > 1 {
        return Failure::Usage("Repeated global option.").report(json);
    }
    run(&args, json)
}

fn strip_json_options(args: &mut Vec<OsString>) -> usize {
    let original = args.len();
    args.retain(|arg| arg != "--json");
    original - args.len()
}

fn run(args: &[OsString], json: bool) -> ExitCode {
    if args.is_empty() {
        return Failure::Usage("Unknown command or invalid arguments.").report(json);
    }
    if let Some(exit) = local::openai::cli::command(args, json) {
        return exit;
    }
    if let Some(exit) = local::relay_service::command(args, json) {
        return exit;
    }
    if let Some(exit) = local::reporter::command(args, json) {
        return exit;
    }
    // A model's reply is written before its step is recorded.
    if let Some(exit) = local::agent::reply(args, json) {
        return exit;
    }
    match run_local(args) {
        Some(Ok(text)) => failure::success_as(&text, json, output(args)),
        Some(Err(error)) => error.report(json),
        None => local::cli::run(args, json),
    }
}

/// How the text of a local command prints with `--json`.
fn output(args: &[OsString]) -> failure::Output {
    match args {
        [command, rest @ ..] if command == "agent" => local::agent::output(rest),
        _ => failure::Output::Text,
    }
}

fn run_local(args: &[OsString]) -> Option<Result<String, Failure>> {
    let command = args.first().and_then(|arg| arg.to_str());
    let operation = args.get(1).and_then(|arg| arg.to_str());
    Some(match (command, operation) {
        (Some("--version" | "version"), _) if args.len() == 1 => {
            Ok(format!("nacre {}\n", env!("CARGO_PKG_VERSION")))
        }
        (Some("approve-dir"), _) => match &args[1..] {
            [flag, path] if is_value(path) => local::launcher::approve_dir(flag, Path::new(path)),
            _ => Err(Failure::Usage("Expected a directory role and path.")),
        },
        // `agent --agent-file MEMBER` and `agent --agent JSON` start a job
        // through the local CLI entry; named operations run the agent tools.
        (Some("agent"), operation) if !operation.is_some_and(|op| op.starts_with("--")) => {
            local::agent::run(&args[1..])
        }
        #[cfg(feature = "fixture-verifier")]
        (Some("verify"), Some("fixtures")) => {
            let root = match &args[2..] {
                [] => Path::new("."),
                [flag, path] if flag == "--repo-root" && is_value(path) => Path::new(path),
                _ => return Some(Err(Failure::Usage("Invalid fixture verification options."))),
            };
            verify_fixtures(root).map_err(|_| Failure::FixtureUnverified)
        }
        #[cfg(not(test))]
        (Some("exam"), Some("import" | "build" | "stage")) | (Some("genesis"), Some("check")) => {
            operator::run(&args[1..])
        }
        _ => return None,
    })
}

#[cfg(not(test))]
fn options(args: &[OsString]) -> Result<&[[OsString; 2]], Failure> {
    let (pairs, extra) = args.as_chunks();
    if !extra.is_empty() || pairs.iter().any(|[_, value]| !is_value(value)) {
        return Err(Failure::Usage("Expected an option and its value."));
    }
    Ok(pairs)
}

fn is_value(value: &OsStr) -> bool {
    !value.is_empty() && !value.as_encoded_bytes().starts_with(b"-")
}

#[cfg(feature = "fixture-verifier")]
fn verify_fixtures(root: &Path) -> nacre_replay::Result<String> {
    let traces = Traces::load(root)?;
    let mut output = String::new();
    let coverage = traces.coverage();
    let records: usize = coverage.values().sum();
    writeln!(output, "Local nacre-tiny fixture authentication completed.")
        .expect("write to string");
    writeln!(
        output,
        "- SHA-256 pins matched all {} trace files.",
        Stage::ALL.len()
    )
    .expect("write to string");
    writeln!(output,
        "- {records} record occurrences ({} types): hashed ID preimages, required tags, prefixes, skips and file-local uniqueness.",
        coverage.len()
    ).expect("write to string");
    writeln!(output,
        "- Bounded trace JSON and required summary fields, record versions, applicable fixed lengths and UTF-8, store codecs, delay proof lengths and list proof index/count/sibling lengths."
    ).expect("write to string");
    writeln!(output,
        "- Per-height Net, parent, body, model and state links, RandomX header work from parent-branch keys, checked cumulative work and shared ancestor record bytes."
    ).expect("write to string");
    writeln!(output,
        "- Tiny manifests, referenced field hashes and lengths, scored field bytes, virtual zeros, release endpoints, forward and reconstructed reverse patches and transfer requirements."
    ).expect("write to string");
    writeln!(
        output,
        "- Raw specification documents, source revision and frozen format catalog."
    )
    .expect("write to string");
    writeln!(output,
        "- Tiny genesis parameters, reward table, tokenizer and scorer bundles, scorer tables, pool and suite commitments, derived genesis, rules, initial state, upgrade state, zero model and initial target."
    ).expect("write to string");
    writeln!(output,
        "- RewardTable 2 issuance, BlockPay, producer and author awards, balance and registration paths, item roots, paired gains, score work and item dispute verdicts."
    ).expect("write to string");
    if traces.archive() == Archive::Current {
        writeln!(output,
            "- Staggered trial schedules, capacity and delivery summaries, and detached availability packages."
        ).expect("write to string");
    }
    for stage in [Stage::MainOne, Stage::MainTwo, Stage::Retry] {
        let tip = traces.block(stage, traces.height(stage))?;
        writeln!(
            output,
            "- {} at height {} has chainwork {} and closing supply {}.",
            stage.filename(),
            tip.height,
            tip.chainwork,
            tip.closing_supply
        )
        .expect("write to string");
    }
    writeln!(output,
        "The separate order, exam and ledger tests replay consensus, draws, signatures, settlement and balance paths."
    ).expect("write to string");
    Ok(output)
}
