//! Node-local interface shared by the daemon and its clients.

macro_rules! startup_step {
    ($stage:literal, $operation:expr) => {{
        #[cfg(all(unix, nacre_nt1_cli_test))]
        let _pressure = $crate::local::daemon::descriptor_fixture::hold_step($stage);
        $operation
    }};
}

pub(crate) use startup_step;

#[path = "agent/mod.rs"]
pub(crate) mod agent;
mod agent_reads;
mod agent_standing;

#[allow(
    dead_code,
    reason = "Some items await the daemon transport and operation owners."
)]
pub(crate) mod admit;
// The listener and the launch clients use this local boundary (spec 13 §1).
#[allow(dead_code)]
pub(crate) mod auth;
pub(crate) mod bindings;
mod bounty;
#[allow(dead_code, reason = "Some items await the branch operation owners.")]
pub(crate) mod branch;
mod capacity;
mod chain_history;
mod chat;
pub(crate) mod cli;
mod client;
#[allow(
    dead_code,
    reason = "The daemon lifecycle owner starts the local listeners."
)]
pub(crate) mod connection;
pub(crate) mod daemon;
mod dashboard;
mod diagnostic;
mod direct_proofs;
mod exam_inventory;
mod exam_pause;
mod exam_post;
mod export;
mod fees;
mod filing;
mod finality;
#[cfg(test)]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "The Windows suites use part of the shared fixture"
    )
)]
#[path = "../tests/support/c23.rs"]
mod fixture_archive;
#[cfg(test)]
#[path = "../tests/support/daemon.rs"]
mod fixture_daemon;
mod follow;
#[cfg(test)]
#[path = "../tests/support/founding_home.rs"]
mod founding_home;
mod geometry;
mod head;
mod host_state;
mod human_tx;
mod miner;
mod mining_reads;
mod provision;
#[path = "local/human_tx/op66.rs"]
mod serve_reads;
mod service_dispute;
#[cfg(test)]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "The Windows suites use part of the shared fixture"
    )
)]
mod service_fixture;
mod service_host;
mod session;
mod session_key;
mod tab_keys;
mod tab_redeem;
#[path = "local/human_tx/op69.rs"]
mod tabs;
mod training_keys;
mod trials;
mod verification;
mod wallet_accounting;
mod wallet_reads;
mod wallet_records;
// Transport entry points call this boundary from production code.
#[allow(dead_code)]
pub(crate) mod codec;
mod compute;
mod contributor;
#[allow(dead_code)]
mod grants;
mod http;
mod hub;
mod item_disputes;
#[allow(dead_code, reason = "Some items await the job operation owners.")]
pub(crate) mod jobs;
#[allow(
    dead_code,
    reason = "Some items await daemon provisioning and journal consumers."
)]
pub(crate) mod journal;
pub(crate) mod launch_job;
pub(crate) mod launcher;
mod light;
mod limits;
pub(crate) mod manifest;
pub(crate) mod mcp;
mod measured;
mod network;
mod network_switch;
#[allow(
    dead_code,
    reason = "Some objects await job adapters and private genesis staging."
)]
pub(crate) mod objects;
mod obligations;
// The local OpenAI-compatible chat listener, off by default.
pub(crate) mod openai;
#[allow(
    dead_code,
    reason = "The daemon supplies the checked coordinator and read allowances."
)]
pub(crate) mod outcomes;
#[allow(
    dead_code,
    reason = "Object codecs are shared by later operation adapters."
)]
mod owners;
#[allow(
    dead_code,
    reason = "Some items await the collection operation owners."
)]
pub(crate) mod page;
mod page_actions;
mod peers;
mod private;
mod prompts;
pub(crate) mod readiness;
mod recovered;
mod registry;
mod relay;
pub(crate) mod relay_service;
pub(crate) mod reporter;
mod resources;
mod retention;
pub(crate) mod roots;
mod safety_reads;
mod sampler;
#[allow(dead_code)]
mod schema;
mod serve;
mod snapshots;
#[allow(
    dead_code,
    reason = "The daemon and contributor job owners supply checked source storage at integration."
)]
pub(crate) mod source;
#[allow(
    dead_code,
    reason = "Spending policies are supplied by subsequent operation owners."
)]
pub(crate) mod spend;
mod stable;
mod status;
mod stop;
mod telemetry;
mod title;
mod training_host;
pub(crate) use training_host::teacher::Verification;
#[allow(dead_code, reason = "Some items await typed operation consumers.")]
pub(crate) mod units;
mod upgrades;
