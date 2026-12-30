#[path = "suite/active_freeze.rs"]
mod active_freeze;
#[path = "suite/detached_activation.rs"]
mod detached_activation;
#[path = "suite/migration_preflight.rs"]
mod migration_preflight;
#[path = "suite/proof_advertisements.rs"]
mod proof_advertisements;
#[path = "suite/resumable_input.rs"]
mod resumable_input;
#[path = "suite/sample_reload.rs"]
mod sample_reload;
#[path = "suite/transition_selection.rs"]
pub(super) mod transition_selection;
#[path = "suite/transport_framing.rs"]
mod transport_framing;
include!("suite/package_ranges.rs");
#[path = "suite/causal_replay.rs"]
mod causal_replay;
#[path = "suite/history_verification.rs"]
mod history_verification;
#[path = "suite/statistics.rs"]
mod statistics;
include!("suite/migration.rs");
include!("suite/budgets.rs");
#[path = "suite/compact_preflight.rs"]
mod compact_preflight;
#[path = "suite/credited_decision.rs"]
mod credited_decision;
#[path = "suite/indexed_proofs.rs"]
mod indexed_proofs;
#[path = "suite/public_adjudication.rs"]
mod public_adjudication;
#[path = "suite/sampled_fault.rs"]
mod sampled_fault;
#[path = "suite/sibling_stream.rs"]
mod sibling_stream;
include!("suite/sibling_prefix.rs");
include!("suite/observations.rs");
#[path = "suite/window_close.rs"]
mod window_close;
include!("suite/fork_repair.rs");
#[path = "suite/recovery.rs"]
mod recovery;
#[path = "suite/settlement_proofs.rs"]
mod settlement_proofs;
include!("suite/pages.rs");
#[path = "suite/budget_paths.rs"]
mod budget_paths;
#[path = "suite/enrollment_growth.rs"]
mod enrollment_growth;
#[path = "suite/reservations.rs"]
mod reservations;
include!("suite/stage_measurements.rs");
#[path = "suite/startup_reads.rs"]
mod startup_reads;
include!("suite/alternate_winners.rs");
#[path = "suite/faults.rs"]
mod faults;
#[path = "suite/independent_reader.rs"]
mod independent_reader;
#[path = "suite/landings.rs"]
mod landings;
#[path = "suite/rust_reader.rs"]
mod rust_reader;
#[path = "suite/transition_history.rs"]
mod transition_history;
include!("suite/replay_parity.rs");
#[path = "suite/producer_columns.rs"]
mod producer_columns;
include!("suite/templates.rs");
#[path = "suite/job_families.rs"]
mod job_families;
include!("suite/integration_gate.rs");
include!("suite/checked_landing.rs");
