use serde_json::Value;

use super::{Binaries, Case, Fixture, Key, Outcome, c30::check_owners};

#[path = "../support/c24.rs"]
#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "The proof case uses the shortened payment chain definition."
)]
mod checked_payments;

#[path = "../support/proof_paths.rs"]
mod direct_proofs;

use direct_proofs::{ANCESTRY, RECEIPT, STATE, TRANSACTION};

const OWNERS: &[&str] = &[ANCESTRY, RECEIPT, STATE, TRANSACTION];

pub(super) const CASES: &[Case] = &[Case {
    name: "direct_proof_verification",
    covers: &[
        Key::Operation(ANCESTRY),
        Key::Operation(RECEIPT),
        Key::Operation(STATE),
        Key::Operation(TRANSACTION),
    ],
    run: direct_proof_verification,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn direct_proof_verification_real_daemon() {
    let target = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    match direct_proof_verification(&mut fixture, &super::inventory()) {
        Outcome::Passed => {}
        Outcome::BindSkipped => println!("Bind unavailable for c44/direct_proof_verification"),
        Outcome::Failed => panic!("c44/direct_proof_verification failed"),
    }
}

fn direct_proof_verification(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OWNERS, true);
    match direct_proofs::exercise(fixture) {
        Some(()) => Outcome::Passed,
        None => Outcome::BindSkipped,
    }
}
