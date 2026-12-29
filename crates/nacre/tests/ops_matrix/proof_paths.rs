use super::{Fixture, binaries, checked_payments};

#[path = "../support/proof_paths.rs"]
mod direct_proofs;

#[test]
fn proof_paths() {
    let fixture = Fixture::new(binaries());
    direct_proofs::exercise(&fixture).expect("loopback listeners");
}
