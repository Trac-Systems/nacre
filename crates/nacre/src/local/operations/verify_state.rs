use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/state", |call| {
    crate::local::direct_proofs::start(call, "BalanceProof")
});
