use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/transaction", |call| {
    crate::local::direct_proofs::start(call, "TxProof")
});
