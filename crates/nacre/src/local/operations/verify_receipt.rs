use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/receipt", |call| {
    crate::local::direct_proofs::start(call, "ReceiptProof")
});
