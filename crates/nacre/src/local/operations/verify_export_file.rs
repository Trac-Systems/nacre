use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/export-file", |call| {
    crate::local::export::start(call)
});
