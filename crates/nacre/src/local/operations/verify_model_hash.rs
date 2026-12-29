use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/model-hash", |call| {
    crate::local::source::install::start(call, crate::local::verification::MODEL_HASH)
});
