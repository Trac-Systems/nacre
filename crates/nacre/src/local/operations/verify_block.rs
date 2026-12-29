use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/block", |call| {
    crate::local::source::install::start(call, crate::local::verification::BLOCK)
});
