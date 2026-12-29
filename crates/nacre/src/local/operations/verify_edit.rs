use super::Registration;

pub(super) const OWNER: Registration = Registration::new("verify/edit", |call| {
    crate::local::source::install::start(call, crate::local::verification::EDIT)
});
