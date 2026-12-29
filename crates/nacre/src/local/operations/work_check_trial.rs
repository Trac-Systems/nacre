use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/check-trial", |call| {
    crate::local::source::install::check_trial(call)
});
