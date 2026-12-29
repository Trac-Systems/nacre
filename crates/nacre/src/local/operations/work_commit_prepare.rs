use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/commit-prepare", |start| {
    crate::local::training_host::prepare::run(start)
});
