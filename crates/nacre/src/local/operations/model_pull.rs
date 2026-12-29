use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/pull", |start| {
    crate::local::source::install::start(start, "model/pull")
});
