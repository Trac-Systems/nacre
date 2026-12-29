use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/verify", |start| {
    crate::local::source::install::start(start, "model/verify")
});
