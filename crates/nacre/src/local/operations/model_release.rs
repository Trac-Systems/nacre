use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/release", |start| {
    crate::local::source::install::start(start, "model/release")
});
