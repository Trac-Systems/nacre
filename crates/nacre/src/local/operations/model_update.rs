use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/update", |start| {
    crate::local::source::install::start(start, "model/update")
});
