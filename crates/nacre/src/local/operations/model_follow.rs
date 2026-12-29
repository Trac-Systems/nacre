use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/follow", |start| {
    crate::local::source::install::follow::start(start)
});
