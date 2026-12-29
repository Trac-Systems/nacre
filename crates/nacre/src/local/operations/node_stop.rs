use super::Registration;

pub(super) const OWNER: Registration = Registration::new("node/stop", crate::local::stop::start);
