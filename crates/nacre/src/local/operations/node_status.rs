use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("node/status", crate::local::status::start);
