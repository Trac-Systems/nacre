use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("node/start-info", crate::local::status::start);
