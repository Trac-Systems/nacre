use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("safety/status", crate::local::safety_reads::status);
