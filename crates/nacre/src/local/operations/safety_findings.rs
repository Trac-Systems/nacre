use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("safety/findings", crate::local::safety_reads::findings);
