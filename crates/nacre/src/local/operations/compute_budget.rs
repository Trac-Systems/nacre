use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("compute/budget", crate::local::capacity::budget);
