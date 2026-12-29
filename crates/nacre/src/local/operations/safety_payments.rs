use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("safety/payments", crate::local::safety_reads::payments);
