use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("verify/dispute", crate::local::item_disputes::start);
