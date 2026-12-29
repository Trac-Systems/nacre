use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("chain/relay-dispute", crate::local::item_disputes::start);
