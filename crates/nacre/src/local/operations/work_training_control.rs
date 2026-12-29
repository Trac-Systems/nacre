use super::Registration;
use crate::local::contributor;

pub(super) const OWNER: Registration =
    Registration::new(contributor::CONTROL, contributor::control);
