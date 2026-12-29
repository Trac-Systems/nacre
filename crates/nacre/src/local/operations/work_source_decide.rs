use super::Registration;
use crate::local::contributor;

pub(super) const OWNER: Registration =
    Registration::new(contributor::SOURCE_DECIDE, contributor::source_decide);
