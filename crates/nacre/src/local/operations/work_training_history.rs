use super::Registration;
use crate::local::contributor;

pub(super) const OWNER: Registration =
    Registration::new(contributor::HISTORY, contributor::history);
