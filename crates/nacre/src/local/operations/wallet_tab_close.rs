use super::Registration;
use crate::local::human_tx::{op40::relay, training_policy::HOSTED};

pub(super) const OWNER: Registration = Registration::new("wallet/tab-close", relay).hosted_where(HOSTED);
