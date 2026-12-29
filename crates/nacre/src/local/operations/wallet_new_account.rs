use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("wallet/new-account", crate::local::page_actions::new_account);
