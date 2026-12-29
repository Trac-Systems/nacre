use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("serve/tab-keys", crate::local::tab_keys::list);
