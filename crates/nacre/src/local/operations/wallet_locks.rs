use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("wallet/locks", crate::local::wallet_records::locks);
