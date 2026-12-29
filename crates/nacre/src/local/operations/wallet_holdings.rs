use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("wallet/holdings", crate::local::wallet_records::holdings);
