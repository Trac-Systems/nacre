use super::Registration;

pub(super) const OWNER: Registration = Registration::new(
    "wallet/recurring-payments",
    crate::local::wallet_records::recurring,
);
