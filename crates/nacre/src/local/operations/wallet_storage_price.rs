use super::Registration;

pub(super) const OWNER: Registration = Registration::new(
    "wallet/storage-price",
    crate::local::wallet_records::storage_price,
);
