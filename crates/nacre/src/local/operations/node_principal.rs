use super::Registration;

pub(super) const OWNER: Registration = Registration::new(
    "node/principal",
    crate::local::training_host::principal_status,
);
