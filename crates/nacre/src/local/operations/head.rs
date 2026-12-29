use super::Registration;

pub(super) const OWNER: Registration = Registration::new("chain/head", crate::local::head::start);
