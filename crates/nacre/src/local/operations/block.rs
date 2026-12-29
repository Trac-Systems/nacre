use super::Registration;

pub(super) const OWNER: Registration = Registration::new("chain/block", crate::local::head::block);
