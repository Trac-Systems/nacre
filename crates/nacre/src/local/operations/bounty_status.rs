use super::Registration;
use crate::local::bounty;

pub(super) const OWNER: Registration = Registration::new("bounty/status", bounty::status);
