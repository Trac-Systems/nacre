use super::Registration;
use crate::local::session;

pub(super) const OWNER: Registration = Registration::new(session::STATUS, session::status);
