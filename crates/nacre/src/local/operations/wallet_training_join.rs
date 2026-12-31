use super::Registration;
use crate::local::training_keys;

pub(super) const OWNER: Registration = Registration::new(training_keys::JOIN, training_keys::join);
