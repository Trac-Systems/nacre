use super::Registration;
use crate::local::training_keys;

pub(super) const OWNER: Registration = Registration::new(training_keys::MACHINES, training_keys::machines);
