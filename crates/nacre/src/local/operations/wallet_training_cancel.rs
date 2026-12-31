use super::Registration;
use crate::local::training_keys;

pub(super) const OWNER: Registration = Registration::new(training_keys::CANCEL, training_keys::cancel);
