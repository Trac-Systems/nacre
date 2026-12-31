use super::Registration;
use crate::local::training_host::edit_capacity::{OPERATION, run};

pub(super) const OWNER: Registration = Registration::new(OPERATION, run);
