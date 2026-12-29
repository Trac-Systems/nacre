use super::Registration;

pub(super) const OWNER: Registration = Registration::new(
    "work/agent-profiles",
    crate::local::training_host::agents::profiles,
);
