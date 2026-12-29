use super::Registration;

pub(super) const OWNER: Registration = Registration::new(crate::agent::build::OPERATION, |start| {
    use crate::agent::build::operation::{Intent, Owner};
    use crate::local::manifest::schema::Code;

    if start.is_policy::<crate::local::daemon::Node>() {
        return crate::local::training_host::agents::execute(start, crate::agent::build::OPERATION);
    }
    let (owner, intent, _) = start
        .into_owner::<Owner, Intent>()
        .map_err(|_| Code::Unavailable)?;
    owner.start_queued(intent)
});
