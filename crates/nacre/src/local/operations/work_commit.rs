use super::Registration;
use crate::local::manifest::schema::Code;

const OPERATION: &str = "work/commit";

pub(super) const OWNER: Registration = Registration::new(OPERATION, |start| {
    use crate::local::training_host::commit_operation as host;
    if start.is_policy::<crate::local::daemon::Node>() {
        return crate::local::training_host::commit(start);
    }
    let (owner, plan, _) = start
        .into_owner::<host::Owner, host::Plan>()
        .map_err(|_| Code::Unavailable)?;
    owner.send(plan)
});
