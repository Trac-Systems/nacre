use super::{Code, Registration, Start, Value};
use crate::agent::jobs::STATUS;

pub(super) const OWNER: Registration = Registration::new(STATUS, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    use crate::agent::jobs::operation::Owner;

    if call.is_policy::<crate::local::daemon::Node>() {
        return crate::local::training_host::agents::execute(call, STATUS);
    }
    let (owner, intent, _) = call.into_parts::<Owner>().map_err(|_| Code::Unavailable)?;
    owner.status(intent)
}
