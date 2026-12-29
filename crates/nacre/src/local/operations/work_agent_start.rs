use super::{Code, Registration, Start, Value};
use crate::agent::jobs::START;

pub(super) const OWNER: Registration = Registration::new(START, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    use crate::agent::jobs::operation::Owner;

    if call.is_policy::<crate::local::daemon::Node>() {
        return crate::local::training_host::agents::execute(call, START);
    }
    let (owner, intent, input) = call.into_parts::<Owner>().map_err(|_| Code::Unavailable)?;
    owner.start(intent, &input)
}
