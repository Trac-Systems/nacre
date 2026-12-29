use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("work/parent-status", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    // The pilot's checked participant reads own this row under Outcomes.
    if call.is_policy::<crate::local::outcomes::Outcomes>() {
        return crate::local::outcomes::execute(call, "work/parent-status");
    }
    crate::local::trials::parent_status(call)
}
