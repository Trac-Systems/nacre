use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chain/trials", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    // The pilot's checked trial pages own this row under Outcomes.
    if call.is_policy::<crate::local::outcomes::Outcomes>() {
        return crate::local::outcomes::execute(call, "chain/trials");
    }
    crate::local::trials::live_windows(call)
}
