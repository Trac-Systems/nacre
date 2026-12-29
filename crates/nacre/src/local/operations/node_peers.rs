use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("node/peers", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::peers::peers(call)
}
