use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("node/relay-set", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::peers::relay_set(call)
}
