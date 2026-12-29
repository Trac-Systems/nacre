use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("node/sync", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::head::start_sync(call)
}
