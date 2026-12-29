use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("node/logs", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::telemetry::logs(call)
}
