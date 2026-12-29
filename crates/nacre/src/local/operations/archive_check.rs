use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("archive/check", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::retention::check(call)
}
