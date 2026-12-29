use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("model/versions", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::source::release::versions(call)
}
