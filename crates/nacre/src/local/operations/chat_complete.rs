use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chat/complete", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::chat::start(call)
}
