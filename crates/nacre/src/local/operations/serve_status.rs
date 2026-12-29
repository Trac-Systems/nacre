use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("serve/status", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::serve_reads::status(call)
}
