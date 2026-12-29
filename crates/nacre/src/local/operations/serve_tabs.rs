use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("serve/tabs", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::serve_reads::tabs(call)
}
