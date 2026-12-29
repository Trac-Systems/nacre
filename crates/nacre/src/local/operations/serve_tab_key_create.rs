use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("serve/tab-key-create", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::tab_keys::create(call)
}
