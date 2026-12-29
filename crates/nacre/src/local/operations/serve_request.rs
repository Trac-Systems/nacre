use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("serve/request", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::service_host::request(call)
}
