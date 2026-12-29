use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("serve/check", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::service_dispute::check_evidence(call)
}
