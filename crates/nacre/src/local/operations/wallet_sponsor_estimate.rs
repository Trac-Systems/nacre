use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("wallet/sponsor-estimate", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::fees::estimate(call, true)
}
