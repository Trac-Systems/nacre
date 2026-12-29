use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("bounty/list", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::bounty::list(call)
}
